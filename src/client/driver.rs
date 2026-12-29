//! A blocking client: the session, a transport, and every loop a meter read needs.
//!
//! [`ClientSession`] is sans-I/O and stays that way — it is what runs in firmware and under
//! an async runtime. This is the layer a head-end or a tool wants on top of it: one call
//! per service, with association (high-level security included), service-level block
//! transfer and general block transfer in both directions handled inside, and either owned values
//! or GET results borrowing caller-provided storage.
//!
//! ```no_run
//! use dlms_cosem_kit::client::{Client, ClientConfig, ClientError, Transport};
//! use dlms_cosem_kit::obis::Obis;
//! use dlms_cosem_kit::security::{KeyRing, RustCryptoProvider};
//!
//! // `link` is a `transport::WrapperTransport`, a `transport::HdlcTransport`, or your own.
//! fn read_energy(link: impl Transport) -> Result<(), ClientError> {
//!     let mut meter: Client<_, _> =
//!         Client::connect(link, ClientConfig::default(), RustCryptoProvider::os(KeyRing::default(), 0))?;
//!     let energy = meter.read_register(3, Obis::new(1, 0, 1, 8, 0, 255))?;
//!     println!("{energy}");
//!     meter.release()?;
//!     Ok(())
//! }
//! ```

use std::io;
use std::vec;
use std::vec::Vec;

use crate::acse::{AssociationResult, Diagnostic, ReleaseResponseReason};
use crate::axdr::{Data, DataBuf, ScaledValue, Unit};
use crate::codec::{Decode, Encode, Error, ErrorKind, SliceWriter, Writer};
use crate::cosem::{CaptureObject, EntryDescriptor, RangeDescriptor};
use crate::obis::Obis;
use crate::security::CryptoProvider;
use crate::xdlms::{
    AccessResponseSpecification, ActionResponseWithOptionalData, ActionResult, ApduTag, AttributeDescriptor,
    AttributeDescriptorWithSelection, Conformance, DataAccessResult, ExceptionResponse, GbtSender,
    GetDataResult, InitiateResponse, List, MAX_ACCESS_ITEMS, MethodDescriptor, SelectiveAccess,
};
#[cfg(feature = "sn")]
use crate::xdlms::{ReadResult, VariableAccess, WriteResult};

use super::profile::RowOrder;
use super::{AccessItem, AssociationStep, ClientConfig, ClientSession, Notification, Response};
use super::{Profile, ProfileRange};

/// Something that carries one APDU at a time to a meter and back.
///
/// Framing is the transport's business — the wrapper header, HDLC frames and their
/// segmentation, a radio's own encapsulation — and so is reassembling a stream into whole
/// APDUs. Two operations rather than one request/response call, because a meter streaming
/// general-block-transfer blocks sends several APDUs for one request.
///
/// [`WrapperTransport`](crate::transport::WrapperTransport) and
/// [`HdlcTransport`](crate::transport::HdlcTransport) are the two this crate ships.
pub trait Transport {
    /// Send one APDU.
    ///
    /// # Errors
    /// When the link fails.
    fn send(&mut self, apdu: &[u8]) -> io::Result<()>;

    /// Receive one APDU into `buf`, returning its length.
    ///
    /// The client reads on past late replies and notifications, so a limit on time belongs
    /// here.
    ///
    /// # Errors
    /// When the link fails, times out, or delivers an APDU larger than `buf`.
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize>;

    /// Close the link after the association is released. The default does nothing.
    ///
    /// # Errors
    /// When the link fails.
    fn close(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<T: Transport + ?Sized> Transport for &mut T {
    fn send(&mut self, apdu: &[u8]) -> io::Result<()> {
        (**self).send(apdu)
    }
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (**self).recv(buf)
    }
    fn close(&mut self) -> io::Result<()> {
        (**self).close()
    }
}

impl<T: Transport + ?Sized> Transport for std::boxed::Box<T> {
    fn send(&mut self, apdu: &[u8]) -> io::Result<()> {
        (**self).send(apdu)
    }
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        (**self).recv(buf)
    }
    fn close(&mut self) -> io::Result<()> {
        (**self).close()
    }
}

/// Everything a [`Client`] call can fail with.
///
/// Every arm carries codes, results and offsets — never key material or a decrypted
/// payload — so an error can be logged as it is.
#[derive(Debug)]
#[non_exhaustive]
pub enum ClientError {
    /// The transport failed: a socket error, a timeout, a peer that closed the link.
    Io(io::Error),
    /// A malformed, unexpected or unverifiable APDU; the byte offset says where.
    Protocol(Error),
    /// The meter refused the association.
    Rejected {
        /// Its result.
        result: AssociationResult,
        /// Its reason.
        diagnostic: Diagnostic,
    },
    /// The meter refused the APDU itself. For a ciphered association the commonest cause
    /// is a stale invocation counter, and then `expected_invocation_counter` names the
    /// value to move to.
    Exception(ExceptionResponse),
    /// The meter refused a read or a write.
    Refused(DataAccessResult),
    /// A method did not run.
    ActionFailed(ActionResult),
    /// The response exceeded the configured byte budget.
    ResponseTooLarge {
        /// Maximum encoded result bytes for this call.
        limit: usize,
        /// An unfinished or unverified transfer was abandoned. Open a fresh connection.
        reconnect_required: bool,
    },
    /// The meter answered the release but did not release: its reason.
    ReleaseRefused(ReleaseResponseReason),
    /// The association has already ended on this side, after a transfer that had to be
    /// abandoned. Nothing was sent. Connect again.
    NotAssociated,
    /// The meter did not agree to a service the call needs. Nothing was sent.
    NotOffered(Conformance),
    /// The request does not fit the largest APDU the meter takes. Nothing was sent.
    RequestTooLarge {
        /// The meter's limit in bytes.
        limit: usize,
    },
    /// The method ran, but the meter refused to give what it returned.
    NoReturnValue(DataAccessResult),
    /// A response of a kind the request cannot have.
    Unexpected,
}

impl core::fmt::Display for ClientError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "transport: {e}"),
            Self::Protocol(e) => write!(f, "protocol: {e}"),
            Self::Rejected { result, diagnostic } => {
                write!(f, "association rejected: {result:?} ({diagnostic:?})")
            }
            Self::Exception(e) => match e.expected_invocation_counter {
                Some(n) => write!(
                    f,
                    "the meter refused the request ({:?}); it expects invocation counter {n}",
                    e.service_error
                ),
                None => {
                    write!(f, "the meter refused the request: {:?} / {:?}", e.state_error, e.service_error)
                }
            },
            Self::Refused(r) => write!(f, "refused: {r:?}"),
            Self::ActionFailed(r) => write!(f, "method failed: {r:?}"),
            Self::ResponseTooLarge { limit, reconnect_required } => {
                write!(f, "response exceeds the {limit}-byte budget")?;
                if *reconnect_required {
                    f.write_str("; reconnect before retrying")?;
                }
                Ok(())
            }
            Self::ReleaseRefused(r) => write!(f, "the meter refused the release: {r:?}"),
            Self::NotAssociated => f.write_str("the association has ended; connect again"),
            Self::NotOffered(c) => write!(f, "the meter does not offer {c:?}"),
            Self::RequestTooLarge { limit } => {
                write!(f, "the request exceeds the {limit} bytes the meter takes")
            }
            Self::NoReturnValue(r) => write!(f, "the method ran; its return value was refused: {r:?}"),
            Self::Unexpected => f.write_str("a response of the wrong kind"),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Protocol(e) => Some(e),
            _ => None,
        }
    }
}

impl From<io::Error> for ClientError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

impl From<Error> for ClientError {
    fn from(e: Error) -> Self {
        Self::Protocol(e)
    }
}

/// What a step of an exchange decided.
enum Step<R> {
    /// The answer.
    Done(R),
    /// Send `request[..n]` and keep going.
    Send(usize),
}

/// The bytes a [`Client`] keeps between calls, apart from the session.
struct Buffers {
    /// Where requests are built.
    request: Vec<u8>,
    /// Where responses are decrypted and GBT blocks gathered.
    response: Vec<u8>,
    /// One APDU as the transport delivered it.
    frame: Vec<u8>,
}

/// What one method of an [`action_list`](Client::action_list) did.
#[derive(Debug, Clone, PartialEq)]
pub struct ActionOutcome {
    /// Whether it ran.
    pub result: ActionResult,
    /// What it returned, if anything, or why the meter will not say.
    pub value: Option<Result<DataBuf, DataAccessResult>>,
}

/// What a [`Client`] calls with everything the meter sends unasked.
type OnNotification = std::boxed::Box<dyn FnMut(Notification<'_>) + Send>;

/// How many late replies in a row a call reads past before it gives up.
const MAX_STALE: usize = 64;

/// A blocking DLMS client over a [`Transport`].
///
/// A reply that comes after its call has timed out is recognised by its invoke id and
/// skipped, so the client stays usable after a timeout. The short-name services have no
/// invoke id: there a failed exchange ends the association, and the next call returns
/// [`ClientError::NotAssociated`].
///
/// `N` is the session's request buffer: the largest request it builds before block
/// transfer takes over. Single-value reads accept at most 64 KiB of encoded A-XDR data
/// by default. Set the limit with [`Client::with_response_capacity`] or supply a smaller
/// output slice to [`Client::get_into`]. Transport framing and protection use separate
/// workspace.
///
/// Call [`Client::release`] to release the association before dropping the client.
pub struct Client<T, P, const N: usize = 1024> {
    session: ClientSession<P, N>,
    transport: T,
    bufs: Buffers,
    value_limit: usize,
    on_notification: Option<OnNotification>,
}

impl<T, P: CryptoProvider, const N: usize> core::fmt::Debug for Client<T, P, N> {
    /// The session's state and counters only: never the provider, whose keys these are,
    /// and never a buffer, which may hold a decrypted response.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Client")
            .field("state", &self.session.state())
            .field("invocation_counter", &self.session.invocation_counter())
            .field("negotiated", &self.session.negotiated())
            .finish_non_exhaustive()
    }
}

/// Default limit in encoded result bytes.
const DEFAULT_RESPONSE_CAPACITY: usize = 64 * 1024;

/// An attribute descriptor in a list, with its selective-access flag. A method descriptor
/// is one byte shorter.
const LISTED_ATTRIBUTE: usize = 10;

/// What the GBT block header costs around its data, worst case.
const GBT_HEADER_MAX: usize = 1 + 1 + 2 + 2 + 3;

impl<T: Transport, P: CryptoProvider, const N: usize> Client<T, P, N> {
    /// Associate over `transport`, running every pass the mechanism needs.
    ///
    /// Returns only once the association is **established** — for high-level security,
    /// after the meter has proven it holds the key, not merely after it accepted ours.
    ///
    /// # Errors
    /// [`ClientError::Rejected`] or [`ClientError::Exception`] when the meter refuses;
    /// [`ClientError::Protocol`] when its proof does not verify; [`ClientError::Io`]. The
    /// link is closed on every one of them.
    pub fn connect(transport: T, config: ClientConfig, provider: P) -> Result<Self, ClientError> {
        // Zero announces no limit; the wrapper's length field still sets one.
        let largest = if config.max_pdu_size == 0 { u16::MAX } else { config.max_pdu_size.max(256) };
        let frame_len = usize::from(largest).saturating_add(64);
        let mut client = Self {
            session: ClientSession::new(config, provider)?,
            transport,
            value_limit: DEFAULT_RESPONSE_CAPACITY,
            on_notification: None,
            bufs: Buffers {
                request: vec![0; N.saturating_add(64)],
                response: vec![0; frame_len],
                frame: vec![0; frame_len],
            },
        };
        if let Err(e) = client.associate() {
            // The reason is worth more than whatever closing the link may add to it.
            let _ = client.transport.close();
            return Err(e);
        }
        Ok(client)
    }

    /// Call `handler` with everything the meter sends unasked. It runs inside whichever
    /// call is reading at the time. Without a handler, notifications are skipped.
    ///
    /// In a ciphered association only notifications that verify are passed on.
    pub fn on_notification(&mut self, handler: impl FnMut(Notification<'_>) + Send + 'static) {
        self.on_notification = Some(std::boxed::Box::new(handler));
    }

    /// Set the maximum encoded value size for a GET, including its A-XDR type tag.
    /// The default is 64 KiB. The limit also bounds the encoded result list for a
    /// list GET and the encoded return value of an ACTION. A smaller caller buffer
    /// further limits a [`get_into`](Self::get_into) call.
    ///
    /// The configured receive PDU determines the frame size independently of this limit.
    /// GBT may stage up to the effective limit plus one receive frame for the
    /// protected APDU envelope. Set transport timeouts and wire budgets separately.
    #[must_use]
    pub fn with_response_capacity(mut self, bytes: usize) -> Self {
        self.value_limit = bytes;
        let ceiling = bytes.saturating_add(self.bufs.frame.len());
        if self.bufs.response.len() > ceiling {
            self.bufs.response.truncate(ceiling);
            self.bufs.response.shrink_to_fit();
        }
        self
    }

    fn associate(&mut self) -> Result<(), ClientError> {
        let n = self.session.associate_request(&mut self.bufs.request)?;
        let m = self.handshake(n)?;
        let mut step = self.session.handle_associate_response(self.bufs.frame.get(..m).unwrap_or(&[]))?;
        if step == AssociationStep::HlsReplyRequired {
            let n = self.session.hls_reply_request(&mut self.bufs.request)?;
            let m = self.handshake(n)?;
            step = self.session.handle_hls_reply_response(self.bufs.frame.get(..m).unwrap_or(&[]))?;
        }
        match step {
            AssociationStep::Established => Ok(()),
            AssociationStep::Rejected { result, diagnostic } => {
                Err(ClientError::Rejected { result, diagnostic })
            }
            AssociationStep::Exception(e) => Err(ClientError::Exception(e)),
            // A second "reply required" is a meter that will not finish the handshake.
            AssociationStep::HlsReplyRequired => Err(ClientError::Unexpected),
        }
    }

    /// Send `request[..n]` and receive the answer, past anything the meter pushes
    /// meanwhile: before the association stands, nothing says who sent it.
    fn handshake(&mut self, n: usize) -> Result<usize, ClientError> {
        self.transport.send(self.bufs.request.get(..n).unwrap_or(&[]))?;
        for _ in 0..MAX_STALE {
            let m = self.transport.recv(&mut self.bufs.frame)?;
            let tag = self.bufs.frame.first().copied().and_then(ApduTag::from_u8);
            if !tag.is_some_and(is_push) {
                return Ok(m);
            }
        }
        Err(ClientError::Unexpected)
    }

    /// Read an attribute.
    ///
    /// # Errors
    /// [`ClientError::Refused`] with the meter's reason, [`ClientError::ResponseTooLarge`]
    /// with the effective limit and recovery status, or a transport or protocol error.
    pub fn get(&mut self, attribute: AttributeDescriptor) -> Result<DataBuf, ClientError> {
        self.get_owned(attribute, None)
    }

    /// Read part of an attribute — a range of a profile, by entry or by date.
    ///
    /// # Errors
    /// As [`Client::get`].
    pub fn get_selected(
        &mut self,
        attribute: AttributeDescriptor,
        access: SelectiveAccess<'_>,
    ) -> Result<DataBuf, ClientError> {
        self.get_owned(attribute, Some(access))
    }

    /// Read one attribute, optionally selected, into caller-owned storage.
    ///
    /// The result borrows only `out`; the client can issue another request while the
    /// value is in use. The slice must fit the entire encoded value including its tag.
    /// On error its contents are unspecified.
    ///
    /// # Errors
    /// [`ClientError::ResponseTooLarge`] reports the effective limit. A completed,
    /// verified response leaves the association usable. If `reconnect_required` is
    /// true, the session is closed locally. [`ClientError::Refused`] preserves the
    /// meter's access result.
    pub fn get_into<'a>(
        &mut self,
        attribute: AttributeDescriptor,
        access: Option<SelectiveAccess<'_>>,
        out: &'a mut [u8],
    ) -> Result<Data<'a>, ClientError> {
        let limit = self.value_limit.min(out.len());
        let mut blocks = Blocks::new(SliceWriter::new(out), limit);
        self.read_value(
            attribute,
            access,
            &mut blocks,
            |writer, _, encoded| Ok(writer.write_bytes(encoded)?),
            |_| Ok(()),
        )?;
        Ok(Data::from_bytes(blocks.bytes.finish())?)
    }

    fn get_owned(
        &mut self,
        attribute: AttributeDescriptor,
        access: Option<SelectiveAccess<'_>>,
    ) -> Result<DataBuf, ClientError> {
        let mut blocks = Blocks::new(Vec::new(), self.value_limit);
        self.read_value(
            attribute,
            access,
            &mut blocks,
            |_, value, _| Ok(DataBuf::from_data(&value)?),
            |bytes| Ok(DataBuf::parse(bytes)?),
        )
    }

    /// Read several attributes, one result each, in as few round trips as the meter allows.
    ///
    /// A list too long for the meter's APDU size is split, and a meter that does not offer
    /// multiple references is asked for one attribute at a time. A refused attribute does
    /// not fail the call: its slot holds the reason.
    ///
    /// # Errors
    /// When a whole request fails.
    pub fn get_list(
        &mut self,
        attributes: &[AttributeDescriptor],
    ) -> Result<Vec<Result<DataBuf, DataAccessResult>>, ClientError> {
        self.require(Conformance::GET)?;
        let mut out = Vec::with_capacity(attributes.len());
        if self.offers(Conformance::MULTIPLE_REFERENCES) {
            for chunk in attributes.chunks((self.list_room() / LISTED_ATTRIBUTE).max(1)) {
                self.get_batch(chunk, &mut out)?;
            }
        } else {
            for attribute in attributes {
                out.push(refusable(self.get(*attribute))?);
            }
        }
        Ok(out)
    }

    fn get_batch(
        &mut self,
        attributes: &[AttributeDescriptor],
        out: &mut Vec<Result<DataBuf, DataAccessResult>>,
    ) -> Result<(), ClientError> {
        let items: Vec<_> = attributes
            .iter()
            .map(|d| AttributeDescriptorWithSelection { descriptor: *d, access: None })
            .collect();
        let n = self.session.get_request_with_list(&items, &mut self.bufs.request)?;
        let limit = self.value_limit;
        let mut blocks = Blocks::new(Vec::new(), limit);
        self.run(n, limit, |session, response, request, plain| {
            let results = match response {
                Response::DataList(results) if blocks.last == 0 => {
                    // The GET tag, choice and invoke id precede the encoded list.
                    blocks.check_size(plain.len().saturating_sub(3), true)?;
                    results
                }
                Response::Block { last, number, data } => {
                    blocks.push(number, last, data)?;
                    if !last {
                        return Ok(Step::Send(session.get_next_block_request(number, request)?));
                    }
                    List::<GetDataResult<'_>>::from_bytes(&blocks.bytes)?
                }
                Response::DataError(e) => return Err(ClientError::Refused(e)),
                _ => return Err(ClientError::Unexpected),
            };
            if results.len() != attributes.len() {
                return Err(ClientError::Unexpected);
            }
            for result in results.iter() {
                out.push(match result?.value() {
                    Ok(d) => Ok(DataBuf::from_data(&d)?),
                    Err(e) => Err(e),
                });
            }
            Ok(Step::Done(()))
        })
    }

    /// Read the value of a register with its scaler and unit: a register (class 3), an
    /// extended register (class 4), or the current average of a demand register (class 5).
    ///
    /// One round trip where the meter offers multiple references, two otherwise.
    ///
    /// # Errors
    /// [`ClientError::Refused`] when the meter refuses either attribute;
    /// [`ClientError::Unexpected`] when the value is not an integer or the unit not a
    /// scaler and unit; [`ErrorKind::Unsupported`] for any other class.
    pub fn read_register(&mut self, class_id: u16, logical_name: Obis) -> Result<ScaledValue, ClientError> {
        let scaler_unit = match class_id {
            3 | 4 => 3,
            // A demand register has two values, current and last average, before the unit.
            5 => 4,
            _ => return Err(ClientError::Protocol(Error::new(ErrorKind::Unsupported, 0))),
        };
        let attributes =
            [2, scaler_unit].map(|attribute| AttributeDescriptor::new(class_id, logical_name, attribute));
        let mut results = self.get_list(&attributes)?.into_iter();
        let mut next = || results.next().ok_or(ClientError::Unexpected)?.map_err(ClientError::Refused);
        let (value, scaler_unit) = (next()?, next()?);
        let [scaler, unit] = scaler_unit.as_structure().unwrap_or(&[]) else {
            return Err(ClientError::Unexpected);
        };
        let scaler = scaler.as_i64().and_then(|s| i8::try_from(s).ok());
        let unit = unit.as_i64().and_then(|u| u8::try_from(u).ok());
        match (value.as_i64(), scaler, unit) {
            (Some(v), Some(s), Some(u)) => Ok(ScaledValue::new(v, s, Unit(u))),
            _ => Err(ClientError::Unexpected),
        }
    }

    /// Read a profile (class 7): what its columns are, how it captures and sorts, and the rows
    /// in `range` with the time and one absolute value per column.
    ///
    /// ```no_run
    /// # use dlms_cosem_kit::axdr::DateTime;
    /// # use dlms_cosem_kit::client::{Client, ClientError, ProfileRange, Transport};
    /// # use dlms_cosem_kit::obis::Obis;
    /// # use dlms_cosem_kit::security::CryptoProvider;
    /// # fn f(meter: &mut Client<impl Transport, impl CryptoProvider>, from: DateTime, to: DateTime)
    /// # -> Result<(), ClientError> {
    /// let load = meter.read_profile(Obis::new(1, 0, 99, 1, 0, 255), ProfileRange::Between(from, to))?;
    /// let import = load.column(Obis::new(1, 0, 1, 8, 0, 255), 2);
    /// for row in &load.rows {
    ///     println!("{:?} {:?}", row.time, import.and_then(|c| row.values.get(c)));
    /// }
    /// # Ok(())
    /// # }
    /// ```
    ///
    /// # Errors
    /// [`ClientError::Refused`] when the meter refuses the columns or the buffer;
    /// [`ClientError::NotOffered`] when it does not offer selective access and `range` is
    /// not [`ProfileRange::All`]; [`ClientError::ResponseTooLarge`] when the rows exceed
    /// the limit set with [`Client::with_response_capacity`].
    pub fn read_profile(&mut self, logical_name: Obis, range: ProfileRange) -> Result<Profile, ClientError> {
        let attribute = |id| AttributeDescriptor::new(7, logical_name, id);
        let mut results = self.get_list(&[3, 4, 5, 6].map(attribute))?.into_iter();
        let mut next = || results.next().ok_or(ClientError::Unexpected);
        let columns = next()?.map_err(ClientError::Refused)?;
        let columns =
            CaptureObject::list(&Data::from_bytes(&encode(&columns)?)?)?.collect::<Result<_, _>>()?;
        // The rest only serves to work out a time that a row leaves out.
        let period = next()?.ok().and_then(|p| u32::try_from(p.as_u64()?).ok()).filter(|p| *p > 0);
        let method = next()?.ok().and_then(|m| m.as_u64());
        let by_clock = match next()? {
            Ok(object) => CaptureObject::from_data(&Data::from_bytes(&encode(&object)?)?)
                .is_ok_and(|o| o.is_clock_time()),
            Err(_) => false,
        };
        let order = RowOrder::new(method, by_clock);

        let mut selector = [0u8; 96];
        let access = match range {
            ProfileRange::All => None,
            ProfileRange::Between(from, to) => {
                Some(RangeDescriptor::by_clock(from, to).to_selective_access(&mut selector)?)
            }
            ProfileRange::Entries(from, to) => {
                Some(EntryDescriptor::entries(from, to).to_selective_access(&mut selector)?)
            }
        };
        let mut blocks = Blocks::new(Vec::new(), self.value_limit);
        self.read_value(
            attribute(2),
            access,
            &mut blocks,
            |bytes, _, encoded| Ok(bytes.write_bytes(encoded)?),
            |_| Ok(()),
        )?;
        Ok(Profile::decode(columns, period, order, &blocks.bytes)?)
    }

    /// Write an attribute. A value too large for one APDU is sent in blocks.
    ///
    /// # Errors
    /// [`ClientError::Refused`] with the meter's reason; any transport or protocol error.
    pub fn set(&mut self, attribute: AttributeDescriptor, value: &Data<'_>) -> Result<(), ClientError> {
        self.write_value(attribute, None, value)
    }

    /// Write the part of an attribute that `access` selects.
    ///
    /// # Errors
    /// As [`Client::set`].
    pub fn set_selected(
        &mut self,
        attribute: AttributeDescriptor,
        access: SelectiveAccess<'_>,
        value: &Data<'_>,
    ) -> Result<(), ClientError> {
        self.require(Conformance::SELECTIVE_ACCESS)?;
        self.write_value(attribute, Some(access), value)
    }

    fn write_value(
        &mut self,
        attribute: AttributeDescriptor,
        access: Option<SelectiveAccess<'_>>,
        value: &Data<'_>,
    ) -> Result<(), ClientError> {
        self.require(Conformance::SET)?;
        let whole = self.session.set_request(attribute, access, *value, &mut self.bufs.request);
        let n = match whole {
            Ok(n) if self.carries(n) => n,
            // Too large for one APDU and no GBT: the service's own block form, if agreed.
            Ok(_) | Err(Error { kind: ErrorKind::BufferTooSmall { .. }, .. }) => {
                self.require(Conformance::BLOCK_TRANSFER_WITH_SET_OR_WRITE)?;
                let encoded = encode(value)?;
                let mut sender = self.session.set_transfer(attribute, access, &encoded)?;
                let n = self.session.next_block_request(&mut sender, &mut self.bufs.request)?;
                return self.run(n, self.value_limit, |session, response, request, _| match response {
                    Response::BlockAccepted { .. } if !sender.is_done() => {
                        Ok(Step::Send(session.next_block_request(&mut sender, request)?))
                    }
                    Response::Ok => Ok(Step::Done(())),
                    Response::DataError(e) => Err(ClientError::Refused(e)),
                    _ => Err(ClientError::Unexpected),
                });
            }
            Err(e) => return Err(e.into()),
        };
        self.run(n, self.value_limit, |_, response, _, _| match response {
            Response::Ok => Ok(Step::Done(())),
            Response::DataError(e) => Err(ClientError::Refused(e)),
            _ => Err(ClientError::Unexpected),
        })
    }

    /// Write several attributes, one result each, in as few round trips as the meter
    /// allows. Lists are split as [`Client::get_list`] splits them.
    ///
    /// # Errors
    /// When a whole request fails. Attributes before it may have been written.
    pub fn set_list(
        &mut self,
        items: &[(AttributeDescriptor, Data<'_>)],
    ) -> Result<Vec<Result<(), DataAccessResult>>, ClientError> {
        self.require(Conformance::SET)?;
        let mut out = Vec::with_capacity(items.len());
        let mut rest = items;
        while !rest.is_empty() {
            let sizes = rest.iter().map(|(_, v)| v.encoded_len().saturating_add(LISTED_ATTRIBUTE));
            let (chunk, after) = rest.split_at_checked(self.batch(sizes)).unwrap_or((rest, &[]));
            rest = after;
            if let [(attribute, value)] = chunk {
                out.push(refusable(self.set(*attribute, value))?);
                continue;
            }
            let attributes: Vec<_> = chunk
                .iter()
                .map(|(d, _)| AttributeDescriptorWithSelection { descriptor: *d, access: None })
                .collect();
            let values: Vec<_> = chunk.iter().map(|(_, v)| *v).collect();
            let n = self.session.set_request_with_list(&attributes, &values, &mut self.bufs.request)?;
            self.run(n, self.value_limit, |_, response, _, _| match response {
                Response::ResultList(results) if results.len() == chunk.len() => {
                    for result in results.iter() {
                        out.push(result?.ok());
                    }
                    Ok(Step::Done(()))
                }
                Response::DataError(e) => Err(ClientError::Refused(e)),
                _ => Err(ClientError::Unexpected),
            })?;
        }
        Ok(out)
    }

    /// Invoke a method, returning what it returned. A parameter too large for one APDU is
    /// sent in blocks, and so is a return value too large for one.
    ///
    /// # Errors
    /// [`ClientError::ActionFailed`] with the method's result;
    /// [`ClientError::NoReturnValue`] when it ran and the meter refused the return value;
    /// any transport or protocol error.
    pub fn action(
        &mut self,
        method: MethodDescriptor,
        parameter: Option<&Data<'_>>,
    ) -> Result<Option<DataBuf>, ClientError> {
        self.require(Conformance::ACTION)?;
        let whole = self.session.action_request(method, parameter.copied(), &mut self.bufs.request);
        let mut blocks = Blocks::new(Vec::new(), self.value_limit);
        let n = match whole {
            Ok(n) if self.carries(n) => n,
            Ok(_) | Err(Error { kind: ErrorKind::BufferTooSmall { .. }, .. }) => {
                self.require(Conformance::BLOCK_TRANSFER_WITH_ACTION)?;
                let encoded = encode(parameter.ok_or(ClientError::Unexpected)?)?;
                let mut sender = self.session.action_transfer(method, &encoded)?;
                let n = self.session.next_block_request(&mut sender, &mut self.bufs.request)?;
                return self.run(n, self.value_limit, |session, response, request, plain| match response {
                    Response::BlockAccepted { .. } if !sender.is_done() => {
                        Ok(Step::Send(session.next_block_request(&mut sender, request)?))
                    }
                    other => action_outcome(session, other, request, &mut blocks, plain),
                });
            }
            Err(e) => return Err(e.into()),
        };
        self.run(n, self.value_limit, |session, response, request, plain| {
            action_outcome(session, response, request, &mut blocks, plain)
        })
    }

    /// Invoke several methods in order, one outcome each, in as few round trips as the
    /// meter allows. Lists are split as [`Client::get_list`] splits them.
    ///
    /// # Errors
    /// When a whole request fails. Methods before it may have run.
    pub fn action_list(
        &mut self,
        items: &[(MethodDescriptor, Option<Data<'_>>)],
    ) -> Result<Vec<ActionOutcome>, ClientError> {
        self.require(Conformance::ACTION)?;
        let mut out = Vec::with_capacity(items.len());
        let mut rest = items;
        while !rest.is_empty() {
            let sizes =
                rest.iter().map(|(_, p)| p.map_or(1, |p| p.encoded_len()).saturating_add(LISTED_ATTRIBUTE));
            let (chunk, after) = rest.split_at_checked(self.batch(sizes)).unwrap_or((rest, &[]));
            rest = after;
            if let [(method, parameter)] = chunk {
                out.push(match self.action(*method, parameter.as_ref()) {
                    Ok(value) => ActionOutcome { result: ActionResult::Success, value: value.map(Ok) },
                    Err(ClientError::NoReturnValue(e)) => {
                        ActionOutcome { result: ActionResult::Success, value: Some(Err(e)) }
                    }
                    Err(ClientError::ActionFailed(result)) => ActionOutcome { result, value: None },
                    Err(e) => return Err(e),
                });
                continue;
            }
            self.action_batch(chunk, &mut out)?;
        }
        Ok(out)
    }

    fn action_batch(
        &mut self,
        items: &[(MethodDescriptor, Option<Data<'_>>)],
        out: &mut Vec<ActionOutcome>,
    ) -> Result<(), ClientError> {
        let methods: Vec<_> = items.iter().map(|(m, _)| *m).collect();
        let parameters: Vec<_> = items.iter().map(|(_, p)| *p).collect();
        let n = self.session.action_request_with_list(&methods, &parameters, &mut self.bufs.request)?;
        let limit = self.value_limit;
        let mut blocks = Blocks::new(Vec::new(), limit);
        self.run(n, limit, |session, response, request, plain| {
            let results = match response {
                Response::ActionResults(results) if blocks.last == 0 => {
                    blocks.check_size(plain.len().saturating_sub(3), true)?;
                    results
                }
                Response::Block { last, number, data } => {
                    blocks.push(number, last, data)?;
                    if !last {
                        return Ok(Step::Send(session.action_next_block_request(number, request)?));
                    }
                    List::<ActionResponseWithOptionalData<'_>>::from_bytes(&blocks.bytes)?
                }
                Response::ActionResult { result, .. } if !result.is_success() => {
                    return Err(ClientError::ActionFailed(result));
                }
                _ => return Err(ClientError::Unexpected),
            };
            if results.len() != items.len() {
                return Err(ClientError::Unexpected);
            }
            for outcome in results.iter() {
                let outcome = outcome?;
                let value = match outcome.return_parameters.map(GetDataResult::value) {
                    None => None,
                    Some(Ok(d)) => Some(Ok(DataBuf::from_data(&d)?)),
                    Some(Err(e)) => Some(Err(e)),
                };
                out.push(ActionOutcome { result: outcome.result, value });
            }
            Ok(Step::Done(()))
        })
    }

    /// Read, write and invoke in one exchange, one outcome and value per item.
    ///
    /// The value is `null-data` for a write, and wherever there is none.
    ///
    /// # Errors
    /// [`ClientError::NotOffered`] when the meter has no ACCESS service, which is common;
    /// any transport or protocol error.
    pub fn access(
        &mut self,
        items: &[AccessItem<'_>],
    ) -> Result<Vec<(AccessResponseSpecification, DataBuf)>, ClientError> {
        self.require(Conformance::ACCESS)?;
        let n = self.session.access_request(items, &mut self.bufs.request)?;
        self.run(n, self.value_limit, |_, response, _, _| match response {
            Response::Access { data, results }
                if data.len() == items.len() && results.len() == items.len() =>
            {
                let mut out = Vec::with_capacity(items.len());
                for (result, value) in results.iter().zip(data.iter()) {
                    out.push((result?, DataBuf::from_data(&value?)?));
                }
                Ok(Step::Done(out))
            }
            _ => Err(ClientError::Unexpected),
        })
    }

    /// Read attributes by short name, one result each.
    ///
    /// # Errors
    /// When a whole request fails. A failed exchange ends the association: these services
    /// carry no invoke id, so a late reply could not be told from the next one.
    #[cfg(feature = "sn")]
    pub fn read(
        &mut self,
        items: &[VariableAccess<'_>],
    ) -> Result<Vec<Result<DataBuf, DataAccessResult>>, ClientError> {
        self.require(Conformance::READ)?;
        let mut out = Vec::with_capacity(items.len());
        if items.len() > 1 && self.offers(Conformance::MULTIPLE_REFERENCES) {
            let n = self.session.read_request(items, &mut self.bufs.request)?;
            let whole = self.run(n, self.value_limit, |_, response, _, _| {
                let Response::ReadResults(results) = response else {
                    return Err(ClientError::Unexpected);
                };
                if results.len() != items.len() {
                    // The first block of an answer too long for one APDU.
                    return if results.len() == 1 {
                        Ok(Step::Done(false))
                    } else {
                        Err(ClientError::Unexpected)
                    };
                }
                for result in results.iter() {
                    out.push(match result? {
                        ReadResult::Data(d) => Ok(DataBuf::from_data(&d)?),
                        ReadResult::Error(e) => Err(e),
                        _ => return Err(ClientError::Unexpected),
                    });
                }
                Ok(Step::Done(true))
            })?;
            if whole {
                return Ok(out);
            }
        }
        for item in items {
            out.push(self.read_one(*item)?);
        }
        Ok(out)
    }

    #[cfg(feature = "sn")]
    fn read_one(
        &mut self,
        item: VariableAccess<'_>,
    ) -> Result<Result<DataBuf, DataAccessResult>, ClientError> {
        let n = self.session.read_request(&[item], &mut self.bufs.request)?;
        let mut blocks = Blocks::new(Vec::new(), self.value_limit);
        self.run(n, self.value_limit, |session, response, request, _| {
            let Response::ReadResults(results) = response else {
                return Err(ClientError::Unexpected);
            };
            let mut results = results.iter();
            let (Some(result), None) = (results.next(), results.next()) else {
                return Err(ClientError::Unexpected);
            };
            match result? {
                ReadResult::Data(d) if blocks.last == 0 => Ok(Step::Done(Ok(DataBuf::from_data(&d)?))),
                ReadResult::Error(e) => Ok(Step::Done(Err(e))),
                ReadResult::Block { last_block, block_number, raw_data } => {
                    blocks.push(u32::from(block_number), last_block, raw_data)?;
                    if last_block {
                        Ok(Step::Done(Ok(DataBuf::parse(&blocks.bytes)?)))
                    } else {
                        Ok(Step::Send(session.read_next_block_request(block_number, request)?))
                    }
                }
                _ => Err(ClientError::Unexpected),
            }
        })
    }

    /// Write attributes by short name, or invoke methods, one result each.
    ///
    /// # Errors
    /// As [`Client::read`]; [`ClientError::RequestTooLarge`] when the request does not fit
    /// one APDU.
    #[cfg(feature = "sn")]
    pub fn write(
        &mut self,
        items: &[(VariableAccess<'_>, Data<'_>)],
    ) -> Result<Vec<Result<(), DataAccessResult>>, ClientError> {
        self.require(Conformance::WRITE)?;
        let batch = if self.offers(Conformance::MULTIPLE_REFERENCES) { items.len().max(1) } else { 1 };
        let mut out = Vec::with_capacity(items.len());
        for chunk in items.chunks(batch) {
            let names: Vec<_> = chunk.iter().map(|(n, _)| *n).collect();
            let values: Vec<_> = chunk.iter().map(|(_, v)| *v).collect();
            let n = self.session.write_request(&names, &values, &mut self.bufs.request)?;
            self.run(n, self.value_limit, |_, response, _, _| match response {
                Response::WriteResults(results) if results.len() == chunk.len() => {
                    for result in results.iter() {
                        out.push(match result? {
                            WriteResult::Success => Ok(()),
                            WriteResult::Error(e) => Err(e),
                            WriteResult::BlockNumber(_) => return Err(ClientError::Unexpected),
                        });
                    }
                    Ok(Step::Done(()))
                }
                _ => Err(ClientError::Unexpected),
            })?;
        }
        Ok(out)
    }

    /// How many entries of these sizes go into the next request: at least one.
    fn batch(&self, sizes: impl Iterator<Item = usize>) -> usize {
        if !self.offers(Conformance::MULTIPLE_REFERENCES) {
            return 1;
        }
        let room = self.list_room();
        let mut used = 0usize;
        sizes
            .take(MAX_ACCESS_ITEMS)
            .take_while(|size| {
                used = used.saturating_add(*size);
                used <= room
            })
            .count()
            .max(1)
    }

    /// Release the association, close the link and hand the transport back — only once
    /// the meter has confirmed the release.
    ///
    /// Success means a release response arrived and released: commit what the
    /// association read on it. The link is closed on every path.
    ///
    /// # Errors
    /// [`ClientError::ReleaseRefused`] with the meter's reason;
    /// [`ClientError::NotAssociated`] after a transfer that ended the association (use
    /// [`Client::disconnect`]); [`ClientError::Io`] when the link fails or the meter
    /// closes it before answering; [`ClientError::Exception`] or a protocol error.
    pub fn release(mut self) -> Result<T, ClientError> {
        let released = self.confirm_release();
        let closed = self.transport.close();
        released?;
        closed?;
        Ok(self.transport)
    }

    /// Close the link without releasing the association, handing the transport back.
    ///
    /// For a session that has already ended, or a meter that ends associations by
    /// dropping the link.
    ///
    /// ```no_run
    /// # use dlms_cosem_kit::client::{Client, ClientError, Transport};
    /// # use dlms_cosem_kit::security::CryptoProvider;
    /// # use dlms_cosem_kit::xdlms::AttributeDescriptor;
    /// fn read_once<T: Transport, P: CryptoProvider>(
    ///     mut meter: Client<T, P>,
    ///     profile: AttributeDescriptor,
    /// ) -> Result<T, ClientError> {
    ///     match meter.get(profile) {
    ///         // The transfer was abandoned and the association is gone: nothing to release.
    ///         Err(ClientError::ResponseTooLarge { reconnect_required: true, .. }) => meter.disconnect(),
    ///         Err(e) => Err(e),
    ///         Ok(_rows) => meter.release(), // commit `_rows` once this succeeds
    ///     }
    /// }
    /// ```
    ///
    /// # Errors
    /// When closing the link fails.
    pub fn disconnect(mut self) -> Result<T, ClientError> {
        self.transport.close()?;
        Ok(self.transport)
    }

    fn confirm_release(&mut self) -> Result<(), ClientError> {
        self.ensure_associated()?;
        let n = self.session.release_request(&mut self.bufs.request)?;
        self.run(n, self.value_limit, |_, response, _, _| match response {
            Response::Released { reason: None | Some(ReleaseResponseReason::Normal) } => Ok(Step::Done(())),
            Response::Released { reason: Some(reason) } => Err(ClientError::ReleaseRefused(reason)),
            _ => Err(ClientError::Unexpected),
        })
    }

    fn ensure_associated(&self) -> Result<(), ClientError> {
        if self.session.state() == super::SessionState::Closed {
            return Err(ClientError::NotAssociated);
        }
        Ok(())
    }

    fn offers(&self, service: Conformance) -> bool {
        self.negotiated().is_some_and(|n| n.negotiated_conformance.contains(service))
    }

    /// Fail before anything is sent when the association cannot carry `service`.
    fn require(&self, service: Conformance) -> Result<(), ClientError> {
        self.ensure_associated()?;
        let agreed = self.negotiated().map_or(Conformance::empty(), |n| n.negotiated_conformance);
        let missing = service.difference(agreed);
        if missing.is_empty() { Ok(()) } else { Err(ClientError::NotOffered(missing)) }
    }

    /// The invocation counter last sent under. **Persist it**, and build the next provider
    /// with it: a lower value repeats nonces, which gives the authentication subkey away.
    #[must_use]
    pub fn invocation_counter(&self) -> u32 {
        self.session.invocation_counter()
    }

    /// What the meter agreed to.
    #[must_use]
    pub const fn negotiated(&self) -> Option<&InitiateResponse> {
        self.session.negotiated()
    }

    /// The session underneath, for anything this layer does not wrap.
    #[must_use]
    pub const fn session(&self) -> &ClientSession<P, N> {
        &self.session
    }

    /// The transport underneath.
    pub const fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    fn max_request_len(&self) -> Option<usize> {
        self.negotiated().and_then(InitiateResponse::max_request_len)
    }

    /// True when a request of `n` bytes can go out: whole, or as general block transfer.
    fn carries(&self, n: usize) -> bool {
        self.max_request_len().is_none_or(|limit| n <= limit)
            || self.offers(Conformance::GENERAL_BLOCK_TRANSFER)
    }

    /// How many bytes of list entries fit one request.
    fn list_room(&self) -> usize {
        // APDU tag, request choice, invoke id and two list counts; then the protection.
        const OVERHEAD: usize = 3 + 3 + 3 + 32;
        let limit =
            if self.offers(Conformance::GENERAL_BLOCK_TRANSFER) { None } else { self.max_request_len() };
        limit.map_or(N, |l| l.min(N)).saturating_sub(OVERHEAD)
    }

    /// A value-returning read: whole, in service-level blocks, or over GBT.
    fn read_value<W: Writer, R>(
        &mut self,
        attribute: AttributeDescriptor,
        access: Option<SelectiveAccess<'_>>,
        blocks: &mut Blocks<W>,
        whole: impl Fn(&mut W, Data<'_>, &[u8]) -> Result<R, ClientError>,
        reassembled: impl Fn(&W) -> Result<R, ClientError>,
    ) -> Result<R, ClientError> {
        let selection = if access.is_some() { Conformance::SELECTIVE_ACCESS } else { Conformance::empty() };
        self.require(Conformance::GET | selection)?;
        let n = self.session.get_request(attribute, access, &mut self.bufs.request)?;
        self.run(n, blocks.limit, |session, response, request, plain| match response {
            Response::Data(value) if blocks.last == 0 => {
                // The validated GetResponseNormal consists of tag, choice, invoke id,
                // success choice, then the original encoded Data through the end.
                let encoded = plain.get(4..).ok_or(ClientError::Unexpected)?;
                blocks.check_size(encoded.len(), true)?;
                Ok(Step::Done(whole(&mut blocks.bytes, value, encoded)?))
            }
            Response::DataError(e) => Err(ClientError::Refused(e)),
            Response::Block { last, number, data } => {
                blocks.push(number, last, data)?;
                if last {
                    Ok(Step::Done(reassembled(&blocks.bytes)?))
                } else {
                    Ok(Step::Send(session.get_next_block_request(number, request)?))
                }
            }
            _ => Err(ClientError::Unexpected),
        })
    }

    /// Send `request[..n]`, then feed every APDU that comes back to the session until
    /// `step` has its answer.
    ///
    /// GBT on the way in is invisible to `step`: blocks are gathered and acknowledged
    /// here, and `step` sees the reassembled response. Exceptions end the call.
    fn run<R>(
        &mut self,
        n: usize,
        limit: usize,
        mut step: impl FnMut(
            &mut ClientSession<P, N>,
            Response<'_>,
            &mut [u8],
            &[u8],
        ) -> Result<Step<R>, ClientError>,
    ) -> Result<R, ClientError> {
        let limit_out = self.max_request_len();
        let gbt = self.offers(Conformance::GENERAL_BLOCK_TRANSFER);
        let Self { session, transport, bufs, on_notification, .. } = self;
        let mut pending = Some(n);
        let mut stale = 0usize;
        loop {
            if let Some(n) = pending.take() {
                let request = bufs.request.get(..n).unwrap_or(&[]);
                match limit_out {
                    Some(limit) if n > limit && gbt => {
                        send_as_gbt(session, transport, on_notification, request, limit, &mut bufs.frame)?;
                    }
                    Some(limit) if n > limit => return Err(ClientError::RequestTooLarge { limit }),
                    _ => transport.send(request)?,
                }
            }
            let m = match transport.recv(&mut bufs.frame) {
                Ok(m) => m,
                Err(e) => {
                    if !session.numbers_requests() {
                        session.abandon();
                    }
                    return Err(e.into());
                }
            };
            let frame = bufs.frame.get(..m).ok_or(ClientError::Unexpected)?;
            let is_gbt = frame.first() == Some(&ApduTag::GeneralBlockTransfer.as_u8());
            // A protected GBT response must be staged until authentication completes.
            // Reserve only as blocks arrive and allow one frame for envelope overhead.
            let ceiling = limit.saturating_add(bufs.frame.len());
            if is_gbt {
                let wanted = session.received_gbt_bytes().saturating_add(m).min(ceiling);
                if wanted > bufs.response.len() {
                    let size = wanted.max(bufs.response.len().saturating_mul(2).min(ceiling));
                    bufs.response.reserve_exact(size.saturating_sub(bufs.response.len()));
                    bufs.response.resize(size, 0);
                }
            }
            let workspace_len = bufs.response.len().min(ceiling);
            let workspace = bufs.response.get_mut(..workspace_len).ok_or(ClientError::Unexpected)?;
            let (response, plain) = match session.handle_response_bytes(frame, workspace) {
                Err(Error { kind: ErrorKind::BufferTooSmall { .. }, .. }) if is_gbt => {
                    session.abandon();
                    return Err(ClientError::ResponseTooLarge { limit, reconnect_required: true });
                }
                result => result?,
            };
            match response {
                Response::Pending | Response::BlocksAcked { .. } => {}
                Response::Acknowledge(ack) => transport.send(ack.as_bytes())?,
                Response::Notification(n) => notify(on_notification, n),
                Response::Stale => {
                    stale = stale.saturating_add(1);
                    if stale > MAX_STALE {
                        return Err(ClientError::Unexpected);
                    }
                }
                Response::Exception(e) => return Err(ClientError::Exception(e)),
                other => match step(session, other, &mut bufs.request, plain) {
                    Ok(Step::Done(r)) => return Ok(r),
                    Ok(Step::Send(n)) => pending = Some(n),
                    Err(e) => {
                        if matches!(e, ClientError::ResponseTooLarge { reconnect_required: true, .. }) {
                            session.abandon();
                        }
                        return Err(e);
                    }
                },
            }
        }
    }
}

fn notify(handler: &mut Option<OnNotification>, notification: Notification<'_>) {
    if let Some(handler) = handler {
        handler(notification);
    }
}

/// True for everything a meter sends on its own initiative, whatever protects it.
const fn is_push(tag: ApduTag) -> bool {
    matches!(
        tag,
        ApduTag::DataNotification
            | ApduTag::EventNotificationRequest
            | ApduTag::GloEventNotification
            | ApduTag::DedEventNotification
            | ApduTag::InformationReportRequest
            | ApduTag::GloInformationReport
            | ApduTag::DedInformationReport
    )
}

/// Send a request too large for the meter's PDU size as general block transfer, one block
/// per acknowledgement. The last block's answer is the response, left for the caller.
fn send_as_gbt<T: Transport, P: CryptoProvider, const N: usize>(
    session: &mut ClientSession<P, N>,
    transport: &mut T,
    on_notification: &mut Option<OnNotification>,
    request: &[u8],
    server_max: usize,
    frame: &mut [u8],
) -> Result<(), ClientError> {
    let fragment = server_max.saturating_sub(GBT_HEADER_MAX);
    let mut sender = GbtSender::new(request, fragment, 1, false)?;
    let mut out = vec![0u8; fragment.saturating_add(GBT_HEADER_MAX)];
    let mut plain = vec![0u8; frame.len()];
    let mut stale = 0usize;
    loop {
        let Some((tag, rest)) = out.split_first_mut() else {
            return Err(ClientError::Protocol(Error::new(ErrorKind::BufferTooSmall { needed: 1 }, 0)));
        };
        let Some(n) = sender.next_block(rest)? else {
            return Err(ClientError::Unexpected);
        };
        *tag = ApduTag::GeneralBlockTransfer.as_u8();
        transport.send(out.get(..=n).unwrap_or(&[]))?;
        if sender.block() == sender.blocks() {
            return Ok(());
        }
        loop {
            let m = transport.recv(frame)?;
            match session.handle_response(frame.get(..m).unwrap_or(&[]), &mut plain)? {
                Response::BlocksAcked { acked, window } => {
                    sender.acknowledge_with_window(acked, window)?;
                    break;
                }
                Response::Exception(e) => return Err(ClientError::Exception(e)),
                Response::Notification(n) => notify(on_notification, n),
                Response::Stale if stale < MAX_STALE => stale = stale.saturating_add(1),
                _ => return Err(ClientError::Unexpected),
            }
        }
    }
}

/// Map an ACTION response, following a blocked return value to its end.
fn action_outcome<P: CryptoProvider, const N: usize>(
    session: &mut ClientSession<P, N>,
    response: Response<'_>,
    request: &mut [u8],
    blocks: &mut Blocks<Vec<u8>>,
    plain: &[u8],
) -> Result<Step<Option<DataBuf>>, ClientError> {
    match response {
        Response::ActionResult { result: ActionResult::Success, value } if blocks.last == 0 => match value {
            None => Ok(Step::Done(None)),
            Some(Err(e)) => Err(ClientError::NoReturnValue(e)),
            Some(Ok(v)) => {
                // Tag, choice, invoke id, action result, presence and data-result choice.
                blocks.check_size(plain.len().saturating_sub(6), true)?;
                Ok(Step::Done(Some(DataBuf::from_data(&v)?)))
            }
        },
        Response::ActionResult { result, .. } if !result.is_success() => {
            Err(ClientError::ActionFailed(result))
        }
        Response::Block { last, number, data } => {
            blocks.push(number, last, data)?;
            if last {
                Ok(Step::Done(Some(DataBuf::parse(&blocks.bytes)?)))
            } else {
                Ok(Step::Send(session.action_next_block_request(number, request)?))
            }
        }
        _ => Err(ClientError::Unexpected),
    }
}

/// A value arriving in service-level blocks, insisting they come consecutively from one.
///
/// A duplicated or reordered fragment concatenated in the wrong place usually still
/// decodes — into a value that is wrong and carries no error.
struct Blocks<W> {
    bytes: W,
    last: u32,
    limit: usize,
}

impl<W: Writer> Blocks<W> {
    fn new(bytes: W, limit: usize) -> Self {
        Self { bytes, last: 0, limit }
    }

    fn check_size(&self, additional: usize, last: bool) -> Result<(), ClientError> {
        if additional > self.limit.saturating_sub(self.bytes.written()) {
            return Err(ClientError::ResponseTooLarge { limit: self.limit, reconnect_required: !last });
        }
        Ok(())
    }

    fn push(&mut self, number: u32, last: bool, data: &[u8]) -> Result<(), ClientError> {
        if self.last.checked_add(1) != Some(number) || (!last && data.is_empty()) {
            return Err(ClientError::Protocol(Error::new(
                ErrorKind::UnexpectedMessage,
                self.bytes.written(),
            )));
        }
        self.check_size(data.len(), last)?;
        self.bytes.write_bytes(data)?;
        self.last = number;
        Ok(())
    }
}

fn encode(value: &impl Encode) -> Result<Vec<u8>, ClientError> {
    let mut out = Vec::new();
    value.encode(&mut out)?;
    Ok(out)
}

/// A refusal of one item is that item's result; anything else fails the call.
fn refusable<R>(result: Result<R, ClientError>) -> Result<Result<R, DataAccessResult>, ClientError> {
    match result {
        Ok(v) => Ok(Ok(v)),
        Err(ClientError::Refused(e)) => Ok(Err(e)),
        Err(e) => Err(e),
    }
}

/// Ask a meter which invocation counter it expects next, over an association of its own.
///
/// `transport` must be opened as the public client (SAP 0x10), and `counter` names the
/// object that holds the counter for the client and key that will be used afterwards; the
/// companion specification says which. The object is a data object (class 1). The link is
/// closed afterwards.
///
/// Pass the result to `advance_counter_to` of the provider that holds the key, and only
/// there: nothing in this association is authenticated, so the value may be too high, but
/// the provider refuses one that would repeat a counter it has used.
///
/// ```no_run
/// use dlms_cosem_kit::client::{ClientError, Transport, read_invocation_counter};
/// use dlms_cosem_kit::obis::Obis;
/// use dlms_cosem_kit::security::{CryptoProvider, KeyRing, RustCryptoProvider};
///
/// // `public` is a link opened from 0x10, `stored` the counter this client last used.
/// fn provider(public: impl Transport, keys: KeyRing, stored: u32) -> Result<impl CryptoProvider, ClientError> {
///     let next = read_invocation_counter(public, Obis::new(0, 0, 43, 1, 1, 255))?;
///     let provider = RustCryptoProvider::os(keys, stored);
///     provider.advance_counter_to(next)?;
///     Ok(provider)
/// }
/// ```
///
/// # Errors
/// As [`Client::connect`] and [`Client::get`]; [`ClientError::Unexpected`] when the object
/// holds no counter, or the last one.
#[cfg(feature = "suite0")]
pub fn read_invocation_counter<T: Transport>(transport: T, counter: Obis) -> Result<u32, ClientError> {
    let provider = crate::security::RustCryptoProvider::os(crate::security::KeyRing::default(), 0);
    let mut meter: Client<_, _> = Client::connect(transport, ClientConfig::default(), provider)?;
    let value = meter.get(AttributeDescriptor::new(1, counter, 2));
    // Closing the link ends the association, and does not wait for a meter that knows no
    // release. The value, or the reason there is none, matters more than how that went.
    let _ = meter.disconnect();
    let last = value?.as_u64().and_then(|v| u32::try_from(v).ok());
    last.and_then(|v| v.checked_add(1)).ok_or(ClientError::Unexpected)
}
