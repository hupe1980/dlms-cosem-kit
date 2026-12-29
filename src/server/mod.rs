//! The server: a sans-I/O meter.
//!
//! The same engine runs inside firmware and behind a simulator. Objects are behind the
//! [`ObjectStore`] trait; associations, authentication, access control and protection are
//! the framework's.

mod access;
mod association;
mod attributes;
mod methods;
mod peers;
mod push;
mod rights;
#[cfg(feature = "sn")]
mod shortname;
mod store;
mod transfer;

pub use push::PushSender;
pub use store::{AuditEvent, ObjectStore, StoreResult};

use core::fmt;

use crate::acse::Referencing;
use crate::codec::{Decode, Encode, Error, ErrorKind, Result, SliceWriter, Writer};
use crate::security::keys::Wiped;
use crate::security::wrap::{Incoming, Outgoing, protect_apdu, unprotect_apdu};
use crate::security::{
    Authentication, CryptoProvider, Protector, ReplayWindow, SecurityPolicy, SystemTitle, check_association,
};
use crate::xdlms::{
    Apdu, ApduTag, Conformance, ExceptionResponse, SecurityControl, ServiceError, StateError,
};

use association::Association;
use peers::Peers;
use rights::Link;
use transfer::Transfer;

/// What protection costs around a plain APDU, worst case: the tag, a system title for the
/// general wrapper, the length, the security control byte, the counter and the GCM tag.
const PROTECTION_MAX: usize = 1 + 9 + 5 + 1 + 4 + 12;

/// What a GET, ACTION, SET, READ or WRITE response costs around its value or list, worst
/// case: the tag, the choice, the invoke id, and up to three bytes of result.
const REPLY_HEADER_MAX: usize = 6;

/// The count in front of a list, worst case.
const LIST_HEADER_MAX: usize = 5;

/// What the server is.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// The server's system title. Required for a ciphered association and for HLS.
    pub system_title: Option<SystemTitle>,
    /// Which authentication the server requires, with its password if it has one.
    pub authentication: Authentication,
    /// What protection the server applies and demands. Whether an association uses a
    /// dedicated key is the client's choice.
    pub security: SecurityPolicy,
    /// How this server addresses objects. A client that proposes the other way is refused.
    pub referencing: Referencing,
    /// The largest APDU the server accepts; zero for no limit but `N`.
    pub max_pdu_size: u16,
    /// What the server can do.
    pub conformance: Conformance,
    /// How far out of order a client's invocation counters may arrive.
    ///
    /// Zero, strictly increasing, is right for HDLC and TCP. See [`ReplayWindow`].
    pub replay_window: u32,
    /// How many general-block-transfer blocks this server streams before it waits for an
    /// acknowledgement, and announces it can take. Clamped to `1..=63`; a client's own
    /// window lowers it.
    pub gbt_window: u8,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            system_title: None,
            authentication: Authentication::None,
            security: SecurityPolicy::NONE,
            referencing: Referencing::LogicalName,
            max_pdu_size: 1024,
            conformance: Conformance::SERVER_DEFAULT,
            replay_window: 0,
            gbt_window: 4,
        }
    }
}

/// Where the association is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ServerState {
    /// No association: none was opened yet, or the last one was released, refused or reset.
    Idle,
    /// The AARE has gone out and the client's reply to the challenge is outstanding.
    AwaitingHlsReply,
    /// Serving requests.
    Associated,
}

/// A DLMS server over one link, serving one logical device.
///
/// A meter with several logical devices runs one `Server` per device and routes by the
/// address its transport hands it. The devices of one meter share its system title, so
/// their servers must share **one** [`CryptoProvider`]: build each with `&provider` or an
/// `Arc`. Keep the servers for the life of the device: they remember which counters each
/// client has spent.
///
/// `N` sizes the working buffers and bounds the largest attribute value, whatever PDU size
/// is negotiated: a value is built whole, then cut into blocks. A store that overruns `N`
/// gets an error from its `Writer`.
///
/// ```
/// use dlms_cosem_kit::security::{
///     Authentication, KeyRing, RustCryptoProvider, SecurityPolicy, SecuritySuite, SystemTitle,
/// };
/// use dlms_cosem_kit::server::{ObjectStore, Server, ServerConfig, StoreResult};
/// # use dlms_cosem_kit::{obis::Obis, xdlms::SelectiveAccess, codec::Writer};
/// # struct Meter;
/// # impl ObjectStore for Meter {
/// #     fn get_attribute(&self, _: u16, _: Obis, _: i8, _: Option<SelectiveAccess<'_>>,
/// #         _: &mut dyn Writer) -> StoreResult<()> { unimplemented!() }
/// # }
///
/// // One key store for the whole meter, with the counter restored from flash.
/// let provider = RustCryptoProvider::os(KeyRing::new([1; 16], [2; 16]), 0);
/// let config = ServerConfig {
///     system_title: Some(SystemTitle::new(*b"MMM\0\0\0\0\x01")),
///     authentication: Authentication::HighGmac,
///     security: SecurityPolicy::authenticated_encrypted(SecuritySuite::Suite0),
///     ..Default::default()
/// };
/// let management: Server<_, _> = Server::new(config.clone(), Meter, &provider)?;
/// let billing: Server<_, _> = Server::new(config, Meter, &provider)?;
/// # let _ = (management, billing);
/// # Ok::<(), dlms_cosem_kit::Error>(())
/// ```
pub struct Server<S, P, const N: usize = 1024> {
    config: ServerConfig,
    store: S,
    protector: Protector<P>,
    peers: Peers,
    association: Association,
    /// The transfer in flight, if any. Its bytes are in `response`.
    transfer: Transfer,
    /// What the link offers the request being served.
    link: Link,
    /// The longest reply to the APDU being handled: the client's limit and the caller's.
    reply_limit: usize,
    /// The counter set aside for the reply to the request being served.
    reply_counter: Option<u32>,
    /// How many blocks the request being served arrived in; zero unless it came by general
    /// block transfer. The reply acknowledges them.
    request_blocks: u16,
    response: Wiped<N>,
    scratch: Wiped<N>,
}

impl<S, P, const N: usize> fmt::Debug for Server<S, P, N> {
    /// Never a buffer, which may hold decrypted data.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Server")
            .field("config", &self.config)
            .field("state", &self.association.state)
            .field("client", &self.association.peer)
            .field("negotiated", &self.association.negotiated)
            .finish_non_exhaustive()
    }
}

impl<S: ObjectStore, P: CryptoProvider, const N: usize> Server<S, P, N> {
    /// A server over `store`, using `provider` for cryptography.
    ///
    /// # Errors
    /// When no association could work under `config`. [`ErrorKind::InvalidValue`]: an empty
    /// password, or HLS or protection without a system title or an authentication key.
    /// [`ErrorKind::Unsupported`]: HLS over short names, short names without the `sn`
    /// feature, the broadcast key set, or encryption without authentication.
    pub fn new(mut config: ServerConfig, store: S, provider: P) -> Result<Self> {
        check_association(
            config.system_title,
            &config.authentication,
            config.security,
            config.referencing,
            &provider,
        )?;
        config.security = config.security.global();
        Ok(Self {
            protector: Protector::new(provider, config.security),
            config,
            store,
            peers: Peers::default(),
            association: Association::IDLE,
            transfer: Transfer::Idle,
            link: Link::NONE,
            reply_limit: 0,
            reply_counter: None,
            request_blocks: 0,
            response: Wiped::new(),
            scratch: Wiped::new(),
        })
    }

    /// The key store, for its counter: persist [`CryptoProvider::last_counter`].
    pub const fn provider(&self) -> &P {
        self.protector.provider()
    }

    /// The key store, mutably, for changing its keys.
    ///
    /// Call [`Server::reset`] first. A client whose counter starts again under the new keys
    /// needs [`Server::forget_peer`] as well.
    pub const fn provider_mut(&mut self) -> &mut P {
        self.protector.provider_mut()
    }

    /// The clients this server knows, each with the highest invocation counter accepted from
    /// it. **Persist these** and restore them with [`Server::resume_peer`]: a server that
    /// forgets them accepts recorded frames a second time.
    pub fn peers(&self) -> impl Iterator<Item = (SystemTitle, u32)> + '_ {
        self.peers.iter()
    }

    /// Restore what is known about a client. Never lowers a counter already seen.
    ///
    /// # Errors
    /// [`ErrorKind::Unsupported`] when the table is full: a server remembers eight clients.
    pub fn resume_peer(&mut self, title: SystemTitle, highest: u32) -> Result<()> {
        if self.peers.window_mut(title).and_then(|w| w.highest()).is_some_and(|known| known >= highest) {
            return Ok(());
        }
        self.peers.store(title, ReplayWindow::resumed(highest, self.config.replay_window))
    }

    /// Forget a client, to make room for another or because its keys have changed.
    ///
    /// Everything it ever sent under its current keys can then be replayed. When the table is
    /// full, a new client is refused until one is forgotten. Only a holder of the keys can fill it.
    pub fn forget_peer(&mut self, title: SystemTitle) {
        if self.association.peer == Some(title) {
            self.reset();
        }
        self.peers.forget(title);
    }

    /// Forget the association, ready for a new client on the same link.
    ///
    /// Call this when a connection drops: the engine cannot see it. The counters, this end's
    /// and the clients', are kept.
    pub fn reset(&mut self) {
        self.close(AuditEvent::Abandoned);
        self.scratch = Wiped::new();
        self.response = Wiped::new();
    }

    /// True while a value is being delivered or received block by block.
    #[must_use]
    pub const fn is_block_transfer_in_progress(&self) -> bool {
        !matches!(self.transfer, Transfer::Idle)
    }

    /// Where the association is.
    #[must_use]
    pub const fn state(&self) -> ServerState {
        self.association.state
    }

    /// The objects.
    pub const fn store(&self) -> &S {
        &self.store
    }

    /// The objects, mutably.
    pub const fn store_mut(&mut self) -> &mut S {
        &mut self.store
    }

    /// Handle one APDU and produce the reply.
    ///
    /// Returns how many bytes of `out` the reply uses, or zero when there is nothing to say.
    /// Whatever the client sent, malformed or not, is answered in the protocol.
    ///
    /// Give `out` room for the PDU size the client negotiated. With less, replies are cut to
    /// what fits.
    ///
    /// # Errors
    /// When `out` is too small for even the shortest reply.
    pub fn handle(&mut self, apdu: &[u8], out: &mut [u8]) -> Result<usize> {
        self.reply_counter = None;
        self.request_blocks = 0;
        self.reply_limit = self.association.max_reply.min(out.len());
        let limit = usize::from(self.config.max_pdu_size);
        if limit != 0 && apdu.len() > limit {
            return self.exception(StateError::ServiceNotAllowed, ServiceError::PduTooLong, out);
        }
        let Some(tag) = apdu.first().copied().and_then(ApduTag::from_u8) else {
            return self.exception(StateError::ServiceUnknown, ServiceError::ServiceNotSupported, out);
        };
        match tag {
            ApduTag::Aarq => return self.handle_aarq(apdu, out),
            ApduTag::ReleaseRequest => return self.handle_release(apdu, out),
            _ if self.association.state == ServerState::Idle => {
                return self.exception(
                    StateError::ServiceNotAllowed,
                    ServiceError::OperationNotPossible,
                    out,
                );
            }
            ApduTag::GeneralBlockTransfer => return self.handle_gbt(apdu, out),
            _ => {}
        }
        // Any other request abandons a GBT transfer, in either direction.
        if matches!(self.transfer, Transfer::GbtSending { .. } | Transfer::GbtReceiving { .. }) {
            self.transfer = Transfer::Idle;
        }

        let mut buf = Wiped::<N>::new();
        match unprotect(&self.protector, &self.association, &mut self.peers, apdu, &mut buf) {
            Ok((plain, control)) => self.serve(plain, control, out),
            Err(e) => self.unprotect_failed(&e, out),
        }
    }

    /// Serve one plain request, however it arrived.
    fn serve(&mut self, plain: &[u8], control: SecurityControl, out: &mut [u8]) -> Result<usize> {
        // The counter for the reply is taken before anything runs: an operation whose reply
        // cannot be protected must not happen.
        let policy = self.protector.policy();
        if !policy.is_none() {
            let Ok(counter) = self.provider().next_counter() else {
                return Self::bare_exception(
                    StateError::ServiceNotAllowed,
                    ServiceError::OperationNotPossible,
                    None,
                    out,
                );
            };
            self.reply_counter = Some(counter);
        }
        let selection = match self.config.referencing {
            Referencing::LogicalName => Conformance::SELECTIVE_ACCESS,
            Referencing::ShortName => Conformance::PARAMETERIZED_ACCESS,
        };
        self.link = Link::new(control, policy, self.agreed(selection));

        let Ok(request) = Apdu::from_bytes(plain) else {
            return self.exception(StateError::ServiceUnknown, ServiceError::ServiceNotSupported, out);
        };
        if self.association.state != ServerState::Associated && !matches!(request, Apdu::ActionRequest(_)) {
            return self.exception(StateError::ServiceNotAllowed, ServiceError::OperationNotPossible, out);
        }
        match request {
            Apdu::GetRequest(req) => self.handle_get(req, out),
            Apdu::SetRequest(req) => self.handle_set(req, out),
            Apdu::ActionRequest(req) => self.handle_action(req, out),
            Apdu::AccessRequest(req) => self.handle_access(&req, out),
            #[cfg(feature = "sn")]
            Apdu::ReadRequest(req) => self.handle_read(&req, out),
            #[cfg(feature = "sn")]
            Apdu::WriteRequest(req) => self.handle_write(&req.specification, &req.values, true, out),
            #[cfg(feature = "sn")]
            Apdu::UnconfirmedWriteRequest(req) => {
                self.handle_write(&req.specification, &req.values, false, out)
            }
            _ => self.exception(StateError::ServiceUnknown, ServiceError::ServiceNotSupported, out),
        }
    }

    /// Whether the client agreed to all of `required`.
    fn agreed(&self, required: Conformance) -> bool {
        self.association.negotiated.contains(required)
    }

    /// Answer a failure to remove protection by its own name.
    fn unprotect_failed(&mut self, e: &Error, out: &mut [u8]) -> Result<usize> {
        let service = match e.kind {
            ErrorKind::Replay => {
                let peer = self.association.peer;
                let expected = peer.and_then(|t| self.peers.window_mut(t)).map_or(0, |w| w.expected_next());
                return Self::counter_exception(expected, out);
            }
            ErrorKind::BufferTooSmall { .. } => ServiceError::PduTooLong,
            _ => ServiceError::DecipheringError,
        };
        self.exception(StateError::ServiceNotAllowed, service, out)
    }

    /// The longest plain reply that can go out without a service-level block transfer: in one
    /// APDU, or, when the client agreed to it, cut by general block transfer.
    fn capacity(&self) -> usize {
        let limit =
            if self.agreed(Conformance::GENERAL_BLOCK_TRANSFER) { N } else { self.reply_limit.min(N) };
        limit.saturating_sub(self.protection_overhead())
    }

    const fn protection_overhead(&self) -> usize {
        if self.config.security.is_none() { 0 } else { PROTECTION_MAX }
    }

    /// Refuse an APDU outright.
    ///
    /// The refusal is protected when the client agreed to the general wrapper, the only form
    /// an exception response can be protected in, and bare otherwise.
    fn exception(
        &mut self,
        state_error: StateError,
        service_error: ServiceError,
        out: &mut [u8],
    ) -> Result<usize> {
        if !self.config.security.is_none() && self.agreed(Conformance::GENERAL_PROTECTION) {
            let e = ExceptionResponse { state_error, service_error, expected_invocation_counter: None };
            if let Ok(n) = self.send(&Apdu::ExceptionResponse(e), out) {
                return Ok(n);
            }
        }
        Self::bare_exception(state_error, service_error, None, out)
    }

    fn bare_exception(
        state_error: StateError,
        service_error: ServiceError,
        expected_invocation_counter: Option<u32>,
        out: &mut [u8],
    ) -> Result<usize> {
        let e = ExceptionResponse { state_error, service_error, expected_invocation_counter };
        let mut w = SliceWriter::new(out);
        Apdu::ExceptionResponse(e).encode(&mut w)?;
        Ok(w.written())
    }

    /// Encode, protect and emit one reply, as general block transfer when it is too long for
    /// one APDU and the client agreed to that.
    fn send(&mut self, apdu: &Apdu<'_>, out: &mut [u8]) -> Result<usize> {
        let mut w = SliceWriter::new(&mut self.scratch);
        apdu.encode(&mut w)?;
        let plain_len = w.written();
        let counter = match self.reply_counter.take() {
            Some(counter) => counter,
            None if self.config.security.is_none() => 0,
            None => self.provider().next_counter()?,
        };

        let too_long = plain_len.saturating_add(self.protection_overhead()) > self.reply_limit;
        // A service-level transfer is using the response buffer, and its blocks fit anyway.
        let free = matches!(
            self.transfer,
            Transfer::Idle | Transfer::GbtSending { .. } | Transfer::GbtReceiving { .. }
        );
        if too_long && free && self.agreed(Conformance::GENERAL_BLOCK_TRANSFER) {
            return self.send_gbt(plain_len, counter, out);
        }
        let n = seal(
            &self.protector,
            self.config.system_title.unwrap_or_default(),
            self.protector.policy(),
            self.agreed(Conformance::GENERAL_PROTECTION),
            counter,
            self.scratch.get(..plain_len).unwrap_or(&[]),
            out,
        )?;
        // Every handler sized its reply before it acted, so this is a backstop.
        match n.checked_sub(self.reply_limit) {
            None | Some(0) => Ok(n),
            Some(needed) => Err(Error::new(ErrorKind::BufferTooSmall { needed }, 0)),
        }
    }
}

/// How far entry `i` of a list may write, leaving `min` bytes for each of the `left` after it.
const fn room(capacity: usize, left: usize, min: usize) -> usize {
    capacity.saturating_sub(left.saturating_mul(min))
}

/// Protect `plain` under `policy`, or copy it when there is none.
fn seal<P: CryptoProvider>(
    protector: &Protector<P>,
    system_title: SystemTitle,
    policy: SecurityPolicy,
    general_allowed: bool,
    invocation_counter: u32,
    plain: &[u8],
    out: &mut [u8],
) -> Result<usize> {
    let auth_key = protector.auth_key();
    let ctx = Outgoing { system_title, invocation_counter, auth_key, policy, general_allowed };
    protect_apdu(protector, &ctx, plain, out)
}

/// Take the protection off a service APDU of the open association.
fn unprotect<'b, P: CryptoProvider>(
    protector: &Protector<P>,
    association: &Association,
    peers: &mut Peers,
    apdu: &[u8],
    buf: &'b mut [u8],
) -> Result<(&'b [u8], SecurityControl)> {
    let policy = protector.policy();
    let ctx = Incoming { peer: association.peer, auth_key: protector.auth_key(), policy, plain_allowed: &[] };
    let mut unused = ReplayWindow::strict();
    let window = if policy.is_none() {
        &mut unused
    } else {
        association
            .peer
            .and_then(|t| peers.window_mut(t))
            .ok_or_else(|| Error::new(ErrorKind::UnexpectedMessage, 0))?
    };
    unprotect_apdu(protector, &ctx, window, apdu, buf)
}
