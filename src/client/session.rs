//! The client session.

use core::fmt;

use super::Notification;
use crate::acse::{
    Aare, Aarq, ApplicationContext, AssociationResult, AuthMechanism, Diagnostic, Referencing, ReleaseReason,
    ReleaseResponseReason, Rlre, Rlrq,
};
use crate::axdr::Data;
use crate::codec::{Decode, Encode, Error, ErrorKind, Result, SliceWriter, Writer};
use crate::cosem::InterfaceClass;
use crate::obis::Obis;
use crate::security::keys::Wiped;
use crate::security::wrap::{Incoming, Outgoing, protect_apdu, unprotect_apdu, unprotect_apdu_in_place};
use crate::security::{
    Authentication, CryptoProvider, Key, Protector, ReplayWindow, SecurityPolicy, SystemTitle,
    check_association,
};
use crate::xdlms::{
    AccessRequestSpecification, ActionRequest, ActionResponse, Apdu, ApduTag, AttributeDescriptor,
    AttributeDescriptorWithSelection, Conformance, DataAccessResult, DataBlockSA, ExceptionResponse,
    GbtAction, GbtRecvCursor, GeneralBlockTransfer, GetDataResult, GetRequest, GetResponse, InitiateRequest,
    InitiateResponse, InvokeId, List, LongInvokeId, MethodDescriptor, SelectiveAccess, SetRequest,
    SetResponse,
};

/// The APDUs a client accepts from a server with no protection on them, even in a
/// ciphered association.
///
/// The ACSE ones precede the association and cannot be protected as APDUs — their
/// user-information is protected instead. `exception-response` is here because it has no
/// ciphered tag of its own: a server that has not negotiated `general-protection` has no
/// way to protect one, and refusing it means a ciphered client turns every server
/// refusal into a decode error and never learns what the meter actually said. It carries
/// no data and changes no state on this side; it is a diagnostic, and it is treated as
/// an unauthenticated one.
const PLAIN_FROM_SERVER: &[ApduTag] = &[ApduTag::Aare, ApduTag::ReleaseResponse, ApduTag::ExceptionResponse];

/// The bytes of a challenge this client sends.
const CHALLENGE_LEN: usize = 16;

/// What the session is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionState {
    /// No association.
    Idle,
    /// An AARQ has gone out and the AARE has not come back.
    Associating,
    /// High level security: the challenges have been exchanged and the client's reply
    /// to the server's challenge is outstanding.
    AuthenticatingHls,
    /// Ready for services.
    Associated,
    /// A release request has gone out.
    Releasing,
    /// The association is over. It was refused, released, or abandoned locally.
    Closed,
}

/// What the client must do next in the association handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssociationStep {
    /// The association is open.
    Established,
    /// High level security requires a reply to the server's challenge; call
    /// [`ClientSession::hls_reply_request`].
    HlsReplyRequired,
    /// The server refused, with its reason.
    Rejected {
        /// Accepted, permanently rejected or transiently rejected.
        result: AssociationResult,
        /// Why.
        diagnostic: Diagnostic,
    },
    /// The server answered the AARQ with an exception, so there is no association.
    ///
    /// `invocation-counter-error` names the counter the server expects next. A client whose
    /// stored value went stale moves on with [`CryptoProvider::advance_counter_to`] and
    /// associates again. Nothing is applied by itself, because anyone can forge an exception:
    /// a forged one could make the client spend its whole counter range.
    Exception(ExceptionResponse),
}

/// What a response carried.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Response<'a> {
    /// A value.
    Data(Data<'a>),
    /// One result per attribute of a [`ClientSession::get_request_with_list`], in the
    /// order they were asked for. Each is a value or the reason there is none.
    DataList(List<'a, GetDataResult<'a>>),
    /// The server refused the request.
    DataError(DataAccessResult),
    /// One block of a value; ask for the next with
    /// [`ClientSession::get_next_block_request`].
    Block {
        /// True when no further block follows.
        last: bool,
        /// This block's number.
        number: u32,
        /// The fragment.
        data: &'a [u8],
    },
    /// One result per attribute of a [`ClientSession::set_request_with_list`], in the
    /// order they were asked for.
    ResultList(List<'a, DataAccessResult>),
    /// One outcome per method of a [`ClientSession::action_request_with_list`], in the
    /// order they were asked for.
    ActionResults(List<'a, crate::xdlms::ActionResponseWithOptionalData<'a>>),
    /// The server took a block of a long SET or ACTION parameter and wants the next;
    /// send it with [`ClientSession::next_block_request`].
    BlockAccepted {
        /// The block the server acknowledged.
        number: u32,
    },
    /// The answers to an [`ClientSession::access_request`], one per item in the order
    /// they were asked for.
    Access {
        /// One value per item — `null-data` where the item produced none.
        data: List<'a, Data<'a>>,
        /// One outcome per item.
        results: List<'a, crate::xdlms::AccessResponseSpecification>,
    },
    /// One answer per entry of a [`ClientSession::read_request`], in order.
    #[cfg(feature = "sn")]
    ReadResults(List<'a, crate::xdlms::ReadResult<'a>>),
    /// One outcome per entry of a [`ClientSession::write_request`], in order.
    #[cfg(feature = "sn")]
    WriteResults(List<'a, crate::xdlms::WriteResult>),
    /// A write or an invocation succeeded.
    Ok,
    /// A method returned a value.
    ActionResult {
        /// Whether the method ran.
        result: crate::xdlms::ActionResult,
        /// What it returned, if anything, or why the server will not say.
        value: Option<core::result::Result<Data<'a>, DataAccessResult>>,
    },
    /// The server refused the APDU itself.
    Exception(ExceptionResponse),
    /// The server answered the release. Absent or [`ReleaseResponseReason::Normal`]
    /// means released; anything else is the server refusing. Either way this session is
    /// closed.
    Released {
        /// The server's reason, when given.
        reason: Option<ReleaseResponseReason>,
    },
    /// A block of a response arriving as general block transfer, inside a window the
    /// server is still streaming. Receive the next APDU; send nothing.
    Pending,
    /// A block of a response arriving as general block transfer, which the server wants
    /// acknowledged. Send these bytes, then receive the next APDU.
    Acknowledge(GbtAck),
    /// The server acknowledged blocks of a request this client is sending as general
    /// block transfer: everything up to `acked`, and it can take `window` more.
    BlocksAcked {
        /// The highest block the server received in order.
        acked: u16,
        /// How many blocks the server will take before it acknowledges again.
        window: u8,
    },
    /// An answer to something no longer asked: a late reply to a request that was given
    /// up, or a repeated block. The request in flight is untouched; receive again.
    ///
    /// An unprotected notification in a ciphered association is reported this way too,
    /// because nothing says who sent it, and so is a short-name information report.
    Stale,
    /// Something the server sent without being asked. The request in flight is untouched;
    /// receive again.
    Notification(Notification<'a>),
}

/// The service a request belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Service {
    Get,
    Set,
    Action,
    Access,
    #[cfg(feature = "sn")]
    Read,
    #[cfg(feature = "sn")]
    Write,
}

/// The request in flight. A reply that does not match every part of it answers something
/// else.
#[derive(Debug, Clone, Copy)]
struct Pending {
    service: Service,
    /// Short or long. The short-name services carry none, and it is zero.
    invoke_id: u32,
    /// The request block the server must acknowledge; zero when the request went whole.
    sent: u32,
    /// The result block the server must send next.
    wanted: u32,
}

/// A general-block-transfer acknowledgement, ready to send.
///
/// Seven bytes held by value, so answering a block needs no buffer of the caller's and
/// borrows nothing the next call overwrites.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GbtAck {
    bytes: [u8; 7],
}

impl GbtAck {
    fn new(acked: u16, window: u8) -> Result<Self> {
        let mut bytes = [0u8; 7];
        let mut w = SliceWriter::new(&mut bytes);
        Apdu::GeneralBlockTransfer(GeneralBlockTransfer::ack(acked, window)).encode(&mut w)?;
        Ok(Self { bytes })
    }

    /// The APDU to send.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// How the client identifies itself and what it demands.
#[derive(Debug, Clone)]
pub struct ClientConfig {
    /// The client's system title. Required for a ciphered association and for HLS.
    pub system_title: Option<SystemTitle>,
    /// How the client proves who it is, with its password if it has one.
    pub authentication: Authentication,
    /// What protection to apply and to demand.
    ///
    /// With [`SecurityPolicy::with_dedicated`] each association gets a key of its own, made
    /// from [`CryptoProvider::random`].
    pub security: SecurityPolicy,
    /// The largest APDU the client accepts; zero for no limit.
    pub max_pdu_size: u16,
    /// What the client proposes it can do.
    pub conformance: Conformance,
    /// How objects are addressed.
    pub referencing: Referencing,
    /// The association object that answers the HLS challenge: the current association,
    /// `0.0.40.0.0.255`, unless a meter wants it named by its own instance.
    pub association: Obis,
    /// How far out of order the server's invocation counters may arrive.
    ///
    /// Zero, strictly increasing, is right for HDLC and TCP.
    pub replay_window: u32,
    /// How many general-block-transfer blocks this client takes before it acknowledges.
    /// Clamped to `1..=63`. Larger windows cost fewer round trips.
    pub gbt_window: u8,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            system_title: None,
            authentication: Authentication::None,
            security: SecurityPolicy::NONE,
            max_pdu_size: 1024,
            conformance: Conformance::CLIENT_DEFAULT,
            referencing: Referencing::LogicalName,
            association: Obis::new(0, 0, 40, 0, 0, 255),
            replay_window: 0,
            gbt_window: 4,
        }
    }
}

/// A client association.
///
/// `N` is the scratch buffer the session uses to build an APDU before protecting it.
/// It must be at least as large as the largest APDU the client sends; 1024 covers
/// every request that is not a block transfer.
pub struct ClientSession<P, const N: usize = 1024> {
    config: ClientConfig,
    protector: Protector<P>,
    state: SessionState,
    invoke_id: u8,
    long_invoke_id: u32,
    pending: Option<Pending>,
    /// Which of the server's invocation counters have already been spent.
    peer_replay: ReplayWindow,
    negotiated: Option<InitiateResponse>,
    server_system_title: Option<SystemTitle>,
    client_challenge: [u8; CHALLENGE_LEN],
    server_challenge: [u8; 64],
    server_challenge_len: usize,
    /// A response arriving as general block transfer, gathering in the caller's buffer.
    gbt_rx: Option<GbtRecvCursor>,
    scratch: Wiped<N>,
}

/// What one general-block-transfer APDU came to.
enum GbtStep {
    /// Nothing to decode yet.
    Answer(Response<'static>),
    /// The whole response is in the caller's buffer at this range, protection removed.
    Complete(core::ops::Range<usize>),
}

impl<P, const N: usize> fmt::Debug for ClientSession<P, N> {
    /// Never a buffer or a challenge.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientSession")
            .field("config", &self.config)
            .field("state", &self.state)
            .field("server_system_title", &self.server_system_title)
            .field("negotiated", &self.negotiated)
            .finish_non_exhaustive()
    }
}

impl<P: CryptoProvider, const N: usize> ClientSession<P, N> {
    /// A session that uses `provider` for cryptography.
    ///
    /// # Errors
    /// When no association could work under `config`. [`ErrorKind::InvalidValue`]: an empty
    /// password, or HLS or protection without a system title or an authentication key.
    /// [`ErrorKind::Unsupported`]: HLS over short names, short names without the `sn`
    /// feature, the broadcast key set, or encryption without authentication.
    pub fn new(config: ClientConfig, provider: P) -> Result<Self> {
        check_association(
            config.system_title,
            &config.authentication,
            config.security,
            config.referencing,
            &provider,
        )?;
        let peer_replay = ReplayWindow::new(config.replay_window);
        Ok(Self {
            // A dedicated key exists only once an association is requested.
            protector: Protector::new(provider, config.security.global()),
            config,
            state: SessionState::Idle,
            invoke_id: 0,
            long_invoke_id: 0,
            pending: None,
            peer_replay,
            negotiated: None,
            server_system_title: None,
            client_challenge: [0; CHALLENGE_LEN],
            server_challenge: [0; 64],
            server_challenge_len: 0,
            gbt_rx: None,
            scratch: Wiped::new(),
        })
    }

    /// The key store, for its counter: persist [`CryptoProvider::last_counter`].
    pub const fn provider(&self) -> &P {
        self.protector.provider()
    }

    /// The key store, mutably. Change keys only between associations.
    pub const fn provider_mut(&mut self) -> &mut P {
        self.protector.provider_mut()
    }

    /// What the session is doing.
    #[must_use]
    pub const fn state(&self) -> SessionState {
        self.state
    }

    /// What both sides agreed to, once the association is open.
    #[must_use]
    pub const fn negotiated(&self) -> Option<&InitiateResponse> {
        self.negotiated.as_ref()
    }

    /// The server's system title, learned from the AARE.
    #[must_use]
    pub const fn server_system_title(&self) -> Option<SystemTitle> {
        self.server_system_title
    }

    /// The invocation counter last sent under. **Persist it**, and build the next provider
    /// with it: a lower value repeats nonces.
    #[must_use]
    pub fn invocation_counter(&self) -> u32 {
        self.provider().last_counter()
    }

    /// The largest payload a block of a long SET or ACTION parameter may carry, when the
    /// first block also carries `extra` bytes of selector or attribute list.
    ///
    /// Every header field is counted at its longest, and every block as if it were the
    /// first. A few wasted bytes cost one more block on a long transfer; a block one byte
    /// too large is a request the server drops.
    fn max_fragment(&self, extra: usize) -> Result<core::num::NonZeroUsize> {
        // APDU tag, request choice, invoke id, descriptor, selective-access flag,
        // last-block flag, block number, and a length prefix.
        const HEADER_MAX: usize = 1 + 1 + 1 + 9 + 1 + 1 + 4 + 5;
        // The `glo-` tag, a length prefix, the security control byte, the invocation
        // counter and the GCM tag.
        const PROTECTION_MAX: usize = 1 + 5 + 1 + 4 + 12;
        let overhead = if self.config.security.is_none() { 0 } else { PROTECTION_MAX };
        // The plain APDU is built in the scratch buffer, header and all.
        let fragment = self
            .negotiated
            .as_ref()
            .and_then(InitiateResponse::max_request_len)
            .map_or(N, |limit| limit.saturating_sub(overhead).min(N))
            .saturating_sub(HEADER_MAX)
            .saturating_sub(extra);
        core::num::NonZeroUsize::new(fragment).ok_or(Error::new(ErrorKind::InvalidLength, 0))
    }

    fn next_invoke_id(&mut self) -> InvokeId {
        self.invoke_id = self.invoke_id.wrapping_add(1) & 0x0F;
        InvokeId::confirmed(self.invoke_id)
    }

    /// Make a new request the one in flight. Whatever was in flight is given up, blocks
    /// and all.
    const fn expect(&mut self, service: Service, invoke_id: u32) {
        self.gbt_rx = None;
        self.pending = Some(Pending { service, invoke_id, sent: 0, wanted: 1 });
    }

    fn begin(&mut self, service: Service) -> InvokeId {
        let id = self.next_invoke_id();
        self.expect(service, u32::from(id.id()));
        id
    }

    fn begin_access(&mut self) -> LongInvokeId {
        self.long_invoke_id = self.long_invoke_id.wrapping_add(1) & 0x00FF_FFFF;
        self.expect(Service::Access, self.long_invoke_id);
        LongInvokeId::new(self.long_invoke_id).confirmed()
    }

    /// The invoke id of the `service` request in flight, to continue it.
    fn continuing(&self, service: Service) -> Result<InvokeId> {
        self.pending
            .filter(|p| p.service == service)
            .map(|p| InvokeId::confirmed(p.invoke_id as u8))
            .ok_or(Error::new(ErrorKind::UnexpectedMessage, 0))
    }

    fn application_context(&self) -> ApplicationContext {
        ApplicationContext::for_referencing(self.config.referencing, !self.config.security.is_none())
    }

    /// Encode an InitiateRequest as user information, protected when the association is
    /// ciphered. Always under the global key set: the dedicated key travels inside it.
    fn initiate_request(&self, out: &mut [u8]) -> Result<usize> {
        let initiate = InitiateRequest {
            dedicated_key: match self.state {
                SessionState::Idle => self.protector.dedicated_key(),
                _ => None,
            },
            proposed_conformance: self.config.conformance,
            client_max_receive_pdu_size: self.config.max_pdu_size,
            ..Default::default()
        };
        let mut plain = Wiped::<64>::new();
        let mut w = SliceWriter::new(&mut plain);
        w.write_u8(ApduTag::InitiateRequest.as_u8())?;
        initiate.encode(&mut w)?;
        let n = w.written();
        let policy = self.config.security.global();
        let ctx = Outgoing {
            system_title: self.config.system_title.unwrap_or_default(),
            invocation_counter: if policy.is_none() { 0 } else { self.provider().next_counter()? },
            auth_key: self.protector.auth_key(),
            policy,
            general_allowed: false,
        };
        protect_apdu(&self.protector, &ctx, plain.get(..n).unwrap_or(&[]), out)
    }

    /// Build the AARQ that opens the association. Whatever association this session had is
    /// forgotten; the counters are kept.
    ///
    /// # Errors
    /// When the buffer is too small, the invocation counter is exhausted, or the provider
    /// has no randomness for a challenge or a dedicated key.
    pub fn associate_request(&mut self, out: &mut [u8]) -> Result<usize> {
        self.end(SessionState::Idle);
        if self.config.security.dedicated() {
            let mut bytes = Wiped::<{ Key::MAX_LEN }>::new();
            let bytes = bytes
                .get_mut(..self.config.security.suite.key_len())
                .ok_or(Error::new(ErrorKind::InvalidLength, 0))?;
            self.provider().random(bytes)?;
            self.protector.set_dedicated_key(Some(Key::from_slice(bytes)?));
        }
        let mut user_info = [0u8; 160];
        let n = self.initiate_request(&mut user_info)?;

        let mechanism = self.config.authentication.mechanism();
        let credential = match &self.config.authentication {
            Authentication::None => None,
            Authentication::Low(password) => Some(password.expose()),
            Authentication::HighGmac => {
                self.protector.provider().random(&mut self.client_challenge)?;
                Some(&self.client_challenge[..])
            }
        };
        let named = mechanism != AuthMechanism::None;
        let aarq = Aarq {
            application_context: self.application_context(),
            called_ap_title: None,
            calling_ap_title: self.config.system_title.as_ref().map(|t| &t.0[..]),
            calling_ae_qualifier: None,
            sender_acse_requirements: named,
            mechanism_name: named.then_some(mechanism),
            calling_authentication_value: credential,
            user_information: Some(user_info.get(..n).unwrap_or(&[])),
        };
        let mut w = SliceWriter::new(out);
        aarq.encode(&mut w)?;
        self.state = SessionState::Associating;
        Ok(w.written())
    }

    /// Consume the AARE and say what happens next.
    ///
    /// # Errors
    /// When no request is outstanding, or the answer is malformed, does not verify, or
    /// agrees to something that was not proposed. The session is then closed.
    pub fn handle_associate_response(&mut self, apdu: &[u8]) -> Result<AssociationStep> {
        if self.state != SessionState::Associating {
            return Err(Error::new(ErrorKind::UnexpectedMessage, 0));
        }
        let step = self.examine_associate_response(apdu);
        match step {
            Ok(AssociationStep::Established) => self.state = SessionState::Associated,
            Ok(AssociationStep::HlsReplyRequired) => self.state = SessionState::AuthenticatingHls,
            _ => self.end(SessionState::Closed),
        }
        step
    }

    fn examine_associate_response(&mut self, apdu: &[u8]) -> Result<AssociationStep> {
        if let [tag, body @ ..] = apdu {
            if *tag == ApduTag::ExceptionResponse.as_u8() {
                return Ok(AssociationStep::Exception(ExceptionResponse::from_bytes(body)?));
            }
        }
        let aare = Aare::from_bytes(apdu)?;
        if !aare.is_accepted() {
            return Ok(AssociationStep::Rejected { result: aare.result, diagnostic: aare.diagnostic });
        }

        // An accepted association must be the one that was asked for. The ACSE fields are not
        // protected, so this does not authenticate the server; it stops a downgrade.
        let refused = |diagnostic| {
            Ok(AssociationStep::Rejected {
                result: AssociationResult::RejectedPermanent,
                diagnostic: Diagnostic::User(diagnostic),
            })
        };
        if aare.application_context != self.application_context() {
            return refused(crate::acse::UserDiagnostic::ApplicationContextNameNotSupported);
        }
        let mechanism = self.config.authentication.mechanism();
        if aare.mechanism_name.is_some_and(|got| got != mechanism) {
            return refused(crate::acse::UserDiagnostic::AuthenticationMechanismNameNotRecognised);
        }
        // The mechanism name is optional, and many meters leave it out for a password. A
        // high-level mechanism must be named: the next pass depends on it.
        if mechanism.is_high_level() && aare.mechanism_name.is_none() {
            return refused(crate::acse::UserDiagnostic::AuthenticationRequired);
        }

        let ciphered = !self.config.security.is_none();
        let hls = matches!(self.config.authentication, Authentication::HighGmac);
        let unexpected = || Error::new(ErrorKind::UnexpectedMessage, 0);
        let title = match aare.responding_ap_title.map(SystemTitle::from_slice) {
            Some(Ok(title)) => Some(title),
            // Without cryptography the title is only a label.
            _ if !ciphered && !hls => None,
            Some(Err(e)) => return Err(e),
            None => return Err(unexpected()),
        };
        // A server under this end's own title could be playing its own frames back to it.
        if (ciphered || hls) && title == self.config.system_title {
            return Err(unexpected());
        }

        let mut window = if title == self.server_system_title {
            self.peer_replay
        } else {
            ReplayWindow::new(self.config.replay_window)
        };
        let ctx = Incoming {
            peer: title,
            auth_key: self.protector.auth_key(),
            policy: self.config.security.global(),
            // An error discloses nothing and opens nothing, so it may be unprotected.
            plain_allowed: &[ApduTag::ConfirmedServiceError],
        };
        let mut buf = [0u8; 256];
        let user_info = aare.user_information.ok_or_else(unexpected)?;
        let (plain, _) = unprotect_apdu(&self.protector, &ctx, &mut window, user_info, &mut buf)?;
        let (tag, body) = plain.split_first().ok_or_else(unexpected)?;
        let mut response = match ApduTag::from_u8(*tag) {
            Some(ApduTag::InitiateResponse) => InitiateResponse::from_bytes(body)?,
            Some(ApduTag::ConfirmedServiceError) => {
                return Ok(AssociationStep::Rejected {
                    result: AssociationResult::RejectedPermanent,
                    diagnostic: aare.diagnostic,
                });
            }
            _ => return Err(unexpected()),
        };
        response.check_version()?;
        // A server cannot agree to what was not proposed.
        response.negotiated_conformance = self.config.conformance.negotiate(response.negotiated_conformance);
        if response.negotiated_conformance.is_empty() {
            return Err(Error::new(ErrorKind::InvalidValue, 0));
        }

        if hls {
            let challenge = aare.responding_authentication_value.ok_or_else(unexpected)?;
            if challenge.len() < 8 {
                return Err(Error::new(ErrorKind::InvalidLength, 0));
            }
            // Its own challenge back would let the server return the client's own proof.
            if challenge == self.client_challenge {
                return Err(unexpected());
            }
            self.server_challenge
                .get_mut(..challenge.len())
                .ok_or(Error::new(ErrorKind::InvalidLength, 0))?
                .copy_from_slice(challenge);
            self.server_challenge_len = challenge.len();
        }
        self.server_system_title = title;
        self.peer_replay = window;
        self.negotiated = Some(response);
        Ok(if hls { AssociationStep::HlsReplyRequired } else { AssociationStep::Established })
    }

    /// Build the request that answers the server's challenge.
    ///
    /// # Errors
    /// When no challenge is outstanding, or the invocation counter is exhausted.
    pub fn hls_reply_request(&mut self, out: &mut [u8]) -> Result<usize> {
        if self.state != SessionState::AuthenticatingHls {
            return Err(Error::new(ErrorKind::UnexpectedMessage, 0));
        }
        let mut reply = [0u8; 17];
        self.protector.hls_gmac_response(
            &self.config.system_title.unwrap_or_default(),
            self.provider().next_counter()?,
            self.auth_key()?,
            self.server_challenge.get(..self.server_challenge_len).unwrap_or(&[]),
            &mut reply,
        )?;
        let request = ActionRequest::Normal {
            invoke_id: self.next_invoke_id(),
            descriptor: MethodDescriptor::new(15, self.config.association, 1),
            parameters: Some(Data::OctetString(&reply)),
        };
        self.send(&Apdu::ActionRequest(request), out)
    }

    /// Consume the server's answer to the HLS reply.
    ///
    /// # Errors
    /// [`ErrorKind::BadTag`] when the server's proof is wrong: it does not hold the key.
    /// Any error closes the session.
    pub fn handle_hls_reply_response(&mut self, apdu: &[u8]) -> Result<AssociationStep> {
        if self.state != SessionState::AuthenticatingHls {
            return Err(Error::new(ErrorKind::UnexpectedMessage, 0));
        }
        let step = self.examine_hls_reply_response(apdu);
        if matches!(step, Ok(AssociationStep::Established)) {
            self.state = SessionState::Associated;
        } else {
            self.end(SessionState::Closed);
        }
        step
    }

    fn examine_hls_reply_response(&mut self, apdu: &[u8]) -> Result<AssociationStep> {
        let unexpected = || Error::new(ErrorKind::UnexpectedMessage, 0);
        let mut buf = [0u8; 512];
        let plain = self.unprotect_into(apdu, &mut buf)?;
        let response = match Apdu::from_bytes(plain)? {
            Apdu::ActionResponse(ActionResponse::Normal { response, .. }) => response,
            Apdu::ExceptionResponse(e) => return Ok(AssociationStep::Exception(e)),
            _ => return Err(unexpected()),
        };
        if !response.result.is_success() {
            return Ok(AssociationStep::Rejected {
                result: AssociationResult::RejectedPermanent,
                diagnostic: Diagnostic::User(crate::acse::UserDiagnostic::AuthenticationFailure),
            });
        }
        let proof = response
            .return_parameters
            .and_then(|p| p.value().ok())
            .and_then(|d| d.as_bytes())
            .ok_or_else(unexpected)?;
        let peer = self.server_system_title.ok_or_else(unexpected)?;
        self.protector.verify_hls_gmac(&peer, self.auth_key()?, &self.client_challenge, proof)?;
        Ok(AssociationStep::Established)
    }

    /// Leave the association for `state`, forgetting its key and its challenges.
    fn end(&mut self, state: SessionState) {
        self.state = state;
        self.pending = None;
        self.gbt_rx = None;
        self.negotiated = None;
        self.protector.set_dedicated_key(None);
        self.client_challenge = [0; CHALLENGE_LEN];
        self.server_challenge = [0; 64];
        self.server_challenge_len = 0;
    }

    /// Build a GET request for one attribute.
    ///
    /// # Errors
    /// When the association is not open, when the server did not agree to GET, or when
    /// the buffer is too small.
    pub fn get_request(
        &mut self,
        descriptor: AttributeDescriptor,
        access: Option<SelectiveAccess<'_>>,
        out: &mut [u8],
    ) -> Result<usize> {
        self.require_associated()?;
        self.require_conformance(Conformance::GET)?;
        if access.is_some() {
            self.require_conformance(Conformance::SELECTIVE_ACCESS)?;
        }
        let request = GetRequest::Normal { invoke_id: self.begin(Service::Get), descriptor, access };
        self.send(&Apdu::GetRequest(request), out)
    }

    /// Build a GET request for an attribute of a typed class.
    ///
    /// # Errors
    /// As [`ClientSession::get_request`].
    pub fn get<C: InterfaceClass>(
        &mut self,
        logical_name: Obis,
        attribute: i8,
        out: &mut [u8],
    ) -> Result<usize> {
        self.get_request(AttributeDescriptor::new(C::CLASS_ID, logical_name, attribute), None, out)
    }

    /// Build a GET request for several attributes at once.
    ///
    /// One round trip instead of one per attribute. On a GPRS or LPWAN link the round
    /// trip dominates everything else, so reading thirty registers one at a time is not
    /// thirty times the bytes — it is thirty times the latency, which is the difference
    /// between a meter read taking a second and taking a minute.
    ///
    /// Each item gets its own result: a list where one attribute is unreadable comes
    /// back with a value for the others and a [`DataAccessResult`] in that one's place,
    /// so a single denied object does not lose the whole read.
    ///
    /// # Errors
    /// When the association is not open, when the server did not agree to
    /// [`Conformance::GET`] or [`Conformance::MULTIPLE_REFERENCES`], when the list is
    /// empty, or when a buffer is too small.
    pub fn get_request_with_list(
        &mut self,
        items: &[AttributeDescriptorWithSelection<'_>],
        out: &mut [u8],
    ) -> Result<usize> {
        self.require_associated()?;
        self.require_conformance(Conformance::GET)?;
        self.require_conformance(Conformance::MULTIPLE_REFERENCES)?;
        if items.is_empty() {
            // An empty list is a request for nothing that still costs a round trip.
            return Err(Error::new(ErrorKind::InvalidValue, 0));
        }
        if items.iter().any(|i| i.access.is_some()) {
            self.require_conformance(Conformance::SELECTIVE_ACCESS)?;
        }

        // The elements are encoded into a local buffer and handed over as raw bytes,
        // because `List` is a borrowed view: it never owns what it describes.
        let mut encoded = [0u8; N];
        let mut lw = SliceWriter::new(&mut encoded);
        for item in items {
            item.encode(&mut lw)?;
        }
        let n = lw.written();
        let request = GetRequest::WithList {
            invoke_id: self.begin(Service::Get),
            list: List::from_raw(items.len(), &encoded[..n]),
        };
        self.send(&Apdu::GetRequest(request), out)
    }

    /// Build the request for the next block of a long response.
    ///
    /// `block_number` acknowledges the block just received; the server answers with the
    /// one after it. The request carries the invoke id of the read it is continuing, not
    /// a fresh one — a `get-request-next` is part of an invocation already in flight,
    /// and giving it a new id asks the server about something it has never been asked.
    ///
    /// # Errors
    /// When the association is not open, when no request is outstanding to continue, or
    /// when the buffer is too small.
    pub fn get_next_block_request(&mut self, block_number: u32, out: &mut [u8]) -> Result<usize> {
        self.require_associated()?;
        let invoke_id = self.continuing(Service::Get)?;
        let request = GetRequest::Next { invoke_id, block_number };
        let n = self.send(&Apdu::GetRequest(request), out)?;
        self.want(block_number);
        Ok(n)
    }

    /// Build a SET request.
    ///
    /// # Errors
    /// When the association is not open, when the server did not agree to SET, or when
    /// the buffer is too small.
    pub fn set_request(
        &mut self,
        descriptor: AttributeDescriptor,
        access: Option<SelectiveAccess<'_>>,
        value: Data<'_>,
        out: &mut [u8],
    ) -> Result<usize> {
        self.require_associated()?;
        self.require_conformance(Conformance::SET)?;
        if access.is_some() {
            self.require_conformance(Conformance::SELECTIVE_ACCESS)?;
        }
        let request = SetRequest::Normal { invoke_id: self.begin(Service::Set), descriptor, access, value };
        self.send(&Apdu::SetRequest(request), out)
    }

    /// Write several attributes in one exchange, one result each.
    ///
    /// The values are positional: value *i* is written to attribute *i*. A server
    /// answers with one [`DataAccessResult`] per item, so a single refused write does
    /// not lose the batch.
    ///
    /// # Errors
    /// When the association is not open, when the server did not agree to
    /// [`Conformance::SET`] or [`Conformance::MULTIPLE_REFERENCES`], when the two lists
    /// are different lengths, or when a buffer is too small.
    pub fn set_request_with_list(
        &mut self,
        items: &[AttributeDescriptorWithSelection<'_>],
        values: &[Data<'_>],
        out: &mut [u8],
    ) -> Result<usize> {
        self.require_associated()?;
        self.require_conformance(Conformance::SET)?;
        self.require_conformance(Conformance::MULTIPLE_REFERENCES)?;
        if items.is_empty() || items.len() != values.len() {
            return Err(Error::new(ErrorKind::InvalidValue, 0));
        }
        if items.iter().any(|i| i.access.is_some()) {
            self.require_conformance(Conformance::SELECTIVE_ACCESS)?;
        }

        // Both lists are encoded into one buffer, back to back, because `List` is a
        // borrowed view that never owns what it describes.
        let mut encoded = [0u8; N];
        let mut lw = SliceWriter::new(&mut encoded);
        for item in items {
            item.encode(&mut lw)?;
        }
        let descriptors_end = lw.written();
        for value in values {
            value.encode(&mut lw)?;
        }
        let end = lw.written();
        let request = SetRequest::WithList {
            invoke_id: self.begin(Service::Set),
            descriptors: List::from_raw(items.len(), encoded.get(..descriptors_end).unwrap_or(&[])),
            values: List::from_raw(values.len(), encoded.get(descriptors_end..end).unwrap_or(&[])),
        };
        self.send(&Apdu::SetRequest(request), out)
    }

    /// Invoke several methods in one exchange, one result each.
    ///
    /// The parameters are positional: parameter *i* goes to method *i*, and a method that
    /// takes none gets `null-data` in its slot. The answer is a
    /// [`Response::ActionResults`] with one outcome per method, so a method that refuses
    /// does not lose the batch — which matters more here than for a read, because a batch
    /// that opened a breaker and then failed would otherwise report only the failure.
    ///
    /// # Errors
    /// When the association is not open, when the server did not agree to
    /// [`Conformance::ACTION`] or [`Conformance::MULTIPLE_REFERENCES`], when the two
    /// lists are different lengths, or when a buffer is too small.
    pub fn action_request_with_list(
        &mut self,
        descriptors: &[MethodDescriptor],
        parameters: &[Option<Data<'_>>],
        out: &mut [u8],
    ) -> Result<usize> {
        self.require_associated()?;
        self.require_conformance(Conformance::ACTION)?;
        self.require_conformance(Conformance::MULTIPLE_REFERENCES)?;
        if descriptors.is_empty()
            || descriptors.len() != parameters.len()
            || descriptors.len() > crate::xdlms::MAX_ACCESS_ITEMS
        {
            return Err(Error::new(ErrorKind::InvalidValue, 0));
        }

        let mut encoded = [0u8; N];
        let mut lw = SliceWriter::new(&mut encoded);
        for d in descriptors {
            d.encode(&mut lw)?;
        }
        let descriptors_end = lw.written();
        for p in parameters {
            p.unwrap_or(Data::Null).encode(&mut lw)?;
        }
        let end = lw.written();
        let request = ActionRequest::WithList {
            invoke_id: self.begin(Service::Action),
            descriptors: List::from_raw(descriptors.len(), encoded.get(..descriptors_end).unwrap_or(&[])),
            parameters: List::from_raw(parameters.len(), encoded.get(descriptors_end..end).unwrap_or(&[])),
        };
        self.send(&Apdu::ActionRequest(request), out)
    }

    /// Begin writing several attributes whose values together exceed the PDU size.
    ///
    /// `values` is the **encoded** `value-list` — a count prefix and one `Data` per
    /// attribute, which is exactly what [`ClientSession::encode_value_list`] produces —
    /// and it stays the caller's, as every other long value does.
    ///
    /// # Errors
    /// When the association is not open, or the server did not agree to
    /// [`Conformance::MULTIPLE_REFERENCES`] and
    /// [`Conformance::BLOCK_TRANSFER_WITH_SET_OR_WRITE`].
    pub fn set_transfer_with_list<'v>(
        &mut self,
        items: &'v [AttributeDescriptorWithSelection<'v>],
        values: &'v [u8],
        scratch: &'v mut [u8],
    ) -> Result<BlockSender<'v>> {
        self.require_associated()?;
        self.require_conformance(Conformance::SET)?;
        self.require_conformance(Conformance::MULTIPLE_REFERENCES)?;
        self.require_conformance(Conformance::BLOCK_TRANSFER_WITH_SET_OR_WRITE)?;
        if items.is_empty() || items.len() > crate::xdlms::MAX_ACCESS_ITEMS {
            return Err(Error::new(ErrorKind::InvalidValue, 0));
        }
        // The descriptor list rides in the first block, so it counts against the
        // fragment size the same way a single write's selector does.
        let mut lw = SliceWriter::new(scratch);
        for item in items {
            item.encode(&mut lw)?;
        }
        let n = lw.written();
        let list = List::from_raw(items.len(), lw.finish().get(..n).unwrap_or(&[]));
        let extra = list.encoded_len();
        Ok(BlockSender {
            target: BlockTarget::AttributeList(list),
            bytes: values,
            sent: 0,
            block: 0,
            fragment: self.max_fragment(extra)?,
        })
    }

    /// Encode a `value-list` for [`ClientSession::set_transfer_with_list`].
    ///
    /// A free function on the session rather than a method on a list type, because what
    /// it produces is the *field* — count prefix included — and that is the thing the
    /// blocks carry.
    ///
    /// # Errors
    /// When `out` is too small.
    pub fn encode_value_list(values: &[Data<'_>], out: &mut [u8]) -> Result<usize> {
        let mut w = SliceWriter::new(out);
        w.write_length(values.len())?;
        for v in values {
            v.encode(&mut w)?;
        }
        Ok(w.written())
    }

    /// Begin writing a value larger than the negotiated PDU size.
    ///
    /// `value` is the **encoded** attribute value, and it stays the caller's: how large
    /// a value a deployment writes is not a decision for this crate, and a session that
    /// buffered it would put a ceiling on it that nothing in the standard has. Drive the
    /// transfer with [`ClientSession::next_block_request`] until it reports done.
    ///
    /// # Errors
    /// When the association is not open, or the server did not agree to
    /// [`Conformance::BLOCK_TRANSFER_WITH_SET_OR_WRITE`].
    pub fn set_transfer<'v>(
        &mut self,
        descriptor: AttributeDescriptor,
        access: Option<SelectiveAccess<'v>>,
        value: &'v [u8],
    ) -> Result<BlockSender<'v>> {
        self.require_associated()?;
        self.require_conformance(Conformance::SET)?;
        self.require_conformance(Conformance::BLOCK_TRANSFER_WITH_SET_OR_WRITE)?;
        let extra = access.map_or(0, |a| a.encoded_len());
        Ok(BlockSender {
            target: BlockTarget::Attribute { descriptor, access },
            bytes: value,
            sent: 0,
            block: 0,
            fragment: self.max_fragment(extra)?,
        })
    }

    /// Begin invoking a method whose parameter is larger than the negotiated PDU size.
    ///
    /// # Errors
    /// When the association is not open, or the server did not agree to
    /// [`Conformance::BLOCK_TRANSFER_WITH_ACTION`].
    pub fn action_transfer<'v>(
        &mut self,
        descriptor: MethodDescriptor,
        parameters: &'v [u8],
    ) -> Result<BlockSender<'v>> {
        self.require_associated()?;
        self.require_conformance(Conformance::ACTION)?;
        self.require_conformance(Conformance::BLOCK_TRANSFER_WITH_ACTION)?;
        Ok(BlockSender {
            target: BlockTarget::Method(descriptor),
            bytes: parameters,
            sent: 0,
            block: 0,
            fragment: self.max_fragment(0)?,
        })
    }

    /// Emit the next block of a transfer started with [`ClientSession::set_transfer`] or
    /// [`ClientSession::action_transfer`].
    ///
    /// Every block of one transfer carries the same invoke id: a fresh one names a
    /// different invocation, and a server that checks refuses it while one that does not
    /// writes the fragment into something else.
    ///
    /// # Errors
    /// When the transfer is already finished, or the buffer is too small.
    pub fn next_block_request(&mut self, sender: &mut BlockSender<'_>, out: &mut [u8]) -> Result<usize> {
        self.require_associated()?;
        if sender.is_done() {
            return Err(Error::new(ErrorKind::UnexpectedMessage, 0));
        }
        let first = sender.block == 0;
        let service = match sender.target {
            BlockTarget::Method(_) => Service::Action,
            BlockTarget::Attribute { .. } | BlockTarget::AttributeList(_) => Service::Set,
        };
        let invoke_id = if first { self.begin(service) } else { self.continuing(service)? };
        let end = sender.sent.saturating_add(sender.fragment.get()).min(sender.bytes.len());
        let raw_data = sender.bytes.get(sender.sent..end).unwrap_or(&[]);
        let last_block = end == sender.bytes.len();
        let block_number = sender.block.saturating_add(1);
        let block = DataBlockSA { last_block, block_number, raw_data };

        let apdu = match (first, sender.target) {
            (true, BlockTarget::Attribute { descriptor, access }) => {
                Apdu::SetRequest(SetRequest::WithFirstDataBlock { invoke_id, descriptor, access, block })
            }
            (false, BlockTarget::Attribute { .. }) => {
                Apdu::SetRequest(SetRequest::WithDataBlock { invoke_id, block })
            }
            (true, BlockTarget::Method(descriptor)) => {
                Apdu::ActionRequest(ActionRequest::WithFirstPblock { invoke_id, descriptor, block })
            }
            (false, BlockTarget::Method(_)) => {
                Apdu::ActionRequest(ActionRequest::WithPblock { invoke_id, block })
            }
            (true, BlockTarget::AttributeList(descriptors)) => {
                Apdu::SetRequest(SetRequest::WithListAndFirstDataBlock { invoke_id, descriptors, block })
            }
            (false, BlockTarget::AttributeList(_)) => {
                Apdu::SetRequest(SetRequest::WithDataBlock { invoke_id, block })
            }
        };
        let n = self.send(&apdu, out)?;
        sender.sent = end;
        sender.block = block_number;
        if let Some(p) = &mut self.pending {
            p.sent = block_number;
        }
        Ok(n)
    }

    /// Ask for the next block of a long ACTION *result*.
    ///
    /// The counterpart of [`ClientSession::get_next_block_request`] for a method that
    /// returns more than one APDU can carry.
    ///
    /// # Errors
    /// When the association is not open, or no invocation is outstanding.
    pub fn action_next_block_request(&mut self, block_number: u32, out: &mut [u8]) -> Result<usize> {
        self.require_associated()?;
        let invoke_id = self.continuing(Service::Action)?;
        let request = ActionRequest::NextPblock { invoke_id, block_number };
        let n = self.send(&Apdu::ActionRequest(request), out)?;
        self.want(block_number);
        Ok(n)
    }

    /// The server was told that result block `received` arrived.
    fn want(&mut self, received: u32) {
        if let Some(p) = &mut self.pending {
            p.wanted = received.saturating_add(1);
        }
    }

    /// Read, write and invoke in one exchange — the ACCESS service.
    ///
    /// This is what a battery-powered device on a low-power network uses: the cost there
    /// is round trips, not bytes, and ACCESS is the only service that mixes the three
    /// operations into one. It has no ciphered tag of its own, so in a protected
    /// association it travels inside `general-glo-ciphering` and needs
    /// [`Conformance::GENERAL_PROTECTION`] as well as [`Conformance::ACCESS`].
    ///
    /// The answer comes back as [`Response::Access`], positionally: entry *i* of the
    /// result list is the outcome of item *i*, and entry *i* of the data list is what it
    /// produced — `null-data` for a write, and for a read that failed.
    ///
    /// # Errors
    /// When the association is not open, when the server did not agree to
    /// [`Conformance::ACCESS`], when `items` is empty, or when a buffer is too small.
    pub fn access_request(&mut self, items: &[AccessItem<'_>], out: &mut [u8]) -> Result<usize> {
        self.require_associated()?;
        self.require_conformance(Conformance::ACCESS)?;
        if items.is_empty() || items.len() > crate::xdlms::MAX_ACCESS_ITEMS {
            return Err(Error::new(ErrorKind::InvalidValue, 0));
        }

        let mut encoded = [0u8; N];
        let mut lw = SliceWriter::new(&mut encoded);
        for item in items {
            item.specification().encode(&mut lw)?;
        }
        let spec_end = lw.written();
        // One data entry per specification entry, in order. A GET contributes
        // `null-data`, which is what keeps the three lists aligned by position.
        for item in items {
            match item {
                AccessItem::Get { .. } => Data::Null.encode(&mut lw)?,
                AccessItem::Set { value, .. } => value.encode(&mut lw)?,
                AccessItem::Action { parameters, .. } => {
                    parameters.unwrap_or(Data::Null).encode(&mut lw)?;
                }
            }
        }
        let end = lw.written();

        let request = crate::xdlms::AccessRequest {
            long_invoke_id: self.begin_access(),
            date_time: crate::xdlms::OptionalDateTime(None),
            specification: List::from_raw(items.len(), encoded.get(..spec_end).unwrap_or(&[])),
            data: List::from_raw(items.len(), encoded.get(spec_end..end).unwrap_or(&[])),
        };
        self.send(&Apdu::AccessRequest(request), out)
    }

    /// Read attributes by **short name** — the legacy addressing mode.
    ///
    /// One entry per thing to read, answered by a [`Response::ReadResults`] with one
    /// result in the same position. A short name is an object's base name plus an
    /// offset; [`crate::cosem::ShortName`] computes one, and the base names come from
    /// the meter's own `Association SN` object list.
    ///
    /// Short-name referencing is a property of the *association*, not of a request:
    /// set [`ClientConfig::referencing`] to [`Referencing::ShortName`] so the AARQ
    /// proposes the short-name application context. A meter that answered a
    /// logical-name association with short names would be answering a different
    /// question, so this refuses to send one into the wrong context.
    ///
    /// # Errors
    /// When the association is not open or is not a short-name one, when the server did
    /// not agree to [`Conformance::READ`], when the list is empty, or when a buffer is
    /// too small.
    #[cfg(feature = "sn")]
    pub fn read_request(
        &mut self,
        items: &[crate::xdlms::VariableAccess<'_>],
        out: &mut [u8],
    ) -> Result<usize> {
        self.require_associated()?;
        self.require_short_name()?;
        self.require_conformance(Conformance::READ)?;
        if items.is_empty() {
            return Err(Error::new(ErrorKind::InvalidValue, 0));
        }
        let mut encoded = [0u8; N];
        let mut lw = SliceWriter::new(&mut encoded);
        for item in items {
            item.encode(&mut lw)?;
        }
        let n = lw.written();
        let request = crate::xdlms::ReadRequest {
            specification: List::from_raw(items.len(), encoded.get(..n).unwrap_or(&[])),
        };
        self.expect(Service::Read, 0);
        self.send(&Apdu::ReadRequest(request), out)
    }

    /// Ask for the next block of a long short-name read.
    ///
    /// `block_number` acknowledges the block just received. Unlike the logical-name
    /// services this is an ordinary read entry rather than a form of its own, which is
    /// why it takes the same path.
    ///
    /// # Errors
    /// As [`ClientSession::read_request`].
    #[cfg(feature = "sn")]
    pub fn read_next_block_request(&mut self, block_number: u16, out: &mut [u8]) -> Result<usize> {
        self.read_request(&[crate::xdlms::VariableAccess::BlockNumber(block_number)], out)
    }

    /// Write attributes by **short name**.
    ///
    /// The two lists are positional: value *i* goes to entry *i*. The answer is a
    /// [`Response::WriteResults`] with one outcome per entry, so a single refused write
    /// does not lose the batch.
    ///
    /// # Errors
    /// When the association is not open or is not a short-name one, when the server did
    /// not agree to [`Conformance::WRITE`], when the two lists are different lengths, or
    /// when a buffer is too small.
    #[cfg(feature = "sn")]
    pub fn write_request(
        &mut self,
        items: &[crate::xdlms::VariableAccess<'_>],
        values: &[Data<'_>],
        out: &mut [u8],
    ) -> Result<usize> {
        self.require_short_name_write(Conformance::WRITE, items, values)?;
        // Both lists go into one local buffer, back to back, because `List` is a
        // borrowed view that never owns what it describes — and a local rather than a
        // field of the session, so building the APDU afterwards does not conflict with
        // it.
        let mut encoded = [0u8; N];
        let mut lw = SliceWriter::new(&mut encoded);
        for item in items {
            item.encode(&mut lw)?;
        }
        let spec_end = lw.written();
        for value in values {
            value.encode(&mut lw)?;
        }
        let end = lw.written();
        let request = crate::xdlms::WriteRequest {
            specification: List::from_raw(items.len(), encoded.get(..spec_end).unwrap_or(&[])),
            values: List::from_raw(values.len(), encoded.get(spec_end..end).unwrap_or(&[])),
        };
        self.expect(Service::Write, 0);
        self.send(&Apdu::WriteRequest(request), out)
    }

    /// The same write, with no answer expected.
    ///
    /// `unconfirmed-write` is a distinct service rather than a flag on the confirmed one,
    /// and this is a distinct method for the same reason: a caller that sends one must
    /// not then wait for a reply. It costs [`Conformance::UNCONFIRMED_WRITE`] rather than
    /// [`Conformance::WRITE`].
    ///
    /// # Errors
    /// As [`ClientSession::write_request`].
    #[cfg(feature = "sn")]
    pub fn unconfirmed_write_request(
        &mut self,
        items: &[crate::xdlms::VariableAccess<'_>],
        values: &[Data<'_>],
        out: &mut [u8],
    ) -> Result<usize> {
        self.require_short_name_write(Conformance::UNCONFIRMED_WRITE, items, values)?;
        let mut encoded = [0u8; N];
        let mut lw = SliceWriter::new(&mut encoded);
        for item in items {
            item.encode(&mut lw)?;
        }
        let spec_end = lw.written();
        for value in values {
            value.encode(&mut lw)?;
        }
        let end = lw.written();
        let request = crate::xdlms::WriteRequest {
            specification: List::from_raw(items.len(), encoded.get(..spec_end).unwrap_or(&[])),
            values: List::from_raw(values.len(), encoded.get(spec_end..end).unwrap_or(&[])),
        };
        self.gbt_rx = None;
        self.pending = None;
        self.send(&Apdu::UnconfirmedWriteRequest(request), out)
    }

    /// The checks both short-name writes share.
    #[cfg(feature = "sn")]
    fn require_short_name_write(
        &self,
        service: Conformance,
        items: &[crate::xdlms::VariableAccess<'_>],
        values: &[Data<'_>],
    ) -> Result<()> {
        self.require_associated()?;
        self.require_short_name()?;
        self.require_conformance(service)?;
        if items.is_empty() || items.len() != values.len() {
            return Err(Error::new(ErrorKind::InvalidValue, 0));
        }
        Ok(())
    }

    /// Build an ACTION request.
    ///
    /// # Errors
    /// When the association is not open, when the server did not agree to ACTION, or
    /// when the buffer is too small.
    pub fn action_request(
        &mut self,
        descriptor: MethodDescriptor,
        parameters: Option<Data<'_>>,
        out: &mut [u8],
    ) -> Result<usize> {
        self.require_associated()?;
        self.require_conformance(Conformance::ACTION)?;
        let request =
            ActionRequest::Normal { invoke_id: self.begin(Service::Action), descriptor, parameters };
        self.send(&Apdu::ActionRequest(request), out)
    }

    /// Build the request that releases the association.
    ///
    /// In a ciphered association it carries a protected InitiateRequest, which proves to the
    /// server who is releasing.
    ///
    /// # Errors
    /// When no association is open, the buffer is too small, or the invocation counter is
    /// exhausted.
    pub fn release_request(&mut self, out: &mut [u8]) -> Result<usize> {
        self.require_associated()?;
        let mut user_info = [0u8; 160];
        let user_information = if self.config.security.is_none() {
            None
        } else {
            let n = self.initiate_request(&mut user_info)?;
            user_info.get(..n)
        };
        let rlrq = Rlrq { reason: Some(ReleaseReason::Normal), user_information };
        let mut w = SliceWriter::new(out);
        rlrq.encode(&mut w)?;
        self.state = SessionState::Releasing;
        self.gbt_rx = None;
        self.pending = None;
        Ok(w.written())
    }

    /// Check a release response and end the session. Its user information is verified when
    /// present; a response without any is accepted, because many servers send none and
    /// nothing is lost by believing a forged one.
    fn handle_release_response(&mut self, rlre: &Rlre<'_>) -> Result<Response<'static>> {
        if self.state != SessionState::Releasing {
            return Err(Error::new(ErrorKind::UnexpectedMessage, 0));
        }
        if let (false, Some(proof)) = (self.config.security.is_none(), rlre.user_information) {
            let ctx = Incoming {
                peer: self.server_system_title,
                auth_key: self.protector.auth_key(),
                policy: self.config.security.global(),
                plain_allowed: &[],
            };
            let mut buf = [0u8; 256];
            unprotect_apdu(&self.protector, &ctx, &mut self.peer_replay, proof, &mut buf)?;
        }
        self.end(SessionState::Closed);
        Ok(Response::Released { reason: rlre.reason })
    }

    /// Consume a response APDU.
    ///
    /// `buf` receives the unprotected APDU, and the returned [`Response`] borrows from
    /// it. That is why it is a parameter: the caller decides where a decrypted APDU
    /// lives, and it lives no longer than the caller lets it.
    ///
    /// **General block transfer.** A response the server sends as GBT arrives one block
    /// per call. Each block is gathered into `buf`, so pass **the same buffer** for every
    /// block of one response, large enough for the whole protected response. Until it is
    /// complete the answer is [`Response::Pending`] (receive again) or
    /// [`Response::Acknowledge`] (send its bytes, then receive again); then it is the
    /// response itself. The [`Client`](crate::client::Client) driver does all of this.
    ///
    /// **Late and unsolicited APDUs.** [`Response::Stale`] and [`Response::Notification`]
    /// may come at any time, between the blocks of a response too. They leave the request
    /// in flight as it was: receive again.
    ///
    /// # Errors
    /// When the APDU is malformed, protected more weakly than the policy demands, or
    /// not a response at all; when a GBT response outgrows `buf`.
    pub fn handle_response<'b>(&mut self, apdu: &[u8], buf: &'b mut [u8]) -> Result<Response<'b>> {
        self.handle_response_bytes(apdu, buf).map(|(response, _)| response)
    }

    // The driver also needs the authenticated plaintext to copy the exact wire value.
    pub(super) fn handle_response_bytes<'b>(
        &mut self,
        apdu: &[u8],
        buf: &'b mut [u8],
    ) -> Result<(Response<'b>, &'b [u8])> {
        let plain: &'b [u8] = if apdu.first() == Some(&ApduTag::GeneralBlockTransfer.as_u8()) {
            match self.take_gbt_block(apdu, buf)? {
                GbtStep::Answer(r) => return Ok((r, &[])),
                GbtStep::Complete(range) => {
                    let done: &'b [u8] = buf;
                    done.get(range).ok_or(Error::new(ErrorKind::InvalidLength, 0))?
                }
            }
        } else {
            if self.is_unprotected_push(apdu) {
                return Ok((Response::Stale, &[]));
            }
            // Blocks gathered so far stay where they are until this APDU proves to be the
            // answer.
            let gathered = self.gbt_rx.as_ref().map_or(0, GbtRecvCursor::len);
            let free = buf.get_mut(gathered..).ok_or(Error::new(ErrorKind::InvalidLength, 0))?;
            self.unprotect_into(apdu, free)?
        };
        let decoded = Apdu::from_bytes(plain)?;
        if let Some(n) = notification(&decoded) {
            return Ok((Response::Notification(n), plain));
        }
        if !self.is_answer(&decoded) {
            return Ok((Response::Stale, plain));
        }
        self.gbt_rx = None;
        let response = match decoded {
            Apdu::GetResponse(GetResponse::Normal { result, .. }) => match result.value() {
                Ok(d) => Response::Data(d),
                Err(e) => Response::DataError(e),
            },
            Apdu::GetResponse(GetResponse::WithList { results, .. }) => Response::DataList(results),
            Apdu::GetResponse(GetResponse::WithDataBlock { block, .. }) => match block.result {
                Ok(data) => Response::Block { last: block.last_block, number: block.block_number, data },
                Err(e) => Response::DataError(e),
            },
            Apdu::SetResponse(
                SetResponse::Normal { result, .. } | SetResponse::LastDataBlock { result, .. },
            ) => {
                if result.is_success() {
                    Response::Ok
                } else {
                    Response::DataError(result)
                }
            }
            Apdu::SetResponse(SetResponse::DataBlock { block_number, .. }) => {
                Response::BlockAccepted { number: block_number }
            }
            Apdu::SetResponse(
                SetResponse::WithList { results, .. } | SetResponse::LastDataBlockWithList { results, .. },
            ) => Response::ResultList(results),
            Apdu::ActionResponse(ActionResponse::Normal { response, .. }) => Response::ActionResult {
                result: response.result,
                value: response.return_parameters.map(GetDataResult::value),
            },
            Apdu::ActionResponse(ActionResponse::NextPblock { block_number, .. }) => {
                Response::BlockAccepted { number: block_number }
            }
            Apdu::ActionResponse(ActionResponse::WithList { responses, .. }) => {
                Response::ActionResults(responses)
            }
            Apdu::ActionResponse(ActionResponse::WithPblock { block, .. }) => {
                Response::Block { last: block.last_block, number: block.block_number, data: block.raw_data }
            }
            Apdu::AccessResponse(r) => Response::Access { data: r.data, results: r.response_specification },
            #[cfg(feature = "sn")]
            Apdu::ReadResponse(r) => Response::ReadResults(r.results),
            #[cfg(feature = "sn")]
            Apdu::WriteResponse(r) => Response::WriteResults(r.results),
            Apdu::ExceptionResponse(e) => Response::Exception(e),
            Apdu::Rlre(rlre) => self.handle_release_response(&rlre)?,
            _ => return Err(Error::new(ErrorKind::UnexpectedMessage, 0)),
        };
        if !matches!(response, Response::Block { last: false, .. } | Response::BlockAccepted { .. }) {
            self.pending = None;
        }
        Ok((response, plain))
    }

    /// A notification that came with no protection into an association that demands it.
    fn is_unprotected_push(&self, apdu: &[u8]) -> bool {
        !self.config.security.is_none()
            && matches!(
                apdu.first().copied().and_then(ApduTag::from_u8),
                Some(
                    ApduTag::DataNotification
                        | ApduTag::EventNotificationRequest
                        | ApduTag::InformationReportRequest
                )
            )
    }

    /// Whether a response answers the request in flight. An APDU that is not a response
    /// at all counts as one, and is refused by name.
    fn is_answer(&self, apdu: &Apdu<'_>) -> bool {
        // The parts of the record the response names: service, invoke id, the request
        // block it acknowledges and the result block it carries.
        let (service, id, sent, wanted) = match apdu {
            Apdu::GetResponse(r) => match *r {
                GetResponse::Normal { invoke_id, .. } | GetResponse::WithList { invoke_id, .. } => {
                    (Service::Get, u32::from(invoke_id.id()), None, None)
                }
                GetResponse::WithDataBlock { invoke_id, block } => {
                    // A refusal ends the transfer whichever block it names.
                    let number = block.result.is_ok().then_some(block.block_number);
                    (Service::Get, u32::from(invoke_id.id()), None, number)
                }
            },
            Apdu::SetResponse(r) => match *r {
                SetResponse::Normal { invoke_id, .. } | SetResponse::WithList { invoke_id, .. } => {
                    (Service::Set, u32::from(invoke_id.id()), None, None)
                }
                SetResponse::DataBlock { invoke_id, block_number }
                | SetResponse::LastDataBlock { invoke_id, block_number, .. }
                | SetResponse::LastDataBlockWithList { invoke_id, block_number, .. } => {
                    (Service::Set, u32::from(invoke_id.id()), Some(block_number), None)
                }
            },
            Apdu::ActionResponse(r) => match *r {
                ActionResponse::Normal { invoke_id, .. } | ActionResponse::WithList { invoke_id, .. } => {
                    (Service::Action, u32::from(invoke_id.id()), None, None)
                }
                ActionResponse::NextPblock { invoke_id, block_number } => {
                    (Service::Action, u32::from(invoke_id.id()), Some(block_number), None)
                }
                ActionResponse::WithPblock { invoke_id, block } => {
                    (Service::Action, u32::from(invoke_id.id()), None, Some(block.block_number))
                }
            },
            Apdu::AccessResponse(r) => (Service::Access, r.long_invoke_id.id(), None, None),
            #[cfg(feature = "sn")]
            Apdu::ReadResponse(_) => (Service::Read, 0, None, None),
            #[cfg(feature = "sn")]
            Apdu::WriteResponse(_) => (Service::Write, 0, None, None),
            #[cfg(feature = "sn")]
            Apdu::InformationReportRequest(_) => return false,
            Apdu::Rlre(_) => return self.state == SessionState::Releasing,
            _ => return true,
        };
        self.pending.is_some_and(|p| {
            p.service == service
                && p.invoke_id == id
                && sent.is_none_or(|n| n == p.sent)
                && wanted.is_none_or(|n| n == p.wanted)
        })
    }

    /// False when a late reply cannot be told from the one that is awaited.
    #[cfg(feature = "std")]
    pub(super) fn numbers_requests(&self) -> bool {
        self.config.referencing == Referencing::LogicalName && self.state != SessionState::Releasing
    }

    #[cfg(feature = "std")]
    pub(super) fn abandon(&mut self) {
        self.end(SessionState::Closed);
    }

    #[cfg(feature = "std")]
    pub(super) fn received_gbt_bytes(&self) -> usize {
        self.gbt_rx.as_ref().map_or(0, GbtRecvCursor::len)
    }

    /// Encode an APDU, protecting it when the policy says so.
    fn send(&mut self, apdu: &Apdu<'_>, out: &mut [u8]) -> Result<usize> {
        let mut w = SliceWriter::new(&mut self.scratch);
        apdu.encode(&mut w)?;
        let plain_len = w.written();
        self.send_plain(plain_len, out)
    }

    /// Protect and emit whatever the first `plain_len` bytes of the scratch buffer hold.
    fn send_plain(&mut self, plain_len: usize, out: &mut [u8]) -> Result<usize> {
        if self.config.security.is_none() {
            let mut w = SliceWriter::new(out);
            w.write_bytes(self.scratch.get(..plain_len).unwrap_or(&[]))?;
            return Ok(w.written());
        }
        let ctx = Outgoing {
            system_title: self.config.system_title.ok_or(Error::new(ErrorKind::UnexpectedMessage, 0))?,
            invocation_counter: self.provider().next_counter()?,
            auth_key: self.protector.auth_key(),
            policy: self.protector.policy(),
            general_allowed: self.general_protection_agreed(),
        };
        let plain = self.scratch.get(..plain_len).unwrap_or(&[]);
        protect_apdu(&self.protector, &ctx, plain, out)
    }

    /// Take one general-block-transfer APDU of a response.
    ///
    /// Blocks are gathered into `buf` — the caller's, and the same one on every call of a
    /// transfer — and protection comes off the whole response once, in place, with the same
    /// policy check as a single APDU: a block is never decrypted alone, and a plaintext
    /// response smuggled in blocks into a ciphered association is refused as a downgrade.
    fn take_gbt_block(&mut self, apdu: &[u8], buf: &mut [u8]) -> Result<GbtStep> {
        if self.state != SessionState::Associated {
            return Err(Error::new(ErrorKind::UnexpectedMessage, 0));
        }
        let Apdu::GeneralBlockTransfer(block) = Apdu::from_bytes(apdu)? else {
            return Err(Error::new(ErrorKind::UnexpectedMessage, 0));
        };
        if block.is_acknowledgement() {
            return Ok(GbtStep::Answer(Response::BlocksAcked {
                acked: block.block_number_ack,
                window: block.control.window(),
            }));
        }
        let mut cursor = match self.gbt_rx {
            Some(c) => c,
            None if block.block_number == 1 => GbtRecvCursor::new(self.config.gbt_window),
            // The rest of a transfer that was given up.
            None => return Ok(GbtStep::Answer(Response::Stale)),
        };
        let action = match cursor.push(buf, &block) {
            Ok(a) => a,
            Err(e) => {
                self.gbt_rx = None;
                return Err(e);
            }
        };
        match action {
            GbtAction::Await => {
                self.gbt_rx = Some(cursor);
                Ok(GbtStep::Answer(Response::Pending))
            }
            GbtAction::Acknowledge => {
                self.gbt_rx = Some(cursor);
                Ok(GbtStep::Answer(Response::Acknowledge(GbtAck::new(
                    cursor.acknowledged(),
                    cursor.window(),
                )?)))
            }
            GbtAction::Complete => {
                self.gbt_rx = None;
                let ctx = Incoming {
                    peer: self.server_system_title,
                    auth_key: self.protector.auth_key(),
                    policy: self.protector.policy(),
                    plain_allowed: PLAIN_FROM_SERVER,
                };
                let range =
                    unprotect_apdu_in_place(&self.protector, &ctx, &mut self.peer_replay, buf, cursor.len())?;
                // A reassembled response may not itself be another block transfer.
                if buf.get(range.start) == Some(&ApduTag::GeneralBlockTransfer.as_u8()) {
                    return Err(Error::new(ErrorKind::UnexpectedMessage, 0));
                }
                Ok(GbtStep::Complete(range))
            }
        }
    }

    /// True while a response is arriving as general block transfer.
    #[must_use]
    pub const fn is_receiving_blocks(&self) -> bool {
        self.gbt_rx.is_some()
    }

    /// Remove protection from an incoming APDU, if it has any.
    fn unprotect_into<'b>(&mut self, apdu: &[u8], buf: &'b mut [u8]) -> Result<&'b [u8]> {
        let ctx = Incoming {
            peer: self.server_system_title,
            auth_key: self.protector.auth_key(),
            policy: self.protector.policy(),
            plain_allowed: PLAIN_FROM_SERVER,
        };
        unprotect_apdu(&self.protector, &ctx, &mut self.peer_replay, apdu, buf).map(|(plain, _)| plain)
    }

    fn auth_key(&self) -> Result<&[u8]> {
        self.protector.auth_key().ok_or(Error::new(ErrorKind::Unsupported, 0))
    }

    /// Refuse a short-name service in an association that named objects the other way.
    ///
    /// The referencing mode is chosen once, in the application context the AARQ
    /// proposes; a `read-request` sent into a logical-name association asks a question
    /// the peer has not agreed to answer, and a peer that answered anyway would be
    /// answering a different one.
    #[cfg(feature = "sn")]
    fn require_short_name(&self) -> Result<()> {
        if self.config.referencing == Referencing::ShortName {
            Ok(())
        } else {
            Err(Error::new(ErrorKind::UnexpectedMessage, 0))
        }
    }

    fn require_associated(&self) -> Result<()> {
        if self.state == SessionState::Associated {
            Ok(())
        } else {
            Err(Error::new(ErrorKind::UnexpectedMessage, 0))
        }
    }

    /// Whether `general-glo-ciphering` may be used, which the peer has to have agreed
    /// to: it is the `general-protection` bit of the conformance block and nothing else.
    fn general_protection_agreed(&self) -> bool {
        self.negotiated
            .as_ref()
            .is_some_and(|n| n.negotiated_conformance.contains(Conformance::GENERAL_PROTECTION))
    }

    fn require_conformance(&self, required: Conformance) -> Result<()> {
        match &self.negotiated {
            Some(n) => n.negotiated_conformance.require(required),
            None => Err(Error::new(ErrorKind::UnexpectedMessage, 0)),
        }
    }
}

/// Gathers the fragments of a blocked response into one value.
///
/// A response too large for the negotiated PDU size arrives as a run of
/// `get-response-with-datablock` APDUs, each carrying a slice of the encoded value.
/// Only the concatenation is decodable: a fragment boundary falls wherever the server's
/// buffer ran out, which is very often in the middle of a length prefix.
///
/// The buffer is the caller's: how large a load profile may be is a property of the
/// deployment, not a decision for this crate.
///
/// ```
/// use dlms_cosem_kit::client::BlockCollector;
///
/// let mut storage = [0u8; 64];
/// let mut blocks = BlockCollector::new(&mut storage);
/// blocks.push(1, &[0x02, 0x02, 0x11])?;   // a structure of two, first field…
/// blocks.push(2, &[0x07, 0x11, 0x09])?;   // …split mid-value
/// let value = blocks.value()?;
/// assert_eq!(value.as_structure().unwrap().len(), 2);
/// # Ok::<(), dlms_cosem_kit::Error>(())
/// ```
#[derive(Debug)]
pub struct BlockCollector<'a> {
    buf: &'a mut [u8],
    len: usize,
    last_block: u32,
}

impl<'a> BlockCollector<'a> {
    /// A collector filling `buf`.
    ///
    /// `buf` must be large enough for the whole encoded value; the largest attribute a
    /// meter will return is a profile buffer, and its size is a property of the meter
    /// rather than of the protocol.
    #[must_use]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, len: 0, last_block: 0 }
    }

    /// Append one block.
    ///
    /// Block numbers must arrive consecutively from one. That check is not bookkeeping:
    /// a duplicated or reordered fragment concatenated in the wrong place produces a
    /// byte string that very often still *decodes*, into a value that is simply wrong —
    /// a meter reading no error ever attaches to.
    ///
    /// # Errors
    /// [`ErrorKind::UnexpectedMessage`] when `block_number` is not the one expected;
    /// [`ErrorKind::BufferTooSmall`] when the value does not fit.
    pub fn push(&mut self, block_number: u32, data: &[u8]) -> Result<()> {
        if block_number != self.last_block.saturating_add(1) {
            return Err(Error::new(ErrorKind::UnexpectedMessage, self.len));
        }
        let end = self.len.checked_add(data.len()).ok_or(Error::new(ErrorKind::InvalidLength, self.len))?;
        let capacity = self.buf.len();
        let at = self.len;
        let slot = self
            .buf
            .get_mut(at..end)
            .ok_or(Error::new(ErrorKind::BufferTooSmall { needed: end.saturating_sub(capacity) }, at))?;
        slot.copy_from_slice(data);
        self.len = end;
        self.last_block = block_number;
        Ok(())
    }

    /// The number of the last block accepted; zero before the first.
    ///
    /// This is what [`ClientSession::get_next_block_request`] acknowledges.
    #[must_use]
    pub const fn last_block(&self) -> u32 {
        self.last_block
    }

    /// How many bytes have been gathered.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// True before any block has been pushed.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// The bytes gathered so far.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.buf.get(..self.len).unwrap_or(&[])
    }

    /// Decode what has been gathered.
    ///
    /// # Errors
    /// Whatever decoding the value returns — including [`ErrorKind::Truncated`] if this
    /// is called before the last block has arrived.
    pub fn value(&self) -> Result<Data<'_>> {
        Data::from_bytes(self.bytes())
    }

    /// Decode what has been gathered as the result list of a `get-request-with-list`.
    ///
    /// A blocked response carries the encoded body of whichever response form it is, so
    /// the fragments of a list read reassemble into a list rather than into a value.
    /// Calling the wrong one of this and [`BlockCollector::value`] is a decode error,
    /// not a wrong answer.
    ///
    /// # Errors
    /// Whatever decoding the list returns.
    pub fn results(&self) -> Result<List<'_, GetDataResult<'_>>> {
        List::from_bytes(self.bytes())
    }

    /// Forget everything, ready for another read into the same buffer.
    pub const fn reset(&mut self) {
        self.len = 0;
        self.last_block = 0;
    }
}

/// The notification an APDU is, if it is one.
const fn notification<'a>(apdu: &Apdu<'a>) -> Option<Notification<'a>> {
    match *apdu {
        Apdu::DataNotification(n) => Some(Notification::Data(n)),
        Apdu::EventNotification(n) => Some(Notification::Event(n)),
        _ => None,
    }
}

/// Which service a [`BlockSender`] is feeding.
#[derive(Debug, Clone, Copy, PartialEq)]
enum BlockTarget<'a> {
    /// A SET: the first block carries the attribute descriptor and any selector.
    Attribute { descriptor: AttributeDescriptor, access: Option<SelectiveAccess<'a>> },
    /// An ACTION: the first block carries the method descriptor.
    Method(MethodDescriptor),
    /// A batched SET: the first block carries the whole attribute list.
    AttributeList(List<'a, AttributeDescriptorWithSelection<'a>>),
}

/// A value going out block by block, because it is larger than one APDU can carry.
///
/// The mirror of [`BlockCollector`]: that one gathers a long *response*, this one emits a
/// long *request*. The bytes stay the caller's in both directions, for the same reason —
/// how large a value a deployment writes is a property of the deployment, and a session
/// that buffered it would put a ceiling on it that nothing in the standard has.
///
/// Every block of one transfer carries the same invoke id, which the session keeps.
#[derive(Debug, Clone, Copy)]
pub struct BlockSender<'a> {
    target: BlockTarget<'a>,
    bytes: &'a [u8],
    sent: usize,
    block: u32,
    /// Non-zero by construction: a `div_ceil` by a plain `usize` leaves a
    /// divide-by-zero panic path in the object code, and a fragment of zero would in
    /// any case never finish.
    fragment: core::num::NonZeroUsize,
}

impl BlockSender<'_> {
    /// True when every block has gone out.
    #[must_use]
    pub const fn is_done(&self) -> bool {
        self.block > 0 && self.sent >= self.bytes.len()
    }

    /// How many bytes are still to go.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.bytes.len().saturating_sub(self.sent)
    }

    /// The number of the last block emitted; zero before the first.
    #[must_use]
    pub const fn block(&self) -> u32 {
        self.block
    }

    /// How many blocks this transfer will take in total.
    #[must_use]
    pub const fn blocks(&self) -> usize {
        // An empty value is still one block: it has to be sent for the server to learn
        // that it is the last one.
        let n = self.bytes.len().div_ceil(self.fragment.get());
        if n == 0 { 1 } else { n }
    }
}

/// One operation inside an [`ClientSession::access_request`].
///
/// ACCESS is the only service that mixes reads, writes and invocations into a single
/// exchange, which is what makes it the right one for a link where a round trip costs
/// more than a kilobyte.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum AccessItem<'a> {
    /// Read an attribute.
    Get {
        /// Which attribute.
        descriptor: AttributeDescriptor,
        /// Which part of it.
        access: Option<SelectiveAccess<'a>>,
    },
    /// Write an attribute.
    Set {
        /// Which attribute.
        descriptor: AttributeDescriptor,
        /// Which part of it.
        access: Option<SelectiveAccess<'a>>,
        /// The new value.
        value: Data<'a>,
    },
    /// Invoke a method.
    Action {
        /// Which method.
        descriptor: MethodDescriptor,
        /// Its parameter, if it takes one.
        parameters: Option<Data<'a>>,
    },
}

impl<'a> AccessItem<'a> {
    fn specification(&self) -> AccessRequestSpecification<'a> {
        match *self {
            Self::Get { descriptor, access: None } => AccessRequestSpecification::Get(descriptor),
            Self::Get { descriptor, access: Some(access) } => {
                AccessRequestSpecification::GetWithSelection { descriptor, access }
            }
            Self::Set { descriptor, access: None, .. } => AccessRequestSpecification::Set(descriptor),
            Self::Set { descriptor, access: Some(access), .. } => {
                AccessRequestSpecification::SetWithSelection { descriptor, access }
            }
            Self::Action { descriptor, .. } => AccessRequestSpecification::Action(descriptor),
        }
    }
}
