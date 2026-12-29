//! Opening, authenticating and releasing the association.

use crate::acse::{
    Aare, Aarq, ApplicationContext, AssociationResult, Diagnostic, Referencing, ReleaseResponseReason, Rlre,
    Rlrq, UserDiagnostic,
};
use crate::axdr::Data;
use crate::codec::{Decode, Encode, ErrorKind, Result, SliceWriter, Writer};
use crate::security::keys::Wiped;
use crate::security::wrap::{Incoming, unprotect_apdu};
use crate::security::{Authentication, CryptoProvider, Key, ReplayWindow, SystemTitle, constant_time_eq};
use crate::xdlms::{
    ActionResponse, ActionResponseWithOptionalData, ActionResult, Apdu, ApduTag, Conformance, DLMS_VERSION,
    GetDataResult, InitiateRequest, InitiateResponse, InvokeId, MethodDescriptor, ServiceError, StateError,
};

use super::{AuditEvent, ObjectStore, Server, ServerState, Transfer, seal};

/// The smallest response size a client may ask for: a protected HLS proof, which has no
/// block form, needs 48 bytes.
const MIN_RESPONSE: usize = 48;

/// The length of the challenge this end sends.
const CHALLENGE_LEN: usize = 16;

/// Everything that lives exactly as long as one association.
#[derive(Debug, Clone, Copy)]
pub(super) struct Association {
    pub(super) state: ServerState,
    pub(super) peer: Option<SystemTitle>,
    client_challenge: [u8; 64],
    client_challenge_len: usize,
    server_challenge: [u8; CHALLENGE_LEN],
    pub(super) negotiated: Conformance,
    /// The longest APDU the client accepts.
    pub(super) max_reply: usize,
}

impl Association {
    pub(super) const IDLE: Self = Self {
        state: ServerState::Idle,
        peer: None,
        client_challenge: [0; 64],
        client_challenge_len: 0,
        server_challenge: [0; CHALLENGE_LEN],
        negotiated: Conformance::empty(),
        max_reply: usize::MAX,
    };
}

/// Why an association is refused.
enum Refusal {
    /// An ACSE diagnostic.
    User(UserDiagnostic),
    /// An xDLMS `initiateError`, carried in the user information.
    Initiate(InitiateError),
    /// A spent invocation counter; carries the one expected next.
    Replay(u32),
    /// This end cannot serve it now: no entropy, no counter, no room for another client.
    Unable,
}

/// The `initiate` codes of a `ServiceError`.
#[derive(Clone, Copy)]
enum InitiateError {
    Other = 0,
    VersionTooLow = 1,
    IncompatibleConformance = 2,
    PduSizeTooShort = 3,
}

impl<S: ObjectStore, P: CryptoProvider, const N: usize> Server<S, P, N> {
    /// Forget everything scoped to one association.
    pub(super) fn close(&mut self, event: AuditEvent) {
        if self.association.state != ServerState::Idle {
            self.store.audit(event);
        }
        self.association = Association::IDLE;
        self.protector.set_dedicated_key(None);
        self.transfer = Transfer::Idle;
    }

    /// Answer an association request.
    ///
    /// Any request closes what was open, however it ends. The new association exists only
    /// once its answer has been encoded.
    pub(super) fn handle_aarq(&mut self, apdu: &[u8], out: &mut [u8]) -> Result<usize> {
        self.close(AuditEvent::Abandoned);
        let Ok(aarq) = Aarq::from_bytes(apdu) else {
            let context =
                ApplicationContext::for_referencing(self.config.referencing, !self.config.security.is_none());
            return self.refuse(context, &Refusal::User(UserDiagnostic::NoReasonGiven), out);
        };
        let context = aarq.application_context;
        let (association, dedicated) = match self.examine(&aarq) {
            Ok(v) => v,
            Err(refusal) => return self.refuse(context, &refusal, out),
        };
        let mut buf = [0u8; 64];
        let Ok(n) = self.initiate_response(association.negotiated, &mut buf) else {
            return self.refuse(context, &Refusal::Unable, out);
        };

        let mechanism = self.config.authentication.mechanism();
        let hls = association.state == ServerState::AwaitingHlsReply;
        let named = mechanism.arc() != 0;
        let aare = Aare {
            application_context: context,
            result: AssociationResult::Accepted,
            diagnostic: Diagnostic::User(UserDiagnostic::Null),
            responding_ap_title: self.config.system_title.as_ref().map(|t| &t.0[..]),
            responder_acse_requirements: named,
            mechanism_name: named.then_some(mechanism),
            responding_authentication_value: hls.then_some(&association.server_challenge[..]),
            user_information: Some(buf.get(..n).unwrap_or(&[])),
        };
        let mut w = SliceWriter::new(out);
        aare.encode(&mut w)?;
        let len = w.written();

        self.association = association;
        self.protector.set_dedicated_key(dedicated);
        if !hls {
            self.audit_associated();
        }
        Ok(len)
    }

    /// Decide on an association request. Changes nothing but the replay window of a client
    /// whose tag has verified.
    fn examine(&mut self, aarq: &Aarq<'_>) -> core::result::Result<(Association, Option<Key>), Refusal> {
        let ciphered = !self.config.security.is_none();
        if aarq.application_context != ApplicationContext::for_referencing(self.config.referencing, ciphered)
        {
            return Err(Refusal::User(UserDiagnostic::ApplicationContextNameNotSupported));
        }
        let wanted = self.config.authentication.mechanism();
        let offered = aarq.mechanism_name.unwrap_or(crate::acse::AuthMechanism::None);
        if offered != wanted {
            return Err(Refusal::User(if offered.arc() == 0 {
                UserDiagnostic::AuthenticationMechanismNameRequired
            } else {
                UserDiagnostic::AuthenticationMechanismNameNotRecognised
            }));
        }

        let mut association = Association { state: ServerState::Associated, ..Association::IDLE };
        let hls = matches!(self.config.authentication, Authentication::HighGmac);
        if ciphered || hls {
            // A client under this end's own title could send this end's own frames back.
            let title = aarq
                .calling_ap_title
                .and_then(|t| SystemTitle::from_slice(t).ok())
                .filter(|t| Some(*t) != self.config.system_title)
                .ok_or(Refusal::User(UserDiagnostic::CallingApTitleNotRecognised))?;
            association.peer = Some(title);
        }
        let failed = Refusal::User(UserDiagnostic::AuthenticationFailure);
        match &self.config.authentication {
            Authentication::None => {}
            Authentication::Low(password) => {
                let given = aarq.calling_authentication_value.unwrap_or(&[]);
                if !constant_time_eq(password.expose(), given) {
                    return Err(failed);
                }
            }
            Authentication::HighGmac => {
                let challenge = aarq.calling_authentication_value.unwrap_or(&[]);
                if challenge.len() < 8 {
                    return Err(failed);
                }
                association
                    .client_challenge
                    .get_mut(..challenge.len())
                    .ok_or(failed)?
                    .copy_from_slice(challenge);
                association.client_challenge_len = challenge.len();
                self.protector
                    .provider()
                    .random(&mut association.server_challenge)
                    .map_err(|_| Refusal::Unable)?;
                association.state = ServerState::AwaitingHlsReply;
            }
        }

        let mut buf = Wiped::<256>::new();
        let user_information = aarq.user_information.ok_or(Refusal::Initiate(InitiateError::Other))?;
        let plain = self.open_initiate(association.peer, user_information, &mut buf)?;
        let dedicated = self.negotiate(plain, &mut association)?;
        Ok((association, dedicated))
    }

    /// Take the protection off an InitiateRequest, which is always under the global key set.
    fn open_initiate<'b>(
        &mut self,
        peer: Option<SystemTitle>,
        apdu: &[u8],
        buf: &'b mut [u8],
    ) -> core::result::Result<&'b [u8], Refusal> {
        let policy = self.config.security;
        let mut window = peer
            .and_then(|t| self.peers.window_mut(t).copied())
            .unwrap_or_else(|| ReplayWindow::new(self.config.replay_window));
        let ctx = Incoming { peer, auth_key: self.protector.auth_key(), policy, plain_allowed: &[] };
        let (plain, _) =
            unprotect_apdu(&self.protector, &ctx, &mut window, apdu, buf).map_err(|e| match e.kind {
                ErrorKind::Replay => Refusal::Replay(window.expected_next()),
                _ => Refusal::User(UserDiagnostic::AuthenticationFailure),
            })?;
        if let (Some(title), false) = (peer, policy.is_none()) {
            self.peers.store(title, window).map_err(|_| Refusal::Unable)?;
        }
        Ok(plain)
    }

    /// Settle conformance, sizes and the dedicated key from a plain InitiateRequest.
    fn negotiate(
        &self,
        plain: &[u8],
        association: &mut Association,
    ) -> core::result::Result<Option<Key>, Refusal> {
        let other = || Refusal::Initiate(InitiateError::Other);
        let init = plain
            .strip_prefix(&[ApduTag::InitiateRequest.as_u8()])
            .and_then(|body| InitiateRequest::from_bytes(body).ok())
            .ok_or_else(other)?;
        if init.proposed_dlms_version < DLMS_VERSION {
            return Err(Refusal::Initiate(InitiateError::VersionTooLow));
        }

        // The context binds the association to one set of services.
        let (services, foreign) = match self.config.referencing {
            Referencing::LogicalName => (LN_SERVICES, SN_SERVICES),
            Referencing::ShortName => (SN_SERVICES, LN_SERVICES),
        };
        let mut agreed = self.config.conformance.negotiate(init.proposed_conformance).difference(foreign);
        if !self.config.security.is_none() && !agreed.contains(Conformance::GENERAL_PROTECTION) {
            // An access-response can only be protected by the general wrapper.
            agreed = agreed.difference(Conformance::ACCESS);
        }
        if !agreed.intersects(services) {
            return Err(Refusal::Initiate(InitiateError::IncompatibleConformance));
        }
        association.negotiated = agreed;

        association.max_reply = init.max_response_len().unwrap_or(usize::MAX);
        if association.max_reply < MIN_RESPONSE {
            return Err(Refusal::Initiate(InitiateError::PduSizeTooShort));
        }

        init.dedicated_key
            .map(|key| {
                let suite = self.config.security.suite;
                if self.config.security.is_none() || key.len() != suite.key_len() {
                    return Err(other());
                }
                Key::from_slice(key).map_err(|_| other())
            })
            .transpose()
    }

    /// Encode this end's InitiateResponse, protected when the association is ciphered.
    fn initiate_response(&self, negotiated: Conformance, out: &mut [u8]) -> Result<usize> {
        let response = InitiateResponse {
            negotiated_conformance: negotiated,
            server_max_receive_pdu_size: self.config.max_pdu_size,
            vaa_name: vaa_name(self.config.referencing),
            ..Default::default()
        };
        let mut plain = [0u8; 32];
        let mut w = SliceWriter::new(&mut plain);
        w.write_u8(ApduTag::InitiateResponse.as_u8())?;
        response.encode(&mut w)?;
        let n = w.written();
        let policy = self.config.security;
        let counter = if policy.is_none() { 0 } else { self.protector.provider().next_counter()? };
        let title = self.config.system_title.unwrap_or_default();
        seal(&self.protector, title, policy, false, counter, plain.get(..n).unwrap_or(&[]), out)
    }

    fn audit_associated(&mut self) {
        self.store.audit(AuditEvent::Associated {
            mechanism: self.config.authentication.mechanism(),
            ciphered: !self.config.security.is_none(),
        });
    }

    fn refuse(&mut self, context: ApplicationContext, refusal: &Refusal, out: &mut [u8]) -> Result<usize> {
        let mut result = AssociationResult::RejectedPermanent;
        let mut error = None;
        let diagnostic = match *refusal {
            Refusal::User(d) => d,
            Refusal::Replay(_) => UserDiagnostic::AuthenticationFailure,
            Refusal::Unable => {
                result = AssociationResult::RejectedTransient;
                UserDiagnostic::NoReasonGiven
            }
            Refusal::Initiate(code) => {
                // confirmedServiceError, initiateError [1], initiate [6], code.
                error = Some([ApduTag::ConfirmedServiceError.as_u8(), 1, 6, code as u8]);
                UserDiagnostic::NoReasonGiven
            }
        };
        self.store.audit(AuditEvent::AssociationRefused { diagnostic });
        if let Refusal::Replay(expected) = *refusal {
            // The commonest cause is a client that restarted from an old counter, and only
            // this answer tells it which value to move to.
            return Self::counter_exception(expected, out);
        }
        let aare = Aare {
            // The context the client asked for, so that it can tell a refusal from a downgrade.
            application_context: context,
            result,
            diagnostic: Diagnostic::User(diagnostic),
            responding_ap_title: self.config.system_title.as_ref().map(|t| &t.0[..]),
            user_information: error.as_ref().map(|e| &e[..]),
            ..Default::default()
        };
        let mut w = SliceWriter::new(out);
        aare.encode(&mut w)?;
        Ok(w.written())
    }

    /// The client's answer to the challenge, and this end's answer to the client's.
    ///
    /// The client has one attempt: a wrong proof ends the association.
    pub(super) fn handle_hls_reply(
        &mut self,
        invoke_id: InvokeId,
        descriptor: MethodDescriptor,
        parameters: Option<Data<'_>>,
        out: &mut [u8],
    ) -> Result<usize> {
        // Any Association LN instance: a client may name the current one or its own.
        let [a, b, c, d, _, f] = *descriptor.instance_id.as_bytes();
        let is_reply =
            descriptor.class_id == 15 && descriptor.method_id == 1 && [a, b, c, d, f] == [0, 0, 40, 0, 255];
        let (true, Some(proof), Some(peer), Some(title)) = (
            is_reply,
            parameters.and_then(|p| p.as_bytes()),
            self.association.peer,
            self.config.system_title,
        ) else {
            return self.exception(StateError::ServiceNotAllowed, ServiceError::OperationNotPossible, out);
        };
        let auth_key = self.protector.auth_key().unwrap_or(&[]);
        let challenge = self.association.server_challenge;
        let mut reply = [0u8; 17];
        let mut result = ActionResult::ReadWriteDenied;
        if self.protector.verify_hls_gmac(&peer, auth_key, &challenge, proof).is_ok() {
            let theirs =
                self.association.client_challenge.get(..self.association.client_challenge_len).unwrap_or(&[]);
            let answered = self.protector.provider().next_counter().and_then(|counter| {
                self.protector.hls_gmac_response(&title, counter, auth_key, theirs, &mut reply)
            });
            result = match answered {
                Ok(()) => ActionResult::Success,
                Err(_) => ActionResult::TemporaryFailure,
            };
        }
        let success = result.is_success();
        let response = ActionResponse::Normal {
            invoke_id,
            response: ActionResponseWithOptionalData {
                result,
                return_parameters: success.then_some(GetDataResult::Data(Data::OctetString(&reply))),
            },
        };
        let sent = self.send(&Apdu::ActionResponse(response), out);
        if success && sent.is_ok() {
            self.association.state = ServerState::Associated;
            self.audit_associated();
        } else {
            self.close(AuditEvent::AssociationRefused { diagnostic: UserDiagnostic::AuthenticationFailure });
        }
        sent
    }

    /// Answer a release request.
    ///
    /// A request that carries a protected InitiateRequest is verified, answered in kind, and
    /// refused when it does not verify. A bare one is honoured too: many clients send
    /// nothing else, and whoever can forge one can also drop the link or send an AARQ, so
    /// insisting would protect nothing.
    pub(super) fn handle_release(&mut self, apdu: &[u8], out: &mut [u8]) -> Result<usize> {
        let Ok(rlrq) = Rlrq::from_bytes(apdu) else {
            return self.exception(StateError::ServiceNotAllowed, ServiceError::OtherReason, out);
        };
        let open = self.association.state != ServerState::Idle;
        let proof = rlrq.user_information.filter(|_| open && !self.config.security.is_none());
        let mut buf = [0u8; 64];
        let mut len = None;
        if let Some(proof) = proof {
            let mut plain = Wiped::<256>::new();
            match self.open_initiate(self.association.peer, proof, &mut plain) {
                Ok([tag, ..]) if *tag == ApduTag::InitiateRequest.as_u8() => {}
                Err(Refusal::Replay(expected)) => return Self::counter_exception(expected, out),
                _ => {
                    return self.exception(
                        StateError::ServiceNotAllowed,
                        ServiceError::DecipheringError,
                        out,
                    );
                }
            }
            // Without a counter left the release must still work, so it goes out bare.
            len = self.initiate_response(self.association.negotiated, &mut buf).ok();
        }
        let rlre = Rlre {
            reason: Some(ReleaseResponseReason::Normal),
            user_information: len.and_then(|n| buf.get(..n)),
        };
        let mut w = SliceWriter::new(out);
        rlre.encode(&mut w)?;
        let n = w.written();
        self.close(AuditEvent::Released);
        Ok(n)
    }

    /// Refuse a spent counter, naming the one expected next. Always bare: a peer whose
    /// counter is wrong must be able to read it, and counters travel in the clear anyway.
    pub(super) fn counter_exception(expected: u32, out: &mut [u8]) -> Result<usize> {
        Self::bare_exception(
            StateError::ServiceNotAllowed,
            ServiceError::InvocationCounterError,
            Some(expected),
            out,
        )
    }
}

/// The services only a logical-name association has.
const LN_SERVICES: Conformance =
    Conformance::GET.union(Conformance::SET).union(Conformance::ACTION).union(Conformance::ACCESS);

/// The services only a short-name association has.
const SN_SERVICES: Conformance = Conformance::READ
    .union(Conformance::WRITE)
    .union(Conformance::UNCONFIRMED_WRITE)
    .union(Conformance::PARAMETERIZED_ACCESS);

/// The name an association reports for its referencing mode: `0x0007` for logical names,
/// the base name of the current association object for short ones.
const fn vaa_name(referencing: Referencing) -> u16 {
    match referencing {
        Referencing::LogicalName => crate::xdlms::VAA_NAME_LN,
        #[cfg(feature = "sn")]
        Referencing::ShortName => crate::xdlms::CURRENT_ASSOCIATION_SN,
        // Refused when the server is built.
        #[cfg(not(feature = "sn"))]
        Referencing::ShortName => crate::xdlms::VAA_NAME_LN,
    }
}
