//! What an attacker, a careless peer or a wrong configuration must not achieve.

#![cfg(all(feature = "client", feature = "server", feature = "suite0"))]

use dlms_cosem_kit::acse::{
    Aare, Aarq, ApplicationContext, AssociationResult, AuthMechanism, Diagnostic, Referencing, Rlrq,
    UserDiagnostic,
};
use dlms_cosem_kit::axdr::Data;
use dlms_cosem_kit::client::{
    AccessItem, AssociationStep, ClientConfig, ClientSession, Response, SessionState,
};
use dlms_cosem_kit::codec::{Decode, Encode, ErrorKind, SliceWriter, Writer};
use dlms_cosem_kit::cosem::{AttributeAccess, MethodAccess};
use dlms_cosem_kit::security::{
    Authentication, CryptoProvider, FixedRandom, KeyRing, Protector, RustCryptoProvider, Secret,
    SecurityPolicy, SecuritySuite, SystemTitle,
};
use dlms_cosem_kit::server::{
    AuditEvent, ObjectStore, PushSender, Server, ServerConfig, ServerState, StoreResult,
};
use dlms_cosem_kit::xdlms::AttributeDescriptorWithSelection;
use dlms_cosem_kit::xdlms::{
    AccessRequest, AccessRequestSpecification, AccessResponseSpecification, ActionResult,
    AttributeDescriptor, CipheredService, Conformance, DataAccessResult, GeneralGloCiphering,
    InitiateRequest, InitiateResponse, List, LongInvokeId, MethodDescriptor, OptionalDateTime,
    SelectiveAccess, ServiceError,
};
use dlms_cosem_kit::{Apdu, Obis};

const CLIENT: SystemTitle = SystemTitle::new(*b"CLI\0\0\0\0\x01");
const METER: SystemTitle = SystemTitle::new(*b"MMM\0\0\0\0\x01");
const BREAKER: Obis = Obis::new(0, 0, 96, 3, 10, 255);
const METHOD: MethodDescriptor = MethodDescriptor::new(70, BREAKER, 1);
const VALUE: AttributeDescriptor = AttributeDescriptor::new(1, BREAKER, 2);

const SELECTED: AttributeDescriptorWithSelection<'static> =
    AttributeDescriptorWithSelection { descriptor: VALUE, access: None };

type Provider = RustCryptoProvider<FixedRandom>;
type Client<'p> = ClientSession<&'p Provider>;
type Meter<'p> = Server<Store, &'p Provider>;

/// What a method does when it runs.
#[derive(Clone, Copy, PartialEq)]
enum Returns {
    Nothing,
    /// Claims a value and writes none.
    EmptyValue,
    #[cfg(feature = "sn")]
    Number,
    Long,
    Failure,
}

/// One object whose rights and behaviour a test chooses, counting what reaches it.
struct Store {
    attribute: AttributeAccess,
    method: MethodAccess,
    returns: Returns,
    reads: std::cell::Cell<u32>,
    writes: u32,
    runs: u32,
    trail: Vec<AuditEvent>,
}

impl Default for Store {
    fn default() -> Self {
        Self {
            attribute: AttributeAccess::READ | AttributeAccess::WRITE,
            method: MethodAccess::ACCESS,
            returns: Returns::Nothing,
            reads: std::cell::Cell::new(0),
            writes: 0,
            runs: 0,
            trail: Vec::new(),
        }
    }
}

impl ObjectStore for Store {
    fn get_attribute(
        &self,
        _: u16,
        _: Obis,
        _: i8,
        _: Option<SelectiveAccess<'_>>,
        w: &mut dyn Writer,
    ) -> StoreResult<()> {
        self.reads.set(self.reads.get() + 1);
        Data::Unsigned(42).encode(w).map_err(|_| DataAccessResult::OtherReason)
    }

    fn set_attribute(
        &mut self,
        _: u16,
        _: Obis,
        _: i8,
        _: Option<SelectiveAccess<'_>>,
        _: Data<'_>,
    ) -> StoreResult<()> {
        self.writes += 1;
        Ok(())
    }

    fn invoke_method(
        &mut self,
        _: u16,
        _: Obis,
        _: i8,
        _: Option<Data<'_>>,
        w: &mut dyn Writer,
    ) -> Result<bool, ActionResult> {
        self.runs += 1;
        let value = match self.returns {
            Returns::Nothing => return Ok(false),
            Returns::EmptyValue => return Ok(true),
            Returns::Failure => return Err(ActionResult::HardwareFault),
            #[cfg(feature = "sn")]
            Returns::Number => Data::DoubleLongUnsigned(9),
            Returns::Long => Data::OctetString(&[7; 300]),
        };
        value.encode(w).map(|()| true).map_err(|_| ActionResult::OtherReason)
    }

    fn attribute_access(&self, _: u16, _: Obis, _: i8) -> AttributeAccess {
        self.attribute
    }

    fn method_access(&self, _: u16, _: Obis, _: i8) -> MethodAccess {
        self.method
    }

    fn audit(&mut self, event: AuditEvent) {
        self.trail.push(event);
    }

    #[cfg(feature = "sn")]
    fn resolve_short_name(&self, name: u16) -> Option<dlms_cosem_kit::cosem::ShortNameTarget> {
        const NAMES: &[dlms_cosem_kit::cosem::ShortName] =
            &[dlms_cosem_kit::cosem::ShortName::new(0x0200, 70, BREAKER, 2).with_methods(0x28, 2)];
        dlms_cosem_kit::cosem::sn::resolve(NAMES, name)
    }
}

fn keys(seed: u8) -> Provider {
    RustCryptoProvider::new(KeyRing::new([1; 16], [2; 16]), FixedRandom(seed), 0)
}

fn sealed() -> SecurityPolicy {
    SecurityPolicy::authenticated_encrypted(SecuritySuite::Suite0)
}

fn password() -> Authentication {
    Authentication::low(b"password").unwrap()
}

fn client_config(authentication: Authentication, security: SecurityPolicy) -> ClientConfig {
    ClientConfig { system_title: Some(CLIENT), authentication, security, ..Default::default() }
}

fn meter_config(authentication: Authentication, security: SecurityPolicy) -> ServerConfig {
    ServerConfig { system_title: Some(METER), authentication, security, ..Default::default() }
}

fn bytes<T: Encode>(value: &T) -> Vec<u8> {
    let mut buf = [0u8; 2048];
    let mut w = SliceWriter::new(&mut buf);
    value.encode(&mut w).unwrap();
    w.as_slice().to_vec()
}

fn send(server: &mut Meter<'_>, apdu: &[u8]) -> Vec<u8> {
    let mut out = [0u8; 2048];
    let n = server.handle(apdu, &mut out).unwrap();
    out[..n].to_vec()
}

/// Run the handshake and return the AARQ that opened it.
fn associate(client: &mut Client<'_>, server: &mut Meter<'_>) -> Vec<u8> {
    let mut buf = [0u8; 1024];
    let n = client.associate_request(&mut buf).unwrap();
    let aarq = buf[..n].to_vec();
    let reply = send(server, &aarq);
    if client.handle_associate_response(&reply).unwrap() == AssociationStep::HlsReplyRequired {
        let n = client.hls_reply_request(&mut buf).unwrap();
        let reply = send(server, &buf[..n]);
        assert_eq!(client.handle_hls_reply_response(&reply), Ok(AssociationStep::Established));
    }
    assert_eq!(server.state(), ServerState::Associated);
    aarq
}

fn invoke(client: &mut Client<'_>) -> Vec<u8> {
    let mut buf = [0u8; 1024];
    let n = client.action_request(METHOD, None, &mut buf).unwrap();
    buf[..n].to_vec()
}

/// A plain InitiateRequest with this version, conformance and PDU size, as user information.
fn initiate(version: u8, conformance: Conformance, pdu: u16) -> Vec<u8> {
    let request = InitiateRequest {
        proposed_dlms_version: version,
        proposed_conformance: conformance,
        client_max_receive_pdu_size: pdu,
        ..Default::default()
    };
    [vec![0x01], bytes(&request)].concat()
}

/// `plain` in general-glo-ciphering from the client, under this counter.
fn from_client(plain: &[u8], invocation_counter: u32) -> Vec<u8> {
    let mut out = [0u8; 1024];
    let provider = keys(0);
    let payload = Protector::new(&provider, sealed())
        .protect(&CLIENT, invocation_counter, &[2; 16], plain, &mut out)
        .unwrap();
    let ciphered = CipheredService { security_control: sealed().control(), invocation_counter, payload };
    [vec![0xDB], bytes(&GeneralGloCiphering { system_title: CLIENT.as_bytes(), ciphered })].concat()
}

/// The exception every refusal here comes as: tag, state error, service error.
const NOT_ALLOWED: [u8; 3] = [0xD8, 0x01, 0x01];
const NOT_SUPPORTED: [u8; 3] = [0xD8, 0x02, 0x02];

// ---- replay and counters ---------------------------------------------------------------

/// Anyone can send an AARQ under any title. It must not make the server forget what the real
/// client has sent.
#[test]
fn a_forged_aarq_does_not_reopen_the_door_to_a_recorded_session() {
    let (a, b) = (keys(1), keys(2));
    let mut client: Client = ClientSession::new(client_config(password(), sealed()), &a).unwrap();
    let mut server: Meter = Server::new(meter_config(password(), sealed()), Store::default(), &b).unwrap();
    let aarq = associate(&mut client, &mut server);
    let action = invoke(&mut client);
    send(&mut server, &action);
    assert_eq!(server.store().runs, 1);
    server.reset();

    let forged = Aarq {
        application_context: ApplicationContext::LogicalNameCiphered,
        calling_ap_title: Some(b"EVIL0000"),
        mechanism_name: Some(AuthMechanism::Low),
        calling_authentication_value: Some(b"password"),
        user_information: Some(&[0x21, 0x06, 0x30, 0, 0, 0, 1, 0]),
        ..Default::default()
    };
    send(&mut server, &bytes(&forged));
    assert_eq!(server.peers().collect::<Vec<_>>(), [(CLIENT, 2)], "the forger is not remembered either");

    // The refusal names the counter to use: state 1, service 6, then the value.
    assert_eq!(send(&mut server, &aarq), [0xD8, 0x01, 0x06, 0, 0, 0, 3]);
    assert_eq!(send(&mut server, &action), NOT_ALLOWED);
    assert_eq!(server.store().runs, 1, "nothing ran a second time");
}

/// The servers of two logical devices and the push sender share a title and a key, so they
/// must never share a nonce.
#[test]
fn everything_on_one_provider_draws_from_one_counter() {
    let (a, b) = (keys(1), keys(2));
    let config = meter_config(password(), sealed());
    let mut one: Meter = Server::new(config.clone(), Store::default(), &b).unwrap();
    let mut two: Meter = Server::new(config, Store::default(), &b).unwrap();
    let mut push: PushSender<_> = PushSender::new(&b, METER, sealed()).unwrap();
    let mut client: Client = ClientSession::new(client_config(password(), sealed()), &a).unwrap();

    let mut counters = Vec::new();
    let mut buf = [0u8; 1024];
    for server in [&mut one, &mut two] {
        let n = client.associate_request(&mut buf).unwrap();
        let reply = send(server, &buf[..n]);
        // glo-initiate-response: tag, length, control, then the counter.
        let info = Aare::from_bytes(&reply).unwrap().user_information.unwrap();
        counters.push(info[3..7].to_vec());
    }
    push.notify(None, &Data::Unsigned(1), &mut buf).unwrap();
    // general-glo-ciphering: tag, title with its length, length, control, then the counter.
    counters.push(buf[12..16].to_vec());
    assert_eq!(counters, [[0, 0, 0, 1], [0, 0, 0, 2], [0, 0, 0, 3]]);
    assert_eq!(b.last_counter(), 3);
}

#[test]
fn a_full_peer_table_refuses_a_new_client_and_forgets_none() {
    let (a, b) = (keys(1), keys(2));
    let mut server: Meter = Server::new(meter_config(password(), sealed()), Store::default(), &b).unwrap();
    let known = |i: u8| SystemTitle::new([b'K', 0, 0, 0, 0, 0, 0, i]);
    for i in 0..8 {
        server.resume_peer(known(i), 100).unwrap();
    }
    assert!(server.resume_peer(known(8), 1).is_err());
    // Restoring a lower value never opens a window again.
    server.resume_peer(known(0), 5).unwrap();
    assert!(server.peers().all(|(_, highest)| highest == 100));

    let mut client: Client = ClientSession::new(client_config(password(), sealed()), &a).unwrap();
    let mut buf = [0u8; 1024];
    let n = client.associate_request(&mut buf).unwrap();
    let refusal = send(&mut server, &buf[..n]);
    match client.handle_associate_response(&refusal).unwrap() {
        AssociationStep::Rejected { result, .. } => assert_eq!(result, AssociationResult::RejectedTransient),
        other => panic!("{other:?}"),
    }
    assert_eq!(server.peers().count(), 8);

    server.forget_peer(known(3));
    associate(&mut client, &mut server);
}

/// An operation whose answer cannot be protected must not happen.
#[test]
fn an_exhausted_counter_refuses_before_anything_runs() {
    let (a, b) = (keys(1), keys(2));
    let mut client: Client = ClientSession::new(client_config(password(), sealed()), &a).unwrap();
    let mut server: Meter = Server::new(meter_config(password(), sealed()), Store::default(), &b).unwrap();
    associate(&mut client, &mut server);
    b.advance_counter_to(u32::MAX).unwrap();
    while b.next_counter().is_ok() {}
    assert_eq!(send(&mut server, &invoke(&mut client)), NOT_ALLOWED);
    assert_eq!(server.store().runs, 0);
}

// ---- the handshake ---------------------------------------------------------------------

/// A second AARQ ends the first association, whether or not it succeeds.
#[test]
fn a_refused_aarq_closes_the_association_that_was_open() {
    let (a, b) = (keys(1), keys(2));
    let mut client: Client = ClientSession::new(client_config(password(), SecurityPolicy::NONE), &a).unwrap();
    let mut server: Meter =
        Server::new(meter_config(password(), SecurityPolicy::NONE), Store::default(), &b).unwrap();
    for bad in [&[0x60, 0x00][..], &[0x60, 0x7F, 0x01], &bytes(&Aarq::default())] {
        associate(&mut client, &mut server);
        assert_eq!(send(&mut server, bad)[0], 0x61, "an AARE, whatever arrived");
        assert_eq!(server.state(), ServerState::Idle);
        assert_eq!(send(&mut server, &invoke(&mut client)), NOT_ALLOWED);
    }
    assert_eq!(server.store().runs, 0);
}

/// The error codes are those of the xDLMS `ServiceError` choice `initiate`: other 0, version
/// too low 1, incompatible conformance 2, PDU size too short 3.
#[test]
fn an_initiate_request_that_cannot_work_is_refused_with_its_reason() {
    let b = keys(2);
    let ln = Conformance::CLIENT_DEFAULT;
    let cases = [
        (Some(initiate(5, ln, 1024)), 1),
        (Some(initiate(6, Conformance::empty(), 1024)), 2),
        (Some(initiate(6, Conformance::READ, 1024)), 2),
        (Some(initiate(6, ln, 11)), 3),
        (Some(vec![0x01, 0x00]), 0),
        (None, 0),
    ];
    for (info, code) in cases {
        let mut server: Meter = Server::new(ServerConfig::default(), Store::default(), &b).unwrap();
        let aarq = Aarq { user_information: info.as_deref(), ..Default::default() };
        let reply = send(&mut server, &bytes(&aarq));
        let aare = Aare::from_bytes(&reply).unwrap();
        assert_eq!(aare.result, AssociationResult::RejectedPermanent, "{info:02x?}");
        assert_eq!(aare.user_information, Some(&[0x0E, 0x01, 0x06, code][..]), "{info:02x?}");
        assert_eq!(server.state(), ServerState::Idle);
    }
}

/// Zero is "no limit", not "nothing fits".
#[test]
fn a_pdu_size_of_zero_is_no_limit() {
    let (a, b) = (keys(1), keys(2));
    let config = ClientConfig { max_pdu_size: 0, ..Default::default() };
    let mut client: Client = ClientSession::new(config, &a).unwrap();
    let config = ServerConfig { max_pdu_size: 0, ..Default::default() };
    let store = Store { returns: Returns::Long, ..Default::default() };
    let mut server: Meter = Server::new(config, store, &b).unwrap();
    associate(&mut client, &mut server);
    let reply = send(&mut server, &invoke(&mut client));
    assert!(reply.len() > 300, "{} bytes in one APDU", reply.len());
}

#[test]
fn hls_needs_a_real_challenge_and_a_title_that_is_not_the_meters_own() {
    let b = keys(2);
    let info = initiate(6, Conformance::CLIENT_DEFAULT, 1024);
    let config = meter_config(Authentication::HighGmac, SecurityPolicy::NONE);
    let mut server: Meter = Server::new(config, Store::default(), &b).unwrap();
    let mut open = |title: Option<&[u8]>, challenge: Option<&[u8]>| {
        let aarq = Aarq {
            calling_ap_title: title,
            mechanism_name: Some(AuthMechanism::HighGmac),
            calling_authentication_value: challenge,
            user_information: Some(&info),
            ..Default::default()
        };
        let reply = send(&mut server, &bytes(&aarq));
        let aare = Aare::from_bytes(&reply).unwrap();
        (aare.is_accepted(), aare.diagnostic)
    };
    let title = Some(&CLIENT.as_bytes()[..]);
    let failure = Diagnostic::User(UserDiagnostic::AuthenticationFailure);
    let stranger = Diagnostic::User(UserDiagnostic::CallingApTitleNotRecognised);
    assert!(open(title, Some(&[9; 16])).0);
    for challenge in [None, Some(&[][..]), Some(&[9; 7]), Some(&[9; 65])] {
        assert_eq!(open(title, challenge), (false, failure), "{challenge:?}");
    }
    for title in [None, Some(&METER.as_bytes()[..]), Some(&b"SHORT"[..])] {
        assert_eq!(open(title, Some(&[9; 16])), (false, stranger), "{title:?}");
    }
}

/// The client has one attempt at the challenge.
#[test]
fn a_wrong_hls_proof_ends_the_handshake() {
    let (a, b) = (keys(1), keys(2));
    let config = client_config(Authentication::HighGmac, SecurityPolicy::NONE);
    let mut client: Client = ClientSession::new(config, &a).unwrap();
    let config = meter_config(Authentication::HighGmac, SecurityPolicy::NONE);
    let mut server: Meter = Server::new(config, Store::default(), &b).unwrap();
    let mut buf = [0u8; 1024];
    let n = client.associate_request(&mut buf).unwrap();
    let reply = send(&mut server, &buf[..n]);
    client.handle_associate_response(&reply).unwrap();
    let n = client.hls_reply_request(&mut buf).unwrap();
    let good = buf[..n].to_vec();
    buf[n - 1] ^= 1;
    send(&mut server, &buf[..n]);
    assert_eq!(server.state(), ServerState::Idle);
    assert_eq!(send(&mut server, &good), NOT_ALLOWED);
    assert!(matches!(server.store().trail.last(), Some(AuditEvent::AssociationRefused { .. })));
}

/// An AARE under the client's control, answering the given client.
fn aare<'a>(info: Option<&'a [u8]>, title: Option<&'a [u8]>, challenge: Option<&'a [u8]>) -> Aare<'a> {
    Aare {
        result: AssociationResult::Accepted,
        diagnostic: Diagnostic::User(UserDiagnostic::Null),
        responding_ap_title: title,
        responder_acse_requirements: true,
        mechanism_name: Some(AuthMechanism::HighGmac),
        responding_authentication_value: challenge,
        user_information: info,
        ..Default::default()
    }
}

#[test]
fn a_client_refuses_a_server_that_does_not_play_by_the_handshake() {
    let a = keys(1);
    let response = |conformance| {
        let r = InitiateResponse { negotiated_conformance: conformance, ..Default::default() };
        [vec![0x08], bytes(&r)].concat()
    };
    let good = response(Conformance::GET | Conformance::READ);
    let none = response(Conformance::READ);
    let mut buf = [0u8; 1024];
    let config = client_config(Authentication::HighGmac, SecurityPolicy::NONE);
    let mut client: Client = ClientSession::new(config, &a).unwrap();
    let title = Some(&METER.as_bytes()[..]);
    let challenge = Some(&[9u8; 16][..]);

    assert_eq!(
        client.handle_associate_response(&bytes(&aare(Some(&good), title, challenge))).unwrap_err().kind,
        ErrorKind::UnexpectedMessage,
        "no request is outstanding"
    );

    client.associate_request(&mut buf).unwrap();
    let step = client.handle_associate_response(&bytes(&aare(Some(&good), title, challenge)));
    assert_eq!(step, Ok(AssociationStep::HlsReplyRequired));
    let agreed = client.negotiated().unwrap().negotiated_conformance;
    assert_eq!(agreed, Conformance::GET, "a server cannot grant what was not proposed");

    // The client's own challenge, sent back to it, would make it answer for the server.
    let n = client.associate_request(&mut buf).unwrap();
    let own = Aarq::from_bytes(&buf[..n]).unwrap().calling_authentication_value.unwrap().to_vec();
    assert_eq!(own.len(), 16);
    let cases = [
        ("no user information", aare(None, title, challenge)),
        ("nothing in common", aare(Some(&none), title, challenge)),
        ("no title", aare(Some(&good), None, challenge)),
        ("the client's title", aare(Some(&good), Some(CLIENT.as_bytes()), challenge)),
        ("no challenge", aare(Some(&good), title, None)),
        ("an empty challenge", aare(Some(&good), title, Some(&[]))),
        ("a short challenge", aare(Some(&good), title, Some(&[9; 7]))),
        ("a long challenge", aare(Some(&good), title, Some(&[9; 65]))),
        ("the client's challenge", aare(Some(&good), title, Some(&own))),
    ];
    for (what, answer) in cases {
        client.associate_request(&mut buf).unwrap();
        assert!(client.handle_associate_response(&bytes(&answer)).is_err(), "{what}");
        assert_eq!(client.state(), SessionState::Closed, "{what}");
        assert!(client.hls_reply_request(&mut buf).is_err(), "{what}");
    }
}

/// Only an error may come back unprotected in a ciphered association.
#[test]
fn a_ciphered_client_refuses_a_plain_initiate_response() {
    let a = keys(1);
    let mut client: Client = ClientSession::new(client_config(password(), sealed()), &a).unwrap();
    let r = InitiateResponse { negotiated_conformance: Conformance::GET, ..Default::default() };
    let info = [vec![0x08], bytes(&r)].concat();
    let mut buf = [0u8; 1024];
    client.associate_request(&mut buf).unwrap();
    let answer = Aare {
        application_context: ApplicationContext::LogicalNameCiphered,
        mechanism_name: Some(AuthMechanism::Low),
        ..aare(Some(&info), Some(METER.as_bytes()), None)
    };
    assert_eq!(
        client.handle_associate_response(&bytes(&answer)).unwrap_err().kind,
        ErrorKind::UnexpectedMessage
    );
    assert_eq!(client.state(), SessionState::Closed);
}

#[test]
fn the_hls_reply_goes_to_the_configured_association_object() {
    let (a, b) = (keys(1), keys(2));
    let association = Obis::new(0, 0, 40, 0, 2, 255);
    let config =
        ClientConfig { association, ..client_config(Authentication::HighGmac, SecurityPolicy::NONE) };
    let mut client: Client = ClientSession::new(config, &a).unwrap();
    let config = meter_config(Authentication::HighGmac, SecurityPolicy::NONE);
    let mut server: Meter = Server::new(config, Store::default(), &b).unwrap();
    let mut buf = [0u8; 1024];
    let n = client.associate_request(&mut buf).unwrap();
    let reply = send(&mut server, &buf[..n]);
    client.handle_associate_response(&reply).unwrap();
    let n = client.hls_reply_request(&mut buf).unwrap();
    // action-request-normal, invoke id, class 15, the instance, method 1.
    assert_eq!(buf[3..12], [0x00, 0x0F, 0, 0, 40, 0, 2, 255, 0x01]);
    let reply = send(&mut server, &buf[..n]);
    assert_eq!(client.handle_hls_reply_response(&reply), Ok(AssociationStep::Established));
}

/// Each association gets a dedicated key of its own, of the width its suite needs.
#[test]
fn a_dedicated_key_is_fresh_and_one_of_the_wrong_width_is_refused() {
    let b = keys(2);
    let dedicated = |seed| {
        let a = keys(seed);
        let config = client_config(password(), sealed().with_dedicated(true));
        let mut client: Client = ClientSession::new(config, &a).unwrap();
        let mut server: Meter =
            Server::new(meter_config(password(), sealed()), Store::default(), &b).unwrap();
        let aarq = associate(&mut client, &mut server);
        let action = invoke(&mut client);
        assert_eq!(action[0], 0xD3, "ded-action-request");
        send(&mut server, &action);
        assert_eq!(server.store().runs, 1);

        let info = Aarq::from_bytes(&aarq).unwrap().user_information.unwrap().to_vec();
        let service = CipheredService::from_bytes(&info[1..]).unwrap();
        let mut plain = service.payload.to_vec();
        let provider = keys(0);
        let plain = Protector::new(&provider, sealed())
            .unprotect(service.security_control, &CLIENT, service.invocation_counter, &[2; 16], &mut plain)
            .unwrap();
        InitiateRequest::from_bytes(&plain[1..]).unwrap().dedicated_key.unwrap().to_vec()
    };
    let (first, second) = (dedicated(1), dedicated(77));
    assert_eq!((first.len(), second.len()), (16, 16));
    assert_ne!(first, second);

    for width in [0, 5, 32] {
        let key = vec![7; width];
        let request = InitiateRequest {
            dedicated_key: Some(&key),
            proposed_conformance: Conformance::CLIENT_DEFAULT,
            ..Default::default()
        };
        let plain = [vec![0x01], bytes(&request)].concat();
        let mut out = [0u8; 256];
        let provider = keys(0);
        let payload =
            Protector::new(&provider, sealed()).protect(&CLIENT, 1, &[2; 16], &plain, &mut out).unwrap();
        let service =
            CipheredService { security_control: sealed().control(), invocation_counter: 1, payload };
        let info = [vec![0x21], bytes(&service)].concat();
        let aarq = Aarq {
            application_context: ApplicationContext::LogicalNameCiphered,
            calling_ap_title: Some(CLIENT.as_bytes()),
            mechanism_name: Some(AuthMechanism::Low),
            calling_authentication_value: Some(b"password"),
            user_information: Some(&info),
            ..Default::default()
        };
        let mut server: Meter =
            Server::new(meter_config(password(), sealed()), Store::default(), &b).unwrap();
        let reply = send(&mut server, &bytes(&aarq));
        assert!(!Aare::from_bytes(&reply).unwrap().is_accepted(), "{width} bytes");
        assert_eq!(server.state(), ServerState::Idle);
    }
}

// ---- configurations that cannot work -----------------------------------------------------

#[test]
fn a_configuration_no_association_can_work_under_is_refused_when_built() {
    use ErrorKind::{InvalidValue, Unsupported};
    assert!(Authentication::low(b"").is_err());
    let empty = Authentication::Low(Secret::new(b"").unwrap());
    let encrypted_only = SecurityPolicy { authenticated: false, ..sealed() };
    let gmac = Authentication::HighGmac;
    let plain = SecurityPolicy::NONE;
    let (ln, sn) = (Referencing::LogicalName, Referencing::ShortName);
    let cases = [
        ("an empty password", Some(METER), empty, plain, ln, InvalidValue),
        ("HLS without a title", None, gmac.clone(), plain, ln, InvalidValue),
        ("protection without a title", None, Authentication::None, sealed(), ln, InvalidValue),
        ("the broadcast key", Some(METER), password(), sealed().with_broadcast(true), ln, Unsupported),
        ("encryption alone", Some(METER), password(), encrypted_only, ln, Unsupported),
        ("HLS over short names", Some(METER), gmac.clone(), sealed(), sn, Unsupported),
    ];
    let provider = keys(1);
    for (what, system_title, authentication, security, referencing, kind) in cases {
        let config = ServerConfig {
            system_title,
            authentication: authentication.clone(),
            security,
            referencing,
            ..Default::default()
        };
        let server = Server::<_, _, 1024>::new(config, Store::default(), &provider);
        assert_eq!(server.unwrap_err().kind, kind, "server with {what}");
        let config =
            ClientConfig { system_title, authentication, security, referencing, ..Default::default() };
        let client = ClientSession::<_, 1024>::new(config, &provider);
        assert_eq!(client.unwrap_err().kind, kind, "client with {what}");
    }

    let keyless = RustCryptoProvider::new(KeyRing::default(), (), 0);
    let server = Server::<_, _, 1024>::new(meter_config(gmac, plain), Store::default(), keyless);
    assert_eq!(server.unwrap_err().kind, InvalidValue, "HLS without an authentication key");
}

// ---- rights ----------------------------------------------------------------------------

/// Reads, writes and invokes through every service, and counts what reached the store.
fn attempts(client: &mut Client<'_>, server: &mut Meter<'_>) -> (u32, u32, u32) {
    let mut buf = [0u8; 1024];
    let mut requests = Vec::new();
    let n = client.get_request(VALUE, None, &mut buf).unwrap();
    requests.push(buf[..n].to_vec());
    let n = client.set_request(VALUE, None, Data::Unsigned(1), &mut buf).unwrap();
    requests.push(buf[..n].to_vec());
    requests.push(invoke(client));
    let n = client.get_request_with_list(&[SELECTED], &mut buf).unwrap();
    requests.push(buf[..n].to_vec());
    let n = client.set_request_with_list(&[SELECTED], &[Data::Unsigned(1)], &mut buf).unwrap();
    requests.push(buf[..n].to_vec());
    let n = client.action_request_with_list(&[METHOD], &[None], &mut buf).unwrap();
    requests.push(buf[..n].to_vec());
    let items = [
        AccessItem::Get { descriptor: VALUE, access: None },
        AccessItem::Set { descriptor: VALUE, access: None, value: Data::Unsigned(1) },
        AccessItem::Action { descriptor: METHOD, parameters: None },
    ];
    let n = client.access_request(&items, &mut buf).unwrap();
    requests.push(buf[..n].to_vec());
    for request in requests {
        send(server, &request);
    }
    (server.store().reads.get(), server.store().writes, server.store().runs)
}

#[test]
fn every_service_enforces_the_protection_an_object_demands() {
    let open = AttributeAccess::READ | AttributeAccess::WRITE;
    let run = MethodAccess::ACCESS;
    let cases = [
        (open, run, SecurityPolicy::NONE, 3),
        (open, run, sealed(), 3),
        (
            open | AttributeAccess::AUTHENTICATED_REQUEST,
            run | MethodAccess::AUTHENTICATED_REQUEST,
            sealed(),
            3,
        ),
        (open | AttributeAccess::ENCRYPTED_RESPONSE, run | MethodAccess::ENCRYPTED_RESPONSE, sealed(), 3),
        (
            open | AttributeAccess::AUTHENTICATED_REQUEST,
            run | MethodAccess::AUTHENTICATED_REQUEST,
            SecurityPolicy::NONE,
            0,
        ),
        (
            open | AttributeAccess::ENCRYPTED_RESPONSE,
            run | MethodAccess::ENCRYPTED_RESPONSE,
            SecurityPolicy::NONE,
            0,
        ),
        // Authenticated is not encrypted.
        (
            open | AttributeAccess::ENCRYPTED_REQUEST,
            run | MethodAccess::ENCRYPTED_REQUEST,
            SecurityPolicy { encrypted: false, ..sealed() },
            0,
        ),
        // Nothing here can sign, so a demand for a signature is never met.
        (
            open | AttributeAccess::DIGITALLY_SIGNED_REQUEST,
            run | MethodAccess::DIGITALLY_SIGNED_REQUEST,
            sealed(),
            0,
        ),
        (AttributeAccess::empty(), MethodAccess::empty(), sealed(), 0),
    ];
    for (attribute, method, policy, served) in cases {
        let (a, b) = (keys(1), keys(2));
        let mut client: Client = ClientSession::new(client_config(password(), policy), &a).unwrap();
        let store = Store { attribute, method, ..Default::default() };
        let mut server: Meter = Server::new(meter_config(password(), policy), store, &b).unwrap();
        associate(&mut client, &mut server);
        let got = attempts(&mut client, &mut server);
        assert_eq!(got, (served, served, served), "{attribute:?} under {policy:?}");
    }
}

#[test]
fn a_selection_that_was_not_negotiated_is_not_served() {
    let (a, b) = (keys(1), keys(2));
    let mut client: Client = ClientSession::new(ClientConfig::default(), &a).unwrap();
    let conformance = Conformance::SERVER_DEFAULT.difference(Conformance::SELECTIVE_ACCESS);
    let config = ServerConfig { conformance, ..Default::default() };
    let mut server: Meter = Server::new(config, Store::default(), &b).unwrap();
    associate(&mut client, &mut server);
    // get-request-normal with selector 1 and a null parameter.
    let request = [0xC0, 0x01, 0xC1, 0x00, 0x01, 0, 0, 96, 3, 10, 255, 0x02, 0x01, 0x01, 0x00];
    let reply = send(&mut server, &request);
    assert_eq!(reply[..4], [0xC4, 0x01, 0xC1, 0x01], "an error, not a value");
    assert_eq!(server.store().reads.get(), 0);
}

// ---- answers that cannot be given -----------------------------------------------------------

/// Without the general wrapper an access response cannot be protected, so the operations in
/// the request must not run.
#[test]
fn access_is_not_served_where_its_answer_could_not_be_protected() {
    let (a, b) = (keys(1), keys(2));
    let conformance = Conformance::CLIENT_DEFAULT.difference(Conformance::GENERAL_PROTECTION);
    let config = ClientConfig { conformance, ..client_config(password(), sealed()) };
    let mut client: Client = ClientSession::new(config, &a).unwrap();
    let mut server: Meter = Server::new(meter_config(password(), sealed()), Store::default(), &b).unwrap();
    associate(&mut client, &mut server);
    assert!(!client.negotiated().unwrap().negotiated_conformance.contains(Conformance::ACCESS));
    let request = access(LongInvokeId::new(1).confirmed(), 1);
    assert_eq!(send(&mut server, &from_client(&request, 50)), NOT_SUPPORTED);
    assert_eq!(server.store().runs, 0);
}

/// The method has run, so the client must hear that it did, and that its value is missing.
#[test]
fn a_value_too_long_to_send_does_not_hide_that_the_method_ran() {
    let (a, b) = (keys(1), keys(2));
    let conformance = Conformance::GET | Conformance::ACTION | Conformance::MULTIPLE_REFERENCES;
    let config = ClientConfig { conformance, max_pdu_size: 128, ..Default::default() };
    let mut client: Client = ClientSession::new(config, &a).unwrap();
    let store = Store { returns: Returns::Long, ..Default::default() };
    let mut server: Meter = Server::new(ServerConfig::default(), store, &b).unwrap();
    associate(&mut client, &mut server);
    let reply = send(&mut server, &invoke(&mut client));
    // action-response-normal, invoke id, success, a result: error, data-block-unavailable 14.
    assert_eq!(reply, [0xC7, 0x01, 0x41, 0x00, 0x01, 0x01, 0x0E]);
    assert_eq!(server.store().runs, 1);

    // A list whose bare results cannot fit is refused before its first method.
    let mut buf = [0u8; 1024];
    let n = client.action_request_with_list(&[METHOD; 40], &[None; 40], &mut buf).unwrap();
    assert_eq!(send(&mut server, &buf[..n]), [0xD8, 0x01, 0x04]);
    assert_eq!(server.store().runs, 1);
}

// ---- ACCESS ----------------------------------------------------------------------------

/// An access-request that invokes the method `count` times.
fn access(long_invoke_id: LongInvokeId, count: usize) -> Vec<u8> {
    let specification = bytes(&AccessRequestSpecification::Action(METHOD)).repeat(count);
    let data = vec![0u8; count];
    bytes(&Apdu::AccessRequest(AccessRequest {
        long_invoke_id,
        date_time: OptionalDateTime(None),
        specification: List::from_raw(count, &specification),
        data: List::from_raw(count, &data),
    }))
}

fn access_results(server: &mut Meter<'_>, request: &[u8]) -> Vec<ActionResult> {
    let reply = send(server, request);
    let Apdu::AccessResponse(r) = Apdu::from_bytes(&reply).unwrap() else { panic!("{reply:02x?}") };
    assert_eq!(r.data.iter().count(), r.response_specification.len());
    r.response_specification
        .iter()
        .map(|s| match s.unwrap() {
            AccessResponseSpecification::Action(result) => result,
            other => panic!("{other:?}"),
        })
        .collect()
}

#[test]
fn an_access_exchange_honours_break_on_error_and_unconfirmed() {
    let (a, b) = (keys(1), keys(2));
    let mut client: Client = ClientSession::new(ClientConfig::default(), &a).unwrap();
    let store = Store { returns: Returns::Failure, ..Default::default() };
    let mut server: Meter = Server::new(ServerConfig::default(), store, &b).unwrap();
    associate(&mut client, &mut server);

    let go_on = access_results(&mut server, &access(LongInvokeId(0x4000_0001), 3));
    assert_eq!((go_on, server.store().runs), (vec![ActionResult::HardwareFault; 3], 3));

    let stop = access_results(&mut server, &access(LongInvokeId(0x6000_0001), 3));
    let not_run = ActionResult::OtherReason;
    assert_eq!(stop, [ActionResult::HardwareFault, not_run, not_run]);
    assert_eq!(server.store().runs, 4);

    assert!(send(&mut server, &access(LongInvokeId(0x0000_0001), 2)).is_empty(), "no answer was asked for");
    assert_eq!(server.store().runs, 6);
}

/// A store that claims a value and writes none has a bug; the answer must still be well formed.
#[test]
fn a_method_that_returns_an_empty_value_is_not_a_success() {
    let (a, b) = (keys(1), keys(2));
    let mut client: Client = ClientSession::new(ClientConfig::default(), &a).unwrap();
    let store = Store { returns: Returns::EmptyValue, ..Default::default() };
    let mut server: Meter = Server::new(ServerConfig::default(), store, &b).unwrap();
    associate(&mut client, &mut server);
    let results = access_results(&mut server, &access(LongInvokeId(0x4000_0001), 2));
    assert!(results.iter().all(|r| !r.is_success()), "{results:?}");
    let mut plain = [0u8; 256];
    let reply = send(&mut server, &invoke(&mut client));
    match client.handle_response(&reply, &mut plain).unwrap() {
        Response::ActionResult { result, .. } => assert!(!result.is_success()),
        other => panic!("{other:?}"),
    }
}

// ---- short names -----------------------------------------------------------------------

/// A write has no room for a returned value, but the method ran and that is what counts.
#[cfg(feature = "sn")]
#[test]
fn a_method_with_a_result_can_be_invoked_by_a_write() {
    use dlms_cosem_kit::xdlms::{VariableAccess, WriteResult};
    let (a, b) = (keys(1), keys(2));
    let conformance = Conformance::READ | Conformance::WRITE | Conformance::MULTIPLE_REFERENCES;
    let referencing = Referencing::ShortName;
    let config = ClientConfig { referencing, conformance, ..Default::default() };
    let mut client: Client = ClientSession::new(config, &a).unwrap();
    let config = ServerConfig { referencing, conformance, ..Default::default() };
    let store = Store { returns: Returns::Number, ..Default::default() };
    let mut server: Meter = Server::new(config, store, &b).unwrap();
    associate(&mut client, &mut server);
    let mut buf = [0u8; 256];
    let method = VariableAccess::VariableName(0x0228);
    let n = client.write_request(&[method], &[Data::Integer(0)], &mut buf).unwrap();
    let reply = send(&mut server, &buf[..n]);
    let mut plain = [0u8; 256];
    let Response::WriteResults(results) = client.handle_response(&reply, &mut plain).unwrap() else {
        panic!("{reply:02x?}")
    };
    assert_eq!(results.iter().next().unwrap(), Ok(WriteResult::Success));
    assert_eq!(server.store().runs, 1);
}

// ---- release ---------------------------------------------------------------------------

#[test]
fn a_ciphered_release_is_proven_and_a_forged_proof_is_refused() {
    let (a, b) = (keys(1), keys(2));
    let mut client: Client = ClientSession::new(client_config(password(), sealed()), &a).unwrap();
    let mut server: Meter = Server::new(meter_config(password(), sealed()), Store::default(), &b).unwrap();
    associate(&mut client, &mut server);
    let mut buf = [0u8; 1024];
    let n = client.release_request(&mut buf).unwrap();
    let info = Rlrq::from_bytes(&buf[..n]).unwrap().user_information.expect("a proof");
    assert_eq!(info[0], 0x21, "glo-initiate-request");

    let mut forged = buf[..n].to_vec();
    forged[n - 1] ^= 1;
    send(&mut server, &forged);
    assert_eq!(server.state(), ServerState::Associated);

    let mut reply = send(&mut server, &buf[..n]);
    assert_eq!(server.state(), ServerState::Idle);
    assert_eq!(server.store().trail.last(), Some(&AuditEvent::Released));

    let mut plain = [0u8; 256];
    *reply.last_mut().unwrap() ^= 1;
    assert_eq!(client.handle_response(&reply, &mut plain).unwrap_err().kind, ErrorKind::BadTag);
    *reply.last_mut().unwrap() ^= 1;
    assert!(matches!(client.handle_response(&reply, &mut plain), Ok(Response::Released { .. })));
    assert_eq!(client.state(), SessionState::Closed);

    // Many clients send a bare release, and refusing it would protect nothing.
    associate(&mut client, &mut server);
    assert_eq!(send(&mut server, &bytes(&Rlrq::default()))[0], 0x63);
    assert_eq!(server.state(), ServerState::Idle);
}

#[test]
fn a_release_without_an_association_is_answered_and_not_recorded() {
    let (a, b) = (keys(1), keys(2));
    let mut server: Meter = Server::new(ServerConfig::default(), Store::default(), &b).unwrap();
    assert_eq!(send(&mut server, &bytes(&Rlrq::default()))[0], 0x63);
    assert_eq!(server.store().trail, []);
    let mut client: Client = ClientSession::new(ClientConfig::default(), &a).unwrap();
    assert!(client.release_request(&mut [0; 64]).is_err());
}

/// The rest of a reply belongs to the association it was asked for in.
#[test]
fn a_release_ends_a_reply_still_going_out_in_blocks() {
    let (a, b) = (keys(1), keys(2));
    let config = ClientConfig { max_pdu_size: 64, ..Default::default() };
    let mut client: Client = ClientSession::new(config, &a).unwrap();
    let store = Store { returns: Returns::Long, ..Default::default() };
    let mut server: Meter = Server::new(ServerConfig::default(), store, &b).unwrap();
    associate(&mut client, &mut server);
    send(&mut server, &invoke(&mut client));
    assert!(server.is_block_transfer_in_progress());
    send(&mut server, &bytes(&Rlrq::default()));
    assert!(!server.is_block_transfer_in_progress());
    assert_eq!(server.poll_block(&mut [0; 256]), Ok(None));
}

// ---- the rest --------------------------------------------------------------------------

#[test]
fn a_broadcast_push_says_so_in_its_security_control_byte() {
    use dlms_cosem_kit::security::{Key, KeyUsage};
    let mut ring = KeyRing::new([1; 16], [2; 16]);
    ring.set(KeyUsage::GlobalBroadcastEncryption, Key::new([3; 16]));
    let provider = RustCryptoProvider::new(ring, (), 0);
    let mut push: PushSender<_> = PushSender::new(&provider, METER, sealed().with_broadcast(true)).unwrap();
    let mut buf = [0u8; 256];
    push.notify(None, &Data::Unsigned(1), &mut buf).unwrap();
    // Suite 0, authenticated 0x10, encrypted 0x20, broadcast key 0x40.
    assert_eq!(buf[11], 0x70);
    let dedicated = PushSender::<_, 512>::new(&provider, METER, sealed().with_dedicated(true));
    assert_eq!(dedicated.unwrap_err().kind, ErrorKind::Unsupported);
}

#[test]
fn debug_output_holds_no_key_password_or_plaintext() {
    let (a, b) = (keys(1), keys(2));
    let config = client_config(password(), sealed().with_dedicated(true));
    let mut client: Client = ClientSession::new(config, &a).unwrap();
    let mut server: Meter = Server::new(meter_config(password(), sealed()), Store::default(), &b).unwrap();
    let mut buf = [0u8; 1024];
    let n = client.associate_request(&mut buf).unwrap();
    let aarq = format!("{:?}", Aarq::from_bytes(&buf[..n]).unwrap());
    let reply = send(&mut server, &buf[..n]);
    client.handle_associate_response(&reply).unwrap();
    let text = format!("{client:?} {server:?} {aarq} {a:?}");
    for secret in ["[1, 1, 1, 1", "[2, 2, 2, 2", "[112, 97, 115, 115", "scratch", "challenge: ["] {
        assert!(!text.contains(secret), "{secret} in {text}");
    }
}

/// A request that is refused as undecipherable is answered, and costs the client nothing.
#[test]
fn an_answer_to_a_forgery_does_not_move_the_replay_window() {
    let (a, b) = (keys(1), keys(2));
    let mut client: Client = ClientSession::new(client_config(password(), sealed()), &a).unwrap();
    let mut server: Meter = Server::new(meter_config(password(), sealed()), Store::default(), &b).unwrap();
    associate(&mut client, &mut server);
    let mut forged = from_client(&invoke(&mut client), 4_000_000_000);
    *forged.last_mut().unwrap() ^= 1;
    let reply = send(&mut server, &forged);
    let mut plain = [0u8; 256];
    match client.handle_response(&reply, &mut plain).unwrap() {
        Response::Exception(e) => assert_eq!(e.service_error, ServiceError::DecipheringError),
        other => panic!("{other:?}"),
    }
    send(&mut server, &invoke(&mut client));
    assert_eq!(server.store().runs, 1);
}
