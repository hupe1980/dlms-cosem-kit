//! The blocking `Client` driver, over an in-memory transport and over real sockets.

mod support;

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use dlms_cosem_kit::acse::AuthMechanism;
use dlms_cosem_kit::axdr::{Data, DataBuf, Unit};
use dlms_cosem_kit::client::{Client, ClientConfig, ClientError, Transport};
use dlms_cosem_kit::codec::Encode;
use dlms_cosem_kit::cosem::EntryDescriptor;
use dlms_cosem_kit::security::{
    FixedRandom, KeyRing, RustCryptoProvider, SecurityPolicy, SecuritySuite, SystemTitle,
};
use dlms_cosem_kit::server::{Server, ServerConfig};
use dlms_cosem_kit::transport::hdlc::{
    self, Address, Connection, Event, Found, Framer, Parameters, Reassembler, Role,
};
use dlms_cosem_kit::transport::wrapper::{StreamReassembler, Wpdu};
use dlms_cosem_kit::transport::{HdlcTransport, WrapperTransport};
use dlms_cosem_kit::xdlms::{AttributeDescriptor, Conformance, DataAccessResult, MethodDescriptor};
use support::{BREAKER, CLOCK, ENERGY, IMAGE, LOAD_PROFILE, PROFILE_ROWS, SECRET_LOG, TestMeter};

const GUEK: [u8; 16] =
    [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F];
const GAK: [u8; 16] =
    [0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF];
const CLIENT_TITLE: SystemTitle = SystemTitle::new(*b"CLI\x00\x00\x00\x00\x01");
const SERVER_TITLE: SystemTitle = SystemTitle::new(*b"MMM\x00\x00\xBC\x61\x4E");

type Provider = RustCryptoProvider<FixedRandom>;
type Meter = Server<TestMeter, Provider, 8192>;

/// A transport that is a server, in the same process: every APDU sent is handled at once,
/// and everything the server emits — streamed GBT blocks included — queues for `recv`.
struct InMemory<S = TestMeter> {
    server: Server<S, Provider, 8192>,
    queue: VecDeque<Vec<u8>>,
}

impl<S: dlms_cosem_kit::server::ObjectStore> Transport for InMemory<S> {
    fn send(&mut self, apdu: &[u8]) -> io::Result<()> {
        let mut out = vec![0u8; 8192];
        let n = self.server.handle(apdu, &mut out).map_err(io::Error::other)?;
        if n > 0 {
            self.queue.push_back(out[..n].to_vec());
        }
        while let Some(n) = self.server.poll_block(&mut out).map_err(io::Error::other)? {
            self.queue.push_back(out[..n].to_vec());
        }
        Ok(())
    }

    fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let apdu = self
            .queue
            .pop_front()
            .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "nothing sent"))?;
        buf[..apdu.len()].copy_from_slice(&apdu);
        Ok(apdu.len())
    }
}

fn policy() -> SecurityPolicy {
    SecurityPolicy::authenticated_encrypted(SecuritySuite::Suite0)
}

fn hls_meter(server_gak: [u8; 16]) -> Meter {
    Server::new(
        ServerConfig {
            system_title: Some(SERVER_TITLE),
            mechanism: AuthMechanism::HighGmac,
            security: policy(),
            max_pdu_size: 512,
            ..Default::default()
        },
        TestMeter::default(),
        RustCryptoProvider::with_rng(KeyRing::new(GUEK, server_gak), FixedRandom(0xB2)),
    )
}

fn hls_config(counter: u32) -> ClientConfig {
    ClientConfig {
        system_title: Some(CLIENT_TITLE),
        mechanism: AuthMechanism::HighGmac,
        security: policy(),
        max_pdu_size: 256,
        invocation_counter: counter,
        ..Default::default()
    }
}

fn hls_client(meter: Meter, counter: u32) -> Result<Client<InMemory, Provider>, ClientError> {
    Client::connect(
        InMemory { server: meter, queue: VecDeque::new() },
        hls_config(counter),
        RustCryptoProvider::with_rng(KeyRing::new(GUEK, GAK), FixedRandom(0xA1)),
    )
}

/// Three captured rows from the gateway fixture. Both clocks are encoded as octet strings.
struct ClockProfile;

impl dlms_cosem_kit::server::ObjectStore for ClockProfile {
    fn get_attribute(
        &self,
        _: u16,
        _: dlms_cosem_kit::obis::Obis,
        _: i8,
        selection: Option<dlms_cosem_kit::xdlms::SelectiveAccess<'_>>,
        w: &mut dyn dlms_cosem_kit::codec::Writer,
    ) -> dlms_cosem_kit::server::StoreResult<()> {
        if selection.is_some_and(|s| s.selector != 1) {
            return Err(DataAccessResult::ScopeOfAccessViolated);
        }
        let mut write = || -> dlms_cosem_kit::codec::Result<()> {
            w.write_bytes(&[1, 3])?;
            for minute in [0u8, 15, 30] {
                w.write_bytes(&[2, 4])?;
                Data::Unsigned(1).encode(w)?;
                Data::DoubleLongUnsigned(12_340 + u32::from(minute)).encode(w)?;
                for second in [0, 2] {
                    let time =
                        dlms_cosem_kit::axdr::DateTime::from_civil(1970, 1, 1, 0, minute, second, 0).unwrap();
                    Data::OctetString(&time.to_bytes()).encode(w)?;
                }
            }
            Ok(())
        };
        write().map_err(|_| DataAccessResult::OtherReason)
    }

    fn attribute_access(
        &self,
        _: u16,
        _: dlms_cosem_kit::obis::Obis,
        _: i8,
    ) -> dlms_cosem_kit::cosem::AttributeAccess {
        dlms_cosem_kit::cosem::AttributeAccess::READ
    }
}

/// Observe requests and incoming APDU lengths independently of encoded output.
struct ObservedTransport<T> {
    link: T,
    sizes: Vec<usize>,
    sends: usize,
}

impl<T: Transport> Transport for ObservedTransport<T> {
    fn send(&mut self, apdu: &[u8]) -> io::Result<()> {
        self.sends += 1;
        self.link.send(apdu)
    }
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.link.recv(buf)?;
        self.sizes.push(n);
        Ok(n)
    }
}

/// 002-bounded-profile-reads/SR-002
#[test]
fn profile_limits_count_encoded_bytes_across_all_get_forms() {
    use dlms_cosem_kit::{
        axdr::DateTime,
        cosem::{ProfileBuffer, RangeDescriptor},
    };
    let profile = AttributeDescriptor::new(7, LOAD_PROFILE, 2);
    let mut params = [0; 96];
    let range = RangeDescriptor::by_clock(
        DateTime::from_civil(1970, 1, 1, 0, 0, 0, 0).unwrap(),
        DateTime::from_civil(1970, 1, 1, 0, 30, 0, 0).unwrap(),
    )
    .to_selective_access(&mut params)
    .unwrap();
    for (pdu, gbt) in [(256, false), (64, false), (64, true)] {
        let provider = || RustCryptoProvider::with_rng(KeyRing::default(), FixedRandom(0x42));
        let link = ObservedTransport {
            link: InMemory {
                server: Server::new(ServerConfig::default(), ClockProfile, provider()),
                queue: VecDeque::new(),
            },
            sizes: Vec::new(),
            sends: 0,
        };
        let mut conformance = Conformance::CLIENT_DEFAULT;
        conformance.set(Conformance::GENERAL_BLOCK_TRANSFER, gbt);
        let config = ClientConfig { max_pdu_size: pdu, conformance, ..Default::default() };
        let mut meter: Client<_, _> =
            Client::connect(link, config, provider()).unwrap().with_response_capacity(113);
        let mut out = [0; 113];
        meter.transport_mut().sizes.clear();
        let rows_start = out[2..].as_ptr();
        let value = meter.get_into(profile, Some(range), &mut out).unwrap();
        assert_eq!(value.as_array().unwrap().as_bytes().as_ptr(), rows_start);
        let rows = ProfileBuffer::new(&value).unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows.raw_rows().next().unwrap().unwrap().len(), 4);
        let sizes = &meter.transport_mut().sizes;
        let expected = match (pdu, gbt) {
            (256, _) => (1, 117),
            (_, true) => (3, 138),
            _ => (3, 143),
        };
        assert_eq!((sizes.len(), sizes.iter().sum::<usize>()), expected);
        assert_eq!(meter.get_selected(profile, range).unwrap().as_array().unwrap().len(), 3);
        assert_eq!(meter.get(profile).unwrap().as_array().unwrap().len(), 3);
        assert!(matches!(
            meter.get_into(profile, None, &mut out[..112]),
            Err(ClientError::ResponseTooLarge { limit: 112, reconnect_required: false })
        ));
        let mut meter = meter.with_response_capacity(112);
        for result in [meter.get(profile), meter.get_selected(profile, range)] {
            assert!(matches!(
                result,
                Err(ClientError::ResponseTooLarge { limit: 112, reconnect_required: false })
            ));
        }
        assert!(matches!(
            meter.get_into(profile, Some(range), &mut out),
            Err(ClientError::ResponseTooLarge { limit: 112, reconnect_required: false })
        ));
        meter.with_response_capacity(113).get_into(profile, None, &mut out).unwrap();
    }
}

/// 002-bounded-profile-reads/SR-003
#[test]
fn interrupted_transfers_close_the_local_session_but_refusals_allow_reuse() {
    for gbt in [false, true] {
        let mut config = hls_config(0);
        if !gbt {
            config.conformance.remove(Conformance::GENERAL_BLOCK_TRANSFER);
        }
        let mut meter: Client<_, _> = Client::connect(
            ObservedTransport {
                link: InMemory { server: hls_meter(GAK), queue: VecDeque::new() },
                sizes: Vec::new(),
                sends: 0,
            },
            config,
            RustCryptoProvider::with_rng(KeyRing::new(GUEK, GAK), FixedRandom(0xa1)),
        )
        .unwrap();
        let energy = AttributeDescriptor::new(3, ENERGY, 2);
        let profile = AttributeDescriptor::new(7, LOAD_PROFILE, 2);
        let mut scratch = [0; 5];
        assert!(matches!(
            meter.get_into(AttributeDescriptor::new(1, SECRET_LOG, 2), None, &mut []),
            Err(ClientError::Refused(DataAccessResult::ReadWriteDenied))
        ));
        assert_eq!(meter.get_into(energy, None, &mut scratch).unwrap().as_u64(), Some(12_345_678));
        let mut selected = [0; 64];
        let access = EntryDescriptor::entries(1, 50).to_selective_access(&mut selected).unwrap();
        let mut profile_bytes = [0; 502];
        assert_eq!(
            meter.get_into(profile, Some(access), &mut profile_bytes).unwrap().as_array().unwrap().len(),
            50
        );
        assert!(matches!(
            meter.get_into(profile, Some(access), &mut profile_bytes[..501]),
            Err(ClientError::ResponseTooLarge { limit: 501, reconnect_required: false })
        ));
        assert!(matches!(
            meter.get_into(profile, None, &mut scratch),
            Err(ClientError::ResponseTooLarge { limit: 5, reconnect_required: true })
        ));
        assert_eq!(meter.session().state(), dlms_cosem_kit::client::SessionState::Closed);
        // 003-checked-clock-and-links/SR-004: an ended session sends nothing more, and
        // cannot be "released" — only disconnected.
        let sends = meter.transport_mut().sends;
        assert!(matches!(meter.get(energy), Err(ClientError::NotAssociated)));
        assert_eq!(meter.transport_mut().sends, sends);
        if gbt {
            assert_eq!(meter.disconnect().unwrap().sends, sends);
        } else {
            assert!(matches!(meter.release(), Err(ClientError::NotAssociated)));
        }
    }
}

#[test]
fn list_and_action_limits_include_only_the_encoded_result() {
    let energy = AttributeDescriptor::new(3, ENERGY, 2);
    let echo = MethodDescriptor::new(18, IMAGE, 1);
    // List count + success choice + double-long-unsigned = 7 bytes.
    let mut meter = hls_client(hls_meter(GAK), 0).unwrap().with_response_capacity(7);
    assert_eq!(meter.get_list(&[energy]).unwrap().len(), 1);
    let mut meter = meter.with_response_capacity(6);
    assert!(matches!(
        meter.get_list(&[energy]),
        Err(ClientError::ResponseTooLarge { limit: 6, reconnect_required: false })
    ));
    let value = Data::OctetString(&[1, 2, 3, 4]);
    assert_eq!(meter.action(echo, Some(&value)).unwrap().unwrap().as_bytes(), Some(&[1, 2, 3, 4][..]));
    let mut meter = meter.with_response_capacity(5);
    assert!(matches!(
        meter.action(echo, Some(&value)),
        Err(ClientError::ResponseTooLarge { limit: 5, reconnect_required: false })
    ));
}

/// US1: the whole read of `examples/read.rs`, through the driver, over HLS-GMAC.
#[test]
fn a_meter_is_read_in_a_handful_of_calls() {
    let mut meter = hls_client(hls_meter(GAK), 0).unwrap();

    // Three registers in one round trip; one of them refused, by name, in its own slot.
    let list = meter
        .get_list(&[
            AttributeDescriptor::new(3, ENERGY, 2),
            AttributeDescriptor::new(1, SECRET_LOG, 2),
            AttributeDescriptor::new(8, CLOCK, 2),
        ])
        .unwrap();
    assert_eq!(list[0].as_ref().unwrap().as_u64(), Some(12_345_678));
    assert_eq!(list[1], Err(DataAccessResult::ReadWriteDenied));
    assert!(list[2].as_ref().unwrap().as_datetime().is_some());

    // A register's value with its scaler and unit, in one call.
    let energy = meter.read_scaled(3, ENERGY).unwrap();
    assert_eq!((energy.value, energy.scaler, energy.unit), (12_345_678, 0, Unit::WATT_HOUR));

    // The whole load profile — far larger than the 256-byte PDU size.
    let profile = meter.get(AttributeDescriptor::new(7, LOAD_PROFILE, 2)).unwrap();
    assert_eq!(profile.as_array().unwrap().len(), PROFILE_ROWS);

    // A selected range of it.
    let mut params = [0u8; 64];
    let selector = EntryDescriptor::entries(1, 10).to_selective_access(&mut params).unwrap();
    let ten = meter.get_selected(AttributeDescriptor::new(7, LOAD_PROFILE, 2), selector).unwrap();
    assert_eq!(ten.as_array().unwrap().len(), 10);

    // A method.
    assert_eq!(meter.action(MethodDescriptor::new(70, BREAKER, 1), None).unwrap(), None);
    assert_eq!(meter.get(AttributeDescriptor::new(70, BREAKER, 2)).unwrap(), DataBuf::Boolean(false));

    // A refusal is one error value naming the meter's reason.
    match meter.get(AttributeDescriptor::new(1, SECRET_LOG, 2)) {
        Err(ClientError::Refused(DataAccessResult::ReadWriteDenied)) => {}
        other => panic!("{other:?}"),
    }
    meter.release().unwrap();
}

/// US1-4: a SET value and an ACTION parameter far larger than one APDU go out in blocks —
/// GBT when negotiated, the service's own block form otherwise — and the outcome is one value.
#[test]
fn long_writes_and_long_method_parameters_go_out_in_blocks() {
    for conformance in [
        Conformance::CLIENT_DEFAULT,
        Conformance::CLIENT_DEFAULT.difference(Conformance::GENERAL_BLOCK_TRANSFER),
    ] {
        let mut meter = Client::<_, _, 8192>::connect(
            InMemory { server: hls_meter(GAK), queue: VecDeque::new() },
            ClientConfig { conformance, ..hls_config(0) },
            RustCryptoProvider::with_rng(KeyRing::new(GUEK, GAK), FixedRandom(0xA1)),
        )
        .unwrap();
        let image: Vec<u8> = (0..4096u32).map(|i| (i % 253) as u8).collect();
        meter.set(AttributeDescriptor::new(18, IMAGE, 2), &Data::OctetString(&image)).unwrap();
        assert_eq!(meter.get(AttributeDescriptor::new(18, IMAGE, 2)).unwrap().as_bytes(), Some(&image[..]));

        let echoed =
            meter.action(MethodDescriptor::new(18, IMAGE, 1), Some(&Data::OctetString(&image))).unwrap();
        assert_eq!(echoed.unwrap().as_bytes(), Some(&image[..]), "{conformance:?}");
    }
}

/// 001-large-transfers-driver/SR-008: the counter is taken explicitly and readable after
/// use, so it can be persisted.
#[test]
fn the_invocation_counter_is_explicit_and_readable() {
    let mut meter = hls_client(hls_meter(GAK), 10).unwrap();
    let after_connect = meter.invocation_counter();
    assert!(after_connect > 10, "the association itself used counters");
    for _ in 0..3 {
        meter.get(AttributeDescriptor::new(3, ENERGY, 2)).unwrap();
    }
    assert_eq!(meter.invocation_counter(), after_connect + 3);
}

/// 001-large-transfers-driver/SR-007: a meter that cannot prove it holds the key is not
/// read — the association call fails, and there is no client to read with.
#[test]
fn a_meter_with_the_wrong_key_fails_the_association() {
    let wrong = [0xEE; 16];
    match hls_client(hls_meter(wrong), 0) {
        Err(ClientError::Protocol(_) | ClientError::Exception(_) | ClientError::Rejected { .. }) => {}
        other => panic!("an unproven meter was accepted: {other:?}"),
    }
}

/// A transport that flips one byte of the `n`th reply — the meter's HLS proof, here.
struct Tamper {
    inner: InMemory,
    replies: usize,
    target: usize,
}

impl Transport for Tamper {
    fn send(&mut self, apdu: &[u8]) -> io::Result<()> {
        self.inner.send(apdu)
    }
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.recv(buf)?;
        self.replies += 1;
        if self.replies == self.target {
            buf[n - 1] ^= 0x01;
        }
        Ok(n)
    }
}

/// 001-large-transfers-driver/SR-007: the meter's own proof (HLS pass 4) is what decides.
/// Pass 3 succeeds — the meter accepted *our* proof — and its answer carrying f(StoC) is
/// corrupted in transit: the driver does not return a client.
#[test]
fn a_wrong_proof_from_the_meter_is_not_an_established_association() {
    let link =
        Tamper { inner: InMemory { server: hls_meter(GAK), queue: VecDeque::new() }, replies: 0, target: 2 };
    let result = Client::<_, _>::connect(
        link,
        hls_config(0),
        RustCryptoProvider::with_rng(KeyRing::new(GUEK, GAK), FixedRandom(0xA1)),
    );
    assert!(matches!(result, Err(ClientError::Protocol(_))), "{result:?}");
}

/// 001-large-transfers-driver/SR-009: formatting the driver and its errors shows no key.
#[test]
fn debug_output_carries_no_key_material() {
    let meter = hls_client(hls_meter(GAK), 0).unwrap();
    let text = format!("{meter:?}");
    let errors = [
        ClientError::Io(io::Error::other("x")),
        ClientError::Protocol(dlms_cosem_kit::codec::Error::new(dlms_cosem_kit::codec::ErrorKind::BadTag, 7)),
        ClientError::Rejected {
            result: dlms_cosem_kit::acse::AssociationResult::RejectedPermanent,
            diagnostic: dlms_cosem_kit::acse::Diagnostic::User(
                dlms_cosem_kit::acse::UserDiagnostic::AuthenticationFailure,
            ),
        },
        ClientError::Exception(dlms_cosem_kit::xdlms::ExceptionResponse {
            state_error: dlms_cosem_kit::xdlms::StateError::ServiceNotAllowed,
            service_error: dlms_cosem_kit::xdlms::ServiceError::InvocationCounterError,
            expected_invocation_counter: Some(42),
        }),
        ClientError::Refused(DataAccessResult::ReadWriteDenied),
        ClientError::ActionFailed(dlms_cosem_kit::xdlms::ActionResult::ReadWriteDenied),
        ClientError::Unexpected,
    ];
    let errors =
        format!("{errors:?} {}", errors.iter().map(ToString::to_string).collect::<Vec<_>>().join(" "));
    for key in [GUEK, GAK] {
        for rendering in
            [format!("{key:?}"), key.iter().map(|b| format!("{b:02x}")).collect(), format!("{:?}", &key[..4])]
        {
            assert!(!text.contains(&rendering) && !errors.contains(&rendering), "{rendering} leaked");
        }
    }
    assert!(text.contains("invocation_counter"));
}

// ---- over TCP, through the wrapper -------------------------------------------------------

/// Serve `meter` on a loopback socket, writing each reply `chunk` bytes at a time.
fn serve_wrapper(mut meter: Meter, chunk: usize, close_after: Option<usize>) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let reassembler = StreamReassembler::new(u16::MAX);
        let mut buffered = Vec::new();
        let mut buf = [0u8; 4096];
        let mut sent = 0usize;
        loop {
            while let Ok(Some((wpdu, used))) = reassembler.next_pdu(&buffered) {
                let apdu = wpdu.apdu.to_vec();
                buffered.drain(..used);
                let mut out = vec![0u8; 8192];
                let mut replies = Vec::new();
                let n = meter.handle(&apdu, &mut out).unwrap();
                if n > 0 {
                    replies.push(out[..n].to_vec());
                }
                while let Some(n) = meter.poll_block(&mut out).unwrap() {
                    replies.push(out[..n].to_vec());
                }
                for reply in replies {
                    let mut framed = Vec::new();
                    Wpdu::new(0x01, 0x10, &reply).unwrap().encode(&mut framed).unwrap();
                    for piece in framed.chunks(chunk) {
                        if stream.write_all(piece).is_err() {
                            return;
                        }
                    }
                    sent += 1;
                    if close_after.is_some_and(|k| sent >= k) {
                        return;
                    }
                }
            }
            match stream.read(&mut buf) {
                Ok(0) | Err(_) => return,
                Ok(n) => buffered.extend_from_slice(&buf[..n]),
            }
        }
    });
    addr
}

/// US3-1: a meter that writes its answers a byte at a time is read the same.
#[test]
fn the_wrapper_transport_reassembles_a_trickled_answer() {
    let addr = serve_wrapper(hls_meter(GAK), 1, None);
    let link = WrapperTransport::connect(addr, 0x10, 0x01).unwrap();
    let mut meter: Client<_, _> = Client::connect(
        link,
        hls_config(0),
        RustCryptoProvider::with_rng(KeyRing::new(GUEK, GAK), FixedRandom(0xA1)),
    )
    .unwrap();
    let profile = meter.get(AttributeDescriptor::new(7, LOAD_PROFILE, 2)).unwrap();
    assert_eq!(profile.as_array().unwrap().len(), PROFILE_ROWS);
    meter.release().unwrap();
}

/// 001-large-transfers-driver/SR-006: a meter that accepts and never answers costs the
/// timeout, not a thread.
#[test]
fn a_silent_meter_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let hold = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        thread::sleep(Duration::from_secs(2));
        drop(stream);
    });
    let mut link = WrapperTransport::connect(addr, 0x10, 0x01).unwrap();
    link.set_timeout(Some(Duration::from_millis(200))).unwrap();
    let started = Instant::now();
    let result =
        Client::<_, _>::connect(link, ClientConfig::default(), RustCryptoProvider::new(KeyRing::default()));
    let elapsed = started.elapsed();
    match result {
        Err(ClientError::Io(e)) => {
            assert!(matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut), "{e}")
        }
        other => panic!("{other:?}"),
    }
    assert!(elapsed < Duration::from_millis(1500), "{elapsed:?}");
    hold.join().unwrap();
}

/// Edge case: the meter closes the connection in the middle of a transfer.
#[test]
fn a_meter_closing_mid_transfer_is_an_io_error() {
    // Association takes two replies (AARE, HLS result); the third is the first block.
    let addr = serve_wrapper(hls_meter(GAK), 64, Some(3));
    let link = WrapperTransport::connect(addr, 0x10, 0x01).unwrap();
    let mut meter: Client<_, _> = Client::connect(
        link,
        hls_config(0),
        RustCryptoProvider::with_rng(KeyRing::new(GUEK, GAK), FixedRandom(0xA1)),
    )
    .unwrap();
    match meter.get(AttributeDescriptor::new(7, LOAD_PROFILE, 2)) {
        Err(ClientError::Io(e)) => assert_eq!(e.kind(), io::ErrorKind::UnexpectedEof, "{e}"),
        other => panic!("{other:?}"),
    }
}

// ---- over HDLC ---------------------------------------------------------------------------

/// Serve `meter` over HDLC on a loopback socket — a meter behind a TCP-to-serial bridge.
fn serve_hdlc(mut meter: Meter, max_info: u16) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let params = Parameters { max_info_tx: max_info, max_info_rx: max_info, ..Parameters::DEFAULT };
        let mut link = Connection::new(Role::Server, Address::server(1, 17), Address::client(0x10), params);
        let mut framer = Framer::new();
        let mut buffered = Vec::new();
        let mut storage = vec![0u8; 16384];
        let mut rx = hdlc::ReassemblyState::default();
        let mut outbox: VecDeque<Vec<u8>> = VecDeque::new();
        let read = |stream: &mut TcpStream, buffered: &mut Vec<u8>| -> bool {
            let mut b = [0u8; 1024];
            match stream.read(&mut b) {
                Ok(0) | Err(_) => false,
                Ok(n) => {
                    buffered.extend_from_slice(&b[..n]);
                    true
                }
            }
        };
        loop {
            let (event, consumed) = match framer.next_frame(&buffered) {
                Ok(Found::Frame { frame, consumed }) => {
                    let mut into = Reassembler::resume(&mut storage, rx);
                    let event = link.handle(&frame, &mut into).unwrap();
                    rx = into.state();
                    (event, consumed)
                }
                _ => {
                    if !read(&mut stream, &mut buffered) {
                        return;
                    }
                    continue;
                }
            };
            buffered.drain(..consumed);
            let mut out = vec![0u8; 512];
            match event {
                Event::AcknowledgeRequired => {
                    let n = link.acknowledge(&mut out).unwrap();
                    stream.write_all(&out[..n]).unwrap();
                }
                Event::PollRequired => {
                    // The client is waiting for the next segment of our reply.
                    if let Some(f) = outbox.pop_front() {
                        stream.write_all(&f).unwrap();
                    } else {
                        let n = link.poll(&mut out).unwrap();
                        stream.write_all(&out[..n]).unwrap();
                    }
                }
                Event::Lsdu => {
                    let lsdu = Reassembler::resume(&mut storage, rx).lsdu().to_vec();
                    rx = hdlc::ReassemblyState::default();
                    let mut reply = vec![0u8; 8192];
                    let mut replies = Vec::new();
                    let n = meter.handle(&lsdu[3..], &mut reply).unwrap();
                    if n > 0 {
                        replies.push(reply[..n].to_vec());
                    }
                    while let Some(n) = meter.poll_block(&mut reply).unwrap() {
                        replies.push(reply[..n].to_vec());
                    }
                    for apdu in replies {
                        let mut unit = hdlc::LLC_RESPONSE.to_vec();
                        unit.extend_from_slice(&apdu);
                        let mut seg = link.segmenter(&unit).unwrap();
                        while let Some(n) = link.next_frame(&mut seg, &mut out).unwrap() {
                            outbox.push_back(out[..n].to_vec());
                        }
                    }
                    while let Some(f) = outbox.pop_front() {
                        stream.write_all(&f).unwrap();
                    }
                }
                Event::Disconnected => return,
                _ => {}
            }
        }
    });
    addr
}

/// SC-005: the same read over HDLC, with only the transport line changed.
#[test]
fn the_same_read_runs_over_hdlc() {
    let addr = serve_hdlc(hls_meter(GAK), 128);
    let stream = TcpStream::connect(addr).unwrap();
    let params = Parameters { max_info_tx: 128, max_info_rx: 128, ..Parameters::DEFAULT };
    stream.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let link =
        HdlcTransport::connect_with(stream, Address::client(0x10), Address::server(1, 17), params).unwrap();
    let mut meter: Client<_, _> = Client::connect(
        link,
        hls_config(0),
        RustCryptoProvider::with_rng(KeyRing::new(GUEK, GAK), FixedRandom(0xA1)),
    )
    .unwrap();
    let profile = meter.get(AttributeDescriptor::new(7, LOAD_PROFILE, 2)).unwrap();
    assert_eq!(profile.as_array().unwrap().len(), PROFILE_ROWS);
    assert_eq!(meter.read_scaled(3, ENERGY).unwrap().value, 12_345_678);
    meter.release().unwrap();
}

// ---- 003: peer-checked, deadline-bounded wrapper links ------------------------------------

/// Accept one connection on loopback and hand it to `script`.
fn serve_raw(script: impl FnOnce(TcpStream) + Send + 'static) -> std::net::SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        script(stream);
    });
    addr
}

/// A header the meter would send to the client, announcing `length` bytes.
fn reply_header(source: u16, destination: u16, length: u16) -> Vec<u8> {
    let mut h = vec![0x00, 0x01];
    for v in [source, destination, length] {
        h.extend_from_slice(&v.to_be_bytes());
    }
    h
}

/// Send a header that `link` must refuse, then hold the socket open: a refusal that
/// waited for the body would time out instead of failing.
fn refused_on_header(
    header: Vec<u8>,
    configure: impl FnOnce(WrapperTransport) -> WrapperTransport,
    buf: usize,
) {
    let addr = serve_raw(move |mut s| {
        s.write_all(&header).unwrap();
        thread::sleep(Duration::from_secs(2));
    });
    let mut link = configure(WrapperTransport::connect(addr, 0x10, 0x01).unwrap());
    link.set_timeout(Some(Duration::from_secs(1))).unwrap();
    let started = Instant::now();
    let e = link.recv(&mut vec![0; buf]).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
    assert!(started.elapsed() < Duration::from_millis(500), "decided on the header, not after a timeout");
}

/// 003-checked-clock-and-links/SR-001: a reply from another SAP is refused on its header.
#[test]
fn a_reply_from_the_wrong_service_access_point_is_refused_on_its_header() {
    refused_on_header(reply_header(0x02, 0x10, 5), |l| l, 1024);
    refused_on_header(reply_header(0x01, 0x11, 5), |l| l, 1024);
}

/// 003-checked-clock-and-links/SR-002: an announced length above the configured maximum
/// or the receive buffer is refused before its body.
#[test]
fn an_oversized_announcement_is_refused_before_its_body() {
    refused_on_header(reply_header(0x01, 0x10, 257), |l| l.with_max_apdu(256), 1024);
    refused_on_header(reply_header(0x01, 0x10, 100), |l| l, 16);
    refused_on_header(reply_header(0x01, 0x10, 1), |l| l.with_max_apdu(0), 1024);
}

/// 003-checked-clock-and-links/SR-001: a segmented reply with the right addresses arrives
/// once, whole.
#[test]
fn a_segmented_reply_is_delivered_exactly_once() {
    let addr = serve_raw(|mut s| {
        let mut frame = reply_header(0x01, 0x10, 4);
        frame.extend_from_slice(&[0xC4, 0x01, 0x81, 0x00]);
        for b in frame {
            s.write_all(&[b]).unwrap();
            thread::sleep(Duration::from_millis(2));
        }
        thread::sleep(Duration::from_secs(1));
    });
    let mut link = WrapperTransport::connect(addr, 0x10, 0x01).unwrap();
    let mut buf = [0u8; 64];
    let n = link.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], &[0xC4, 0x01, 0x81, 0x00]);
    link.set_timeout(Some(Duration::from_millis(100))).unwrap();
    let e = link.recv(&mut buf).unwrap_err();
    assert!(matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut), "{e}");
}

/// 003-checked-clock-and-links/SR-003: a trickling meter cannot stretch a deadline, though
/// every byte arrives well within the per-call timeout.
#[test]
fn a_trickling_meter_cannot_stretch_the_deadline() {
    let addr = serve_raw(|mut s| {
        let mut frame = reply_header(0x01, 0x10, 100);
        frame.extend_from_slice(&[0; 100]);
        for b in frame {
            if s.write_all(&[b]).is_err() {
                return;
            }
            thread::sleep(Duration::from_millis(50));
        }
    });
    let mut link = WrapperTransport::connect(addr, 0x10, 0x01).unwrap();
    let started = Instant::now();
    link.set_deadline(Some(started + Duration::from_millis(300)));
    let e = link.recv(&mut [0u8; 256]).unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::TimedOut, "{e}");
    assert!(started.elapsed() < Duration::from_millis(500), "{:?}", started.elapsed());
}

/// 003-checked-clock-and-links/SR-003: a deadline already past fails before any I/O.
#[test]
fn a_passed_deadline_fails_before_any_io() {
    let addr = serve_raw(|mut s| {
        let mut buf = [0u8; 16];
        assert_eq!(s.read(&mut buf).unwrap(), 0, "nothing may be sent");
    });
    let mut link = WrapperTransport::connect(addr, 0x10, 0x01).unwrap();
    link.set_deadline(Some(Instant::now()));
    assert_eq!(link.send(&[0x62, 0x00]).unwrap_err().kind(), io::ErrorKind::TimedOut);
    assert_eq!(link.recv(&mut [0u8; 16]).unwrap_err().kind(), io::ErrorKind::TimedOut);
    link.set_deadline(None);
    link.close().unwrap();
}

/// A meter that hangs up first leaves a link that still closes cleanly (macOS reports
/// ENOTCONN from shutdown).
#[test]
fn closing_after_the_meter_hung_up_succeeds() {
    let addr = serve_raw(drop);
    let mut link = WrapperTransport::connect(addr, 0x10, 0x01).unwrap();
    thread::sleep(Duration::from_millis(100));
    assert!(link.recv(&mut [0u8; 16]).is_err());
    link.close().unwrap();
}

// ---- 003: a release the caller can commit on ----------------------------------------------

/// The in-memory meter, except that a release request gets `answer` — or, with `None`, a
/// closed link.
struct ReleaseScript {
    meter: InMemory,
    answer: Option<Vec<u8>>,
    releasing: bool,
    closed: bool,
}

impl Transport for ReleaseScript {
    fn send(&mut self, apdu: &[u8]) -> io::Result<()> {
        if apdu.first() == Some(&0x62) {
            self.releasing = true;
            return Ok(());
        }
        self.meter.send(apdu)
    }
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.releasing {
            return self.meter.recv(buf);
        }
        let answer =
            self.answer.as_ref().ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "closed"))?;
        buf[..answer.len()].copy_from_slice(answer);
        Ok(answer.len())
    }
    fn close(&mut self) -> io::Result<()> {
        self.closed = true;
        Ok(())
    }
}

fn release_with(answer: Option<&[u8]>) -> (Result<(), ClientError>, bool) {
    let mut script = ReleaseScript {
        meter: InMemory { server: hls_meter(GAK), queue: VecDeque::new() },
        answer: answer.map(<[u8]>::to_vec),
        releasing: false,
        closed: false,
    };
    let meter: Client<_, _> = Client::connect(
        &mut script,
        hls_config(0),
        RustCryptoProvider::with_rng(KeyRing::new(GUEK, GAK), FixedRandom(0xA1)),
    )
    .unwrap();
    let result = meter.release().map(drop);
    (result, script.closed)
}

/// 003-checked-clock-and-links/SR-004: only a release response that releases is success,
/// and the link is closed whatever happened.
#[test]
fn release_succeeds_only_when_the_meter_confirms_it() {
    let (r, closed) = release_with(Some(&[0x63, 0x03, 0x80, 0x01, 0x00]));
    assert!(r.is_ok() && closed, "{r:?}");
    let (r, closed) = release_with(Some(&[0x63, 0x00]));
    assert!(r.is_ok() && closed, "no reason means released: {r:?}");
    let (r, closed) = release_with(Some(&[0x63, 0x03, 0x80, 0x01, 0x01]));
    assert!(
        matches!(
            r,
            Err(ClientError::ReleaseRefused(dlms_cosem_kit::acse::ReleaseResponseReason::NotFinished))
        ),
        "{r:?}"
    );
    assert!(closed);
    let (r, closed) = release_with(None);
    assert!(matches!(&r, Err(ClientError::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof), "{r:?}");
    assert!(closed);
    let (r, _) = release_with(Some(&[0xC4, 0x01, 0x81, 0x00]));
    assert!(matches!(r, Err(ClientError::Protocol(_) | ClientError::Unexpected)), "{r:?}");
}

/// 003-checked-clock-and-links/SR-004: a meter closing its socket instead of answering the
/// release is not a confirmed release.
#[test]
fn a_meter_hanging_up_instead_of_answering_the_release_is_an_error() {
    // Association takes two replies (AARE, HLS result); then the meter hangs up.
    let addr = serve_wrapper(hls_meter(GAK), 64, Some(2));
    let link = WrapperTransport::connect(addr, 0x10, 0x01).unwrap();
    let meter: Client<_, _> = Client::connect(
        link,
        hls_config(0),
        RustCryptoProvider::with_rng(KeyRing::new(GUEK, GAK), FixedRandom(0xA1)),
    )
    .unwrap();
    assert!(matches!(meter.release(), Err(ClientError::Io(_))));
}
