//! The blocking client against scripted meters: what goes out, and what it makes of
//! answers a conforming meter would not send. Every byte a meter says here is written out
//! by hand.

use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex};

use dlms_cosem_kit::axdr::{Data, DataBuf, DateTime, ScaledValue, Unit};
use dlms_cosem_kit::client::{
    AccessItem, Client, ClientConfig, ClientError, Notification, ProfileRange, Transport,
};
use dlms_cosem_kit::cosem::EntryDescriptor;
use dlms_cosem_kit::obis::Obis;
use dlms_cosem_kit::security::{
    Authentication, FixedRandom, KeyRing, RustCryptoProvider, Secret, SystemTitle,
};
use dlms_cosem_kit::xdlms::{
    ActionResult, AttributeDescriptor, Conformance, DataAccessResult, MethodDescriptor,
};

const ENERGY: Obis = Obis::new(1, 0, 1, 8, 0, 255);

/// GET, SET and ACTION with their block forms, and selective access.
const BASIC: [u8; 3] = [0x00, 0x7C, 0x1F];
/// The same with multiple references.
const LISTS: [u8; 3] = [0x00, 0x7E, 0x1F];
/// The same with the ACCESS service.
const ACCESS: [u8; 3] = [0x00, 0x7C, 0x5F];
/// The same with general block transfer.
const GBT: [u8; 3] = [0x20, 0x7C, 0x1F];

/// A meter that answers each request with what `answer` returns, and then says nothing.
struct Script<F> {
    aare: Vec<u8>,
    answer: F,
    sent: Vec<Vec<u8>>,
    queue: VecDeque<Vec<u8>>,
    closed: Arc<Mutex<bool>>,
}

impl<F: FnMut(&[u8]) -> Vec<Vec<u8>>> Transport for Script<F> {
    fn send(&mut self, apdu: &[u8]) -> io::Result<()> {
        if apdu.first() == Some(&0x60) {
            self.queue.push_back(self.aare.clone());
            return Ok(());
        }
        self.sent.push(apdu.to_vec());
        self.queue.extend((self.answer)(apdu));
        Ok(())
    }
    fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let apdu = self.queue.pop_front().ok_or(io::ErrorKind::TimedOut)?;
        buf[..apdu.len()].copy_from_slice(&apdu);
        Ok(apdu.len())
    }
    fn close(&mut self) -> io::Result<()> {
        *self.closed.lock().unwrap() = true;
        Ok(())
    }
}

/// An accepting AARE with no mechanism name: conformance, then the largest APDU taken.
fn aare(conformance: [u8; 3], max_pdu: u16) -> Vec<u8> {
    let mut a = vec![
        0x61, 0x29, 0xA1, 0x09, 0x06, 0x07, 0x60, 0x85, 0x74, 0x05, 0x08, 0x01, 0x01, 0xA2, 0x03, 0x02, 0x01,
        0x00, 0xA3, 0x05, 0xA1, 0x03, 0x02, 0x01, 0x00, 0xBE, 0x10, 0x04, 0x0E, 0x08, 0x00, 0x06, 0x5F, 0x1F,
        0x04, 0x00,
    ];
    a.extend_from_slice(&conformance);
    a.extend_from_slice(&max_pdu.to_be_bytes());
    a.extend_from_slice(&[0x00, 0x07]);
    a
}

fn script<F: FnMut(&[u8]) -> Vec<Vec<u8>>>(conformance: [u8; 3], max_pdu: u16, answer: F) -> Script<F> {
    Script {
        aare: aare(conformance, max_pdu),
        answer,
        sent: Vec::new(),
        queue: VecDeque::new(),
        closed: Arc::default(),
    }
}

fn provider() -> RustCryptoProvider<FixedRandom> {
    RustCryptoProvider::new(KeyRing::default(), FixedRandom(0xA1), 0)
}

type Scripted<F> = Client<Script<F>, RustCryptoProvider<FixedRandom>>;

fn connect<F: FnMut(&[u8]) -> Vec<Vec<u8>>>(link: Script<F>) -> Scripted<F> {
    Client::connect(link, ClientConfig::default(), provider()).unwrap()
}

/// `C4 01 <invoke id> 00 <value>`
fn data(request: &[u8], value: &[u8]) -> Vec<u8> {
    [&[0xC4, 0x01, request[2], 0x00], value].concat()
}

fn attribute(class_id: u16, id: i8) -> AttributeDescriptor {
    AttributeDescriptor::new(class_id, ENERGY, id)
}

// ---- association ---------------------------------------------------------------------------

/// Meters accept a password without naming the mechanism in the answer.
#[test]
fn a_password_association_accepted_without_a_mechanism_name_stands() {
    let config = ClientConfig {
        authentication: Authentication::Low(Secret::new(b"12345678").unwrap()),
        ..Default::default()
    };
    let link = script(BASIC, 1024, |r| vec![data(r, &[0x11, 7])]);
    let mut meter = Client::<_, _>::connect(link, config.clone(), provider()).unwrap();
    assert_eq!(meter.get(attribute(1, 2)).unwrap().as_u64(), Some(7));

    // High-level security decides who the meter is, so there it must be named.
    let config = ClientConfig {
        authentication: Authentication::HighGmac,
        system_title: Some(SystemTitle::new(*b"CLI\x00\x00\x00\x00\x01")),
        ..config
    };
    let link = script(BASIC, 1024, |_| vec![]);
    let keyed = RustCryptoProvider::new(KeyRing::new([1; 16], [2; 16]), FixedRandom(0xA1), 0);
    let result = Client::<_, _>::connect(link, config, keyed);
    assert!(matches!(result, Err(ClientError::Rejected { .. })), "{result:?}");
}

#[test]
fn a_refused_association_closes_the_link() {
    let mut link = script(BASIC, 1024, |_| vec![]);
    link.aare[17] = 0x01; // rejected permanently
    link.aare[24] = 0x01;
    let closed = link.closed.clone();
    let result = Client::<_, _>::connect(link, ClientConfig::default(), provider());
    assert!(matches!(result, Err(ClientError::Rejected { .. })), "{result:?}");
    assert!(*closed.lock().unwrap());
}

#[test]
fn a_service_the_meter_did_not_agree_to_sends_nothing() {
    let mut meter = connect(script([0x00, 0x00, 0x10], 1024, |_| vec![])); // GET only
    let value = Data::Unsigned(1);
    assert!(matches!(meter.set(attribute(1, 2), &value), Err(ClientError::NotOffered(Conformance::SET))));
    assert!(matches!(
        meter.action(MethodDescriptor::new(3, ENERGY, 1), None),
        Err(ClientError::NotOffered(Conformance::ACTION))
    ));
    assert!(matches!(
        meter.access(&[AccessItem::Get { descriptor: attribute(1, 2), access: None }]),
        Err(ClientError::NotOffered(Conformance::ACCESS))
    ));
    let mut buf = [0u8; 64];
    let access = EntryDescriptor::entries(1, 2).to_selective_access(&mut buf).unwrap();
    assert!(matches!(
        meter.get_selected(attribute(7, 2), access),
        Err(ClientError::NotOffered(Conformance::SELECTIVE_ACCESS))
    ));
    assert!(meter.transport_mut().sent.is_empty());
}

// ---- request sizes ---------------------------------------------------------------------------

/// Takes `C1 01` whole and `C1 02`/`C1 03` in blocks, and gathers the value.
fn storing(value: Arc<Mutex<Vec<u8>>>) -> impl FnMut(&[u8]) -> Vec<Vec<u8>> {
    move |r| {
        // Tag, choice, invoke id; then the descriptor and the selection flag, first time.
        let at = if r[1] == 0x02 { 13 } else { 3 };
        assert!(matches!(r[1], 0x02 | 0x03), "a value this long goes out in blocks");
        let (last, number, rest) = (r[at], &r[at + 1..at + 5], &r[at + 5..]);
        let (len, header) = match rest[0] {
            0x81 => (usize::from(rest[1]), 2),
            0x82 => (usize::from(u16::from_be_bytes([rest[1], rest[2]])), 3),
            n => (usize::from(n), 1),
        };
        assert_eq!(rest.len(), header + len, "a whole block");
        value.lock().unwrap().extend_from_slice(&rest[header..]);
        let mut answer = vec![0xC5, if last == 1 { 0x03 } else { 0x02 }, r[2]];
        if last == 1 {
            answer.push(0x00);
        }
        answer.extend_from_slice(number);
        vec![answer]
    }
}

/// Zero means the meter sets no limit.
#[test]
fn a_long_write_fits_every_size_a_meter_can_announce() {
    let bytes = vec![0x5A; 3000];
    for max_pdu in [0u16, 64, 512, 1024, 1060, 2048, 65535] {
        let stored = Arc::new(Mutex::new(Vec::new()));
        let mut meter = connect(script(BASIC, max_pdu, storing(stored.clone())));
        meter.set(attribute(1, 2), &Data::OctetString(&bytes)).unwrap_or_else(|e| panic!("{max_pdu}: {e}"));
        let stored = stored.lock().unwrap();
        assert_eq!(stored[..4], [0x09, 0x82, 0x0B, 0xB8], "{max_pdu}");
        assert_eq!(stored[4..], bytes, "{max_pdu}");
        for request in &meter.transport_mut().sent {
            assert!(max_pdu == 0 || request.len() <= usize::from(max_pdu), "{max_pdu}: {}", request.len());
        }
    }
}

#[test]
fn a_request_that_cannot_be_split_is_refused_before_it_is_sent() {
    let mut meter = connect(script(ACCESS, 64, |_| vec![]));
    let items = [AccessItem::Get { descriptor: attribute(1, 2), access: None }; 6];
    assert!(matches!(meter.access(&items), Err(ClientError::RequestTooLarge { limit: 64 })));
    assert!(meter.transport_mut().sent.is_empty());
}

/// `C4 03 <invoke id> <count>` and one unsigned per attribute asked for.
fn numbering() -> impl FnMut(&[u8]) -> Vec<Vec<u8>> {
    let mut next = 0u8;
    move |r| {
        assert_eq!(r[1], 0x03);
        let mut answer = vec![0xC4, 0x03, r[2], r[3]];
        for _ in 0..r[3] {
            answer.extend_from_slice(&[0x00, 0x11, next]);
            next += 1;
        }
        vec![answer]
    }
}

#[test]
fn a_list_too_long_for_the_meter_is_split_in_order() {
    let mut meter = connect(script(LISTS, 128, numbering()));
    let results = meter.get_list(&[attribute(1, 2); 40]).unwrap();
    let values: Vec<_> = results.into_iter().map(|r| r.unwrap().as_u64().unwrap()).collect();
    assert_eq!(values, (0..40).collect::<Vec<u64>>());
    let sent = &meter.transport_mut().sent;
    assert!(sent.len() > 1 && sent.iter().all(|r| r.len() <= 128));
}

#[test]
fn a_meter_without_multiple_references_is_asked_one_at_a_time() {
    let mut meter = connect(script(BASIC, 1024, |r| {
        assert_eq!(r[1], 0x01);
        vec![if r[11] == 3 { vec![0xC4, 0x01, r[2], 0x01, 0x03] } else { data(r, &[0x11, r[11]]) }]
    }));
    let results = meter.get_list(&[attribute(1, 2), attribute(1, 3), attribute(1, 4)]).unwrap();
    assert_eq!(
        results,
        [Ok(DataBuf::Unsigned(2)), Err(DataAccessResult::ReadWriteDenied), Ok(DataBuf::Unsigned(4))]
    );
    assert_eq!(meter.transport_mut().sent.len(), 3);
}

/// A meter whose acknowledgements never move must not be sent the same block for ever.
#[test]
fn an_upload_that_is_never_acknowledged_ends() {
    let mut meter = connect(script(GBT, 128, |_| vec![vec![0xE0, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00]]));
    assert!(meter.set(attribute(1, 2), &Data::OctetString(&[0; 500])).is_err());
    assert!(meter.transport_mut().sent.len() < 50, "{}", meter.transport_mut().sent.len());
}

/// A client that announces no limit takes what then comes.
#[test]
fn a_client_without_a_size_limit_takes_a_long_answer() {
    let mut value = vec![0x09, 0x82, 0x0B, 0xB8];
    value.extend_from_slice(&[0x5A; 3000]);
    let link = script(BASIC, 1024, move |r| vec![data(r, &value)]);
    let config = ClientConfig { max_pdu_size: 0, ..Default::default() };
    let mut meter = Client::<_, _>::connect(link, config, provider()).unwrap();
    assert_eq!(meter.get(attribute(1, 2)).unwrap().as_bytes(), Some(&[0x5A; 3000][..]));
}

// ---- which reply answers which request -------------------------------------------------------

#[test]
fn a_reply_that_comes_after_its_call_gave_up_is_skipped() {
    let mut late: Option<Vec<u8>> = None;
    let mut meter = connect(script(BASIC, 1024, move |r| match late.take() {
        None => {
            late = Some(data(r, &[0x11, 1]));
            vec![]
        }
        Some(late) => vec![late, data(r, &[0x11, 2])],
    }));
    assert!(matches!(meter.get(attribute(1, 2)), Err(ClientError::Io(_))));
    assert_eq!(meter.get(attribute(1, 3)).unwrap().as_u64(), Some(2));
}

#[test]
fn an_answer_of_another_service_is_skipped() {
    // SET says "success" to an ACTION; then the ACTION is refused.
    let mut meter = connect(script(BASIC, 1024, |r| {
        vec![vec![0xC5, 0x01, r[2], 0x00], vec![0xC7, 0x01, r[2], 0x03, 0x00]]
    }));
    let result = meter.action(MethodDescriptor::new(3, ENERGY, 1), None);
    assert!(matches!(result, Err(ClientError::ActionFailed(ActionResult::ReadWriteDenied))), "{result:?}");
}

/// The ACCESS service has an invoke id of its own, four bytes long.
#[test]
fn an_access_answer_under_another_invoke_id_is_skipped() {
    let answer = |r: &[u8], id: u8, value: u8| {
        [&[0xDA], &r[1..4], &[id], &[0x00, 0x00, 0x01, 0x11, value, 0x01, 0x01, 0x00]].concat()
    };
    let mut meter =
        connect(script(ACCESS, 1024, move |r| vec![answer(r, r[4] ^ 0x02, 1), answer(r, r[4], 2)]));
    let results = meter.access(&[AccessItem::Get { descriptor: attribute(1, 2), access: None }]).unwrap();
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].1, DataBuf::Unsigned(2));
}

/// An acknowledgement of a block that was not sent does not send the next one.
#[test]
fn an_acknowledgement_of_the_wrong_block_is_not_one() {
    let mut meter = connect(script(BASIC, 256, |r| vec![vec![0xC5, 0x02, r[2], 0x00, 0x00, 0x00, 99]]));
    assert!(meter.set(attribute(1, 2), &Data::OctetString(&[0; 1000])).is_err());
    assert_eq!(meter.transport_mut().sent.len(), 1);
}

#[test]
fn a_method_that_ran_with_its_return_value_refused_says_so() {
    let mut meter = connect(script(BASIC, 1024, |r| vec![vec![0xC7, 0x01, r[2], 0x00, 0x01, 0x01, 0x03]]));
    let method = MethodDescriptor::new(3, ENERGY, 1);
    let result = meter.action(method, None);
    assert!(
        matches!(result, Err(ClientError::NoReturnValue(DataAccessResult::ReadWriteDenied))),
        "{result:?}"
    );
    let outcomes = meter.action_list(&[(method, None)]).unwrap();
    assert_eq!(outcomes[0].result, ActionResult::Success);
    assert_eq!(outcomes[0].value, Some(Err(DataAccessResult::ReadWriteDenied)));
}

/// A meter may push at any time. The call that is waiting gets its own answer.
#[test]
fn a_notification_before_the_answer_goes_to_the_handler() {
    let event = [
        &[0xC2, 0x00, 0x00, 0x03][..],
        ENERGY.as_bytes(),
        &[0x02, 0x11, 9], // attribute 2, unsigned 9
    ]
    .concat();
    let mut meter = connect(script(BASIC, 1024, move |r| vec![event.clone(), data(r, &[0x11, 1])]));
    assert_eq!(meter.get(attribute(1, 2)).unwrap().as_u64(), Some(1), "without a handler it is skipped");

    let seen = Arc::new(Mutex::new(Vec::new()));
    let sink = seen.clone();
    meter.on_notification(move |n| {
        assert!(matches!(n, Notification::Event(_)));
        sink.lock().unwrap().push(n.body().as_u64());
    });
    assert_eq!(meter.get(attribute(1, 2)).unwrap().as_u64(), Some(1));
    assert_eq!(*seen.lock().unwrap(), [Some(9)]);
}

// ---- reads in one call -----------------------------------------------------------------------

/// A demand register keeps its unit in attribute 4; attribute 3 is the last average.
#[test]
fn each_register_class_has_its_unit_where_the_class_says() {
    for (class_id, unit_attribute) in [(3, 3), (4, 3), (5, 4)] {
        let mut meter = connect(script(BASIC, 1024, move |r| {
            assert_eq!(r[3..5], [0x00, class_id as u8]);
            vec![match r[11] {
                2 => data(r, &[0x12, 0x01, 0x02]),
                a if a == unit_attribute => data(r, &[0x02, 0x02, 0x0F, 0xFE, 0x16, 0x1B]),
                _ => data(r, &[0x12, 0x00, 0x00]),
            }]
        }));
        let value = meter.read_register(class_id, ENERGY).unwrap();
        assert_eq!(value, ScaledValue::new(258, -2, Unit::WATT), "class {class_id}");
        assert!(meter.read_register(1, ENERGY).is_err());
    }
}

/// Clock and energy, every 15 minutes, with the times of all rows but the first left out.
fn profile(sort_method: Option<u8>) -> impl FnMut(&[u8]) -> Vec<Vec<u8>> {
    move |r| {
        assert_eq!(r[3..5], [0x00, 0x07]);
        vec![match r[11] {
            2 => data(
                r,
                &[
                    0x01, 0x03, // three rows
                    0x02, 0x02, 0x09, 0x0C, 0x07, 0xEA, 0x01, 0x0F, 0x04, 0x01, 0x00, 0x00, 0x00, 0x80, 0x00,
                    0x00, 0x06, 0x00, 0x00, 0x00, 0x64, // 2026-01-15 01:00, 100
                    0x02, 0x02, 0x00, 0x06, 0x00, 0x00, 0x00, 0x65, // no time, 101
                    0x02, 0x02, 0x00, 0x06, 0x00, 0x00, 0x00, 0x66, // no time, 102
                ],
            ),
            3 => data(
                r,
                &[
                    0x01, 0x02, // two columns: the clock's time, the register's value
                    0x02, 0x04, 0x12, 0x00, 0x08, 0x09, 0x06, 0, 0, 1, 0, 0, 255, 0x0F, 0x02, 0x12, 0x00,
                    0x00, 0x02, 0x04, 0x12, 0x00, 0x03, 0x09, 0x06, 1, 0, 1, 8, 0, 255, 0x0F, 0x02, 0x12,
                    0x00, 0x00,
                ],
            ),
            4 => data(r, &[0x06, 0x00, 0x00, 0x03, 0x84]), // 900 seconds
            5 => match sort_method {
                Some(m) => data(r, &[0x16, m]),
                None => vec![0xC4, 0x01, r[2], 0x01, 0x03],
            },
            _ => data(
                r,
                &[0x02, 0x04, 0x12, 0x00, 0x00, 0x09, 0x06, 0, 0, 0, 0, 0, 0, 0x0F, 0x00, 0x12, 0x00, 0x00],
            ),
        }]
    }
}

#[test]
fn a_profile_is_read_with_its_columns_and_the_time_of_every_row() {
    let clock = |t: Option<DateTime>| t.map(|t| (t.day_of_month, t.hour, t.minute));
    for (sort_method, times) in [
        (Some(1), [Some((15, 1, 0)), Some((15, 1, 15)), Some((15, 1, 30))]), // fifo
        (Some(2), [Some((15, 1, 0)), Some((15, 0, 45)), Some((15, 0, 30))]), // lifo
        (None, [Some((15, 1, 0)), None, None]),                              // unknown: nothing is made up
    ] {
        let mut meter = connect(script(BASIC, 1024, profile(sort_method)));
        let load = meter.read_profile(ENERGY, ProfileRange::All).unwrap();
        assert_eq!(load.capture_period, Some(900));
        assert_eq!(load.columns.len(), 2);
        assert_eq!(load.rows.iter().map(|r| clock(r.time)).collect::<Vec<_>>(), times, "{sort_method:?}");
        let energy = load.column(ENERGY, 2).unwrap();
        let values: Vec<_> = load.rows.iter().map(|r| r.values[energy].as_u64()).collect();
        assert_eq!(values, [Some(100), Some(101), Some(102)]);
    }
}

#[test]
fn a_profile_range_selects_at_the_meter() {
    let time = |hour| DateTime::from_civil(2026, 1, 15, hour, 0, 0, 0).unwrap();
    for (range, selector) in [(ProfileRange::Between(time(1), time(2)), 1), (ProfileRange::Entries(1, 3), 2)]
    {
        let mut meter = connect(script(BASIC, 1024, profile(Some(1))));
        assert_eq!(meter.read_profile(ENERGY, range).unwrap().rows.len(), 3);
        let request = meter.transport_mut().sent.last().unwrap();
        assert_eq!(request[11..14], [2, 1, selector], "attribute, selection present, selector");
    }
}

#[test]
fn a_written_selection_goes_out_with_the_value() {
    let mut meter = connect(script(BASIC, 1024, |r| vec![vec![0xC5, 0x01, r[2], 0x00]]));
    let mut buf = [0u8; 64];
    let access = EntryDescriptor::entries(1, 2).to_selective_access(&mut buf).unwrap();
    meter.set_selected(attribute(7, 2), access, &Data::Unsigned(5)).unwrap();
    let request = &meter.transport_mut().sent[0];
    assert_eq!(request[11..14], [2, 1, 2]);
    assert_eq!(request[request.len() - 2..], [0x11, 5]);
}

#[cfg(feature = "suite0")]
#[test]
fn the_counter_to_start_from_is_one_above_the_meters() {
    use dlms_cosem_kit::client::read_invocation_counter;
    let counter = Obis::new(0, 0, 43, 1, 1, 255);
    for (value, next) in [
        (&[0x06, 0x00, 0x00, 0x00, 0x09][..], Some(10)),
        (&[0x06, 0xFF, 0xFF, 0xFF, 0xFF], None), // used up
        (&[0x09, 0x01, 0x00], None),             // no number
    ] {
        let link = script(BASIC, 1024, move |r| {
            assert_eq!(r[3..11], [0x00, 0x01, 0, 0, 43, 1, 1, 255]);
            vec![data(r, value)]
        });
        let closed = link.closed.clone();
        assert_eq!(read_invocation_counter(link, counter).ok(), next);
        assert!(*closed.lock().unwrap());
    }
}

#[cfg(feature = "sn")]
mod short_names {
    use super::*;
    use dlms_cosem_kit::acse::Referencing;
    use dlms_cosem_kit::client::ClientSession;
    use dlms_cosem_kit::xdlms::VariableAccess;

    /// The same AARE for short-name referencing: another context, and VAA name FA00.
    fn aare_sn(conformance: [u8; 3]) -> Vec<u8> {
        let mut a = aare(conformance, 1024);
        a[12] = 0x02;
        let vaa = a.len() - 2;
        a[vaa..].copy_from_slice(&[0xFA, 0x00]);
        a
    }

    fn config() -> ClientConfig {
        ClientConfig {
            referencing: Referencing::ShortName,
            conformance: Conformance::READ
                | Conformance::WRITE
                | Conformance::UNCONFIRMED_WRITE
                | Conformance::MULTIPLE_REFERENCES,
            ..Default::default()
        }
    }

    /// Conformance bit 5 alone: the confirmed service is not needed.
    #[test]
    fn an_unconfirmed_write_needs_only_its_own_conformance_bit() {
        for (bits, allowed) in [([0x04, 0, 0], true), ([0x08, 0, 0], false)] {
            let mut session: ClientSession<_> = ClientSession::new(config(), provider()).unwrap();
            let mut out = [0u8; 128];
            session.associate_request(&mut out).unwrap();
            session.handle_associate_response(&aare_sn(bits)).unwrap();
            let names = [VariableAccess::VariableName(0x0028)];
            let n = session.unconfirmed_write_request(&names, &[Data::Unsigned(1)], &mut out);
            assert_eq!(n.is_ok(), allowed, "{bits:02X?}");
            assert!(!allowed || out[0] == 0x16);
        }
    }

    /// READ is bit 3, WRITE bit 4: one request each, for a meter without lists.
    #[test]
    fn short_names_are_read_and_written_one_result_each() {
        let mut link = script([0; 3], 1024, |r| {
            vec![match (r[0], r[4]) {
                (0x05, 0x28) => vec![0x0C, 0x01, 0x00, 0x11, 7],
                (0x05, _) => vec![0x0C, 0x01, 0x01, 0x04],
                (0x06, 0x28) => vec![0x0D, 0x01, 0x00],
                _ => vec![0x0D, 0x01, 0x01, 0x03],
            }]
        });
        link.aare = aare_sn([0x18, 0x00, 0x00]);
        let mut meter: Scripted<_> = Client::connect(link, config(), provider()).unwrap();
        let names = [VariableAccess::VariableName(0x0028), VariableAccess::VariableName(0x0030)];
        assert_eq!(
            meter.read(&names).unwrap(),
            [Ok(DataBuf::Unsigned(7)), Err(DataAccessResult::ObjectUndefined)]
        );
        assert_eq!(
            meter.write(&names.map(|n| (n, Data::Unsigned(1)))).unwrap(),
            [Ok(()), Err(DataAccessResult::ReadWriteDenied)]
        );
        assert_eq!(meter.transport_mut().sent.len(), 4);
    }

    /// Without an invoke id a late answer cannot be told from the next one.
    #[test]
    fn a_short_name_exchange_that_fails_ends_the_association() {
        let mut link = script([0; 3], 1024, |_| vec![]);
        link.aare = aare_sn([0x18, 0x00, 0x00]);
        let mut meter: Scripted<_> = Client::connect(link, config(), provider()).unwrap();
        let names = [VariableAccess::VariableName(0x0028)];
        assert!(matches!(meter.read(&names), Err(ClientError::Io(_))));
        assert!(matches!(meter.read(&names), Err(ClientError::NotAssociated)));
    }
}
