//! Pushes from real meters, which other projects captured.
//!
//! The expected values are the ones those projects publish. `tests/captures/README.md`
//! has the sources and licences.

#![cfg(all(feature = "client", feature = "hdlc", feature = "suite0"))]

use dlms_cosem_kit::Obis;
use dlms_cosem_kit::axdr::{Data, ScaledValue, Unit};
use dlms_cosem_kit::client::{
    NotificationListener, PushLink, ReceivedNotification, SingleMeterKeys, Unverified,
};
use dlms_cosem_kit::codec::ErrorKind;
use dlms_cosem_kit::cosem::CaptureObject;
use dlms_cosem_kit::security::{
    Key, KeyRing, KeyUsage, RustCryptoProvider, SecurityPolicy, SecuritySuite, SystemTitle,
};

const AIDON: &str = include_str!("captures/aidon.hex");
const KAMSTRUP: &str = include_str!("captures/kamstrup.hex");
const KAIFA: &str = include_str!("captures/kaifa_ma304.hex");
const AM550: &str = include_str!("captures/iskra_am550.hex");
const E450: &str = include_str!("captures/landis_gyr_e450.hex");
const CYPRUS: &str = include_str!("captures/landis_gyr_e450_cyprus.hex");
const NETZ_NOE: &str = include_str!("captures/netz_noe_mbus.hex");

const E450_TITLE: SystemTitle = SystemTitle::new(*b"LGZ\0\0\0\0\x01");
const NETZ_NOE_TITLE: SystemTitle = SystemTitle::new(*b"KFM\0\0\0\0\x01");

/// The test keys that both encrypted captures use.
const GUEK: &str = "000102030405060708090A0B0C0D0E0F";
const GAK: &str = "D0D1D2D3D4D5D6D7D8D9DADBDCDDDEDF";

type Listener = NotificationListener<RustCryptoProvider, SingleMeterKeys>;

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .lines()
        .filter(|l| !l.starts_with('#'))
        .flat_map(str::chars)
        .filter_map(|c| c.to_digit(16))
        .map(|d| d as u8)
        .collect();
    assert_eq!(digits.len() % 2, 0);
    digits.chunks(2).map(|d| d[0] << 4 | d[1]).collect()
}

fn key(text: &str) -> [u8; 16] {
    hex(text).try_into().unwrap()
}

fn listener(title: SystemTitle, keys: KeyRing) -> Listener {
    NotificationListener::new(
        RustCryptoProvider::new(KeyRing::default(), (), 0),
        SingleMeterKeys::new(title, keys),
        SecurityPolicy::authenticated_encrypted(SecuritySuite::Suite0),
    )
}

fn no_keys() -> Listener {
    listener(SystemTitle::new([0; 8]), KeyRing::default())
}

fn e450_keys() -> KeyRing {
    KeyRing::new(key(GUEK), key(GAK))
}

fn only_encryption(guek: &str) -> KeyRing {
    let mut keys = KeyRing::default();
    keys.set(KeyUsage::GlobalUnicastEncryption, Key::new(key(guek)));
    keys
}

/// Every APDU in `bytes`, received `chunk` bytes at a time.
fn apdus(link: &mut PushLink<'_>, bytes: &[u8], chunk: usize) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    for mut input in bytes.chunks(chunk) {
        while let Some(apdu) = link.next_apdu(&mut input).unwrap() {
            found.push(apdu.to_vec());
        }
        assert!(input.is_empty());
    }
    found
}

fn the_apdu(mut link: PushLink<'_>, text: &str) -> Vec<u8> {
    let mut found = apdus(&mut link, &hex(text), usize::MAX);
    assert_eq!((found.len(), link.dropped()), (1, 0));
    found.remove(0)
}

fn hdlc_apdu(text: &str) -> Vec<u8> {
    the_apdu(PushLink::hdlc(&mut [0; 4096]), text)
}

fn fields(body: Data<'_>) -> Vec<Data<'_>> {
    body.as_structure()
        .or_else(|| body.as_array())
        .expect("a structure or an array")
        .iter()
        .map(Result::unwrap)
        .collect()
}

/// The value that the push itself puts under `name`.
fn value<'a>(push: &ReceivedNotification<'a>, name: [u8; 6]) -> Data<'a> {
    let mut items = push.notification.items().expect("a push that names its values");
    items.find(|i| i.logical_name == Obis(name)).expect("the name").value
}

fn assert_values(push: &ReceivedNotification<'_>, expected: &[([u8; 6], i64)]) {
    for (name, raw) in expected {
        assert_eq!(value(push, *name).as_i64(), Some(*raw), "{name:?}");
    }
}

fn assert_time(push: &ReceivedNotification<'_>, date: (u16, u8, u8), time: (u8, u8, u8)) {
    let bytes = push.notification.time().expect("a time").to_bytes();
    assert_eq!((u16::from_be_bytes([bytes[0], bytes[1]]), bytes[2], bytes[3]), date);
    assert_eq!((bytes[5], bytes[6], bytes[7]), time);
}

#[test]
fn aidon_han() {
    let mut buf = [0; 1024];
    let push = no_keys().open_unverified(&hdlc_apdu(AIDON), None, &mut buf).unwrap().into_inner();
    assert_eq!((push.system_title, push.invocation_counter), (None, None));
    assert_values(
        &push,
        &[
            ([1, 0, 1, 7, 0, 255], 839),
            ([1, 0, 2, 7, 0, 255], 0),
            ([1, 0, 4, 7, 0, 255], 285),
            ([1, 0, 31, 7, 0, 255], 17),
            ([1, 0, 32, 7, 0, 255], 2317),
            ([1, 0, 1, 8, 0, 255], 44_547_043),
            ([1, 0, 3, 8, 0, 255], 11_022_844),
            ([1, 0, 4, 8, 0, 255], 2_263_855),
        ],
    );
}

#[test]
fn kamstrup_han() {
    let mut buf = [0; 1024];
    let push = no_keys().open_unverified(&hdlc_apdu(KAMSTRUP), None, &mut buf).unwrap().into_inner();
    assert_time(&push, (2022, 4, 18), (13, 28, 0));
    assert_values(
        &push,
        &[
            ([1, 1, 1, 7, 0, 255], 396),
            ([1, 1, 4, 7, 0, 255], 114),
            ([1, 1, 31, 7, 0, 255], 209),
            ([1, 1, 32, 7, 0, 255], 224),
        ],
    );
}

#[test]
fn kaifa_sends_its_time_with_a_type_tag() {
    let mut buf = [0; 1024];
    let push = no_keys().open_unverified(&hdlc_apdu(KAIFA), None, &mut buf).unwrap().into_inner();
    assert_time(&push, (2022, 12, 26), (9, 40, 0));
    // This meter names no objects, so the fields are checked in the order they arrive.
    let fields = fields(push.notification.body());
    assert_eq!(fields.len(), 13);
    assert_eq!(fields[0], Data::OctetString(b"KFM_001"));
    assert_eq!(fields[1], Data::OctetString(b"7359992890941742"));
    assert_eq!(fields[2], Data::OctetString(b"MA304H3E"));
    let numbers: Vec<_> = fields[3..].iter().map(|f| f.as_i64().unwrap()).collect();
    assert_eq!(numbers, [5419, 0, 0, 535, 1329, 22_742, 21_809, 2342, 0, 2328]);

    assert!(push.notification.items().is_none(), "nothing is guessed");
    // Fields 1 and 3, as the source project names them. The other names do not matter here.
    let mut layout = [CaptureObject::new(1, Obis([0, 0, 96, 1, 1, 255]), 2, 0); 13];
    layout[3] = CaptureObject::new(3, Obis([1, 0, 1, 7, 0, 255]), 2, 0);
    let mut items = push.notification.items_as(&layout).unwrap();
    assert_eq!(items.nth(3).unwrap().value.as_i64(), Some(5419));
    assert!(push.notification.items_as(&layout[..12]).is_none());
}

#[test]
fn iskra_am550_cuts_a_push_over_three_ui_frames() {
    let mut buf = [0; 1024];
    let push = no_keys().open_unverified(&hdlc_apdu(AM550), None, &mut buf).unwrap().into_inner();
    assert_time(&push, (2023, 4, 1), (21, 32, 35));
    assert_eq!(fields(push.notification.body()).len(), 16);
    assert_eq!(value(&push, [0, 0, 96, 1, 0, 255]), Data::OctetString(b"12345678"));
    assert_values(
        &push,
        &[
            ([1, 0, 1, 7, 0, 255], 182),
            ([1, 0, 1, 8, 0, 255], 261_927),
            ([1, 0, 2, 8, 0, 255], 63_832),
            // The name of this one is cut by the first frame boundary.
            ([1, 0, 32, 7, 0, 255], 2364),
            ([1, 0, 71, 7, 0, 255], 68),
            ([1, 0, 1, 8, 2, 255], 179_501),
            // And this one by the second.
            ([1, 0, 2, 8, 1, 255], 50_647),
            ([1, 0, 2, 8, 2, 255], 13_185),
        ],
    );
}

#[test]
fn an_e450_push_that_begins_with_its_own_object_list_names_every_value() {
    let mut buf = [0; 1024];
    let push = no_keys().open_unverified(&hdlc_apdu(CYPRUS), None, &mut buf).unwrap().into_inner();
    assert_time(&push, (2026, 6, 8), (18, 46, 2));
    let items: Vec<_> = push.notification.items().unwrap().collect();
    assert_eq!(items.len(), 20);
    assert!(items[0].attribute.unwrap().is_clock_time());
    assert_values(
        &push,
        &[
            ([1, 0, 21, 7, 0, 255], 73),
            ([1, 0, 41, 7, 0, 255], 34),
            ([1, 0, 61, 7, 0, 255], 80),
            ([1, 0, 1, 7, 0, 255], 187),
            ([1, 0, 4, 7, 0, 255], 622),
            ([1, 0, 13, 7, 0, 255], 286),
            ([1, 0, 31, 7, 0, 255], 130),
            ([1, 0, 72, 7, 0, 255], 238),
            ([1, 0, 14, 7, 0, 255], 50),
            ([0, 0, 96, 3, 0, 255], 11),
        ],
    );
}

#[test]
fn scalers_come_with_the_values_that_have_them() {
    let mut buf = [0; 1024];
    let push = no_keys().open_unverified(&hdlc_apdu(AIDON), None, &mut buf).unwrap().into_inner();
    let scaled = |name| push.notification.items().unwrap().find(|i| i.logical_name == Obis(name))?.scaled();
    assert_eq!(scaled([1, 0, 32, 7, 0, 255]), Some(ScaledValue::new(2317, -1, Unit::VOLT)));
    assert_eq!(scaled([0, 0, 1, 0, 0, 255]), None);
}

/// Landis+Gyr E450 sends these between its pushes: `10 C A checksum 16`.
#[test]
fn short_mbus_frames_between_transfer_blocks_do_no_harm() {
    let short = [0x10, 0x40, 0x01, 0x41, 0x16];
    let bytes = hex(E450);
    let mut stream = short.to_vec();
    for frame in [&bytes[..141], &bytes[141..282], &bytes[282..]] {
        stream.extend_from_slice(frame);
        stream.extend_from_slice(&short);
    }
    let mut storage = [0; 1024];
    let mut link = PushLink::hdlc(&mut storage);
    assert_eq!(apdus(&mut link, &stream, usize::MAX), [hdlc_apdu(E450)]);
    assert_eq!(link.dropped(), 0);
}

fn assert_e450(push: &ReceivedNotification<'_>) {
    assert_eq!(push.system_title, Some(E450_TITLE));
    assert_eq!(push.invocation_counter, Some(1_539_018));
    assert_time(push, (2022, 2, 21), (17, 37, 30));
    assert_eq!(fields(push.notification.body()).len(), 33);
    assert_values(
        push,
        &[
            ([1, 0, 1, 8, 0, 255], 4_408_736),
            ([1, 0, 1, 8, 1, 255], 3_593_919),
            ([1, 0, 1, 7, 0, 255], 2893),
            ([1, 0, 3, 8, 2, 255], 233_034),
            ([1, 0, 4, 8, 0, 255], 1_401_005),
            ([1, 0, 4, 7, 0, 255], 0),
        ],
    );
}

#[test]
fn landis_gyr_e450_pushes_in_transfer_blocks_and_verifies() {
    let apdu = hdlc_apdu(E450);
    let mut listener = listener(E450_TITLE, e450_keys());
    let mut buf = [0; 1024];

    let mut forged = apdu.clone();
    *forged.last_mut().unwrap() ^= 1;
    assert_eq!(listener.open(&forged, None, &mut buf).unwrap_err().kind, ErrorKind::BadTag);

    assert_e450(&listener.open(&apdu, None, &mut buf).unwrap());
    assert_eq!(listener.open(&apdu, None, &mut buf).unwrap_err().kind, ErrorKind::Replay);
}

#[test]
fn without_the_authentication_key_the_content_is_only_available_as_unverified() {
    let apdu = hdlc_apdu(E450);
    let mut listener = listener(E450_TITLE, only_encryption(GUEK));
    let mut buf = [0; 1024];
    assert_eq!(listener.open(&apdu, None, &mut buf).unwrap_err().kind, ErrorKind::Unsupported);
    let push: Unverified<ReceivedNotification<'_>> = listener.open_unverified(&apdu, None, &mut buf).unwrap();
    assert_e450(push.get());
    assert_eq!(listener.lookup_mut().replay.highest(), None, "unverified data proves no counter");
}

#[test]
fn netz_noe_sends_an_encrypted_only_push_in_two_mbus_frames() {
    let apdu = the_apdu(PushLink::mbus(&mut [0; 1024]), NETZ_NOE);
    let mut listener = listener(NETZ_NOE_TITLE, only_encryption(GUEK));
    let mut buf = [0; 1024];
    assert_eq!(
        listener.open(&apdu, None, &mut buf).unwrap_err().kind,
        ErrorKind::UnexpectedMessage,
        "nothing in it can be verified"
    );
    let push = listener.open_unverified(&apdu, None, &mut buf).unwrap().into_inner();
    assert_eq!(push.system_title, Some(NETZ_NOE_TITLE));
    assert_eq!(push.invocation_counter, Some(35));
    assert_time(&push, (2021, 9, 27), (9, 47, 15));
    assert_values(
        &push,
        &[
            ([1, 0, 1, 8, 0, 255], 12_937),
            ([1, 0, 2, 8, 0, 255], 0),
            ([1, 0, 32, 7, 0, 255], 2337),
            ([1, 0, 13, 7, 0, 255], 1000),
        ],
    );
    assert_eq!(fields(push.notification.body()).last(), Some(&Data::OctetString(b"123456789012")));
}

#[test]
fn how_the_bytes_arrive_makes_no_difference() {
    // One buffer for both captures in a row, so that nothing left over spoils the second.
    let mut hdlc = hex(E450);
    hdlc.extend(hex(AM550));
    let whole = [hdlc_apdu(E450), hdlc_apdu(AM550)];
    let mbus = hex(NETZ_NOE);
    let mbus_whole = [the_apdu(PushLink::mbus(&mut [0; 1024]), NETZ_NOE)];
    for chunk in 1..200 {
        let mut storage = [0; 600];
        let mut link = PushLink::hdlc(&mut storage);
        assert_eq!(apdus(&mut link, &hdlc, chunk), whole, "chunks of {chunk}");
        assert_eq!(link.dropped(), 0);
        let mut link = PushLink::mbus(&mut storage);
        assert_eq!(apdus(&mut link, &mbus, chunk), mbus_whole, "chunks of {chunk}");
    }
}

#[test]
fn a_damaged_byte_anywhere_costs_one_push_and_yields_no_wrong_one() {
    type New = fn(&mut [u8]) -> PushLink<'_>;
    let links: [(&str, New); 3] =
        [(AM550, |b| PushLink::hdlc(b)), (E450, |b| PushLink::hdlc(b)), (NETZ_NOE, |b| PushLink::mbus(b))];
    for (text, new) in links {
        let good = hex(text);
        let apdu = the_apdu(new(&mut [0; 4096]), text);
        for i in 0..good.len() {
            let mut stream = good.clone();
            stream[i] ^= 0x10;
            stream.extend(&good);
            // A damaged length can make a frame wait for bytes that belong to later ones.
            stream.extend(&good);
            let mut storage = [0; 4096];
            let found = apdus(&mut new(&mut storage), &stream, usize::MAX);
            assert!(found.len() >= 2, "byte {i}: {} pushes", found.len());
            assert!(found.iter().all(|f| *f == apdu), "byte {i}");
        }
    }
}

/// The byte ranges of the frames in a capture whose frame lengths are known.
fn without(text: &str, lengths: &[usize], missing: usize) -> Vec<u8> {
    let bytes = hex(text);
    assert_eq!(bytes.len(), lengths.iter().sum::<usize>());
    let start: usize = lengths[..missing].iter().sum();
    [&bytes[..start], &bytes[start + lengths[missing]..]].concat()
}

#[test]
fn a_missing_block_or_numbered_frame_is_noticed() {
    for missing in 0..3 {
        let mut stream = without(E450, &[141, 141, 50], missing);
        stream.extend(hex(E450));
        let mut storage = [0; 1024];
        let mut link = PushLink::hdlc(&mut storage);
        assert_eq!(apdus(&mut link, &stream, usize::MAX), [hdlc_apdu(E450)], "without block {missing}");
        assert!(link.dropped() > 0);
    }
    for missing in 0..2 {
        let mut stream = without(NETZ_NOE, &[256, 26], missing);
        stream.extend(hex(NETZ_NOE));
        let mut storage = [0; 1024];
        let mut link = PushLink::mbus(&mut storage);
        let expected = [the_apdu(PushLink::mbus(&mut [0; 1024]), NETZ_NOE)];
        assert_eq!(apdus(&mut link, &stream, usize::MAX), expected, "without frame {missing}");
        assert!(link.dropped() > 0);
    }
}

#[test]
fn a_ui_frame_that_vanishes_without_a_trace_does_not_give_a_notification() {
    // UI frames carry no number, so only the content can tell.
    let stream = without(AM550, &[166, 166, 47], 1);
    let mut storage = [0; 1024];
    let mut link = PushLink::hdlc(&mut storage);
    let mut buf = [0; 1024];
    for apdu in apdus(&mut link, &stream, usize::MAX) {
        assert!(no_keys().open_unverified(&apdu, None, &mut buf).is_err());
    }
    // Without its first or last frame it never becomes an APDU at all.
    for missing in [0, 2] {
        let mut storage = [0; 1024];
        let stream = without(AM550, &[166, 166, 47], missing);
        assert!(apdus(&mut PushLink::hdlc(&mut storage), &stream, usize::MAX).is_empty());
    }
}

#[test]
fn an_apdu_larger_than_the_buffer_is_an_error_and_the_link_goes_on() {
    let mut storage = [0; 200];
    let mut link = PushLink::hdlc(&mut storage);
    let mut stream = hex(E450);
    stream.extend(hex(KAIFA));
    let mut input = &stream[..];
    let (mut errors, mut found) = (0, Vec::new());
    loop {
        match link.next_apdu(&mut input) {
            Ok(Some(apdu)) => found.push(apdu.to_vec()),
            Ok(None) => break,
            Err(e) => {
                assert!(matches!(e.kind, ErrorKind::BufferTooSmall { .. }));
                errors += 1;
            }
        }
    }
    assert_eq!(errors, 1);
    assert_eq!(found, [hdlc_apdu(KAIFA)]);
}
