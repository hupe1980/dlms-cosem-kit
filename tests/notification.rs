//! Pushed notifications — the customer-interface case.
//!
//! A meter emits these on its own initiative with no association and nothing to
//! correlate. The only thing that says which key opens one is the system title inside
//! it, which is why the listener is a different object from a client session.

use dlms_cosem_kit::Obis;
use dlms_cosem_kit::axdr::{Data, DateTime};
use dlms_cosem_kit::client::{Notification, NotificationListener, PushKeyLookup, SingleMeterKeys};
use dlms_cosem_kit::codec::{Decode, Encode, ErrorKind, SliceWriter, Writer};
use dlms_cosem_kit::security::{
    CryptoProvider, KeyRing, Protector, ReplayWindow, RustCryptoProvider, SecurityPolicy, SecuritySuite,
    SystemTitle,
};
use dlms_cosem_kit::xdlms::{
    Apdu, ApduTag, AttributeDescriptor, CipheredService, DataNotification, GeneralGloCiphering, LongInvokeId,
    OptionalDateTime,
};

const GUEK: [u8; 16] =
    [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F];
const GAK: [u8; 16] =
    [0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF];
const METER: SystemTitle = SystemTitle::new([0x4C, 0x47, 0x5A, 0x00, 0x12, 0x34, 0x56, 0x78]);

/// Build the notification a meter would push: a structure of three captured values,
/// authenticated and encrypted, wrapped in `general-glo-ciphering` so the receiver can
/// find the key by system title.
fn push_frame(counter: u32, out: &mut [u8]) -> usize {
    let mut body = [0u8; 64];
    let mut bw = SliceWriter::new(&mut body);
    // structure { octet-string logical name, double-long-unsigned energy, date-time }
    bw.write_bytes(&[0x02, 0x03]).unwrap();
    Data::OctetString(&[1, 0, 1, 8, 0, 255]).encode(&mut bw).unwrap();
    Data::DoubleLongUnsigned(4_242_424).encode(&mut bw).unwrap();
    Data::DateTime(DateTime::from_civil(2026, 9, 6, 7, 30, 0, 120).unwrap()).encode(&mut bw).unwrap();
    let body_len = bw.written();
    let notification_body = Data::from_bytes(&body[..body_len]).unwrap();

    let mut plain = [0u8; 128];
    let mut pw = SliceWriter::new(&mut plain);
    pw.write_u8(ApduTag::DataNotification.as_u8()).unwrap();
    DataNotification {
        long_invoke_id: LongInvokeId::new(counter),
        date_time: OptionalDateTime(None),
        body: notification_body,
    }
    .encode(&mut pw)
    .unwrap();
    let plain_len = pw.written();

    let policy = SecurityPolicy::authenticated_encrypted(SecuritySuite::Suite0);
    let protector = Protector::new(RustCryptoProvider::new(KeyRing::new(GUEK, GAK), (), 0), policy);
    let mut payload = [0u8; 160];
    let payload = protector.protect(&METER, counter, &GAK, &plain[..plain_len], &mut payload).unwrap();

    let mut w = SliceWriter::new(out);
    w.write_u8(ApduTag::GeneralGloCiphering.as_u8()).unwrap();
    GeneralGloCiphering {
        system_title: METER.as_bytes(),
        ciphered: CipheredService {
            security_control: policy.control(),
            invocation_counter: counter,
            payload,
        },
    }
    .encode(&mut w)
    .unwrap();
    w.written()
}

fn listener() -> NotificationListener<RustCryptoProvider, SingleMeterKeys> {
    NotificationListener::new(
        RustCryptoProvider::new(KeyRing::default(), (), 0),
        SingleMeterKeys::new(METER, KeyRing::new(GUEK, GAK)),
        SecurityPolicy::authenticated_encrypted(SecuritySuite::Suite0),
    )
}

/// A listener that reorders: the window is a property of the meter, not of the listener.
fn listener_with_window(width: u32) -> NotificationListener<RustCryptoProvider, SingleMeterKeys> {
    let mut keys = SingleMeterKeys::new(METER, KeyRing::new(GUEK, GAK));
    keys.replay = ReplayWindow::new(width);
    NotificationListener::new(
        RustCryptoProvider::new(KeyRing::default(), (), 0),
        keys,
        SecurityPolicy::authenticated_encrypted(SecuritySuite::Suite0),
    )
}

#[test]
fn a_ciphered_push_is_decrypted_and_its_values_read() {
    let mut frame = [0u8; 256];
    let n = push_frame(1, &mut frame);
    let mut buf = [0u8; 256];
    let notification = listener().open(&frame[..n], None, &mut buf).unwrap();

    assert_eq!(notification.system_title, Some(METER));
    assert_eq!(notification.invocation_counter, Some(1));
    let fields = notification.notification.body().as_structure().expect("a structure of captured values");
    assert_eq!(fields.len(), 3);
    assert_eq!(fields.get(0).unwrap().as_obis(), Some(dlms_cosem_kit::Obis::new(1, 0, 1, 8, 0, 255)));
    assert_eq!(fields.get(1).unwrap().as_u64(), Some(4_242_424));
    match fields.get(2).unwrap() {
        // 2026-09-06T07:30:00+02:00 is 05:30 UTC. The value is what Python's
        // datetime gives for the same instant, computed by something that has never
        // seen this crate's calendar arithmetic.
        Data::DateTime(dt) => assert_eq!(dt.to_unix_seconds(), Some(1_788_672_600)),
        other => panic!("expected a date-time, got {other:?}"),
    }
}

#[test]
fn a_push_from_a_meter_we_have_no_key_for_is_refused_not_guessed() {
    let mut frame = [0u8; 256];
    let n = push_frame(1, &mut frame);
    let mut listener = NotificationListener::new(
        RustCryptoProvider::new(KeyRing::default(), (), 0),
        SingleMeterKeys::new(SystemTitle::new([0xFF; 8]), KeyRing::new(GUEK, GAK)),
        SecurityPolicy::authenticated_encrypted(SecuritySuite::Suite0),
    );
    let mut buf = [0u8; 256];
    assert_eq!(listener.open(&frame[..n], None, &mut buf).unwrap_err().kind, ErrorKind::Unsupported);
}

#[test]
fn a_tampered_push_does_not_verify() {
    let mut frame = [0u8; 256];
    let n = push_frame(1, &mut frame);
    frame[n - 20] ^= 0x01;
    let mut buf = [0u8; 256];
    assert_eq!(listener().open(&frame[..n], None, &mut buf).unwrap_err().kind, ErrorKind::BadTag);
}

#[test]
fn a_replayed_push_is_refused_once_a_counter_has_been_seen() {
    let mut listener = listener();
    let mut buf = [0u8; 256];

    let mut first = [0u8; 256];
    let n1 = push_frame(5, &mut first);
    listener.open(&first[..n1], None, &mut buf).unwrap();

    // The same frame again.
    assert_eq!(
        listener.open(&first[..n1], None, &mut buf).unwrap_err().kind,
        ErrorKind::Replay,
        "a repeated invocation counter is a replay"
    );

    // An older one.
    let mut older = [0u8; 256];
    let n2 = push_frame(4, &mut older);
    assert_eq!(listener.open(&older[..n2], None, &mut buf).unwrap_err().kind, ErrorKind::Replay);

    // A newer one is fine.
    let mut newer = [0u8; 256];
    let n3 = push_frame(6, &mut newer);
    assert!(listener.open(&newer[..n3], None, &mut buf).is_ok());
}

#[test]
fn a_reorder_window_only_opens_when_it_is_asked_for() {
    let mut buf = [0u8; 256];
    let mut strict = listener();
    let mut lenient = listener_with_window(10);

    let mut tenth = [0u8; 256];
    let n = push_frame(10, &mut tenth);
    strict.open(&tenth[..n], None, &mut buf).unwrap();
    lenient.open(&tenth[..n], None, &mut buf).unwrap();

    let mut eighth = [0u8; 256];
    let n = push_frame(8, &mut eighth);
    assert!(strict.open(&eighth[..n], None, &mut buf).is_err());
    assert!(lenient.open(&eighth[..n], None, &mut buf).is_ok(), "within the window");
}

#[test]
fn an_unprotected_data_notification_decodes_as_unverified() {
    let mut body = [0u8; 32];
    let mut bw = SliceWriter::new(&mut body);
    Data::DoubleLongUnsigned(7).encode(&mut bw).unwrap();
    let n = bw.written();
    let mut frame = [0u8; 64];
    let mut w = SliceWriter::new(&mut frame);
    Apdu::DataNotification(DataNotification {
        long_invoke_id: LongInvokeId::new(1),
        date_time: OptionalDateTime(None),
        body: Data::from_bytes(&body[..n]).unwrap(),
    })
    .encode(&mut w)
    .unwrap();
    let n = w.written();

    let mut buf = [0u8; 64];
    // A listener that demands protection must refuse an unprotected frame outright…
    assert_eq!(
        listener().open(&frame[..n], None, &mut buf).unwrap_err().kind,
        ErrorKind::UnexpectedMessage,
        "an unprotected push is not what an authenticated-encrypted listener asked for"
    );
    // …and gives its content only as unverified.
    let notification = listener().open_unverified(&frame[..n], None, &mut buf).unwrap().into_inner();
    assert_eq!(notification.system_title, None);
    assert_eq!(notification.invocation_counter, None);
    assert_eq!(notification.notification.body().as_u64(), Some(7));
}

/// The hole a listener that reads its policy out of the frame leaves open.
///
/// `general-glo-ciphering` carries a security control byte, and a forger picks it. With
/// security control 0x00 there is no tag and no encryption, so anyone who can reach the
/// listener can post whatever meter reading they like under the meter's system title.
/// The listener must answer with the policy it was *given*, not the one it was sent.
#[test]
fn a_forged_push_that_claims_no_protection_is_refused() {
    let mut body = [0u8; 64];
    let mut bw = SliceWriter::new(&mut body);
    Apdu::DataNotification(DataNotification {
        long_invoke_id: LongInvokeId::new(1),
        date_time: OptionalDateTime(None),
        body: Data::DoubleLongUnsigned(999_999),
    })
    .encode(&mut bw)
    .unwrap();
    let body_len = bw.written();

    // A frame under the meter's identity, with the protection bits simply turned off.
    let mut frame = [0u8; 128];
    let mut w = SliceWriter::new(&mut frame);
    w.write_u8(ApduTag::GeneralGloCiphering.as_u8()).unwrap();
    GeneralGloCiphering {
        system_title: METER.as_bytes(),
        ciphered: CipheredService {
            security_control: SecurityPolicy::NONE.control(),
            invocation_counter: 9_000,
            payload: &body[..body_len],
        },
    }
    .encode(&mut w)
    .unwrap();
    let n = w.written();

    let mut buf = [0u8; 128];
    assert_eq!(
        listener().open(&frame[..n], None, &mut buf).unwrap_err().kind,
        ErrorKind::UnexpectedMessage,
        "an unauthenticated frame must not pass a listener that requires authentication"
    );
}

/// A frame that fails to verify must not spend a counter.
///
/// Otherwise anyone who can send to the listener silences the meter for good: one forged
/// frame with a counter near the top of the range, and every genuine reading afterwards
/// looks like a replay.
#[test]
fn a_forged_counter_cannot_lock_the_real_meter_out() {
    let mut listener = listener();
    let mut buf = [0u8; 256];

    // A frame with a very high counter whose tag is wrong.
    let mut forged = [0u8; 256];
    let n = push_frame(4_000_000_000, &mut forged);
    forged[n - 1] ^= 0xFF;
    assert_eq!(listener.open(&forged[..n], None, &mut buf).unwrap_err().kind, ErrorKind::BadTag);

    // The meter's next genuine reading must still be accepted.
    let mut genuine = [0u8; 256];
    let n = push_frame(1, &mut genuine);
    assert!(
        listener.open(&genuine[..n], None, &mut buf).is_ok(),
        "a frame that never verified must not have advanced the replay window"
    );
}

/// Protect `plain` as the meter would and put `tag`, and for the general form its title,
/// in front.
fn seal(tag: ApduTag, policy: SecurityPolicy, keys: KeyRing, counter: u32, plain: &[u8]) -> Vec<u8> {
    let mut sealed = [0u8; 256];
    let payload = Protector::new(RustCryptoProvider::new(keys, (), 0), policy)
        .protect(&METER, counter, &GAK, plain, &mut sealed)
        .unwrap();
    let ciphered =
        CipheredService { security_control: policy.control(), invocation_counter: counter, payload };
    let mut frame = [0u8; 300];
    let mut w = SliceWriter::new(&mut frame);
    w.write_u8(tag.as_u8()).unwrap();
    if matches!(tag, ApduTag::GeneralGloCiphering | ApduTag::GeneralDedCiphering) {
        GeneralGloCiphering { system_title: METER.as_bytes(), ciphered }.encode(&mut w).unwrap();
    } else {
        ciphered.encode(&mut w).unwrap();
    }
    w.as_slice().to_vec()
}

/// event-notification-request, no time, class 1, 0.0.96.1.0.255, attribute 2, unsigned 42.
const EVENT: [u8; 13] = [0xC2, 0x00, 0x00, 0x01, 0x00, 0x00, 0x60, 0x01, 0x00, 0xFF, 0x02, 0x11, 0x2A];
/// data-notification, invoke id 1, no time, unsigned 42.
const PUSH: [u8; 8] = [0x0F, 0x00, 0x00, 0x00, 0x01, 0x00, 0x11, 0x2A];

#[test]
fn an_event_notification_is_read_as_one() {
    let policy = SecurityPolicy::authenticated_encrypted(SecuritySuite::Suite0);
    let frame = seal(ApduTag::GloEventNotification, policy, KeyRing::new(GUEK, GAK), 77, &EVENT);
    let mut buf = [0u8; 160];
    assert_eq!(
        listener().open(&frame, None, &mut buf).unwrap_err().kind,
        ErrorKind::Unsupported,
        "nothing in the frame says which meter sent it"
    );
    let push = listener().open(&frame, Some(METER), &mut buf).unwrap();
    assert_eq!((push.system_title, push.invocation_counter), (Some(METER), Some(77)));
    let Notification::Event(event) = push.notification else { panic!("{:?}", push.notification) };
    assert_eq!(event.descriptor, AttributeDescriptor::new(1, Obis::new(0, 0, 96, 1, 0, 255), 2));
    assert_eq!((event.time, event.value), (None, Data::Unsigned(42)));

    // The general form can carry one too, and so can a plain message.
    let frame = seal(ApduTag::GeneralGloCiphering, policy, KeyRing::new(GUEK, GAK), 77, &EVENT);
    let general = listener().open(&frame, None, &mut buf).unwrap().notification;
    assert_eq!(general.body(), Data::Unsigned(42));
    let plain = listener().open_unverified(&EVENT, None, &mut buf).unwrap().into_inner().notification;
    assert!(matches!(plain, Notification::Event(_)));
}

#[test]
fn an_event_tag_around_a_data_notification_is_refused() {
    let policy = SecurityPolicy::authenticated_encrypted(SecuritySuite::Suite0);
    let frame = seal(ApduTag::GloEventNotification, policy, KeyRing::new(GUEK, GAK), 77, &PUSH);
    let mut buf = [0u8; 160];
    let e = listener().open(&frame, Some(METER), &mut buf).unwrap_err();
    assert_eq!(e.kind, ErrorKind::UnexpectedMessage);
}

/// A dedicated key belongs to an association, and a push has none.
#[test]
fn a_push_under_a_dedicated_key_is_refused() {
    let policy = SecurityPolicy::authenticated_encrypted(SecuritySuite::Suite0);
    let mut buf = [0u8; 160];
    for (tag, content) in [(ApduTag::DedEventNotification, &EVENT[..]), (ApduTag::GeneralDedCiphering, &PUSH)]
    {
        let frame = seal(tag, policy, KeyRing::new(GUEK, GAK), 1, content);
        assert_eq!(listener().open(&frame, Some(METER), &mut buf).unwrap_err().kind, ErrorKind::Unsupported);
        assert_eq!(
            listener().open_unverified(&frame, Some(METER), &mut buf).unwrap_err().kind,
            ErrorKind::Unsupported
        );
    }
}

#[test]
fn an_authenticated_only_push_verifies_where_that_is_demanded() {
    let policy =
        SecurityPolicy { encrypted: false, ..SecurityPolicy::authenticated_encrypted(SecuritySuite::Suite0) };
    let mut frame = seal(ApduTag::GeneralGloCiphering, policy, KeyRing::new(GUEK, GAK), 9, &PUSH);
    let keys = SingleMeterKeys::new(METER, KeyRing::new(GUEK, GAK));
    let mut listener =
        NotificationListener::new(RustCryptoProvider::new(KeyRing::default(), (), 0), keys, policy);
    let mut buf = [0u8; 64];
    assert_eq!(listener.open(&frame, None, &mut buf).unwrap().notification.body(), Data::Unsigned(42));
    // Change the value: the tag no longer fits, and only the unverified call shows it.
    let at = frame.len() - 13;
    assert_eq!(frame[at], 42);
    frame[at] = 43;
    listener.lookup_mut().replay = ReplayWindow::strict();
    assert_eq!(listener.open(&frame, None, &mut buf).unwrap_err().kind, ErrorKind::BadTag);
    let forged = listener.open_unverified(&frame, None, &mut buf).unwrap();
    assert_eq!(forged.get().notification.body(), Data::Unsigned(43));
}

#[test]
fn replay_state_belongs_to_one_sender_and_unverified_reads_leave_it_alone() {
    struct Two([SingleMeterKeys; 2]);
    impl PushKeyLookup for Two {
        fn keys_for(&self, title: &SystemTitle) -> Option<&KeyRing> {
            self.0.iter().find_map(|m| m.keys_for(title))
        }
        fn replay_window(&mut self, title: &SystemTitle) -> Option<&mut ReplayWindow> {
            self.0.iter_mut().find_map(|m| m.replay_window(title))
        }
    }
    let other = SystemTitle::new(*b"OTHERMTR");
    let policy = SecurityPolicy::authenticated_encrypted(SecuritySuite::Suite0);
    let keys = || KeyRing::new(GUEK, GAK);
    let mut listener = NotificationListener::new(
        RustCryptoProvider::new(KeyRing::default(), (), 0),
        Two([SingleMeterKeys::new(METER, keys()), SingleMeterKeys::new(other, keys())]),
        policy,
    );
    let mut buf = [0u8; 160];
    let high = seal(ApduTag::GeneralGloCiphering, policy, keys(), 1000, &PUSH);
    for _ in 0..2 {
        assert!(listener.open_unverified(&high, None, &mut buf).is_ok(), "no replay check");
    }
    let low = seal(ApduTag::GeneralGloCiphering, policy, keys(), 1, &PUSH);
    assert!(listener.open(&low, None, &mut buf).is_ok(), "unverified reads recorded nothing");
    assert!(listener.open(&high, None, &mut buf).is_ok());
    assert_eq!(listener.lookup_mut().0[0].replay.highest(), Some(1000));
    assert_eq!(listener.lookup_mut().0[1].replay.highest(), None, "the other meter is not affected");
}

/// Sagemcom XT211 and EG.D meters put attribute descriptors without A-XDR tags in the
/// structure. That is no value this protocol can express, and guessing would hide errors.
#[test]
fn a_body_that_is_not_axdr_is_refused() {
    let body = [
        0x0F, 0x80, 0x00, 0xF1, 0xD5, 0x00, 0x02, 0x02, 0x16, 0x01, 0x01, 0x16, // a normal start
        0x02, 0x02, 0x00, 0x46, 0x00, 0x00, 0x60, 0x03, 0x0A, 0xFF, 0x03, 0x16, 0x01, // bare descriptor
    ];
    assert!(listener().open_unverified(&body, None, &mut [0u8; 64]).is_err());
}

/// Joining frames, on streams too small to need a capture.
mod link {
    use super::{EVENT, PUSH};
    use dlms_cosem_kit::client::PushLink;
    use dlms_cosem_kit::codec::ErrorKind;

    fn all(link: &mut PushLink<'_>, mut input: &[u8]) -> Vec<Vec<u8>> {
        let mut found = Vec::new();
        while let Some(apdu) = link.next_apdu(&mut input).unwrap() {
            found.push(apdu.to_vec());
        }
        found
    }

    /// One transfer block by hand: tag, control, number, acknowledged number, length, data.
    fn block(last: bool, number: u8, data: &[u8]) -> Vec<u8> {
        let control = if last { 0xC0 } else { 0x40 };
        [&[0xE0, control, 0, number, 0, 0, data.len() as u8], data].concat()
    }

    #[test]
    fn blocks_that_were_unframed_elsewhere_are_joined() {
        let mut storage = [0u8; 64];
        let mut link = PushLink::unframed(&mut storage);
        assert!(all(&mut link, &block(false, 1, &PUSH[..5])).is_empty());
        assert_eq!(all(&mut link, &block(true, 2, &PUSH[5..])), [PUSH]);
        assert_eq!(all(&mut link, &EVENT), [EVENT], "anything else passes through");
        assert_eq!(link.dropped(), 0);

        // A new first block starts over; a gap or an interruption loses the unfinished APDU.
        assert!(all(&mut link, &block(false, 1, &[0xAA])).is_empty());
        assert!(all(&mut link, &block(false, 1, &PUSH[..5])).is_empty());
        assert!(all(&mut link, &block(true, 3, &PUSH[5..])).is_empty());
        assert!(all(&mut link, &block(true, 2, &PUSH[5..])).is_empty());
        assert_eq!(link.dropped(), 3);
        assert!(all(&mut link, &block(false, 1, &[0xAA])).is_empty());
        assert_eq!(all(&mut link, &EVENT), [EVENT]);
        assert_eq!(link.dropped(), 4);

        // Malformed, then too large: each an error once, and the link goes on.
        let mut bad = block(true, 1, &PUSH);
        bad.push(0);
        assert_eq!(link.next_apdu(&mut &bad[..]).unwrap_err().kind, ErrorKind::InvalidLength);
        let e = link.next_apdu(&mut &[0u8; 65][..]).unwrap_err();
        assert!(matches!(e.kind, ErrorKind::BufferTooSmall { needed: 1 }));
        assert_eq!(all(&mut link, &PUSH), [PUSH]);
    }

    #[test]
    fn a_buffer_of_any_size_ends_with_an_answer() {
        for size in 0..40 {
            let mut storage = vec![0u8; size];
            let mut kinds: Vec<fn(&mut [u8]) -> PushLink<'_>> =
                vec![|b| PushLink::mbus(b), |b| PushLink::unframed(b)];
            #[cfg(feature = "hdlc")]
            kinds.push(|b| PushLink::hdlc(b));
            #[cfg(feature = "wrapper")]
            kinds.push(|b| PushLink::wrapper(b));
            for new in kinds {
                let mut link = new(&mut storage);
                let stream = [0x7E, 0xA7, 0xFF, 0x68, 0xFF, 0xFF, 0x68, 0x00, 0x01, 0x7E].repeat(20);
                let mut input = &stream[..];
                let mut calls = 0;
                while !matches!(link.next_apdu(&mut input), Ok(None)) {
                    calls += 1;
                    assert!(calls < 1000, "size {size}");
                }
                assert!(input.is_empty());
            }
        }
    }

    #[cfg(feature = "wrapper")]
    #[test]
    fn wrapper_headers_are_removed_and_a_bad_one_ends_the_stream() {
        let mut stream = vec![0, 1, 0, 1, 0, 0x67, 0, PUSH.len() as u8];
        stream.extend(PUSH);
        stream.extend([0, 1, 0, 1, 0, 0x67, 0, EVENT.len() as u8]);
        stream.extend(EVENT);
        let mut storage = [0u8; 32];
        let mut link = PushLink::wrapper(&mut storage);
        assert_eq!(all(&mut link, &stream), [&PUSH[..], &EVENT[..]]);
        // Announcing more than the buffer holds is refused on the header alone.
        let mut input = &[0u8, 1, 0, 1, 0, 0x67, 0, 25][..];
        assert_eq!(link.next_apdu(&mut input).unwrap_err().kind, ErrorKind::InvalidLength);
        let mut input = &[0u8, 2, 0, 1, 0, 0x67, 0, 1, 0][..];
        assert_eq!(link.next_apdu(&mut input).unwrap_err().kind, ErrorKind::InvalidValue);
        assert!(input.is_empty());
    }

    #[cfg(feature = "hdlc")]
    mod hdlc {
        use super::super::PUSH;
        use super::{PushLink, all};
        use dlms_cosem_kit::codec::{Encode, SliceWriter};
        use dlms_cosem_kit::transport::hdlc::{Address, Control, Frame};

        const UI: Control = Control::Ui;

        fn i(ns: u8) -> Control {
            Control::I { ns, nr: 0, pf: false }
        }

        fn frame(control: Control, source: u8, segmented: bool, information: &[u8]) -> Vec<u8> {
            let mut out = [0u8; 64];
            let mut w = SliceWriter::new(&mut out);
            let (destination, source) = (Address::client(0x10).unwrap(), Address::client(source).unwrap());
            Frame { segmented, destination, source, control, information }.encode(&mut w).unwrap();
            w.as_slice().to_vec()
        }

        fn first(data: &[u8]) -> Vec<u8> {
            [&[0xE6, 0xE7, 0x00], data].concat()
        }

        fn join(frames: &[Vec<u8>]) -> (Vec<Vec<u8>>, u32) {
            let mut storage = [0u8; 256];
            let mut link = PushLink::hdlc(&mut storage);
            let found = all(&mut link, &frames.concat());
            (found, link.dropped())
        }

        #[test]
        fn one_flag_can_close_a_frame_and_open_the_next() {
            let one = frame(UI, 1, false, &first(&PUSH));
            let two = one[1..].to_vec();
            assert_eq!(join(&[one, two]), (vec![PUSH.to_vec(); 2], 0));
        }

        #[test]
        fn extra_flags_and_an_mbus_frame_before_a_push_do_no_harm() {
            // Some Landis+Gyr E450 send an M-Bus short frame into the HDLC stream.
            let short = vec![0x10, 0x40, 0x01, 0x41, 0x16];
            let (a, b) = (frame(UI, 1, true, &first(&PUSH[..4])), frame(UI, 1, false, &PUSH[4..]));
            assert_eq!(join(&[short, a, vec![0x7E; 3], b]), (vec![PUSH.to_vec()], 0));
        }

        #[test]
        fn noise_between_unnumbered_segments_drops_the_push() {
            let (a, b) = (frame(UI, 1, true, &first(&PUSH[..4])), frame(UI, 1, false, &PUSH[4..]));
            // A supervisory frame in between must not hide the noise.
            let rr = frame(Control::Rr { nr: 0, pf: true }, 1, false, &[]);
            for noise in [vec![vec![0x55]], vec![vec![0x55], rr]] {
                assert_eq!(
                    join(&[vec![a.clone()], noise, vec![b.clone()]].concat()).0,
                    Vec::<Vec<u8>>::new()
                );
            }
        }

        #[test]
        fn numbered_segments_must_follow_each_other() {
            let a = frame(i(7), 1, true, &first(&PUSH[..4]));
            assert_eq!(join(&[a.clone(), frame(i(0), 1, false, &PUSH[4..])]), (vec![PUSH.to_vec()], 0));
            for wrong in [i(1), i(7), UI] {
                assert_eq!(join(&[a.clone(), frame(wrong, 1, false, &PUSH[4..])]), (vec![], 1), "{wrong:?}");
            }
        }

        #[test]
        fn frames_of_two_meters_are_never_joined() {
            let a = frame(UI, 1, true, &first(&PUSH[..4]));
            let b = frame(UI, 2, false, &PUSH[4..]);
            assert_eq!(join(&[a, b]).0, Vec::<Vec<u8>>::new());
        }
    }
}

/// The meter's side of the same story, driven by the crate rather than hand-built.
///
/// Every other test in this file constructs the frame by hand, which proves the listener
/// reads what the *test* believes a meter sends. This one has `PushSender` build it and
/// `NotificationListener` read it, so the two halves have to agree with each other about
/// the wrapper, the counter and the key — and neither can be quietly wrong on its own.
#[test]
fn a_sender_and_a_listener_agree_about_a_pushed_reading() {
    use dlms_cosem_kit::server::PushSender;

    let policy = SecurityPolicy::authenticated_encrypted(SecuritySuite::Suite0);
    // The counter is restored from flash: this meter has run before.
    let provider = RustCryptoProvider::new(KeyRing::new(GUEK, GAK), (), 41);
    let mut sender: PushSender<_> = PushSender::new(provider, METER, policy).unwrap();
    let mut listener = NotificationListener::new(
        RustCryptoProvider::new(KeyRing::default(), (), 0),
        SingleMeterKeys::new(METER, KeyRing::new(GUEK, GAK)),
        policy,
    );

    let mut body = [0u8; 64];
    let mut bw = SliceWriter::new(&mut body);
    bw.write_bytes(&[0x02, 0x02]).unwrap();
    Data::OctetString(&[1, 0, 1, 8, 0, 255]).encode(&mut bw).unwrap();
    Data::DoubleLongUnsigned(7_654_321).encode(&mut bw).unwrap();
    let n = bw.written();
    let value = Data::from_bytes(&body[..n]).unwrap();

    let captured = DateTime::from_civil(2026, 9, 6, 8, 0, 0, 120).unwrap();
    let mut frame = [0u8; 256];
    let m = sender.notify(Some(captured), &value, &mut frame).unwrap();

    // A `DataNotification` has no `glo-` tag, so a protected push has exactly one form.
    assert_eq!(frame[0], ApduTag::GeneralGloCiphering.as_u8());
    assert_eq!(sender.provider().last_counter(), 42, "one past the value it was given");

    let mut scratch = [0u8; 256];
    let push = listener.open(&frame[..m], None, &mut scratch).unwrap();
    assert_eq!(push.system_title, Some(METER));
    assert_eq!(push.invocation_counter, Some(42));
    assert_eq!(push.notification.time(), Some(captured), "when the values were taken, not when sent");
    let fields = push.notification.body().as_structure().unwrap();
    assert_eq!(fields.get(1).unwrap().as_u64(), Some(7_654_321));

    // The same frame again is a replay, whatever it decrypts to — and it is named as
    // one rather than as a bad tag, because it verified: it is simply not new.
    let mut scratch = [0u8; 256];
    assert_eq!(listener.open(&frame[..m], None, &mut scratch).unwrap_err().kind, ErrorKind::Replay);

    // And the next push spends the next counter, so the listener accepts it.
    let m = sender.notify(Some(captured), &value, &mut frame).unwrap();
    let mut scratch = [0u8; 256];
    assert_eq!(listener.open(&frame[..m], None, &mut scratch).unwrap().invocation_counter, Some(43));
}

/// An unprotected push is a bare `DataNotification`, and a listener that was told to
/// require protection refuses it.
#[test]
fn an_unprotected_sender_produces_a_frame_a_strict_listener_refuses() {
    use dlms_cosem_kit::server::PushSender;

    let mut sender: PushSender<_> =
        PushSender::new(RustCryptoProvider::new(KeyRing::default(), (), 0), METER, SecurityPolicy::NONE)
            .unwrap();
    let value = Data::DoubleLongUnsigned(1);
    let mut frame = [0u8; 128];
    let m = sender.notify(None, &value, &mut frame).unwrap();
    assert_eq!(frame[0], ApduTag::DataNotification.as_u8());
    assert_eq!(sender.provider().last_counter(), 0, "an unprotected push spends no counter");

    let mut strict = NotificationListener::new(
        RustCryptoProvider::new(KeyRing::default(), (), 0),
        SingleMeterKeys::new(METER, KeyRing::new(GUEK, GAK)),
        SecurityPolicy::authenticated_encrypted(SecuritySuite::Suite0),
    );
    let mut scratch = [0u8; 128];
    assert_eq!(strict.open(&frame[..m], None, &mut scratch).unwrap_err().kind, ErrorKind::UnexpectedMessage);

    // Demanding nothing does not make it verified.
    let mut lax = NotificationListener::new(
        RustCryptoProvider::new(KeyRing::default(), (), 0),
        SingleMeterKeys::new(METER, KeyRing::default()),
        SecurityPolicy::NONE,
    );
    assert!(lax.required().authenticated);
    let mut scratch = [0u8; 128];
    assert_eq!(lax.open(&frame[..m], None, &mut scratch).unwrap_err().kind, ErrorKind::UnexpectedMessage);
    let push = lax.open_unverified(&frame[..m], None, &mut scratch).unwrap();
    assert_eq!(push.get().notification.body().as_u64(), Some(1));
}
