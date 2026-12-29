#![no_main]
//! The push receiver, which any stranger on the link can reach.
//!
//! The listener must not accept a message that is protected more weakly than demanded, nor
//! the same message twice. A link must always come to an end, whatever arrives.

use dlms_cosem_kit::client::{NotificationListener, PushLink, SingleMeterKeys};
use dlms_cosem_kit::security::{KeyRing, RustCryptoProvider, SecurityPolicy, SecuritySuite, SystemTitle};
use libfuzzer_sys::fuzz_target;

const GUEK: [u8; 16] =
    [0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F];
const GAK: [u8; 16] =
    [0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE, 0xDF];
const METER: SystemTitle = SystemTitle::new([0x4C, 0x47, 0x5A, 0x00, 0x12, 0x34, 0x56, 0x78]);

fn listener() -> NotificationListener<RustCryptoProvider, SingleMeterKeys> {
    NotificationListener::new(
        RustCryptoProvider::new(KeyRing::default(), (), 0),
        SingleMeterKeys::new(METER, KeyRing::new(GUEK, GAK)),
        SecurityPolicy::authenticated_encrypted(SecuritySuite::Suite0),
    )
}

/// Every APDU the link finds. Panics if it does not end.
fn apdus(link: &mut PushLink<'_>, bytes: &[u8], chunk: usize) -> Vec<Vec<u8>> {
    let mut found = Vec::new();
    // Each call that is not the last reads at least one byte.
    let mut calls = 2 * bytes.len() + 2;
    for mut input in bytes.chunks(chunk) {
        loop {
            calls = calls.checked_sub(1).expect("the link makes progress");
            match link.next_apdu(&mut input) {
                Ok(Some(apdu)) => found.push(apdu.to_vec()),
                Ok(None) => break,
                Err(_) => {}
            }
        }
        assert!(input.is_empty());
    }
    found
}

fuzz_target!(|bytes: &[u8]| {
    let mut listener = listener();
    let mut buf = [0u8; 4096];

    // Whole messages, so that a session of many is one case.
    for message in bytes.split(|b| *b == 0xFE).filter(|m| !m.is_empty()) {
        if let Ok(n) = listener.open(message, Some(METER), &mut buf) {
            assert!(n.invocation_counter.is_some(), "accepted without protection");
            assert!(listener.open(message, Some(METER), &mut buf).is_err(), "accepted twice");
        }
        let before = listener.lookup_mut().replay;
        let _ = listener.open_unverified(message, Some(METER), &mut buf);
        assert_eq!(listener.lookup_mut().replay, before, "unverified data moved the replay window");
    }

    let links: [fn(&mut [u8]) -> PushLink<'_>; 2] = [|b| PushLink::hdlc(b), |b| PushLink::mbus(b)];
    for new in links {
        let mut storage = vec![0u8; bytes.len() + 1];
        let whole = apdus(&mut new(&mut storage), bytes, usize::MAX);
        for apdu in &whole {
            let _ = listener.open_unverified(apdu, Some(METER), &mut buf);
        }
        // And one that is too small, for the error paths.
        apdus(&mut new(&mut [0u8; 48]), bytes, 7);
    }
    apdus(&mut PushLink::wrapper(&mut [0u8; 64]), bytes, 5);
    apdus(&mut PushLink::unframed(&mut [0u8; 64]), bytes, 9);
});
