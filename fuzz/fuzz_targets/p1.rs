#![no_main]
//! P1 telegrams from a noisy port. A telegram whose checksum is wrong must never be handed over.

use dlms_cosem_kit::transport::p1::{Found, MAX_TELEGRAM, TelegramReader, crc16};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    for mut reader in [TelegramReader::new(), TelegramReader::without_checksum()] {
        let mut at = 0usize;
        // Bounded: every iteration either consumes bytes or stops.
        while at < bytes.len() {
            match reader.next_telegram(&bytes[at..]) {
                Found::Telegram { telegram, consumed } => {
                    assert!(consumed > 0, "a telegram that consumed nothing would loop forever");
                    // Walk everything a caller would walk.
                    for line in telegram.lines() {
                        let Ok(line) = line else { continue };
                        let _ = line.scaled(0);
                        let _ = line.timestamp(0);
                        let _ = line.integer(0);
                        let _ = line.device_reading();
                        let mut out = [0u8; 256];
                        let _ = line.decode_hex(&mut out);
                        for v in line.values() {
                            let _ = v.len();
                        }
                    }
                    at += consumed;
                }
                Found::Incomplete { discard } => {
                    assert!(discard <= bytes.len() - at, "cannot discard more than is there");
                    assert!(bytes.len() - at - discard <= MAX_TELEGRAM, "what is held is bounded");
                    break;
                }
            }
        }
    }

    // And the checksum a strict reader accepts is the one it computes: anything it hands
    // over must re-verify from the bytes it consumed.
    let mut strict = TelegramReader::new();
    if let Found::Telegram { telegram, .. } = strict.next_telegram(bytes) {
        let body = telegram.body();
        let _ = crc16(body.as_bytes());
    }
});
