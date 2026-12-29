#![no_main]
//! The general block transfer procedure, driven by an attacker.
//!
//! Blocks arrive in any order, repeated, or from beyond a gap. A block must be stored whole or not at
//! all; otherwise a sender that goes back to the acknowledged block resumes at the wrong byte. A block
//! may be empty, so the run can advance without the buffer growing.

use dlms_cosem_kit::codec::Decode;
use dlms_cosem_kit::xdlms::{GbtAction, GbtReceiver, GeneralBlockTransfer};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    let mut storage = [0u8; 4096];
    let mut receiver = GbtReceiver::new(&mut storage);

    // Split the input into blocks on a marker byte, so one case is a whole transfer.
    for message in bytes.split(|b| *b == 0xFE) {
        if message.is_empty() {
            continue;
        }
        let Ok(block) = GeneralBlockTransfer::from_bytes(message) else { continue };
        let before = receiver.len();
        let before_ack = receiver.acknowledged();
        match receiver.push(&block) {
            Ok(action) => {
                if receiver.acknowledged() == block.block_number && receiver.acknowledged() != before_ack {
                    // Accepted: exactly this block's payload, and nothing else.
                    assert_eq!(
                        receiver.len(),
                        before + block.block_data.len(),
                        "an accepted block stored the wrong number of bytes"
                    );
                } else {
                    // A duplicate, or one from beyond a gap. Storing it would leave a
                    // hole nothing fills.
                    assert_eq!(receiver.len(), before, "a block that was not accepted was stored anyway");
                }
                if action == GbtAction::Complete {
                    assert_eq!(
                        receiver.apdu().len(),
                        receiver.len(),
                        "a completed APDU is exactly what was gathered"
                    );
                    receiver.reset();
                }
            }
            Err(_) => {
                // The only failure is a buffer too small, and it must leave the receiver
                // usable rather than half-written.
                receiver.reset();
            }
        }
    }
});
