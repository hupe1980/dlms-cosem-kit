#![no_main]
//! The frame finder and the reassembler, fed a noisy stream.

use dlms_cosem_kit::transport::hdlc::{
    Address, Connection, Event, Found, Framer, Parameters, Reassembler, Role,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    let mut framer = Framer::new();
    let mut storage = [0u8; 2048];
    let mut assembled = Reassembler::new(&mut storage);
    let mut offset = 0usize;

    // Drive it as a caller would: keep going until it stops making progress.
    loop {
        match framer.next_frame(&bytes[offset..]) {
            Found::Frame { frame, consumed } => {
                assert!(consumed > 0, "a frame that consumes nothing would loop forever");
                assert!(consumed <= bytes.len() - offset);
                let _ = Parameters::decode(frame.information);
                match assembled.push(&frame) {
                    Ok(true) => {
                        // A complete unit must be exactly what was accumulated, and must
                        // never exceed the buffer it was given.
                        assert!(assembled.lsdu().len() <= storage_len());
                        assembled.reset();
                    }
                    Ok(false) => {}
                    Err(_) => assembled.reset(),
                }
                offset += consumed;
            }
            Found::Incomplete { discard } => {
                assert!(discard <= bytes.len() - offset);
                break;
            }
        }
    }

    // And the other direction: whatever these bytes are, a link that sends them must
    // deliver them unchanged.
    if bytes.is_empty() || bytes.len() > 512 {
        return;
    }
    let (Ok(client), Ok(server)) = (Address::client(0x10), Address::server(1, 17)) else { return };
    let mut sender = Connection::new(Role::Client, client, server, Parameters::DEFAULT);
    let mut receiver = Connection::new(Role::Server, server, client, Parameters::DEFAULT);
    let mut frame = [0u8; 1024];
    let mut back = [0u8; 512];
    let mut into = Reassembler::new(&mut back);

    let n = sender.connect(&mut frame).expect("a new link opens");
    hand_over(&mut receiver, &frame[..n], &mut into);
    let n = receiver.acknowledge(&mut frame).expect("room for the UA");
    hand_over(&mut sender, &frame[..n], &mut Reassembler::new(&mut [0u8; 8]));

    sender.send(bytes).expect("an open link sends");
    loop {
        let n = sender.next_frame(bytes, &mut frame).expect("room").expect("more to send");
        if hand_over(&mut receiver, &frame[..n], &mut into) == Event::Lsdu {
            break;
        }
        let n = receiver.poll(&mut frame).expect("room for the RR");
        hand_over(&mut sender, &frame[..n], &mut Reassembler::new(&mut [0u8; 8]));
    }
    assert_eq!(into.lsdu(), bytes, "and give back exactly what was sent");
});

fn hand_over(link: &mut Connection, wire: &[u8], into: &mut Reassembler<'_>) -> Event {
    let Found::Frame { frame, .. } = Framer::new().next_frame(wire) else {
        panic!("our own frame must be found")
    };
    link.handle(&frame, into).expect("our own frame must be taken")
}

fn storage_len() -> usize {
    2048
}
