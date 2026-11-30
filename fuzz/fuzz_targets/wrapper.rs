#![no_main]
//! Stream reassembly, which must never buffer more than it was told to, nor accept a PDU
//! from ports other than the ones it was told to expect.

use dlms_cosem_kit::transport::wrapper::StreamReassembler;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|bytes: &[u8]| {
    for r in [StreamReassembler::new(1024), StreamReassembler::new(1024).with_peer(0x0001, 0x0010)] {
        let mut offset = 0usize;
        while let Ok(Some((pdu, used))) = r.next_pdu(&bytes[offset..]) {
            assert!(used > 0);
            assert_eq!(pdu.apdu.len(), usize::from(pdu.header.length));
            assert!(pdu.apdu.len() <= 1024);
            if r == StreamReassembler::new(1024).with_peer(0x0001, 0x0010) {
                assert_eq!((pdu.header.source, pdu.header.destination), (0x0001, 0x0010));
            }
            offset += used;
        }
    }
});
