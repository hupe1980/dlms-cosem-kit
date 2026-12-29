//! Wired M-Bus framing, as the customer port of many Austrian meters uses it for pushes.
//!
//! ```text
//! 68 L L 68 | control address CI | source destination | data … | checksum 16
//! ```
//!
//! `L` counts from the control byte to the end of the data. An APDU longer than one frame
//! goes out as several: the low four bits of the CI byte count the frames from zero and
//! bit 4 marks the last. That reading of CI is derived from captures, not from the
//! standard's text; `tests/captures/README.md` in the repository names them.
//!
//! [`decode_frame`] reads one frame.

#![cfg_attr(
    feature = "client",
    doc = "[`PushLink::mbus`](crate::client::PushLink::mbus) finds frames in a byte stream and joins them."
)]

use crate::codec::{ErrorKind, Reader, Result};

/// The byte that starts a long frame, and is repeated after the two length bytes.
pub const START: u8 = 0x68;
/// The byte that ends every frame.
pub const STOP: u8 = 0x16;

/// The most bytes one frame can take.
pub const MAX_FRAME_LEN: usize = 4 + 255 + 2;

/// A long frame that carries a piece of an APDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    /// The control field.
    pub control: u8,
    /// The link address. 0xFF is broadcast.
    pub address: u8,
    /// The place of this piece in its APDU, 0 to 15. Counts on from 15 to 0.
    pub sequence: u8,
    /// True when no further piece follows.
    pub last: bool,
    /// The sender's service access point.
    pub source: u8,
    /// The receiver's service access point.
    pub destination: u8,
    /// The piece itself.
    pub data: &'a [u8],
}

/// Decode the frame at the start of `bytes`, and say how many bytes it took.
///
/// # Errors
/// [`ErrorKind::Truncated`] when the frame is not all there yet;
/// [`ErrorKind::BadChecksum`]; [`ErrorKind::Unsupported`] for a frame that is sound but
/// carries something other than a piece of an APDU, such as an ordinary M-Bus readout;
/// [`ErrorKind::InvalidValue`] or [`ErrorKind::InvalidLength`] when this is no long frame.
pub fn decode_frame(bytes: &[u8]) -> Result<(Frame<'_>, usize)> {
    let mut r = Reader::new(bytes);
    if r.u8()? != START {
        return Err(r.err_back(ErrorKind::InvalidValue, 1));
    }
    let length = r.u8()?;
    if r.u8()? != length {
        return Err(r.err_back(ErrorKind::InvalidLength, 1));
    }
    if r.u8()? != START {
        return Err(r.err_back(ErrorKind::InvalidValue, 1));
    }
    let body = r.take(usize::from(length))?;
    let checksum = r.u8()?;
    if r.u8()? != STOP {
        return Err(r.err_back(ErrorKind::InvalidValue, 1));
    }
    if body.iter().fold(0u8, |sum, b| sum.wrapping_add(*b)) != checksum {
        return Err(r.err_back(ErrorKind::BadChecksum, 2));
    }

    let mut b = Reader::with_base(body, 4);
    let (control, address, ci) = (b.u8()?, b.u8()?, b.u8()?);
    if ci & 0xE0 != 0 {
        return Err(b.err_back(ErrorKind::Unsupported, 1));
    }
    let frame = Frame {
        control,
        address,
        sequence: ci & 0x0F,
        last: ci & 0x10 != 0,
        source: b.u8()?,
        destination: b.u8()?,
        data: b.take_rest(),
    };
    Ok((frame, r.consumed()))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Checksum by hand: 53+FF+11+01+67+AA+BB = 0x330, so 0x30.
    const FRAME: [u8; 13] = [0x68, 7, 7, 0x68, 0x53, 0xFF, 0x11, 0x01, 0x67, 0xAA, 0xBB, 0x30, 0x16];

    #[test]
    fn a_long_frame_is_read_field_by_field() {
        let mut stream = [0u8; 15];
        stream[..13].copy_from_slice(&FRAME);
        let (frame, used) = decode_frame(&stream).unwrap();
        assert_eq!(used, 13);
        assert_eq!(
            frame,
            Frame {
                control: 0x53,
                address: 0xFF,
                sequence: 1,
                last: true,
                source: 0x01,
                destination: 0x67,
                data: &[0xAA, 0xBB],
            }
        );
    }

    #[test]
    fn every_cut_is_truncated_and_every_flipped_byte_is_refused() {
        for n in 0..FRAME.len() {
            assert!(decode_frame(&FRAME[..n]).unwrap_err().is_truncated(), "cut at {n}");
        }
        for i in 0..FRAME.len() {
            let mut bad = FRAME;
            bad[i] ^= 0x01;
            assert!(decode_frame(&bad).is_err(), "byte {i}");
        }
        let mut bad = FRAME;
        bad[11] ^= 0x01;
        assert_eq!(decode_frame(&bad).unwrap_err().kind, ErrorKind::BadChecksum);
    }

    #[test]
    fn a_frame_too_short_for_its_header_and_an_ordinary_readout_are_refused() {
        // L = 3 leaves no room for the two access points.
        assert!(decode_frame(&[0x68, 3, 3, 0x68, 0x53, 0xFF, 0x10, 0x62, 0x16]).is_err());
        // CI 0x72 is a meter readout: 53+FF+72+01+67 = 0x22C.
        assert_eq!(
            decode_frame(&[0x68, 5, 5, 0x68, 0x53, 0xFF, 0x72, 0x01, 0x67, 0x2C, 0x16]).unwrap_err().kind,
            ErrorKind::Unsupported
        );
    }
}
