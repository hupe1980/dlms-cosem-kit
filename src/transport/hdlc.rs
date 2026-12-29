//! HDLC — the data link layer of the three-layer connection-oriented profile.
//!
//! This is what an optical probe, an RS-485 bus and a great many GPRS meters speak.
//! Frame format type 3: an eleven-bit length, addresses of one, two or four bytes, a
//! header check sequence when there is an information field, and a frame check sequence
//! over everything.
//!
//! [`Framer`] finds frames in a byte stream and skips noise. [`Connection`] is the link:
//! the SNRM/UA handshake, sequence numbers, the window, and recovery from lost frames.
//! Neither has a clock; a silent peer is the caller's to notice, and [`Connection::poll`]
//! is what to send then.

use crate::codec::{Encode, Error, ErrorKind, Reader, Result, Writer};

/// The flag byte that opens and closes every frame.
pub const FLAG: u8 = 0x7E;

/// The LLC header a client sends before an APDU.
pub const LLC_REQUEST: [u8; 3] = [0xE6, 0xE6, 0x00];
/// The LLC header a server sends before an APDU.
pub const LLC_RESPONSE: [u8; 3] = [0xE6, 0xE7, 0x00];

/// The frame check sequence: CRC-16/X-25, as PPP and HDLC define it.
///
/// Reflected polynomial `0x8408` (that is, `x^16 + x^12 + x^5 + 1`), initial value
/// `0xFFFF`, final complement, transmitted least significant byte first.
#[must_use]
pub fn fcs16(data: &[u8]) -> u16 {
    !crc_update(0xFFFF, data)
}

fn crc_update(mut fcs: u16, data: &[u8]) -> u16 {
    for b in data {
        fcs ^= u16::from(*b);
        for _ in 0..8 {
            fcs = if fcs & 1 != 0 { (fcs >> 1) ^ 0x8408 } else { fcs >> 1 };
        }
    }
    fcs
}

/// An HDLC address: one, two or four bytes, each byte carrying seven bits and the last
/// one marked by its low bit.
///
/// The upper half is the logical device and the lower half the physical device, which
/// is how one physical meter hosts several logical ones on the same link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Address {
    /// One byte: a client SAP, or a server whose logical and physical device are one.
    Single(u8),
    /// Two bytes: an upper and a lower address of seven bits each.
    Double {
        /// Logical device.
        upper: u8,
        /// Physical device.
        lower: u8,
    },
    /// Four bytes: an upper and a lower address of fourteen bits each.
    Quad {
        /// Logical device.
        upper: u16,
        /// Physical device.
        lower: u16,
    },
}

impl Address {
    /// The management logical device, address 1.
    pub const MANAGEMENT_LOGICAL_DEVICE: Self = Self::Single(1);

    /// A client SAP. 0x10 is the public client, 0x20 a meter reader, 0x30 management.
    ///
    /// # Errors
    /// [`ErrorKind::InvalidValue`] when `sap` needs more than seven bits.
    pub const fn client(sap: u8) -> Result<Self> {
        if sap > 0x7F {
            return Err(Error::new(ErrorKind::InvalidValue, 0));
        }
        Ok(Self::Single(sap))
    }

    /// A server address with a logical and a physical device.
    ///
    /// The four-byte form is chosen when either half needs more than seven bits, which
    /// is what a physical address like 0x3FFF ("any") requires.
    ///
    /// # Errors
    /// [`ErrorKind::InvalidValue`] when either half needs more than fourteen bits.
    pub const fn server(logical: u16, physical: u16) -> Result<Self> {
        if logical > 0x3FFF || physical > 0x3FFF {
            return Err(Error::new(ErrorKind::InvalidValue, 0));
        }
        Ok(if logical <= 0x7F && physical <= 0x7F {
            Self::Double { upper: logical as u8, lower: physical as u8 }
        } else {
            Self::Quad { upper: logical, lower: physical }
        })
    }

    /// True when every part fits the bits its form gives it.
    const fn is_valid(self) -> bool {
        match self {
            Self::Single(v) => v <= 0x7F,
            Self::Double { upper, lower } => upper <= 0x7F && lower <= 0x7F,
            Self::Quad { upper, lower } => upper <= 0x3FFF && lower <= 0x3FFF,
        }
    }

    /// How many bytes this address occupies.
    #[must_use]
    pub const fn len(self) -> usize {
        match self {
            Self::Single(_) => 1,
            Self::Double { .. } => 2,
            Self::Quad { .. } => 4,
        }
    }

    /// Always false; an address has at least one byte. Present because clippy asks for
    /// it next to `len`.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        false
    }

    fn encode(self, w: &mut dyn Writer) -> Result<()> {
        if !self.is_valid() {
            return Err(Error::new(ErrorKind::InvalidValue, 0));
        }
        match self {
            Self::Single(v) => w.write_u8((v << 1) | 1),
            Self::Double { upper, lower } => w.write_bytes(&[upper << 1, (lower << 1) | 1]),
            Self::Quad { upper, lower } => w.write_bytes(&[
                ((upper >> 7) as u8) << 1,
                ((upper & 0x7F) as u8) << 1,
                ((lower >> 7) as u8) << 1,
                (((lower & 0x7F) as u8) << 1) | 1,
            ]),
        }
    }

    /// Read an address, stopping at the byte whose low bit is set.
    fn decode(r: &mut Reader<'_>) -> Result<Self> {
        let mut parts = [0u8; 4];
        let mut n = 0;
        loop {
            if n == 4 {
                return Err(r.err(ErrorKind::InvalidValue));
            }
            let b = r.u8()?;
            parts[n] = b >> 1;
            n += 1;
            if b & 1 != 0 {
                break;
            }
        }
        Ok(match n {
            1 => Self::Single(parts[0]),
            2 => Self::Double { upper: parts[0], lower: parts[1] },
            4 => Self::Quad {
                upper: (u16::from(parts[0]) << 7) | u16::from(parts[1]),
                lower: (u16::from(parts[2]) << 7) | u16::from(parts[3]),
            },
            // Three bytes is not a defined address length.
            _ => return Err(r.err(ErrorKind::InvalidValue)),
        })
    }
}

/// The control field: which kind of frame, and its sequence numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Control {
    /// Information frame, carrying an APDU fragment.
    I {
        /// Send sequence number, 0–7.
        ns: u8,
        /// Receive sequence number, 0–7.
        nr: u8,
        /// Poll or final bit.
        pf: bool,
    },
    /// Receive ready: acknowledges up to `nr` and invites the next frame.
    Rr {
        /// Receive sequence number.
        nr: u8,
        /// Poll or final bit.
        pf: bool,
    },
    /// Receive not ready: acknowledges, but asks the peer to pause.
    Rnr {
        /// Receive sequence number.
        nr: u8,
        /// Poll or final bit.
        pf: bool,
    },
    /// Set normal response mode: opens the link and negotiates parameters.
    Snrm,
    /// Unnumbered acknowledge: the answer to SNRM or DISC.
    Ua,
    /// Disconnect.
    Disc,
    /// Disconnected mode: the peer is not connected.
    Dm,
    /// Frame reject.
    Frmr,
    /// Unnumbered information, used by the discovery services.
    Ui,
}

impl Control {
    /// The control byte.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::I { ns, nr, pf } => ((nr & 7) << 5) | ((pf as u8) << 4) | ((ns & 7) << 1),
            Self::Rr { nr, pf } => ((nr & 7) << 5) | ((pf as u8) << 4) | 0x01,
            Self::Rnr { nr, pf } => ((nr & 7) << 5) | ((pf as u8) << 4) | 0x05,
            Self::Snrm => 0x93,
            Self::Ua => 0x73,
            Self::Disc => 0x53,
            Self::Dm => 0x1F,
            Self::Frmr => 0x97,
            Self::Ui => 0x13,
        }
    }

    /// Classify a control byte.
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        if v & 1 == 0 {
            return Self::I { ns: (v >> 1) & 7, nr: (v >> 5) & 7, pf: v & 0x10 != 0 };
        }
        // Unnumbered frames are identified with the poll/final bit masked out.
        match v & !0x10 {
            0x83 => Self::Snrm,
            0x63 => Self::Ua,
            0x43 => Self::Disc,
            0x0F => Self::Dm,
            0x87 => Self::Frmr,
            0x03 => Self::Ui,
            _ => match v & 0x0F {
                0x01 => Self::Rr { nr: (v >> 5) & 7, pf: v & 0x10 != 0 },
                0x05 => Self::Rnr { nr: (v >> 5) & 7, pf: v & 0x10 != 0 },
                _ => Self::Frmr,
            },
        }
    }
}

/// A decoded HDLC frame, borrowing its information field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Frame<'a> {
    /// True when the APDU continues in the next frame.
    pub segmented: bool,
    /// Who the frame is for.
    pub destination: Address,
    /// Who sent it.
    pub source: Address,
    /// Which kind of frame.
    pub control: Control,
    /// The information field, empty for a supervisory or bare unnumbered frame.
    pub information: &'a [u8],
}

impl Frame<'_> {
    /// A frame with no information field.
    #[must_use]
    pub const fn control_only(destination: Address, source: Address, control: Control) -> Self {
        Self { segmented: false, destination, source, control, information: &[] }
    }

    /// The total encoded length, flags included.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        let body = 2 + self.destination.len() + self.source.len() + 1;
        let info = if self.information.is_empty() { 0 } else { 2 + self.information.len() };
        1 + body + info + 2 + 1
    }
}

impl Encode for Frame<'_> {
    fn encode(&self, w: &mut dyn Writer) -> Result<()> {
        let header_len = 2 + self.destination.len() + self.source.len() + 1;
        let hcs_len = usize::from(!self.information.is_empty()) * 2;
        // The length in the format field spans everything between the flags.
        let frame_len = header_len + hcs_len + self.information.len() + 2;
        if frame_len > 0x7FF {
            return Err(Error::new(ErrorKind::InvalidLength, 0));
        }

        let mut header = [0u8; 12];
        let mut hw = crate::codec::SliceWriter::new(&mut header);
        let format = 0xA000 | (u16::from(self.segmented) << 11) | (frame_len as u16);
        hw.write_u16(format)?;
        self.destination.encode(&mut hw)?;
        self.source.encode(&mut hw)?;
        hw.write_u8(self.control.as_u8())?;
        let header_bytes_len = hw.written();
        let header = &header[..header_bytes_len];

        w.write_u8(FLAG)?;
        w.write_bytes(header)?;
        if !self.information.is_empty() {
            w.write_bytes(&fcs16(header).to_le_bytes())?;
            w.write_bytes(self.information)?;
        }
        // The frame check sequence covers the header, the HCS and the information.
        let mut fcs = 0xFFFFu16;
        fcs = crc_update(fcs, header);
        if !self.information.is_empty() {
            fcs = crc_update(fcs, &fcs16(header).to_le_bytes());
            fcs = crc_update(fcs, self.information);
        }
        w.write_bytes(&(!fcs).to_le_bytes())?;
        w.write_u8(FLAG)
    }
}

/// The shortest HDLC frame that can exist: the two format bytes, a one-byte destination,
/// a one-byte source, the control byte and the frame check sequence. Anything shorter
/// describes a frame with nowhere to put its own checksum.
const MIN_FRAME_LEN: usize = 2 + 1 + 1 + 1 + 2;

/// Decode one frame from `bytes`, which must start at the opening flag.
///
/// # Errors
/// [`ErrorKind::BadChecksum`] when the header or frame check sequence does not match,
/// [`ErrorKind::Truncated`] when the frame is not all there yet.
pub fn decode_frame(bytes: &[u8]) -> Result<(Frame<'_>, usize)> {
    let mut r = Reader::new(bytes);
    if r.u8()? != FLAG {
        return Err(r.err_back(ErrorKind::InvalidValue, 1));
    }
    let format = r.u16()?;
    if format & 0xF000 != 0xA000 {
        return Err(r.err_back(ErrorKind::InvalidValue, 2));
    }
    let segmented = format & 0x0800 != 0;
    let frame_len = usize::from(format & 0x07FF);
    if frame_len < MIN_FRAME_LEN {
        return Err(r.err_back(ErrorKind::InvalidLength, 2));
    }
    // The whole frame is the opening flag, `frame_len` bytes, and the closing flag.
    let total = 1 + frame_len + 1;
    if bytes.len() < total {
        return Err(Error::new(ErrorKind::Truncated { needed: total - bytes.len() }, bytes.len()));
    }
    if bytes[total - 1] != FLAG {
        return Err(Error::new(ErrorKind::InvalidValue, total - 1));
    }

    // Everything from here on is read out of the frame itself, never out of whatever
    // else the caller happened to have buffered behind it. The addresses are
    // variable-length and attacker-controlled, so a header that claims more bytes than
    // the frame holds must fail as a short read rather than reach past the closing flag.
    let frame = &bytes[..total];
    let mut r = Reader::new(frame);
    r.skip(3)?;
    let destination = Address::decode(&mut r)?;
    let source = Address::decode(&mut r)?;
    let control = Control::from_u8(r.u8()?);
    let header_end = r.offset();

    // The frame check sequence occupies the last two bytes before the closing flag.
    let fcs_at = total - 3;
    // A header that runs into or past the frame check sequence describes a frame that
    // cannot exist: there is nowhere for the checksum to be.
    if header_end > fcs_at {
        return Err(Error::new(ErrorKind::InvalidLength, header_end));
    }
    let header = &frame[1..header_end];
    let fcs = u16::from_le_bytes([frame[fcs_at], frame[fcs_at + 1]]);
    if fcs != fcs16(&frame[1..fcs_at]) {
        return Err(Error::new(ErrorKind::BadChecksum, fcs_at));
    }

    let information = if header_end == fcs_at {
        &[][..]
    } else {
        // An information field needs its own two-byte header check sequence in front of
        // it, so there must be room for both.
        if header_end + 2 > fcs_at {
            return Err(Error::new(ErrorKind::InvalidLength, header_end));
        }
        let hcs = u16::from_le_bytes([frame[header_end], frame[header_end + 1]]);
        if hcs != fcs16(header) {
            return Err(Error::new(ErrorKind::BadChecksum, header_end));
        }
        &frame[header_end + 2..fcs_at]
    };

    Ok((Frame { segmented, destination, source, control, information }, total))
}

/// What the first bytes of a frame that is not all there yet say about it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Header {
    /// Not enough of it has arrived, or it has no check sequence of its own.
    Unknown,
    /// The header check sequence matches, so the length can be trusted. Holds the whole
    /// frame's size, both flags included.
    Good(usize),
    /// The header is not one.
    Bad,
}

/// Check a frame's header alone. `bytes` starts at the opening flag.
fn check_header(bytes: &[u8]) -> Header {
    let mut r = Reader::new(bytes);
    let mut header = || {
        r.skip(1)?;
        let format = r.u16()?;
        Address::decode(&mut r)?;
        Address::decode(&mut r)?;
        r.skip(1)?;
        let end = r.offset();
        Ok::<_, Error>((usize::from(format & 0x07FF), end, r.u16()?.swap_bytes()))
    };
    match header() {
        // Without room for a check sequence and a byte behind it there is no information
        // field, and these two bytes are the frame check sequence.
        Ok((len, end, _)) if len < end + 4 => Header::Unknown,
        Ok((len, end, hcs)) if bytes.get(1..end).is_some_and(|h| fcs16(h) == hcs) => Header::Good(len + 2),
        Ok(_) => Header::Bad,
        Err(e) if e.is_truncated() => Header::Unknown,
        Err(_) => Header::Bad,
    }
}

/// What a [`Framer`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found<'a> {
    /// A complete, checksum-valid frame.
    Frame {
        /// The frame.
        frame: Frame<'a>,
        /// How many bytes of the input it used, including anything discarded before it.
        ///
        /// The closing flag is not counted: it may be the opening flag of the next frame.
        consumed: usize,
    },
    /// No complete frame yet.
    Incomplete {
        /// How many leading bytes are certainly not part of any frame. Drop them: what
        /// is left is never more than one frame.
        discard: usize,
    },
}

/// A resynchronising frame finder over a byte stream.
///
/// Feed it whatever arrives. It returns complete, checksum-valid frames and discards
/// line noise, damaged frames and half frames.
///
/// Every flag may begin a frame, so every one is tried. A header whose own check
/// sequence matches settles the matter: its length is then trusted, and nothing inside
/// the frame is taken for a frame of its own.
#[derive(Debug, Default, Clone, Copy)]
pub struct Framer {
    discarded: usize,
}

impl Framer {
    /// A new finder.
    #[must_use]
    pub const fn new() -> Self {
        Self { discarded: 0 }
    }

    /// How many bytes that are not flags have been thrown away. A rising count is the
    /// symptom of a mis-wired or noisy link.
    #[must_use]
    pub const fn discarded(&self) -> usize {
        self.discarded
    }

    /// Find the next frame in `buf`.
    pub fn next_frame<'b>(&mut self, buf: &'b [u8]) -> Found<'b> {
        let mut first_incomplete: Option<usize> = None;
        let mut start = 0usize;

        while let Some(rest) = buf.get(start..) {
            let Some(rel) = rest.iter().position(|b| *b == FLAG) else {
                break;
            };
            let from = start + rel;
            let candidate = buf.get(from..).unwrap_or(&[]);
            start = from + 1;
            match decode_frame(candidate) {
                Ok((frame, used)) => {
                    self.count(buf, from);
                    return Found::Frame { frame, consumed: from + used - 1 };
                }
                Err(e) if e.is_truncated() => match check_header(candidate) {
                    Header::Good(_) => {
                        first_incomplete = first_incomplete.or(Some(from));
                        break;
                    }
                    Header::Unknown => first_incomplete = first_incomplete.or(Some(from)),
                    Header::Bad => {}
                },
                // A damaged frame whose length is good ends at its closing flag, which
                // may open the next one.
                Err(e) if e.kind == ErrorKind::BadChecksum => {
                    if let Header::Good(total) = check_header(candidate) {
                        start = from + total - 1;
                    }
                }
                Err(_) => {}
            }
        }

        let discard = first_incomplete.unwrap_or(buf.len());
        self.count(buf, discard);
        Found::Incomplete { discard }
    }

    fn count(&mut self, buf: &[u8], discard: usize) {
        let noise = buf.iter().take(discard).filter(|b| **b != FLAG).count();
        self.discarded = self.discarded.saturating_add(noise);
    }
}

/// Reassembles an LLC service data unit from segmented information frames.
///
/// The buffer is the caller's, as everywhere else: the largest APDU a link must carry
/// is a property of the deployment, and a reassembler that allocated one would be the
/// crate deciding it.
///
/// Frames are required to arrive with consecutive send-sequence numbers. That is not
/// bookkeeping — a lost or duplicated segment concatenated in the wrong place produces
/// a byte string that often still decodes, into an APDU that is simply wrong.
#[derive(Debug)]
pub struct Reassembler<'a> {
    buf: &'a mut [u8],
    len: usize,
    /// The send-sequence number the next segment must carry, once one has arrived.
    expect_ns: Option<u8>,
    complete: bool,
}

/// Where a [`Reassembler`] is, without the buffer it fills.
///
/// A reassembler borrows its storage, so a driver that owns the storage cannot keep the
/// reassembler between reads. It keeps this instead and resumes with
/// [`Reassembler::resume`] over the same buffer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReassemblyState {
    len: usize,
    expect_ns: Option<u8>,
    complete: bool,
}

impl ReassemblyState {
    /// True when part of a unit has been gathered and the rest is still to come.
    #[must_use]
    pub const fn is_partial(&self) -> bool {
        self.len > 0 && !self.complete
    }
}

impl<'a> Reassembler<'a> {
    /// A reassembler filling `buf`.
    #[must_use]
    pub fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, len: 0, expect_ns: None, complete: false }
    }

    /// Continue a unit over `buf` — the same buffer the saved [`ReassemblyState`] came from.
    #[must_use]
    pub fn resume(buf: &'a mut [u8], state: ReassemblyState) -> Self {
        let len = state.len.min(buf.len());
        Self { buf, len, expect_ns: state.expect_ns, complete: state.complete }
    }

    /// Where this reassembler is, to resume later.
    #[must_use]
    pub const fn state(&self) -> ReassemblyState {
        ReassemblyState { len: self.len, expect_ns: self.expect_ns, complete: self.complete }
    }

    /// Feed one frame. Returns true when a complete LSDU is available.
    ///
    /// Frames that carry no information — supervisory and unnumbered ones — are ignored
    /// rather than refused, so a caller can hand over everything the framer finds.
    ///
    /// # Errors
    /// [`ErrorKind::UnexpectedMessage`] when a segment arrives out of sequence;
    /// [`ErrorKind::BufferTooSmall`] when the reassembled unit does not fit.
    pub fn push(&mut self, frame: &Frame<'_>) -> Result<bool> {
        let Control::I { ns, .. } = frame.control else {
            return Ok(false);
        };
        if self.complete {
            // The previous unit was never taken; starting a new one over the top of it
            // would silently discard it.
            self.reset();
        }
        if let Some(expected) = self.expect_ns {
            if ns != expected {
                return Err(Error::new(ErrorKind::UnexpectedMessage, self.len));
            }
        }
        let end = self.len.saturating_add(frame.information.len());
        let capacity = self.buf.len();
        let at = self.len;
        let slot = self
            .buf
            .get_mut(at..end)
            .ok_or(Error::new(ErrorKind::BufferTooSmall { needed: end.saturating_sub(capacity) }, at))?;
        slot.copy_from_slice(frame.information);
        self.len = end;
        self.expect_ns = Some((ns + 1) % 8);
        self.complete = !frame.segmented;
        Ok(self.complete)
    }

    /// The reassembled unit — the LLC header and the APDU behind it.
    ///
    /// Empty until [`Reassembler::push`] has returned true.
    #[must_use]
    pub fn lsdu(&self) -> &[u8] {
        if self.complete { self.buf.get(..self.len).unwrap_or(&[]) } else { &[] }
    }

    /// How many bytes have been gathered, complete or not.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// True before any information has been gathered.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Discard everything, ready for the next unit.
    pub const fn reset(&mut self) {
        self.len = 0;
        self.expect_ns = None;
        self.complete = false;
    }
}

/// Which end of the link a [`Connection`] is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The primary station: opens the link and polls.
    Client,
    /// The secondary station: answers when polled.
    Server,
}

/// Where the link is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    /// No link. An information frame here is refused.
    Disconnected,
    /// An SNRM has gone out and the UA has not come back.
    Connecting,
    /// Normal response mode: information frames may flow.
    Connected,
    /// A DISC has gone out.
    Disconnecting,
}

/// What a received frame means for the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Event {
    /// Nothing to do; keep reading.
    Idle,
    /// The link came up. [`Connection::parameters`] are what both ends agreed.
    Connected,
    /// The link went down, because the peer asked or refused.
    Disconnected,
    /// A complete service data unit is in the reassembler.
    Lsdu,
    /// Answer with what [`Connection::acknowledge`] builds.
    AcknowledgeRequired,
    /// The peer acknowledged part of the message going out, or lost some of it: call
    /// [`Connection::next_frame`] until it returns `None`.
    SendRequired,
    /// Hand the line to the peer with what [`Connection::poll`] builds: it has more to
    /// send, or it needs to send something again.
    PollRequired,
    /// The peer has everything and has no answer yet, or asked for a pause. A client
    /// waits a moment and then sends what [`Connection::poll`] builds.
    Waiting,
}

/// How many polls and repeats in a row a client sends without the link moving on.
pub const MAX_IDLE_ROUNDS: u8 = 32;

/// The message a [`Connection`] is sending, as positions in the caller's buffer.
#[derive(Debug, Clone, Copy, Default)]
struct Outgoing {
    len: usize,
    acked: usize,
    sent: usize,
}

/// One HDLC link: handshake, sequence numbers, window and recovery.
///
/// One message goes out at a time. [`send`](Self::send) starts it, and
/// [`next_frame`](Self::next_frame) builds the frames the window allows, with the poll
/// bit on the last one. The connection keeps positions, not bytes, so the caller holds the
/// message until [`is_settled`](Self::is_settled) and passes it to each call.
///
/// A frame that arrives out of sequence is dropped and asked for again; a frame the peer
/// did not acknowledge is sent again. What needs a clock is the caller's part: when the
/// peer stays silent, send what [`poll`](Self::poll) builds.
///
/// ```
/// use dlms_cosem_kit::transport::hdlc::{
///     Address, Connection, Event, LLC_REQUEST, Parameters, Reassembler, Role, decode_frame,
/// };
///
/// let (here, there) = (Address::client(0x10)?, Address::server(1, 17)?);
/// let mut client = Connection::new(Role::Client, here, there, Parameters::DEFAULT);
/// let mut meter = Connection::new(Role::Server, there, here, Parameters::DEFAULT);
/// let (mut wire, mut a, mut b) = ([0u8; 160], [0u8; 512], [0u8; 512]);
/// let (mut deliver_to_client, mut to_meter) = (Reassembler::new(&mut a), Reassembler::new(&mut b));
///
/// let n = client.connect(&mut wire)?;
/// assert_eq!(meter.handle(&decode_frame(&wire[..n])?.0, &mut to_meter)?, Event::AcknowledgeRequired);
/// let n = meter.acknowledge(&mut wire)?;
/// assert_eq!(client.handle(&decode_frame(&wire[..n])?.0, &mut deliver_to_client)?, Event::Connected);
///
/// // 303 bytes at 128 a frame and a window of one: the meter confirms each frame.
/// let mut message = LLC_REQUEST.to_vec();
/// message.extend([0xC0; 300]);
/// client.send(&message)?;
/// loop {
///     let mut event = Event::Idle;
///     while let Some(n) = client.next_frame(&message, &mut wire)? {
///         event = meter.handle(&decode_frame(&wire[..n])?.0, &mut to_meter)?;
///     }
///     if event == Event::Lsdu {
///         break;
///     }
///     assert_eq!(event, Event::PollRequired);
///     let n = meter.poll(&mut wire)?;
///     assert_eq!(client.handle(&decode_frame(&wire[..n])?.0, &mut deliver_to_client)?, Event::SendRequired);
/// }
/// assert_eq!(meter.apdu(to_meter.lsdu())?, &[0xC0; 300]);
/// # Ok::<(), dlms_cosem_kit::Error>(())
/// ```
#[derive(Debug, Clone, Copy)]
pub struct Connection {
    role: Role,
    local: Address,
    peer: Address,
    state: LinkState,
    /// The number the next information frame carries.
    send_seq: u8,
    /// The oldest number the peer has not acknowledged.
    acked: u8,
    /// The number the next information frame from the peer must carry.
    recv_seq: u8,
    outgoing: Outgoing,
    peer_busy: bool,
    our_turn: bool,
    idle_rounds: u8,
    proposed: Parameters,
    negotiated: Parameters,
    /// What the pending [`Connection::acknowledge`] is answering.
    acknowledging: Option<Control>,
}

impl Connection {
    /// A link between `local` and `peer`, proposing `proposed` when it opens.
    ///
    /// Until SNRM and UA have been exchanged the link runs on [`Parameters::DEFAULT`].
    #[must_use]
    pub const fn new(role: Role, local: Address, peer: Address, proposed: Parameters) -> Self {
        Self {
            role,
            local,
            peer,
            state: LinkState::Disconnected,
            send_seq: 0,
            acked: 0,
            recv_seq: 0,
            outgoing: Outgoing { len: 0, acked: 0, sent: 0 },
            peer_busy: false,
            our_turn: matches!(role, Role::Client),
            idle_rounds: 0,
            proposed,
            negotiated: Parameters::DEFAULT,
            acknowledging: None,
        }
    }

    /// The same link, not open, proposing `parameters` when it opens.
    #[must_use]
    pub const fn proposing(self, parameters: Parameters) -> Self {
        Self::new(self.role, self.local, self.peer, parameters)
    }

    /// Where the link is.
    #[must_use]
    pub const fn state(&self) -> LinkState {
        self.state
    }

    /// What both ends agreed, or the defaults before they have.
    #[must_use]
    pub const fn parameters(&self) -> Parameters {
        self.negotiated
    }

    /// True when information frames may flow.
    #[must_use]
    pub const fn is_connected(&self) -> bool {
        matches!(self.state, LinkState::Connected)
    }

    /// True when every frame of the message has gone out at least once.
    #[must_use]
    pub const fn is_sent(&self) -> bool {
        self.outgoing.sent == self.outgoing.len
    }

    /// True when the peer has acknowledged the whole message, so another can start.
    #[must_use]
    pub const fn is_settled(&self) -> bool {
        self.outgoing.acked == self.outgoing.len
    }

    /// True when the peer has handed over the line. It sends nothing more until polled.
    #[must_use]
    pub const fn is_our_turn(&self) -> bool {
        self.our_turn
    }

    /// How many polls and repeats have gone out since the link last moved on.
    #[must_use]
    pub const fn idle_rounds(&self) -> u8 {
        self.idle_rounds
    }

    /// Build the SNRM that opens the link. Call it again to repeat an unanswered one.
    ///
    /// # Errors
    /// [`ErrorKind::UnexpectedMessage`] on a server, which never opens a link, or when
    /// one is already open; [`ErrorKind::BufferTooSmall`] when `out` is too small.
    pub fn connect(&mut self, out: &mut [u8]) -> Result<usize> {
        if self.role != Role::Client || self.state == LinkState::Connected {
            return Err(Error::new(ErrorKind::UnexpectedMessage, 0));
        }
        let n = self.unnumbered(Control::Snrm, Some(self.proposed), out)?;
        self.state = LinkState::Connecting;
        Ok(n)
    }

    /// Build the DISC that closes the link.
    ///
    /// # Errors
    /// When `out` is too small.
    pub fn disconnect(&mut self, out: &mut [u8]) -> Result<usize> {
        let n = self.unnumbered(Control::Disc, None, out)?;
        self.state = LinkState::Disconnecting;
        Ok(n)
    }

    /// Build the UA that [`Event::AcknowledgeRequired`] asked for.
    ///
    /// Answering an SNRM it carries the negotiated parameters; answering a DISC it
    /// carries nothing.
    ///
    /// # Errors
    /// [`ErrorKind::UnexpectedMessage`] when nothing is waiting to be acknowledged.
    pub fn acknowledge(&mut self, out: &mut [u8]) -> Result<usize> {
        let pending = self.acknowledging.take().ok_or(Error::new(ErrorKind::UnexpectedMessage, 0))?;
        self.unnumbered(Control::Ua, (pending == Control::Snrm).then_some(self.negotiated), out)
    }

    fn unnumbered(&self, control: Control, parameters: Option<Parameters>, out: &mut [u8]) -> Result<usize> {
        let mut info = [0u8; 32];
        let mut iw = crate::codec::SliceWriter::new(&mut info);
        if let Some(p) = parameters {
            p.encode(&mut iw)?;
        }
        let n = iw.written();
        let frame = Frame {
            segmented: false,
            destination: self.peer,
            source: self.local,
            control,
            information: info.get(..n).unwrap_or(&[]),
        };
        let mut w = crate::codec::SliceWriter::new(out);
        frame.encode(&mut w)?;
        Ok(w.written())
    }

    /// Build a receive-ready frame: it names the frame expected next and hands the line
    /// to the peer.
    ///
    /// Send it when [`Event::PollRequired`] or [`Event::Waiting`] asks for it, and when
    /// the peer has been silent for too long.
    ///
    /// # Errors
    /// [`ErrorKind::UnexpectedMessage`] when the link is not open;
    /// [`ErrorKind::WorkExceeded`] on a client after [`MAX_IDLE_ROUNDS`] of them moved
    /// nothing.
    pub fn poll(&mut self, out: &mut [u8]) -> Result<usize> {
        if self.state != LinkState::Connected {
            return Err(Error::new(ErrorKind::UnexpectedMessage, 0));
        }
        self.check_rounds()?;
        self.idle_rounds = self.idle_rounds.saturating_add(1);
        let frame = Frame::control_only(self.peer, self.local, Control::Rr { nr: self.recv_seq, pf: true });
        let mut w = crate::codec::SliceWriter::new(out);
        frame.encode(&mut w)?;
        self.our_turn = false;
        Ok(w.written())
    }

    /// A client gives up on a peer that answers without moving on. A server never does:
    /// it only answers.
    fn check_rounds(&self) -> Result<()> {
        if self.role == Role::Client && self.idle_rounds >= MAX_IDLE_ROUNDS {
            return Err(Error::new(ErrorKind::WorkExceeded, 0));
        }
        Ok(())
    }

    /// Start sending `lsdu`: the LLC header and the APDU behind it.
    ///
    /// # Errors
    /// [`ErrorKind::UnexpectedMessage`] when the link is not open or the message before it
    /// is not settled; [`ErrorKind::InvalidLength`] when `lsdu` is empty.
    pub fn send(&mut self, lsdu: &[u8]) -> Result<()> {
        if self.state != LinkState::Connected || !self.is_settled() {
            return Err(Error::new(ErrorKind::UnexpectedMessage, 0));
        }
        if lsdu.is_empty() {
            return Err(Error::new(ErrorKind::InvalidLength, 0));
        }
        self.outgoing = Outgoing { len: lsdu.len(), acked: 0, sent: 0 };
        self.idle_rounds = 0;
        Ok(())
    }

    /// Build the next frame of the message `lsdu`, or `None` when the window is full, the
    /// peer asked for a pause, or everything has gone out.
    ///
    /// # Errors
    /// [`ErrorKind::UnexpectedMessage`] when the link is not open;
    /// [`ErrorKind::InvalidLength`] when `lsdu` is not the message [`Self::send`] started;
    /// [`ErrorKind::BufferTooSmall`] when `out` is too small;
    /// [`ErrorKind::WorkExceeded`] as for [`Self::poll`].
    pub fn next_frame(&mut self, lsdu: &[u8], out: &mut [u8]) -> Result<Option<usize>> {
        if self.state != LinkState::Connected {
            return Err(Error::new(ErrorKind::UnexpectedMessage, 0));
        }
        let outstanding = seq_distance(self.acked, self.send_seq);
        let window = self.negotiated.window_tx.min(7) as u8;
        if self.is_sent() || self.peer_busy || outstanding >= window {
            return Ok(None);
        }
        if lsdu.len() != self.outgoing.len {
            return Err(Error::new(ErrorKind::InvalidLength, 0));
        }
        self.check_rounds()?;
        let from = self.outgoing.sent;
        let end = from.saturating_add(usize::from(self.negotiated.max_info_tx)).min(lsdu.len());
        let last = end == lsdu.len();
        let pf = last || outstanding + 1 >= window;
        let frame = Frame {
            segmented: !last,
            destination: self.peer,
            source: self.local,
            control: Control::I { ns: self.send_seq, nr: self.recv_seq, pf },
            information: lsdu.get(from..end).unwrap_or(&[]),
        };
        let mut w = crate::codec::SliceWriter::new(out);
        frame.encode(&mut w)?;
        self.send_seq = (self.send_seq + 1) & 7;
        self.outgoing.sent = end;
        if pf {
            self.our_turn = false;
        }
        Ok(Some(w.written()))
    }

    /// Take one received frame and say what it means.
    ///
    /// Frames between other stations are ignored: an RS-485 bus carries several meters.
    ///
    /// # Errors
    /// [`ErrorKind::UnexpectedMessage`] for an information frame while the link is down;
    /// [`ErrorKind::BufferTooSmall`] when a unit does not fit `into`, which also takes the
    /// link down, because the rest of it cannot be placed.
    pub fn handle(&mut self, frame: &Frame<'_>, into: &mut Reassembler<'_>) -> Result<Event> {
        if frame.destination != self.local || frame.source != self.peer {
            return Ok(Event::Idle);
        }
        match frame.control {
            Control::Snrm if self.role == Role::Server => {
                self.open(frame, into)?;
                self.acknowledging = Some(Control::Snrm);
                Ok(Event::AcknowledgeRequired)
            }
            Control::Ua if self.state == LinkState::Connecting => {
                self.open(frame, into)?;
                Ok(Event::Connected)
            }
            Control::Ua if self.state == LinkState::Disconnecting => {
                self.state = LinkState::Disconnected;
                Ok(Event::Disconnected)
            }
            Control::Disc if self.role == Role::Server => {
                self.state = LinkState::Disconnected;
                self.acknowledging = Some(Control::Disc);
                Ok(Event::AcknowledgeRequired)
            }
            Control::Dm | Control::Frmr => {
                self.state = LinkState::Disconnected;
                Ok(Event::Disconnected)
            }
            Control::I { ns, nr, pf } => match self.state {
                LinkState::Connected => self.information(frame, ns, nr, pf, into),
                LinkState::Disconnected => Err(Error::new(ErrorKind::UnexpectedMessage, 0)),
                LinkState::Connecting | LinkState::Disconnecting => Ok(Event::Idle),
            },
            Control::Rr { nr, pf } | Control::Rnr { nr, pf } if self.is_connected() => {
                self.peer_busy = matches!(frame.control, Control::Rnr { .. });
                self.acknowledged(nr, pf);
                Ok(if !pf {
                    Event::Idle
                } else if !self.is_sent() && !self.peer_busy {
                    Event::SendRequired
                } else if self.role == Role::Client {
                    Event::Waiting
                } else {
                    Event::PollRequired
                })
            }
            // A repeated UA, a frame for a link that is not up, or an unnumbered push.
            _ => Ok(Event::Idle),
        }
    }

    fn information(
        &mut self,
        frame: &Frame<'_>,
        ns: u8,
        nr: u8,
        pf: bool,
        into: &mut Reassembler<'_>,
    ) -> Result<Event> {
        self.acknowledged(nr, pf);
        // Anything but the frame expected next is a repeat, or follows one that was lost.
        // Dropping it and naming the expected one brings the peer back in step.
        if ns == self.recv_seq {
            match into.push(frame) {
                Ok(complete) => {
                    self.recv_seq = (self.recv_seq + 1) & 7;
                    self.idle_rounds = 0;
                    if complete {
                        return Ok(Event::Lsdu);
                    }
                }
                Err(e) => {
                    self.state = LinkState::Disconnected;
                    into.reset();
                    return Err(e);
                }
            }
        }
        Ok(if !pf {
            Event::Idle
        } else if !self.is_sent() && !self.peer_busy {
            Event::SendRequired
        } else {
            Event::PollRequired
        })
    }

    /// The peer expects frame `nr` next: everything before it has arrived. When it also
    /// hands over the line, whatever it did not acknowledge was lost and goes out again.
    fn acknowledged(&mut self, nr: u8, line: bool) {
        let count = seq_distance(self.acked, nr);
        // A number that acknowledges frames never sent says nothing.
        if count > 0 && count <= seq_distance(self.acked, self.send_seq) {
            let bytes = usize::from(count).saturating_mul(usize::from(self.negotiated.max_info_tx));
            self.outgoing.acked = self.outgoing.acked.saturating_add(bytes).min(self.outgoing.len);
            self.acked = nr;
            self.idle_rounds = 0;
        }
        if line {
            self.our_turn = true;
            if self.send_seq != self.acked {
                self.idle_rounds = self.idle_rounds.saturating_add(1);
            }
            self.send_seq = self.acked;
            self.outgoing.sent = self.outgoing.acked;
        }
    }

    /// The APDU behind the LLC header of a unit received on this link.
    ///
    /// # Errors
    /// [`ErrorKind::InvalidValue`] when the unit does not begin with the header the peer's
    /// side sends.
    pub fn apdu<'u>(&self, lsdu: &'u [u8]) -> Result<&'u [u8]> {
        let header = match self.role {
            Role::Client => LLC_RESPONSE,
            Role::Server => LLC_REQUEST,
        };
        lsdu.strip_prefix(&header).ok_or(Error::new(ErrorKind::InvalidValue, 0))
    }

    /// Forget the link, ready for a new one on the same wire.
    pub const fn reset(&mut self) {
        *self = Self::new(self.role, self.local, self.peer, self.proposed);
    }

    /// Take the link up on the parameters in `frame`, with every counter at zero.
    fn open(&mut self, frame: &Frame<'_>, into: &mut Reassembler<'_>) -> Result<()> {
        let peer = Parameters::decode(frame.information)?;
        self.reset();
        self.negotiated = self.proposed.negotiate(peer);
        self.state = LinkState::Connected;
        into.reset();
        Ok(())
    }
}

/// How far `to` is ahead of `from`, modulo eight.
const fn seq_distance(from: u8, to: u8) -> u8 {
    to.wrapping_sub(from) & 7
}

/// The link parameters SNRM proposes and UA confirms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Parameters {
    /// The largest information field this side will send.
    pub max_info_tx: u16,
    /// The largest information field this side will accept.
    pub max_info_rx: u16,
    /// How many frames this side will send before an acknowledgement.
    pub window_tx: u32,
    /// How many frames this side will accept before acknowledging.
    pub window_rx: u32,
}

impl Default for Parameters {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl Parameters {
    /// The values a station must assume when the peer negotiates nothing: 128-byte
    /// information fields and a window of one.
    ///
    /// Not a guess and not a minimum — it is what the standard says both ends run on
    /// until SNRM and UA say otherwise, and what a great many optical probes never leave.
    pub const DEFAULT: Self = Self { max_info_tx: 128, max_info_rx: 128, window_tx: 1, window_rx: 1 };

    /// Encode as the SNRM/UA information field.
    ///
    /// # Errors
    /// When `w` is full, or a size or a window is zero.
    pub fn encode(&self, w: &mut dyn Writer) -> Result<()> {
        if self.max_info_tx == 0 || self.max_info_rx == 0 || self.window_tx == 0 || self.window_rx == 0 {
            return Err(Error::new(ErrorKind::InvalidValue, 0));
        }
        let mut body = [0u8; 32];
        let mut bw = crate::codec::SliceWriter::new(&mut body);
        write_param(&mut bw, 5, u32::from(self.max_info_tx))?;
        write_param(&mut bw, 6, u32::from(self.max_info_rx))?;
        write_param(&mut bw, 7, self.window_tx)?;
        write_param(&mut bw, 8, self.window_rx)?;
        let n = bw.written();
        w.write_bytes(&[0x81, 0x80, n as u8])?;
        w.write_bytes(&body[..n])
    }

    /// The largest information field a frame can carry: its length field has eleven bits,
    /// and up to fifteen bytes of that are header and check sequences.
    pub const MAX_INFO: u16 = 0x7FF - 15;

    /// Decode an SNRM/UA information field, keeping the default for anything absent.
    ///
    /// # Errors
    /// When the field is malformed, or a size or a window in it is zero.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let mut out = Self::default();
        if bytes.is_empty() {
            return Ok(out);
        }
        let mut r = Reader::new(bytes);
        if r.u8()? != 0x81 || r.u8()? != 0x80 {
            return Err(r.err_back(ErrorKind::InvalidValue, 2));
        }
        let len = usize::from(r.u8()?);
        let mut inner = Reader::with_base(r.take(len)?, 3);
        while !inner.is_empty() {
            let id = inner.u8()?;
            let vlen = usize::from(inner.u8()?);
            let raw = inner.take(vlen)?;
            let mut v: u32 = 0;
            for b in raw {
                v = (v << 8) | u32::from(*b);
            }
            if v == 0 && (5..=8).contains(&id) {
                return Err(inner.err(ErrorKind::InvalidValue));
            }
            match id {
                5 => out.max_info_tx = u16::try_from(v).unwrap_or(u16::MAX),
                6 => out.max_info_rx = u16::try_from(v).unwrap_or(u16::MAX),
                7 => out.window_tx = v,
                8 => out.window_rx = v,
                _ => {}
            }
        }
        Ok(out)
    }

    /// What both sides can do: each side's send limit capped by the other's receive
    /// limit, and both by what a frame and a sequence number can hold.
    #[must_use]
    pub const fn negotiate(self, peer: Self) -> Self {
        const fn min(a: u32, b: u32) -> u32 {
            if a < b { a } else { b }
        }
        const MAX_INFO: u32 = Parameters::MAX_INFO as u32;
        Self {
            max_info_tx: min(min(self.max_info_tx as u32, peer.max_info_rx as u32), MAX_INFO) as u16,
            max_info_rx: min(min(self.max_info_rx as u32, peer.max_info_tx as u32), MAX_INFO) as u16,
            window_tx: min(min(self.window_tx, peer.window_rx), 7),
            window_rx: min(min(self.window_rx, peer.window_tx), 7),
        }
    }
}

fn write_param(w: &mut dyn Writer, id: u8, value: u32) -> Result<()> {
    let be = value.to_be_bytes();
    let first = be.iter().position(|b| *b != 0).unwrap_or(3);
    let n = 4 - first;
    w.write_bytes(&[id, n as u8])?;
    w.write_bytes(&be[first..])
}

#[cfg(test)]
mod tests {
    use hex_literal::hex;

    use super::*;
    use crate::codec::SliceWriter;

    /// The X-25 / PPP check value for "123456789", which is what every published FCS-16
    /// description uses as its own test.
    #[test]
    fn fcs16_matches_the_published_check_value() {
        assert_eq!(fcs16(b"123456789"), 0x906E);
    }

    #[test]
    fn addresses_round_trip_in_every_width() {
        for a in [
            Address::Single(0x10),
            Address::Double { upper: 1, lower: 0x11 },
            Address::Quad { upper: 1, lower: 0x3FFF },
        ] {
            let mut buf = [0u8; 8];
            let mut w = SliceWriter::new(&mut buf);
            a.encode(&mut w).unwrap();
            let n = w.written();
            assert_eq!(n, a.len());
            assert_eq!(buf[n - 1] & 1, 1, "the last byte marks the end");
            assert_eq!(Address::decode(&mut Reader::new(&buf[..n])).unwrap(), a);
        }
    }

    #[test]
    fn a_client_address_is_the_sap_shifted_and_marked() {
        let mut buf = [0u8; 4];
        let mut w = SliceWriter::new(&mut buf);
        Address::client(0x10).unwrap().encode(&mut w).unwrap();
        assert_eq!(w.as_slice(), [0x21]);
    }

    #[test]
    fn a_wide_physical_address_forces_the_four_byte_form() {
        assert_eq!(Address::server(1, 0x3FFF).unwrap().len(), 4);
        assert_eq!(Address::server(1, 17).unwrap().len(), 2);
    }

    #[test]
    fn control_bytes_round_trip() {
        for c in [
            Control::Snrm,
            Control::Ua,
            Control::Disc,
            Control::Dm,
            Control::Ui,
            Control::I { ns: 3, nr: 5, pf: true },
            Control::Rr { nr: 2, pf: false },
            Control::Rnr { nr: 7, pf: true },
        ] {
            assert_eq!(Control::from_u8(c.as_u8()), c, "{c:?} -> {:#04x}", c.as_u8());
        }
        assert_eq!(Control::Snrm.as_u8(), 0x93);
        assert_eq!(Control::Ua.as_u8(), 0x73);
        assert_eq!(Control::Disc.as_u8(), 0x53);
    }

    #[test]
    fn a_frame_with_information_carries_both_check_sequences() {
        let frame = Frame {
            segmented: false,
            destination: Address::server(1, 17).unwrap(),
            source: Address::client(0x10).unwrap(),
            control: Control::I { ns: 0, nr: 0, pf: true },
            information: &[0xE6, 0xE6, 0x00, 0xC0, 0x01, 0x81],
        };
        let mut buf = [0u8; 64];
        let mut w = SliceWriter::new(&mut buf);
        frame.encode(&mut w).unwrap();
        let bytes = w.as_slice();
        assert_eq!(bytes[0], FLAG);
        assert_eq!(*bytes.last().unwrap(), FLAG);
        assert_eq!(bytes.len(), frame.encoded_len());
        let (back, used) = decode_frame(bytes).unwrap();
        assert_eq!(used, bytes.len());
        assert_eq!(back, frame);
    }

    #[test]
    fn a_supervisory_frame_has_no_header_check_sequence() {
        let frame = Frame::control_only(
            Address::server(1, 17).unwrap(),
            Address::client(0x10).unwrap(),
            Control::Rr { nr: 1, pf: true },
        );
        let mut buf = [0u8; 32];
        let mut w = SliceWriter::new(&mut buf);
        frame.encode(&mut w).unwrap();
        let (back, _) = decode_frame(w.as_slice()).unwrap();
        assert_eq!(back, frame);
        assert_eq!(back.information, &[] as &[u8]);
    }

    #[test]
    fn a_flipped_bit_is_caught_by_the_frame_check_sequence() {
        let frame = Frame {
            segmented: false,
            destination: Address::client(0x10).unwrap(),
            source: Address::server(1, 17).unwrap(),
            control: Control::I { ns: 0, nr: 1, pf: true },
            information: &[1, 2, 3, 4],
        };
        let mut buf = [0u8; 64];
        let mut w = SliceWriter::new(&mut buf);
        frame.encode(&mut w).unwrap();
        let n = w.written();
        for i in 1..n - 1 {
            let mut corrupt = buf;
            corrupt[i] ^= 0x01;
            if corrupt[i] == FLAG || buf[i] == FLAG {
                continue;
            }
            assert!(decode_frame(&corrupt[..n]).is_err(), "a flipped bit at {i} was not caught");
        }
    }

    #[test]
    fn the_framer_resynchronises_past_noise() {
        let frame = Frame {
            segmented: false,
            destination: Address::client(0x10).unwrap(),
            source: Address::server(1, 17).unwrap(),
            control: Control::Ua,
            information: &[0x81, 0x80, 0x06, 0x05, 0x01, 0x80, 0x06, 0x01, 0x80],
        };
        let mut buf = [0u8; 64];
        let mut w = SliceWriter::new(&mut buf);
        frame.encode(&mut w).unwrap();
        let good = w.as_slice().to_vec();

        let mut stream = alloc::vec::Vec::new();
        stream.extend_from_slice(&[0xAA, 0x7E, 0x55, 0x00]); // noise, including a flag
        stream.extend_from_slice(&good);

        let mut framer = Framer::new();
        let Found::Frame { frame: back, consumed } = framer.next_frame(&stream) else {
            panic!("the frame behind the noise was not found");
        };
        assert_eq!(back, frame);
        assert_eq!(consumed, stream.len() - 1, "the closing flag may open the next frame");
        assert_eq!(framer.discarded(), 3, "the noise was counted, the flag was not");
    }

    #[test]
    fn the_framer_waits_rather_than_failing_on_a_partial_frame() {
        let frame =
            Frame::control_only(Address::client(0x10).unwrap(), Address::server(1, 17).unwrap(), Control::Ua);
        let mut buf = [0u8; 32];
        let mut w = SliceWriter::new(&mut buf);
        frame.encode(&mut w).unwrap();
        let n = w.written();
        let mut framer = Framer::new();
        for split in 1..n {
            assert!(
                matches!(framer.next_frame(&buf[..split]), Found::Incomplete { discard: 0 }),
                "a frame cut at {split} must be waited for, not rejected or discarded"
            );
        }
        assert!(matches!(framer.next_frame(&buf[..n]), Found::Frame { .. }));
    }

    #[test]
    fn a_segment_out_of_sequence_is_refused_rather_than_concatenated() {
        let mut storage = [0u8; 64];
        let mut assembled = Reassembler::new(&mut storage);
        let seg = |ns, segmented, info| Frame {
            segmented,
            destination: Address::client(0x10).unwrap(),
            source: Address::server(1, 17).unwrap(),
            control: Control::I { ns, nr: 0, pf: !segmented },
            information: info,
        };
        assert!(!assembled.push(&seg(0, true, &[1, 2])).unwrap());
        // A repeat of the frame just taken, and a gap, are both refused.
        assert_eq!(assembled.push(&seg(0, true, &[1, 2])).unwrap_err().kind, ErrorKind::UnexpectedMessage);
        assert_eq!(assembled.push(&seg(3, true, &[9])).unwrap_err().kind, ErrorKind::UnexpectedMessage);
        assert!(assembled.push(&seg(1, false, &[3])).unwrap());
        assert_eq!(assembled.lsdu(), [1, 2, 3]);
    }

    #[test]
    fn the_sequence_number_wraps_at_eight() {
        let mut storage = [0u8; 64];
        let mut assembled = Reassembler::new(&mut storage);
        for ns in 0..8u8 {
            let last = ns == 7;
            let frame = Frame {
                segmented: !last,
                destination: Address::client(0x10).unwrap(),
                source: Address::server(1, 17).unwrap(),
                control: Control::I { ns, nr: 0, pf: last },
                information: &[ns],
            };
            assert_eq!(assembled.push(&frame).unwrap(), last);
        }
        assert_eq!(assembled.lsdu(), [0, 1, 2, 3, 4, 5, 6, 7]);
    }

    #[test]
    fn frames_that_carry_nothing_are_ignored_not_refused() {
        // A caller should be able to hand over everything the framer finds.
        let mut storage = [0u8; 32];
        let mut assembled = Reassembler::new(&mut storage);
        let rr = Frame::control_only(
            Address::client(0x10).unwrap(),
            Address::server(1, 17).unwrap(),
            Control::Rr { nr: 1, pf: true },
        );
        assert!(!assembled.push(&rr).unwrap());
        assert!(assembled.is_empty());
    }

    #[test]
    fn a_unit_too_large_for_the_buffer_is_refused_before_it_overruns() {
        let mut storage = [0u8; 4];
        let mut assembled = Reassembler::new(&mut storage);
        let frame = Frame {
            segmented: true,
            destination: Address::client(0x10).unwrap(),
            source: Address::server(1, 17).unwrap(),
            control: Control::I { ns: 0, nr: 0, pf: false },
            information: &[0; 8],
        };
        assert!(matches!(assembled.push(&frame).unwrap_err().kind, ErrorKind::BufferTooSmall { .. }));
    }

    /// A frame addressed to another station on the same bus belongs to another
    /// conversation. Accepting it mixes two of them into one reassembly buffer.
    #[test]
    fn a_frame_for_another_station_is_ignored_rather_than_reassembled() {
        let mut server = Connection::new(
            Role::Server,
            Address::server(1, 17).unwrap(),
            Address::client(0x10).unwrap(),
            Parameters::default(),
        );
        let mut storage = [0u8; 64];
        let mut into = Reassembler::new(&mut storage);
        let elsewhere = Frame {
            segmented: false,
            destination: Address::server(1, 99).unwrap(),
            source: Address::client(0x10).unwrap(),
            control: Control::I { ns: 0, nr: 0, pf: true },
            information: &[1, 2, 3],
        };
        assert_eq!(server.handle(&elsewhere, &mut into).unwrap(), Event::Idle);
        assert!(into.is_empty(), "nothing of another station's conversation was kept");
    }

    /// A server never opens a link, and nothing may flow before one is open.
    #[test]
    fn the_roles_are_not_interchangeable() {
        let mut server = Connection::new(
            Role::Server,
            Address::server(1, 17).unwrap(),
            Address::client(0x10).unwrap(),
            Parameters::default(),
        );
        let mut out = [0u8; 64];
        assert_eq!(server.connect(&mut out).unwrap_err().kind, ErrorKind::UnexpectedMessage);
        assert_eq!(server.send(&[1, 2, 3]).unwrap_err().kind, ErrorKind::UnexpectedMessage);
        assert_eq!(server.acknowledge(&mut out).unwrap_err().kind, ErrorKind::UnexpectedMessage);
    }

    #[test]
    fn snrm_parameters_round_trip_and_negotiate_downwards() {
        let p = Parameters { max_info_tx: 512, max_info_rx: 1024, window_tx: 3, window_rx: 5 };
        let mut buf = [0u8; 64];
        let mut w = SliceWriter::new(&mut buf);
        p.encode(&mut w).unwrap();
        assert_eq!(Parameters::decode(w.as_slice()).unwrap(), p);

        let peer = Parameters { max_info_tx: 256, max_info_rx: 128, window_tx: 1, window_rx: 1 };
        let n = p.negotiate(peer);
        assert_eq!(n.max_info_tx, 128, "capped by what the peer will receive");
        assert_eq!(n.max_info_rx, 256);
        assert_eq!(n.window_tx, 1);
    }

    #[test]
    fn an_empty_information_field_means_the_defaults() {
        assert_eq!(Parameters::decode(&[]).unwrap(), Parameters::default());
    }

    #[test]
    fn a_false_candidate_does_not_hide_the_frame_behind_it() {
        // A noise byte that looks like the start of a long frame, then a real one. A
        // finder that stopped at the first plausible flag would wait for a frame that
        // was never sent while the real one sat behind it.
        let frame =
            Frame::control_only(Address::client(0x10).unwrap(), Address::server(1, 17).unwrap(), Control::Ua);
        let mut buf = [0u8; 32];
        let mut w = SliceWriter::new(&mut buf);
        frame.encode(&mut w).unwrap();
        let good = w.as_slice();

        let mut stream = alloc::vec::Vec::new();
        stream.extend_from_slice(&[0x7E, 0xA0, 0x7E]); // claims a 126-byte frame
        stream.extend_from_slice(good);

        let mut framer = Framer::new();
        let Found::Frame { frame: back, consumed } = framer.next_frame(&stream) else {
            panic!("the real frame was not found behind a false candidate");
        };
        assert_eq!(back, frame);
        assert_eq!(consumed, stream.len() - 1, "the closing flag may open the next frame");
    }

    #[test]
    fn a_buffer_of_pure_noise_is_entirely_discardable() {
        let mut framer = Framer::new();
        let noise = [0xAAu8, 0xBB, 0xCC, 0xDD];
        assert_eq!(
            framer.next_frame(&noise),
            Found::Incomplete { discard: 4 },
            "with no flag at all, every byte can go"
        );
        assert_eq!(framer.discarded(), 4);
    }

    #[test]
    fn noise_before_a_partial_frame_is_discardable_and_the_partial_is_kept() {
        let frame =
            Frame::control_only(Address::client(0x10).unwrap(), Address::server(1, 17).unwrap(), Control::Ua);
        let mut buf = [0u8; 32];
        let mut w = SliceWriter::new(&mut buf);
        frame.encode(&mut w).unwrap();
        let n = w.written();

        let mut stream = alloc::vec::Vec::new();
        stream.extend_from_slice(&[0x11, 0x22, 0x33]);
        stream.extend_from_slice(&buf[..n - 2]); // cut short

        let mut framer = Framer::new();
        assert_eq!(
            framer.next_frame(&stream),
            Found::Incomplete { discard: 3 },
            "the leading noise goes, the partial frame stays"
        );
    }

    /// The two ends of one link and the storage each reassembles into.
    struct Pair {
        client: Connection,
        server: Connection,
        client_storage: [u8; 2048],
        server_storage: [u8; 2048],
        client_rx: ReassemblyState,
        server_rx: ReassemblyState,
    }

    impl Pair {
        fn open(proposed: Parameters) -> Self {
            let (c, s) = (Address::client(0x10).unwrap(), Address::server(1, 17).unwrap());
            let mut pair = Self {
                client: Connection::new(Role::Client, c, s, proposed),
                server: Connection::new(Role::Server, s, c, proposed),
                client_storage: [0; 2048],
                server_storage: [0; 2048],
                client_rx: ReassemblyState::default(),
                server_rx: ReassemblyState::default(),
            };
            let mut buf = [0u8; 64];
            let n = pair.client.connect(&mut buf).unwrap();
            assert_eq!(pair.deliver_to_server(&buf[..n]).unwrap(), Event::AcknowledgeRequired);
            let n = pair.server.acknowledge(&mut buf).unwrap();
            assert_eq!(pair.deliver_to_client(&buf[..n]).unwrap(), Event::Connected);
            pair
        }

        fn deliver_to_client(&mut self, frame: &[u8]) -> Result<Event> {
            let mut into = Reassembler::resume(&mut self.client_storage, self.client_rx);
            let event = self.client.handle(&decode_frame(frame).unwrap().0, &mut into);
            self.client_rx = into.state();
            event
        }

        fn deliver_to_server(&mut self, frame: &[u8]) -> Result<Event> {
            let mut into = Reassembler::resume(&mut self.server_storage, self.server_rx);
            let event = self.server.handle(&decode_frame(frame).unwrap().0, &mut into);
            self.server_rx = into.state();
            event
        }

        /// Send `request` up and `answer` back, losing every frame `lose` says to. Silence
        /// makes the client poll, as a caller with a clock would.
        fn exchange(&mut self, request: &[u8], answer: &[u8], mut lose: impl FnMut(usize) -> bool) {
            let mut count = 0usize;
            let mut lost = || {
                count += 1;
                lose(count - 1)
            };
            let mut buf = [0u8; 2048];
            self.client.send(request).unwrap();
            let mut answering = false;
            let mut next = Event::SendRequired;
            for _ in 0..10_000 {
                // The client's transmission.
                let mut wire = alloc::vec::Vec::new();
                if next == Event::SendRequired {
                    while let Some(n) = self.client.next_frame(request, &mut buf).unwrap() {
                        wire.push(buf[..n].to_vec());
                    }
                } else {
                    let n = self.client.poll(&mut buf).unwrap();
                    wire.push(buf[..n].to_vec());
                }
                // What the server makes of what arrives.
                let mut reply = Event::Idle;
                for frame in wire {
                    if !lost() {
                        reply = self.deliver_to_server(&frame).unwrap();
                    }
                    if reply == Event::Lsdu {
                        assert!(!answering, "the request was delivered twice");
                        let held = self.server_storage[..self.server_rx.len].to_vec();
                        assert_eq!(held, request);
                        self.server.send(answer).unwrap();
                        answering = true;
                        reply = Event::SendRequired;
                    }
                }
                let mut wire = alloc::vec::Vec::new();
                if reply == Event::SendRequired {
                    let message = if answering { answer } else { &[] };
                    while let Some(n) = self.server.next_frame(message, &mut buf).unwrap() {
                        wire.push(buf[..n].to_vec());
                    }
                } else if reply == Event::PollRequired {
                    let n = self.server.poll(&mut buf).unwrap();
                    wire.push(buf[..n].to_vec());
                }
                next = Event::Waiting;
                for frame in wire {
                    if lost() {
                        continue;
                    }
                    next = self.deliver_to_client(&frame).unwrap();
                    if next == Event::Lsdu {
                        assert_eq!(&self.client_storage[..self.client_rx.len], answer);
                        assert!(self.client.is_settled());
                        return;
                    }
                }
            }
            panic!("the exchange never finished");
        }
    }

    /// The frames of a link as they stand on the wire, worked out by hand: client SAP 0x10
    /// (0x21), management logical device (0x03).
    #[test]
    fn a_link_opens_and_answers_with_these_bytes() {
        let mut client = Connection::new(
            Role::Client,
            Address::client(0x10).unwrap(),
            Address::MANAGEMENT_LOGICAL_DEVICE,
            Parameters::DEFAULT,
        );
        let mut out = [0u8; 64];
        let mut storage = [0u8; 64];
        let mut into = Reassembler::new(&mut storage);
        client.connect(&mut out).unwrap();
        assert_eq!(out[..6], hex!("7E A0 18 03 21 93"));

        let ua = hex!(
            "7E A0 1E 21 03 73 C3 7A 81 80 12 05 01 80 06 01 80 07 04 00 00 00 01 08 04 00 00 00 01 53 3B 7E"
        );
        assert_eq!(client.handle(&decode_frame(&ua).unwrap().0, &mut into).unwrap(), Event::Connected);
        assert_eq!(client.parameters(), Parameters::DEFAULT);

        client.send(&[0xE6, 0xE6, 0x00, 0xC0]).unwrap();
        client.next_frame(&[0xE6, 0xE6, 0x00, 0xC0], &mut out).unwrap().unwrap();
        assert_eq!(out[..6], hex!("7E A0 0D 03 21 10"), "I, N(S) 0, N(R) 0, poll");

        let answer = hex!("7E A0 0E 21 03 30 FD C9 E6 E7 00 01 02 6F 45 7E");
        assert_eq!(client.handle(&decode_frame(&answer).unwrap().0, &mut into).unwrap(), Event::Lsdu);
        assert_eq!(client.apdu(into.lsdu()).unwrap(), [1, 2]);
        assert!(client.is_settled());
        client.poll(&mut out).unwrap();
        assert_eq!(out[..6], hex!("7E A0 07 03 21 31"), "RR, N(R) 1, poll");
    }

    /// At a window of one the peer must confirm each frame before the next goes out.
    #[test]
    fn no_more_than_a_window_goes_out_unconfirmed() {
        for window in 1u32..=7 {
            let proposed = Parameters { window_tx: window, window_rx: window, ..Parameters::DEFAULT };
            let mut pair = Pair::open(proposed);
            let message = [0xAAu8; 128 * 9 + 1];
            pair.client.send(&message).unwrap();
            let mut buf = [0u8; 256];
            let mut polls = alloc::vec::Vec::new();
            while let Some(n) = pair.client.next_frame(&message, &mut buf).unwrap() {
                let Control::I { pf, .. } = decode_frame(&buf[..n]).unwrap().0.control else { panic!() };
                polls.push(pf);
            }
            let mut expected = alloc::vec![false; window as usize];
            expected[window as usize - 1] = true;
            assert_eq!(polls, expected, "a window of {window}");
        }
    }

    #[test]
    fn long_messages_cross_in_both_directions_at_every_window() {
        let request: alloc::vec::Vec<u8> = (0..1000u32).map(|i| (i % 251) as u8).collect();
        let answer: alloc::vec::Vec<u8> = (0..1500u32).map(|i| (i % 97) as u8).collect();
        for window in [1, 2, 3, 7] {
            for size in [1u16, 31, 128, 999, 1000, 1500] {
                let mut pair = Pair::open(Parameters {
                    max_info_tx: size,
                    max_info_rx: size,
                    window_tx: window,
                    window_rx: window,
                });
                // Twice, so that the counters start the second round somewhere else.
                pair.exchange(&request, &answer, |_| false);
                pair.exchange(&answer, &request, |_| false);
            }
        }
    }

    /// Whichever frame is lost, both messages arrive once and whole.
    #[test]
    fn a_lost_frame_is_sent_again() {
        let request: alloc::vec::Vec<u8> = (0..500u32).map(|i| (i % 251) as u8).collect();
        let answer: alloc::vec::Vec<u8> = (0..900u32).map(|i| (i % 97) as u8).collect();
        for window in [1, 3, 7] {
            for at in 0..30 {
                let p = Parameters { window_tx: window, window_rx: window, ..Parameters::DEFAULT };
                Pair::open(p).exchange(&request, &answer, |i| i == at);
                Pair::open(p).exchange(&request, &answer, |i| i == at || i == at + 1);
            }
            // One in five at random, over many patterns.
            for seed in 1..200u32 {
                let p = Parameters { window_tx: window, window_rx: window, ..Parameters::DEFAULT };
                let mut x = seed.wrapping_mul(2_654_435_761);
                Pair::open(p).exchange(&request, &answer, |_| {
                    x ^= x << 13;
                    x ^= x >> 17;
                    x ^= x << 5;
                    x % 5 == 0
                });
            }
        }
    }

    /// A meter still working on its answer confirms the request and says nothing else.
    #[test]
    fn a_bare_receive_ready_is_polled_again_a_bounded_number_of_times() {
        let mut pair = Pair::open(Parameters::DEFAULT);
        let mut buf = [0u8; 64];
        pair.client.send(&[1]).unwrap();
        let n = pair.client.next_frame(&[1], &mut buf).unwrap().unwrap();
        assert_eq!(pair.deliver_to_server(&buf[..n]).unwrap(), Event::Lsdu);
        let mut polls = 0;
        loop {
            let n = pair.server.poll(&mut buf).unwrap();
            assert_eq!(pair.deliver_to_client(&buf[..n]).unwrap(), Event::Waiting);
            match pair.client.poll(&mut buf) {
                Ok(n) => assert_eq!(pair.deliver_to_server(&buf[..n]).unwrap(), Event::PollRequired),
                Err(e) => {
                    assert_eq!(e.kind, ErrorKind::WorkExceeded);
                    break;
                }
            }
            polls += 1;
        }
        assert_eq!(polls, MAX_IDLE_ROUNDS);
    }

    /// A peer that confirms nothing cannot make the client repeat a frame for ever.
    #[test]
    fn a_frame_never_confirmed_is_not_repeated_for_ever() {
        let mut pair = Pair::open(Parameters::DEFAULT);
        let mut buf = [0u8; 64];
        pair.client.send(&[1]).unwrap();
        let nothing =
            Frame::control_only(pair.client.local, pair.client.peer, Control::Rr { nr: 0, pf: true });
        let mut sent = 0;
        while let Ok(Some(_)) = pair.client.next_frame(&[1], &mut buf) {
            sent += 1;
            let mut into = Reassembler::new(&mut pair.client_storage);
            assert_eq!(pair.client.handle(&nothing, &mut into).unwrap(), Event::SendRequired);
        }
        assert_eq!(sent, MAX_IDLE_ROUNDS);
        assert_eq!(pair.client.next_frame(&[1], &mut buf).unwrap_err().kind, ErrorKind::WorkExceeded);
    }

    #[test]
    fn a_peer_that_is_not_ready_is_sent_nothing_until_it_is() {
        let mut pair = Pair::open(Parameters::DEFAULT);
        let message = [7u8; 200];
        let mut buf = [0u8; 256];
        pair.client.send(&message).unwrap();
        pair.client.next_frame(&message, &mut buf).unwrap().unwrap();
        let from_server = |control| Frame::control_only(pair.client.local, pair.client.peer, control);
        let (pause, resume) =
            (from_server(Control::Rnr { nr: 1, pf: true }), from_server(Control::Rr { nr: 1, pf: true }));
        let mut into = Reassembler::new(&mut pair.client_storage);
        assert_eq!(pair.client.handle(&pause, &mut into).unwrap(), Event::Waiting);
        assert_eq!(pair.client.next_frame(&message, &mut buf).unwrap(), None);
        pair.client.poll(&mut buf).unwrap();
        assert_eq!(pair.client.handle(&resume, &mut into).unwrap(), Event::SendRequired);
        assert!(pair.client.next_frame(&message, &mut buf).unwrap().is_some());
    }

    #[test]
    fn a_repeat_and_a_gap_are_dropped_and_the_missing_frame_is_named() {
        let mut pair = Pair::open(Parameters::DEFAULT);
        let mut into = Reassembler::new(&mut pair.server_storage);
        let (destination, source) = (pair.server.local, pair.server.peer);
        let segment = |ns| Frame {
            segmented: true,
            destination,
            source,
            control: Control::I { ns, nr: 0, pf: true },
            information: &[9, 9],
        };
        assert_eq!(pair.server.handle(&segment(0), &mut into).unwrap(), Event::PollRequired);
        for ns in [0, 5, 2] {
            assert_eq!(pair.server.handle(&segment(ns), &mut into).unwrap(), Event::PollRequired);
            assert_eq!(into.len(), 2, "frame {ns} was concatenated");
        }
        let mut buf = [0u8; 32];
        let n = pair.server.poll(&mut buf).unwrap();
        assert_eq!(decode_frame(&buf[..n]).unwrap().0.control, Control::Rr { nr: 1, pf: true });
    }

    #[test]
    fn a_frame_from_another_station_is_ignored() {
        let mut pair = Pair::open(Parameters::DEFAULT);
        let mut into = Reassembler::new(&mut pair.client_storage);
        let foreign = Frame {
            segmented: false,
            destination: pair.client.local,
            source: Address::server(1, 18).unwrap(),
            control: Control::I { ns: 0, nr: 0, pf: true },
            information: &[0xE6, 0xE7, 0x00, 0x01],
        };
        assert_eq!(pair.client.handle(&foreign, &mut into).unwrap(), Event::Idle);
        assert!(into.is_empty());
    }

    #[test]
    fn a_unit_without_the_peers_llc_header_is_refused() {
        let pair = Pair::open(Parameters::DEFAULT);
        assert_eq!(pair.client.apdu(&[0xE6, 0xE7, 0x00, 0xAA]).unwrap(), [0xAA]);
        assert_eq!(pair.server.apdu(&[0xE6, 0xE6, 0x00, 0xAA]).unwrap(), [0xAA]);
        assert!(pair.client.apdu(&[1, 2, 3, 0xAA]).is_err());
        assert!(pair.client.apdu(&LLC_REQUEST).is_err(), "the echo of a request is not an answer");
        assert!(pair.client.apdu(&[0xE6]).is_err());
    }

    #[test]
    fn an_information_frame_left_over_from_before_does_not_stop_the_link_opening() {
        let (c, s) = (Address::client(0x10).unwrap(), Address::MANAGEMENT_LOGICAL_DEVICE);
        let mut client = Connection::new(Role::Client, c, s, Parameters::DEFAULT);
        let mut out = [0u8; 64];
        let mut storage = [0u8; 64];
        let mut into = Reassembler::new(&mut storage);
        client.connect(&mut out).unwrap();
        let old = hex!("7E A0 0E 21 03 30 FD C9 E6 E7 00 01 02 6F 45 7E");
        assert_eq!(client.handle(&decode_frame(&old).unwrap().0, &mut into).unwrap(), Event::Idle);
        assert!(into.is_empty());
        let ua = Frame::control_only(c, s, Control::Ua);
        assert_eq!(client.handle(&ua, &mut into).unwrap(), Event::Connected);
        assert_eq!(client.handle(&ua, &mut into).unwrap(), Event::Idle, "the answer to a repeated SNRM");
        assert!(client.is_connected());
    }

    #[test]
    fn an_address_that_does_not_fit_its_form_is_refused() {
        assert!(Address::client(0x7F).is_ok());
        assert_eq!(Address::client(0x90).unwrap_err().kind, ErrorKind::InvalidValue);
        assert!(Address::server(0x3FFF, 0x3FFF).is_ok());
        assert!(Address::server(0xFFFF, 1).is_err());
        assert!(Address::server(1, 0x4000).is_err());
        // Built past the constructor, it is refused when it is written.
        let frame = Frame::control_only(Address::Single(0x90), Address::Single(1), Control::Ua);
        assert!(frame.encode(&mut SliceWriter::new(&mut [0u8; 32])).is_err());
    }

    #[test]
    fn a_size_or_a_window_of_zero_is_refused() {
        assert!(Parameters::decode(&hex!("81 80 03 05 01 00")).is_err());
        assert!(Parameters::decode(&hex!("81 80 03 08 01 00")).is_err());
        let zero = Parameters { window_tx: 0, ..Parameters::DEFAULT };
        assert!(zero.encode(&mut SliceWriter::new(&mut [0u8; 64])).is_err());
        let huge = Parameters { max_info_tx: u16::MAX, max_info_rx: u16::MAX, window_tx: 99, window_rx: 99 };
        let agreed = huge.negotiate(huge);
        assert_eq!((agreed.max_info_tx, agreed.window_tx), (Parameters::MAX_INFO, 7));
        // And a frame that size does fit.
        let mut buf = [0u8; 2100];
        let wide = Address::Quad { upper: 1, lower: 0x3FFF };
        let frame = Frame {
            segmented: false,
            destination: wide,
            source: wide,
            control: Control::Ui,
            information: &[0u8; Parameters::MAX_INFO as usize],
        };
        frame.encode(&mut SliceWriter::new(&mut buf)).unwrap();
    }

    fn framed(info: &[u8]) -> alloc::vec::Vec<u8> {
        let frame = Frame {
            segmented: false,
            destination: Address::Single(0x10),
            source: Address::Single(1),
            control: Control::I { ns: 0, nr: 0, pf: true },
            information: info,
        };
        let mut buf = [0u8; 512];
        let mut w = SliceWriter::new(&mut buf);
        frame.encode(&mut w).unwrap();
        w.as_slice().to_vec()
    }

    fn frames(mut stream: &[u8]) -> alloc::vec::Vec<alloc::vec::Vec<u8>> {
        let mut framer = Framer::new();
        let mut out = alloc::vec::Vec::new();
        while let Found::Frame { frame, consumed } = framer.next_frame(stream) {
            out.push(frame.information.to_vec());
            stream = &stream[consumed..];
        }
        out
    }

    #[test]
    fn one_flag_may_close_a_frame_and_open_the_next() {
        let (a, b) = (framed(&[1, 1]), framed(&[2, 2]));
        let mut shared = a.clone();
        shared.extend_from_slice(&b[1..]);
        assert_eq!(frames(&shared), [[1, 1], [2, 2]]);
        let mut apart = a;
        apart.extend_from_slice(&[FLAG, FLAG]);
        apart.extend_from_slice(&b);
        assert_eq!(frames(&apart), [[1, 1], [2, 2]]);
    }

    #[test]
    fn a_damaged_frame_does_not_take_the_next_one_with_it() {
        let (mut a, b) = (framed(&[1, 1]), framed(&[2, 2]));
        a[9] ^= 0xFF;
        a.pop();
        a.extend_from_slice(&b);
        assert_eq!(frames(&a), [[2, 2]]);
    }

    /// A payload may hold bytes that read as a frame. They are data, whether the frame
    /// around them is still arriving or arrived damaged.
    #[test]
    fn a_frame_inside_the_payload_of_another_is_not_a_frame() {
        let inner = framed(&[0xBA, 0xD0]);
        let mut payload = inner;
        payload.extend_from_slice(&[0; 20]);
        let outer = framed(&payload);
        for cut in 11..outer.len() {
            assert_eq!(
                Framer::new().next_frame(&outer[..cut]),
                Found::Incomplete { discard: 0 },
                "cut at {cut}"
            );
        }
        let mut damaged = outer.clone();
        let last = damaged.len() - 5;
        damaged[last] ^= 1;
        assert_eq!(frames(&damaged).len(), 0);
        assert_eq!(frames(&outer), [payload]);
    }

    /// What is kept is never more than one frame, whatever arrives.
    #[test]
    fn a_stream_of_noise_is_not_held() {
        let mut framer = Framer::new();
        let mut held = alloc::vec::Vec::new();
        for i in 0..200_000u32 {
            held.push(
                [0x7E, 0xA7, 0xFF, 0x7E, 0x55, 0xA0][(i.wrapping_mul(2_654_435_761) >> 13) as usize % 6],
            );
            if held.len() % 512 == 0 {
                let Found::Incomplete { discard } = framer.next_frame(&held) else { continue };
                held.drain(..discard);
                assert!(held.len() <= 0x7FF + 2);
            }
        }
    }
}
