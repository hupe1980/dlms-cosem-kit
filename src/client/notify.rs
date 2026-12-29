//! Receiving pushes: values a meter sends without being asked.
//!
//! Two steps, because one key store usually serves many links:
//!
//! 1. A [`PushLink`] per link turns received bytes into whole APDUs. It undoes HDLC, M-Bus
//!    or TCP wrapper framing and joins what the meter cut into several frames or blocks.
//! 2. One [`NotificationListener`] checks and decrypts each APDU.
//!
//! ```no_run
//! # #[cfg(all(feature = "suite0", feature = "hdlc"))]
//! # fn f(port: &mut impl Iterator<Item = Vec<u8>>) -> dlms_cosem_kit::Result<()> {
//! use dlms_cosem_kit::client::{NotificationListener, PushLink, SingleMeterKeys};
//! use dlms_cosem_kit::security::{KeyRing, RustCryptoProvider, SecurityPolicy, SecuritySuite, SystemTitle};
//!
//! let meter = SystemTitle::new(*b"LGZ\x00\x12\x34\x56\x78");
//! let mut listener = NotificationListener::new(
//!     RustCryptoProvider::new(KeyRing::default(), (), 0),
//!     SingleMeterKeys::new(meter, KeyRing::new([0x11; 16], [0x22; 16])),
//!     SecurityPolicy::authenticated_encrypted(SecuritySuite::Suite0),
//! );
//! let mut storage = [0u8; 4096];
//! let mut link = PushLink::hdlc(&mut storage);
//! let mut plain = [0u8; 2048];
//!
//! while let Some(chunk) = port.next() {
//!     let mut input = &chunk[..];
//!     while let Some(apdu) = link.next_apdu(&mut input)? {
//!         match listener.open(apdu, None, &mut plain) {
//!             Ok(push) => match push.notification.items() {
//!                 Some(items) => items.for_each(|i| println!("{}: {:?}", i.logical_name, i.value)),
//!                 None => println!("values without names: {:?}", push.notification.body()),
//!             },
//!             Err(e) => eprintln!("refused: {e}"),
//!         }
//!     }
//! }
//! # Ok(())
//! # }
//! ```

use core::ops::Range;

use crate::axdr::{Data, DateTime};
use crate::codec::{Decode, Error, ErrorKind, Reader, Result};
use crate::security::{
    CryptoProvider, KeyRef, KeyRing, KeyUsage, Protector, ReplayWindow, SecurityPolicy, SecuritySuite,
    SystemTitle,
};
use crate::transport::mbus;
use crate::xdlms::{
    Apdu, ApduTag, CipheredService, DataNotification, EventNotification, GeneralBlockTransfer,
    GeneralGloCiphering,
};

#[cfg(feature = "hdlc")]
use crate::transport::hdlc;
#[cfg(feature = "wrapper")]
use crate::transport::wrapper;

/// Finds the keys and the replay state of a meter, by its system title.
pub trait PushKeyLookup {
    /// The keys for this meter, or `None` for a meter that is not known.
    ///
    /// The title comes from the message and is not proven when this is called.
    fn keys_for(&self, system_title: &SystemTitle) -> Option<&KeyRing>;

    /// The replay window for this meter; `None` accepts nothing from it.
    ///
    /// Each meter needs a window of its own. The listener writes to it only after a
    /// message has been verified. [`NotificationListener::open_unverified`] never asks.
    fn replay_window(&mut self, system_title: &SystemTitle) -> Option<&mut ReplayWindow>;
}

/// The keys and replay window of exactly one meter.
#[derive(Debug, Clone)]
pub struct SingleMeterKeys {
    /// Which meter.
    pub system_title: SystemTitle,
    /// Its keys.
    pub keys: KeyRing,
    /// Which invocation counters it has already used.
    ///
    /// Store [`ReplayWindow::highest`] and restore it with [`ReplayWindow::resumed`]. A
    /// listener that starts with an empty window accepts old messages again.
    pub replay: ReplayWindow,
}

impl SingleMeterKeys {
    /// A lookup for one meter, accepting only strictly increasing counters.
    #[must_use]
    pub const fn new(system_title: SystemTitle, keys: KeyRing) -> Self {
        Self { system_title, keys, replay: ReplayWindow::strict() }
    }
}

impl PushKeyLookup for SingleMeterKeys {
    fn keys_for(&self, system_title: &SystemTitle) -> Option<&KeyRing> {
        (*system_title == self.system_title).then_some(&self.keys)
    }

    fn replay_window(&mut self, system_title: &SystemTitle) -> Option<&mut ReplayWindow> {
        (*system_title == self.system_title).then_some(&mut self.replay)
    }
}

/// What an unsolicited message says.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Notification<'a> {
    /// The push service: the values of the meter's push object list.
    Data(DataNotification<'a>),
    /// One attribute, named by its descriptor.
    Event(EventNotification<'a>),
}

impl<'a> Notification<'a> {
    /// The value it carries. A push of several objects is a structure with a field each.
    #[must_use]
    pub const fn body(&self) -> Data<'a> {
        match self {
            Self::Data(n) => n.body,
            Self::Event(n) => n.value,
        }
    }

    /// When the values were captured or the event happened, if the meter said.
    #[must_use]
    pub const fn time(&self) -> Option<DateTime> {
        match self {
            Self::Data(n) => n.date_time.0,
            Self::Event(n) => n.time,
        }
    }

    fn decode(apdu: &'a [u8], event_only: bool) -> Result<Self> {
        match Apdu::from_bytes(apdu)? {
            Apdu::DataNotification(n) if !event_only => Ok(Self::Data(n)),
            Apdu::EventNotification(n) => Ok(Self::Event(n)),
            _ => Err(Error::new(ErrorKind::UnexpectedMessage, 0)),
        }
    }
}

/// A notification and what its envelope said about it.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ReceivedNotification<'a> {
    /// Which meter sent it, when the message or the caller said.
    pub system_title: Option<SystemTitle>,
    /// The counter it was sent under, for a protected message.
    pub invocation_counter: Option<u32>,
    /// The content.
    pub notification: Notification<'a>,
}

/// Content whose authentication was **not** checked.
///
/// Anyone who can send to the receiver can have made or changed it, and it may be an old
/// message sent again. That holds for encrypted content too: without its tag, encryption
/// does not protect against changes.
#[derive(Debug, Clone, Copy, PartialEq)]
#[must_use]
pub struct Unverified<T>(T);

impl<T> Unverified<T> {
    /// Look at the content, knowing that nobody vouches for it.
    pub const fn get(&self) -> &T {
        &self.0
    }

    /// Take the content, knowing that nobody vouches for it.
    pub fn into_inner(self) -> T {
        self.0
    }
}

/// Checks, decrypts and decodes notifications.
#[derive(Debug)]
pub struct NotificationListener<P, L> {
    provider: P,
    lookup: L,
    required: SecurityPolicy,
}

impl<P: CryptoProvider, L: PushKeyLookup> NotificationListener<P, L> {
    /// A listener that finds keys with `lookup` and demands the protection in `required`.
    ///
    /// `provider` supplies the algorithms; the keys come from `lookup`.
    ///
    /// [`NotificationListener::open`] always demands authentication, also when `required`
    /// does not name it. Meters that push under the broadcast key need
    /// [`SecurityPolicy::with_broadcast`].
    pub const fn new(provider: P, lookup: L, required: SecurityPolicy) -> Self {
        Self { provider, lookup, required: SecurityPolicy { authenticated: true, ..required } }
    }

    /// The protection [`NotificationListener::open`] demands.
    #[must_use]
    pub const fn required(&self) -> SecurityPolicy {
        self.required
    }

    /// The key lookup, for adding meters or storing replay windows.
    pub const fn lookup_mut(&mut self) -> &mut L {
        &mut self.lookup
    }

    /// Verify and decode one whole APDU.
    ///
    /// `sender` is the meter at the other end of the link. Only a message that carries no
    /// system title of its own (`glo-event-notification`) needs it; a title
    /// in the message is used instead of it. `buf` receives the plaintext.
    ///
    /// # Errors
    /// * [`ErrorKind::UnexpectedMessage`]: weaker protection than demanded, or no
    ///   notification.
    /// * [`ErrorKind::Unsupported`]: no sender, or no encryption key, authentication key or
    ///   replay window for it; or a message under a dedicated key. A meter's owner who has only the encryption key can use
    ///   [`NotificationListener::open_unverified`].
    /// * [`ErrorKind::BadTag`]: forged, damaged, or the wrong keys.
    /// * [`ErrorKind::Replay`]: a counter that was already used.
    /// * A decoding error when verified content is malformed. Its counter is then used up.
    pub fn open<'b>(
        &mut self,
        apdu: &[u8],
        sender: Option<SystemTitle>,
        buf: &'b mut [u8],
    ) -> Result<ReceivedNotification<'b>> {
        let envelope = Envelope::decode(apdu, sender)?;
        let service = envelope.service.ok_or(Error::new(ErrorKind::UnexpectedMessage, 0))?;
        self.required.check_received(service.security_control)?;
        let title = envelope.system_title.ok_or(UNKNOWN)?;

        // A cheap first look. Nothing is recorded before the tag has verified, or a forged
        // counter would lock the real meter out.
        self.lookup.replay_window(&title).ok_or(UNKNOWN)?.check(service.invocation_counter)?;

        let keys = self.lookup.keys_for(&title).ok_or(UNKNOWN)?;
        let key = keys.get(encryption_key(self.required)).ok_or(UNKNOWN)?;
        let auth_key = keys.get(KeyUsage::Authentication).ok_or(UNKNOWN)?;
        let body = copy_into(buf, service.payload)?;
        let len = Protector::new(OneKey { inner: &self.provider, key }, self.required)
            .unprotect(service.security_control, &title, service.invocation_counter, auth_key, body)?
            .len();
        self.lookup.replay_window(&title).ok_or(UNKNOWN)?.accept(service.invocation_counter)?;

        Ok(ReceivedNotification {
            system_title: Some(title),
            invocation_counter: Some(service.invocation_counter),
            notification: Notification::decode(body.get(..len).unwrap_or(&[]), envelope.event_only)?,
        })
    }

    /// Decrypt and decode one whole APDU **without** checking who sent it.
    ///
    /// For plain messages, for messages that are only encrypted, and for a receiver that
    /// has no authentication key. It takes any protection and any security suite, checks no
    /// tag and no replay, and leaves the replay window alone. An authentication tag that is
    /// present is ignored, even when the key for it is known.
    ///
    /// `sender` and `buf` are as for [`NotificationListener::open`].
    ///
    /// # Errors
    /// * [`ErrorKind::Unsupported`]: no sender or no encryption key for it, or compression.
    /// * [`ErrorKind::UnexpectedMessage`]: no notification.
    /// * A decoding error. A wrong key almost always shows as one.
    pub fn open_unverified<'b>(
        &self,
        apdu: &[u8],
        sender: Option<SystemTitle>,
        buf: &'b mut [u8],
    ) -> Result<Unverified<ReceivedNotification<'b>>> {
        let envelope = Envelope::decode(apdu, sender)?;
        let plain: &[u8] = match envelope.service {
            None => copy_into(buf, apdu)?,
            Some(service) => self.decrypt_unverified(&envelope, &service, buf)?,
        };
        Ok(Unverified(ReceivedNotification {
            system_title: envelope.system_title,
            invocation_counter: envelope.service.map(|s| s.invocation_counter),
            notification: Notification::decode(plain, envelope.event_only)?,
        }))
    }

    fn decrypt_unverified<'b>(
        &self,
        envelope: &Envelope<'_>,
        service: &CipheredService<'_>,
        buf: &'b mut [u8],
    ) -> Result<&'b [u8]> {
        let control = service.security_control;
        if control.compressed() {
            return Err(Error::new(ErrorKind::Unsupported, 0));
        }
        let tag = if control.authenticated() { SecuritySuite::TAG_LEN } else { 0 };
        let content = service
            .payload
            .len()
            .checked_sub(tag)
            .and_then(|n| service.payload.get(..n))
            .ok_or(Error::new(ErrorKind::InvalidLength, 0))?;
        let body = copy_into(buf, content)?;
        if !control.encrypted() {
            return Ok(body);
        }

        let title = envelope.system_title.ok_or(UNKNOWN)?;
        let policy = SecurityPolicy {
            suite: SecuritySuite::from_id(control.suite())?,
            authenticated: false,
            encrypted: true,
            ..SecurityPolicy::NONE
        }
        .with_broadcast(control.broadcast_key());
        let key = self.lookup.keys_for(&title).and_then(|k| k.get(encryption_key(policy))).ok_or(UNKNOWN)?;
        Protector::new(OneKey { inner: &self.provider, key }, policy).unprotect(
            policy.control(),
            &title,
            service.invocation_counter,
            &[],
            body,
        )
    }
}

const fn encryption_key(policy: SecurityPolicy) -> KeyUsage {
    if policy.broadcast() { KeyUsage::GlobalBroadcastEncryption } else { KeyUsage::GlobalUnicastEncryption }
}

/// No sender, or nothing known about it.
const UNKNOWN: Error = Error::new(ErrorKind::Unsupported, 0);

/// What can be read from a message before any key is used.
struct Envelope<'a> {
    system_title: Option<SystemTitle>,
    /// The outer tag promises an event notification and nothing else.
    event_only: bool,
    /// `None` for a message without protection.
    service: Option<CipheredService<'a>>,
}

impl<'a> Envelope<'a> {
    fn decode(apdu: &'a [u8], sender: Option<SystemTitle>) -> Result<Self> {
        let mut r = Reader::new(apdu);
        let tag = r.u8()?;
        let tag = ApduTag::from_u8(tag).ok_or(Error::new(ErrorKind::InvalidTag(tag), 0))?;
        let envelope = match tag {
            ApduTag::DataNotification | ApduTag::EventNotificationRequest => {
                return Ok(Self { system_title: sender, event_only: false, service: None });
            }
            // Their key belongs to an association, and a listener has none.
            ApduTag::GeneralDedCiphering | ApduTag::DedEventNotification => return Err(UNKNOWN),
            ApduTag::GeneralGloCiphering => {
                let g = GeneralGloCiphering::decode(&mut r)?;
                let system_title = Some(SystemTitle::from_slice(g.system_title)?);
                Self { system_title, event_only: false, service: Some(g.ciphered) }
            }
            ApduTag::GloEventNotification => {
                let service = Some(CipheredService::decode(&mut r)?);
                Self { system_title: sender, event_only: true, service }
            }
            _ => return Err(Error::new(ErrorKind::UnexpectedMessage, 0)),
        };
        if !r.is_empty() {
            return Err(r.err(ErrorKind::InvalidLength));
        }
        Ok(envelope)
    }
}

fn copy_into<'b>(buf: &'b mut [u8], bytes: &[u8]) -> Result<&'b mut [u8]> {
    let missing = bytes.len().saturating_sub(buf.len());
    let out =
        buf.get_mut(..bytes.len()).ok_or(Error::new(ErrorKind::BufferTooSmall { needed: missing }, 0))?;
    out.copy_from_slice(bytes);
    Ok(out)
}

/// The algorithms of `inner` with the key of the meter at hand, whatever key is asked for.
struct OneKey<'a, P> {
    inner: &'a P,
    key: &'a [u8],
}

impl<P: CryptoProvider> CryptoProvider for OneKey<'_, P> {
    fn aead_seal(
        &self,
        _: KeyRef<'_>,
        suite: SecuritySuite,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; 12]> {
        self.inner.aead_seal(KeyRef::Raw(self.key), suite, nonce, aad, buf)
    }

    fn aead_open(
        &self,
        _: KeyRef<'_>,
        suite: SecuritySuite,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; 12],
    ) -> Result<()> {
        self.inner.aead_open(KeyRef::Raw(self.key), suite, nonce, aad, buf, tag)
    }

    fn gmac(&self, _: KeyRef<'_>, suite: SecuritySuite, nonce: &[u8; 12], aad: &[&[u8]]) -> Result<[u8; 12]> {
        self.inner.gmac(KeyRef::Raw(self.key), suite, nonce, aad)
    }

    fn random(&self, _: &mut [u8]) -> Result<()> {
        Err(Error::new(ErrorKind::Unsupported, 0))
    }

    fn authentication_key(&self) -> Option<&[u8]> {
        None
    }

    // A listener sends nothing.
    fn next_counter(&self) -> Result<u32> {
        Err(Error::new(ErrorKind::Unsupported, 0))
    }

    fn last_counter(&self) -> u32 {
        0
    }

    fn advance_counter_to(&self, _: u32) -> Result<()> {
        Err(Error::new(ErrorKind::Unsupported, 0))
    }
}

/// Turns the bytes of one link into whole notification APDUs.
///
/// It finds the frames, drops line noise, joins an APDU that was cut over several HDLC or
/// M-Bus frames, and joins general-block-transfer blocks. It needs no reply channel and
/// sends nothing.
///
/// Everything happens in the caller's buffer, whose size is the limit. It must hold the
/// largest APDU plus one frame of the link: 2049 bytes for HDLC, 261 for M-Bus.
///
/// Nothing here is verified. Pass each APDU to [`NotificationListener`]. HDLC UI frames carry
/// no number: if one from the middle of an APDU vanishes without leaving noise, the parts
/// around it are joined. Only an authentication tag reveals that for certain.
#[derive(Debug)]
pub struct PushLink<'b> {
    framing: Framing,
    /// `[ joined blocks | open segment run | … | received, not yet read | … ]`
    ///
    /// The bounds only move data to the left, so nothing is overwritten before it is read:
    /// `joined <= segments <= start <= end <= buf.len()`.
    buf: &'b mut [u8],
    joined: usize,
    segments: usize,
    start: usize,
    end: usize,
    /// How many transfer blocks are joined.
    blocks: u16,
    /// Set while an APDU, or a block, continues in the next frame.
    run: Option<Run>,
    /// Who sent the pieces that are being joined.
    peer: Option<Peer>,
    /// Bytes other than flags were skipped since the last frame.
    noise: bool,
    /// The APDU handed out last is still in the buffer.
    delivered: bool,
    dropped: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    #[cfg(feature = "hdlc")]
    Hdlc,
    Mbus,
    #[cfg(feature = "wrapper")]
    Wrapper,
    None,
}

impl Framing {
    /// Whether the start of a frame can be found again after an error.
    const fn can_resynchronise(self) -> bool {
        match self {
            #[cfg(feature = "wrapper")]
            Self::Wrapper => false,
            _ => true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Run {
    /// The number the next frame must carry; `None` on frames without numbers.
    next: Option<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Peer {
    #[cfg(feature = "hdlc")]
    Hdlc(hdlc::Address, hdlc::Address),
    Mbus(u8, u8, u8),
    #[cfg(feature = "wrapper")]
    Wrapper(u16, u16),
    Unnamed,
}

/// One frame, by position, so that the buffer can be changed while it is held.
struct Piece {
    /// Where the content is, counted from the start of the unread bytes.
    content: Range<usize>,
    /// How many unread bytes the frame took.
    used: usize,
    peer: Peer,
    /// The content opens an APDU.
    first: bool,
    /// The length of the link header at the front of an opening frame.
    header: usize,
    /// The APDU continues in the next frame.
    more: bool,
    /// This frame's number, and the number after it.
    number: Option<u8>,
    next: Option<u8>,
}

enum Step {
    /// A whole APDU is at this place in the buffer.
    Apdu(Range<usize>),
    /// Something was read; there may be more.
    Again,
    /// Nothing can be read without more input.
    Starved,
}

impl<'b> PushLink<'b> {
    const fn new(framing: Framing, buf: &'b mut [u8]) -> Self {
        Self {
            framing,
            buf,
            joined: 0,
            segments: 0,
            start: 0,
            end: 0,
            blocks: 0,
            run: None,
            peer: None,
            noise: false,
            delivered: false,
            dropped: 0,
        }
    }

    /// A serial link that carries HDLC frames.
    #[cfg(feature = "hdlc")]
    pub const fn hdlc(buf: &'b mut [u8]) -> Self {
        Self::new(Framing::Hdlc, buf)
    }

    /// A serial link that carries M-Bus long frames.
    pub const fn mbus(buf: &'b mut [u8]) -> Self {
        Self::new(Framing::Mbus, buf)
    }

    /// A TCP connection, or a UDP peer, that uses the wrapper header.
    #[cfg(feature = "wrapper")]
    pub const fn wrapper(buf: &'b mut [u8]) -> Self {
        Self::new(Framing::Wrapper, buf)
    }

    /// APDUs that something else has already unframed: each input is one whole APDU.
    ///
    /// This is for joining transfer blocks. Other APDUs pass through.
    pub const fn unframed(buf: &'b mut [u8]) -> Self {
        Self::new(Framing::None, buf)
    }

    /// How many frames or unfinished APDUs were thrown away because a part was missing.
    ///
    /// One or two are normal when listening starts in the middle of a push. A number that
    /// keeps rising means a bad line.
    #[must_use]
    pub const fn dropped(&self) -> u32 {
        self.dropped
    }

    /// Read from `input` until an APDU is complete.
    ///
    /// `input` is moved past what was read. Call again with the rest until the answer is
    /// `None`; then all input is used up and more is needed.
    ///
    /// # Errors
    /// The part of the input at fault is gone, so calling again is safe and goes on with
    /// what follows.
    ///
    /// * [`ErrorKind::BufferTooSmall`]: an APDU is longer than the buffer allows.
    /// * A decoding error for a transfer block that is malformed.
    /// * On a wrapper link, [`ErrorKind::InvalidValue`] or [`ErrorKind::InvalidLength`] for
    ///   a header that is wrong or announces more than the buffer holds. A TCP connection
    ///   cannot be synchronised again, so there every error of this list drops all input:
    ///   close the connection.
    pub fn next_apdu(&mut self, input: &mut &[u8]) -> Result<Option<&[u8]>> {
        if self.delivered {
            self.clear();
        }
        loop {
            let step = self.step().inspect_err(|_| {
                if !self.framing.can_resynchronise() {
                    self.start = self.end;
                    *input = &[];
                }
            })?;
            match step {
                Step::Apdu(range) => {
                    self.delivered = true;
                    return Ok(self.buf.get(range));
                }
                Step::Again => {}
                Step::Starved if input.is_empty() => return Ok(None),
                Step::Starved => self.fill(input)?,
            }
        }
    }

    /// Forget what is joined so far. Unread bytes stay.
    fn clear(&mut self) {
        self.joined = 0;
        self.segments = 0;
        self.blocks = 0;
        self.run = None;
        self.delivered = false;
    }

    /// As [`PushLink::clear`], for parts whose rest will never come.
    fn abandon(&mut self) {
        self.dropped = self.dropped.saturating_add(1);
        self.clear();
    }

    /// Copy `len` bytes at `from` down to the end of the open segment run.
    fn append(&mut self, from: usize, len: usize) {
        for i in 0..len {
            let Some(byte) = self.buf.get(from.saturating_add(i)).copied() else { return };
            let Some(slot) = self.buf.get_mut(self.segments) else { return };
            *slot = byte;
            self.segments = self.segments.saturating_add(1);
        }
    }

    /// Take as much input as there is room for.
    fn fill(&mut self, input: &mut &[u8]) -> Result<()> {
        if self.start > self.segments {
            // Close the gap in front of the unread bytes.
            let (kept, from) = (self.segments, self.start);
            self.append(from, self.end.saturating_sub(from));
            self.start = kept;
            self.end = self.segments;
            self.segments = kept;
        }
        let room = self.buf.get_mut(self.end..).unwrap_or(&mut []);
        // A bare APDU is taken whole or not at all: its end is known only from the input.
        let whole = matches!(self.framing, Framing::None);
        if room.is_empty() || (whole && room.len() < input.len()) {
            let needed = if whole { input.len().saturating_sub(room.len()) } else { 1 };
            let nothing_joined = self.segments == 0;
            self.abandon();
            if whole || self.buf.is_empty() {
                *input = &[];
            } else if nothing_joined {
                // One frame fills the buffer. Give it up and look behind its first byte.
                self.start = self.start.saturating_add(1);
                self.noise = true;
            }
            return Err(Error::new(ErrorKind::BufferTooSmall { needed }, 0));
        }
        let n = room.len().min(input.len());
        let (now, later) = input.split_at_checked(n).unwrap_or((input, &[]));
        for (slot, byte) in room.iter_mut().zip(now) {
            *slot = *byte;
        }
        self.end = self.end.saturating_add(n);
        *input = later;
        Ok(())
    }

    fn step(&mut self) -> Result<Step> {
        let unread = self.buf.get(self.start..self.end).unwrap_or(&[]);
        if unread.is_empty() {
            return Ok(Step::Starved);
        }
        let (skip, piece) = match self.framing {
            #[cfg(feature = "hdlc")]
            Framing::Hdlc => find(unread, hdlc::FLAG, |b| hdlc_piece(b, self.run.is_some(), self.blocks > 0)),
            Framing::Mbus => find(unread, mbus::START, mbus_piece),
            #[cfg(feature = "wrapper")]
            Framing::Wrapper => {
                let max = self.buf.len().saturating_sub(self.segments).saturating_sub(wrapper::Header::LEN);
                match wrapper_piece(unread, max) {
                    Ok(piece) => (0, piece),
                    Err(e) => {
                        self.abandon();
                        return Err(e);
                    }
                }
            }
            Framing::None => (0, Some(Piece::whole(0..unread.len(), unread.len(), Peer::Unnamed))),
        };
        // Extra flags between frames are allowed and mean nothing was lost.
        self.noise |= unread.iter().take(skip).any(|b| *b != 0x7E);
        self.start = self.start.saturating_add(skip);
        let Some(piece) = piece else {
            return Ok(Step::Starved);
        };
        let at = self.start;
        self.start = self.start.saturating_add(piece.used);
        self.join(&piece, at)
    }

    fn join(&mut self, piece: &Piece, at: usize) -> Result<Step> {
        if piece.content.is_empty() {
            // A supervisory frame.
            return Ok(Step::Again);
        }
        let lost = core::mem::take(&mut self.noise);
        if self.peer != Some(piece.peer) {
            if self.run.is_some() || self.blocks > 0 {
                self.abandon();
            }
            self.peer = Some(piece.peer);
        }
        let header = match self.run {
            Some(run) if run.next.is_some() && run.next == piece.number => 0,
            Some(_) if piece.first => {
                // The rest of the open run never came. Joined blocks may still go on.
                self.dropped = self.dropped.saturating_add(1);
                self.segments = self.joined;
                piece.header
            }
            // Frames without numbers cannot show a gap, so noise between them counts as one.
            Some(run) if run.next.is_none() && piece.number.is_none() && !lost => 0,
            None if piece.first => piece.header,
            _ => {
                self.abandon();
                return Ok(Step::Again);
            }
        };
        let content = piece.content.start.saturating_add(header)..piece.content.end;
        self.append(at.saturating_add(content.start), content.len());
        self.run = piece.more.then_some(Run { next: piece.next });
        if piece.more { Ok(Step::Again) } else { self.finish() }
    }

    /// A link-layer unit is complete: an APDU, or one block of one.
    fn finish(&mut self) -> Result<Step> {
        let unit = self.joined..self.segments;
        let bytes = self.buf.get(unit.clone()).unwrap_or(&[]);
        if bytes.is_empty() {
            return Ok(Step::Again);
        }
        if bytes.first() != Some(&ApduTag::GeneralBlockTransfer.as_u8()) {
            if self.blocks > 0 {
                self.dropped = self.dropped.saturating_add(1);
            }
            return Ok(Step::Apdu(unit));
        }

        let mut r = Reader::new(bytes);
        let block = r
            .skip(1)
            .and_then(|()| GeneralBlockTransfer::decode(&mut r))
            .and_then(|b| if r.is_empty() { Ok(b) } else { Err(r.err(ErrorKind::InvalidLength)) });
        let (number, last, len) = match block {
            Ok(b) => (b.block_number, b.control.last_block(), b.block_data.len()),
            Err(e) => {
                self.abandon();
                return Err(e);
            }
        };
        // The block's data is the end of the unit.
        let from = self.segments.saturating_sub(len);
        if number == 1 && self.blocks > 0 {
            self.abandon();
        } else if self.blocks.checked_add(1) != Some(number) {
            self.abandon();
            return Ok(Step::Again);
        }
        self.segments = self.joined;
        self.append(from, len);
        self.joined = self.segments;
        self.blocks = number;
        Ok(if last { Step::Apdu(0..self.joined) } else { Step::Again })
    }
}

impl Piece {
    /// A frame that carries a whole APDU.
    const fn whole(content: Range<usize>, used: usize, peer: Peer) -> Self {
        Self { content, used, peer, first: true, header: 0, more: false, number: None, next: None }
    }
}

/// Look for a frame that opens with `opening`.
///
/// Returns how many leading bytes belong to no frame, and the frame behind them if a
/// complete one is there. A complete frame wins over an earlier unfinished one, because a
/// noise byte can look like the opening of a frame that never ends.
fn find(bytes: &[u8], opening: u8, decode: impl Fn(&[u8]) -> Result<Piece>) -> (usize, Option<Piece>) {
    let mut unfinished = None;
    for at in 0..bytes.len() {
        let candidate = bytes.get(at..).unwrap_or(&[]);
        if candidate.first() != Some(&opening) {
            continue;
        }
        match decode(candidate) {
            Ok(piece) => return (at, Some(piece)),
            Err(e) if e.is_truncated() && unfinished.is_none() => unfinished = Some(at),
            Err(_) => {}
        }
    }
    (unfinished.unwrap_or(bytes.len()), None)
}

#[cfg(feature = "hdlc")]
fn hdlc_piece(bytes: &[u8], in_run: bool, in_blocks: bool) -> Result<Piece> {
    let (frame, total) = hdlc::decode_frame(bytes)?;
    let info = frame.information;
    // Behind the information field: the frame check sequence and the closing flag.
    let end = total.saturating_sub(3);
    let (number, next) = match frame.control {
        hdlc::Control::I { ns, .. } => (Some(ns), Some(ns.wrapping_add(1) & 7)),
        _ => (None, None),
    };
    let carries = matches!(frame.control, hdlc::Control::I { .. } | hdlc::Control::Ui);
    let start = if carries { end.saturating_sub(info.len()) } else { end };
    let llc = info.starts_with(&hdlc::LLC_RESPONSE);
    // Landis+Gyr E450 sends the LLC header with the first block only.
    let block = !in_run && in_blocks && info.first() == Some(&ApduTag::GeneralBlockTransfer.as_u8());
    Ok(Piece {
        content: start..end,
        // The closing flag may also open the next frame, so it is left unread.
        used: total.saturating_sub(1),
        peer: Peer::Hdlc(frame.source, frame.destination),
        first: llc || block,
        header: if llc { hdlc::LLC_RESPONSE.len() } else { 0 },
        more: frame.segmented,
        number,
        next,
    })
}

fn mbus_piece(bytes: &[u8]) -> Result<Piece> {
    let (frame, total) = mbus::decode_frame(bytes)?;
    // Behind the data: the checksum and the stop byte.
    let end = total.saturating_sub(2);
    Ok(Piece {
        content: end.saturating_sub(frame.data.len())..end,
        used: total,
        peer: Peer::Mbus(frame.address, frame.source, frame.destination),
        first: frame.sequence == 0,
        header: 0,
        more: !frame.last,
        number: Some(frame.sequence),
        next: Some(frame.sequence.wrapping_add(1) & 0x0F),
    })
}

#[cfg(feature = "wrapper")]
fn wrapper_piece(bytes: &[u8], max: usize) -> Result<Option<Piece>> {
    let max = u16::try_from(max).unwrap_or(u16::MAX);
    let pdu = wrapper::StreamReassembler::new(max).next_pdu(bytes)?;
    Ok(pdu.map(|(pdu, total)| {
        Piece::whole(
            wrapper::Header::LEN..total,
            total,
            Peer::Wrapper(pdu.header.source, pdu.header.destination),
        )
    }))
}
