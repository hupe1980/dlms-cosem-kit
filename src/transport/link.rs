//! Ready-made [`Transport`]s over `std::io`: the wrapper over TCP, and HDLC over any byte
//! stream.
//!
//! The framing is the sans-I/O code in [`wrapper`](super::wrapper) and
//! [`hdlc`](super::hdlc); this module adds the socket, the read loop and the clock. Both
//! transports bound what a peer controls, in size and in time: a meter that accepts a
//! connection and then says nothing costs a thread [`DEFAULT_TIMEOUT`], not forever.

use std::io::{self, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::{Duration, Instant};
#[cfg(feature = "hdlc")]
use std::vec;
use std::vec::Vec;

use crate::client::Transport;

/// How long a peer may stay silent by default. It also bounds connecting.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(30);

/// The largest APDU an HDLC link reassembles.
#[cfg(feature = "hdlc")]
const MAX_APDU: usize = 0xFFFF;

fn invalid(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

fn protocol(e: crate::codec::Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

fn timed_out(what: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, what)
}

fn deliver(apdu: &[u8], buf: &mut [u8]) -> io::Result<usize> {
    let slot = buf.get_mut(..apdu.len()).ok_or_else(|| invalid("an APDU larger than the receive buffer"))?;
    slot.copy_from_slice(apdu);
    Ok(apdu.len())
}

/// Connect to the first of `addr` that answers, each within [`DEFAULT_TIMEOUT`].
fn dial(addr: impl ToSocketAddrs) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::InvalidInput, "the address names no host");
    for addr in addr.to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, DEFAULT_TIMEOUT) {
            Ok(stream) => {
                stream.set_nodelay(true)?;
                return Ok(stream);
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Tell a stream how long its next read or write may block.
type Arm<S> = fn(&S, Option<Duration>) -> io::Result<()>;

fn arm_tcp(stream: &TcpStream, wait: Option<Duration>) -> io::Result<()> {
    match stream.set_read_timeout(wait).and_then(|()| stream.set_write_timeout(wait)) {
        // macOS refuses to set a timeout once the peer has closed. What it sent before can
        // still be read, and the end of the stream comes without waiting.
        Err(e) if e.kind() == io::ErrorKind::InvalidInput => Ok(()),
        result => result,
    }
}

/// A byte stream with a silence limit and a deadline.
struct Timed<S> {
    stream: S,
    arm: Arm<S>,
    timeout: Option<Duration>,
    deadline: Option<Instant>,
}

impl<S: Read + Write> Timed<S> {
    const fn new(stream: S, arm: Arm<S>) -> Self {
        Self { stream, arm, timeout: Some(DEFAULT_TIMEOUT), deadline: None }
    }

    /// Arm the stream for one call that must end by `until`. `Ok(false)` when that time
    /// has come, an error when the deadline has.
    fn ready(&self, until: Option<Instant>) -> io::Result<bool> {
        let now = Instant::now();
        if self.deadline.is_some_and(|d| d <= now) {
            return Err(timed_out("the deadline passed"));
        }
        let end = match (until, self.deadline) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        };
        let left = end.map(|e| e.saturating_duration_since(now));
        if left.is_some_and(|l| l.is_zero()) {
            return Ok(false);
        }
        (self.arm)(&self.stream, left)?;
        Ok(true)
    }

    fn after(wait: Option<Duration>) -> Option<Instant> {
        wait.and_then(|w| Instant::now().checked_add(w))
    }

    /// Read what there is, or `None` when nothing came before `until`.
    fn read(&mut self, chunk: &mut [u8], until: Option<Instant>) -> io::Result<Option<usize>> {
        while self.ready(until)? {
            match self.stream.read(chunk) {
                Ok(0) => {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "the meter closed the connection",
                    ));
                }
                Ok(n) => return Ok(Some(n)),
                Err(e) => Self::retry(e)?,
            }
        }
        Ok(None)
    }

    fn write_all(&mut self, mut bytes: &[u8]) -> io::Result<()> {
        let mut until = Self::after(self.timeout);
        while !bytes.is_empty() {
            if !self.ready(until)? {
                return Err(timed_out("the meter stopped reading"));
            }
            match self.stream.write(bytes) {
                Ok(0) => return Err(io::Error::new(io::ErrorKind::WriteZero, "the meter stopped reading")),
                Ok(n) => {
                    bytes = bytes.get(n..).unwrap_or(&[]);
                    until = Self::after(self.timeout);
                }
                Err(e) => Self::retry(e)?,
            }
        }
        self.stream.flush()
    }

    /// Pass on an error that ends the exchange. A signal or the stream's own timeout does
    /// not: the time that is left decides.
    fn retry(e: io::Error) -> io::Result<()> {
        match e.kind() {
            io::ErrorKind::Interrupted => Ok(()),
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
                // A stream that does not block at all must not spin.
                std::thread::sleep(Duration::from_millis(1));
                Ok(())
            }
            _ => Err(e),
        }
    }
}

/// The DLMS wrapper (IEC 62056-4-7) over TCP: eight bytes of header per APDU.
///
/// The wrapper ports are the service access points: the client's (0x10 public client,
/// 0x20 reader, 0x30 management) and the logical device's (1 is management). A reply
/// must come from the server port to the client port, announce no more than
/// [`with_max_apdu`](Self::with_max_apdu) bytes and fit the receive buffer; all three are
/// checked on the header, before any of the body is read.
///
/// ```no_run
/// # use std::time::{Duration, Instant};
/// # use dlms_cosem_kit::transport::WrapperTransport;
/// let mut link = WrapperTransport::connect("10.0.0.5:4059", 0x10, 0x01)?.with_max_apdu(2048);
/// // One budget for the whole association, however the meter paces its bytes.
/// link.set_deadline(Some(Instant::now() + Duration::from_secs(20)));
/// # Ok::<(), std::io::Error>(())
/// ```
#[cfg(feature = "wrapper")]
pub struct WrapperTransport {
    io: Timed<TcpStream>,
    client_wport: u16,
    server_wport: u16,
    reassembler: super::wrapper::StreamReassembler,
    buffered: Vec<u8>,
}

#[cfg(feature = "wrapper")]
impl core::fmt::Debug for WrapperTransport {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("WrapperTransport")
            .field("stream", &self.io.stream)
            .field("client_wport", &self.client_wport)
            .field("server_wport", &self.server_wport)
            .finish_non_exhaustive()
    }
}

#[cfg(feature = "wrapper")]
impl WrapperTransport {
    /// Connect to `addr` and talk from `client_wport` to `server_wport`.
    ///
    /// # Errors
    /// When no address answers within [`DEFAULT_TIMEOUT`].
    pub fn connect(addr: impl ToSocketAddrs, client_wport: u16, server_wport: u16) -> io::Result<Self> {
        Ok(Self::over(dial(addr)?, client_wport, server_wport))
    }

    /// Use a stream that is already connected.
    #[must_use]
    pub fn over(stream: TcpStream, client_wport: u16, server_wport: u16) -> Self {
        Self {
            io: Timed::new(stream, arm_tcp),
            client_wport,
            server_wport,
            reassembler: super::wrapper::StreamReassembler::new(u16::MAX)
                .with_peer(server_wport, client_wport),
            buffered: Vec::new(),
        }
    }

    /// Refuse a reply announcing more than `max_apdu` bytes. The default is 65 535; the
    /// receive buffer bounds it further.
    #[must_use]
    pub fn with_max_apdu(mut self, max_apdu: u16) -> Self {
        self.reassembler =
            super::wrapper::StreamReassembler::new(max_apdu).with_peer(self.server_wport, self.client_wport);
        self
    }

    /// How long the meter may stay silent, and how long a write may block. `None` waits
    /// for ever.
    pub const fn set_timeout(&mut self, timeout: Option<Duration>) {
        self.io.timeout = timeout;
    }

    /// Fail every read and write once `deadline` has passed, until it is cleared with
    /// `None`. Unlike the timeout, which restarts with every byte, this bounds a whole
    /// exchange: a meter trickling one byte at a time cannot stretch it.
    pub const fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.io.deadline = deadline;
    }

    /// The stream, to use for something else.
    #[must_use]
    pub fn into_inner(self) -> TcpStream {
        self.io.stream
    }
}

#[cfg(feature = "wrapper")]
impl Transport for WrapperTransport {
    fn send(&mut self, apdu: &[u8]) -> io::Result<()> {
        let mut framed = Vec::with_capacity(apdu.len().saturating_add(super::wrapper::Header::LEN));
        let wpdu = super::wrapper::Wpdu::new(self.client_wport, self.server_wport, apdu).map_err(protocol)?;
        crate::codec::Encode::encode(&wpdu, &mut framed).map_err(protocol)?;
        self.io.write_all(&framed)
    }

    fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let mut chunk = [0u8; 2048];
        loop {
            // Read the header alone, check it, then read exactly its body: no byte of a
            // refused PDU is buffered, and none of the next PDU either.
            let want = match self.reassembler.header(&self.buffered).map_err(protocol)? {
                None => super::wrapper::Header::LEN.saturating_sub(self.buffered.len()),
                Some(header) => {
                    if usize::from(header.length) > buf.len() {
                        return Err(invalid("an APDU larger than the receive buffer"));
                    }
                    if let Some((wpdu, used)) = self.reassembler.next_pdu(&self.buffered).map_err(protocol)? {
                        let n = deliver(wpdu.apdu, buf)?;
                        self.buffered.drain(..used);
                        return Ok(n);
                    }
                    (super::wrapper::Header::LEN + usize::from(header.length))
                        .saturating_sub(self.buffered.len())
                }
            };
            let cap = want.min(chunk.len());
            let into = chunk.get_mut(..cap).unwrap_or(&mut []);
            let until = Timed::<TcpStream>::after(self.io.timeout);
            let n = self.io.read(into, until)?.ok_or_else(|| timed_out("the meter did not answer"))?;
            self.buffered.extend_from_slice(into.get(..n).unwrap_or(&[]));
        }
    }

    fn close(&mut self) -> io::Result<()> {
        match self.io.stream.shutdown(std::net::Shutdown::Both) {
            // The meter hung up first, which is how a release normally ends; macOS says
            // so (ENOTCONN) where Linux does not.
            Err(e) if e.kind() == io::ErrorKind::NotConnected => Ok(()),
            other => other,
        }
    }
}

/// How often a silent meter is asked again within one timeout.
#[cfg(feature = "hdlc")]
const ATTEMPTS: u32 = 4;

/// How far a link must get before [`HdlcTransport::drive`] returns.
#[cfg(feature = "hdlc")]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Goal {
    /// The peer has acknowledged the message before, and is not in the middle of a unit.
    Settled,
    /// Every frame of the message has gone out.
    Sent,
    /// A unit has arrived.
    Unit,
}

/// HDLC (IEC 62056-46) over any byte stream: a serial port, an optical probe, or HDLC
/// tunnelled over TCP.
///
/// The link opens with the parameters both ends agree, sends no more frames than the
/// window allows, and repairs a lost or damaged frame: a silent meter is asked again
/// several times within the timeout. [`Transport::close`] sends DISC.
///
/// Give a serial port a short timeout of its own, 100 ms say, before handing it over: the
/// transport can only look at the clock between reads.
///
/// ```no_run
/// use dlms_cosem_kit::transport::HdlcTransport;
/// use dlms_cosem_kit::transport::hdlc::Address;
///
/// let (client, meter) = (Address::client(0x10)?, Address::server(1, 17)?);
/// let link = HdlcTransport::connect("10.0.0.5:4059", client, meter)?;
///
/// # let port = std::net::TcpStream::connect("")?;
/// // Or over a serial port that is already open.
/// let mut link = HdlcTransport::over(port, client, meter);
/// link.open()?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[cfg(feature = "hdlc")]
pub struct HdlcTransport<S> {
    io: Timed<S>,
    link: super::hdlc::Connection,
    framer: super::hdlc::Framer,
    buffered: Vec<u8>,
    /// The message going out, held until the meter has acknowledged it.
    message: Vec<u8>,
    unit: Vec<u8>,
    rx: super::hdlc::ReassemblyState,
}

#[cfg(feature = "hdlc")]
impl<S> core::fmt::Debug for HdlcTransport<S> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HdlcTransport").field("state", &self.link.state()).finish_non_exhaustive()
    }
}

#[cfg(feature = "hdlc")]
impl HdlcTransport<TcpStream> {
    /// Connect to `addr` over TCP and open an HDLC link from `client` to `server`.
    ///
    /// # Errors
    /// When no address answers, or as for [`HdlcTransport::open`].
    pub fn connect(
        addr: impl ToSocketAddrs,
        client: super::hdlc::Address,
        server: super::hdlc::Address,
    ) -> io::Result<Self> {
        let mut t = Self::over(dial(addr)?, client, server);
        t.io.arm = arm_tcp;
        t.open()?;
        Ok(t)
    }
}

#[cfg(feature = "hdlc")]
impl<S: Read + Write> HdlcTransport<S> {
    /// Use a stream that is already open. Call [`HdlcTransport::open`] before the first
    /// APDU.
    #[must_use]
    pub fn over(stream: S, client: super::hdlc::Address, server: super::hdlc::Address) -> Self {
        Self {
            io: Timed::new(stream, |_, _| Ok(())),
            link: super::hdlc::Connection::new(
                super::hdlc::Role::Client,
                client,
                server,
                super::hdlc::Parameters::DEFAULT,
            ),
            framer: super::hdlc::Framer::new(),
            buffered: Vec::new(),
            message: Vec::new(),
            unit: vec![0; MAX_APDU.saturating_add(3)],
            rx: super::hdlc::ReassemblyState::default(),
        }
    }

    /// Propose `parameters` (information-field sizes and windows) when the link opens.
    #[must_use]
    pub const fn with_parameters(mut self, parameters: super::hdlc::Parameters) -> Self {
        self.link = self.link.proposing(parameters);
        self
    }

    /// How long the meter may go without moving the exchange on, and how long a write may
    /// block. `None` waits for ever, and never asks a silent meter again.
    pub const fn set_timeout(&mut self, timeout: Option<Duration>) {
        self.io.timeout = timeout;
    }

    /// Fail every read and write once `deadline` has passed, until it is cleared with
    /// `None`. It bounds a whole exchange, whatever the meter sends meanwhile.
    pub const fn set_deadline(&mut self, deadline: Option<Instant>) {
        self.io.deadline = deadline;
    }

    /// The stream, to use for something else.
    #[must_use]
    pub fn into_inner(self) -> S {
        self.io.stream
    }

    /// Open the link, or open it afresh after it failed. An association does not outlive
    /// the link that carried it.
    ///
    /// # Errors
    /// When the meter does not confirm the link, or the stream fails.
    pub fn open(&mut self) -> io::Result<()> {
        self.link.reset();
        self.rx = super::hdlc::ReassemblyState::default();
        self.buffered.clear();
        let mut out = [0u8; 64];
        for _ in 0..ATTEMPTS {
            let n = self.link.connect(&mut out).map_err(protocol)?;
            self.io.write_all(out.get(..n).unwrap_or(&[]))?;
            while let Some(event) = self.next_event()? {
                match event {
                    super::hdlc::Event::Connected => return Ok(()),
                    super::hdlc::Event::Disconnected => {
                        return Err(io::Error::new(
                            io::ErrorKind::ConnectionRefused,
                            "the meter refused the HDLC link",
                        ));
                    }
                    _ => {}
                }
            }
        }
        Err(timed_out("the meter did not confirm the HDLC link"))
    }

    /// Read until something happens on the link, or `None` when nothing did for a share of
    /// the timeout. Reassembled information lands in `self.unit`.
    fn next_event(&mut self) -> io::Result<Option<super::hdlc::Event>> {
        let share = self.io.timeout.map(|t| t / ATTEMPTS);
        let mut until = Timed::<S>::after(share);
        let mut chunk = [0u8; 512];
        let mut silent = false;
        loop {
            match self.framer.next_frame(&self.buffered) {
                super::hdlc::Found::Frame { frame, consumed } => {
                    let mut into = super::hdlc::Reassembler::resume(&mut self.unit, self.rx);
                    let event = self.link.handle(&frame, &mut into);
                    let moved = into.state() != self.rx;
                    self.rx = into.state();
                    self.buffered.drain(..consumed);
                    match event.map_err(protocol)? {
                        super::hdlc::Event::Idle => {
                            if moved {
                                silent = false;
                                until = Timed::<S>::after(share);
                            }
                        }
                        event => return Ok(Some(event)),
                    }
                    continue;
                }
                super::hdlc::Found::Incomplete { discard } => {
                    self.buffered.drain(..discard.min(self.buffered.len()));
                }
            }
            if silent {
                // The rest of a half frame is not coming. A whole one may stand behind it.
                if self.buffered.is_empty() {
                    return Ok(None);
                }
                self.buffered.remove(0);
                continue;
            }
            match self.io.read(&mut chunk, until)? {
                Some(n) => self.buffered.extend_from_slice(chunk.get(..n).unwrap_or(&[])),
                None => silent = true,
            }
        }
    }

    /// Exchange frames until `goal` is reached.
    fn drive(&mut self, goal: Goal) -> io::Result<()> {
        use super::hdlc::Event;

        // Nothing more comes from a meter that has handed over the line, and after a
        // failed exchange it is not known who holds it.
        let mut next = if goal == Goal::Sent || (self.link.is_our_turn() && !self.link.is_sent()) {
            Some(Event::SendRequired)
        } else if goal == Goal::Settled || self.link.is_our_turn() {
            Some(Event::PollRequired)
        } else {
            Some(Event::Idle)
        };
        let mut give_up = Timed::<S>::after(self.io.timeout);
        loop {
            match goal {
                Goal::Settled if self.link.is_settled() && !self.rx.is_partial() => return Ok(()),
                Goal::Unit if next == Some(Event::Lsdu) => return Ok(()),
                _ => {}
            }
            match next {
                Some(Event::SendRequired) => self.transmit()?,
                Some(Event::PollRequired) | None => self.poll()?,
                Some(Event::Waiting) => {
                    self.pause();
                    self.poll()?;
                }
                Some(Event::Disconnected) => {
                    return Err(io::Error::new(
                        io::ErrorKind::ConnectionAborted,
                        "the meter closed the HDLC link",
                    ));
                }
                // A unit that arrives before the request has gone out answers an earlier
                // one that was given up.
                Some(Event::Lsdu) => {
                    self.rx = super::hdlc::ReassemblyState::default();
                    if self.link.is_our_turn() {
                        next =
                            Some(if self.link.is_sent() { Event::PollRequired } else { Event::SendRequired });
                        continue;
                    }
                }
                Some(Event::Idle | Event::Connected | Event::AcknowledgeRequired) => {}
            }
            if goal == Goal::Sent && self.link.is_sent() {
                return Ok(());
            }
            next = self.next_event()?;
            if next.is_some() && self.link.idle_rounds() == 0 {
                give_up = Timed::<S>::after(self.io.timeout);
            } else if give_up.is_some_and(|g| g <= Instant::now()) {
                return Err(timed_out("the meter did not answer"));
            }
        }
    }

    /// Send what the window allows of the message.
    fn transmit(&mut self) -> io::Result<()> {
        let mut out = vec![0u8; usize::from(self.link.parameters().max_info_tx).saturating_add(32)];
        while let Some(n) = self.link.next_frame(&self.message, &mut out).map_err(protocol)? {
            self.io.write_all(out.get(..n).unwrap_or(&[]))?;
        }
        Ok(())
    }

    fn poll(&mut self) -> io::Result<()> {
        let mut out = [0u8; 32];
        let n = self.link.poll(&mut out).map_err(|e| {
            if e.kind == crate::codec::ErrorKind::WorkExceeded {
                timed_out("the meter keeps the link alive and does not answer")
            } else {
                protocol(e)
            }
        })?;
        self.io.write_all(out.get(..n).unwrap_or(&[]))
    }

    /// Give a meter that has no answer yet some time, more each time it is asked.
    fn pause(&self) {
        let mut wait =
            Duration::from_millis(20 << self.link.idle_rounds().min(6)).min(Duration::from_secs(1));
        if let Some(timeout) = self.io.timeout {
            wait = wait.min(timeout / ATTEMPTS);
        }
        if let Some(deadline) = self.io.deadline {
            wait = wait.min(deadline.saturating_duration_since(Instant::now()));
        }
        std::thread::sleep(wait);
    }
}

#[cfg(feature = "hdlc")]
impl<S: Read + Write> Transport for HdlcTransport<S> {
    fn send(&mut self, apdu: &[u8]) -> io::Result<()> {
        if !self.link.is_connected() {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "the HDLC link is not open"));
        }
        if !self.link.is_settled() || self.rx.is_partial() {
            self.drive(Goal::Settled)?;
        }
        self.message.clear();
        self.message.extend_from_slice(&super::hdlc::LLC_REQUEST);
        self.message.extend_from_slice(apdu);
        self.link.send(&self.message).map_err(protocol)?;
        self.drive(Goal::Sent)
    }

    fn recv(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if !self.link.is_connected() {
            return Err(io::Error::new(io::ErrorKind::NotConnected, "the HDLC link is not open"));
        }
        self.drive(Goal::Unit)?;
        let into = super::hdlc::Reassembler::resume(&mut self.unit, self.rx);
        self.rx = super::hdlc::ReassemblyState::default();
        deliver(self.link.apdu(into.lsdu()).map_err(protocol)?, buf)
    }

    fn close(&mut self) -> io::Result<()> {
        if !self.link.is_connected() {
            return Ok(());
        }
        let mut out = [0u8; 32];
        let n = self.link.disconnect(&mut out).map_err(protocol)?;
        self.io.write_all(out.get(..n).unwrap_or(&[]))?;
        // The UA is a courtesy; a meter that drops the line instead has closed it too.
        while let Ok(Some(event)) = self.next_event() {
            if event == super::hdlc::Event::Disconnected {
                break;
            }
        }
        Ok(())
    }
}
