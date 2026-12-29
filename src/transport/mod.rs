//! Transports: what carries an APDU.
//!
//! Each is sans-I/O. A transport turns bytes into APDUs and APDUs into bytes; opening a
//! socket, driving a serial port and waiting on a timer belong to the caller.
//!
//! * [`hdlc`] — the data link an optical probe, an RS-485 bus and many GPRS meters use.
//!   Framing that resynchronises on noise, and a [`hdlc::Connection`] that drives the
//!   handshake, the window and the recovery of lost frames.
//! * [`wrapper`] — eight bytes of header over TCP or UDP, with bounded reassembly from a
//!   stream.
//! * [`mbus`] — wired M-Bus long frames, for meters that push through an M-Bus port.
//! * [`p1`] — the customer interface of Dutch and Belgian meters: text with OBIS codes, not
//!   DLMS.
//!
//! The sans-I/O core has no clock, so it never times a peer out. With `std`,
//! [`WrapperTransport`] and [`HdlcTransport`] put the framing on a socket or a serial port
//! for the [`Client`](crate::client::Client) driver, with a timeout and a deadline.

#[cfg(feature = "hdlc")]
pub mod hdlc;
pub mod mbus;
#[cfg(feature = "p1")]
pub mod p1;
#[cfg(feature = "wrapper")]
pub mod wrapper;

#[cfg(all(feature = "std", feature = "client", any(feature = "hdlc", feature = "wrapper")))]
mod link;
#[cfg(all(feature = "std", feature = "client", any(feature = "hdlc", feature = "wrapper")))]
pub use link::DEFAULT_TIMEOUT;
#[cfg(all(feature = "std", feature = "client", feature = "hdlc"))]
pub use link::HdlcTransport;
#[cfg(all(feature = "std", feature = "client", feature = "wrapper"))]
pub use link::WrapperTransport;
