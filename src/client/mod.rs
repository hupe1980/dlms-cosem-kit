//! The client: a sans-I/O state machine that talks to a meter.
//!
//! The session produces APDU bytes and consumes APDU bytes. It owns no socket, no
//! clock and no buffer of the caller's, so the same code drives a head-end over TCP, an
//! optical probe over HDLC and a test that runs a whole association in microseconds.
//!
//! A ciphered association is not a separate type: the policy decides whether an APDU is
//! wrapped on the way out and unwrapped on the way in, and the state machine refuses a
//! response whose protection is weaker than the policy demands.

#[cfg(feature = "std")]
mod driver;
mod items;
mod notify;
#[cfg(feature = "std")]
mod profile;
mod session;

#[cfg(all(feature = "std", feature = "suite0"))]
pub use driver::read_invocation_counter;
#[cfg(feature = "std")]
pub use driver::{ActionOutcome, Client, ClientError, Transport};
pub use items::{PushItem, PushItems};
pub use notify::{
    Notification, NotificationListener, PushKeyLookup, PushLink, ReceivedNotification, SingleMeterKeys,
    Unverified,
};
#[cfg(feature = "std")]
pub use profile::{Profile, ProfileRange, ProfileRow};
pub use session::{
    AccessItem, AssociationStep, BlockCollector, BlockSender, ClientConfig, ClientSession, GbtAck, Response,
    SessionState,
};

/// How objects are addressed. Re-exported from [`crate::acse`], where the application
/// context that carries it lives.
pub use crate::acse::Referencing;
