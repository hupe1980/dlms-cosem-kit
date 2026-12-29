//! Sending a push.
//!
//! A push belongs to no association: it goes out when the push setup says so, to a
//! destination the push setup names. A protected one travels inside `general-glo-ciphering`,
//! which carries the meter's system title, so a listener knows which key to try.

use core::fmt;

use crate::axdr::{Data, DateTime};
use crate::codec::{Encode, Error, ErrorKind, Result, SliceWriter, Writer};
use crate::security::keys::Wiped;
use crate::security::{CryptoProvider, Protector, SecurityPolicy, SystemTitle};
use crate::xdlms::{Apdu, DataNotification, LongInvokeId, OptionalDateTime};

/// Builds pushed notifications.
///
/// A meter that also runs a [`Server`](super::Server) gives both the same provider, by
/// reference or in an `Arc`: they send under one title and one key, so they must share one
/// counter.
///
/// `N` bounds the plain notification a push may carry.
pub struct PushSender<P, const N: usize = 512> {
    protector: Protector<P>,
    system_title: SystemTitle,
    long_invoke_id: u32,
    scratch: Wiped<N>,
}

impl<P, const N: usize> fmt::Debug for PushSender<P, N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PushSender").field("system_title", &self.system_title).finish_non_exhaustive()
    }
}

impl<P: CryptoProvider, const N: usize> PushSender<P, N> {
    /// A sender identifying itself as `system_title` and protecting under `policy`, on the
    /// global unicast or the broadcast key set.
    ///
    /// # Errors
    /// [`ErrorKind::Unsupported`] for the dedicated key set: only an association has one.
    pub fn new(provider: P, system_title: SystemTitle, policy: SecurityPolicy) -> Result<Self> {
        if policy.dedicated() {
            return Err(Error::new(ErrorKind::Unsupported, 0));
        }
        Ok(Self {
            protector: Protector::new(provider, policy),
            system_title,
            long_invoke_id: 0,
            scratch: Wiped::new(),
        })
    }

    /// The key store, for its counter: persist [`CryptoProvider::last_counter`].
    pub const fn provider(&self) -> &P {
        self.protector.provider()
    }

    /// What this sender identifies itself as. A listener finds the key by it.
    #[must_use]
    pub const fn system_title(&self) -> SystemTitle {
        self.system_title
    }

    /// Build one notification.
    ///
    /// `body` is what the push object list produced — for a push setup naming several
    /// objects, a structure with one field per object, in the order the setup lists them.
    /// `captured_at` is when the values were taken, which is not the same as when the
    /// frame is sent and is the field a receiver actually timestamps the reading with.
    ///
    /// # Errors
    /// When a buffer is too small, when the provider cannot find a key, or when the
    /// invocation counter has been exhausted — at which point the key must be changed
    /// rather than the counter wrapped.
    pub fn notify(
        &mut self,
        captured_at: Option<DateTime>,
        body: &Data<'_>,
        out: &mut [u8],
    ) -> Result<usize> {
        let long_invoke_id = self.next_long_invoke_id();
        let notification =
            DataNotification { long_invoke_id, date_time: OptionalDateTime(captured_at), body: *body };
        let mut w = SliceWriter::new(&mut self.scratch);
        Apdu::DataNotification(notification).encode(&mut w)?;
        let plain_len = w.written();

        let policy = self.protector.policy();
        let counter = if policy.is_none() { 0 } else { self.provider().next_counter()? };
        let plain = self.scratch.get(..plain_len).unwrap_or(&[]);
        // A DataNotification has no ciphered tag, so the general wrapper is its only form.
        super::seal(&self.protector, self.system_title, policy, true, counter, plain, out)
    }

    /// The long invoke id counts pushes so a confirmed one can be matched to its
    /// acknowledgement, and so a receiver can tell a repeat from a new reading.
    fn next_long_invoke_id(&mut self) -> LongInvokeId {
        self.long_invoke_id = self.long_invoke_id.wrapping_add(1) & 0x00FF_FFFF;
        LongInvokeId::new(self.long_invoke_id)
    }
}
