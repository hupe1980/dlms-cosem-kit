//! Which invocation counters each client has already spent.

use crate::codec::{Error, ErrorKind, Result};
use crate::security::{ReplayWindow, SystemTitle};

/// How many clients a server remembers.
pub(super) const MAX_PEERS: usize = 8;

/// One replay window per client. A window is stored only after a tag from that client has
/// verified, and only the operator removes one.
#[derive(Debug, Default)]
pub(super) struct Peers([Option<(SystemTitle, ReplayWindow)>; MAX_PEERS]);

impl Peers {
    pub(super) fn window_mut(&mut self, title: SystemTitle) -> Option<&mut ReplayWindow> {
        self.0.iter_mut().flatten().find(|(t, _)| *t == title).map(|(_, w)| w)
    }

    /// Store a window. Fails for a new client when the table is full.
    pub(super) fn store(&mut self, title: SystemTitle, window: ReplayWindow) -> Result<()> {
        if let Some(slot) = self.window_mut(title) {
            *slot = window;
            return Ok(());
        }
        let free =
            self.0.iter_mut().find(|s| s.is_none()).ok_or_else(|| Error::new(ErrorKind::Unsupported, 0))?;
        *free = Some((title, window));
        Ok(())
    }

    pub(super) fn forget(&mut self, title: SystemTitle) {
        for slot in &mut self.0 {
            if slot.as_ref().is_some_and(|(t, _)| *t == title) {
                *slot = None;
            }
        }
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (SystemTitle, u32)> + '_ {
        self.0.iter().flatten().filter_map(|(t, w)| Some((*t, w.highest()?)))
    }
}
