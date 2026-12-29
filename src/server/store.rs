//! Where a server's objects live.

use crate::axdr::Data;
use crate::codec::Writer;
use crate::cosem::{AttributeAccess, MethodAccess};
use crate::obis::Obis;
use crate::xdlms::{ActionResult, DataAccessResult, SelectiveAccess};

/// What a store returns.
pub type StoreResult<T> = core::result::Result<T, DataAccessResult>;

/// The objects a server hosts.
///
/// An implementation answers three questions per object — what may be done with it,
/// what it holds, and what happens when a method is invoked — and nothing else.
/// Associations, authentication, access control, protection and framing are the
/// framework's, which is what lets the same store back a meter's flash and a
/// simulator's memory.
pub trait ObjectStore {
    /// Write the attribute's value into `w` as A-XDR `Data`.
    ///
    /// Writing straight into the response buffer is what keeps a large attribute —
    /// a profile buffer of thousands of rows — from existing twice.
    ///
    /// **`Ok(())` means something was written.** Returning it after writing nothing is
    /// the bug every store has once, and the response it would produce is a
    /// `get-data-result` choice byte with no value behind it — undecodable rather than
    /// merely wrong, and inside a batched read it would shift every later answer onto the
    /// wrong attribute. The server checks and answers
    /// [`DataAccessResult::OtherReason`] for that item rather than building it.
    ///
    /// # Errors
    /// A [`DataAccessResult`] the server sends back verbatim.
    fn get_attribute(
        &self,
        class_id: u16,
        logical_name: Obis,
        attribute_id: i8,
        selective_access: Option<SelectiveAccess<'_>>,
        w: &mut dyn Writer,
    ) -> StoreResult<()>;

    /// Write an attribute.
    ///
    /// # Errors
    /// A [`DataAccessResult`] the server sends back verbatim.
    fn set_attribute(
        &mut self,
        _class_id: u16,
        _logical_name: Obis,
        _attribute_id: i8,
        _selective_access: Option<SelectiveAccess<'_>>,
        _value: Data<'_>,
    ) -> StoreResult<()> {
        Err(DataAccessResult::ReadWriteDenied)
    }

    /// Invoke a method, writing any return value into `w`.
    ///
    /// Returns whether anything was written — and `Ok(true)` must mean it, for the same
    /// reason [`ObjectStore::get_attribute`]'s `Ok(())` must. A method that claims a
    /// return value and writes none is answered with [`ActionResult::OtherReason`].
    ///
    /// # Errors
    /// An [`ActionResult`] the server sends back verbatim.
    fn invoke_method(
        &mut self,
        _class_id: u16,
        _logical_name: Obis,
        _method_id: i8,
        _parameters: Option<Data<'_>>,
        _w: &mut dyn Writer,
    ) -> core::result::Result<bool, ActionResult> {
        Err(ActionResult::ObjectUndefined)
    }

    /// What this association may do with an attribute.
    ///
    /// The default refuses everything, so a store that forgets to implement it exposes
    /// nothing rather than everything.
    ///
    /// The protection flags are enforced: a request or a reply without a protection this
    /// asks for is refused. The signature flags are never met, because nothing here signs.
    fn attribute_access(&self, _class_id: u16, _logical_name: Obis, _attribute_id: i8) -> AttributeAccess {
        AttributeAccess::empty()
    }

    /// What this association may do with a method. Its flags work as for
    /// [`ObjectStore::attribute_access`].
    fn method_access(&self, _class_id: u16, _logical_name: Obis, _method_id: i8) -> MethodAccess {
        MethodAccess::empty()
    }

    /// Which attribute or method a **short name** addresses.
    ///
    /// The default knows none. With a table of [`crate::cosem::ShortName`], this is one call of
    /// [`crate::cosem::sn::resolve`].
    #[cfg(feature = "sn")]
    fn resolve_short_name(&self, _name: u16) -> Option<crate::cosem::ShortNameTarget> {
        None
    }

    /// Record what the server was asked to do and what came of it.
    ///
    /// Called for each association attempt, read, write and method, refusals included, **after**
    /// the outcome is known. A device that must have the record stored before it acts writes it
    /// inside [`ObjectStore::invoke_method`]. The default does nothing.
    fn audit(&mut self, _event: AuditEvent) {}
}

/// What a server was asked to do, and what came of it.
///
/// Every variant carries its **outcome**, because an audit trail that records only what
/// succeeded is the wrong half: after an incident the question is almost always which
/// refusals happened and in what order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuditEvent {
    /// An association was established, and with which authentication.
    Associated {
        /// How the client proved who it was.
        mechanism: crate::acse::AuthMechanism,
        /// Whether the association's APDUs are protected.
        ciphered: bool,
    },
    /// An association was refused, and why.
    AssociationRefused {
        /// What the AARE told the client.
        diagnostic: crate::acse::UserDiagnostic,
    },
    /// The client released the association.
    Released,
    /// An association, or one still in its handshake, ended without a release: the
    /// caller reset the server, or the client sent another AARQ.
    Abandoned,
    /// An attribute was read, or refused.
    AttributeRead {
        /// Which class.
        class_id: u16,
        /// Which object.
        logical_name: Obis,
        /// Which attribute.
        attribute_id: i8,
        /// What the client was told.
        outcome: DataAccessResult,
    },
    /// An attribute was written, or refused.
    AttributeWritten {
        /// Which class.
        class_id: u16,
        /// Which object.
        logical_name: Obis,
        /// Which attribute.
        attribute_id: i8,
        /// What the client was told.
        outcome: DataAccessResult,
    },
    /// A method was invoked, or refused. Every one of these is worth recording: this is
    /// where a breaker opens.
    MethodInvoked {
        /// Which class.
        class_id: u16,
        /// Which object.
        logical_name: Obis,
        /// Which method.
        method_id: i8,
        /// What the client was told.
        outcome: ActionResult,
    },
}
