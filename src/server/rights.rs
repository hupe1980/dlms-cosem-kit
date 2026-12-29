//! Every access to the store goes through here: authorise, act, audit.

use crate::axdr::Data;
use crate::codec::{SliceWriter, Writer};
use crate::cosem::{AttributeAccess, MethodAccess};
use crate::security::SecurityPolicy;
use crate::xdlms::{
    ActionResult, AttributeDescriptor, DataAccessResult, MethodDescriptor, SecurityControl, SelectiveAccess,
};

use super::{AuditEvent, ObjectStore, StoreResult};

/// What the link under a request offers, which the rights of an object are checked against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Link {
    /// The protection flags this exchange satisfies. The signature flags never are.
    met: AttributeAccess,
    /// Whether selective access was negotiated.
    selection: bool,
}

/// The flags that demand protection. Attributes and methods number them alike.
const DEMANDS: u8 = !(AttributeAccess::READ.bits() | AttributeAccess::WRITE.bits());

impl Link {
    /// Nothing protected, nothing negotiated.
    pub(super) const NONE: Self = Self { met: AttributeAccess::empty(), selection: false };

    /// A request that arrived under `request`, answered under `response`.
    pub(super) fn new(request: SecurityControl, response: SecurityPolicy, selection: bool) -> Self {
        let mut met = AttributeAccess::empty();
        met.set(AttributeAccess::AUTHENTICATED_REQUEST, request.authenticated());
        met.set(AttributeAccess::ENCRYPTED_REQUEST, request.encrypted());
        met.set(AttributeAccess::AUTHENTICATED_RESPONSE, response.authenticated);
        met.set(AttributeAccess::ENCRYPTED_RESPONSE, response.encrypted);
        Self { met, selection }
    }

    /// What two parts of one request offer together.
    pub(super) fn weakest(self, other: Self) -> Self {
        Self { met: self.met & other.met, selection: self.selection && other.selection }
    }

    /// The one access decision: the operation is granted, and the exchange has every
    /// protection the object demands.
    const fn authorizes(self, rights: u8, operation: u8) -> bool {
        let demanded = rights & DEMANDS;
        rights & operation == operation && self.met.bits() & demanded == demanded
    }

    pub(super) fn may_write<S: ObjectStore>(self, store: &S, d: &AttributeDescriptor) -> bool {
        let rights = store.attribute_access(d.class_id, d.instance_id, d.attribute_id);
        self.authorizes(rights.bits(), AttributeAccess::WRITE.bits())
    }

    fn may_read<S: ObjectStore>(self, store: &S, d: &AttributeDescriptor) -> bool {
        let rights = store.attribute_access(d.class_id, d.instance_id, d.attribute_id);
        self.authorizes(rights.bits(), AttributeAccess::READ.bits())
    }

    pub(super) fn may_invoke<S: ObjectStore>(self, store: &S, d: &MethodDescriptor) -> bool {
        let rights = store.method_access(d.class_id, d.instance_id, d.method_id);
        // Bit 1 is WRITE for an attribute and unused for a method.
        self.authorizes(rights.bits(), MethodAccess::ACCESS.bits())
    }
}

/// Read one attribute into `w`, which must not grow past `end`. Nothing is written on error.
pub(super) fn read_one<S: ObjectStore>(
    store: &mut S,
    link: Link,
    d: AttributeDescriptor,
    access: Option<SelectiveAccess<'_>>,
    w: &mut SliceWriter<'_>,
    end: usize,
) -> StoreResult<()> {
    let at = w.written();
    let mut outcome = if !link.may_read(store, &d) {
        Err(DataAccessResult::ReadWriteDenied)
    } else if access.is_some() && !link.selection {
        Err(DataAccessResult::ScopeOfAccessViolated)
    } else {
        store.get_attribute(d.class_id, d.instance_id, d.attribute_id, access, w)
    };
    if outcome.is_ok() {
        if w.written() == at {
            // The store broke its contract. A choice byte with no value behind it would be
            // undecodable at the other end.
            outcome = Err(DataAccessResult::OtherReason);
        } else if w.written() > end {
            outcome = Err(DataAccessResult::DataBlockUnavailable);
        }
    }
    if outcome.is_err() {
        let _ = w.truncate(at);
    }
    store.audit(AuditEvent::AttributeRead {
        class_id: d.class_id,
        logical_name: d.instance_id,
        attribute_id: d.attribute_id,
        outcome: outcome.err().unwrap_or(DataAccessResult::Success),
    });
    outcome
}

/// Write one attribute.
///
/// Takes the store and not the server, because the value may be borrowed from the server's
/// own reassembly buffer.
pub(super) fn write_one<S: ObjectStore>(
    store: &mut S,
    link: Link,
    d: AttributeDescriptor,
    access: Option<SelectiveAccess<'_>>,
    value: Data<'_>,
) -> DataAccessResult {
    let outcome = if !link.may_write(store, &d) {
        DataAccessResult::ReadWriteDenied
    } else if access.is_some() && !link.selection {
        DataAccessResult::ScopeOfAccessViolated
    } else {
        store
            .set_attribute(d.class_id, d.instance_id, d.attribute_id, access, value)
            .err()
            .unwrap_or(DataAccessResult::Success)
    };
    audit_write(store, &d, outcome);
    outcome
}

pub(super) fn audit_write<S: ObjectStore>(store: &mut S, d: &AttributeDescriptor, outcome: DataAccessResult) {
    store.audit(AuditEvent::AttributeWritten {
        class_id: d.class_id,
        logical_name: d.instance_id,
        attribute_id: d.attribute_id,
        outcome,
    });
}

/// Invoke one method. Returns whether it says it wrote a value into `w`.
pub(super) fn invoke<S: ObjectStore>(
    store: &mut S,
    link: Link,
    d: MethodDescriptor,
    parameters: Option<Data<'_>>,
    w: &mut dyn Writer,
) -> core::result::Result<bool, ActionResult> {
    let outcome = if link.may_invoke(store, &d) {
        store.invoke_method(d.class_id, d.instance_id, d.method_id, parameters, w)
    } else {
        Err(ActionResult::ReadWriteDenied)
    };
    store.audit(AuditEvent::MethodInvoked {
        class_id: d.class_id,
        logical_name: d.instance_id,
        method_id: d.method_id,
        outcome: outcome.err().unwrap_or(ActionResult::Success),
    });
    outcome
}

/// What a method that ran left behind.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Returned {
    Nothing,
    /// A value, in the writer.
    Value,
    /// A value longer than the reply can hold, dropped. The method did run.
    TooLong,
}

/// Invoke one method into `w`, which must not grow past `end`. Only [`Returned::Value`]
/// leaves bytes behind.
pub(super) fn invoke_into<S: ObjectStore>(
    store: &mut S,
    link: Link,
    d: MethodDescriptor,
    parameters: Option<Data<'_>>,
    w: &mut SliceWriter<'_>,
    end: usize,
) -> core::result::Result<Returned, ActionResult> {
    let at = w.written();
    let outcome = match invoke(store, link, d, parameters, w) {
        Ok(true) if w.written() == at => Err(ActionResult::OtherReason),
        Ok(true) if w.written() > end => Ok(Returned::TooLong),
        Ok(true) => Ok(Returned::Value),
        Ok(false) => Ok(Returned::Nothing),
        Err(e) => Err(e),
    };
    if outcome != Ok(Returned::Value) {
        let _ = w.truncate(at);
    }
    outcome
}
