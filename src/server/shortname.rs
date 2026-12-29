//! READ, WRITE and UNCONFIRMED-WRITE: the short-name services.

use crate::axdr::Data;
use crate::codec::{CountingWriter, Encode, Result, SliceWriter, Writer};
use crate::cosem::ShortNameTarget;
use crate::security::CryptoProvider;
use crate::xdlms::{
    ActionResult, Apdu, AttributeDescriptor, Conformance, DataAccessResult, InvokeId, List, MAX_ACCESS_ITEMS,
    MethodDescriptor, ReadRequest, ReadResponse, ReadResult, SelectiveAccess, ServiceError, StateError,
    VariableAccess, WriteResponse, WriteResult,
};

use super::rights::{Returned, invoke, invoke_into, read_one, write_one};
use super::transfer::Outbound;
use super::{LIST_HEADER_MAX, ObjectStore, REPLY_HEADER_MAX, Server, StoreResult, Transfer, room};

/// The longest an entry without a value gets.
const ENTRY_MIN: usize = 2;

impl<S: ObjectStore, P: CryptoProvider, const N: usize> Server<S, P, N> {
    /// Read attributes, or invoke methods, by short name. One result per entry.
    ///
    /// Only a request of one entry can be answered in blocks: a block does not say which
    /// entry it belongs to.
    pub(super) fn handle_read(&mut self, req: &ReadRequest<'_>, out: &mut [u8]) -> Result<usize> {
        if !self.agreed(Conformance::READ) {
            return self.exception(StateError::ServiceUnknown, ServiceError::ServiceNotSupported, out);
        }
        let count = req.specification.len();
        if count == 0 || count > MAX_ACCESS_ITEMS {
            return self.exception(StateError::ServiceNotAllowed, ServiceError::OperationNotPossible, out);
        }
        if let (1, Some(Ok(VariableAccess::BlockNumber(acked)))) = (count, req.specification.iter().next()) {
            return self.continue_read_block(acked, out);
        }
        self.transfer = Transfer::Idle;

        let whole = self.capacity().saturating_sub(REPLY_HEADER_MAX + LIST_HEADER_MAX);
        let blocked = count == 1 && self.agreed(Outbound::Read.conformance());
        let capacity = if blocked { N } else { whole };
        if count.saturating_mul(ENTRY_MIN) > capacity {
            return self.exception(StateError::ServiceNotAllowed, ServiceError::PduTooLong, out);
        }

        let mut results = [0u8; N];
        let mut w = SliceWriter::new(&mut results);
        let mut left = count;
        for entry in req.specification.iter() {
            let entry = entry?;
            left = left.saturating_sub(1);
            let at = w.written();
            w.write_u8(0)?;
            if let Err(e) = self.read_entry(&entry, &mut w, room(capacity, left, ENTRY_MIN)) {
                w.truncate(at)?;
                ReadResult::Error(e).encode(&mut w)?;
            }
        }
        if w.written() <= whole {
            let results = List::from_raw(count, w.as_slice());
            return self.send(&Apdu::ReadResponse(ReadResponse { results }), out);
        }
        // The blocks carry the value alone, without the choice byte.
        let value = w.as_slice().get(1..).unwrap_or(&[]);
        self.response.get_mut(..value.len()).unwrap_or(&mut []).copy_from_slice(value);
        self.send_blocked(InvokeId(0), Outbound::Read, value.len(), out)
    }

    /// One entry of a read, appending its value.
    fn read_entry(
        &mut self,
        entry: &VariableAccess<'_>,
        w: &mut SliceWriter<'_>,
        end: usize,
    ) -> StoreResult<()> {
        let (name, access) = name_and_selection(entry)?;
        let (store, link) = (&mut self.store, self.link);
        match store.resolve_short_name(name).ok_or(DataAccessResult::ObjectUndefined)? {
            ShortNameTarget::Attribute { class_id, logical_name, attribute_id } => {
                let d = AttributeDescriptor::new(class_id, logical_name, attribute_id);
                read_one(store, link, d, access, w, end)
            }
            // Reading a method's short name with a parameter invokes it.
            ShortNameTarget::Method { class_id, logical_name, method_id } => {
                let d = MethodDescriptor::new(class_id, logical_name, method_id);
                match invoke_into(store, link, d, access.map(|a| a.parameters), w, end) {
                    Ok(Returned::Value) => Ok(()),
                    Ok(Returned::Nothing) => Data::Null.encode(w).map_err(|_| DataAccessResult::OtherReason),
                    Ok(Returned::TooLong) => Err(DataAccessResult::DataBlockUnavailable),
                    Err(e) => Err(action_to_data_access(e)),
                }
            }
        }
    }

    fn continue_read_block(&mut self, acked: u16, out: &mut [u8]) -> Result<usize> {
        let Transfer::Sending { service: Outbound::Read, block, .. } = self.transfer else {
            return self.read_error(DataAccessResult::NoLongGetInProgress, out);
        };
        if u32::from(acked) != block {
            self.transfer = Transfer::Idle;
            return self.read_error(DataAccessResult::DataBlockNumberInvalid, out);
        }
        self.send_next_block(out)
    }

    fn read_error(&mut self, e: DataAccessResult, out: &mut [u8]) -> Result<usize> {
        let mut body = [0u8; ENTRY_MIN];
        let mut w = SliceWriter::new(&mut body);
        ReadResult::Error(e).encode(&mut w)?;
        let results = List::from_raw(1, w.as_slice());
        self.send(&Apdu::ReadResponse(ReadResponse { results }), out)
    }

    /// Write attributes, or invoke methods, by short name.
    ///
    /// An unconfirmed write gets no answer, refusals included.
    pub(super) fn handle_write(
        &mut self,
        specification: &List<'_, VariableAccess<'_>>,
        values: &List<'_, Data<'_>>,
        confirmed: bool,
        out: &mut [u8],
    ) -> Result<usize> {
        let required = if confirmed { Conformance::WRITE } else { Conformance::UNCONFIRMED_WRITE };
        let count = specification.len();
        let needed = count.saturating_mul(ENTRY_MIN).saturating_add(REPLY_HEADER_MAX + LIST_HEADER_MAX);
        let refusal = if !self.agreed(required) {
            Some((StateError::ServiceUnknown, ServiceError::ServiceNotSupported))
        } else if count != values.len() || count == 0 || count > MAX_ACCESS_ITEMS {
            Some((StateError::ServiceNotAllowed, ServiceError::OperationNotPossible))
        } else if confirmed && needed > self.capacity() {
            Some((StateError::ServiceNotAllowed, ServiceError::PduTooLong))
        } else {
            None
        };
        if let Some((state, service)) = refusal {
            return if confirmed { self.exception(state, service, out) } else { Ok(0) };
        }
        self.transfer = Transfer::Idle;

        let mut results = [0u8; MAX_ACCESS_ITEMS * ENTRY_MIN];
        let mut w = SliceWriter::new(&mut results);
        for (entry, value) in specification.iter().zip(values.iter()) {
            match self.write_entry(&entry?, value?) {
                DataAccessResult::Success => WriteResult::Success.encode(&mut w)?,
                e => WriteResult::Error(e).encode(&mut w)?,
            }
        }
        if !confirmed {
            return Ok(0);
        }
        let results = List::from_raw(count, w.as_slice());
        self.send(&Apdu::WriteResponse(WriteResponse { results }), out)
    }

    fn write_entry(&mut self, entry: &VariableAccess<'_>, value: Data<'_>) -> DataAccessResult {
        let (name, access) = match name_and_selection(entry) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let (store, link) = (&mut self.store, self.link);
        match store.resolve_short_name(name) {
            None => DataAccessResult::ObjectUndefined,
            Some(ShortNameTarget::Attribute { class_id, logical_name, attribute_id }) => {
                let d = AttributeDescriptor::new(class_id, logical_name, attribute_id);
                write_one(store, link, d, access, value)
            }
            // Writing a method's short name invokes it. A write response has no place for
            // what the method returns.
            Some(ShortNameTarget::Method { class_id, logical_name, method_id }) => {
                let d = MethodDescriptor::new(class_id, logical_name, method_id);
                let mut discard = CountingWriter::default();
                invoke(store, link, d, Some(value), &mut discard)
                    .map_or_else(action_to_data_access, |_| DataAccessResult::Success)
            }
        }
    }
}

/// The name an entry addresses, and its selection. A block entry addresses nothing here.
fn name_and_selection<'a>(entry: &VariableAccess<'a>) -> StoreResult<(u16, Option<SelectiveAccess<'a>>)> {
    match *entry {
        VariableAccess::VariableName(name) => Ok((name, None)),
        VariableAccess::Parameterized { name, selector, parameter } => {
            Ok((name, Some(SelectiveAccess { selector, parameters: parameter })))
        }
        _ => Err(DataAccessResult::OtherReason),
    }
}

/// What a method's outcome looks like to a short-name service.
///
/// The two enumerations are mapped by name, not by number.
const fn action_to_data_access(e: ActionResult) -> DataAccessResult {
    match e {
        ActionResult::Success => DataAccessResult::Success,
        ActionResult::HardwareFault => DataAccessResult::HardwareFault,
        ActionResult::TemporaryFailure => DataAccessResult::TemporaryFailure,
        ActionResult::ReadWriteDenied => DataAccessResult::ReadWriteDenied,
        ActionResult::ObjectUndefined => DataAccessResult::ObjectUndefined,
        ActionResult::ObjectClassInconsistent => DataAccessResult::ObjectClassInconsistent,
        ActionResult::ObjectUnavailable => DataAccessResult::ObjectUnavailable,
        ActionResult::TypeUnmatched => DataAccessResult::TypeUnmatched,
        ActionResult::ScopeOfAccessViolated => DataAccessResult::ScopeOfAccessViolated,
        ActionResult::DataBlockUnavailable => DataAccessResult::DataBlockUnavailable,
        ActionResult::LongActionAborted => DataAccessResult::LongGetAborted,
        ActionResult::NoLongActionInProgress => DataAccessResult::NoLongGetInProgress,
        _ => DataAccessResult::OtherReason,
    }
}
