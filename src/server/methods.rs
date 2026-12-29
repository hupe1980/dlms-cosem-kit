//! ACTION.

use crate::axdr::Data;
use crate::codec::{Decode, Encode, Result, SliceWriter, Writer};
use crate::security::CryptoProvider;
use crate::xdlms::{
    ActionRequest, ActionResponse, ActionResponseWithOptionalData, ActionResult, Apdu, Conformance,
    DataAccessResult, DataBlockSA, GetDataResult, InvokeId, List, MAX_ACCESS_ITEMS, MethodDescriptor,
    ServiceError, StateError,
};

use super::rights::{Returned, invoke_into};
use super::transfer::Outbound;
use super::{LIST_HEADER_MAX, ObjectStore, REPLY_HEADER_MAX, Server, ServerState, Transfer, room};

/// The method ran, and its value cannot be delivered.
const VALUE_UNAVAILABLE: ActionResponseWithOptionalData<'static> = ActionResponseWithOptionalData {
    result: ActionResult::Success,
    return_parameters: Some(GetDataResult::Error(DataAccessResult::DataBlockUnavailable)),
};

/// The longest an entry without a value gets.
const ENTRY_MIN: usize = 4;

impl<S: ObjectStore, P: CryptoProvider, const N: usize> Server<S, P, N> {
    pub(super) fn handle_action(&mut self, req: ActionRequest<'_>, out: &mut [u8]) -> Result<usize> {
        if self.association.state == ServerState::AwaitingHlsReply {
            // The one method that is legal before the association is open.
            if let ActionRequest::Normal { invoke_id, descriptor, parameters } = req {
                return self.handle_hls_reply(invoke_id, descriptor, parameters, out);
            }
            return self.exception(StateError::ServiceNotAllowed, ServiceError::OperationNotPossible, out);
        }
        if !self.agreed(Conformance::ACTION) {
            return self.exception(StateError::ServiceUnknown, ServiceError::ServiceNotSupported, out);
        }
        match req {
            ActionRequest::Normal { invoke_id, descriptor, parameters } => {
                self.transfer = Transfer::Idle;
                let room = self.value_room();
                let mut value = [0u8; N];
                let mut w = SliceWriter::new(&mut value);
                let outcome = invoke_into(&mut self.store, self.link, descriptor, parameters, &mut w, room);
                self.answer_method(invoke_id, outcome, w.as_slice(), out)
            }
            ActionRequest::NextPblock { invoke_id, block_number } => {
                self.handle_action_next(invoke_id, block_number, out)
            }
            ActionRequest::WithFirstPblock { invoke_id, descriptor, block } => {
                self.transfer = Transfer::Idle;
                if !self.agreed(Conformance::BLOCK_TRANSFER_WITH_ACTION) {
                    return self.action_error(invoke_id, ActionResult::DataBlockUnavailable, out);
                }
                // A client without the right must not make the server hold a buffer for it.
                if !self.link.may_invoke(&self.store, &descriptor) {
                    self.store.audit(super::AuditEvent::MethodInvoked {
                        class_id: descriptor.class_id,
                        logical_name: descriptor.instance_id,
                        method_id: descriptor.method_id,
                        outcome: ActionResult::ReadWriteDenied,
                    });
                    return self.action_error(invoke_id, ActionResult::ReadWriteDenied, out);
                }
                let link = self.link;
                self.transfer = Transfer::ReceivingAction { invoke_id, descriptor, len: 0, block: 0, link };
                self.continue_blocked_action(invoke_id, &block, out)
            }
            ActionRequest::WithPblock { invoke_id, block } => {
                self.continue_blocked_action(invoke_id, &block, out)
            }
            ActionRequest::WithList { invoke_id, descriptors, parameters } => {
                self.handle_action_with_list(invoke_id, &descriptors, &parameters, out)
            }
            // Not implemented: how such a parameter list divides between its methods is not
            // something this crate has a source for.
            ActionRequest::WithListAndFirstPblock { .. } => {
                self.exception(StateError::ServiceUnknown, ServiceError::ServiceNotSupported, out)
            }
        }
    }

    /// Invoke several methods, one result each.
    fn handle_action_with_list(
        &mut self,
        invoke_id: InvokeId,
        descriptors: &List<'_, MethodDescriptor>,
        parameters: &List<'_, Data<'_>>,
        out: &mut [u8],
    ) -> Result<usize> {
        if !self.agreed(Conformance::MULTIPLE_REFERENCES) {
            return self.exception(StateError::ServiceUnknown, ServiceError::ServiceNotSupported, out);
        }
        // One parameter per method, `null-data` for a method that takes none.
        let mut left = descriptors.len();
        if left != parameters.len() || left > MAX_ACCESS_ITEMS {
            return self.exception(StateError::ServiceNotAllowed, ServiceError::OperationNotPossible, out);
        }
        let capacity = self.capacity().saturating_sub(REPLY_HEADER_MAX + LIST_HEADER_MAX);
        if left.saturating_mul(ENTRY_MIN) > capacity {
            return self.exception(StateError::ServiceNotAllowed, ServiceError::PduTooLong, out);
        }
        self.transfer = Transfer::Idle;

        let mut responses = [0u8; N];
        let mut w = SliceWriter::new(&mut responses);
        for (descriptor, parameter) in descriptors.iter().zip(parameters.iter()) {
            let (descriptor, parameter) = (descriptor?, parameter?);
            let parameter = (!matches!(parameter, Data::Null)).then_some(parameter);
            left = left.saturating_sub(1);

            // The store writes its value straight behind the header it will have if there is
            // one: success, a value follows, and it is data.
            let at = w.written();
            w.write_bytes(&[ActionResult::Success.as_u8(), 1, 0])?;
            let end = room(capacity, left, ENTRY_MIN);
            let outcome = invoke_into(&mut self.store, self.link, descriptor, parameter, &mut w, end);
            let entry = match outcome {
                Ok(Returned::Value) => continue,
                Ok(Returned::Nothing) => without_value(ActionResult::Success),
                Ok(Returned::TooLong) => VALUE_UNAVAILABLE,
                Err(e) => without_value(e),
            };
            w.truncate(at)?;
            entry.encode(&mut w)?;
        }
        let responses = List::from_raw(descriptors.len(), w.as_slice());
        self.send(&Apdu::ActionResponse(ActionResponse::WithList { invoke_id, responses }), out)
    }

    /// A block of a long ACTION parameter, the first one included.
    fn continue_blocked_action(
        &mut self,
        invoke_id: InvokeId,
        block: &DataBlockSA<'_>,
        out: &mut [u8],
    ) -> Result<usize> {
        let Transfer::ReceivingAction { invoke_id: id, descriptor, len, block: last, link } = self.transfer
        else {
            return self.action_error(invoke_id, ActionResult::NoLongActionInProgress, out);
        };
        self.transfer = Transfer::Idle;
        let link = link.weakest(self.link);
        let block_number = block.block_number;
        if invoke_id != id || block_number != last.saturating_add(1) {
            return self.action_error(invoke_id, ActionResult::DataBlockUnavailable, out);
        }
        let end = len.saturating_add(block.raw_data.len());
        let Some(slot) = self.response.get_mut(len..end) else {
            return self.action_error(invoke_id, ActionResult::LongActionAborted, out);
        };
        slot.copy_from_slice(block.raw_data);

        if !block.last_block {
            self.transfer =
                Transfer::ReceivingAction { invoke_id, descriptor, len: end, block: block_number, link };
            let response = ActionResponse::NextPblock { invoke_id, block_number };
            return self.send(&Apdu::ActionResponse(response), out);
        }

        let limit = self.value_room();
        let mut value = [0u8; N];
        let mut w = SliceWriter::new(&mut value);
        let Ok(parameters) = Data::from_bytes(self.response.get(..end).unwrap_or(&[])) else {
            return self.action_error(invoke_id, ActionResult::TypeUnmatched, out);
        };
        let outcome = invoke_into(&mut self.store, link, descriptor, Some(parameters), &mut w, limit);
        self.answer_method(invoke_id, outcome, w.as_slice(), out)
    }

    /// The longest return value one method can deliver, whole or in blocks.
    fn value_room(&self) -> usize {
        if self.agreed(Outbound::Action.conformance()) {
            N
        } else {
            self.capacity().saturating_sub(REPLY_HEADER_MAX)
        }
    }

    /// Turn a method's outcome into a reply, in blocks when its value is long.
    fn answer_method(
        &mut self,
        invoke_id: InvokeId,
        outcome: core::result::Result<Returned, ActionResult>,
        value: &[u8],
        out: &mut [u8],
    ) -> Result<usize> {
        let response = match outcome {
            Ok(Returned::Value) if value.len().saturating_add(REPLY_HEADER_MAX) > self.capacity() => {
                self.response.get_mut(..value.len()).unwrap_or(&mut []).copy_from_slice(value);
                return self.send_blocked(invoke_id, Outbound::Action, value.len(), out);
            }
            Ok(Returned::Value) => ActionResponseWithOptionalData {
                result: ActionResult::Success,
                return_parameters: Some(
                    Data::from_bytes(value)
                        .map_or(GetDataResult::Error(DataAccessResult::OtherReason), GetDataResult::Data),
                ),
            },
            Ok(Returned::Nothing) => without_value(ActionResult::Success),
            Ok(Returned::TooLong) => VALUE_UNAVAILABLE,
            Err(e) => without_value(e),
        };
        self.send(&Apdu::ActionResponse(ActionResponse::Normal { invoke_id, response }), out)
    }

    pub(super) fn action_error(
        &mut self,
        invoke_id: InvokeId,
        e: ActionResult,
        out: &mut [u8],
    ) -> Result<usize> {
        let response = without_value(e);
        self.send(&Apdu::ActionResponse(ActionResponse::Normal { invoke_id, response }), out)
    }
}

const fn without_value(result: ActionResult) -> ActionResponseWithOptionalData<'static> {
    ActionResponseWithOptionalData { result, return_parameters: None }
}
