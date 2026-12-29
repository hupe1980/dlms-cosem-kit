//! GET and SET.

use crate::axdr::Data;
use crate::codec::{Decode, Encode, Result, SliceWriter, Writer};
use crate::security::CryptoProvider;
use crate::xdlms::{
    Apdu, AttributeDescriptor, AttributeDescriptorWithSelection, Conformance, DataAccessResult, DataBlockSA,
    GetDataResult, GetRequest, GetResponse, InvokeId, List, SelectiveAccess, ServiceError, SetRequest,
    SetResponse, StateError,
};

use super::rights::{audit_write, read_one, write_one};
use super::transfer::Outbound;
use super::{LIST_HEADER_MAX, ObjectStore, REPLY_HEADER_MAX, Server, Transfer, room};

impl<S: ObjectStore, P: CryptoProvider, const N: usize> Server<S, P, N> {
    pub(super) fn handle_get(&mut self, req: GetRequest<'_>, out: &mut [u8]) -> Result<usize> {
        if !self.agreed(Conformance::GET) {
            return self.exception(StateError::ServiceUnknown, ServiceError::ServiceNotSupported, out);
        }
        let (invoke_id, descriptor, access) = match req {
            GetRequest::Normal { invoke_id, descriptor, access } => (invoke_id, descriptor, access),
            GetRequest::Next { invoke_id, block_number } => {
                return self.handle_get_next(invoke_id, block_number, out);
            }
            GetRequest::WithList { invoke_id, list } => {
                return self.handle_get_with_list(invoke_id, &list, out);
            }
        };
        self.transfer = Transfer::Idle;

        let mut value = [0u8; N];
        let mut w = SliceWriter::new(&mut value);
        if let Err(e) = read_one(&mut self.store, self.link, descriptor, access, &mut w, N) {
            return self.get_error(invoke_id, e, out);
        }
        let n = w.written();
        let value = value.get(..n).unwrap_or(&[]);
        if n.saturating_add(REPLY_HEADER_MAX) <= self.capacity() {
            let result = Data::from_bytes(value)
                .map_or(GetDataResult::Error(DataAccessResult::OtherReason), GetDataResult::Data);
            return self.send(&Apdu::GetResponse(GetResponse::Normal { invoke_id, result }), out);
        }
        if !self.agreed(Outbound::Get.conformance()) {
            return self.get_error(invoke_id, DataAccessResult::DataBlockUnavailable, out);
        }
        self.response.get_mut(..n).unwrap_or(&mut []).copy_from_slice(value);
        self.send_blocked(invoke_id, Outbound::Get, n, out)
    }

    /// Read several attributes, one result each.
    fn handle_get_with_list(
        &mut self,
        invoke_id: InvokeId,
        list: &List<'_, AttributeDescriptorWithSelection<'_>>,
        out: &mut [u8],
    ) -> Result<usize> {
        if !self.agreed(Conformance::MULTIPLE_REFERENCES) {
            return self.exception(StateError::ServiceUnknown, ServiceError::ServiceNotSupported, out);
        }
        self.transfer = Transfer::Idle;
        // The body is the count and the results, in one APDU or cut into blocks.
        let whole = self.capacity().saturating_sub(REPLY_HEADER_MAX);
        let blocked = self.agreed(Outbound::Get.conformance());
        let capacity = if blocked { N } else { whole }.saturating_sub(LIST_HEADER_MAX);
        let mut left = list.len();
        if left.saturating_mul(2) > capacity {
            return self.exception(StateError::ServiceNotAllowed, ServiceError::PduTooLong, out);
        }

        let mut results = [0u8; N];
        let mut w = SliceWriter::new(&mut results);
        for item in list.iter() {
            let item = item?;
            left = left.saturating_sub(1);
            let at = w.written();
            w.write_u8(0)?;
            let end = room(capacity, left, 2);
            if let Err(e) = read_one(&mut self.store, self.link, item.descriptor, item.access, &mut w, end) {
                w.truncate(at)?;
                w.write_bytes(&[1, e.as_u8()])?;
            }
        }
        let results = List::from_raw(list.len(), w.as_slice());
        let len = results.encoded_len();
        if len <= whole {
            return self.send(&Apdu::GetResponse(GetResponse::WithList { invoke_id, results }), out);
        }
        results.encode(&mut SliceWriter::new(&mut self.response))?;
        self.send_blocked(invoke_id, Outbound::Get, len, out)
    }

    pub(super) fn get_error(
        &mut self,
        invoke_id: InvokeId,
        e: DataAccessResult,
        out: &mut [u8],
    ) -> Result<usize> {
        let response = GetResponse::Normal { invoke_id, result: GetDataResult::Error(e) };
        self.send(&Apdu::GetResponse(response), out)
    }

    pub(super) fn handle_set(&mut self, req: SetRequest<'_>, out: &mut [u8]) -> Result<usize> {
        if !self.agreed(Conformance::SET) {
            return self.exception(StateError::ServiceUnknown, ServiceError::ServiceNotSupported, out);
        }
        match req {
            SetRequest::Normal { invoke_id, descriptor, access, value } => {
                self.transfer = Transfer::Idle;
                let result = write_one(&mut self.store, self.link, descriptor, access, value);
                self.set_result(invoke_id, result, out)
            }
            SetRequest::WithFirstDataBlock { invoke_id, descriptor, access, block } => {
                self.begin_blocked_set(invoke_id, descriptor, access, &block, out)
            }
            SetRequest::WithDataBlock { invoke_id, block } => {
                self.continue_blocked_set(invoke_id, &block, out)
            }
            SetRequest::WithList { invoke_id, descriptors, values } => {
                self.handle_set_with_list(invoke_id, &descriptors, &values, out)
            }
            SetRequest::WithListAndFirstDataBlock { invoke_id, descriptors, block } => {
                self.begin_blocked_list_set(invoke_id, &descriptors, &block, out)
            }
        }
    }

    /// Whether a reply with one result byte per item fits. Checked before anything is written.
    fn results_fit(&self, count: usize) -> bool {
        count.saturating_add(REPLY_HEADER_MAX + LIST_HEADER_MAX) <= self.capacity()
    }

    /// Write several attributes, one result each.
    fn handle_set_with_list(
        &mut self,
        invoke_id: InvokeId,
        descriptors: &List<'_, AttributeDescriptorWithSelection<'_>>,
        values: &List<'_, Data<'_>>,
        out: &mut [u8],
    ) -> Result<usize> {
        if !self.agreed(Conformance::MULTIPLE_REFERENCES) {
            return self.exception(StateError::ServiceUnknown, ServiceError::ServiceNotSupported, out);
        }
        // Pairing what is there and guessing the rest would write one attribute's value into
        // another.
        if descriptors.len() != values.len() {
            return self.exception(StateError::ServiceNotAllowed, ServiceError::OperationNotPossible, out);
        }
        if !self.results_fit(descriptors.len()) {
            return self.exception(StateError::ServiceNotAllowed, ServiceError::PduTooLong, out);
        }
        self.transfer = Transfer::Idle;

        let mut results = [0u8; N];
        let mut w = SliceWriter::new(&mut results);
        for (item, value) in descriptors.iter().zip(values.iter()) {
            let item = item?;
            let result = write_one(&mut self.store, self.link, item.descriptor, item.access, value?);
            w.write_u8(result.as_u8())?;
        }
        let results = List::from_raw(descriptors.len(), w.as_slice());
        self.send(&Apdu::SetResponse(SetResponse::WithList { invoke_id, results }), out)
    }

    /// The first block of a value too large for one APDU.
    fn begin_blocked_set(
        &mut self,
        invoke_id: InvokeId,
        descriptor: AttributeDescriptor,
        access: Option<SelectiveAccess<'_>>,
        block: &DataBlockSA<'_>,
        out: &mut [u8],
    ) -> Result<usize> {
        self.transfer = Transfer::Idle;
        if !self.agreed(Conformance::BLOCK_TRANSFER_WITH_SET_OR_WRITE) {
            return self.set_result(invoke_id, DataAccessResult::DataBlockUnavailable, out);
        }
        // Checked now and again with the last block: a client without the right must not make
        // the server hold a buffer for it.
        if !self.link.may_write(&self.store, &descriptor) {
            let result = DataAccessResult::ReadWriteDenied;
            audit_write(&mut self.store, &descriptor, result);
            return self.set_last_block(invoke_id, result, block.block_number, out);
        }
        let mut w = SliceWriter::new(&mut self.response);
        if access.is_some_and(|sa| sa.encode(&mut w).is_err()) {
            return self.set_result(invoke_id, DataAccessResult::LongSetAborted, out);
        }
        let header_end = w.written();
        let link = self.link;
        self.transfer = Transfer::ReceivingSet {
            invoke_id,
            descriptor: Some(descriptor),
            header_end,
            len: 0,
            block: 0,
            link,
        };
        self.continue_blocked_set(invoke_id, block, out)
    }

    /// The first block of a batched write. The blocks carry the encoded value list.
    fn begin_blocked_list_set(
        &mut self,
        invoke_id: InvokeId,
        descriptors: &List<'_, AttributeDescriptorWithSelection<'_>>,
        block: &DataBlockSA<'_>,
        out: &mut [u8],
    ) -> Result<usize> {
        self.transfer = Transfer::Idle;
        if !self.agreed(Conformance::MULTIPLE_REFERENCES.union(Conformance::BLOCK_TRANSFER_WITH_SET_OR_WRITE))
        {
            return self.set_result(invoke_id, DataAccessResult::DataBlockUnavailable, out);
        }
        let mut w = SliceWriter::new(&mut self.response);
        if descriptors.encode(&mut w).is_err() {
            return self.set_result(invoke_id, DataAccessResult::LongSetAborted, out);
        }
        let header_end = w.written();
        let link = self.link;
        self.transfer =
            Transfer::ReceivingSet { invoke_id, descriptor: None, header_end, len: 0, block: 0, link };
        self.continue_blocked_set(invoke_id, block, out)
    }

    /// A block of a long SET, the first one included.
    fn continue_blocked_set(
        &mut self,
        invoke_id: InvokeId,
        block: &DataBlockSA<'_>,
        out: &mut [u8],
    ) -> Result<usize> {
        let Transfer::ReceivingSet { invoke_id: id, descriptor, header_end, len, block: last, link } =
            self.transfer
        else {
            return self.set_result(invoke_id, DataAccessResult::NoLongSetInProgress, out);
        };
        self.transfer = Transfer::Idle;
        let link = link.weakest(self.link);
        if invoke_id != id || block.block_number != last.saturating_add(1) {
            return self.set_result(invoke_id, DataAccessResult::DataBlockNumberInvalid, out);
        }
        let at = header_end.saturating_add(len);
        let end = at.saturating_add(block.raw_data.len());
        let Some(slot) = self.response.get_mut(at..end) else {
            return self.set_result(invoke_id, DataAccessResult::LongSetAborted, out);
        };
        slot.copy_from_slice(block.raw_data);

        let block_number = block.block_number;
        if !block.last_block {
            let len = end.saturating_sub(header_end);
            self.transfer =
                Transfer::ReceivingSet { invoke_id, descriptor, header_end, len, block: block_number, link };
            return self.send(&Apdu::SetResponse(SetResponse::DataBlock { invoke_id, block_number }), out);
        }

        // Only the concatenation decodes: a block may end anywhere.
        let header = self.response.get(..header_end).unwrap_or(&[]);
        let value = self.response.get(header_end..end).unwrap_or(&[]);
        if let Some(descriptor) = descriptor {
            let access =
                if header.is_empty() { Ok(None) } else { SelectiveAccess::from_bytes(header).map(Some) };
            let result = match (access, Data::from_bytes(value)) {
                (Ok(access), Ok(value)) => write_one(&mut self.store, link, descriptor, access, value),
                _ => DataAccessResult::TypeUnmatched,
            };
            return self.set_last_block(invoke_id, result, block_number, out);
        }

        let descriptors = List::<AttributeDescriptorWithSelection<'_>>::from_bytes(header)?;
        let values = List::<Data<'_>>::from_bytes(value).ok().filter(|v| v.len() == descriptors.len());
        let Some(values) = values.filter(|v| self.results_fit(v.len())) else {
            return self.set_result(invoke_id, DataAccessResult::TypeUnmatched, out);
        };
        let mut results = [0u8; N];
        let mut w = SliceWriter::new(&mut results);
        for (item, value) in descriptors.iter().zip(values.iter()) {
            let item = item?;
            let result = write_one(&mut self.store, link, item.descriptor, item.access, value?);
            w.write_u8(result.as_u8())?;
        }
        let results = List::from_raw(values.len(), w.as_slice());
        self.send(
            &Apdu::SetResponse(SetResponse::LastDataBlockWithList { invoke_id, results, block_number }),
            out,
        )
    }

    fn set_result(&mut self, invoke_id: InvokeId, result: DataAccessResult, out: &mut [u8]) -> Result<usize> {
        self.send(&Apdu::SetResponse(SetResponse::Normal { invoke_id, result }), out)
    }

    fn set_last_block(
        &mut self,
        invoke_id: InvokeId,
        result: DataAccessResult,
        block_number: u32,
        out: &mut [u8],
    ) -> Result<usize> {
        self.send(&Apdu::SetResponse(SetResponse::LastDataBlock { invoke_id, result, block_number }), out)
    }
}
