//! ACCESS: reads, writes and invocations in one exchange.

use crate::axdr::Data;
use crate::codec::{Encode, Result, SliceWriter, Writer};
use crate::security::CryptoProvider;
use crate::xdlms::{
    AccessRequest, AccessRequestSpecification, AccessResponse, AccessResponseSpecification, ActionResult,
    Apdu, Conformance, DataAccessResult, List, MAX_ACCESS_ITEMS, OptionalDateTime, ServiceError, StateError,
};

use super::rights::{Returned, invoke_into, read_one, write_one};
use super::{ObjectStore, Server, Transfer, room};

/// What an `access-response` costs around its two lists: the tag, the long invoke id, the
/// empty date-time, the absent specification, and two counts of at most 64.
const HEADER: usize = 1 + 4 + 1 + 1 + 1 + 1;

impl<S: ObjectStore, P: CryptoProvider, const N: usize> Server<S, P, N> {
    /// Run the operations in order.
    ///
    /// Both lists of the response run one entry per operation, `null-data` where there is no
    /// value. When the client asked to break on the first error, the operations after it do
    /// not run and answer `other-reason` (derived: the clause was not available). An
    /// unconfirmed request is carried out and gets no answer, refusals included.
    pub(super) fn handle_access(&mut self, req: &AccessRequest<'_>, out: &mut [u8]) -> Result<usize> {
        let confirmed = req.long_invoke_id.is_confirmed();
        let count = req.specification.len();
        let results_len = count.saturating_mul(2);
        let capacity = self.capacity().saturating_sub(HEADER).saturating_sub(results_len);
        let refusal = if !self.agreed(Conformance::ACCESS) {
            Some((StateError::ServiceUnknown, ServiceError::ServiceNotSupported))
        } else if count != req.data.len() {
            Some((StateError::ServiceNotAllowed, ServiceError::OperationNotPossible))
        } else if count > MAX_ACCESS_ITEMS || count > capacity {
            Some((StateError::ServiceNotAllowed, ServiceError::PduTooLong))
        } else {
            None
        };
        if let Some((state, service)) = refusal {
            return if confirmed { self.exception(state, service, out) } else { Ok(0) };
        }
        self.transfer = Transfer::Idle;

        let mut data = [0u8; N];
        let mut dw = SliceWriter::new(&mut data);
        let mut results = [0u8; MAX_ACCESS_ITEMS * 2];
        let mut rw = SliceWriter::new(&mut results);
        let mut left = count;
        let mut stopped = false;
        for (spec, value) in req.specification.iter().zip(req.data.iter()) {
            left = left.saturating_sub(1);
            let at = dw.written();
            let end = room(capacity, left, 1);
            let outcome =
                if stopped { not_run(&spec?) } else { self.access_one(spec?, value?, &mut dw, end) };
            if dw.written() == at {
                Data::Null.encode(&mut dw)?;
            }
            outcome.encode(&mut rw)?;
            stopped = stopped || (req.long_invoke_id.breaks_on_error() && !succeeded(outcome));
        }
        if !confirmed {
            return Ok(0);
        }
        let response = AccessResponse {
            long_invoke_id: req.long_invoke_id,
            // This end's time, and this crate has no clock.
            date_time: OptionalDateTime(None),
            request_specification: None,
            data: List::from_raw(count, dw.as_slice()),
            response_specification: List::from_raw(count, rw.as_slice()),
        };
        self.send(&Apdu::AccessResponse(response), out)
    }

    /// One operation. Leaves its value in `w`, or nothing.
    fn access_one(
        &mut self,
        spec: AccessRequestSpecification<'_>,
        value: Data<'_>,
        w: &mut SliceWriter<'_>,
        end: usize,
    ) -> AccessResponseSpecification {
        let (store, link) = (&mut self.store, self.link);
        let get = |r: super::StoreResult<()>| r.err().unwrap_or(DataAccessResult::Success);
        match spec {
            AccessRequestSpecification::Get(d) => {
                AccessResponseSpecification::Get(get(read_one(store, link, d, None, w, end)))
            }
            AccessRequestSpecification::GetWithSelection { descriptor, access } => {
                AccessResponseSpecification::Get(get(read_one(store, link, descriptor, Some(access), w, end)))
            }
            AccessRequestSpecification::Set(d) => {
                AccessResponseSpecification::Set(write_one(store, link, d, None, value))
            }
            AccessRequestSpecification::SetWithSelection { descriptor, access } => {
                AccessResponseSpecification::Set(write_one(store, link, descriptor, Some(access), value))
            }
            AccessRequestSpecification::Action(d) => {
                let parameters = (!matches!(value, Data::Null)).then_some(value);
                AccessResponseSpecification::Action(match invoke_into(store, link, d, parameters, w, end) {
                    Ok(Returned::Value | Returned::Nothing) => ActionResult::Success,
                    // The method ran; its value does not fit.
                    Ok(Returned::TooLong) => ActionResult::DataBlockUnavailable,
                    Err(e) => e,
                })
            }
        }
    }
}

/// The answer to an operation that was not started.
const fn not_run(spec: &AccessRequestSpecification<'_>) -> AccessResponseSpecification {
    match spec {
        AccessRequestSpecification::Get(_) | AccessRequestSpecification::GetWithSelection { .. } => {
            AccessResponseSpecification::Get(DataAccessResult::OtherReason)
        }
        AccessRequestSpecification::Set(_) | AccessRequestSpecification::SetWithSelection { .. } => {
            AccessResponseSpecification::Set(DataAccessResult::OtherReason)
        }
        AccessRequestSpecification::Action(_) => {
            AccessResponseSpecification::Action(ActionResult::OtherReason)
        }
    }
}

const fn succeeded(outcome: AccessResponseSpecification) -> bool {
    match outcome {
        AccessResponseSpecification::Get(r) | AccessResponseSpecification::Set(r) => r.is_success(),
        AccessResponseSpecification::Action(r) => r.is_success(),
    }
}
