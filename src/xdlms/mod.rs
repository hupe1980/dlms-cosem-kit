//! The DLMS application layer: every APDU, and the services they carry.
//!
//! [`Apdu`] is one enum over every tag the layer defines. Decoding never fails merely
//! because a message is protected: a ciphered service decodes with its security header
//! intact, so a translator, a fuzzer or a router can handle it without a key, and
//! [`crate::security`] turns one back into a plain APDU.
//!
//! * Every service is checked against the negotiated conformance before it is encoded.
//! * The `with-list` forms answer with one result per item.
//! * Service block transfer cuts a *value* into APDUs. [`GbtSender`] and [`GbtReceiver`] cut an
//!   *APDU* into blocks. HDLC, in `transport::hdlc`, cuts an APDU into frames.

mod access;
mod apdu;
mod conformance;
mod descriptor;
mod error;
mod gbt;
mod initiate;
mod notify;
mod protection;
mod result;
mod service;
#[cfg(feature = "sn")]
mod sn;
mod tag;

pub use access::{
    AccessRequest, AccessRequestSpecification, AccessResponse, AccessResponseSpecification, MAX_ACCESS_ITEMS,
};
pub use apdu::Apdu;
pub use conformance::Conformance;
pub use descriptor::{
    AttributeDescriptor, AttributeDescriptorWithSelection, InvokeId, LongInvokeId, MethodDescriptor,
    SelectiveAccess,
};
pub use error::{ConfirmedServiceError, ExceptionResponse, ServiceError, StateError};
pub use gbt::{
    BlockControl, GBT_MAX_STALLED_ROUNDS, GBT_WINDOW_MAX, GbtAction, GbtReceiver, GbtRecvCursor,
    GbtSendCursor, GbtSender, GeneralBlockTransfer,
};
pub use initiate::{DLMS_VERSION, InitiateRequest, InitiateResponse, VAA_NAME_LN};
pub use notify::{DataNotification, EventNotification, OptionalDateTime};
pub use protection::{
    CipheredService, GeneralCiphering, GeneralGloCiphering, GeneralSigning, KeyInfo, SecurityControl,
};
pub use result::{ActionResult, DataAccessResult, DataBlockG, DataBlockSA, GetDataResult, List};
pub use service::{
    ActionRequest, ActionResponse, ActionResponseWithOptionalData, GetRequest, GetResponse, SetRequest,
    SetResponse,
};
#[cfg(feature = "sn")]
pub use sn::{
    CURRENT_ASSOCIATION_SN, InformationReportRequest, ObjectName, ReadRequest, ReadResponse, ReadResult,
    VariableAccess, WriteRequest, WriteResponse, WriteResult,
};
pub use tag::{ApduTag, Protection};
