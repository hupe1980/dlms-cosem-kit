//! Replies and requests longer than one APDU: the service-level block forms, and general
//! block transfer.

use crate::codec::{Decode, Encode, Error, ErrorKind, Result, SliceWriter, Writer};
use crate::security::CryptoProvider;
use crate::security::keys::Wiped;
use crate::xdlms::{
    ActionResponse, ActionResult, Apdu, ApduTag, AttributeDescriptor, Conformance, DataAccessResult,
    DataBlockG, DataBlockSA, GbtAction, GbtRecvCursor, GbtSendCursor, GeneralBlockTransfer, GetResponse,
    InvokeId, MethodDescriptor, ServiceError, StateError,
};

use super::association::Association;
use super::rights::Link;
use super::{ObjectStore, Server, ServerState, seal, unprotect};

/// What a `get-response-with-datablock` costs around its fragment, worst case: APDU tag,
/// response choice, invoke id, last-block flag, block number, result choice, length.
const BLOCK_HEADER_MAX: usize = 1 + 1 + 1 + 1 + 4 + 1 + 5;

/// What a `general-block-transfer` APDU costs around its block: the tag, the control byte,
/// the two block numbers, and the length.
const GBT_HEADER_MAX: usize = 1 + 1 + 2 + 2 + 3;

/// A transfer in flight. There is one at a time, and its bytes live in the server's
/// `response` buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Transfer {
    /// Nothing in flight.
    Idle,
    /// A response waiting for the client to ask for the rest.
    Sending {
        /// The invoke id every block carries.
        invoke_id: InvokeId,
        /// Which service is being answered, which decides the APDU each block goes in.
        service: Outbound,
        /// How many bytes there are in total.
        len: usize,
        /// How many have gone out.
        sent: usize,
        /// The number of the last block sent. Blocks count from one.
        block: u32,
    },
    /// A SET whose value is arriving block by block.
    ///
    /// `response[..header_end]` keeps what the first block carried and the last one needs:
    /// the selective-access descriptor, or the attribute list. The value follows it.
    ReceivingSet {
        /// The invoke id every block carries.
        invoke_id: InvokeId,
        /// The attribute, or `None` when the header holds a list of them.
        descriptor: Option<AttributeDescriptor>,
        /// Where the value starts.
        header_end: usize,
        /// How many bytes of the value have arrived.
        len: usize,
        /// The number of the last block accepted.
        block: u32,
        /// The weakest protection any block arrived under.
        link: Link,
    },
    /// An ACTION whose parameter is arriving block by block.
    ReceivingAction {
        /// The invoke id every block carries.
        invoke_id: InvokeId,
        /// Which method is being invoked.
        descriptor: MethodDescriptor,
        /// How many bytes of the parameter have arrived.
        len: usize,
        /// The number of the last block accepted.
        block: u32,
        /// The weakest protection any block arrived under.
        link: Link,
    },
    /// A reply going out as general block transfer.
    GbtSending {
        /// Where the reply is in its blocks.
        cursor: GbtSendCursor,
        /// The highest of the client's own blocks received, acknowledged in every block.
        peer_ack: u16,
    },
    /// A request arriving as general block transfer.
    GbtReceiving {
        /// Where the request is in its blocks.
        cursor: GbtRecvCursor,
    },
}

/// Which service a [`Transfer::Sending`] is answering.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Outbound {
    /// `get-response-with-datablock`.
    Get,
    /// `action-response-with-pblock`.
    Action,
    /// A short-name `read-response` whose single result is a `data-block-result`.
    #[cfg(feature = "sn")]
    Read,
}

impl Outbound {
    /// What the client must have agreed to.
    pub(super) const fn conformance(self) -> Conformance {
        match self {
            Self::Action => Conformance::BLOCK_TRANSFER_WITH_ACTION,
            Self::Get => Conformance::BLOCK_TRANSFER_WITH_GET_OR_READ,
            #[cfg(feature = "sn")]
            Self::Read => Conformance::BLOCK_TRANSFER_WITH_GET_OR_READ,
        }
    }
}

impl<S: ObjectStore, P: CryptoProvider, const N: usize> Server<S, P, N> {
    /// The next block of a reply going out as general block transfer, if the window has
    /// room for one.
    ///
    /// [`Server::handle`] returns the first block of a window; call this until it returns
    /// `None` and send each one.
    ///
    /// # Errors
    /// When `out` is too small for a block.
    pub fn poll_block(&mut self, out: &mut [u8]) -> Result<Option<usize>> {
        let Transfer::GbtSending { mut cursor, peer_ack } = self.transfer else {
            return Ok(None);
        };
        let Some((tag, rest)) = out.split_first_mut() else {
            return Err(Error::new(ErrorKind::BufferTooSmall { needed: GBT_HEADER_MAX }, 0));
        };
        let apdu = self.response.get(..cursor.len()).unwrap_or(&[]);
        let Some(n) = cursor.next_block(apdu, peer_ack, rest)? else {
            return Ok(None);
        };
        *tag = ApduTag::GeneralBlockTransfer.as_u8();
        self.transfer = Transfer::GbtSending { cursor, peer_ack };
        Ok(Some(n.saturating_add(1)))
    }

    /// Start delivering the `len` bytes in the response buffer block by block. The caller
    /// has checked that the client agreed to it.
    pub(super) fn send_blocked(
        &mut self,
        invoke_id: InvokeId,
        service: Outbound,
        len: usize,
        out: &mut [u8],
    ) -> Result<usize> {
        self.transfer = Transfer::Sending { invoke_id, service, len, sent: 0, block: 0 };
        self.send_next_block(out)
    }

    /// The client acknowledges a block of a long GET result and asks for the next.
    pub(super) fn handle_get_next(
        &mut self,
        invoke_id: InvokeId,
        acked: u32,
        out: &mut [u8],
    ) -> Result<usize> {
        let Transfer::Sending { invoke_id: id, service: Outbound::Get, block, .. } = self.transfer else {
            return self.get_error(invoke_id, DataAccessResult::NoLongGetInProgress, out);
        };
        // Anything but the block last sent is a client that has lost track.
        if invoke_id != id || acked != block {
            self.transfer = Transfer::Idle;
            return self.get_error(invoke_id, DataAccessResult::DataBlockNumberInvalid, out);
        }
        self.send_next_block(out)
    }

    /// The client acknowledges a block of a long ACTION result and asks for the next.
    pub(super) fn handle_action_next(
        &mut self,
        invoke_id: InvokeId,
        acked: u32,
        out: &mut [u8],
    ) -> Result<usize> {
        let Transfer::Sending { invoke_id: id, service: Outbound::Action, block, .. } = self.transfer else {
            return self.action_error(invoke_id, ActionResult::NoLongActionInProgress, out);
        };
        if invoke_id != id || acked != block {
            self.transfer = Transfer::Idle;
            return self.action_error(invoke_id, ActionResult::DataBlockUnavailable, out);
        }
        self.send_next_block(out)
    }

    /// Emit the next fragment of whatever is being sent block by block.
    pub(super) fn send_next_block(&mut self, out: &mut [u8]) -> Result<usize> {
        let Transfer::Sending { invoke_id, service, len, sent, block } = self.transfer else {
            return self.exception(StateError::ServiceNotAllowed, ServiceError::OperationNotPossible, out);
        };
        let room = self
            .reply_limit
            .saturating_sub(BLOCK_HEADER_MAX)
            .saturating_sub(self.protection_overhead())
            .min(N.saturating_sub(BLOCK_HEADER_MAX));
        if room == 0 {
            // The client's own limit was checked when it associated, so this is `out`.
            return Err(Error::new(ErrorKind::BufferTooSmall { needed: BLOCK_HEADER_MAX }, 0));
        }
        let end = sent.saturating_add(room).min(len);

        // Copied out, because building the reply needs the whole server.
        let mut fragment = [0u8; N];
        let payload = fragment.get_mut(..end.saturating_sub(sent)).unwrap_or(&mut []);
        payload.copy_from_slice(self.response.get(sent..end).unwrap_or(&[]));
        let payload: &[u8] = payload;

        let last_block = end == len;
        let number = block.saturating_add(1);
        let n = match service {
            Outbound::Get => {
                let block = DataBlockG { last_block, block_number: number, result: Ok(payload) };
                self.send(&Apdu::GetResponse(GetResponse::WithDataBlock { invoke_id, block }), out)?
            }
            Outbound::Action => {
                let block = DataBlockSA { last_block, block_number: number, raw_data: payload };
                self.send(&Apdu::ActionResponse(ActionResponse::WithPblock { invoke_id, block }), out)?
            }
            #[cfg(feature = "sn")]
            Outbound::Read => {
                let result = crate::xdlms::ReadResult::Block {
                    last_block,
                    block_number: u16::try_from(number)
                        .map_err(|_| Error::new(ErrorKind::InvalidLength, 0))?,
                    raw_data: payload,
                };
                let mut element = [0u8; N];
                let mut w = SliceWriter::new(&mut element);
                result.encode(&mut w)?;
                let results = crate::xdlms::List::from_raw(1, w.as_slice());
                self.send(&Apdu::ReadResponse(crate::xdlms::ReadResponse { results }), out)?
            }
        };

        self.transfer = if last_block {
            Transfer::Idle
        } else {
            Transfer::Sending { invoke_id, service, len, sent: end, block: number }
        };
        Ok(n)
    }

    /// One `general-block-transfer` APDU from the client: an acknowledgement of blocks this
    /// server is sending, or a block of a request.
    ///
    /// Returns `Ok(0)` for a streamed block the client expects no answer to yet.
    pub(super) fn handle_gbt(&mut self, apdu: &[u8], out: &mut [u8]) -> Result<usize> {
        if self.association.state != ServerState::Associated {
            return self.exception(StateError::ServiceNotAllowed, ServiceError::OperationNotPossible, out);
        }
        let agreed = self.association.negotiated.contains(Conformance::GENERAL_BLOCK_TRANSFER);
        let (true, Ok(Apdu::GeneralBlockTransfer(block))) = (agreed, Apdu::from_bytes(apdu)) else {
            return self.exception(StateError::ServiceUnknown, ServiceError::ServiceNotSupported, out);
        };

        // A client that lost the start of the reply sends the end of its request again. Block
        // one always starts a new request: nothing tells the two apart.
        let again = matches!(self.transfer, Transfer::GbtSending { peer_ack, .. }
            if (2..=peer_ack).contains(&block.block_number));
        if again && block.control.streaming() && !block.control.last_block() {
            return Ok(0);
        }
        if again || block.is_acknowledgement() {
            if let Transfer::GbtSending { mut cursor, peer_ack } = self.transfer {
                if cursor.acknowledge(block.block_number_ack, block.control.window()).is_ok() {
                    self.transfer = Transfer::GbtSending { cursor, peer_ack };
                    return Ok(self.poll_block(out)?.unwrap_or(0));
                }
                // It acknowledged a block never sent, or went backwards.
                self.transfer = Transfer::Idle;
            }
            return self.exception(StateError::ServiceNotAllowed, ServiceError::OperationNotPossible, out);
        }

        // Block one starts a request and abandons whatever was in flight; anything else must
        // continue one.
        let mut cursor = match self.transfer {
            Transfer::GbtReceiving { cursor } if block.block_number != 1 => cursor,
            _ if block.block_number == 1 => GbtRecvCursor::new(self.config.gbt_window),
            _ => {
                self.transfer = Transfer::Idle;
                return self.exception(
                    StateError::ServiceNotAllowed,
                    ServiceError::OperationNotPossible,
                    out,
                );
            }
        };
        let Ok(action) = cursor.push(&mut self.response, &block) else {
            self.transfer = Transfer::Idle;
            return self.exception(StateError::ServiceNotAllowed, ServiceError::PduTooLong, out);
        };
        self.transfer = Transfer::GbtReceiving { cursor };
        match action {
            GbtAction::Await => Ok(0),
            GbtAction::Acknowledge => {
                let ack = GeneralBlockTransfer::ack(cursor.acknowledged(), cursor.window());
                let mut w = SliceWriter::new(out);
                Apdu::GeneralBlockTransfer(ack).encode(&mut w)?;
                Ok(w.written())
            }
            GbtAction::Complete => {
                self.transfer = Transfer::Idle;
                // Protection comes off the whole request once: a block is never decrypted
                // alone, and plaintext sent in blocks is refused like any other.
                let mut buf = Wiped::<N>::new();
                let raw = self.response.get(..cursor.len()).unwrap_or(&[]);
                let association: &Association = &self.association;
                let (plain, control) =
                    match unprotect(&self.protector, association, &mut self.peers, raw, &mut buf) {
                        Ok(v) => v,
                        Err(e) => return self.unprotect_failed(&e, out),
                    };
                self.request_blocks = cursor.acknowledged();
                self.serve(plain, control, out)
            }
        }
    }

    /// Protect the plain reply in `scratch[..plain_len]` once, as a whole, and send its first
    /// block.
    pub(super) fn send_gbt(&mut self, plain_len: usize, counter: u32, out: &mut [u8]) -> Result<usize> {
        let len = seal(
            &self.protector,
            self.config.system_title.unwrap_or_default(),
            self.protector.policy(),
            self.association.negotiated.contains(Conformance::GENERAL_PROTECTION),
            counter,
            self.scratch.get(..plain_len).unwrap_or(&[]),
            &mut self.response,
        )?;
        let fragment = self.reply_limit.saturating_sub(GBT_HEADER_MAX);
        let cursor = GbtSendCursor::new(len, fragment, self.config.gbt_window)?;
        // Until the client says what it can take, the cursor sends one block.
        self.transfer = Transfer::GbtSending { cursor, peer_ack: self.request_blocks };
        self.poll_block(out)?.ok_or_else(|| Error::new(ErrorKind::UnexpectedMessage, 0))
    }
}
