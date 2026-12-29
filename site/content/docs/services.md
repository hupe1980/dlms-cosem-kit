+++
title = "Services and block transfer"
description = "GET, SET, ACTION, ACCESS and lists in dlms-cosem-kit, and how long values are cut and joined."
weight = 40

[extra]
seo_title = "GET, SET, ACTION, ACCESS and block transfer"
+++

## Services

| Service | One | Many |
|---|---|---|
| Read | `get`, `get_selected`, `get_into` | `get_list` |
| Write | `set`, `set_selected` | `set_list` |
| Invoke | `action` | `action_list` |
| All three mixed | | `access` |
| Common tasks | `read_register`, `read_profile` | |

These are the calls of the blocking `Client`. `ClientSession` has a matching request method for each.

- In a list, **each item has its own answer**. A refused item does not cost the others.
- A long list is split over several requests. A meter without lists is asked item by item.
- A call that needs something the meter did not agree to returns `NotOffered` and sends nothing.
- `access` needs a meter that offers the ACCESS service. In a ciphered association it also needs
  `general-protection`.

Selective access reads part of an attribute at the meter: `RangeDescriptor` by time,
`EntryDescriptor` by position. A server passes the selection to your store. Refuse a selection that
you do not support; answering with everything would be wrong and nobody would notice.

## Long values

Three mechanisms cut long data. The client and the server choose and combine them. You only see
the whole value.

| | Cuts | Used when |
|---|---|---|
| General block transfer | any APDU | both ends offer it |
| Service blocks | the value of a GET, SET or ACTION | otherwise |
| HDLC segments | an APDU into frames | always on HDLC |

**Limits.** A value may take 64 KiB in the client; change that with `with_response_capacity`. When a
value is longer, `ResponseTooLarge` says whether the association is still usable. In the server, `N`
in `Server<_, _, N>` limits the whole value.

**Protection covers the whole.** An APDU is protected once and then cut. Nothing is decrypted before
all blocks are there, except with service blocks, where each block is an APDU of its own.

**Lost blocks.** General block transfer acknowledges the last block that came in order, and the
sender goes back to it. A peer that makes no progress is given up after a few rounds. How the
window fields are read is derived, not taken from the text of the standard: see
[Support](@/docs/status.md).

## With `ClientSession`

`handle_response` tells you what to do next:

| Answer | Do |
|---|---|
| `Data`, `DataList`, `Ok`, `ActionResult`, … | done |
| `Block { last, number, data }` | give it to a `BlockCollector`; unless it is the last, send `get_next_block_request(number)` |
| `BlockAccepted` | send `next_block_request` of the `BlockSender` |
| `Pending` | receive again |
| `Acknowledge(ack)` | send `ack.as_bytes()`, then receive again |
| `Stale` | a late answer to an earlier request: receive again |
| `Notification` | the meter sent a push in between: use it, then receive again |
| `Exception` | the meter refused the message itself |

Use the same buffer for all calls of one transfer, because general block transfer joins its blocks in
it. A block alone is not a value: it can end in the middle of one.

## With `Server`

`handle` returns the reply, or zero when there is nothing to send. Then call `poll_block` until it
returns `None`: that sends the rest of a window.

## Not supported

- A list of actions whose parameters need blocks
- Writing by short name in blocks
- The compact array of a profile when a column is itself a structure
