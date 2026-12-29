+++
title = "Hosting a meter"
description = "Implement ObjectStore and let dlms-cosem-kit handle associations, protection, access rights and block transfer."
weight = 70

[extra]
seo_title = "Build a DLMS server or meter simulator"
+++

`Server` is a state machine for firmware and simulators. You implement `ObjectStore` for the values,
and you move the bytes. The [cookbook](../cookbook/#host-a-meter) has a complete example, and
`examples/meter.rs` is a simulator.

## The store

| Method | Must | Default |
|---|---|---|
| `get_attribute` | write the encoded value into `w` | required |
| `set_attribute` | store the value | refused |
| `invoke_method` | act; write a return value and say so | refused |
| `attribute_access`, `method_access` | return the rights | none |
| `audit` | record what happened | nothing |
| `resolve_short_name` | map a short name to an object, with feature `sn` | unknown |

- **Rights come first.** The store is not asked for an object that the client may not use.
- **Rights can demand protection.** With `AttributeAccess::ENCRYPTED_REQUEST` and its relatives, an
  object is reachable only over a link that has it. The same rule holds for every service.
- **`Ok` means that you wrote something.** If you did not, the server answers with an error for that
  object.
- **`audit` also reports refusals.** It runs after the operation. If a record must be on disk first,
  write it inside `invoke_method`.

## One server for each logical device

A meter with several logical devices has one `Server` for each. You choose the server by the
destination address of the link. Build all of them with the same provider, because they share a system
title and so must share a counter:

```rust,ignore
let provider = RustCryptoProvider::os(keys, load_counter());
let management: Server<_, _> = Server::new(config.clone(), store_a, &provider)?;
let billing: Server<_, _> = Server::new(config, store_b, &provider)?;
```

## Connections

A server holds one association. It cannot see that a client has hung up, so **call `reset` when the
connection ends**. A new association request also ends the old one.

Keep the server for the life of the device. It remembers the highest counter of up to eight clients,
and `reset` does not change that. Store `peers()` and give them back with `resume_peer` after a
restart. `forget_peer` makes room, and is needed when a client gets new keys.

## Errors

`handle` answers whatever the client sends, malformed or not, in the protocol. It returns `Err` only
when `out` is too small for the shortest reply.

## Pushing

`PushSender` builds a notification. It belongs to no association, but it sends under the meter's title
and key, so give it the same provider. The [cookbook](../cookbook/#send-a-push) shows it.
When and where to push is up to you.
