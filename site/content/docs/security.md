+++
title = "Security"
description = "Keys, invocation counters and replay protection in dlms-cosem-kit: what the crate does, and what your application must do."
weight = 30

[extra]
seo_title = "DLMS security: keys, invocation counters, HLS-GMAC"
+++

## What you must do

1. **Store the invocation counter.** Each message uses the next number, together with your system
   title and your key. If a number is used twice under one key, others can forge messages. The
   crate cannot notice this after a restart.
2. **Share one provider** between everything that sends under the same title and key: the servers
   of a meter's logical devices, and its push sender.
3. **Store what the server and the listener know about their peers**, or old messages can be
   sent to them again after a restart.
4. **Protect the link** when an association is not ciphered. A password travels in the clear.

```rust,ignore
// Start with the last counter that was used.
let provider = RustCryptoProvider::os(keys, load_counter());
let mut server: Server<_, _> = Server::new(config, store, &provider)?;
for (client, highest) in load_peers() {
    server.resume_peer(client, highest)?;
}

// Later, and before power goes away:
store_counter(provider.last_counter());
store_peers(server.peers());
```

If a write for each message is too much, store `last + 1000`, use the numbers up to it, and store
again. A crash then costs a thousand unused numbers.

A listener keeps the counter of its meter in `SingleMeterKeys::replay`. Store `highest()` and
restore it with `ReplayWindow::resumed`.

## Authentication

| Mechanism | |
|---|---|
| 0, none | supported |
| 1, password (LLS) | supported |
| 5, HLS with GMAC | supported |
| 2, manufacturer's own | not supported |
| 3 MD5, 4 SHA-1, 6 SHA-256, 7 ECDSA | refused by name |

With GMAC both sides prove that they hold the key. The association is open only after both proofs.

Use GMAC together with encryption. A policy with authentication only is weaker: its tags have the
same form as an answer to a challenge, so a peer can use one as the other.

## Protection

| Suite | Cipher | Not implemented |
|---|---|---|
| 0 | AES-GCM-128 | |
| 1 | AES-GCM-128 | signatures and key agreement on P-256 |
| 2 | AES-GCM-256 | signatures and key agreement on P-384 |

You state a policy, and nothing below it is accepted: no plain message, no other suite, no other key
set. What a message says about itself never lowers the policy.

- **Global keys** protect everything by default.
- **A dedicated key** is one that the client makes for a single association. Ask for it with
  `with_dedicated(true)`. The server follows.
- **The broadcast key** is for pushes to or from many meters. An association refuses it, because
  every member of the fleet holds it.
- **`general-ciphering`** and **`general-signing`** are refused as `Unsupported`.

A configuration that cannot work, such as HLS without a system title, is an error when you build the
client or the server.

## Keys

`CryptoProvider` holds the keys and the counter. `RustCryptoProvider` keeps them in memory and clears
them on drop. For a secure element or an HSM, implement the trait: the engines ask for operations,
not for keys. The one exception is the authentication key, which DLMS mixes into the data of each
tag, so its bytes must be readable.

## When a counter is wrong

A server that sees an old counter answers with the number it expects. The client reports it:

```rust,ignore
match Client::connect(link, config, &provider) {
    Err(ClientError::Exception(e)) if e.expected_invocation_counter.is_some() => {
        // Nobody vouches for this number. Moving forward is safe; moving back is an error.
        provider.advance_counter_to(e.expected_invocation_counter.unwrap())?;
        // Then connect again.
    }
    other => { /* … */ }
}
```

The crate never moves the counter by itself. An attacker can send a false number that is too high.
That does not break the key, but it uses up numbers, so decide how far you follow.

You can also [ask the meter first](../cookbook/#find-out-which-counter-the-meter-expects).

## Threats

| Attack | Defence |
|---|---|
| Changed or forged message | The tag is checked before anything is parsed |
| Recorded message sent again | Each counter of each peer is accepted once, also after a reconnect |
| Forged message with a high counter, to lock out the peer | A counter is stored only after its tag was right |
| Weaker protection than agreed | The policy is compared with what was found |
| Own messages sent back | A peer with this end's title, or an echoed challenge, is refused |
| Access without rights | Rights are checked before the store is asked, with the protection they demand |
| Answer to another question | Service, invoke id and block number must match the request |
| Small message that costs much work | Element count, depth and block numbers are limited |
| Crash by a malformed message | No panic code in the library; decoders are fuzzed |

**Not defended**: keys handed out to the wrong people, somebody who can cut the link, and the
link below the wrapper. A server remembers eight clients. When the table is full, it refuses a new
one until you call `forget_peer`.

**Several logical devices**: each `Server` remembers counters on its own. If two devices of a meter
accept the same client under the same key, a message recorded for one could be sent to the other
while that client is connected there. Give the devices different keys if that matters.

To report a problem, see
[SECURITY.md](https://github.com/hupe1980/dlms-cosem-kit/blob/main/SECURITY.md).
