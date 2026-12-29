# Changelog

Notable changes, newest first. The format follows [Keep a Changelog], and versions follow
[Semantic Versioning] — with the pre-1.0 rule that **the minor version is the breaking
one**.

[Keep a Changelog]: https://keepachangelog.com/en/1.1.0/
[Semantic Versioning]: https://semver.org/spec/v2.0.0.html

## [0.5.0] — 2026-12-29

A full audit against the standard, other implementations and captures from real meters. Many
fixes change behaviour, and the security configuration and the client calls are new.

### Fixed: security

- **Several servers of one meter used the same invocation counters under one key.** Each `Server`
  and `PushSender` counted for itself. The counter now lives in the provider, and they share it.
- A client that connected under another title made the server forget the counters of the one
  before, so recorded messages were accepted again. The server now remembers eight clients.
- An access right that demands protection was checked for some services only, and list and ACCESS
  requests passed it. One check now covers every service.
- A client under the server's own title, or a server that echoes the client's challenge, is refused.
- A dedicated key was taken from the configuration and used again for each association. The client
  now makes a new one each time.
- An operation could run although the reply could not be protected or sent. That is now checked first.
- `general-ciphering` was opened with a guessed construction. It is refused.
- Buffers that held a decrypted request or a new dedicated key are cleared when they are dropped.
- A small compact array, or a very long P1 line, could cost seconds of work.

### Fixed: interoperability

- **Pushes of Landis+Gyr, Iskraemeco and Kaifa meters were not read**: messages cut over HDLC UI
  frames, blocks that start at the first frame only, and a time with a type tag.
- HDLC: windows larger than one, lost and repeated frames, a busy peer, and segmented replies.
- LLS: a meter that accepts a password without naming the mechanism in its answer.
- ACCESS: the bits of the long invoke id, and the form of a selected read or write.
- General block transfer: a lost block, a repeated request and the acknowledgement of a request.
- A late reply was taken as the answer to the next request.
- Units 20 and 50 (kg and kg/s) and several class numbers.
- P1: gas readings of DSMR 2 and 3.
- Profiles: rows without a time, differences that are narrower than the column, compact arrays.

### Added

- `Client::read_register`, `read_profile`, `set_list`, `action_list`, `access`, `on_notification`.
- `read_invocation_counter`: ask a meter through the public client.
- `PushLink`: whole pushes from the raw bytes of an HDLC, M-Bus or wrapper link.
- `Notification::items` and `items_as`: the values of a push with their names.
- `NotificationListener::open_unverified`, for owners without the authentication key.
- `transport::mbus`, `Server::peers`, `resume_peer`, `forget_peer`.

### Changed (breaking)

| Before | Now |
|---|---|
| `RustCryptoProvider::new(keys)` | `::new(keys, (), last_counter)` |
| `RustCryptoProvider::with_rng(keys, rng)` | `::new(keys, rng, last_counter)` |
| `RustCryptoProvider::os(keys)` | `::os(keys, last_counter)` |
| `ClientConfig`, `ServerConfig`: `mechanism`, `password` | `authentication: Authentication::{None, low(b"…")?, HighGmac}` |
| `ClientConfig`: `client_sap`, `challenge_len`, `invocation_counter` | removed; the counter is in the provider |
| `set_invocation_counter(n)` | `provider.advance_counter_to(n + 1)?` |
| `Server::invocation_counter()` | `provider.last_counter()` |
| `Server::replay_owner`, `peer_invocation_counter`, `resume_replay_window` | `peers()`, `resume_peer` |
| `Server::new`, `ClientSession::new`, `PushSender::new` | return `Result`; a configuration that cannot work is an error |
| `PushSender::new(provider, title, policy, counter)` | `PushSender::new(provider, title, policy)?` |
| `KeyRing::set_dedicated` | removed; `SecurityPolicy::with_dedicated(true)` is enough |
| `ServerState::Closed` | `ServerState::Idle` |
| `NotificationListener::handle(frame, …)` | `PushLink::next_apdu`, then `open(apdu, sender, buf)` |
| `Client::read_scaled` | `Client::read_register` |
| `ProfileBuffer::new(&value)?.for_each_cell(columns, …)` | `ProfileBuffer::new(&value, columns, period)?`, then `rows()` or `for_each_row` |
| `hdlc::Address::client`, `server` | return `Result` |
| `hdlc::Segmenter` | `Connection::send` and `next_frame` |
| `p1::Line::as_scaled`, `as_timestamp`, `as_str`, `as_u64` | `scaled(n)`, `timestamp(n)`, `value(n)`, `integer(n)`; `n` counts from 0 |
| `TelegramReader::next_telegram`, `Framer::next_frame` | return `Found`, not a `Result` |
| `HdlcTransport::connect(stream, …)` | `connect(addr, client, server)`, or `over(stream, …)` and `open()` |
| `HdlcTransport::connect_with`, `stream_mut` | `with_parameters`, `into_inner` |
| `WrapperTransport::over`, `set_timeout` | no longer return a `Result` |
| `Response` | new `Stale` and `Notification`: receive again |
| `Response::ActionResult::value` | `Option<Result<Data, DataAccessResult>>` |
| `ClientError` | new `NotOffered`, `RequestTooLarge`, `NoReturnValue` |
| `Client::session_mut`, `ClientSession::peer_invocation_counter`, `Server::is_streaming` | removed |
| `AttributeAccess::can_read`, `can_write`, `MethodAccess::can_invoke` | `contains(AttributeAccess::READ)` and so on |
| `ApplicationContext::with_ciphering`, `CompactArray::from_parts`, `description_bytes`, `SecuritySuite::NONCE_LEN`, `hdlc::Control::is_supervisory` | removed |
| Feature `heapless` | removed; implement `Writer` for your type |

Your own `CryptoProvider` needs `next_counter`, `last_counter` and `advance_counter_to`.
`InvocationCounter` does the work.

## [0.4.0] — 2026-11-30

### Added

- `DateTime::from_unix_seconds`: a UTC clock (deviation 0, hundredths 0, status 0, weekday
  set) for years 0–65 534, `None` outside. `DateTime::MIN_UNIX_SECONDS` / `MAX_UNIX_SECONDS`.
- `WrapperTransport::with_max_apdu` and `set_deadline`. The deadline bounds every read and
  write of an exchange, which a per-call timeout cannot.
- `StreamReassembler::with_peer` and `header`: the ports and length are checked on the
  eight header bytes, before the body is awaited.
- `Client::disconnect` closes the link without a release.
- `acse::ReleaseResponseReason`, `ClientError::ReleaseRefused`, `ClientError::NotAssociated`,
  `server::AuditEvent::Abandoned`.

### Changed (breaking)

- `Client::release` succeeds only on a release response whose reason is absent or normal.
  A refusal is `ReleaseRefused`, and a meter that hangs up first is an I/O error. After an
  interrupted transfer, every call returns `NotAssociated` without sending. **Migration:**
  call `disconnect` where the old lenient release was intended.
- `WrapperTransport` refuses replies from ports other than the configured pair, and
  replies longer than the receive buffer, on the header. It reads the header, then
  exactly the body, so no byte of a refused reply is buffered.
- `DateTime::from_civil` returns `Option` and refuses impossible dates and times, the
  wildcard year and an offset of `i16::MIN`. Hundredths are 0, not "not specified".
  **Migration:** add `?`, `.ok_or(…)` or `.expect(…)`.
- `StreamReassembler::new(0)` admits only empty APDUs; it no longer means unbounded. The
  type no longer implements `Default`.
- `Rlre::reason` is `Option<ReleaseResponseReason>`. `Response::Released` carries it as
  `Released { reason }`.
- `Server::reset` records `AuditEvent::Abandoned` when it ends an association, and
  nothing otherwise. It used to record `Released`.

### Fixed

- `WrapperTransport::close` treats `NotConnected` (macOS, after the meter hung up first)
  as closed.
- The server answered a release with the request's reason, so `urgent` came back as
  `not-finished`. It now answers `normal`.
- A P1 timestamp naming an impossible date, such as month 13, is refused.
- The documentation site no longer shows doc-test setup lines.

## [0.3.0] — 2026-11-26

- Added `Client::get_into` for ordinary and selected GETs that borrow caller storage.
- **Breaking:** `with_response_capacity` limits the encoded result across ordinary GET,
  GET lists, ACTION returns and both block mechanisms. In 0.2.0 it sized the decryption
  and GBT workspace, leaving service-block accumulation uncapped.
  `ClientError::ResponseTooLarge` reports the effective limit and whether to reconnect.
- **Breaking:** `ProfileBuffer::for_each_cell` rejects a row wider than its capture list
  before its first callback. Valid shortened rows still inherit trailing values.
- The meter example accepts a loopback port. Pass `0` for an available port.

## [0.2.0] — 2026-11-22

### Added

- **General block transfer, chosen by both engines.** When the association negotiates
  `general-block-transfer` (now in both default conformance blocks), a reply too large for
  the client goes out as GBT for *every* service — ACCESS and the list forms included — and
  a long request may arrive as GBT. The whole APDU is protected once and verified once, on
  the reassembled bytes. `Server::poll_block` yields the rest of a streamed window;
  `ClientSession::handle_response` gathers blocks into the caller's buffer and answers
  `Response::Pending` / `Response::Acknowledge(GbtAck)`. A broken window asks for its retry
  once. `ServerConfig::gbt_window`, `ClientConfig::gbt_window`.
- `GbtSendCursor` / `GbtRecvCursor`: the GBT procedure without a borrowed buffer, so it
  can be stored beside the bytes.
- **`client::Client`** (`std`): a blocking driver over a two-method `Transport` —
  association with high level security, `get`, `get_selected`, `get_list`, `read_scaled`,
  `set`, `action`, `release` — with both block mechanisms in both directions, owned
  `DataBuf` values and one `ClientError`.
- **`transport::WrapperTransport`** (TCP) and **`transport::HdlcTransport`** (any
  `Read + Write`), with a 30-second default timeout.
- **`security::OsRandom`** and `RustCryptoProvider::os(keys)` (`std`): the operating
  system's randomness for HLS challenges, via `getrandom`. The examples no longer ship a
  counter in its place.
- `DataBuf` accessors (`as_i64`, `as_u64`, `as_bool`, `as_bytes`, `as_str`, `as_array`,
  `as_structure`, `as_datetime`, `as_obis`) and a readable `Display`.
- `hdlc::Reassembler::{resume, state}` and `ReassemblyState`, for a driver that owns the
  storage.
- A `client_response` fuzz target, and `tests/layering.rs`, which fails if `cosem` names
  `xdlms` again.

### Changed (breaking)

- `client::Response` gains `Pending`, `Acknowledge` and `BlocksAcked`.
- `ServerConfig` and `ClientConfig` gain `gbt_window`.
- `Server::handle` may return `Ok(0)`: nothing to send.
- `Conformance::CLIENT_DEFAULT` and `SERVER_DEFAULT` include `GENERAL_BLOCK_TRANSFER`, so
  two peers on the defaults answer large reads with GBT rather than service-level blocks.
  Clear the bit to keep the old behaviour.
- `SelectiveAccess` lives in `cosem` (re-exported from `xdlms`), so the object model no
  longer depends on the application layer.
- `GbtReceiver` acknowledges when the sender's streaming bit is clear or its own window
  fills, rather than counting the sender's window — the reading that cannot deadlock.

## [0.1.0] — 2026-11-22

Published as `dlms-cosem-rs` and, renamed, as `dlms-cosem-kit`.

### Added

- **Codec** — bounds-checked cursor, `Encode`/`Decode`, every error carrying the byte
  offset it happened at.
- **A-XDR** — borrowed `Data<'a>`, compact arrays with a bounded work budget, the
  edition-10 delta types, COSEM date/time with wildcards, units and scaled values; owned
  `DataBuf` behind `alloc`.
- **ACSE** — AARQ/AARE/RLRQ/RLRE, application contexts, authentication mechanisms, the
  24-bit conformance block.
- **xDLMS** — every APDU tag; GET, SET, ACTION and ACCESS with every `with-list` form;
  block transfer in both directions; general block transfer with the edition-9 streaming
  window and retry sub-procedure; push; exceptions.
- **Short-name referencing** behind the `sn` feature (off by default) — Read, Write,
  UnconfirmedWrite and InformationReport, driven from both engines, dispatched through the
  same object store and access control as the logical-name services.
- **Security** — suites 0–2 at both key widths, `glo-`/`ded-`/`general-glo-` ciphering,
  `general-ciphering` in its identified-key form, AES key wrap under 128- and 256-bit
  key-encrypting keys, HLS-GMAC, invocation counters and a per-peer replay window, all
  behind a swappable `CryptoProvider`.
- **Object model** — 102 interface classes as a registry, OBIS, access rights in both
  shapes, profile selective access, profile buffers with all three compressions undone.
- **Engines** — sans-I/O `ClientSession` and `Server`, a `NotificationListener` and a
  `PushSender`.
- **Transports** — HDLC (framing, addressing, segmentation and a link machine), the
  TCP/UDP wrapper, and the P1 customer interface.

### Security

- The **key set** an incoming frame is opened under comes from this end's policy, never
  from the frame's own broadcast bit or `glo-`/`ded-` tag.
- The **replay window** belongs to a peer rather than to an association: it survives
  `Server::reset`, so a client that reconnects cannot replay what it sent before the gap.
- A **new AARQ** clears everything scoped to the previous association, so a second
  association cannot inherit its dedicated key.
- A server whose provider cannot hold a delivered **dedicated key** refuses the
  association instead of continuing on the global key set.
- A stale **invocation counter** is answered `invocation-counter-error` at the AARQ, where
  a ciphered association actually fails first, carrying the value to move to.

### Not built

The CoAP transport; reliable (confirmed) push and push scheduling; SMS, M-Bus, mode E and
gateway routing; the asymmetric halves of suites 1 and 2; HLS mechanisms 3, 4, 6 and 7;
`action-request-with-list-and-first-pblock`. Each is refused by name rather than guessed
at — see [the status page](https://hupe1980.github.io/dlms-cosem-kit/docs/status/).

**Interoperability has not been tested.** Almost every green test is this crate agreeing
with itself.

[0.4.0]: https://github.com/hupe1980/dlms-cosem-kit/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/hupe1980/dlms-cosem-kit/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/hupe1980/dlms-cosem-kit/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/hupe1980/dlms-cosem-kit/releases/tag/v0.1.0
