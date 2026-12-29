+++
title = "Transports"
description = "HDLC, the TCP/UDP wrapper, M-Bus and P1 in dlms-cosem-kit: ready-made links with std, and the framing alone without."
weight = 50

[extra]
seo_title = "HDLC, TCP wrapper, M-Bus and P1"
+++

| Transport | With `std` | Framing alone |
|---|---|---|
| TCP wrapper | `WrapperTransport` | `transport::wrapper` |
| HDLC over TCP or serial | `HdlcTransport` | `transport::hdlc` |
| Pushes over HDLC, M-Bus or wrapper | `client::PushLink`, also without `std` | `transport::mbus` |
| P1 telegrams | `transport::p1`, also without `std` | |

For another link, implement `Transport`: send an APDU, receive an APDU.

## Timeouts

Both transports give up on a meter that is silent for 30 seconds. `set_timeout` changes that.
`set_deadline` limits a whole exchange, so a meter that sends one byte at a time cannot stretch it.

```rust,no_run
use std::time::{Duration, Instant};
use dlms_cosem_kit::transport::WrapperTransport;

let mut link = WrapperTransport::connect("10.0.0.5:4059", 0x10, 1)?;
link.set_deadline(Some(Instant::now() + Duration::from_secs(20)));
# Ok::<(), std::io::Error>(())
```

## TCP wrapper

Eight bytes in front of each APDU: version, source port, destination port and length. The ports are
the client and the logical device, not TCP ports. TCP port 4059 is the registered one.

A reply is refused on its header if it comes from another port or is longer than the buffer, before
its content is read.

## HDLC

`Connection` runs one link: the handshake, sequence numbers, windows, and recovery of lost frames.
It has no clock. When the peer stays silent, you send what `poll` builds; `HdlcTransport` does that
for you.

- `HdlcTransport::with_parameters` proposes longer frames and larger windows. The default is 128
  bytes and one frame.
- A server address has a logical and a physical part: `Address::server(1, 17)`. The physical part
  is often derived from the serial number.
- Several meters can share an RS-485 bus. Frames for other addresses are ignored.

Mode E, the switch from the optical probe's 300 baud to HDLC, is not included.

## Pushes

`PushLink` takes the bytes as they come. It drops noise, joins frames and blocks, and gives you whole
APDUs. Nothing is verified at that point: pass each one to a `NotificationListener`.

| Constructor | For |
|---|---|
| `PushLink::hdlc` | most customer ports, and serial links |
| `PushLink::mbus` | Austrian customer ports |
| `PushLink::wrapper` | TCP and UDP |
| `PushLink::unframed` | APDUs that something else has unframed, such as P1 of Luxembourg |

`dropped()` counts what was lost. One or two are normal at the start.

## P1

The customer port of meters in the Netherlands, Belgium and other countries sends text, not DLMS. It
uses the same OBIS codes, so `Obis`, `Unit` and `ScaledValue` are shared.

- `TelegramReader` finds telegrams and checks their checksum. DSMR 2 and 3 have none: use
  `without_checksum`.
- `Line::scaled` is exact. `123456.789*kWh` becomes the integer 123 456 789 and the unit Wh.
- `Line::timestamp` has no UTC offset, because the telegram only says whether it was summer time.
- `Line::device_reading` reads a gas or water meter behind the electricity meter.

See the [cookbook](../cookbook/#read-a-p1-telegram) for the loop.
