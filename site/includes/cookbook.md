The examples use the default features.

## Read over HDLC

An optical probe, an RS-485 bus or a TCP-to-serial bridge speaks HDLC. Only the link differs
from the example on the front page.

```rust,no_run
use dlms_cosem_kit::transport::HdlcTransport;
use dlms_cosem_kit::transport::hdlc::Address;

# fn open(port: impl std::io::Read + std::io::Write) -> Result<(), Box<dyn std::error::Error>> {
let (client, meter) = (Address::client(0x10)?, Address::server(1, 17)?);

// Over TCP:
let link = HdlcTransport::connect("10.0.0.5:4059", client, meter)?;

// Over a serial port that is already open:
let mut link = HdlcTransport::over(port, client, meter);
link.open()?;
# Ok(())
# }
```

Give a serial port a read timeout of its own. Without one the transport cannot notice a silent
meter.

## Open a ciphered association

The provider holds the keys and the invocation counter. Give it the last counter you used, and
store the new one before you exit.

```rust,no_run
use dlms_cosem_kit::client::{Client, ClientConfig};
use dlms_cosem_kit::security::{
    Authentication, KeyRing, RustCryptoProvider, SecurityPolicy, SecuritySuite, SystemTitle,
};
use dlms_cosem_kit::transport::WrapperTransport;

# fn load_counter() -> u32 { 0 }
# fn store_counter(_: u32) {}
# fn run(guek: [u8; 16], gak: [u8; 16]) -> Result<(), Box<dyn std::error::Error>> {
let config = ClientConfig {
    system_title: Some(SystemTitle::new(*b"CLI\0\0\0\0\x01")),
    authentication: Authentication::HighGmac,
    security: SecurityPolicy::authenticated_encrypted(SecuritySuite::Suite0),
    ..Default::default()
};
let provider = RustCryptoProvider::os(KeyRing::new(guek, gak), load_counter());
let link = WrapperTransport::connect("10.0.0.5:4059", 0x30, 1)?; // 0x30: management
let mut meter: Client<_, _> = Client::connect(link, config, provider)?;

// … read …

store_counter(meter.invocation_counter());
meter.release()?;
# Ok(())
# }
```

- **A password instead of HLS**: `authentication: Authentication::low(b"12345678")?`.
- **Suite 2**: `KeyRing::new_256(guek, gak)` and `SecuritySuite::Suite2`.
- **A dedicated key**: add `.with_dedicated(true)` to the policy. The client makes a new key for
  each association.

`connect` returns only when the meter has proved that it holds the key too.

## Find out which counter the meter expects

If your stored counter is lost, the meter refuses you. Many meters show the counter to the
public client. The companion specification names the object.

```rust,no_run
use dlms_cosem_kit::Obis;
use dlms_cosem_kit::client::read_invocation_counter;
use dlms_cosem_kit::security::{CryptoProvider, KeyRing, RustCryptoProvider};
use dlms_cosem_kit::transport::WrapperTransport;

# fn run(guek: [u8; 16], gak: [u8; 16]) -> Result<(), Box<dyn std::error::Error>> {
let public = WrapperTransport::connect("10.0.0.5:4059", 0x10, 1)?;
let next = read_invocation_counter(public, Obis::new(0, 0, 43, 1, 1, 255))?;

let provider = RustCryptoProvider::os(KeyRing::new(guek, gak), 0);
provider.advance_counter_to(next)?;
# Ok(())
# }
```

Nobody vouches for that value, so it may be too high. It can never be too low for the
provider: moving back is an error.

## Read part of a profile

`read_profile` asks for the columns first, so the rows come back named, with a time and with
absolute values. `ProfileRange` narrows the read at the meter.

```rust,no_run
use dlms_cosem_kit::Obis;
use dlms_cosem_kit::client::{Client, ClientError, ProfileRange, Transport};
use dlms_cosem_kit::security::CryptoProvider;

fn last_rows(meter: &mut Client<impl Transport, impl CryptoProvider>) -> Result<(), ClientError> {
    let load = meter.read_profile(Obis::new(1, 0, 99, 1, 0, 255), ProfileRange::Entries(1, 96))?;
    let import = load.column(Obis::new(1, 0, 1, 8, 0, 255), 2);
    for row in &load.rows {
        println!("{:?} {:?}", row.time, import.and_then(|c| row.values.get(c)));
    }
    Ok(())
}
```

A value may take 64 KiB. For more, call `with_response_capacity` on the client.

## Read a profile without allocating

`get_into` puts the encoded value in your buffer, and `ProfileBuffer` reads the rows from it.

```rust
use dlms_cosem_kit::axdr::{Data, DateTime};
use dlms_cosem_kit::client::{Client, ClientError, Transport};
use dlms_cosem_kit::cosem::{ProfileBuffer, RangeDescriptor};
use dlms_cosem_kit::security::CryptoProvider;
use dlms_cosem_kit::xdlms::AttributeDescriptor;

fn visit(
    meter: &mut Client<impl Transport, impl CryptoProvider>, profile: AttributeDescriptor, columns: usize,
    from: DateTime, to: DateTime, storage: &mut [u8],
) -> Result<(), ClientError> {
    let mut parameters = [0; 96];
    let range = RangeDescriptor::by_clock(from, to).to_selective_access(&mut parameters)?;
    let value: Data<'_> = meter.get_into(profile, Some(range), storage)?;
    ProfileBuffer::new(&value, columns, None)?.for_each_row(|row| {
        println!("{:?} {:?}", row.time, row.cells());
        Ok(())
    })?;
    Ok(())
}
```

`ProfileBuffer` undoes the three ways meters shorten a profile: `null-data` for an unchanged
value, a row that ends early, and differences instead of values.

```rust
use dlms_cosem_kit::axdr::Data;
use dlms_cosem_kit::codec::Decode;
use dlms_cosem_kit::cosem::ProfileBuffer;

# fn main() -> Result<(), dlms_cosem_kit::Error> {
// Two rows of two columns. The second row leaves the first column out.
let encoded = [
    0x01, 0x02,
    0x02, 0x02, 0x11, 0x07, 0x12, 0x00, 0x64,
    0x02, 0x02, 0x00, 0x12, 0x00, 0xC8,
];
let value = Data::from_bytes(&encoded)?;
let buffer = ProfileBuffer::new(&value, 2, None)?;
let mut rows = buffer.rows();
rows.next();
assert_eq!(rows.next().unwrap()?.cells(), [Data::Unsigned(7), Data::LongUnsigned(200)]);
# Ok(())
# }
```

## Read, write and invoke

```rust,no_run
use dlms_cosem_kit::Obis;
use dlms_cosem_kit::axdr::Data;
use dlms_cosem_kit::client::{Client, ClientError, Transport};
use dlms_cosem_kit::security::CryptoProvider;
use dlms_cosem_kit::xdlms::{AttributeDescriptor, MethodDescriptor};

fn work(meter: &mut Client<impl Transport, impl CryptoProvider>) -> Result<(), ClientError> {
    let clock = AttributeDescriptor::new(8, Obis::new(0, 0, 1, 0, 0, 255), 2);
    let breaker = Obis::new(0, 0, 96, 3, 10, 255);

    // Each attribute of a list has its own answer. One refusal does not cost the others.
    for answer in meter.get_list(&[clock, AttributeDescriptor::new(70, breaker, 2)])? {
        match answer {
            Ok(value) => println!("{value}"),
            Err(why) => println!("refused: {why:?}"),
        }
    }

    // Values too long for one message go in blocks without further ado.
    meter.set(AttributeDescriptor::new(1, Obis::new(0, 0, 96, 1, 0, 255), 2), &Data::OctetString(b"4711"))?;
    meter.action(MethodDescriptor::new(70, breaker, 1), None)?;
    Ok(())
}
```

`set_list`, `action_list` and `access` do several operations in one round trip.

After a timeout the client is still usable: it recognises the late reply and skips it. For
short names, which have no invoke id, it ends the association instead.

## Receive a push that carries no names

`items` returns `None` when a push does not say what its values are. Give the list yourself. It is
the meter's push object list, and the network operator usually publishes it.

```rust
use dlms_cosem_kit::Obis;
use dlms_cosem_kit::client::Notification;
use dlms_cosem_kit::cosem::CaptureObject;

const LAYOUT: [CaptureObject; 3] = [
    CaptureObject::clock(),
    CaptureObject::new(3, Obis::new(1, 0, 1, 7, 0, 255), 2, 0),
    CaptureObject::new(3, Obis::new(1, 0, 1, 8, 0, 255), 2, 0),
];

fn show(push: &Notification<'_>) {
    match push.items().or_else(|| push.items_as(&LAYOUT)) {
        Some(items) => items.for_each(|i| println!("{} {:?}", i.logical_name, i.value)),
        None => println!("an unknown layout: {:?}", push.body()),
    }
}
```

## Receive a push without the authentication key

Some operators hand out the encryption key only. Such a push can be read but not verified:
anybody who can reach the line can have changed it. The type says so.

```rust,no_run
use dlms_cosem_kit::client::{NotificationListener, PushKeyLookup};
use dlms_cosem_kit::security::CryptoProvider;

fn read<P: CryptoProvider, L: PushKeyLookup>(
    listener: &mut NotificationListener<P, L>, apdu: &[u8],
) -> dlms_cosem_kit::Result<()> {
    let mut plain = [0; 2048];
    let push = listener.open_unverified(apdu, None, &mut plain)?;
    println!("{:?}", push.get().notification.body());
    Ok(())
}
```

Use `KeyRing::set` with `KeyUsage::GlobalUnicastEncryption` to store that one key.

## Host a meter

Implement `ObjectStore`. The server does associations, protection, access rights and blocks. An
object without rights is refused, so forgetting `attribute_access` exposes nothing.

```rust
use dlms_cosem_kit::Obis;
use dlms_cosem_kit::axdr::Data;
use dlms_cosem_kit::codec::{Encode, Writer};
use dlms_cosem_kit::cosem::AttributeAccess;
use dlms_cosem_kit::security::{
    Authentication, KeyRing, RustCryptoProvider, SecurityPolicy, SecuritySuite, SystemTitle,
};
use dlms_cosem_kit::server::{AuditEvent, ObjectStore, Server, ServerConfig, StoreResult};
use dlms_cosem_kit::xdlms::{DataAccessResult, SelectiveAccess};

struct Meter {
    energy_wh: u32,
    log: Vec<AuditEvent>,
}

impl ObjectStore for Meter {
    fn get_attribute(
        &self, class_id: u16, name: Obis, attribute: i8, selection: Option<SelectiveAccess<'_>>,
        w: &mut dyn Writer,
    ) -> StoreResult<()> {
        if selection.is_some() {
            return Err(DataAccessResult::ScopeOfAccessViolated);
        }
        match (class_id, name.as_bytes(), attribute) {
            (_, _, 1) => Data::OctetString(name.as_bytes()).encode(w),
            (3, [1, 0, 1, 8, 0, 255], 2) => Data::DoubleLongUnsigned(self.energy_wh).encode(w),
            _ => return Err(DataAccessResult::ObjectUndefined),
        }
        .map_err(|_| DataAccessResult::OtherReason)
    }

    fn attribute_access(&self, _: u16, _: Obis, _: i8) -> AttributeAccess {
        AttributeAccess::READ
    }

    /// Everything a client did or tried, refusals included.
    fn audit(&mut self, event: AuditEvent) {
        self.log.push(event);
    }
}

# fn main() -> dlms_cosem_kit::Result<()> {
let config = ServerConfig {
    system_title: Some(SystemTitle::new(*b"MMM\0\0\0\0\x01")),
    authentication: Authentication::HighGmac,
    security: SecurityPolicy::authenticated_encrypted(SecuritySuite::Suite0),
    ..Default::default()
};
let provider = RustCryptoProvider::os(KeyRing::new([1; 16], [2; 16]), 0);
let store = Meter { energy_wh: 1234, log: Vec::new() };
let mut server: Server<_, _, 4096> = Server::new(config, store, &provider)?;

// For each APDU that arrives:
# let request = [0x62, 0x00];
let mut reply = [0; 1024];
let n = server.handle(&request, &mut reply)?;
// send(&reply[..n]), and then every further block of a long answer:
while let Some(n) = server.poll_block(&mut reply)? {
    // send(&reply[..n])
}
# let _ = n;
# Ok(())
# }
```

`examples/meter.rs` is a whole simulator with a TCP listener.

## Send a push

```rust
use dlms_cosem_kit::axdr::{Data, DateTime};
use dlms_cosem_kit::security::{
    CryptoProvider, KeyRing, RustCryptoProvider, SecurityPolicy, SecuritySuite, SystemTitle,
};
use dlms_cosem_kit::server::PushSender;

# fn store_counter(_: u32) {}
# fn main() -> Result<(), Box<dyn std::error::Error>> {
// Share one provider with the server: both send under the same title and key.
let provider = RustCryptoProvider::os(KeyRing::new([1; 16], [2; 16]), 41);
let mut sender: PushSender<_> = PushSender::new(
    &provider,
    SystemTitle::new(*b"MMM\0\0\0\0\x01"),
    SecurityPolicy::authenticated_encrypted(SecuritySuite::Suite0),
)?;

let mut frame = [0; 512];
let taken = DateTime::from_unix_seconds(1_788_674_400).ok_or("out of range")?;
let n = sender.notify(Some(taken), &Data::DoubleLongUnsigned(1234), &mut frame)?;
// send(&frame[..n]);
store_counter(provider.last_counter());
# assert!(n > 0 && provider.last_counter() == 42);
# Ok(())
# }
```

When to push is up to you: the crate has no clock.

## Read a P1 telegram

```rust
use dlms_cosem_kit::Obis;
use dlms_cosem_kit::transport::p1::{Found, TelegramReader};

/// Print what is in `received`, and drop what has been read.
fn read(received: &mut Vec<u8>) {
    let mut reader = TelegramReader::new();
    loop {
        match reader.next_telegram(received) {
            Found::Telegram { telegram, consumed } => {
                if let Some(energy) = telegram.get(Obis::new(1, 0, 1, 8, 1, 255)) {
                    println!("{:?}", energy.scaled(0)); // exact: 123456.789 kWh is 123456789 Wh
                }
                received.drain(..consumed);
            }
            Found::Incomplete { discard } => {
                received.drain(..discard);
                return;
            }
        }
    }
}
```

DSMR 2 and 3 have no checksum: use `TelegramReader::without_checksum`. The P1 port in
Luxembourg sends encrypted DLMS instead: use `PushLink` and `NotificationListener`.

## Drive the session yourself

In firmware or under an async runtime there is no blocking `Client`. `ClientSession` builds each
request and reads each reply. You move the bytes.

```rust
use dlms_cosem_kit::client::{AssociationStep, ClientSession, Response};
use dlms_cosem_kit::security::CryptoProvider;
use dlms_cosem_kit::xdlms::AttributeDescriptor;

/// `exchange` sends one APDU and returns the reply's length in the second buffer.
fn read<P: CryptoProvider>(
    session: &mut ClientSession<P>, attribute: AttributeDescriptor,
    mut exchange: impl FnMut(&[u8], &mut [u8]) -> usize,
) -> dlms_cosem_kit::Result<()> {
    let (mut out, mut reply, mut plain) = ([0; 512], [0; 1024], [0; 4096]);

    let n = session.associate_request(&mut out)?;
    let m = exchange(&out[..n], &mut reply);
    let mut step = session.handle_associate_response(&reply[..m])?;
    if step == AssociationStep::HlsReplyRequired {
        let n = session.hls_reply_request(&mut out)?;
        let m = exchange(&out[..n], &mut reply);
        step = session.handle_hls_reply_response(&reply[..m])?;
    }
    println!("{step:?}");

    let n = session.get_request(attribute, None, &mut out)?;
    let m = exchange(&out[..n], &mut reply);
    match session.handle_response(&reply[..m], &mut plain)? {
        Response::Data(value) => println!("{value:?}"),
        // Also: a block to collect, a transfer to acknowledge, a push in between.
        other => println!("{other:?}"),
    }
    Ok(())
}
```

`examples/association.rs` runs a whole association without a transport. For long values, see
[Services](https://hupe1980.github.io/dlms-cosem-kit/docs/services/).

## Use short names

Meters from before logical names address an attribute by a 16-bit number. Enable the feature `sn`
and set `referencing: Referencing::ShortName`. `Client::read` and `Client::write` take lists of
short names. There is no ACTION: writing a method's name invokes it.
