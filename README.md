# dlms-cosem-kit

**DLMS/COSEM (IEC 62056) for Rust: read smart meters over HDLC or TCP, receive encrypted pushes, and
host COSEM objects. Sans-I/O and `no_std`.**

[![crates.io](https://img.shields.io/crates/v/dlms-cosem-kit.svg)](https://crates.io/crates/dlms-cosem-kit)
[![docs.rs](https://img.shields.io/docsrs/dlms-cosem-kit)](https://docs.rs/dlms-cosem-kit)
[![license](https://img.shields.io/crates/l/dlms-cosem-kit.svg)](#license)

**[Documentation and guides →](https://hupe1980.github.io/dlms-cosem-kit/)**

```toml
[dependencies]
dlms-cosem-kit = "0.5"
```

## Read a meter

```rust,no_run
use dlms_cosem_kit::Obis;
use dlms_cosem_kit::axdr::DateTime;
use dlms_cosem_kit::client::{Client, ClientConfig, ProfileRange};
use dlms_cosem_kit::obis::names::ACTIVE_ENERGY_IMPORT_TOTAL;
use dlms_cosem_kit::security::{KeyRing, RustCryptoProvider};
use dlms_cosem_kit::transport::WrapperTransport;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // 0x10 is the public client, 1 the meter's management device.
    let link = WrapperTransport::connect("10.0.0.5:4059", 0x10, 1)?;
    let provider = RustCryptoProvider::os(KeyRing::default(), 0);
    let mut meter: Client<_, _> = Client::connect(link, ClientConfig::default(), provider)?;

    println!("{}", meter.read_register(3, ACTIVE_ENERGY_IMPORT_TOTAL)?); // 1234.5 Wh

    let from = DateTime::from_unix_seconds(1_788_220_800).ok_or("out of range")?;
    let to = DateTime::from_unix_seconds(1_788_307_200).ok_or("out of range")?;
    let load = meter.read_profile(Obis::new(1, 0, 99, 1, 0, 255), ProfileRange::Between(from, to))?;
    for row in &load.rows {
        println!("{:?} {:?}", row.time, row.values);
    }
    meter.release()?;
    Ok(())
}
```

## Receive a push

Customer ports in Austria, Switzerland, Norway and other countries send readings unasked.
`PushLink` finds them in the raw bytes, `NotificationListener` checks and decrypts them, and
`items` names the values.

```rust,no_run
use dlms_cosem_kit::client::{NotificationListener, PushLink, SingleMeterKeys};
use dlms_cosem_kit::security::{KeyRing, RustCryptoProvider, SecurityPolicy, SecuritySuite, SystemTitle};
use std::io::Read;

fn listen(mut port: impl Read, guek: [u8; 16], gak: [u8; 16]) -> Result<(), Box<dyn std::error::Error>> {
    let mut listener = NotificationListener::new(
        RustCryptoProvider::os(KeyRing::default(), 0),
        SingleMeterKeys::new(SystemTitle::new(*b"LGZ\0\x12\x34\x56\x78"), KeyRing::new(guek, gak)),
        SecurityPolicy::authenticated_encrypted(SecuritySuite::Suite0),
    );
    let (mut storage, mut plain, mut chunk) = ([0; 4096], [0; 2048], [0; 256]);
    let mut link = PushLink::hdlc(&mut storage);
    loop {
        let n = port.read(&mut chunk)?;
        if n == 0 {
            return Ok(());
        }
        let mut input = &chunk[..n];
        while let Some(apdu) = link.next_apdu(&mut input)? {
            match listener.open(apdu, None, &mut plain) {
                Ok(push) => {
                    for item in push.notification.items().into_iter().flatten() {
                        println!("{} {:?}", item.logical_name, item.value);
                    }
                }
                Err(e) => eprintln!("refused: {e}"), // forged, repeated or from another meter
            }
        }
    }
}
```

## What is in it

| | |
|---|---|
| Client | Blocking `Client` over TCP or HDLC, or the `ClientSession` state machine for firmware and async |
| Server | `Server` hosts your objects behind the `ObjectStore` trait, with access rights and an audit hook |
| Pushes | Received over HDLC, M-Bus, the TCP wrapper or P1 of Luxembourg; sent with `PushSender` |
| Services | GET, SET, ACTION, ACCESS, lists, selective access, all block transfers, short names |
| Security | AES-GCM suites 0 to 2, passwords (LLS), HLS-GMAC, dedicated keys, replay protection |
| Transports | HDLC with windows and recovery, TCP/UDP wrapper, P1 telegrams (DSMR, eMUCs) |

## Status

Before 1.0, a minor version can break the API. The
[changelog](https://github.com/hupe1980/dlms-cosem-kit/blob/main/CHANGELOG.md) says how to migrate.

**Shown by tests in CI**

- Pushes from seven installed meters (Aidon, Iskraemeco, Kaifa, Kamstrup, Landis+Gyr) decode to
  the values that other projects published.
- The ciphers match NIST and RFC 3394 vectors. Association messages match published examples.
- Client and server work with each other over every transport and service.
- Decoders are fuzzed, and a Cortex-M build contains no panic code.

**Not shown**

- No request has been tested against a real meter or another implementation. The client and
  the server could share a mistake. Reports about real meters are welcome.
- There was no external security audit.

**Out of scope today**: signatures and key agreement of suites 1 and 2, HLS other than GMAC,
`general-ciphering`, mode E, an async client, and push scheduling.

The [support page](https://hupe1980.github.io/dlms-cosem-kit/docs/status/) has the details.

## Features

`default = ["std", "client", "server", "hdlc", "wrapper", "p1", "suite0", "obis-names"]`

| Feature | What it adds |
|---|---|
| `client`, `server` | The two engines. With `std`, `client` adds the blocking `Client` and its transports. |
| `hdlc`, `wrapper`, `p1` | The transports |
| `sn` | Short names, for older meters. Off by default. |
| `suite0` | The AES-GCM provider for suites 0, 1 and 2. Implies `crypto`. |
| `crypto` | Key storage that clears itself, without a cipher |
| `obis-names` | Names for well-known OBIS codes |
| `std`, `alloc` | The environment. `std` implies `alloc`. |

## Try it

In two terminals:

```sh
cargo run --example meter
cargo run --example read
```

Add `-- --ciphered` to both for HLS-GMAC and authenticated encryption.

## Security

Store the invocation counter across restarts: a counter that starts again under the same key
lets others forge messages. The [security guide](https://hupe1980.github.io/dlms-cosem-kit/docs/security/)
shows how. Report problems as
[SECURITY.md](https://github.com/hupe1980/dlms-cosem-kit/blob/main/SECURITY.md) describes.

## License

MIT OR Apache-2.0, at your option.
