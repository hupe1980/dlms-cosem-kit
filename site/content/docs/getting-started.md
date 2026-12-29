+++
title = "Getting started"
description = "Install dlms-cosem-kit and read your first register from a smart meter over TCP."
weight = 10

[extra]
seo_title = "Read a smart meter in Rust"
+++

## Install

```toml
[dependencies]
dlms-cosem-kit = "0.5"
```

The default features include the blocking client, the server, all transports and AES-GCM. For
firmware, see the [embedded guide](@/docs/embedded.md).

## Try the simulator

In two terminals, from the repository:

```sh
cargo run --example meter
cargo run --example read
```

The simulator listens on `127.0.0.1:4059`. For another port, run `cargo run --example meter -- 0`
and use the command it prints. Add `-- --ciphered` to both for a protected association.

## Read a register

```rust
use dlms_cosem_kit::client::{Client, ClientConfig};
use dlms_cosem_kit::obis::names::ACTIVE_ENERGY_IMPORT_TOTAL;
use dlms_cosem_kit::security::{KeyRing, RustCryptoProvider};
use dlms_cosem_kit::transport::WrapperTransport;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let link = WrapperTransport::connect("127.0.0.1:4059", 0x10, 1)?;
    let provider = RustCryptoProvider::os(KeyRing::default(), 0);
    let mut meter: Client<_, _> = Client::connect(link, ClientConfig::default(), provider)?;
    println!("{}", meter.read_register(3, ACTIVE_ENERGY_IMPORT_TOTAL)?);
    meter.release()?;
    Ok(())
}
```

You need three things from the operator of the meter:

- the address, and whether it speaks the **TCP wrapper** or **HDLC**;
- the **client number**: `0x10` is the public client, which most meters let read very little;
- for any other client a **password or keys**, and the meter's rules for its counter.

`release` succeeds only when the meter confirms it. Use `disconnect` to hang up without asking.

## Next

- [Cookbook](@/docs/cookbook.md): profiles, pushes, ciphered associations, hosting a meter
- [Security](@/docs/security.md): what you must store, and why
- [Support](@/docs/status.md): what works, what tests show, and the limits
