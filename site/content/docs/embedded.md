+++
title = "Embedded and no_std"
description = "Build dlms-cosem-kit for a microcontroller without an allocator, and check yourself that it contains no panic code."
weight = 60

[extra]
seo_title = "DLMS/COSEM on microcontrollers with no_std"
+++

## Build

```toml
[dependencies]
dlms-cosem-kit = { version = "0.5", default-features = false, features = [
    "client", "hdlc", "suite0",
] }
```

This needs no allocator. Add `server`, `wrapper` or `p1` as you need them, and `alloc` for owned
values (`DataBuf`) and `Vec` as an output.

CI builds for `thumbv7em-none-eabihf`, `riscv32imac-unknown-none-elf` and `wasm32-unknown-unknown`,
with and without `alloc`.

## Memory

- `ClientSession<P, N>` uses `N` bytes to build a request. Replies go into your buffers.
- `Server<S, P, N>` holds two buffers of `N` bytes, and `handle` uses more of them on the stack. `N`
  limits a whole value, not a message: a profile of eight kilobytes needs `N` of 8192, whatever size
  of message was agreed. Measure the stack on your target.
- `PushLink` needs a buffer for the largest APDU and one frame.

A value that does not fit is an error. Nothing is cut off silently.

## No panics

Everything here reads bytes before a key was checked. So the library has no `unsafe` code, and
`panic!`, `unwrap` and `expect` are not allowed in it. CI also looks at the result: a release build for
a Cortex-M must not contain panic code. Check it yourself:

```sh
CARGO_PROFILE_RELEASE_LTO=false cargo build --release \
  --target thumbv7em-none-eabihf --no-default-features \
  --features client,server,hdlc,wrapper,p1,suite0

nm target/thumbv7em-none-eabihf/release/libdlms_cosem_kit.rlib \
  | grep -E 'core[0-9]+panicking|panic_fmt'
```

This prints nothing. LTO is off because the archive would otherwise hold no machine code to look at.

## Randomness

HLS and dedicated keys need random numbers. Give the provider a source; without one it refuses.

```rust,ignore
impl RandomSource for Trng {
    fn fill(&self, out: &mut [u8]) -> Result<()> { /* … */ }
}

let provider = RustCryptoProvider::new(keys, Trng, load_counter());
```

## Keys and time

Implement `CryptoProvider` to keep keys in a secure element. Store the invocation counter: see
[Security](@/docs/security.md).

The crate has no clock. Timeouts are the caller's part.
