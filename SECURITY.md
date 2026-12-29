# Security policy

## Reporting

Report a vulnerability privately through
[GitHub security advisories](https://github.com/hupe1980/dlms-cosem-kit/security/advisories/new),
not in a public issue. Include the APDU or frame (hex), the feature set and whether the
client, the server or a decoder received it, if you can. Leave out real keys and customer
readings.

## What counts

The crate decodes bytes from meters, head-ends and networks before any key has been
checked. On any input, each of these is a security bug:

- a panic, an endless loop, or work out of proportion to the size of the input
- an invocation counter used twice under one key, or a counter accepted twice from a peer
- a frame accepted with less protection, another suite or another key set than configured
- an association opened without the proof its mechanism asks for
- an object read, written or invoked against the access rights the store states
- a response accepted as the answer to a different request
- a key, a password or a decrypted payload in an error or a `Debug` output

## What the crate cannot protect

- **Invocation counters across a restart.** The application persists them. A counter that
  restarts under an unchanged key repeats a nonce, and then others can forge messages.
- **Associations without ciphering.** Mechanisms "none" and "low" send everything in the
  clear, the password included. So does P1. Use a protected link.
- **Keys in memory.** `RustCryptoProvider` clears keys on drop, but they sit in the
  process's memory. Implement `CryptoProvider` for a secure element or an HSM.
- **The crypto itself.** AES-GCM and key wrap come from the RustCrypto crates.

The [security guide](https://hupe1980.github.io/dlms-cosem-kit/docs/security/) lists each
threat with its mitigation. The crate has had no external audit.
