# Every routine task as one command. `just ci` is what CI gates on.

export RUSTFLAGS := "-D warnings"

embedded := "client,server,hdlc,wrapper,p1,suite0,obis-names,sn"

default: ci

ci: lint test features no-std panic-free deny site

test:
    cargo test --locked --all-features
    cargo test --locked --no-default-features --features std,client,server,hdlc,wrapper,suite0
    cargo test --locked --doc --no-default-features --features std,client,server,suite0

lint:
    cargo fmt --all --check
    cargo clippy --locked --all-targets --all-features
    cargo clippy --locked --lib --all-features -- -D clippy::panic -D clippy::unwrap_used -D clippy::expect_used
    RUSTDOCFLAGS="-D warnings" cargo doc --locked --all-features --no-deps

# Every feature builds without the others.
features:
    #!/usr/bin/env bash
    set -euo pipefail
    for f in "" std alloc client server hdlc wrapper p1 suite0 crypto obis-names sn \
             std,client std,server std,server,suite0 std,client,suite0 alloc,client,hdlc,suite0 \
             std,hdlc,wrapper alloc,p1 std,client,sn std,server,sn std,client,server,sn,suite0; do
        echo "features=[$f]"
        cargo check --locked -q --lib --no-default-features --features "$f"
    done

no-std:
    #!/usr/bin/env bash
    set -euo pipefail
    for t in thumbv7em-none-eabihf riscv32imac-unknown-none-elf wasm32-unknown-unknown; do
        cargo build --locked -q --target "$t" --no-default-features --features client,server,hdlc,wrapper,p1,suite0,sn
        cargo build --locked -q --target "$t" --no-default-features --features alloc,client,server,hdlc,wrapper,p1,suite0,sn
    done

# A release build for a Cortex-M contains no panic machinery. LTO off: with it on, the
# rlib holds bitcode and the scan proves nothing.
panic-free:
    #!/usr/bin/env bash
    set -euo pipefail
    CARGO_PROFILE_RELEASE_LTO=false cargo build --locked --release --target thumbv7em-none-eabihf --no-default-features --features {{embedded}}
    lib="${CARGO_TARGET_DIR:-target}/thumbv7em-none-eabihf/release/libdlms_cosem_kit.rlib"
    symbols=$(nm "$lib" 2>/dev/null || true)
    grep -q dlms_cosem_kit <<<"$symbols" || { echo "no symbols to scan in $lib"; exit 1; }
    if grep -E 'core[0-9]+panicking|panic_fmt' <<<"$symbols"; then
        echo "a panic path is reachable from the library"; exit 1
    fi

# Advisories, licences, bans and sources, for both lock files.
deny:
    cargo deny --workspace --all-features --config deny.toml check
    cargo deny --manifest-path fuzz/Cargo.toml --workspace --all-features --config deny.toml check advisories sources

fuzz target seconds="60":
    cargo +nightly fuzz run {{target}} -- -max_total_time={{seconds}} -timeout=20 -rss_limit_mb=4096

site:
    zola --root site build
