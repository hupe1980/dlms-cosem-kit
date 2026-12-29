#![no_std]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
// Input arrives before any key has been checked, so nothing here may abort the process.
#![deny(
    clippy::panic,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::todo,
    clippy::unimplemented,
    clippy::mem_forget,
    clippy::exit
)]
#![warn(clippy::pedantic)]
// A test is allowed to abort: that is what a failing assertion is.
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::panic, clippy::expect_used))]
// Advisory: the lints cannot see the length checks that guard each site. A cfg and not a feature,
// so that `--all-features` leaves it off.
#![cfg_attr(dlms_audit, warn(clippy::indexing_slicing, clippy::arithmetic_side_effects))]
#![allow(
    clippy::missing_errors_doc,
    clippy::module_name_repetitions,
    clippy::must_use_candidate,
    clippy::similar_names,
    clippy::wildcard_imports,
    clippy::match_same_arms,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    clippy::cast_possible_wrap,
    clippy::cast_lossless,
    clippy::doc_markdown,
    clippy::redundant_closure_for_method_calls,
    clippy::needless_lifetimes,
    clippy::many_single_char_names,
    clippy::struct_field_names
)]
// The examples in it use the default features.
#![cfg_attr(
    all(
        feature = "std",
        feature = "client",
        feature = "server",
        feature = "hdlc",
        feature = "wrapper",
        feature = "p1",
        feature = "suite0",
        feature = "obis-names"
    ),
    doc = include_str!("../README.md")
)]
#![cfg_attr(
    not(all(
        feature = "std",
        feature = "client",
        feature = "server",
        feature = "hdlc",
        feature = "wrapper",
        feature = "p1",
        feature = "suite0",
        feature = "obis-names"
    )),
    doc = "DLMS/COSEM (IEC 62056): client, server and codec. See the README."
)]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

/// Recipes for clients, servers and pushes, with the default features.
#[cfg(all(
    feature = "std",
    feature = "client",
    feature = "server",
    feature = "hdlc",
    feature = "wrapper",
    feature = "p1",
    feature = "suite0",
    feature = "obis-names",
))]
#[doc = include_str!("../site/includes/cookbook.md")]
pub mod cookbook {}

// `std` brings the operating system's randomness for `security::OsRandom`, which lives
// beside the provider it feeds; a `std` build without `suite0` links it unused.
#[cfg(all(feature = "std", not(feature = "suite0")))]
use getrandom as _;

pub mod codec;

pub mod acse;
pub mod ber;
pub mod cosem;
pub mod security;
pub mod transport;
pub mod xdlms;

#[cfg(feature = "client")]
pub mod client;
#[cfg(feature = "server")]
pub mod server;

pub mod axdr;
pub mod obis;

pub use codec::{Error, ErrorKind, Reader, Result, SliceWriter, Writer};
pub use obis::Obis;
pub use xdlms::Apdu;
