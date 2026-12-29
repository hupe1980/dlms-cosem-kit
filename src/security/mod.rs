//! Information security: suites, keys, protection and authentication.
//!
//! [`CryptoProvider`] holds the keys, does the cryptography and hands out the invocation
//! counters. The default implementation is built on RustCrypto and keeps keys in memory;
//! one backed by a secure element or an HSM can keep them out of reach.

mod authentication;
pub mod counter;
pub mod keys;
mod protect;

// The two engines are the only callers, and either can be left out of a build: a
// head-end compiles no server and meter firmware compiles no client.
#[cfg(any(feature = "client", feature = "server"))]
pub(crate) mod wrap;

#[cfg(feature = "suite0")]
mod rustcrypto;

pub use authentication::Authentication;
#[cfg(any(feature = "client", feature = "server"))]
pub(crate) use authentication::check_association;
pub use counter::{InvocationCounter, REPLAY_WIDTH_MAX, REPLAY_WINDOW_MAX, ReplayWindow};
pub use keys::{Key, KeyRef, KeyRing, KeyUsage, Secret, SystemTitle};
pub use protect::{KeySet, Protector, SecurityPolicy, constant_time_eq};

#[cfg(all(feature = "std", feature = "suite0"))]
pub use rustcrypto::OsRandom;
#[cfg(feature = "suite0")]
pub use rustcrypto::{FixedRandom, RandomSource, RustCryptoProvider};

use crate::codec::{Error, ErrorKind, Result};

/// Which algorithms an association uses.
///
/// The suite is carried in the low nibble of every security control byte, so both ends
/// can tell immediately which key lengths and which curve are in play.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum SecuritySuite {
    /// AES-GCM-128 with AES-128 key wrap. The only suite most meters implement.
    #[default]
    Suite0,
    /// ECDH and ECDSA on P-256 with AES-GCM-128 and SHA-256.
    Suite1,
    /// ECDH and ECDSA on P-384 with AES-GCM-256 and SHA-384.
    Suite2,
}

impl SecuritySuite {
    /// The suite id as it appears in the security control byte.
    #[must_use]
    pub const fn id(self) -> u8 {
        match self {
            Self::Suite0 => 0,
            Self::Suite1 => 1,
            Self::Suite2 => 2,
        }
    }

    /// From a security control byte's low nibble.
    pub fn from_id(v: u8) -> Result<Self> {
        Ok(match v {
            0 => Self::Suite0,
            1 => Self::Suite1,
            2 => Self::Suite2,
            _ => return Err(Error::new(ErrorKind::Unsupported, 0)),
        })
    }

    /// The symmetric key length in bytes.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Suite0 | Self::Suite1 => 16,
            Self::Suite2 => 32,
        }
    }

    /// The authentication tag length in bytes. DLMS truncates GCM's tag to 96 bits.
    pub const TAG_LEN: usize = 12;
}

/// The key store: cryptographic operations, randomness and the invocation counter.
///
/// A [`keys::KeyRef`] names a key without exposing it, so a provider backed by a secure
/// element can resolve it to a slot.
///
/// Every method takes `&self`, and `&P`, `Rc<P>` and `Arc<P>` are providers too. Everything
/// that sends under one system title and one set of keys must share **one** provider: the
/// servers of all logical devices of a meter, and its push sender. Two counters under one
/// key repeat a GCM nonce, which gives the authentication subkey away.
pub trait CryptoProvider {
    /// Authenticated encryption in place, returning the truncated tag.
    ///
    /// `buf` is the plaintext on entry and the ciphertext on return. `aad` is
    /// authenticated but not encrypted.
    ///
    /// # Errors
    /// When the key is unknown to this provider, or the suite is not supported.
    fn aead_seal(
        &self,
        key: keys::KeyRef<'_>,
        suite: SecuritySuite,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
    ) -> Result<[u8; 12]>;

    /// Verify and decrypt in place.
    ///
    /// The tag is checked before the caller sees any plaintext, and the comparison is
    /// constant time.
    ///
    /// # Errors
    /// [`ErrorKind::BadTag`] when the tag does not verify — the buffer's contents are
    /// then unspecified and must not be used.
    fn aead_open(
        &self,
        key: keys::KeyRef<'_>,
        suite: SecuritySuite,
        nonce: &[u8; 12],
        aad: &[u8],
        buf: &mut [u8],
        tag: &[u8; 12],
    ) -> Result<()>;

    /// A GMAC tag over the concatenation of `aad`, with no plaintext — what
    /// authentication-only protection and HLS mechanism 5 both compute.
    ///
    /// The tag is over the segments joined end to end. They may be as long as an APDU.
    ///
    /// # Errors
    /// When the key is unknown to this provider, or the suite is not supported.
    fn gmac(
        &self,
        key: keys::KeyRef<'_>,
        suite: SecuritySuite,
        nonce: &[u8; 12],
        aad: &[&[u8]],
    ) -> Result<[u8; 12]>;

    /// Wrap a key under a key-encrypting key, per RFC 3394.
    ///
    /// # Errors
    /// When the key is unknown, or the output buffer is too small.
    fn key_wrap(&self, _kek: keys::KeyRef<'_>, _key: &[u8], _out: &mut [u8]) -> Result<usize> {
        Err(Error::new(ErrorKind::Unsupported, 0))
    }

    /// Unwrap a key.
    ///
    /// # Errors
    /// [`ErrorKind::BadTag`] when the integrity check fails.
    fn key_unwrap(&self, _kek: keys::KeyRef<'_>, _wrapped: &[u8], _out: &mut [u8]) -> Result<usize> {
        Err(Error::new(ErrorKind::Unsupported, 0))
    }

    /// Fill `out` with random bytes.
    ///
    /// Used for HLS challenges and dedicated keys. A provider without a source of
    /// randomness must fail, never return anything predictable.
    ///
    /// # Errors
    /// When no entropy source is available.
    fn random(&self, out: &mut [u8]) -> Result<()>;

    /// The **bytes** of the authentication key.
    ///
    /// DLMS feeds this key into GCM's additional authenticated data, so the protocol needs
    /// its bytes. Every other key stays behind [`keys::KeyRef`]. `None` is right only
    /// without protection and without HLS-GMAC.
    fn authentication_key(&self) -> Option<&[u8]>;

    /// Take the next invocation counter. No value is ever returned twice.
    ///
    /// A provider that persists does so before it returns, and fails if it cannot.
    ///
    /// # Errors
    /// When the counter is exhausted (the keys must then be changed) or cannot be stored.
    fn next_counter(&self) -> Result<u32>;

    /// The last counter value handed out. **Persist this**, and restore it at the start.
    fn last_counter(&self) -> u32;

    /// Move the counter forward: every value sent from now on is at least `next`.
    ///
    /// For a client told by a meter which value it expects.
    ///
    /// # Errors
    /// [`ErrorKind::InvalidValue`] when `next` has already been handed out.
    fn advance_counter_to(&self, next: u32) -> Result<()>;
}

macro_rules! forward_provider {
    ($(#[$cfg:meta])* $ty:ty) => {
        $(#[$cfg])*
        impl<P: CryptoProvider + ?Sized> CryptoProvider for $ty {
            fn aead_seal(
                &self,
                key: keys::KeyRef<'_>,
                suite: SecuritySuite,
                nonce: &[u8; 12],
                aad: &[u8],
                buf: &mut [u8],
            ) -> Result<[u8; 12]> {
                (**self).aead_seal(key, suite, nonce, aad, buf)
            }

            fn aead_open(
                &self,
                key: keys::KeyRef<'_>,
                suite: SecuritySuite,
                nonce: &[u8; 12],
                aad: &[u8],
                buf: &mut [u8],
                tag: &[u8; 12],
            ) -> Result<()> {
                (**self).aead_open(key, suite, nonce, aad, buf, tag)
            }

            fn gmac(
                &self,
                key: keys::KeyRef<'_>,
                suite: SecuritySuite,
                nonce: &[u8; 12],
                aad: &[&[u8]],
            ) -> Result<[u8; 12]> {
                (**self).gmac(key, suite, nonce, aad)
            }

            fn key_wrap(&self, kek: keys::KeyRef<'_>, key: &[u8], out: &mut [u8]) -> Result<usize> {
                (**self).key_wrap(kek, key, out)
            }

            fn key_unwrap(&self, kek: keys::KeyRef<'_>, wrapped: &[u8], out: &mut [u8]) -> Result<usize> {
                (**self).key_unwrap(kek, wrapped, out)
            }

            fn random(&self, out: &mut [u8]) -> Result<()> {
                (**self).random(out)
            }

            fn authentication_key(&self) -> Option<&[u8]> {
                (**self).authentication_key()
            }

            fn next_counter(&self) -> Result<u32> {
                (**self).next_counter()
            }

            fn last_counter(&self) -> u32 {
                (**self).last_counter()
            }

            fn advance_counter_to(&self, next: u32) -> Result<()> {
                (**self).advance_counter_to(next)
            }
        }
    };
}

forward_provider!(&P);
forward_provider!(
    #[cfg(feature = "alloc")]
    alloc::rc::Rc<P>
);
forward_provider!(
    #[cfg(all(feature = "alloc", target_has_atomic = "ptr"))]
    alloc::sync::Arc<P>
);
