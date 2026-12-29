//! How a client proves who it is.

use crate::acse::AuthMechanism;
#[cfg(any(feature = "client", feature = "server"))]
use crate::acse::Referencing;
use crate::codec::{Error, ErrorKind, Result};

use super::keys::Secret;
#[cfg(any(feature = "client", feature = "server"))]
use super::{CryptoProvider, SecurityPolicy, SystemTitle};

/// The authentication an association uses, with its credential.
///
/// The other high-level mechanisms (MD5, SHA-1, SHA-256, ECDSA) are not implemented and are
/// refused by name when a peer proposes one.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum Authentication {
    /// No authentication: the public client.
    #[default]
    None,
    /// Low level security: the password travels in the AARQ, in the clear.
    ///
    /// It must have 1 to 64 bytes. Use [`Authentication::low`] to build it from bytes.
    Low(Secret),
    /// High level security with GMAC, mechanism 5. It uses the provider's keys and needs a
    /// system title at both ends.
    HighGmac,
}

impl Authentication {
    /// Low level security with this password.
    ///
    /// # Errors
    /// [`ErrorKind::InvalidLength`] unless the password has 1 to 64 bytes.
    pub fn low(password: &[u8]) -> Result<Self> {
        if password.is_empty() {
            return Err(Error::new(ErrorKind::InvalidLength, 0));
        }
        Ok(Self::Low(Secret::new(password)?))
    }

    /// The mechanism name this travels under.
    #[must_use]
    pub const fn mechanism(&self) -> AuthMechanism {
        match self {
            Self::None => AuthMechanism::None,
            Self::Low(_) => AuthMechanism::Low,
            Self::HighGmac => AuthMechanism::HighGmac,
        }
    }
}

/// Refuse a configuration no association can work under.
#[cfg(any(feature = "client", feature = "server"))]
pub(crate) fn check_association<P: CryptoProvider>(
    title: Option<SystemTitle>,
    authentication: &Authentication,
    policy: SecurityPolicy,
    referencing: Referencing,
    provider: &P,
) -> Result<()> {
    let invalid = Err(Error::new(ErrorKind::InvalidValue, 0));
    let unsupported = Err(Error::new(ErrorKind::Unsupported, 0));
    if matches!(authentication, Authentication::Low(password) if password.expose().is_empty()) {
        return invalid;
    }
    let gmac = matches!(authentication, Authentication::HighGmac);
    if (gmac || !policy.is_none()) && (title.is_none() || provider.authentication_key().is_none()) {
        return invalid;
    }
    // The broadcast key addresses many meters at once; an association has one peer.
    if policy.broadcast() || (policy.is_none() && policy.dedicated()) {
        return unsupported;
    }
    // Without a tag nothing proves a counter, so one forged frame would lock the peer out.
    if policy.encrypted && !policy.authenticated {
        return unsupported;
    }
    if referencing == Referencing::ShortName {
        // HLS over short names answers the challenge through a method of Association SN,
        // which is not implemented.
        if gmac || !cfg!(feature = "sn") {
            return unsupported;
        }
    }
    Ok(())
}
