//! ACSE — establishing and releasing an application association.
//!
//! The AARQ/AARE exchange decides four things at once: which application context (so,
//! whether the association is ciphered and whether it uses logical or short names),
//! which authentication mechanism, what each side's system title is, and — inside the
//! user-information field, in A-XDR — what services and PDU sizes both sides accept.
//!
//! Get any one of those wrong and the association still opens, then fails later in a
//! way that looks like a different bug. So each is a typed field here, and an unknown
//! value is preserved rather than defaulted.

use core::fmt;

use crate::ber::{Tlv, iter_tlv, read_tlv, write_constructed, write_tlv};
use crate::codec::{Decode, Encode, Error, ErrorKind, Reader, Result, Writer};

/// The object identifier prefix all DLMS context and mechanism names share:
/// `2.16.756.5.8` — joint-iso-itu-t(2) country(16) ch(756) dlms-ua(5).
const OID_PREFIX: [u8; 5] = [0x60, 0x85, 0x74, 0x05, 0x08];

/// How objects are addressed in an association.
///
/// Not a per-request choice: it is decided once, by the application context the AARQ
/// proposes, and both ends are bound to it for the life of the association. It lives
/// here rather than with either engine because the context is where it is *stated*.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Referencing {
    /// By class, logical name and attribute index. What every modern meter uses.
    #[default]
    LogicalName,
    /// By sixteen-bit short name. Kept for an installed base of older meters, and behind
    /// the `sn` feature.
    ShortName,
}

/// Which naming and protection the association uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ApplicationContext {
    /// Logical-name referencing, no ciphering.
    #[default]
    LogicalName,
    /// Short-name referencing, no ciphering.
    ShortName,
    /// Logical-name referencing with ciphering.
    LogicalNameCiphered,
    /// Short-name referencing with ciphering.
    ShortNameCiphered,
    /// A context this crate does not know, kept so the refusal can name it.
    Other(u8),
}

impl ApplicationContext {
    /// The final arc of the object identifier.
    #[must_use]
    pub const fn arc(self) -> u8 {
        match self {
            Self::LogicalName => 1,
            Self::ShortName => 2,
            Self::LogicalNameCiphered => 3,
            Self::ShortNameCiphered => 4,
            Self::Other(v) => v,
        }
    }

    /// From the final arc.
    #[must_use]
    pub const fn from_arc(v: u8) -> Self {
        match v {
            1 => Self::LogicalName,
            2 => Self::ShortName,
            3 => Self::LogicalNameCiphered,
            4 => Self::ShortNameCiphered,
            other => Self::Other(other),
        }
    }

    /// True when the association protects its APDUs.
    #[must_use]
    pub const fn is_ciphered(self) -> bool {
        matches!(self, Self::LogicalNameCiphered | Self::ShortNameCiphered)
    }

    /// True when objects are addressed by logical name.
    #[must_use]
    pub const fn is_logical_name(self) -> bool {
        matches!(self, Self::LogicalName | Self::LogicalNameCiphered)
    }

    /// The context for a referencing mode, ciphered or not.
    #[must_use]
    pub const fn for_referencing(referencing: Referencing, ciphered: bool) -> Self {
        match (referencing, ciphered) {
            (Referencing::LogicalName, false) => Self::LogicalName,
            (Referencing::LogicalName, true) => Self::LogicalNameCiphered,
            (Referencing::ShortName, false) => Self::ShortName,
            (Referencing::ShortName, true) => Self::ShortNameCiphered,
        }
    }

    /// How this context addresses objects.
    #[must_use]
    pub const fn referencing(self) -> Referencing {
        if self.is_logical_name() { Referencing::LogicalName } else { Referencing::ShortName }
    }
}

/// How the client proves who it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthMechanism {
    /// No authentication. The public client.
    None,
    /// Low level security: the password is sent in the AARQ.
    Low,
    /// High level security, manufacturer-specific. Not implemented by this crate.
    HighManufacturer,
    /// High level security using MD5. Obsolete.
    HighMd5,
    /// High level security using SHA-1. Obsolete.
    HighSha1,
    /// High level security using GMAC — the mechanism in general use.
    HighGmac,
    /// High level security using SHA-256.
    HighSha256,
    /// High level security using ECDSA.
    HighEcdsa,
    /// A mechanism this crate does not know.
    Other(u8),
}

impl AuthMechanism {
    /// The final arc of the object identifier.
    #[must_use]
    pub const fn arc(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Low => 1,
            Self::HighManufacturer => 2,
            Self::HighMd5 => 3,
            Self::HighSha1 => 4,
            Self::HighGmac => 5,
            Self::HighSha256 => 6,
            Self::HighEcdsa => 7,
            Self::Other(v) => v,
        }
    }

    /// From the final arc.
    #[must_use]
    pub const fn from_arc(v: u8) -> Self {
        match v {
            0 => Self::None,
            1 => Self::Low,
            2 => Self::HighManufacturer,
            3 => Self::HighMd5,
            4 => Self::HighSha1,
            5 => Self::HighGmac,
            6 => Self::HighSha256,
            7 => Self::HighEcdsa,
            other => Self::Other(other),
        }
    }

    /// True when the mechanism needs the two extra passes that exchange challenges.
    #[must_use]
    pub const fn is_high_level(self) -> bool {
        !matches!(self, Self::None | Self::Low)
    }
}

/// Whether the server accepted the association.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssociationResult {
    /// Accepted.
    Accepted,
    /// Refused, and asking again will not help.
    RejectedPermanent,
    /// Refused.
    RejectedTransient,
    /// A value this crate does not know.
    Other(u8),
}

impl AssociationResult {
    /// From the wire value.
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Accepted,
            1 => Self::RejectedPermanent,
            2 => Self::RejectedTransient,
            other => Self::Other(other),
        }
    }

    /// The wire value.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Accepted => 0,
            Self::RejectedPermanent => 1,
            Self::RejectedTransient => 2,
            Self::Other(v) => v,
        }
    }
}

/// Why the server answered as it did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Diagnostic {
    /// Attributed to the peer application.
    User(UserDiagnostic),
    /// Attributed to the association-control service itself.
    Provider(u8),
}

/// The `acse-service-user` diagnostics that matter in DLMS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum UserDiagnostic {
    /// No diagnostic; the association was accepted.
    Null,
    /// No reason given.
    NoReasonGiven,
    /// The proposed application context is not supported — usually a client asking for
    /// ciphering from a meter that has none, or short names from a logical-name meter.
    ApplicationContextNameNotSupported,
    /// The calling system title is missing where one is needed, or not usable.
    CallingApTitleNotRecognised,
    /// The mechanism name is not one the server knows.
    AuthenticationMechanismNameNotRecognised,
    /// The server requires a mechanism name and none was offered.
    AuthenticationMechanismNameRequired,
    /// The credentials were wrong.
    AuthenticationFailure,
    /// The server requires authentication for this association.
    AuthenticationRequired,
    /// A value this crate does not name.
    Other(u8),
}

impl UserDiagnostic {
    /// From the wire value.
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Null,
            1 => Self::NoReasonGiven,
            2 => Self::ApplicationContextNameNotSupported,
            3 => Self::CallingApTitleNotRecognised,
            11 => Self::AuthenticationMechanismNameNotRecognised,
            12 => Self::AuthenticationMechanismNameRequired,
            13 => Self::AuthenticationFailure,
            14 => Self::AuthenticationRequired,
            other => Self::Other(other),
        }
    }

    /// The wire value.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Null => 0,
            Self::NoReasonGiven => 1,
            Self::ApplicationContextNameNotSupported => 2,
            Self::CallingApTitleNotRecognised => 3,
            Self::AuthenticationMechanismNameNotRecognised => 11,
            Self::AuthenticationMechanismNameRequired => 12,
            Self::AuthenticationFailure => 13,
            Self::AuthenticationRequired => 14,
            Self::Other(v) => v,
        }
    }
}

/// Why an association is being released.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseReason {
    /// The client is finished.
    Normal,
    /// The client wants the association released urgently.
    Urgent,
    /// The client is not saying.
    UserDefined,
    /// A value this crate does not know.
    Other(u8),
}

impl ReleaseReason {
    /// From the wire value.
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Normal,
            1 => Self::Urgent,
            30 => Self::UserDefined,
            other => Self::Other(other),
        }
    }

    /// The wire value.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Normal => 0,
            Self::Urgent => 1,
            Self::UserDefined => 30,
            Self::Other(v) => v,
        }
    }
}

/// The client's association request.
///
/// `Debug` does not print the authentication value, which may be a password.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub struct Aarq<'a> {
    /// Which naming and protection. Mandatory: a request without one does not decode.
    pub application_context: ApplicationContext,
    /// The server's system title, when the client names it.
    pub called_ap_title: Option<&'a [u8]>,
    /// The client's system title. Required for GMAC and for any ciphered context,
    /// because it is half of every nonce the client will use.
    pub calling_ap_title: Option<&'a [u8]>,
    /// A qualifier some profiles use to select a key set.
    pub calling_ae_qualifier: Option<&'a [u8]>,
    /// The ACSE requirements bit string; `0x0780` means "authentication used".
    pub sender_acse_requirements: bool,
    /// Which authentication mechanism.
    pub mechanism_name: Option<AuthMechanism>,
    /// The password for low level security, or the client's challenge for high level.
    pub calling_authentication_value: Option<&'a [u8]>,
    /// The xDLMS InitiateRequest, ciphered when the context says so.
    pub user_information: Option<&'a [u8]>,
}

impl fmt::Debug for Aarq<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Aarq")
            .field("application_context", &self.application_context)
            .field("called_ap_title", &self.called_ap_title)
            .field("calling_ap_title", &self.calling_ap_title)
            .field("calling_ae_qualifier", &self.calling_ae_qualifier)
            .field("sender_acse_requirements", &self.sender_acse_requirements)
            .field("mechanism_name", &self.mechanism_name)
            .field("calling_authentication_value", &self.calling_authentication_value.map(|_| "[REDACTED]"))
            .field("user_information", &self.user_information)
            .finish()
    }
}

impl Encode for Aarq<'_> {
    fn encode(&self, w: &mut dyn Writer) -> Result<()> {
        write_constructed(w, 0x60, |w| {
            write_constructed(w, 0xA1, |w| write_tlv(w, 0x06, &oid(1, self.application_context.arc())))?;
            if let Some(t) = self.called_ap_title {
                write_constructed(w, 0xA2, |w| write_tlv(w, 0x04, t))?;
            }
            if let Some(t) = self.calling_ap_title {
                write_constructed(w, 0xA6, |w| write_tlv(w, 0x04, t))?;
            }
            if let Some(q) = self.calling_ae_qualifier {
                write_constructed(w, 0xA7, |w| write_tlv(w, 0x04, q))?;
            }
            if self.sender_acse_requirements {
                write_tlv(w, 0x8A, &[0x07, 0x80])?;
            }
            if let Some(m) = self.mechanism_name {
                write_tlv(w, 0x8B, &oid(2, m.arc()))?;
            }
            if let Some(v) = self.calling_authentication_value {
                write_constructed(w, 0xAC, |w| write_tlv(w, 0x80, v))?;
            }
            if let Some(u) = self.user_information {
                write_constructed(w, 0xBE, |w| write_tlv(w, 0x04, u))?;
            }
            Ok(())
        })
    }
}

impl<'a> Decode<'a> for Aarq<'a> {
    fn decode(r: &mut Reader<'a>) -> Result<Self> {
        let outer = read_tlv(r)?;
        if outer.tag != 0x60 {
            return Err(Error::new(ErrorKind::InvalidTag(outer.tag), outer.offset));
        }
        let mut context = None;
        let mut requirements = None;
        let mut out = Self::default();
        for tlv in iter_tlv(outer.value, outer.offset) {
            let tlv = tlv?;
            let at = tlv.offset;
            match tlv.context_number() {
                Some(1) => once(&mut context, oid_arc(&tlv, 1)?, at)?,
                Some(2) => once(&mut out.called_ap_title, inner_octets(&tlv, 0x04)?, at)?,
                Some(6) => once(&mut out.calling_ap_title, inner_octets(&tlv, 0x04)?, at)?,
                Some(7) => once(&mut out.calling_ae_qualifier, inner_octets(&tlv, 0x04)?, at)?,
                Some(10) => once(&mut requirements, authentication_bit(tlv.value), at)?,
                Some(11) => {
                    let mechanism = AuthMechanism::from_arc(check_oid(tlv.value, at, 2)?);
                    once(&mut out.mechanism_name, mechanism, at)?;
                }
                Some(12) => once(&mut out.calling_authentication_value, inner_octets(&tlv, 0x80)?, at)?,
                Some(30) => once(&mut out.user_information, inner_octets(&tlv, 0x04)?, at)?,
                _ => {}
            }
        }
        out.application_context = ApplicationContext::from_arc(mandatory(context, outer.offset)?);
        out.sender_acse_requirements = requirements.unwrap_or(false);
        Ok(out)
    }
}

/// The server's answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Aare<'a> {
    /// Which naming and protection the server agrees to.
    pub application_context: ApplicationContext,
    /// Accepted or refused.
    pub result: AssociationResult,
    /// Why.
    pub diagnostic: Diagnostic,
    /// The server's system title. Required for a ciphered association, because it is
    /// half of every nonce the server will use.
    pub responding_ap_title: Option<&'a [u8]>,
    /// The ACSE requirements bit string.
    pub responder_acse_requirements: bool,
    /// Which authentication mechanism the server will use.
    pub mechanism_name: Option<AuthMechanism>,
    /// The server's challenge for high level security.
    pub responding_authentication_value: Option<&'a [u8]>,
    /// The xDLMS InitiateResponse, or a ConfirmedServiceError when the association was
    /// refused for an xDLMS reason.
    pub user_information: Option<&'a [u8]>,
}

/// A refusal without a reason. An answer must say that it accepts.
impl Default for Aare<'_> {
    fn default() -> Self {
        Self {
            application_context: ApplicationContext::LogicalName,
            result: AssociationResult::RejectedPermanent,
            diagnostic: Diagnostic::User(UserDiagnostic::NoReasonGiven),
            responding_ap_title: None,
            responder_acse_requirements: false,
            mechanism_name: None,
            responding_authentication_value: None,
            user_information: None,
        }
    }
}

impl Aare<'_> {
    /// True when the server accepted.
    #[must_use]
    pub const fn is_accepted(&self) -> bool {
        matches!(self.result, AssociationResult::Accepted)
    }
}

impl Encode for Aare<'_> {
    fn encode(&self, w: &mut dyn Writer) -> Result<()> {
        write_constructed(w, 0x61, |w| {
            write_constructed(w, 0xA1, |w| write_tlv(w, 0x06, &oid(1, self.application_context.arc())))?;
            write_constructed(w, 0xA2, |w| write_tlv(w, 0x02, &[self.result.as_u8()]))?;
            write_constructed(w, 0xA3, |w| match self.diagnostic {
                Diagnostic::User(d) => write_constructed(w, 0xA1, |w| write_tlv(w, 0x02, &[d.as_u8()])),
                Diagnostic::Provider(d) => write_constructed(w, 0xA2, |w| write_tlv(w, 0x02, &[d])),
            })?;
            if let Some(t) = self.responding_ap_title {
                write_constructed(w, 0xA4, |w| write_tlv(w, 0x04, t))?;
            }
            if self.responder_acse_requirements {
                write_tlv(w, 0x88, &[0x07, 0x80])?;
            }
            if let Some(m) = self.mechanism_name {
                write_tlv(w, 0x89, &oid(2, m.arc()))?;
            }
            if let Some(v) = self.responding_authentication_value {
                write_constructed(w, 0xAA, |w| write_tlv(w, 0x80, v))?;
            }
            if let Some(u) = self.user_information {
                write_constructed(w, 0xBE, |w| write_tlv(w, 0x04, u))?;
            }
            Ok(())
        })
    }
}

impl<'a> Decode<'a> for Aare<'a> {
    fn decode(r: &mut Reader<'a>) -> Result<Self> {
        let outer = read_tlv(r)?;
        if outer.tag != 0x61 {
            return Err(Error::new(ErrorKind::InvalidTag(outer.tag), outer.offset));
        }
        let (mut context, mut result, mut diagnostic, mut requirements) = (None, None, None, None);
        let mut out = Self::default();
        for tlv in iter_tlv(outer.value, outer.offset) {
            let tlv = tlv?;
            let at = tlv.offset;
            match tlv.context_number() {
                Some(1) => once(&mut context, oid_arc(&tlv, 1)?, at)?,
                Some(2) => once(&mut result, only(&tlv)?.as_u8()?, at)?,
                Some(3) => {
                    let source = only(&tlv)?;
                    let value = only(&source)?.as_u8()?;
                    let value = match source.context_number() {
                        Some(1) => Diagnostic::User(UserDiagnostic::from_u8(value)),
                        Some(2) => Diagnostic::Provider(value),
                        _ => return Err(Error::new(ErrorKind::InvalidTag(source.tag), source.offset)),
                    };
                    once(&mut diagnostic, value, at)?;
                }
                Some(4) => once(&mut out.responding_ap_title, inner_octets(&tlv, 0x04)?, at)?,
                Some(8) => once(&mut requirements, authentication_bit(tlv.value), at)?,
                Some(9) => {
                    let mechanism = AuthMechanism::from_arc(check_oid(tlv.value, at, 2)?);
                    once(&mut out.mechanism_name, mechanism, at)?;
                }
                Some(10) => once(&mut out.responding_authentication_value, inner_octets(&tlv, 0x80)?, at)?,
                Some(30) => once(&mut out.user_information, inner_octets(&tlv, 0x04)?, at)?,
                _ => {}
            }
        }
        out.application_context = ApplicationContext::from_arc(mandatory(context, outer.offset)?);
        out.result = AssociationResult::from_u8(mandatory(result, outer.offset)?);
        out.diagnostic = mandatory(diagnostic, outer.offset)?;
        out.responder_acse_requirements = requirements.unwrap_or(false);
        Ok(out)
    }
}

/// The server's answer to a release request.
///
/// Values from ISO/IEC 8650-1 `Release-response-reason`, confirmed in Gurux.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseResponseReason {
    /// The association is released.
    Normal,
    /// The server is not finished and refuses the release.
    NotFinished,
    /// The server is not saying.
    UserDefined,
    /// A value this crate does not know.
    Other(u8),
}

impl ReleaseResponseReason {
    /// From the wire value.
    #[must_use]
    pub const fn from_u8(v: u8) -> Self {
        match v {
            0 => Self::Normal,
            1 => Self::NotFinished,
            30 => Self::UserDefined,
            other => Self::Other(other),
        }
    }

    /// The wire value.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::Normal => 0,
            Self::NotFinished => 1,
            Self::UserDefined => 30,
            Self::Other(v) => v,
        }
    }
}

/// The client asks to release the association.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rlrq<'a> {
    /// Why, when given.
    pub reason: Option<ReleaseReason>,
    /// A ciphered InitiateRequest, when the profile requires the release to be
    /// protected too.
    pub user_information: Option<&'a [u8]>,
}

/// The server confirms the release.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rlre<'a> {
    /// Whether it is released, when given. Absent means released.
    pub reason: Option<ReleaseResponseReason>,
    /// A ciphered InitiateResponse, when the profile requires it.
    pub user_information: Option<&'a [u8]>,
}

macro_rules! release_codec {
    ($ty:ident, $tag:literal, $reason:ident) => {
        impl Encode for $ty<'_> {
            fn encode(&self, w: &mut dyn Writer) -> Result<()> {
                write_constructed(w, $tag, |w| {
                    if let Some(reason) = self.reason {
                        write_tlv(w, 0x80, &[reason.as_u8()])?;
                    }
                    if let Some(u) = self.user_information {
                        write_constructed(w, 0xBE, |w| write_tlv(w, 0x04, u))?;
                    }
                    Ok(())
                })
            }
        }

        impl<'a> Decode<'a> for $ty<'a> {
            fn decode(r: &mut Reader<'a>) -> Result<Self> {
                let outer = read_tlv(r)?;
                if outer.tag != $tag {
                    return Err(Error::new(ErrorKind::InvalidTag(outer.tag), outer.offset));
                }
                let mut out = Self::default();
                for tlv in iter_tlv(outer.value, outer.offset) {
                    let tlv = tlv?;
                    let at = tlv.offset;
                    match tlv.context_number() {
                        Some(0) => once(&mut out.reason, $reason::from_u8(tlv.as_u8()?), at)?,
                        Some(30) => once(&mut out.user_information, inner_octets(&tlv, 0x04)?, at)?,
                        _ => {}
                    }
                }
                Ok(out)
            }
        }
    };
}

release_codec!(Rlrq, 0x62, ReleaseReason);
release_codec!(Rlre, 0x63, ReleaseResponseReason);

/// `2.16.756.5.8.<branch>.<arc>` as BER contents.
fn oid(branch: u8, arc: u8) -> [u8; 7] {
    let mut out = [0u8; 7];
    out[..5].copy_from_slice(&OID_PREFIX);
    out[5] = branch;
    out[6] = arc;
    out
}

/// Record a field, refusing one that appears twice: two readers could pick different ones.
fn once<T>(slot: &mut Option<T>, value: T, offset: usize) -> Result<()> {
    if slot.replace(value).is_some() {
        return Err(Error::new(ErrorKind::InvalidValue, offset));
    }
    Ok(())
}

/// A field the APDU must have.
fn mandatory<T>(field: Option<T>, offset: usize) -> Result<T> {
    field.ok_or_else(|| Error::new(ErrorKind::InvalidValue, offset))
}

/// The one TLV an explicitly tagged field contains.
fn only<'a>(tlv: &Tlv<'a>) -> Result<Tlv<'a>> {
    let mut r = tlv.reader();
    let inner = read_tlv(&mut r)?;
    if !r.is_empty() {
        return Err(r.err(ErrorKind::InvalidLength));
    }
    Ok(inner)
}

/// The final arc of an object identifier inside an explicitly tagged container.
fn oid_arc(tlv: &Tlv<'_>, branch: u8) -> Result<u8> {
    let inner = only(tlv)?;
    if inner.tag != 0x06 {
        return Err(Error::new(ErrorKind::InvalidTag(inner.tag), inner.offset));
    }
    check_oid(inner.value, inner.offset, branch)
}

/// The final arc of a DLMS object identifier of this branch: 1 for application contexts, 2
/// for authentication mechanisms.
fn check_oid(value: &[u8], offset: usize, branch: u8) -> Result<u8> {
    match value.strip_prefix(&OID_PREFIX) {
        Some([b, arc]) if *b == branch => Ok(*arc),
        _ => Err(Error::new(ErrorKind::InvalidValue, offset)),
    }
}

/// The contents of a single TLV of tag `expected` inside `tlv`.
fn inner_octets<'a>(tlv: &Tlv<'a>, expected: u8) -> Result<&'a [u8]> {
    if !tlv.is_constructed() {
        // An implicit octet string: the contents are the value itself.
        return Ok(tlv.value);
    }
    let inner = only(tlv)?;
    if inner.tag != expected {
        return Err(Error::new(ErrorKind::InvalidTag(inner.tag), inner.offset));
    }
    Ok(inner.value)
}

/// The `authentication` bit of an ACSE-requirements BIT STRING.
///
/// A BER bit string is `[unused-bit-count, content…]`, and bit 0 — `authentication` — is
/// the *most significant* bit of the first content byte. Reading the last byte instead
/// happens to work for the one-byte form every stack sends (`07 80`) and silently
/// reports "no authentication" for any longer one.
fn authentication_bit(value: &[u8]) -> bool {
    value.get(1).is_some_and(|b| *b & 0x80 != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::SliceWriter;
    use alloc::vec;

    #[test]
    fn the_context_and_mechanism_oids_are_the_dlms_ua_arcs() {
        assert_eq!(oid(1, 1), [0x60, 0x85, 0x74, 0x05, 0x08, 0x01, 0x01]);
        assert_eq!(oid(2, 5), [0x60, 0x85, 0x74, 0x05, 0x08, 0x02, 0x05]);
    }

    #[test]
    fn a_low_level_security_aarq_round_trips() {
        let aarq = Aarq {
            application_context: ApplicationContext::LogicalName,
            calling_ap_title: None,
            sender_acse_requirements: true,
            mechanism_name: Some(AuthMechanism::Low),
            calling_authentication_value: Some(b"12345678"),
            user_information: Some(&[
                0x01, 0x00, 0x00, 0x00, 0x06, 0x5F, 0x1F, 0x04, 0x00, 0x00, 0x7E, 0x1F, 0x04, 0xB0,
            ]),
            ..Default::default()
        };
        let mut buf = [0u8; 128];
        let mut w = SliceWriter::new(&mut buf);
        aarq.encode(&mut w).unwrap();
        let bytes = w.as_slice();
        assert_eq!(bytes[0], 0x60, "AARQ is [APPLICATION 0]");
        assert_eq!(bytes[1] as usize, bytes.len() - 2, "length covers the rest");
        let back = Aarq::from_bytes(bytes).unwrap();
        assert_eq!(back, aarq);
    }

    #[test]
    fn a_ciphered_hls_aarq_carries_both_system_title_and_challenge() {
        let title = [0x4Du8, 0x4D, 0x4D, 0x00, 0x00, 0xBC, 0x61, 0x4E];
        let challenge = [0xAAu8; 16];
        let aarq = Aarq {
            application_context: ApplicationContext::LogicalNameCiphered,
            calling_ap_title: Some(&title),
            sender_acse_requirements: true,
            mechanism_name: Some(AuthMechanism::HighGmac),
            calling_authentication_value: Some(&challenge),
            user_information: Some(&[0x21, 0x30, 0x00, 0x00, 0x00, 0x01, 0xFF]),
            ..Default::default()
        };
        let mut buf = [0u8; 128];
        let mut w = SliceWriter::new(&mut buf);
        aarq.encode(&mut w).unwrap();
        let back = Aarq::from_bytes(w.as_slice()).unwrap();
        assert_eq!(back.calling_ap_title, Some(&title[..]));
        assert_eq!(back.calling_authentication_value, Some(&challenge[..]));
        assert_eq!(back.mechanism_name, Some(AuthMechanism::HighGmac));
        assert!(back.application_context.is_ciphered());
    }

    #[test]
    fn an_accepted_aare_round_trips() {
        let aare = Aare {
            application_context: ApplicationContext::LogicalName,
            result: AssociationResult::Accepted,
            diagnostic: Diagnostic::User(UserDiagnostic::Null),
            user_information: Some(&[
                0x08, 0x00, 0x06, 0x5F, 0x1F, 0x04, 0x00, 0x00, 0x7E, 0x1F, 0x04, 0x00, 0x00, 0x07,
            ]),
            ..Default::default()
        };
        let mut buf = [0u8; 128];
        let mut w = SliceWriter::new(&mut buf);
        aare.encode(&mut w).unwrap();
        assert_eq!(w.as_slice()[0], 0x61);
        let back = Aare::from_bytes(w.as_slice()).unwrap();
        assert_eq!(back, aare);
        assert!(back.is_accepted());
    }

    #[test]
    fn a_refusal_keeps_its_diagnostic() {
        let aare = Aare {
            result: AssociationResult::RejectedPermanent,
            diagnostic: Diagnostic::User(UserDiagnostic::AuthenticationFailure),
            ..Default::default()
        };
        let mut buf = [0u8; 64];
        let mut w = SliceWriter::new(&mut buf);
        aare.encode(&mut w).unwrap();
        let back = Aare::from_bytes(w.as_slice()).unwrap();
        assert!(!back.is_accepted());
        assert_eq!(back.diagnostic, Diagnostic::User(UserDiagnostic::AuthenticationFailure));
    }

    #[test]
    fn a_provider_diagnostic_is_not_mistaken_for_a_user_one() {
        let aare = Aare {
            result: AssociationResult::RejectedTransient,
            diagnostic: Diagnostic::Provider(1),
            ..Default::default()
        };
        let mut buf = [0u8; 64];
        let mut w = SliceWriter::new(&mut buf);
        aare.encode(&mut w).unwrap();
        assert_eq!(Aare::from_bytes(w.as_slice()).unwrap().diagnostic, Diagnostic::Provider(1));
    }

    #[test]
    fn release_round_trips() {
        let rlrq = Rlrq { reason: Some(ReleaseReason::Normal), user_information: None };
        let mut buf = [0u8; 32];
        let mut w = SliceWriter::new(&mut buf);
        rlrq.encode(&mut w).unwrap();
        assert_eq!(w.as_slice(), [0x62, 0x03, 0x80, 0x01, 0x00]);
        assert_eq!(Rlrq::from_bytes(w.as_slice()).unwrap(), rlrq);

        let rlre = Rlre { reason: Some(ReleaseResponseReason::NotFinished), user_information: None };
        let mut w = SliceWriter::new(&mut buf);
        rlre.encode(&mut w).unwrap();
        assert_eq!(w.as_slice(), [0x63, 0x03, 0x80, 0x01, 0x01]);
        assert_eq!(Rlre::from_bytes(w.as_slice()).unwrap(), rlre);
    }

    /// The bit string is `[unused-bits, content…]` and `authentication` is the top bit
    /// of the *first* content byte. Every stack sends the one-byte form, so reading the
    /// last byte works until somebody sends a longer one — and then authentication
    /// silently reads as absent.
    #[test]
    fn the_authentication_bit_is_read_from_the_first_content_byte() {
        // The one-byte form everyone sends.
        let tlv = read_tlv(&mut Reader::new(&[0x8A, 0x02, 0x07, 0x80])).unwrap();
        assert!(authentication_bit(tlv.value));
        // A two-byte content with the same bit set. `.last()` would see 0x00 here.
        let tlv = read_tlv(&mut Reader::new(&[0x8A, 0x03, 0x00, 0x80, 0x00])).unwrap();
        assert!(authentication_bit(tlv.value), "a longer bit string must not lose the bit");
        // And genuinely absent.
        let tlv = read_tlv(&mut Reader::new(&[0x8A, 0x02, 0x07, 0x00])).unwrap();
        assert!(!authentication_bit(tlv.value));
        // A bit string with no content byte at all says nothing.
        let tlv = read_tlv(&mut Reader::new(&[0x8A, 0x01, 0x00])).unwrap();
        assert!(!authentication_bit(tlv.value));
    }

    #[test]
    fn an_unknown_context_arc_is_kept_not_defaulted() {
        let aarq = Aarq { application_context: ApplicationContext::Other(9), ..Default::default() };
        let mut buf = [0u8; 64];
        let mut w = SliceWriter::new(&mut buf);
        aarq.encode(&mut w).unwrap();
        assert_eq!(Aarq::from_bytes(w.as_slice()).unwrap().application_context, ApplicationContext::Other(9));
    }

    /// `60 0B A1 09 06 07 60 85 74 05 08 01 01`: the smallest AARQ there is.
    const AARQ: [u8; 13] = [0x60, 0x0B, 0xA1, 0x09, 0x06, 0x07, 0x60, 0x85, 0x74, 0x05, 0x08, 0x01, 0x01];

    #[test]
    fn mandatory_fields_are_mandatory() {
        assert_eq!(Aarq::from_bytes(&AARQ).unwrap().application_context, ApplicationContext::LogicalName);
        assert!(Aarq::from_bytes(&[0x60, 0x00]).is_err(), "no context");
        assert!(Aare::from_bytes(&[0x61, 0x00]).is_err(), "an empty AARE accepts nothing");
        let aare = [
            0x61, 0x17, 0xA1, 0x09, 0x06, 0x07, 0x60, 0x85, 0x74, 0x05, 0x08, 0x01, 0x01, // context
            0xA2, 0x03, 0x02, 0x01, 0x00, // result
            0xA3, 0x05, 0xA1, 0x03, 0x02, 0x01, 0x00, // diagnostic
        ];
        assert!(Aare::from_bytes(&aare).unwrap().is_accepted());
        // Without the result, and without the diagnostic.
        let mut short = aare[..13].to_vec();
        short.extend_from_slice(&aare[18..]);
        short[1] = 0x12;
        assert!(Aare::from_bytes(&short).is_err());
        let mut short = aare[..18].to_vec();
        short[1] = 0x10;
        assert!(Aare::from_bytes(&short).is_err());
    }

    #[test]
    fn a_name_from_the_wrong_branch_is_not_a_name() {
        let mut mechanism_as_context = AARQ;
        mechanism_as_context[11] = 0x02;
        assert!(Aarq::from_bytes(&mechanism_as_context).is_err());
    }

    #[test]
    fn a_field_that_appears_twice_or_trails_bytes_is_refused() {
        let mut twice = vec![0x60, 0x16];
        twice.extend_from_slice(&AARQ[2..]);
        twice.extend_from_slice(&AARQ[2..]);
        assert!(Aarq::from_bytes(&twice).is_err());
        let trailing =
            [0x60, 0x0D, 0xA1, 0x0B, 0x06, 0x07, 0x60, 0x85, 0x74, 0x05, 0x08, 0x01, 0x01, 0x05, 0x00];
        assert!(Aarq::from_bytes(&trailing).is_err());
    }

    #[test]
    fn a_password_is_not_printed() {
        let aarq = Aarq { calling_authentication_value: Some(b"\xAB\xAB"), ..Default::default() };
        let printed = alloc::format!("{aarq:?}");
        assert!(printed.contains("REDACTED") && !printed.contains("171"), "{printed}");
    }
}
