//! Keys, and the things that name them.

use core::fmt;

/// The eight-byte identity of a DLMS peer.
///
/// A system title is not a secret, but it is half of every nonce: reusing one across
/// two devices that share a key makes their nonces collide, which for GCM is a
/// key-recovery event rather than a privacy one.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct SystemTitle(pub [u8; 8]);

impl SystemTitle {
    /// From the eight bytes.
    #[must_use]
    pub const fn new(bytes: [u8; 8]) -> Self {
        Self(bytes)
    }

    /// From a slice that must be exactly eight bytes.
    pub fn from_slice(bytes: &[u8]) -> crate::codec::Result<Self> {
        let arr: [u8; 8] = bytes
            .try_into()
            .map_err(|_| crate::codec::Error::new(crate::codec::ErrorKind::InvalidLength, 0))?;
        Ok(Self(arr))
    }

    /// The bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }

    /// The three-character manufacturer identifier, when it is printable ASCII.
    #[must_use]
    pub fn manufacturer(&self) -> Option<&str> {
        core::str::from_utf8(&self.0[..3]).ok().filter(|s| s.is_ascii())
    }
}

impl fmt::Debug for SystemTitle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SystemTitle(")?;
        for b in &self.0 {
            write!(f, "{b:02X}")?;
        }
        f.write_str(")")
    }
}

impl fmt::Display for SystemTitle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for b in &self.0 {
            write!(f, "{b:02X}")?;
        }
        Ok(())
    }
}

/// What a key is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum KeyUsage {
    /// The global unicast encryption key, which protects ordinary traffic.
    GlobalUnicastEncryption,
    /// The global broadcast encryption key, used for messages to many meters at once.
    GlobalBroadcastEncryption,
    /// The authentication key, which is authenticated data rather than a cipher key.
    Authentication,
    /// The key-encrypting key, under which other keys are wrapped for transport.
    KeyEncrypting,
}

/// A reference to a key, without the key.
///
/// A provider resolves this to material it holds — bytes in memory, a slot in a secure
/// element, a handle in an HSM.
#[derive(Clone, Copy)]
pub enum KeyRef<'a> {
    /// One of the well-known keys of this association.
    Usage(KeyUsage),
    /// Raw bytes supplied by the caller, for one operation.
    Raw(&'a [u8]),
}

impl fmt::Debug for KeyRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Usage(u) => write!(f, "Usage({u:?})"),
            Self::Raw(_) => f.write_str("Raw([REDACTED])"),
        }
    }
}

impl From<KeyUsage> for KeyRef<'_> {
    fn from(u: KeyUsage) -> Self {
        Self::Usage(u)
    }
}

/// A symmetric key: 16 bytes for suites 0 and 1, 32 for suite 2.
///
/// `Debug` prints `[REDACTED]`, comparison takes constant time, and the bytes are cleared on
/// drop when the `crypto` feature is on (`suite0` implies it).
#[derive(Clone)]
pub struct Key {
    buf: [u8; Self::MAX_LEN],
    len: u8,
}

impl Key {
    /// The longest key this can hold: 256 bits, which is suite 2's.
    pub const MAX_LEN: usize = 32;

    /// A 128-bit key, the size suites 0 and 1 use.
    #[must_use]
    pub const fn new(bytes: [u8; 16]) -> Self {
        let mut buf = [0u8; Self::MAX_LEN];
        let mut i = 0;
        while i < 16 {
            buf[i] = bytes[i];
            i += 1;
        }
        Self { buf, len: 16 }
    }

    /// A 256-bit key, the size suite 2 uses.
    #[must_use]
    pub const fn new_256(bytes: [u8; 32]) -> Self {
        Self { buf: bytes, len: 32 }
    }

    /// A key from a slice that must be 16 or 32 bytes long.
    ///
    /// Any other length is refused rather than padded: a key silently zero-extended to
    /// the cipher's block size is a key nobody chose.
    ///
    /// # Errors
    /// [`crate::codec::ErrorKind::InvalidLength`] for any length but 16 or 32.
    pub fn from_slice(bytes: &[u8]) -> crate::codec::Result<Self> {
        if bytes.len() != 16 && bytes.len() != 32 {
            return Err(crate::codec::Error::new(crate::codec::ErrorKind::InvalidLength, 0));
        }
        let mut buf = [0u8; Self::MAX_LEN];
        buf.get_mut(..bytes.len())
            .ok_or_else(|| crate::codec::Error::new(crate::codec::ErrorKind::InvalidLength, 0))?
            .copy_from_slice(bytes);
        Ok(Self { buf, len: bytes.len() as u8 })
    }

    /// The bytes.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        self.buf.get(..usize::from(self.len)).unwrap_or(&[])
    }

    /// How many bytes the key has.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len as usize
    }

    /// Always false; a key has at least sixteen bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }
}

impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        super::constant_time_eq(self.expose(), other.expose())
    }
}

impl Eq for Key {}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[cfg(feature = "crypto")]
impl Drop for Key {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.buf.zeroize();
    }
}

impl From<[u8; 16]> for Key {
    fn from(v: [u8; 16]) -> Self {
        Self::new(v)
    }
}

impl From<[u8; 32]> for Key {
    fn from(v: [u8; 32]) -> Self {
        Self::new_256(v)
    }
}

/// A password of up to 64 bytes. Printed, compared and cleared like a [`Key`].
#[derive(Clone)]
pub struct Secret {
    buf: [u8; Self::MAX_LEN],
    len: u8,
}

impl Secret {
    /// The longest secret this can hold.
    pub const MAX_LEN: usize = 64;

    /// Copy `bytes` into a secret.
    ///
    /// # Errors
    /// [`crate::codec::ErrorKind::InvalidLength`] when `bytes` is longer than
    /// [`Secret::MAX_LEN`].
    pub fn new(bytes: &[u8]) -> crate::codec::Result<Self> {
        if bytes.len() > Self::MAX_LEN {
            return Err(crate::codec::Error::new(crate::codec::ErrorKind::InvalidLength, 0));
        }
        let mut buf = [0u8; Self::MAX_LEN];
        buf[..bytes.len()].copy_from_slice(bytes);
        Ok(Self { buf, len: bytes.len() as u8 })
    }

    /// The bytes.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.buf[..usize::from(self.len)]
    }
}

impl PartialEq for Secret {
    fn eq(&self, other: &Self) -> bool {
        super::constant_time_eq(self.expose(), other.expose())
    }
}

impl Eq for Secret {}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[cfg(feature = "crypto")]
impl Drop for Secret {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.buf.zeroize();
    }
}

/// A buffer for plaintext and key bytes, cleared when it is dropped.
#[cfg(any(feature = "client", feature = "server"))]
pub(crate) struct Wiped<const N: usize>([u8; N]);

#[cfg(any(feature = "client", feature = "server"))]
impl<const N: usize> Wiped<N> {
    pub(crate) const fn new() -> Self {
        Self([0; N])
    }
}

#[cfg(any(feature = "client", feature = "server"))]
impl<const N: usize> core::ops::Deref for Wiped<N> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.0
    }
}

#[cfg(any(feature = "client", feature = "server"))]
impl<const N: usize> core::ops::DerefMut for Wiped<N> {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

#[cfg(all(feature = "crypto", any(feature = "client", feature = "server")))]
impl<const N: usize> Drop for Wiped<N> {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.0.zeroize();
    }
}

/// The long-lived symmetric keys of one device.
///
/// Every entry is a [`Key`], so one ring serves suite 0, suite 1 and suite 2 without the
/// caller choosing a width at compile time.
#[derive(Debug, Clone, Default)]
pub struct KeyRing {
    /// Global unicast encryption key.
    pub guek: Option<Key>,
    /// Global broadcast encryption key.
    pub gbek: Option<Key>,
    /// Authentication key. Authenticated as additional data, never used as a cipher key.
    pub gak: Option<Key>,
    /// Key-encrypting key, also called the master key.
    pub kek: Option<Key>,
}

impl KeyRing {
    /// A ring with the two 128-bit keys an ordinary suite-0 association needs.
    #[must_use]
    pub const fn new(guek: [u8; 16], gak: [u8; 16]) -> Self {
        Self { guek: Some(Key::new(guek)), gak: Some(Key::new(gak)), gbek: None, kek: None }
    }

    /// A ring with the two 256-bit keys a suite-2 association needs.
    #[must_use]
    pub const fn new_256(guek: [u8; 32], gak: [u8; 32]) -> Self {
        Self { guek: Some(Key::new_256(guek)), gak: Some(Key::new_256(gak)), gbek: None, kek: None }
    }

    /// The key for a usage, if the ring holds it.
    #[must_use]
    pub fn get(&self, usage: KeyUsage) -> Option<&[u8]> {
        let slot = match usage {
            KeyUsage::GlobalUnicastEncryption => self.guek.as_ref(),
            KeyUsage::GlobalBroadcastEncryption => self.gbek.as_ref(),
            KeyUsage::Authentication => self.gak.as_ref(),
            KeyUsage::KeyEncrypting => self.kek.as_ref(),
        };
        slot.map(Key::expose)
    }

    /// Install a key for a usage.
    pub fn set(&mut self, usage: KeyUsage, key: Key) {
        match usage {
            KeyUsage::GlobalUnicastEncryption => self.guek = Some(key),
            KeyUsage::GlobalBroadcastEncryption => self.gbek = Some(key),
            KeyUsage::Authentication => self.gak = Some(key),
            KeyUsage::KeyEncrypting => self.kek = Some(key),
        }
    }
}

/// Build the twelve-byte GCM nonce: system title, then invocation counter.
#[must_use]
pub const fn nonce(system_title: &SystemTitle, invocation_counter: u32) -> [u8; 12] {
    let t = system_title.0;
    let c = invocation_counter.to_be_bytes();
    [t[0], t[1], t[2], t[3], t[4], t[5], t[6], t[7], c[0], c[1], c[2], c[3]]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_nonce_is_the_title_then_the_counter() {
        let st = SystemTitle::new([0x4D, 0x4D, 0x4D, 0x00, 0x00, 0xBC, 0x61, 0x4E]);
        assert_eq!(
            nonce(&st, 0x0000_0001),
            [0x4D, 0x4D, 0x4D, 0x00, 0x00, 0xBC, 0x61, 0x4E, 0x00, 0x00, 0x00, 0x01]
        );
    }

    #[test]
    fn a_system_title_shows_its_manufacturer() {
        let st = SystemTitle::new(*b"MMM\x00\x00\xbcaN");
        assert_eq!(st.manufacturer(), Some("MMM"));
    }

    #[test]
    fn a_secret_does_not_print_itself() {
        #[cfg(feature = "std")]
        {
            use std::format;
            let s = Key::new([0xAAu8; 16]);
            assert_eq!(format!("{s:?}"), "[REDACTED]");
            let ring = KeyRing::new([1; 16], [2; 16]);
            let printed = format!("{ring:?}");
            assert!(!printed.contains('1'), "no key bytes in a Debug rendering: {printed}");
            assert_eq!(format!("{:?}", KeyRef::Raw(&[0xAB; 4])), "Raw([REDACTED])");
        }
    }

    /// Suite 2 is 256-bit AES-GCM, and the ring has to be able to hold the key or the
    /// suite is unreachable however completely the provider implements it.
    #[test]
    fn a_ring_holds_keys_of_both_suite_widths() {
        let ring = KeyRing::new_256([7; 32], [8; 32]);
        assert_eq!(ring.get(KeyUsage::GlobalUnicastEncryption).map(<[u8]>::len), Some(32));
        let ring = KeyRing::new([7; 16], [8; 16]);
        assert_eq!(ring.get(KeyUsage::Authentication).map(<[u8]>::len), Some(16));
        // And a length no suite defines is refused rather than padded.
        assert!(Key::from_slice(&[0u8; 24]).is_err());
        assert!(Key::from_slice(&[0u8; 32]).is_ok());
    }
}
