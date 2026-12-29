//! Access rights, in both of the shapes the Blue Book has given them.
//!
//! Version 3 of Association LN replaced the version 0–2 enumerations with bit strings,
//! and added flags for whether a request or a response must be authenticated, encrypted
//! or digitally signed. A client that reads a version 3 object list as though it were
//! version 2 sees "write only" where the meter said "read, authenticated response".

use crate::axdr::{Data, Seq};
use crate::codec::{Error, ErrorKind, Result};
use crate::obis::Obis;

bitflags::bitflags! {
    /// Version 3 attribute access, as a bit string.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct AttributeAccess: u8 {
        /// The attribute may be read.
        const READ = 0x01;
        /// The attribute may be written.
        const WRITE = 0x02;
        /// A request must be authenticated.
        const AUTHENTICATED_REQUEST = 0x04;
        /// A request must be encrypted.
        const ENCRYPTED_REQUEST = 0x08;
        /// A request must be digitally signed.
        const DIGITALLY_SIGNED_REQUEST = 0x10;
        /// The response will be authenticated.
        const AUTHENTICATED_RESPONSE = 0x20;
        /// The response will be encrypted.
        const ENCRYPTED_RESPONSE = 0x40;
        /// The response will be digitally signed.
        const DIGITALLY_SIGNED_RESPONSE = 0x80;
    }
}

bitflags::bitflags! {
    /// Version 3 method access, as a bit string.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
    pub struct MethodAccess: u8 {
        /// The method may be invoked.
        const ACCESS = 0x01;
        /// A request must be authenticated.
        const AUTHENTICATED_REQUEST = 0x04;
        /// A request must be encrypted.
        const ENCRYPTED_REQUEST = 0x08;
        /// A request must be digitally signed.
        const DIGITALLY_SIGNED_REQUEST = 0x10;
        /// The response will be authenticated.
        const AUTHENTICATED_RESPONSE = 0x20;
        /// The response will be encrypted.
        const ENCRYPTED_RESPONSE = 0x40;
        /// The response will be digitally signed.
        const DIGITALLY_SIGNED_RESPONSE = 0x80;
    }
}

impl AttributeAccess {
    /// The version 0–2 enumeration as version 3 flags.
    #[must_use]
    pub const fn from_legacy(mode: u8) -> Self {
        match mode {
            1 => Self::READ,
            2 => Self::WRITE,
            3 => Self::from_bits_truncate(Self::READ.bits() | Self::WRITE.bits()),
            4 => Self::from_bits_truncate(Self::READ.bits() | Self::AUTHENTICATED_REQUEST.bits()),
            5 => Self::from_bits_truncate(Self::WRITE.bits() | Self::AUTHENTICATED_REQUEST.bits()),
            6 => Self::from_bits_truncate(
                Self::READ.bits() | Self::WRITE.bits() | Self::AUTHENTICATED_REQUEST.bits(),
            ),
            _ => Self::empty(),
        }
    }
}

impl MethodAccess {
    /// The version 0–2 enumeration as version 3 flags.
    #[must_use]
    pub const fn from_legacy(mode: u8) -> Self {
        match mode {
            1 => Self::ACCESS,
            2 => Self::from_bits_truncate(Self::ACCESS.bits() | Self::AUTHENTICATED_REQUEST.bits()),
            _ => Self::empty(),
        }
    }
}

/// Which version of Association LN an object list came from.
///
/// It decides how the access rights inside it are encoded, and it is not guessable from
/// the bytes: a single byte is a legacy enumeration in version 2 and a one-byte bit
/// string in version 3, and both are legal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssociationVersion {
    /// Versions 0 to 2: access modes are enumerations.
    Legacy,
    /// Version 3: access modes are bit strings.
    V3,
}

/// One attribute's rights.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttributeRight {
    /// Which attribute.
    pub attribute_id: i8,
    /// What may be done with it.
    pub access: AttributeAccess,
    /// True when the server lists selective-access selectors for it.
    pub has_selectors: bool,
}

/// One method's rights.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MethodRight {
    /// Which method.
    pub method_id: i8,
    /// What may be done with it.
    pub access: MethodAccess,
}

/// One entry of an association's object list.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ObjectListEntry<'a> {
    /// Which class.
    pub class_id: u16,
    /// Which version of it.
    pub version: u8,
    /// The object's logical name.
    pub logical_name: Obis,
    /// The raw access-rights structure, decoded on demand.
    pub access_rights: Option<Data<'a>>,
}

const fn bad() -> Error {
    Error::new(ErrorKind::InvalidValue, 0)
}

/// The access mode of one attribute or method as a byte.
///
/// Version 3 is written as a bit string by some servers and as a byte by others. Only a bit
/// string of eight bits is accepted: which flags a shorter one leaves out is not known.
fn access_mode(mode: &Data<'_>, version: AssociationVersion) -> Result<u8> {
    match (mode, version) {
        (Data::BitString(b), AssociationVersion::V3) if b.len() == 8 => Ok(b.to_u32() as u8),
        // The first versions say only whether a method may be invoked.
        (Data::Boolean(b), AssociationVersion::Legacy) => Ok(u8::from(*b)),
        _ => mode.as_u64().and_then(|v| u8::try_from(v).ok()).ok_or_else(bad),
    }
}

impl<'a> ObjectListEntry<'a> {
    /// Decode one `object_list_element` structure.
    ///
    /// The shape is `{ class_id, version, logical_name, access_rights }`, where the
    /// last field is `{ attribute_access, method_access }` and may be missing.
    pub fn from_data(d: &Data<'a>) -> Result<Self> {
        let s = d.as_structure().ok_or_else(bad)?;
        Ok(Self {
            class_id: s.get(0)?.as_u64().and_then(|v| u16::try_from(v).ok()).ok_or_else(bad)?,
            version: s.get(1)?.as_u64().and_then(|v| u8::try_from(v).ok()).ok_or_else(bad)?,
            logical_name: s.get(2)?.as_obis().ok_or_else(bad)?,
            access_rights: if s.len() > 3 { Some(s.get(3)?) } else { None },
        })
    }

    /// Visit the entries of list `which` of the access rights: `{ id, mode, .. }`.
    fn for_each_right(
        &self,
        which: usize,
        version: AssociationVersion,
        mut f: impl FnMut(i8, u8, &Seq<'a>) -> Result<()>,
    ) -> Result<()> {
        let Some(rights) = self.access_rights else { return Ok(()) };
        let list = rights.field(which)?.as_array().ok_or_else(bad)?;
        for entry in &list {
            let entry = entry?.as_structure().ok_or_else(bad)?;
            let id = entry.get(0)?.as_i64().and_then(|v| i8::try_from(v).ok()).ok_or_else(bad)?;
            f(id, access_mode(&entry.get(1)?, version)?, &entry)?;
        }
        Ok(())
    }

    /// Visit the attribute rights, decoded for the given association version.
    ///
    /// An entry without access rights has none to visit.
    ///
    /// # Errors
    /// When the rights are there but malformed, or when `f` fails.
    pub fn for_each_attribute_right(
        &self,
        version: AssociationVersion,
        mut f: impl FnMut(AttributeRight) -> Result<()>,
    ) -> Result<()> {
        self.for_each_right(0, version, |attribute_id, mode, entry| {
            let access = match version {
                AssociationVersion::Legacy => AttributeAccess::from_legacy(mode),
                AssociationVersion::V3 => AttributeAccess::from_bits_retain(mode),
            };
            let has_selectors = entry.len() > 2 && !matches!(entry.get(2)?, Data::Null);
            f(AttributeRight { attribute_id, access, has_selectors })
        })
    }

    /// Visit the method rights; see [`Self::for_each_attribute_right`].
    pub fn for_each_method_right(
        &self,
        version: AssociationVersion,
        mut f: impl FnMut(MethodRight) -> Result<()>,
    ) -> Result<()> {
        self.for_each_right(1, version, |method_id, mode, _| {
            let access = match version {
                AssociationVersion::Legacy => MethodAccess::from_legacy(mode),
                AssociationVersion::V3 => MethodAccess::from_bits_truncate(mode),
            };
            f(MethodRight { method_id, access })
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::Decode;

    #[test]
    fn version_three_flags_are_the_bits_the_standard_numbers() {
        assert_eq!(AttributeAccess::READ.bits(), 1);
        assert_eq!(AttributeAccess::WRITE.bits(), 2);
        assert_eq!(AttributeAccess::AUTHENTICATED_REQUEST.bits(), 4);
        assert_eq!(AttributeAccess::DIGITALLY_SIGNED_RESPONSE.bits(), 128);
        assert_eq!(MethodAccess::ACCESS.bits(), 1);
        assert_eq!(MethodAccess::AUTHENTICATED_REQUEST.bits(), 4);
    }

    #[test]
    fn the_legacy_enumeration_maps_onto_the_same_flags() {
        assert_eq!(AttributeAccess::from_legacy(1), AttributeAccess::READ);
        assert_eq!(AttributeAccess::from_legacy(3), AttributeAccess::READ | AttributeAccess::WRITE);
        assert_eq!(
            AttributeAccess::from_legacy(4),
            AttributeAccess::READ | AttributeAccess::AUTHENTICATED_REQUEST
        );
        assert_eq!(AttributeAccess::from_legacy(0), AttributeAccess::empty());
    }

    #[test]
    fn an_object_list_entry_decodes() {
        // structure { long-unsigned 3, unsigned 0, octet-string 1-0:1.8.0*255,
        //             structure { array {}, array {} } }
        let raw = [
            0x02, 0x04, //
            0x12, 0x00, 0x03, //
            0x11, 0x00, //
            0x09, 0x06, 1, 0, 1, 8, 0, 255, //
            0x02, 0x02, 0x01, 0x00, 0x01, 0x00,
        ];
        let d = Data::from_bytes(&raw).unwrap();
        let e = ObjectListEntry::from_data(&d).unwrap();
        assert_eq!(e.class_id, 3);
        assert_eq!(e.version, 0);
        assert_eq!(e.logical_name, Obis::new(1, 0, 1, 8, 0, 255));
        assert!(e.access_rights.is_some());
    }

    #[test]
    fn attribute_rights_decode_in_both_shapes() {
        // access_rights { attribute_access { { 2, 3, null }, { 3, 1, null } }, method_access {} }
        let raw = [
            0x02, 0x04, //
            0x12, 0x00, 0x03, 0x11, 0x00, 0x09, 0x06, 1, 0, 1, 8, 0, 255, //
            0x02, 0x02, //
            0x01, 0x02, //
            0x02, 0x03, 0x0F, 0x02, 0x16, 0x03, 0x00, //
            0x02, 0x03, 0x0F, 0x03, 0x16, 0x01, 0x00, //
            0x01, 0x00,
        ];
        let d = Data::from_bytes(&raw).unwrap();
        let e = ObjectListEntry::from_data(&d).unwrap();
        let mut got = alloc::vec::Vec::new();
        e.for_each_attribute_right(AssociationVersion::Legacy, |r| {
            got.push((r.attribute_id, r.access));
            Ok(())
        })
        .unwrap();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].0, 2);
        assert_eq!(got[0].1, AttributeAccess::READ | AttributeAccess::WRITE);
        assert_eq!(got[1].1, AttributeAccess::READ);
    }

    /// An entry for a data object with one attribute entry and one method entry, whose
    /// access modes are the given encoded values.
    fn entry(attribute_mode: &[u8], method_mode: &[u8]) -> alloc::vec::Vec<u8> {
        let mut raw = alloc::vec![0x02, 0x04, 0x12, 0x00, 0x01, 0x11, 0x00, 0x09, 0x06, 0, 0, 96, 1, 0, 255];
        raw.extend([0x02, 0x02, 0x01, 0x01, 0x02, 0x03, 0x0F, 0x02]);
        raw.extend(attribute_mode);
        raw.extend([0x00, 0x01, 0x01, 0x02, 0x02, 0x0F, 0x01]);
        raw.extend(method_mode);
        raw
    }

    fn rights(raw: &[u8], version: AssociationVersion) -> Result<(AttributeAccess, MethodAccess)> {
        let e = ObjectListEntry::from_data(&Data::from_bytes(raw)?)?;
        let mut got = (AttributeAccess::empty(), MethodAccess::empty());
        e.for_each_attribute_right(version, |r| {
            assert_eq!((r.attribute_id, r.has_selectors), (2, false));
            got.0 = r.access;
            Ok(())
        })?;
        e.for_each_method_right(version, |r| {
            assert_eq!(r.method_id, 1);
            got.1 = r.access;
            Ok(())
        })?;
        Ok(got)
    }

    #[test]
    fn version_three_modes_decode_from_a_bit_string_and_from_a_byte() {
        let expected = (AttributeAccess::READ | AttributeAccess::WRITE, MethodAccess::ACCESS);
        let (bits, byte) =
            (entry(&[0x04, 0x08, 0x03], &[0x04, 0x08, 0x01]), entry(&[0x16, 0x03], &[0x16, 0x01]));
        assert_eq!(rights(&bits, AssociationVersion::V3), Ok(expected));
        assert_eq!(rights(&byte, AssociationVersion::V3), Ok(expected));
    }

    #[test]
    fn legacy_method_modes_may_be_boolean() {
        let raw = entry(&[0x16, 0x01], &[0x03, 0x01]);
        assert_eq!(
            rights(&raw, AssociationVersion::Legacy),
            Ok((AttributeAccess::READ, MethodAccess::ACCESS))
        );
    }

    /// An access right that cannot be read is an error, not "no access".
    #[test]
    fn malformed_rights_are_refused() {
        for mode in [&[0x04, 0x03, 0xC0][..], &[0x00], &[0x12, 0x01, 0x00]] {
            let e = rights(&entry(mode, &[0x16, 0x01]), AssociationVersion::V3).unwrap_err();
            assert_eq!(e.kind, ErrorKind::InvalidValue);
        }
        // The rights are an integer, not a structure.
        let raw = [0x02, 0x04, 0x12, 0, 1, 0x11, 0, 0x09, 6, 0, 0, 96, 1, 0, 255, 0x11, 0x07];
        assert!(rights(&raw, AssociationVersion::V3).is_err());
    }
}
