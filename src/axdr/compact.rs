//! Compact arrays — the same values, with the type written once.
//!
//! A compact array (tag 19) carries a *type description* followed by the raw contents
//! of every element, with no per-value tags. It is how a profile buffer of ten thousand
//! rows is transferred without repeating the same twelve tag bytes ten thousand times,
//! and it is the encoding most often got wrong, because the description is itself a
//! recursive structure and the contents cannot be walked without it.

use crate::codec::{Error, ErrorKind, Reader, Result, Writer};

use super::data::{Data, DataTag, MAX_DEPTH};

/// The shape of every element of a compact array.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypeDesc<'a> {
    /// A single value of this type.
    Scalar(DataTag),
    /// A fixed-length repetition of one type.
    Array {
        /// How many elements.
        len: u16,
        /// The element's own description.
        elem: &'a [u8],
    },
    /// A record of differently-typed fields.
    Structure {
        /// How many fields.
        count: usize,
        /// The fields' descriptions, concatenated.
        fields: &'a [u8],
    },
}

impl<'a> TypeDesc<'a> {
    /// Parse one type description.
    ///
    /// A description is itself a recursive structure, so it carries the same depth
    /// budget as the values it describes. Without one, `structure { structure { ... } }`
    /// repeated once per input byte is a stack overflow, and the description is read
    /// straight off the wire before anything has been authenticated.
    pub fn parse(r: &mut Reader<'a>) -> Result<Self> {
        Self::parse_at(r, 0)
    }

    fn parse_at(r: &mut Reader<'a>, depth: u8) -> Result<Self> {
        if depth >= MAX_DEPTH {
            return Err(r.err(ErrorKind::DepthExceeded));
        }
        let tag_byte = r.u8()?;
        let tag = DataTag::from_u8(tag_byte).ok_or_else(|| r.err_back(ErrorKind::InvalidTag(tag_byte), 1))?;
        match tag {
            DataTag::Array => {
                let len = r.u16()?;
                let start = r.offset();
                let mut probe = Reader::with_base(r.rest(), start);
                Self::skip_at(&mut probe, depth + 1)?;
                let elem = r.take(probe.consumed())?;
                Ok(Self::Array { len, elem })
            }
            DataTag::Structure => {
                let count = r.length()?;
                let start = r.offset();
                let mut probe = Reader::with_base(r.rest(), start);
                for _ in 0..count {
                    Self::skip_at(&mut probe, depth + 1)?;
                }
                let fields = r.take(probe.consumed())?;
                Ok(Self::Structure { count, fields })
            }
            DataTag::CompactArray => Err(r.err_back(ErrorKind::InvalidTag(tag_byte), 1)),
            other => Ok(Self::Scalar(other)),
        }
    }

    /// Walk one type description without building it.
    pub fn skip(r: &mut Reader<'a>) -> Result<()> {
        Self::skip_at(r, 0)
    }

    fn skip_at(r: &mut Reader<'a>, depth: u8) -> Result<()> {
        Self::parse_at(r, depth).map(|_| ())
    }

    /// What visiting one value of this shape costs, without the values inside it: one step,
    /// and one for each description byte that has to be parsed again to go on.
    const fn cost(&self) -> usize {
        match self {
            Self::Scalar(_) => 1,
            Self::Array { elem: inner, .. } | Self::Structure { fields: inner, .. } => {
                inner.len().saturating_add(1)
            }
        }
    }

    /// The number of leaf values one element of this shape expands to.
    ///
    /// The count is checked at every step: a description may nest arrays of 65 535
    /// elements, and the product of a few of those overflows a `usize` long before it
    /// describes anything a meter could send.
    pub fn leaf_count(&self) -> Result<usize> {
        self.leaf_count_at(0)
    }

    fn leaf_count_at(&self, depth: u8) -> Result<usize> {
        if depth >= MAX_DEPTH {
            return Err(Error::new(ErrorKind::DepthExceeded, 0));
        }
        let overflow = || Error::new(ErrorKind::InvalidLength, 0);
        Ok(match *self {
            Self::Scalar(_) => 1,
            Self::Array { len, elem } => {
                let inner = Self::parse_at(&mut Reader::new(elem), depth + 1)?;
                usize::from(len).checked_mul(inner.leaf_count_at(depth + 1)?).ok_or_else(overflow)?
            }
            Self::Structure { count, fields } => {
                let mut r = Reader::new(fields);
                let mut n = 0usize;
                for _ in 0..count {
                    let field = Self::parse_at(&mut r, depth + 1)?;
                    n = n.checked_add(field.leaf_count_at(depth + 1)?).ok_or_else(overflow)?;
                }
                n
            }
        })
    }
}

/// One value out of a compact array, with where it sat.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct CompactLeaf<'a> {
    /// The index of the top-level element this leaf belongs to.
    pub row: usize,
    /// The index of this leaf within its element, counting flattened leaves.
    pub column: usize,
    /// The value.
    pub value: Data<'a>,
}

/// A borrowed compact array: a type description and the raw contents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactArray<'a> {
    desc: &'a [u8],
    contents: &'a [u8],
    /// Where the description sits in the frame, for error offsets.
    desc_base: usize,
    /// Where the contents sit in the frame. Kept apart from `desc_base` so an error in
    /// the contents does not report a position inside the description.
    contents_base: usize,
    depth: u8,
}

impl<'a> CompactArray<'a> {
    /// The raw contents.
    #[must_use]
    pub const fn contents(&self) -> &'a [u8] {
        self.contents
    }

    /// How many bytes the description and the contents take.
    const fn encoded_len(&self) -> usize {
        self.desc.len().saturating_add(self.contents.len())
    }

    /// A reader over the contents, reporting offsets in the frame.
    pub(crate) fn contents_reader(&self) -> Reader<'a> {
        Reader::with_base(self.contents, self.contents_base)
    }

    /// The parsed type description.
    pub fn description(&self) -> Result<TypeDesc<'a>> {
        TypeDesc::parse_at(&mut Reader::with_base(self.desc, self.desc_base), self.depth)
    }

    /// How many leaf values one row expands to.
    pub fn row_len(&self) -> Result<usize> {
        self.description()?.leaf_count()
    }

    /// Visit every leaf value in order.
    ///
    /// The contents are walked once and nothing is allocated.
    ///
    /// # Errors
    /// [`ErrorKind::WorkExceeded`] when the description asks for far more values than the
    /// contents have bytes. Some leaves may have been visited by then.
    pub fn for_each_leaf(&self, mut f: impl FnMut(CompactLeaf<'a>) -> Result<()>) -> Result<()> {
        let desc = self.description()?;
        let mut contents = self.contents_reader();
        let mut row = 0usize;
        let mut budget = Budget::new(self.encoded_len());
        while !contents.is_empty() {
            let before = contents.offset();
            let mut column = 0usize;
            walk(&mut contents, &desc, self.depth, &mut budget, &mut |value| {
                let leaf = CompactLeaf { row, column, value };
                column += 1;
                f(leaf)
            })?;
            ensure_progress(&contents, before)?;
            row += 1;
        }
        Ok(())
    }

    /// How many rows the contents hold.
    ///
    /// Requires walking the contents, because a row containing a string has no fixed
    /// length. `O(n)` and allocation-free.
    pub fn row_count(&self) -> Result<usize> {
        let desc = self.description()?;
        let mut contents = self.contents_reader();
        let mut rows = 0;
        let mut budget = Budget::new(self.encoded_len());
        while !contents.is_empty() {
            let before = contents.offset();
            walk(&mut contents, &desc, self.depth, &mut budget, &mut |_| Ok(()))?;
            ensure_progress(&contents, before)?;
            rows += 1;
        }
        Ok(rows)
    }

    pub(super) fn decode_body(r: &mut Reader<'a>, depth: u8) -> Result<Self> {
        if depth >= MAX_DEPTH {
            return Err(r.err(ErrorKind::DepthExceeded));
        }
        let desc_base = r.offset();
        let mut probe = Reader::with_base(r.rest(), desc_base);
        TypeDesc::skip_at(&mut probe, depth)?;
        let desc = r.take(probe.consumed())?;
        let len = r.length()?;
        let contents_base = r.offset();
        let contents = r.take(len)?;
        Ok(Self { desc, contents, desc_base, contents_base, depth })
    }

    pub(super) fn skip_body(r: &mut Reader<'a>, depth: u8) -> Result<()> {
        Self::decode_body(r, depth).map(|_| ())
    }

    pub(super) fn encode_body(&self, w: &mut dyn Writer) -> Result<()> {
        w.write_bytes(self.desc)?;
        w.write_length_prefixed(self.contents)
    }

    /// Expand into owned rows, preserving the nesting the description describes.
    ///
    /// # Errors
    /// [`ErrorKind::WorkExceeded`] when the description asks for far more values than the
    /// contents have bytes.
    #[cfg(feature = "alloc")]
    pub fn to_rows(&self) -> Result<alloc::vec::Vec<super::DataBuf>> {
        self.rows_within(&mut Budget::new(self.encoded_len()))
    }

    #[cfg(feature = "alloc")]
    pub(super) fn rows_within(&self, budget: &mut Budget) -> Result<alloc::vec::Vec<super::DataBuf>> {
        let desc = self.description()?;
        let mut contents = self.contents_reader();
        let mut out = alloc::vec::Vec::new();
        while !contents.is_empty() {
            let before = contents.offset();
            out.push(build(&mut contents, &desc, self.depth, budget)?);
            ensure_progress(&contents, before)?;
        }
        Ok(out)
    }
}

/// The steps that remain for expanding one value.
///
/// A type description multiplies, so its size says nothing about the work it asks for. One
/// step is charged for each value produced and for each description byte read again. A value
/// may take [`Budget::PER_BYTE`] steps for each byte it is encoded in; a real compact array
/// takes about three. `null-data` is what can go beyond it, as it takes no bytes.
pub(super) struct Budget(usize);

impl Budget {
    const PER_BYTE: usize = 16;

    /// The budget of one value that is `encoded_len` bytes long.
    pub(super) const fn new(encoded_len: usize) -> Self {
        Self(encoded_len.saturating_add(16).saturating_mul(Self::PER_BYTE))
    }

    pub(super) fn spend(&mut self, steps: usize, offset: usize) -> Result<()> {
        self.0 = self.0.checked_sub(steps).ok_or_else(|| Error::new(ErrorKind::WorkExceeded, offset))?;
        Ok(())
    }
}

/// Refuse a description that consumes no bytes per row.
///
/// `null-data`, `dont-care`, an array of zero elements and a structure of no fields all
/// decode without reading anything. A row of those against a non-empty contents field
/// would be decoded forever — and, in [`CompactArray::to_rows`], allocated forever. The
/// contents cannot be divided into rows at all in that case, so it is a malformed value
/// rather than a very large one.
fn ensure_progress(contents: &Reader<'_>, before: usize) -> Result<()> {
    if contents.offset() == before {
        return Err(contents.err(ErrorKind::InvalidValue));
    }
    Ok(())
}

fn walk<'a>(
    contents: &mut Reader<'a>,
    desc: &TypeDesc<'_>,
    depth: u8,
    budget: &mut Budget,
    f: &mut dyn FnMut(Data<'a>) -> Result<()>,
) -> Result<()> {
    if depth >= MAX_DEPTH {
        return Err(contents.err(ErrorKind::DepthExceeded));
    }
    budget.spend(desc.cost(), contents.offset())?;
    match *desc {
        TypeDesc::Scalar(tag) => f(Data::decode_scalar(contents, tag)?),
        TypeDesc::Array { len, elem } => {
            let inner = TypeDesc::parse(&mut Reader::new(elem))?;
            for _ in 0..len {
                walk(contents, &inner, depth + 1, budget, f)?;
            }
            Ok(())
        }
        TypeDesc::Structure { count, fields } => {
            let mut dr = Reader::new(fields);
            for _ in 0..count {
                let inner = TypeDesc::parse(&mut dr)?;
                walk(contents, &inner, depth + 1, budget, f)?;
            }
            Ok(())
        }
    }
}

#[cfg(feature = "alloc")]
fn build(
    contents: &mut Reader<'_>,
    desc: &TypeDesc<'_>,
    depth: u8,
    budget: &mut Budget,
) -> Result<super::DataBuf> {
    use super::DataBuf;
    if depth >= MAX_DEPTH {
        return Err(contents.err(ErrorKind::DepthExceeded));
    }
    budget.spend(desc.cost(), contents.offset())?;
    Ok(match *desc {
        TypeDesc::Scalar(tag) => DataBuf::from_scalar(&Data::decode_scalar(contents, tag)?),
        TypeDesc::Array { len, elem } => {
            let inner = TypeDesc::parse(&mut Reader::new(elem))?;
            let mut v = alloc::vec::Vec::new();
            for _ in 0..len {
                v.push(build(contents, &inner, depth + 1, budget)?);
            }
            DataBuf::Array(v)
        }
        TypeDesc::Structure { count, fields } => {
            let mut dr = Reader::new(fields);
            let mut v = alloc::vec::Vec::new();
            for _ in 0..count {
                let inner = TypeDesc::parse(&mut dr)?;
                v.push(build(contents, &inner, depth + 1, budget)?);
            }
            DataBuf::Structure(v)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::Decode;

    fn compact(bytes: &[u8]) -> CompactArray<'_> {
        let Data::CompactArray(c) = Data::from_bytes(bytes).unwrap() else { panic!("not a compact array") };
        c
    }

    /// `structure { array 65535 of structure { array 0 of structure { n nulls } }, unsigned }`:
    /// no leaf before the last field, and `n` description bytes behind each element.
    #[test]
    fn reading_a_description_again_is_charged() {
        const N: usize = 20_000;
        let [_, _, hi, lo] = (N as u32).to_be_bytes();
        let mut bytes = alloc::vec![19, 2, 2, 1, 0xFF, 0xFF, 2, 2, 1, 0, 0, 2, 0x82, hi, lo];
        bytes.extend(core::iter::repeat_n(0u8, N));
        bytes.extend([0, 17, 1, 1]);
        assert_eq!(bytes.len(), 20_019);
        let c = compact(&bytes);

        // The steps are what is bounded, so count them.
        let desc = c.description().unwrap();
        let mut budget = Budget::new(c.encoded_len());
        let allowed = budget.0;
        assert!(allowed <= 17 * bytes.len());
        let mut contents = Reader::new(c.contents);
        let e = walk(&mut contents, &desc, 0, &mut budget, &mut |_| Ok(())).unwrap_err();
        assert_eq!(e.kind, ErrorKind::WorkExceeded);

        assert_eq!(c.row_count().unwrap_err().kind, ErrorKind::WorkExceeded);
        assert_eq!(c.for_each_leaf(|_| Ok(())).unwrap_err().kind, ErrorKind::WorkExceeded);
        #[cfg(feature = "alloc")]
        assert_eq!(c.to_rows().unwrap_err().kind, ErrorKind::WorkExceeded);
    }

    #[test]
    fn the_leaves_visited_are_bounded_by_the_encoded_size() {
        // structure { array 65535 of null-data, unsigned }, one row.
        let bytes = [19, 2, 2, 1, 0xFF, 0xFF, 0, 17, 1, 1];
        let mut leaves = 0usize;
        let e = compact(&bytes)
            .for_each_leaf(|_| {
                leaves += 1;
                Ok(())
            })
            .unwrap_err();
        assert_eq!(e.kind, ErrorKind::WorkExceeded);
        assert!(leaves <= 16 * (bytes.len() + 16), "{leaves} leaves from {} bytes", bytes.len());
    }
}
