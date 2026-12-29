//! Profile generic: selective access and typed rows.

use super::SelectiveAccess;
use crate::axdr::{CompactArray, Data, DateTime, Seq, SeqIter, TypeDesc};
use crate::codec::{Decode, Encode, Error, ErrorKind, Reader, Result, Writer};
use crate::obis::Obis;

/// One column of a profile: which attribute of which object it captures.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CaptureObject {
    /// The class of the captured object.
    pub class_id: u16,
    /// Its logical name.
    pub logical_name: Obis,
    /// Which of its attributes was captured.
    pub attribute_index: i8,
    /// Which element of a structured attribute, or 0 for the whole thing.
    pub data_index: u16,
}

impl CaptureObject {
    /// A capture object.
    #[must_use]
    pub const fn new(class_id: u16, logical_name: Obis, attribute_index: i8, data_index: u16) -> Self {
        Self { class_id, logical_name, attribute_index, data_index }
    }

    /// The clock's time attribute, which is what nearly every profile sorts by.
    #[must_use]
    pub const fn clock() -> Self {
        Self::new(8, Obis::new(0, 0, 1, 0, 0, 255), 2, 0)
    }

    /// True for the time of a clock object, whatever its logical name.
    #[must_use]
    pub const fn is_clock_time(&self) -> bool {
        self.class_id == 8 && self.attribute_index == 2
    }

    /// The entries of a `capture_objects` attribute, in column order.
    ///
    /// # Errors
    /// When `attribute` is not an array. A malformed entry is an error item.
    pub fn list<'a>(attribute: &Data<'a>) -> Result<impl ExactSizeIterator<Item = Result<Self>> + use<'a>> {
        let entries = attribute.as_array().ok_or_else(|| Error::new(ErrorKind::InvalidValue, 0))?;
        Ok(entries.iter().map(|e| Self::from_data(&e?)))
    }

    /// Decode one `capture_object_definition` structure.
    pub fn from_data(d: &Data<'_>) -> Result<Self> {
        let s = d.as_structure().ok_or_else(|| Error::new(ErrorKind::InvalidValue, 0))?;
        let bad = || Error::new(ErrorKind::InvalidValue, 0);
        Ok(Self {
            class_id: u16::try_from(s.get(0)?.as_u64().ok_or_else(bad)?).map_err(|_| bad())?,
            logical_name: s.get(1)?.as_obis().ok_or_else(bad)?,
            attribute_index: i8::try_from(s.get(2)?.as_i64().ok_or_else(bad)?).map_err(|_| bad())?,
            data_index: u16::try_from(s.get(3)?.as_u64().ok_or_else(bad)?).map_err(|_| bad())?,
        })
    }
}

impl Encode for CaptureObject {
    fn encode(&self, w: &mut dyn Writer) -> Result<()> {
        w.write_bytes(&[0x02, 0x04])?;
        w.write_bytes(&[0x12])?;
        w.write_u16(self.class_id)?;
        w.write_bytes(&[0x09, 0x06])?;
        w.write_bytes(self.logical_name.as_bytes())?;
        w.write_bytes(&[0x0F, self.attribute_index as u8])?;
        w.write_bytes(&[0x12])?;
        w.write_u16(self.data_index)
    }
}

/// Read the rows whose sort value falls in a range — selector 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RangeDescriptor {
    /// Which captured value the range applies to. Almost always the clock.
    pub restricting_object: CaptureObject,
    /// The first value to include.
    pub from: DateTime,
    /// The last value to include.
    pub to: DateTime,
}

impl RangeDescriptor {
    /// A range over the clock, which is what a load-profile read wants.
    #[must_use]
    pub const fn by_clock(from: DateTime, to: DateTime) -> Self {
        Self { restricting_object: CaptureObject::clock(), from, to }
    }

    /// The selective access descriptor this range becomes.
    pub fn to_selective_access<'b>(&self, buf: &'b mut [u8]) -> Result<SelectiveAccess<'b>> {
        let mut w = crate::codec::SliceWriter::new(buf);
        // structure { restricting_object, from, to, selected_values }
        w.write_bytes(&[0x02, 0x04])?;
        self.restricting_object.encode(&mut w)?;
        w.write_bytes(&[0x09, 0x0C])?;
        w.write_bytes(&self.from.to_bytes())?;
        w.write_bytes(&[0x09, 0x0C])?;
        w.write_bytes(&self.to.to_bytes())?;
        // An empty array selects every captured column.
        w.write_bytes(&[0x01, 0x00])?;
        let n = w.written();
        let parameters = Data::from_bytes(&buf[..n])?;
        Ok(SelectiveAccess { selector: 1, parameters })
    }
}

/// Read rows by their position in the buffer — selector 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EntryDescriptor {
    /// The first entry, counting from one.
    pub from_entry: u32,
    /// The last entry; zero means "to the end".
    pub to_entry: u32,
    /// The first column, counting from one.
    pub from_value: u16,
    /// The last column; zero means "every column".
    pub to_value: u16,
}

impl EntryDescriptor {
    /// Every column of a range of entries.
    #[must_use]
    pub const fn entries(from: u32, to: u32) -> Self {
        Self { from_entry: from, to_entry: to, from_value: 1, to_value: 0 }
    }

    /// The selective access descriptor this becomes.
    pub fn to_selective_access<'b>(&self, buf: &'b mut [u8]) -> Result<SelectiveAccess<'b>> {
        let mut w = crate::codec::SliceWriter::new(buf);
        w.write_bytes(&[0x02, 0x04])?;
        w.write_u8(0x06)?;
        w.write_u32(self.from_entry)?;
        w.write_u8(0x06)?;
        w.write_u32(self.to_entry)?;
        w.write_u8(0x12)?;
        w.write_u16(self.from_value)?;
        w.write_u8(0x12)?;
        w.write_u16(self.to_value)?;
        let n = w.written();
        let parameters = Data::from_bytes(&buf[..n])?;
        Ok(SelectiveAccess { selector: 2, parameters })
    }
}

/// How many columns [`ProfileBuffer::rows`] has room for. A profile with more needs
/// [`ProfileBuffer::rows_with_capacity`].
pub const DEFAULT_COLUMNS: usize = 32;

/// Apply a delta to the previous value in the same column.
///
/// The delta may be narrower than the value, and signed or unsigned whatever the value is.
/// The sum wraps in the type of the value, where the meter's register wraps. `None` for a
/// delta that is wider than the value, or a value that is no integer.
///
/// Derived: the clause of the standard on deltas was not available.
fn apply_delta(previous: Data<'_>, delta: Data<'_>) -> Option<Data<'static>> {
    if delta.tag().fixed_len()? > previous.tag().fixed_len()? {
        return None;
    }
    let d = delta.as_i64()?;
    Some(match previous {
        Data::Integer(v) => Data::Integer(v.wrapping_add(d as i8)),
        Data::Long(v) => Data::Long(v.wrapping_add(d as i16)),
        Data::DoubleLong(v) => Data::DoubleLong(v.wrapping_add(d as i32)),
        Data::Long64(v) => Data::Long64(v.wrapping_add(d)),
        Data::Unsigned(v) => Data::Unsigned(v.wrapping_add(d as u8)),
        Data::LongUnsigned(v) => Data::LongUnsigned(v.wrapping_add(d as u16)),
        Data::DoubleLongUnsigned(v) => Data::DoubleLongUnsigned(v.wrapping_add(d as u32)),
        Data::Long64Unsigned(v) => Data::Long64Unsigned(v.wrapping_add(d as u64)),
        _ => return None,
    })
}

/// The columns of a profile: how many there are, and which one is the clock.
///
/// Made from the capture objects, or from a plain count. A count names no clock, so the
/// rows then have no time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Columns {
    /// How many columns a complete row has.
    pub count: usize,
    /// The column that holds the capture time, counting from zero.
    pub clock: Option<usize>,
}

impl Columns {
    /// The columns a `capture_objects` attribute describes.
    ///
    /// # Errors
    /// When the attribute is not an array of capture object definitions.
    pub fn from_data(attribute: &Data<'_>) -> Result<Self> {
        let mut columns = Self::from(0);
        for object in CaptureObject::list(attribute)? {
            columns.push(&object?);
        }
        Ok(columns)
    }

    fn push(&mut self, object: &CaptureObject) {
        if self.clock.is_none() && object.is_clock_time() {
            self.clock = Some(self.count);
        }
        self.count = self.count.saturating_add(1);
    }
}

impl From<usize> for Columns {
    fn from(count: usize) -> Self {
        Self { count, clock: None }
    }
}

impl From<&[CaptureObject]> for Columns {
    fn from(objects: &[CaptureObject]) -> Self {
        let mut columns = Self::from(0);
        for object in objects {
            columns.push(object);
        }
        columns
    }
}

impl<const N: usize> From<&[CaptureObject; N]> for Columns {
    fn from(objects: &[CaptureObject; N]) -> Self {
        Self::from(objects.as_slice())
    }
}

#[cfg(feature = "alloc")]
impl From<&alloc::vec::Vec<CaptureObject>> for Columns {
    fn from(objects: &alloc::vec::Vec<CaptureObject>) -> Self {
        Self::from(objects.as_slice())
    }
}

#[derive(Debug, Clone, Copy)]
enum Encoding<'a> {
    Array(Seq<'a>),
    /// The array, and the descriptions of the fields of one row, each a scalar.
    Compact(CompactArray<'a>, &'a [u8]),
}

/// A profile buffer whose rows can be read as absolute values.
///
/// Meters shorten a buffer in three ways, and all are undone here. A value equal to the one
/// above it is sent as `null-data`, or left out at the end of a row. A value is sent as the
/// difference from the one above it. The whole buffer is sent as a compact array.
///
/// A capture time that was left out is the time of the row above moved by the capture
/// period. Without a period it is unknown, and the row says so.
///
/// ```
/// use dlms_cosem_kit::axdr::Data;
/// use dlms_cosem_kit::codec::Decode;
/// use dlms_cosem_kit::cosem::{CaptureObject, ProfileBuffer};
/// use dlms_cosem_kit::Obis;
///
/// // Two rows of a time and a register. The second leaves out its time.
/// let bytes = [
///     0x01, 0x02, //
///     0x02, 0x02, 0x19, 0x07, 0xE9, 1, 15, 3, 12, 0, 0, 0, 0xFF, 0xC4, 0, 0x12, 0x00, 0x64, //
///     0x02, 0x02, 0x00, 0x12, 0x00, 0x6E,
/// ];
/// let columns = [CaptureObject::clock(), CaptureObject::new(3, Obis::new(1, 0, 1, 8, 0, 255), 2, 0)];
/// let buffer = Data::from_bytes(&bytes)?;
/// let mut times = Vec::new();
/// for row in ProfileBuffer::new(&buffer, &columns, Some(900))?.rows() {
///     let row = row?;
///     times.push((row.time.and_then(|t| t.to_unix_seconds()), row.cells()[1].as_u64()));
/// }
/// assert_eq!(times, [(Some(1_736_938_800), Some(100)), (Some(1_736_939_700), Some(110))]);
/// # Ok::<(), dlms_cosem_kit::Error>(())
/// ```
#[derive(Debug, Clone, Copy)]
pub struct ProfileBuffer<'a> {
    encoding: Encoding<'a>,
    rows: usize,
    columns: Columns,
    /// Seconds from one row to the next.
    step: Option<i64>,
}

impl<'a> ProfileBuffer<'a> {
    /// Wrap the value of a `buffer` attribute.
    ///
    /// `columns` are the capture objects, a [`Columns`], or a plain count. When the read
    /// selected some columns only, give those. `capture_period` is the attribute of that
    /// name, in seconds; `None` or zero when rows are not captured at a fixed interval.
    ///
    /// # Errors
    /// [`ErrorKind::InvalidValue`] when `buffer` is no array and no compact array of
    /// structures, or describes more columns than there are.
    /// [`ErrorKind::Unsupported`] when a compact array has a column that is itself an array
    /// or a structure. [`ErrorKind::WorkExceeded`] as for [`CompactArray::row_count`].
    pub fn new(buffer: &Data<'a>, columns: impl Into<Columns>, capture_period: Option<u32>) -> Result<Self> {
        let columns = columns.into();
        let invalid = || Error::new(ErrorKind::InvalidValue, 0);
        let (encoding, rows) = match *buffer {
            Data::Array(rows) => (Encoding::Array(rows), rows.len()),
            Data::CompactArray(c) => {
                let TypeDesc::Structure { count, fields } = c.description()? else { return Err(invalid()) };
                if count > columns.count {
                    return Err(invalid());
                }
                let mut r = Reader::new(fields);
                while !r.is_empty() {
                    if !matches!(TypeDesc::parse(&mut r)?, TypeDesc::Scalar(_)) {
                        return Err(Error::new(ErrorKind::Unsupported, 0));
                    }
                }
                (Encoding::Compact(c, fields), c.row_count()?)
            }
            _ => return Err(invalid()),
        };
        let step = capture_period.filter(|p| *p != 0).map(i64::from);
        Ok(Self { encoding, rows, columns, step })
    }

    /// Say that each row is older than the one before it: the profile's sort method is
    /// `lifo`, or `largest` with the clock as sort object.
    #[must_use]
    pub fn newest_first(mut self) -> Self {
        self.step = self.step.map(|s| s.saturating_abs().saturating_neg());
        self
    }

    /// How many rows.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.rows
    }

    /// True when the buffer is empty.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.rows == 0
    }

    /// The rows, for a profile of at most [`DEFAULT_COLUMNS`] columns.
    #[must_use]
    pub fn rows(&self) -> Rows<'a> {
        self.rows_with_capacity()
    }

    /// The rows, for a profile of at most `N` columns.
    #[must_use]
    pub fn rows_with_capacity<const N: usize>(&self) -> Rows<'a, N> {
        let source = match self.encoding {
            Encoding::Array(rows) => Source::Array(rows.iter()),
            Encoding::Compact(c, fields) => Source::Compact { contents: c.contents_reader(), fields },
        };
        let row = ProfileRow { index: 0, time: None, cells: [Data::Null; N], columns: self.columns.count };
        Rows { source, clock: self.columns.clock, step: self.step, row, next: 0, failed: false }
    }

    /// Visit each row without copying it, for a profile of at most [`DEFAULT_COLUMNS`]
    /// columns.
    ///
    /// # Errors
    /// As the items of [`Rows`], or what `f` returns. Earlier rows have been visited then.
    pub fn for_each_row(&self, mut f: impl FnMut(&ProfileRow<'a>) -> Result<()>) -> Result<()> {
        let mut rows = self.rows();
        while rows.advance()? {
            f(&rows.row)?;
        }
        Ok(())
    }
}

/// One row of a [`ProfileBuffer`], complete.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProfileRow<'a, const N: usize = DEFAULT_COLUMNS> {
    /// Its position in the buffer, counting from zero.
    pub index: usize,
    /// When it was captured: as sent, or worked out from the row above. `None` when neither
    /// is possible. It is never the time of another row.
    pub time: Option<DateTime>,
    cells: [Data<'a>; N],
    columns: usize,
}

impl<'a, const N: usize> ProfileRow<'a, N> {
    /// One absolute value per column.
    ///
    /// The clock column holds the value as sent, a `date-time` when it was worked out, and
    /// null when the time is unknown.
    #[must_use]
    pub fn cells(&self) -> &[Data<'a>] {
        self.cells.get(..self.columns).unwrap_or(&[])
    }
}

#[derive(Debug, Clone)]
enum Source<'a> {
    Array(SeqIter<'a>),
    Compact { contents: Reader<'a>, fields: &'a [u8] },
}

/// Iterator over the rows of a [`ProfileBuffer`]. It ends after the first error.
///
/// The items are errors of kind [`ErrorKind::Unsupported`] when there are more than `N`
/// columns, [`ErrorKind::InvalidValue`] when a row is no structure or has too many columns
/// or when the first row leaves out a value, and [`ErrorKind::TypeMismatch`] when a
/// difference does not fit the value above it.
#[derive(Debug, Clone)]
pub struct Rows<'a, const N: usize = DEFAULT_COLUMNS> {
    source: Source<'a>,
    clock: Option<usize>,
    step: Option<i64>,
    /// The last row, which the next one is relative to.
    row: ProfileRow<'a, N>,
    next: usize,
    failed: bool,
}

impl<'a, const N: usize> Rows<'a, N> {
    /// Move `self.row` to the next row. False at the end.
    fn advance(&mut self) -> Result<bool> {
        if self.failed {
            return Ok(false);
        }
        let moved = self.try_advance();
        self.failed = moved.is_err();
        moved
    }

    fn try_advance(&mut self) -> Result<bool> {
        let columns = self.row.columns;
        let present = match &mut self.source {
            Source::Array(rows) => {
                let Some(row) = rows.next() else { return Ok(false) };
                let row = row?.as_structure().ok_or_else(|| Error::new(ErrorKind::InvalidValue, 0))?;
                if row.len() > columns {
                    return Err(Error::new(ErrorKind::InvalidValue, 0));
                }
                if columns > N {
                    return Err(Error::new(ErrorKind::Unsupported, 0));
                }
                for (col, cell) in row.iter().enumerate() {
                    self.put(col, cell?)?;
                }
                row.len()
            }
            Source::Compact { contents, fields } => {
                if contents.is_empty() {
                    return Ok(false);
                }
                if columns > N {
                    return Err(Error::new(ErrorKind::Unsupported, 0));
                }
                let mut fields = Reader::new(fields);
                let mut contents = contents.clone();
                let mut col = 0usize;
                while !fields.is_empty() {
                    let TypeDesc::Scalar(tag) = TypeDesc::parse(&mut fields)? else {
                        return Err(Error::new(ErrorKind::Unsupported, 0));
                    };
                    self.put(col, Data::decode_scalar(&mut contents, tag)?)?;
                    col = col.saturating_add(1);
                }
                if let Source::Compact { contents: rest, .. } = &mut self.source {
                    *rest = contents;
                }
                col
            }
        };
        // The columns a short row leaves out are unchanged.
        for col in present..columns {
            self.put(col, Data::Null)?;
        }
        self.row.index = self.next;
        self.next = self.next.saturating_add(1);
        Ok(true)
    }

    /// Take the value sent for `col`, and store the absolute one.
    fn put(&mut self, col: usize, sent: Data<'a>) -> Result<()> {
        let first = self.next == 0;
        let slot = self.row.cells.get_mut(col).ok_or_else(|| Error::new(ErrorKind::Unsupported, 0))?;
        if self.clock == Some(col) {
            if matches!(sent, Data::Null) {
                self.row.time = self.row.time.zip(self.step).and_then(|(t, step)| t.moved_by(step));
                *slot = self.row.time.map_or(Data::Null, Data::DateTime);
            } else {
                self.row.time = sent.as_datetime();
                *slot = sent;
            }
            return Ok(());
        }
        if matches!(sent, Data::Null) || sent.is_delta() {
            if first {
                return Err(Error::new(ErrorKind::InvalidValue, 0));
            }
            if sent.is_delta() {
                *slot = apply_delta(*slot, sent).ok_or_else(|| Error::new(ErrorKind::TypeMismatch, 0))?;
            }
        } else {
            *slot = sent;
        }
        Ok(())
    }
}

impl<'a, const N: usize> Iterator for Rows<'a, N> {
    type Item = Result<ProfileRow<'a, N>>;

    fn next(&mut self) -> Option<Self::Item> {
        match self.advance() {
            Ok(true) => Some(Ok(self.row)),
            Ok(false) => None,
            Err(e) => Some(Err(e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::codec::Decode;

    #[test]
    fn surplus_columns_are_rejected_before_visiting_the_row() {
        let bytes = [1, 1, 2, 2, 17, 10, 17, 20];
        let data = Data::from_bytes(&bytes).unwrap();
        for columns in [0, 1] {
            let mut visits = 0;
            let error = ProfileBuffer::new(&data, columns, None)
                .unwrap()
                .for_each_row(|_| {
                    visits += 1;
                    Ok(())
                })
                .unwrap_err();
            assert_eq!((error.kind, visits), (ErrorKind::InvalidValue, 0));
        }
        assert_eq!(cells(&bytes, 2), [(0, 0, Some(10)), (0, 1, Some(20))]);
    }

    /// Every cell of a buffer, with its row and column.
    fn cells(bytes: &[u8], columns: usize) -> alloc::vec::Vec<(usize, usize, Option<i64>)> {
        let data = Data::from_bytes(bytes).unwrap();
        let buffer = ProfileBuffer::new(&data, columns, None).unwrap();
        let mut out = alloc::vec::Vec::new();
        buffer
            .for_each_row(|row| {
                assert_eq!(row.cells().len(), columns, "every row yields every column");
                out.extend(row.cells().iter().enumerate().map(|(col, v)| (row.index, col, v.as_i64())));
                Ok(())
            })
            .unwrap();
        assert_eq!(buffer.len(), buffer.rows().map(Result::unwrap).count());
        out
    }

    /// The error reading a buffer ends with.
    fn failure(bytes: &[u8], columns: usize) -> ErrorKind {
        let data = Data::from_bytes(bytes).unwrap();
        ProfileBuffer::new(&data, columns, None).unwrap().for_each_row(|_| Ok(())).unwrap_err().kind
    }

    #[test]
    fn a_range_descriptor_selects_by_clock() {
        let from = DateTime::from_civil(2025, 1, 1, 0, 0, 0, 60).unwrap();
        let to = DateTime::from_civil(2025, 1, 2, 0, 0, 0, 60).unwrap();
        let mut buf = [0u8; 64];
        let sa = RangeDescriptor::by_clock(from, to).to_selective_access(&mut buf).unwrap();
        assert_eq!(sa.selector, 1);
        let s = sa.parameters.as_structure().expect("a structure of four fields");
        assert_eq!(s.len(), 4);
        let restricting = s.get(0).unwrap();
        assert_eq!(restricting.as_structure().unwrap().len(), 4);
        assert_eq!(
            CaptureObject::from_data(&restricting).unwrap().logical_name,
            Obis::new(0, 0, 1, 0, 0, 255)
        );
    }

    #[test]
    fn an_entry_descriptor_selects_by_position() {
        let mut buf = [0u8; 32];
        let sa = EntryDescriptor::entries(1, 10).to_selective_access(&mut buf).unwrap();
        assert_eq!(sa.selector, 2);
        let s = sa.parameters.as_structure().unwrap();
        assert_eq!(s.get(0).unwrap().as_u64(), Some(1));
        assert_eq!(s.get(1).unwrap().as_u64(), Some(10));
        assert_eq!(s.get(3).unwrap().as_u64(), Some(0), "zero means every column");
    }

    #[test]
    fn null_data_compression_is_undone_against_the_previous_row() {
        // Two columns; the second row repeats the first column.
        let raw = [
            0x01, 0x02, //
            0x02, 0x02, 0x11, 0x07, 0x12, 0x00, 0x64, //
            0x02, 0x02, 0x00, 0x12, 0x00, 0xC8,
        ];
        let cells = cells(&raw, 2);
        assert_eq!(cells[0], (0, 0, Some(7)));
        assert_eq!(cells[1], (0, 1, Some(100)));
        assert_eq!(cells[2], (1, 0, Some(7)), "the repeated column carried forward");
        assert_eq!(cells[3], (1, 1, Some(200)));
    }

    #[test]
    fn a_short_row_repeats_the_columns_it_left_out() {
        // Two columns. The second row carries only the first, so the second column is
        // unchanged — the other half of null-data compression, and the half a caller
        // notices only when a reading silently goes missing.
        let raw = [
            0x01, 0x02, //
            0x02, 0x02, 0x11, 0x07, 0x12, 0x00, 0x64, //
            0x02, 0x01, 0x11, 0x09,
        ];
        let cells = cells(&raw, 2);
        assert_eq!(cells.len(), 4);
        assert_eq!(cells[2], (1, 0, Some(9)));
        assert_eq!(cells[3], (1, 1, Some(100)), "the column the row left out carried forward");
    }

    /// Delta encoding: a column sends the difference from the previous row.
    ///
    /// A caller that skipped this gets no error — it gets *differences where readings
    /// were meant*, which for a rising register looks like a meter that suddenly reads
    /// almost nothing.
    #[test]
    fn delta_columns_are_expanded_against_the_previous_row() {
        // One column. Row 0 is an absolute double-long-unsigned 1 000 000; rows 1 and 2
        // send delta-double-long-unsigned increments of 250 and 300.
        let raw = [
            0x01, 0x03, //
            0x02, 0x01, 0x06, 0x00, 0x0F, 0x42, 0x40, //
            0x02, 0x01, 0x21, 0x00, 0x00, 0x00, 0xFA, //
            0x02, 0x01, 0x21, 0x00, 0x00, 0x01, 0x2C,
        ];
        let values: alloc::vec::Vec<_> = cells(&raw, 1).into_iter().map(|(_, _, v)| v).collect();
        assert_eq!(values, [Some(1_000_000), Some(1_000_250), Some(1_000_550)]);
    }

    /// A signed delta may go down, and the expansion wraps where the meter's register
    /// wraps rather than saturating — a rollover that saturated would read as a meter
    /// that stopped counting.
    #[test]
    fn a_signed_delta_may_decrease_and_the_arithmetic_wraps() {
        assert_eq!(apply_delta(Data::Long(100), Data::DeltaLong(-30)), Some(Data::Long(70)));
        assert_eq!(
            apply_delta(Data::DoubleLongUnsigned(u32::MAX), Data::DeltaDoubleLongUnsigned(2)),
            Some(Data::DoubleLongUnsigned(1)),
            "a register rollover is a rollover, not a ceiling"
        );
    }

    /// A register of four bytes that climbs slowly sends deltas of one or two bytes, and a
    /// column that falls sends signed ones whatever type it has.
    #[test]
    fn a_delta_may_be_narrower_than_its_value_and_signed() {
        for (base, delta, expected) in [
            (Data::DoubleLongUnsigned(1000), Data::DeltaLongUnsigned(5), Data::DoubleLongUnsigned(1005)),
            (Data::DoubleLongUnsigned(1000), Data::DeltaInteger(-1), Data::DoubleLongUnsigned(999)),
            (Data::Unsigned(1), Data::DeltaInteger(-2), Data::Unsigned(255)),
            (Data::Long64Unsigned(u64::MAX), Data::DeltaUnsigned(1), Data::Long64Unsigned(0)),
            (Data::DoubleLong(-5), Data::DeltaUnsigned(200), Data::DoubleLong(195)),
        ] {
            assert_eq!(apply_delta(base, delta), Some(expected));
        }
        let raw = [
            0x01, 0x02, //
            0x02, 0x01, 0x06, 0x00, 0x0F, 0x42, 0x40, //
            0x02, 0x01, 0x20, 0x00, 0xFA,
        ];
        assert_eq!(cells(&raw, 1), [(0, 0, Some(1_000_000)), (1, 0, Some(1_000_250))]);
    }

    #[test]
    fn a_delta_wider_than_its_value_is_refused() {
        assert_eq!(apply_delta(Data::Unsigned(1), Data::DeltaLong(1)), None);
        assert_eq!(apply_delta(Data::OctetString(&[1, 2, 3, 4]), Data::DeltaLong(1)), None);
        let raw = [0x01, 0x02, 0x02, 0x01, 0x11, 0x07, 0x02, 0x01, 0x20, 0x00, 0xFA];
        assert_eq!(failure(&raw, 1), ErrorKind::TypeMismatch);
    }

    /// A delta in the first row is relative to nothing.
    #[test]
    fn a_leading_delta_is_refused_like_a_leading_null() {
        let raw = [0x01, 0x01, 0x02, 0x01, 0x21, 0x00, 0x00, 0x00, 0x05];
        assert_eq!(failure(&raw, 1), ErrorKind::InvalidValue);
    }

    #[test]
    fn a_leading_null_has_nothing_to_repeat_and_is_refused() {
        let raw = [0x01, 0x01, 0x02, 0x01, 0x00];
        assert_eq!(failure(&raw, 1), ErrorKind::InvalidValue);
    }

    /// 2025-01-15 12:00 at UTC+1 as an octet string, a value; no time, a value; a row that is
    /// cut before the time.
    const UNTIMED: [u8; 29] = [
        0x01, 0x03, //
        0x02, 0x02, 0x11, 1, 0x09, 0x0C, 0x07, 0xE9, 1, 15, 3, 12, 0, 0, 0, 0xFF, 0xC4, 0, //
        0x02, 0x02, 0x11, 2, 0x00, //
        0x02, 0x01, 0x11, 3,
    ];

    fn times(columns: impl Into<Columns>, period: Option<u32>, newest_first: bool) -> [Option<i64>; 3] {
        let data = Data::from_bytes(&UNTIMED).unwrap();
        let mut buffer = ProfileBuffer::new(&data, columns, period).unwrap();
        if newest_first {
            buffer = buffer.newest_first();
        }
        let mut out = [Some(0); 3];
        for row in buffer.rows() {
            let row = row.unwrap();
            assert_eq!(row.cells()[0].as_u64(), Some(row.index as u64 + 1));
            out[row.index] = row.time.map(|t| t.to_unix_seconds().unwrap());
        }
        out
    }

    #[test]
    fn a_time_left_out_is_worked_out_or_missing_but_never_repeated() {
        const NOON: i64 = 1_736_938_800;
        let objects = [CaptureObject::new(1, Obis::new(0, 0, 96, 1, 0, 255), 2, 0), CaptureObject::clock()];
        assert_eq!(times(&objects, Some(900), false), [Some(NOON), Some(NOON + 900), Some(NOON + 1800)]);
        assert_eq!(times(&objects, Some(900), true), [Some(NOON), Some(NOON - 900), Some(NOON - 1800)]);
        assert_eq!(times(&objects, None, false), [Some(NOON), None, None]);
        assert_eq!(times(&objects, Some(0), false), [Some(NOON), None, None]);
        // Which column the clock is was not said.
        let data = Data::from_bytes(&UNTIMED).unwrap();
        let first = ProfileBuffer::new(&data, 2, Some(900)).unwrap().rows().next().unwrap().unwrap();
        assert_eq!(first.time, None);
    }

    #[test]
    fn capture_objects_name_the_columns() {
        // { 3, 1-0:1.8.0*255, 2, 0 } and { 8, 0-0:1.0.0*255, 2, 0 }.
        let raw = [
            0x01, 0x02, //
            0x02, 0x04, 0x12, 0, 3, 0x09, 6, 1, 0, 1, 8, 0, 255, 0x0F, 2, 0x12, 0, 0, //
            0x02, 0x04, 0x12, 0, 8, 0x09, 6, 0, 0, 1, 0, 0, 255, 0x0F, 2, 0x12, 0, 0,
        ];
        let data = Data::from_bytes(&raw).unwrap();
        assert_eq!(Columns::from_data(&data).unwrap(), Columns { count: 2, clock: Some(1) });
        let list: Result<alloc::vec::Vec<_>> = CaptureObject::list(&data).unwrap().collect();
        let list = list.unwrap();
        assert_eq!(
            list,
            [CaptureObject::new(3, Obis::new(1, 0, 1, 8, 0, 255), 2, 0), CaptureObject::clock()]
        );
        assert_eq!(Columns::from(&list), Columns { count: 2, clock: Some(1) });
        assert!(CaptureObject::list(&Data::Null).is_err());
    }

    /// Two rows of `structure { date-time, long-unsigned }`.
    #[test]
    fn a_compact_buffer_reads_like_an_array() {
        let raw = [
            0x13, 0x02, 0x02, 0x19, 0x12, 28, //
            0x07, 0xE9, 1, 15, 3, 12, 0, 0, 0, 0xFF, 0xC4, 0, 0x00, 0x64, //
            0x07, 0xE9, 1, 15, 3, 12, 15, 0, 0, 0xFF, 0xC4, 0, 0x00, 0x6E,
        ];
        let data = Data::from_bytes(&raw).unwrap();
        let columns = Columns { count: 3, clock: Some(0) };
        let buffer = ProfileBuffer::new(&data, Columns { count: 2, ..columns }, None).unwrap();
        assert_eq!(buffer.len(), 2);
        let rows: Result<alloc::vec::Vec<_>> = buffer.rows().collect();
        let got = rows.unwrap();
        assert_eq!(got[0].time.unwrap().to_unix_seconds(), Some(1_736_938_800));
        assert_eq!(got[1].time.unwrap().to_unix_seconds(), Some(1_736_939_700));
        assert_eq!((got[0].cells()[1].as_u64(), got[1].cells()[1].as_u64()), (Some(100), Some(110)));

        // A third column that no row has a value for, and one column too few.
        assert!(ProfileBuffer::new(&data, columns, None).unwrap().rows().next().unwrap().is_err());
        assert_eq!(ProfileBuffer::new(&data, 1, None).unwrap_err().kind, ErrorKind::InvalidValue);
        // A column that is a structure.
        let nested = [0x13, 0x02, 0x01, 0x02, 0x01, 0x11, 0x01, 0x05];
        let data = Data::from_bytes(&nested).unwrap();
        assert_eq!(ProfileBuffer::new(&data, 1, None).unwrap_err().kind, ErrorKind::Unsupported);
    }

    #[test]
    fn a_wide_profile_needs_a_larger_row() {
        const WIDE: usize = 40;
        let mut raw = alloc::vec![0x01, 0x01, 0x02, WIDE as u8];
        raw.extend(core::iter::repeat_n([0x11, 0x07], WIDE).flatten());
        assert_eq!(failure(&raw, WIDE), ErrorKind::Unsupported);
        let data = Data::from_bytes(&raw).unwrap();
        let mut rows = ProfileBuffer::new(&data, WIDE, None).unwrap().rows_with_capacity::<WIDE>();
        assert_eq!(rows.next().unwrap().unwrap().cells().len(), WIDE);
        assert!(rows.next().is_none());
    }

    #[test]
    fn reading_ends_after_an_error() {
        // A row that is an integer, then a good one.
        let raw = [0x01, 0x02, 0x11, 0x07, 0x02, 0x01, 0x11, 0x07];
        let data = Data::from_bytes(&raw).unwrap();
        let mut rows = ProfileBuffer::new(&data, 1, None).unwrap().rows();
        assert!(rows.next().unwrap().is_err());
        assert!(rows.next().is_none());
    }
}
