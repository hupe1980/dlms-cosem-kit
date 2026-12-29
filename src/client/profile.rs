//! A whole profile read in one call: columns, capture period and rows.

use std::vec::Vec;

use crate::axdr::{Data, DataBuf, DateTime};
use crate::codec::{Decode, Result};
use crate::cosem::{CaptureObject, ProfileBuffer};
use crate::obis::Obis;

/// Which rows of a profile to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileRange {
    /// Everything the meter holds. On a load profile that can be a year.
    All,
    /// The rows captured from the first time to the second, both included.
    Between(DateTime, DateTime),
    /// The rows at these positions, counting from one, both included. Zero as the second
    /// means the last row.
    Entries(u32, u32),
}

/// A profile, as [`Client::read_profile`](super::Client::read_profile) returns it.
#[derive(Debug, Clone, PartialEq)]
pub struct Profile {
    /// What each column holds.
    pub columns: Vec<CaptureObject>,
    /// Seconds between rows, or `None` when rows are captured on events or the meter does
    /// not say.
    pub capture_period: Option<u32>,
    /// The rows, in the meter's order.
    pub rows: Vec<ProfileRow>,
}

/// One row of a [`Profile`].
#[derive(Debug, Clone, PartialEq)]
pub struct ProfileRow {
    /// When it was captured. A meter may leave the time out of a row that follows the one
    /// before by one capture period, and it is then worked out. `None` when the profile has
    /// no clock column, or a time was left out and the period or the order of the rows is
    /// not known.
    pub time: Option<DateTime>,
    /// One absolute value per column, compression undone. In the clock column that is the
    /// time as it was sent or worked out, and `null-data` where it is not known.
    pub values: Vec<DataBuf>,
}

impl Profile {
    /// The column that captures `attribute` of `logical_name`.
    #[must_use]
    pub fn column(&self, logical_name: Obis, attribute: i8) -> Option<usize> {
        self.columns.iter().position(|c| c.logical_name == logical_name && c.attribute_index == attribute)
    }

    pub(super) fn decode(
        columns: Vec<CaptureObject>,
        capture_period: Option<u32>,
        order: RowOrder,
        buffer: &[u8],
    ) -> Result<Self> {
        let data = Data::from_bytes(buffer)?;
        let step = if order == RowOrder::Unknown { None } else { capture_period };
        let mut buffer = ProfileBuffer::new(&data, &columns, step)?;
        if order == RowOrder::NewestFirst {
            buffer = buffer.newest_first();
        }
        let mut rows = Vec::new();
        for row in buffer.rows_with_capacity::<MAX_COLUMNS>() {
            let row = row?;
            let values = row.cells().iter().map(DataBuf::from_data).collect::<Result<_>>()?;
            rows.push(ProfileRow { time: row.time, values });
        }
        Ok(Self { columns, capture_period, rows })
    }
}

/// The most columns a profile read in one call may have.
const MAX_COLUMNS: usize = 64;

/// Which way time runs from one row to the next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RowOrder {
    OldestFirst,
    NewestFirst,
    /// Sorted by something other than time, or the meter does not say.
    Unknown,
}

impl RowOrder {
    /// From the sort method, and whether the profile is sorted by its clock.
    pub(super) const fn new(method: Option<u64>, by_clock: bool) -> Self {
        match (method, by_clock) {
            // fifo, or smallest.
            (Some(1), _) | (Some(4), true) => Self::OldestFirst,
            // lifo, or largest.
            (Some(2), _) | (Some(3), true) => Self::NewestFirst,
            _ => Self::Unknown,
        }
    }
}

#[cfg(test)]
mod tests {
    use hex_literal::hex;

    use super::*;

    fn columns() -> Vec<CaptureObject> {
        [CaptureObject::clock(), CaptureObject::new(3, Obis::new(1, 0, 1, 8, 0, 255), 2, 0)].to_vec()
    }

    /// Three rows; the clock is sent once, then left out. The third repeats the value too.
    const ROWS: [u8; 35] = hex!(
        "01 03"
        "02 02 09 0C 07 EA 0C 1F 04 17 2D 00 FF FF C4 00 06 00 00 00 0A"
        "02 02 00 06 00 00 00 14"
        "02 02 00 00"
    );

    fn minutes(order: RowOrder, period: Option<u32>) -> Vec<Option<(u16, u8, u8)>> {
        let p = Profile::decode(columns(), period, order, &ROWS).unwrap();
        assert_eq!(p.rows[1].values[1], DataBuf::DoubleLongUnsigned(20));
        assert_eq!(p.rows[2].values[1], DataBuf::DoubleLongUnsigned(20));
        assert_eq!(p.column(Obis::new(1, 0, 1, 8, 0, 255), 2), Some(1));
        p.rows.iter().map(|r| r.time.map(|t| (t.year, t.hour, t.minute))).collect()
    }

    #[test]
    fn a_time_left_out_follows_the_order_of_the_rows() {
        let first = Some((2026, 23, 45));
        assert_eq!(
            minutes(RowOrder::new(Some(1), false), Some(900)),
            [first, Some((2027, 0, 0)), Some((2027, 0, 15))]
        );
        assert_eq!(
            minutes(RowOrder::new(Some(2), false), Some(900)),
            [first, Some((2026, 23, 30)), Some((2026, 23, 15))]
        );
        assert_eq!(minutes(RowOrder::new(Some(3), true), Some(900))[1], Some((2026, 23, 30)));
    }

    #[test]
    fn a_time_that_cannot_be_worked_out_is_not_made_up() {
        let first = Some((2026, 23, 45));
        assert_eq!(minutes(RowOrder::OldestFirst, None), [first, None, None]);
        assert_eq!(minutes(RowOrder::new(None, true), Some(900)), [first, None, None]);
        assert_eq!(minutes(RowOrder::new(Some(3), false), Some(900)), [first, None, None], "by a register");
    }
}
