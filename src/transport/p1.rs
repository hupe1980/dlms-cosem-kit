//! The P1 customer interface: DSMR and eMUCs telegrams.
//!
//! Dutch and Belgian meters send text on this port: the ASCII data readout of IEC 62056-21,
//! with OBIS codes.
//!
//! ```text
//! /ISk5\2MT382-1000<CR><LF>
//! <CR><LF>
//! 1-0:1.8.1(123456.789*kWh)<CR><LF>
//! …
//! !EF2F<CR><LF>
//! ```
//!
//! * The checksum covers `/` through `!`, every CR and LF included `[DSMR §6.2]`.
//! * A value is text until you convert it: it can be a number, a hex string, a timestamp, or
//!   an OBIS code inside a log.
//! * [`Line::scaled`] is exact: `123456.789*kWh` is the integer 123 456 789 and the unit Wh.
//!
//! Luxembourg sends encrypted DLMS on the same connector: use
//! [`NotificationListener`](crate::client::NotificationListener).

use crate::axdr::{ClockStatus, DEVIATION_NOT_SPECIFIED, DateTime, ScaledValue, Unit};
use crate::codec::{Error, ErrorKind, Result};
use crate::obis::Obis;

/// The CRC-16 a P1 telegram carries: reflected polynomial `0xA001`
/// (that is, x¹⁶+x¹⁵+x²+1), initial value zero, no final complement — CRC-16/ARC
/// `[DSMR §6.2]`.
///
/// HDLC uses another CRC, [`fcs16`](crate::transport::hdlc::fcs16).
///
/// ```
/// // The check value every published description of CRC-16/ARC quotes.
/// assert_eq!(dlms_cosem_kit::transport::p1::crc16(b"123456789"), 0xBB3D);
/// ```
#[must_use]
pub fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for b in data {
        crc ^= u16::from(*b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 { (crc >> 1) ^ 0xA001 } else { crc >> 1 };
        }
    }
    crc
}

/// A complete telegram whose checksum has been verified.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Telegram<'a> {
    /// The identification line without its leading `/`, e.g. `ISk5\2MT382-1000`.
    pub identification: &'a str,
    /// The data lines, between the blank line and the `!`.
    body: &'a str,
}

impl<'a> Telegram<'a> {
    /// The three-character manufacturer identifier, when the identification has one.
    ///
    /// `ISk` is Iskraemeco, `KFM` Kaifa, `Ene` Sagemcom (`XMX` on older units), `KMP`
    /// Kamstrup. It is the first thing to look at when a telegram will not parse.
    #[must_use]
    pub fn manufacturer(&self) -> Option<&'a str> {
        self.identification.get(..3).filter(|s| s.is_ascii())
    }

    /// Every data line, in the order the meter sent them.
    ///
    /// A line that starts with `(` continues the one before it: DSMR 3 meters send the
    /// gas reading that way. A line whose OBIS code does not parse is an error, not
    /// skipped.
    pub fn lines(&self) -> impl Iterator<Item = Result<Line<'a>>> + 'a {
        let mut rest = self.body;
        core::iter::from_fn(move || {
            rest = rest.trim_start();
            if rest.is_empty() {
                return None;
            }
            let mut end = line_end(rest, 0);
            while rest.get(end..).is_some_and(|next| next.starts_with('(')) {
                end = line_end(rest, end);
            }
            let (line, after) = rest.split_at_checked(end)?;
            rest = after;
            Some(Line::parse(line))
        })
    }

    /// The first line with this OBIS code.
    ///
    /// This scans the telegram; a telegram is a few dozen lines.
    #[must_use]
    pub fn get(&self, obis: Obis) -> Option<Line<'a>> {
        self.lines().flatten().find(|l| l.obis == obis)
    }

    /// The raw body, for a caller that wants to do its own scanning.
    #[must_use]
    pub const fn body(&self) -> &'a str {
        self.body
    }
}

/// The offset just behind the line that starts at `from`.
fn line_end(text: &str, from: usize) -> usize {
    text.get(from..)
        .and_then(|t| t.find('\n'))
        .map_or(text.len(), |at| from.saturating_add(at).saturating_add(1))
}

/// One data line: an OBIS code and its parenthesised values.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Line<'a> {
    /// Which object. P1 omits value group F, so it reads as 255.
    pub obis: Obis,
    /// Everything from the first `(` to the end of the line.
    raw: &'a str,
}

impl<'a> Line<'a> {
    fn parse(line: &'a str) -> Result<Self> {
        let line = line.trim_end_matches(['\r', '\n']);
        let at = line.find('(').ok_or_else(|| Error::new(ErrorKind::InvalidValue, 0))?;
        let (name, raw) = line.split_at(at);
        let obis = Obis::parse(name).map_err(|_| Error::new(ErrorKind::InvalidValue, 0))?;
        Ok(Self { obis, raw })
    }

    /// The values, in order, without their parentheses.
    ///
    /// Most lines carry one. A gas reading carries two (a timestamp and a volume) and an
    /// event log carries a count followed by pairs.
    pub fn values(&self) -> impl Iterator<Item = &'a str> + 'a {
        let mut rest = self.raw;
        core::iter::from_fn(move || {
            let open = rest.find('(')?;
            let after = rest.get(open + 1..)?;
            let close = after.find(')')?;
            let value = after.get(..close)?;
            rest = after.get(close + 1..).unwrap_or("");
            Some(value)
        })
    }

    /// The `n`-th value.
    #[must_use]
    pub fn value(&self, n: usize) -> Option<&'a str> {
        self.values().nth(n)
    }

    /// The `n`-th value as an unsigned integer, for the counters P1 sends as `00004`.
    #[must_use]
    pub fn integer(&self, n: usize) -> Option<u64> {
        self.value(n)?.parse().ok()
    }

    /// The `n`-th value as an exact decimal with its unit.
    ///
    /// `123456.789*kWh` becomes 123 456 789 `Wh` with a scaler of 0: the SI prefix and
    /// the decimal point both go into the scaler, so nothing is rounded.
    #[must_use]
    pub fn scaled(&self, n: usize) -> Option<ScaledValue> {
        let text = self.value(n)?;
        let (number, unit) = text.split_once('*').unwrap_or((text, ""));
        parse_scaled(number, unit)
    }

    /// The `n`-th value as a timestamp: `YYMMDDhhmmssX`, where `X` is `S` in summer time
    /// and `W` in winter. DSMR 3 meters send it without the `X`.
    ///
    /// P1 names no UTC offset, so the deviation of the result is *not specified*. The
    /// clock status carries the daylight-saving bit, or is *not specified* without `X`.
    #[must_use]
    pub fn timestamp(&self, n: usize) -> Option<DateTime> {
        parse_timestamp(self.value(n)?)
    }

    /// The reading of a gas, water or heat meter behind this one, and when it was taken.
    ///
    /// Reads both layouts: `0-n:24.2.1(time)(12785.123*m3)`, and the DSMR 3 one,
    /// `0-n:24.3.0(time)(..)(..)(..)(0-n:24.2.1)(m3)` with the number on the next line.
    #[must_use]
    pub fn device_reading(&self) -> Option<(DateTime, ScaledValue)> {
        let value = match (self.obis.c(), self.obis.d()) {
            (24, 3) => parse_scaled(self.value(6)?, self.value(5)?)?,
            _ => self.scaled(1)?,
        };
        Some((self.timestamp(0)?, value))
    }

    /// The first value as a hex-encoded octet string, decoded into `out`.
    ///
    /// The equipment identifier (`0-0:96.1.1`) and the message field (`0-0:96.13.0`) are
    /// sent this way: text that is really bytes. Returns how many bytes were written.
    ///
    /// # Errors
    /// [`ErrorKind::InvalidValue`] when the value is not an even number of hex digits;
    /// [`ErrorKind::BufferTooSmall`] when `out` cannot hold the result.
    pub fn decode_hex(&self, out: &mut [u8]) -> Result<usize> {
        let text = self.value(0).ok_or_else(|| Error::new(ErrorKind::InvalidValue, 0))?;
        let bytes = text.as_bytes();
        if bytes.len() % 2 != 0 {
            return Err(Error::new(ErrorKind::InvalidValue, 0));
        }
        let n = bytes.len() / 2;
        if out.len() < n {
            return Err(Error::new(ErrorKind::BufferTooSmall { needed: n }, 0));
        }
        for (i, pair) in bytes.chunks_exact(2).enumerate() {
            let hi = hex_digit(pair[0]).ok_or_else(|| Error::new(ErrorKind::InvalidValue, i * 2))?;
            let lo = hex_digit(pair[1]).ok_or_else(|| Error::new(ErrorKind::InvalidValue, i * 2 + 1))?;
            *out.get_mut(i).ok_or_else(|| Error::new(ErrorKind::BufferTooSmall { needed: n }, 0))? =
                (hi << 4) | lo;
        }
        Ok(n)
    }
}

const fn hex_digit(b: u8) -> Option<u8> {
    Some(match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        b'A'..=b'F' => b - b'A' + 10,
        _ => return None,
    })
}

/// A decimal and its unit symbol, exactly.
fn parse_scaled(number: &str, unit: &str) -> Option<ScaledValue> {
    let (unit, prefix) = parse_unit(unit)?;
    let (mantissa, decimals) = parse_decimal(number)?;
    let scaler = i32::from(prefix).checked_sub(i32::from(decimals))?;
    Some(ScaledValue::new(mantissa, i8::try_from(scaler).ok()?, unit))
}

/// A decimal string as (mantissa, digits after the point).
fn parse_decimal(s: &str) -> Option<(i64, u8)> {
    let (sign, digits) = match s.strip_prefix('-') {
        Some(rest) => (-1i64, rest),
        None => (1i64, s.strip_prefix('+').unwrap_or(s)),
    };
    let mut mantissa: i64 = 0;
    let mut decimals: u8 = 0;
    let mut seen_point = false;
    let mut any = false;
    for b in digits.bytes() {
        match b {
            b'0'..=b'9' => {
                any = true;
                mantissa = mantissa.checked_mul(10)?.checked_add(i64::from(b - b'0'))?;
                if seen_point {
                    decimals = decimals.checked_add(1)?;
                }
            }
            b'.' if !seen_point => seen_point = true,
            _ => return None,
        }
    }
    any.then_some((mantissa.checked_mul(sign)?, decimals))
}

/// A P1 unit symbol as a Blue Book unit and the power of ten its SI prefix stands for.
///
/// The Blue Book's table has no `kWh`: it has `Wh` and an exponent, which is the right
/// decomposition — it means two readings in `kWh` and `Wh` are the same type and can be
/// added.
fn parse_unit(symbol: &str) -> Option<(Unit, i8)> {
    Some(match symbol {
        "" => (Unit::NO_UNIT, 0),
        "W" => (Unit::WATT, 0),
        "kW" => (Unit::WATT, 3),
        "MW" => (Unit::WATT, 6),
        "Wh" => (Unit::WATT_HOUR, 0),
        "kWh" => (Unit::WATT_HOUR, 3),
        "MWh" => (Unit::WATT_HOUR, 6),
        "var" => (Unit::VAR, 0),
        "kvar" => (Unit::VAR, 3),
        "varh" => (Unit::VAR_HOUR, 0),
        "kvarh" => (Unit::VAR_HOUR, 3),
        "VA" => (Unit::VOLT_AMPERE, 0),
        "kVA" => (Unit::VOLT_AMPERE, 3),
        "VAh" => (Unit::VOLT_AMPERE_HOUR, 0),
        "kVAh" => (Unit::VOLT_AMPERE_HOUR, 3),
        "V" => (Unit::VOLT, 0),
        "A" => (Unit::AMPERE, 0),
        "Hz" => (Unit::HERTZ, 0),
        "s" => (Unit::SECOND, 0),
        "m3" | "m³" => (Unit::CUBIC_METRE, 0),
        "dm3" => (Unit::CUBIC_METRE, -3),
        "GJ" => (Unit::JOULE, 9),
        "MJ" => (Unit::JOULE, 6),
        "J" => (Unit::JOULE, 0),
        "kg" => (Unit::KILOGRAM, 0),
        "%" => (Unit::PERCENTAGE, 0),
        _ => return None,
    })
}

/// `YYMMDDhhmmssX`, or `YYMMDDhhmmss` from a DSMR 3 meter.
fn parse_timestamp(s: &str) -> Option<DateTime> {
    let b = s.as_bytes();
    if b.len() > 13 {
        return None;
    }
    let two = |i: usize| -> Option<u8> {
        let hi = b.get(i)?.checked_sub(b'0')?;
        let lo = b.get(i + 1)?.checked_sub(b'0')?;
        // Rejected *before* the multiply, not inside a `then_some`: that takes its
        // argument by value, so `hi * 10` runs whatever the condition says. Any byte
        // above `'9'` — a letter, most of the printable range — overflows a `u8` there.
        if hi > 9 || lo > 9 {
            return None;
        }
        Some(hi * 10 + lo)
    };
    let status = match b.get(12) {
        Some(b'S') => ClockStatus(0x80),
        Some(b'W') => ClockStatus(0x00),
        Some(_) => return None,
        None => ClockStatus::NOT_SPECIFIED,
    };
    // Two-digit years: the P1 port was specified in 2010 and these meters have a
    // twenty-year life, so the century is not in doubt. It is still an assumption, and
    // it is written here rather than left in an expression.
    let year = 2000u16.checked_add(u16::from(two(0)?))?;
    let mut dt = DateTime::from_civil(year, two(2)?, two(4)?, two(6)?, two(8)?, two(10)?, 0)?;
    // P1 carries no UTC offset — the flag says which of the local zone's two offsets
    // applied, not what it was — so the deviation is "not specified", which COSEM can
    // say and a fabricated offset cannot be taken back.
    dt.deviation = DEVIATION_NOT_SPECIFIED;
    dt.status = status;
    Some(dt)
}

/// What a [`TelegramReader`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found<'a> {
    /// A complete telegram whose checksum verified.
    Telegram {
        /// The telegram.
        telegram: Telegram<'a>,
        /// How many bytes of the input it used, including anything discarded before it.
        consumed: usize,
    },
    /// No complete telegram yet.
    Incomplete {
        /// How many leading bytes the caller can drop: no telegram needs them. What is
        /// left is never more than [`MAX_TELEGRAM`] bytes.
        discard: usize,
    },
}

/// The longest telegram a [`TelegramReader`] waits for, in bytes.
///
/// A limit of this crate, not of DSMR; a telegram in the field is one to three
/// kilobytes. It bounds what a caller holds when the closing `!` never comes.
pub const MAX_TELEGRAM: usize = 8192;

/// Finds complete telegrams in a byte stream and checks their checksum.
///
/// A telegram runs from a `/` to the next `!`. A candidate that fails is skipped and the
/// search goes on behind it, in one pass over the input.
///
/// ```
/// use dlms_cosem_kit::transport::p1::{Found, TelegramReader};
/// use dlms_cosem_kit::obis::Obis;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let body = "/XMX5LGBBFG10\r\n\r\n1-0:1.8.1(000123.456*kWh)\r\n!";
/// let mut stream = String::from(body);
/// stream.push_str(&format!("{:04X}\r\n", dlms_cosem_kit::transport::p1::crc16(body.as_bytes())));
///
/// let mut reader = TelegramReader::new();
/// let Found::Telegram { telegram, .. } = reader.next_telegram(stream.as_bytes()) else {
///     panic!("a complete telegram");
/// };
/// assert_eq!(telegram.manufacturer(), Some("XMX"));
/// let energy = telegram.get(Obis::new(1, 0, 1, 8, 1, 255)).unwrap();
/// let value = energy.scaled(0).unwrap();
/// assert_eq!((value.value, value.scaler), (123_456, 0));   // exactly 123456 Wh
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct TelegramReader {
    discarded: usize,
    require_checksum: bool,
}

impl Default for TelegramReader {
    fn default() -> Self {
        Self::new()
    }
}

impl TelegramReader {
    /// A reader that accepts only telegrams whose checksum verifies.
    #[must_use]
    pub const fn new() -> Self {
        Self { discarded: 0, require_checksum: true }
    }

    /// A reader that also accepts a telegram carrying no checksum at all.
    ///
    /// DSMR 2.x and 3.x meters end their telegrams with a bare `!`. Nothing then detects
    /// a damaged reading, so use this only for those meters.
    #[must_use]
    pub const fn without_checksum() -> Self {
        Self { discarded: 0, require_checksum: false }
    }

    /// How many bytes have been thrown away. A rising count means a noisy or
    /// misconfigured port.
    #[must_use]
    pub const fn discarded(&self) -> usize {
        self.discarded
    }

    /// Find the next telegram in `buf`.
    ///
    /// Drop the `consumed` or `discard` bytes before the next call.
    pub fn next_telegram<'b>(&mut self, buf: &'b [u8]) -> Found<'b> {
        // No data line starts with `/`, so a `/` at the start of a line begins a telegram
        // and ends the hope for the one before it. After a lost line end the start is in
        // the middle of a line, so the last `/` of any kind is the second choice.
        let mut line: Option<usize> = None;
        let mut last: Option<usize> = None;
        let mut previous = b'\n';

        for (at, byte) in buf.iter().copied().enumerate() {
            if byte == b'/' {
                if previous == b'\n' {
                    line = Some(at);
                }
                last = Some(at);
            } else if byte == b'!' {
                let second = last.filter(|_| last != line);
                for from in [line, second].into_iter().flatten() {
                    match self.parse(buf, from, at) {
                        Candidate::Whole(telegram, consumed) => {
                            self.discarded = self.discarded.saturating_add(from);
                            return Found::Telegram { telegram, consumed };
                        }
                        Candidate::Partial => return self.incomplete(from),
                        Candidate::Broken => {}
                    }
                }
                (line, last) = (None, None);
            }
            previous = byte;
        }

        let oldest = buf.len().saturating_sub(MAX_TELEGRAM);
        let held = line.filter(|at| *at >= oldest).or(last.filter(|at| *at >= oldest));
        self.incomplete(held.unwrap_or(buf.len()))
    }

    fn incomplete<'b>(&mut self, discard: usize) -> Found<'b> {
        self.discarded = self.discarded.saturating_add(discard);
        Found::Incomplete { discard }
    }

    /// Judge the bytes from the `/` at `from` to the `!` at `bang`.
    fn parse<'b>(&self, buf: &'b [u8], from: usize, bang: usize) -> Candidate<'b> {
        let end = bang.saturating_add(1);
        let (Some(checked), Some(after)) = (buf.get(from..end), buf.get(end..)) else {
            return Candidate::Broken;
        };
        // Room for the checksum and the line end behind it.
        if checked.len().saturating_add(6) > MAX_TELEGRAM {
            return Candidate::Broken;
        }
        let Some(head) =
            core::str::from_utf8(checked).ok().and_then(|t| t.strip_prefix('/')?.strip_suffix('!'))
        else {
            return Candidate::Broken;
        };

        let digits = after.iter().take(4).take_while(|b| b.is_ascii_hexdigit()).count();
        if self.require_checksum {
            if digits < 4 {
                return if digits == after.len() { Candidate::Partial } else { Candidate::Broken };
            }
            let printed =
                after.iter().take(4).fold(0u16, |crc, b| (crc << 4) | u16::from(hex_digit(*b).unwrap_or(0)));
            if printed != crc16(checked) {
                return Candidate::Broken;
            }
        }
        let checksum = if digits == 4 { 4 } else { 0 };

        // The checksum completes the telegram. Some meters send no line end behind it, so
        // it is taken when it is there and not waited for.
        let line_end = match after.get(checksum..) {
            Some([b'\r', b'\n', ..]) => 2,
            Some([b'\n', ..]) => 1,
            _ => 0,
        };
        let (identification, body) = head.split_once('\n').unwrap_or((head, ""));
        let telegram = Telegram { identification: identification.trim_end(), body };
        Candidate::Whole(telegram, end.saturating_add(checksum).saturating_add(line_end))
    }
}

/// What the bytes between a `/` and a `!` turned out to be.
enum Candidate<'a> {
    /// A telegram, and the offset just behind it.
    Whole(Telegram<'a>, usize),
    /// The checksum has not arrived completely.
    Partial,
    /// Not a telegram.
    Broken,
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;
    use alloc::string::String;
    use alloc::vec::Vec;

    /// The DSMR 5.0.2 example telegram, transcribed from the printed standard.
    ///
    /// The printed checksum (`EF2F`) does not fit the printed text, whose line breaks are not
    /// the telegram's. So it is computed here, and [`crc16`] has a published check value.
    const DSMR_5_BODY: &str = concat!(
        "/ISk5\\2MT382-1000\r\n",
        "\r\n",
        "1-3:0.2.8(50)\r\n",
        "0-0:1.0.0(101209113020W)\r\n",
        "0-0:96.1.1(4B384547303034303436333935353037)\r\n",
        "1-0:1.8.1(123456.789*kWh)\r\n",
        "1-0:1.8.2(123456.789*kWh)\r\n",
        "1-0:2.8.1(123456.789*kWh)\r\n",
        "1-0:2.8.2(123456.789*kWh)\r\n",
        "0-0:96.14.0(0002)\r\n",
        "1-0:1.7.0(01.193*kW)\r\n",
        "1-0:2.7.0(00.000*kW)\r\n",
        "0-0:96.7.21(00004)\r\n",
        "0-0:96.7.9(00002)\r\n",
        "1-0:99.97.0(2)(0-0:96.7.19)(101208152415W)(0000000240*s)(101208151004W)(0000000301*s)\r\n",
        "1-0:32.32.0(00002)\r\n",
        "1-0:32.36.0(00000)\r\n",
        "0-0:96.13.0(303132333435363738393A3B3C3D3E3F)\r\n",
        "1-0:32.7.0(220.1*V)\r\n",
        "1-0:31.7.0(001*A)\r\n",
        "1-0:21.7.0(01.111*kW)\r\n",
        "1-0:22.7.0(04.444*kW)\r\n",
        "0-1:24.1.0(003)\r\n",
        "0-1:96.1.0(3232323241424344313233343536373839)\r\n",
        "0-1:24.2.1(101209112500W)(12785.123*m3)\r\n",
        "!"
    );

    fn dsmr_5() -> String {
        format!("{DSMR_5_BODY}{:04X}\r\n", crc16(DSMR_5_BODY.as_bytes()))
    }

    /// CRC-16/ARC's published check value, computed by nobody who has heard of DSMR.
    #[test]
    fn the_checksum_matches_the_published_check_value() {
        assert_eq!(crc16(b"123456789"), 0xBB3D);
        assert_eq!(crc16(b""), 0x0000, "an empty message hashes to the initial value");
    }

    /// And it is *not* HDLC's frame check sequence. Two CRCs in one crate is exactly the
    /// situation where one gets used for the other.
    #[cfg(feature = "hdlc")]
    #[test]
    fn the_two_checksums_in_this_crate_are_different_functions() {
        assert_ne!(crc16(b"123456789"), crate::transport::hdlc::fcs16(b"123456789"));
        assert_eq!(crate::transport::hdlc::fcs16(b"123456789"), 0x906E);
    }

    #[test]
    fn the_specifications_example_telegram_parses() {
        let stream = dsmr_5();
        let mut reader = TelegramReader::new();
        let Found::Telegram { telegram, consumed } = reader.next_telegram(stream.as_bytes()) else {
            panic!("the example telegram must parse")
        };
        assert_eq!(consumed, stream.len());
        assert_eq!(telegram.identification, r"ISk5\2MT382-1000");
        assert_eq!(telegram.manufacturer(), Some("ISk"));

        // Every line parses, and there are as many as were sent.
        let lines: Vec<_> = telegram.lines().map(|l| l.unwrap()).collect();
        assert_eq!(lines.len(), 23);

        // A reading, exact: 123456.789 kWh is 123 456 789 Wh and not a float.
        let energy = telegram.get(Obis::new(1, 0, 1, 8, 1, 255)).unwrap();
        let v = energy.scaled(0).unwrap();
        assert_eq!(v.value, 123_456_789);
        assert_eq!(v.scaler, 0);
        assert_eq!(v.unit, Unit::WATT_HOUR);

        // A power in kW keeps its three decimals the same way.
        let power = telegram.get(Obis::new(1, 0, 1, 7, 0, 255)).unwrap();
        assert_eq!(power.scaled(0).unwrap(), ScaledValue::new(1193, 0, Unit::WATT));

        // A counter.
        assert_eq!(telegram.get(Obis::new(0, 0, 96, 7, 21, 255)).unwrap().integer(0), Some(4));

        // A timestamp, with the daylight-saving flag and no invented offset.
        let clock = telegram.get(Obis::new(0, 0, 1, 0, 0, 255)).unwrap();
        let ts = clock.timestamp(0).unwrap();
        assert_eq!((ts.year, ts.month, ts.day_of_month), (2010, 12, 9));
        assert_eq!((ts.hour, ts.minute, ts.second), (11, 30, 20));
        assert_eq!(ts.deviation, DEVIATION_NOT_SPECIFIED, "P1 carries no UTC offset");
        assert_eq!(ts.utc_offset_minutes(), None, "and so it refuses to name one");
        assert!(!ts.status.daylight_saving_active(), "W is winter");

        // The equipment identifier is hex-encoded text.
        let id = telegram.get(Obis::new(0, 0, 96, 1, 1, 255)).unwrap();
        let mut out = [0u8; 32];
        let n = id.decode_hex(&mut out).unwrap();
        assert_eq!(&out[..n], b"K8EG004046395507");
    }

    /// A timestamp field is thirteen bytes of anything, not thirteen digits.
    #[test]
    fn a_timestamp_full_of_letters_is_refused_rather_than_overflowing() {
        // Found by `cargo fuzz`. The digit pair was validated with `then_some`, which
        // takes its argument by value — so `hi * 10` ran before the `hi <= 9` guard
        // could reject it, and any byte above `'9'` overflows a `u8`. Most of the
        // printable range does: `'g'` is 103, and 103 - '0' is 55.
        //
        // A P1 port is a serial connector on the outside of a meter. Thirteen bytes of
        // line noise in a timestamp field is a loose plug, not an attack, and it must
        // read as "no timestamp".
        for raw in [
            "(gggggggggggg W)", // letters throughout
            "(gggggggggggS)",   // and with a valid daylight-saving flag
            "(101209112500g)",  // a good timestamp, bad flag
            "(1012091125zzW)",  // letters only in the seconds
            "(zz1209112500W)",  // and only in the year
            "(::::::::::::W)",  // ':' is 58 — just above '9', the boundary case
            "(////////////W)",  // '/' is 47 — just below '0', which `checked_sub` caught
        ] {
            let line = Line { obis: Obis::new(0, 0, 1, 0, 0, 255), raw };
            assert_eq!(line.timestamp(0), None, "{raw} is not a timestamp");
        }

        // The boundary the guard actually defends: '9' is the last digit that works.
        let good = Line { obis: Obis::new(0, 0, 1, 0, 0, 255), raw: "(991231235959W)" };
        let ts = good.timestamp(0).expect("all nines is a real timestamp");
        assert_eq!((ts.year, ts.month, ts.day_of_month), (2099, 12, 31));
        assert_eq!((ts.hour, ts.minute, ts.second), (23, 59, 59));
    }

    /// The gas line carries two values, and the second is the reading.
    #[test]
    fn a_line_with_several_values_keeps_them_all() {
        let stream = dsmr_5();
        let mut reader = TelegramReader::new();
        let Found::Telegram { telegram, .. } = reader.next_telegram(stream.as_bytes()) else { panic!() };
        let gas = telegram.get(Obis::new(0, 1, 24, 2, 1, 255)).unwrap();
        let values: Vec<_> = gas.values().collect();
        assert_eq!(values, ["101209112500W", "12785.123*m3"]);
        assert_eq!(gas.timestamp(0).unwrap().year, 2010);
        // The reading is the *second* value, so a parser that only looks at the first
        // reports a gas meter that reads zero.
        let volume = ScaledValue::new(12_785_123, -3, Unit::CUBIC_METRE);
        assert_eq!(gas.scaled(1), Some(volume));
        assert_eq!(gas.device_reading(), Some((gas.timestamp(0).unwrap(), volume)));
    }

    /// An event log puts an OBIS code *inside* a value. Splitting on `:` or `.` instead
    /// of on parentheses turns that line into nonsense.
    #[test]
    fn an_obis_code_inside_a_value_does_not_confuse_the_split() {
        let line = Line::parse(
            "1-0:99.97.0(2)(0-0:96.7.19)(101208152415W)(0000000240*s)(101208151004W)(0000000301*s)",
        )
        .unwrap();
        assert_eq!(line.obis, Obis::new(1, 0, 99, 97, 0, 255));
        let values: Vec<_> = line.values().collect();
        assert_eq!(values.len(), 6);
        assert_eq!(values[1], "0-0:96.7.19");
        assert_eq!(line.integer(0), Some(2), "the first value is the number of entries");
    }

    #[test]
    fn a_corrupted_telegram_is_refused_rather_than_read() {
        let mut stream = dsmr_5().into_bytes();
        // Flip a digit in a reading. The checksum is the only thing that can notice.
        let at = stream.windows(6).position(|w| w == b"123456").unwrap();
        stream[at] = b'9';
        let mut reader = TelegramReader::new();
        assert_eq!(reader.next_telegram(&stream), Found::Incomplete { discard: stream.len() });
    }

    #[test]
    fn a_partial_telegram_is_waited_for_rather_than_discarded() {
        let stream = dsmr_5();
        let bytes = stream.as_bytes();
        let mut reader = TelegramReader::new();
        // Everything up to the last checksum digit is incomplete. From there on the
        // telegram is whole — the checksum is what says so, not the newline after it.
        let complete_at = bytes.len() - 2;
        for cut in 1..complete_at {
            assert_eq!(
                reader.next_telegram(bytes.get(..cut).unwrap()),
                Found::Incomplete { discard: 0 },
                "a telegram cut at {cut} must be waited for, not rejected or discarded"
            );
        }
        assert!(matches!(reader.next_telegram(bytes.get(..complete_at).unwrap()), Found::Telegram { .. }));
        assert!(matches!(reader.next_telegram(bytes), Found::Telegram { .. }));
    }

    /// A reader that started mid-telegram has to find the start of the next one, and a
    /// port that has been running for hours is exactly that situation.
    #[test]
    fn a_reader_that_starts_mid_telegram_finds_the_next_one() {
        let one = dsmr_5();
        let mut stream = String::from("6.666*kW)\r\n!ABCD\r\n"); // the tail of a previous one
        stream.push_str(&one);
        let mut reader = TelegramReader::new();
        let Found::Telegram { telegram, consumed } = reader.next_telegram(stream.as_bytes()) else {
            panic!("the whole telegram behind the fragment must be found")
        };
        assert_eq!(telegram.manufacturer(), Some("ISk"));
        assert_eq!(consumed, stream.len());
        assert!(reader.discarded() > 0);
    }

    #[test]
    fn two_telegrams_back_to_back_are_read_one_after_the_other() {
        let mut stream = dsmr_5();
        stream.push_str(&dsmr_5());
        let mut reader = TelegramReader::new();
        let Found::Telegram { consumed, .. } = reader.next_telegram(stream.as_bytes()) else { panic!() };
        assert_eq!(consumed, stream.len() / 2, "the first telegram ends where the second begins");
        let rest = stream.as_bytes().get(consumed..).unwrap();
        assert!(matches!(reader.next_telegram(rest), Found::Telegram { .. }));
    }

    /// DSMR 2.x and 3.x meters send no checksum. Reading them is a deliberate choice with
    /// a name, not a fallback that quietly stops checking.
    #[test]
    fn a_telegram_with_no_checksum_needs_a_reader_that_says_so() {
        let stream = "/KMP5 KAM\r\n\r\n1-0:1.8.1(000123.456*kWh)\r\n!\r\n";
        assert!(matches!(TelegramReader::new().next_telegram(stream.as_bytes()), Found::Incomplete { .. }));
        let Found::Telegram { telegram, .. } =
            TelegramReader::without_checksum().next_telegram(stream.as_bytes())
        else {
            panic!("the unchecked reader accepts it")
        };
        assert_eq!(telegram.manufacturer(), Some("KMP"));
    }

    #[test]
    fn a_decimal_keeps_every_digit_it_was_given() {
        assert_eq!(parse_decimal("123456.789"), Some((123_456_789, 3)));
        assert_eq!(parse_decimal("00.000"), Some((0, 3)));
        assert_eq!(parse_decimal("001"), Some((1, 0)));
        assert_eq!(parse_decimal("-1.5"), Some((-15, 1)));
        assert_eq!(parse_decimal("1.2.3"), None);
        assert_eq!(parse_decimal(""), None);
        assert_eq!(parse_decimal("12a"), None);
    }

    #[test]
    fn an_si_prefix_becomes_a_scaler_rather_than_a_new_unit() {
        assert_eq!(parse_unit("kWh"), Some((Unit::WATT_HOUR, 3)));
        assert_eq!(parse_unit("Wh"), Some((Unit::WATT_HOUR, 0)));
        assert_eq!(parse_unit("GJ"), Some((Unit::JOULE, 9)));
        assert_eq!(parse_unit("m3"), Some((Unit::CUBIC_METRE, 0)));
        assert_eq!(parse_unit("furlong"), None);
    }

    #[test]
    fn a_summer_timestamp_carries_the_daylight_saving_bit() {
        let summer = parse_timestamp("230704120000S").unwrap();
        assert!(summer.status.daylight_saving_active());
        assert_eq!((summer.year, summer.month, summer.day_of_month), (2023, 7, 4));
        assert!(parse_timestamp("2307041200000").is_none(), "the flag must be S or W");
        assert!(parse_timestamp("23070412000").is_none(), "eleven digits are too few");
    }

    /// Digits that name no instant are no timestamp.
    #[test]
    fn an_impossible_date_is_no_timestamp() {
        for raw in ["101309112500W", "100231112500W", "230229000000W", "101209240000W", "101209116000W"] {
            assert!(parse_timestamp(raw).is_none(), "{raw}");
        }
        assert!(parse_timestamp("240229000000W").is_some(), "2024 is a leap year");
    }

    fn telegram(body: &str) -> Vec<u8> {
        format!("{body}{:04X}\r\n", crc16(body.as_bytes())).into_bytes()
    }

    #[test]
    fn a_whole_telegram_is_read_whatever_follows_it() {
        let mut stream = dsmr_5().into_bytes();
        let whole = stream.len();
        stream.extend_from_slice(&[0xFF, 0x80]);
        assert!(matches!(
            TelegramReader::new().next_telegram(&stream),
            Found::Telegram { consumed, .. } if consumed == whole
        ));
    }

    #[test]
    fn a_telegram_behind_a_damaged_one_is_read() {
        let good = telegram("/KFM5KAIFA\r\n\r\n1-0:1.8.1(000001.000*kWh)\r\n!");
        let mut flipped = dsmr_5().into_bytes();
        flipped[40] ^= 0x01;
        let mut binary = dsmr_5().into_bytes();
        binary[40] = 0xFF;
        // Cut in the middle of a line, so the next `/` does not start one.
        let cut = dsmr_5().into_bytes()[..100].to_vec();
        for damaged in [flipped, binary, cut] {
            let mut stream = damaged.clone();
            stream.extend_from_slice(&good);
            let mut reader = TelegramReader::new();
            let Found::Telegram { telegram, consumed } = reader.next_telegram(&stream) else {
                panic!("the good telegram must be found")
            };
            assert_eq!(telegram.identification, "KFM5KAIFA");
            assert_eq!(consumed, stream.len());
            assert_eq!(reader.discarded(), damaged.len());
        }
    }

    /// Two megabytes with no end: what the caller holds stays bounded.
    #[test]
    fn a_telegram_that_never_ends_is_dropped() {
        let mut reader = TelegramReader::new();
        let mut held: Vec<u8> = b"/".to_vec();
        for _ in 0..2048 {
            held.extend_from_slice(&[b'A'; 1024]);
            let Found::Incomplete { discard } = reader.next_telegram(&held) else {
                panic!("no telegram here")
            };
            held.drain(..discard);
            assert!(held.len() <= MAX_TELEGRAM);
        }
        assert_eq!(reader.discarded(), 1 + 2048 * 1024 - held.len());

        // And the next good telegram is read.
        held.extend_from_slice(b"\r\n");
        held.extend_from_slice(dsmr_5().as_bytes());
        assert!(matches!(reader.next_telegram(&held), Found::Telegram { .. }));
    }

    /// Every `/` is a possible start. Checking each against the same `!` would read this
    /// input a million times over; the test would not finish.
    #[test]
    fn many_starts_cost_one_pass() {
        for start in ["/", "/\n", "\n/"] {
            let mut stream = start.repeat(1_000_000).into_bytes();
            stream.extend_from_slice(b"!0000\r\n");
            let len = stream.len();
            assert_eq!(TelegramReader::new().next_telegram(&stream), Found::Incomplete { discard: len });
        }
    }

    /// The gas lines of a DSMR 3 meter: the number is on a line of its own, its unit in
    /// the line before, and the time has no season.
    #[test]
    fn a_dsmr_3_gas_reading_continues_on_the_next_line() {
        let stream = "/KMP5 KA6U001585575011\r\n\r\n0-1:24.1.0(3)\r\n\
            0-1:24.3.0(121030140000)(00)(60)(1)(0-1:24.2.1)(m3)\r\n(00024.123)\r\n0-1:24.4.0(1)\r\n!\r\n";
        let mut reader = TelegramReader::without_checksum();
        let Found::Telegram { telegram, .. } = reader.next_telegram(stream.as_bytes()) else {
            panic!("a telegram")
        };
        assert_eq!(telegram.lines().collect::<Result<Vec<_>>>().unwrap().len(), 3);

        let gas = telegram.get(Obis::new(0, 1, 24, 3, 0, 255)).unwrap();
        let (time, volume) = gas.device_reading().unwrap();
        assert_eq!((time.year, time.month, time.day_of_month, time.hour), (2012, 10, 30, 14));
        assert_eq!(time.status, ClockStatus::NOT_SPECIFIED);
        assert_eq!(volume, ScaledValue::new(24_123, -3, Unit::CUBIC_METRE));
    }

    #[test]
    fn a_continuation_with_no_line_before_it_is_an_error() {
        let stream = "/KMP5\r\n\r\n(00024.123)\r\n!\r\n";
        let mut reader = TelegramReader::without_checksum();
        let Found::Telegram { telegram, .. } = reader.next_telegram(stream.as_bytes()) else {
            panic!("a telegram")
        };
        assert!(telegram.lines().next().unwrap().is_err());
    }
}
