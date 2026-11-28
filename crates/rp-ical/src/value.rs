//! Value types: TEXT escaping (RFC 5545 §3.3.11), parameter quoting with
//! RFC 6868 carets, DATE and DATE-TIME, DURATION, PERIOD, UTC-OFFSET and
//! calendar user addresses.

use crate::Line;
use jiff::civil::{Date, DateTime};

/// Escapes TEXT: backslash, semicolon, comma and newline.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.push_str("\\\\"),
            ';' => out.push_str("\\;"),
            ',' => out.push_str("\\,"),
            '\r' if chars.peek() == Some(&'\n') => {}
            '\n' | '\r' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out
}

/// Unescapes TEXT. Unknown escapes keep the escaped character.
pub fn text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') | Some('N') => out.push('\n'),
            Some(other) => out.push(other),
            None => out.push('\\'),
        }
    }
    out
}

/// Splits a raw list value at commas that are not escaped.
pub fn split_list(raw: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (i, b) in raw.bytes().enumerate() {
        match b {
            b'\\' if !escaped => escaped = true,
            b',' if !escaped => {
                parts.push(&raw[start..i]);
                start = i + 1;
            }
            _ => escaped = false,
        }
    }
    parts.push(&raw[start..]);
    parts
}

/// A parameter value as written: carets encoded (RFC 6868) and quoted
/// when it holds `:`, `;` or `,`.
pub fn quote_param(value: &str) -> String {
    let mut encoded = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '^' => encoded.push_str("^^"),
            '\n' => encoded.push_str("^n"),
            '"' => encoded.push_str("^'"),
            '\r' => {}
            c => encoded.push(c),
        }
    }
    if encoded.contains([':', ';', ',']) {
        format!("\"{encoded}\"")
    } else {
        encoded
    }
}

/// A DATE or DATE-TIME value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DateOrDateTime {
    Date(Date),
    /// `utc` for a trailing `Z`; otherwise local, in `tzid` when the line
    /// has one, else floating.
    DateTime {
        local: DateTime,
        utc: bool,
        tzid: Option<String>,
    },
}

impl DateOrDateTime {
    /// The first value of a line, reading its VALUE and TZID parameters.
    pub fn from_line(line: &Line) -> Option<Self> {
        let first = line.value.split(',').next()?;
        Self::parse_with(first, line)
    }

    /// Every value of a list line (EXDATE, RDATE without periods).
    pub fn list(line: &Line) -> Vec<Self> {
        line.value
            .split(',')
            .filter_map(|v| Self::parse_with(v, line))
            .collect()
    }

    fn parse_with(value: &str, line: &Line) -> Option<Self> {
        let is_date = line
            .param("VALUE")
            .is_some_and(|v| v.eq_ignore_ascii_case("DATE"));
        Self::parse(value, is_date, line.param("TZID"))
    }

    /// `20261201`, `20261201T100000`, `20261201T090000Z`.
    pub fn parse(value: &str, is_date: bool, tzid: Option<&str>) -> Option<Self> {
        let value = value.trim();
        if is_date || value.len() == 8 {
            return parse_date(value).map(Self::Date);
        }
        let (local, utc) = match value.strip_suffix(['Z', 'z']) {
            Some(rest) => (rest, true),
            None => (value, false),
        };
        let (date, time) = local.split_once(['T', 't'])?;
        let date = parse_date(date)?;
        if time.len() != 6 || !time.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let hour: i8 = time[0..2].parse().ok()?;
        let minute: i8 = time[2..4].parse().ok()?;
        // A leap second reads as the second before it.
        let second: i8 = time[4..6].parse::<i8>().ok()?.min(59);
        if hour > 23 || minute > 59 {
            return None;
        }
        let local = date.at(hour, minute, second, 0);
        Some(Self::DateTime {
            local,
            utc,
            tzid: if utc { None } else { tzid.map(str::to_owned) },
        })
    }

    pub fn is_date(&self) -> bool {
        matches!(self, Self::Date(_))
    }

    /// Neither a date nor UTC nor with a TZID.
    pub fn is_floating(&self) -> bool {
        matches!(
            self,
            Self::DateTime {
                utc: false,
                tzid: None,
                ..
            }
        )
    }

    pub fn is_utc(&self) -> bool {
        matches!(self, Self::DateTime { utc: true, .. })
    }

    pub fn tzid(&self) -> Option<&str> {
        match self {
            Self::DateTime { tzid, .. } => tzid.as_deref(),
            Self::Date(_) => None,
        }
    }

    /// The wall clock: a date at midnight.
    pub fn local(&self) -> DateTime {
        match self {
            Self::Date(date) => date.at(0, 0, 0, 0),
            Self::DateTime { local, .. } => *local,
        }
    }

    /// The value text, without parameters.
    pub fn to_value(&self) -> String {
        match self {
            Self::Date(date) => format_date(*date),
            Self::DateTime { local, utc, .. } => {
                let mut out = format_date_time(*local);
                if *utc {
                    out.push('Z');
                }
                out
            }
        }
    }

    /// A line with this value and the VALUE or TZID parameter it needs.
    pub fn to_line(&self, name: &str) -> Line {
        let line = Line::new(name, self.to_value());
        match self {
            Self::Date(_) => line.with_param("VALUE", "DATE"),
            Self::DateTime {
                tzid: Some(tzid), ..
            } => line.with_param("TZID", tzid.as_str()),
            Self::DateTime { .. } => line,
        }
    }
}

fn parse_date(value: &str) -> Option<Date> {
    if value.len() != 8 || !value.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let year: i16 = value[0..4].parse().ok()?;
    let month: i8 = value[4..6].parse().ok()?;
    let day: i8 = value[6..8].parse().ok()?;
    Date::new(year, month, day).ok()
}

/// `YYYYMMDD`.
pub fn format_date(date: Date) -> String {
    format!("{:04}{:02}{:02}", date.year(), date.month(), date.day())
}

/// `YYYYMMDDTHHMMSS`, without zone.
pub fn format_date_time(local: DateTime) -> String {
    format!(
        "{}T{:02}{:02}{:02}",
        format_date(local.date()),
        local.hour(),
        local.minute(),
        local.second()
    )
}

/// A DURATION: whole days (nominal, weeks folded in) and seconds (exact).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Duration {
    pub negative: bool,
    pub days: i64,
    pub seconds: i64,
}

impl Duration {
    /// `P1W`, `-PT15M`, `P1DT2H`. Also accepts `P1W2D`, which some clients
    /// write.
    pub fn parse(value: &str) -> Option<Self> {
        let value = value.trim();
        let (negative, rest) = match value.as_bytes().first()? {
            b'-' => (true, &value[1..]),
            b'+' => (false, &value[1..]),
            _ => (false, value),
        };
        let rest = rest.strip_prefix(['P', 'p'])?;
        let mut duration = Duration {
            negative,
            ..Duration::default()
        };
        let mut number = String::new();
        let mut in_time = false;
        let mut any = false;
        for c in rest.chars() {
            match c.to_ascii_uppercase() {
                'T' if !in_time && number.is_empty() => in_time = true,
                d if d.is_ascii_digit() => number.push(d),
                unit => {
                    let n: i64 = number.parse().ok()?;
                    number.clear();
                    any = true;
                    match (unit, in_time) {
                        ('W', false) => duration.days += n.checked_mul(7)?,
                        ('D', false) => duration.days += n,
                        ('H', true) => duration.seconds += n.checked_mul(3600)?,
                        ('M', true) => duration.seconds += n.checked_mul(60)?,
                        ('S', true) => duration.seconds += n,
                        _ => return None,
                    }
                }
            }
        }
        if !number.is_empty() || !any {
            return None;
        }
        Some(duration)
    }

    pub fn from_seconds(seconds: i64) -> Self {
        Self {
            negative: seconds < 0,
            days: 0,
            seconds: seconds.abs(),
        }
    }

    /// The value text, e.g. `PT1H30M`, `P1D`, `-PT15M`.
    pub fn to_value(&self) -> String {
        let mut out = String::new();
        if self.negative {
            out.push('-');
        }
        out.push('P');
        if self.days > 0 {
            if self.seconds == 0 && self.days % 7 == 0 {
                out.push_str(&format!("{}W", self.days / 7));
                return out;
            }
            out.push_str(&format!("{}D", self.days));
        }
        if self.seconds > 0 || self.days == 0 {
            out.push('T');
            let (h, m, s) = (
                self.seconds / 3600,
                self.seconds % 3600 / 60,
                self.seconds % 60,
            );
            if h > 0 {
                out.push_str(&format!("{h}H"));
            }
            if m > 0 {
                out.push_str(&format!("{m}M"));
            }
            if s > 0 || (h == 0 && m == 0) {
                out.push_str(&format!("{s}S"));
            }
        }
        out
    }

    /// Assuming 24-hour days: for limits and sorting, not for arithmetic.
    pub fn approx_seconds(&self) -> i64 {
        let total = self
            .days
            .saturating_mul(86_400)
            .saturating_add(self.seconds);
        if self.negative { -total } else { total }
    }
}

/// The end of a PERIOD value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeriodEnd {
    At(DateOrDateTime),
    Duration(Duration),
}

/// The values of an RDATE line: plain dates and date-times, or PERIODs
/// with their end.
pub fn periods(line: &Line) -> Vec<(DateOrDateTime, Option<PeriodEnd>)> {
    let is_period = line
        .param("VALUE")
        .is_some_and(|v| v.eq_ignore_ascii_case("PERIOD"));
    let is_date = line
        .param("VALUE")
        .is_some_and(|v| v.eq_ignore_ascii_case("DATE"));
    let tzid = line.param("TZID");
    line.value
        .split(',')
        .filter_map(|item| {
            if is_period || item.contains('/') {
                let (start, end) = item.split_once('/')?;
                let start = DateOrDateTime::parse(start, false, tzid)?;
                let end = if end.trim_start().starts_with(['P', '+', '-', 'p']) {
                    PeriodEnd::Duration(Duration::parse(end)?)
                } else {
                    PeriodEnd::At(DateOrDateTime::parse(end, false, tzid)?)
                };
                Some((start, Some(end)))
            } else {
                Some((DateOrDateTime::parse(item, is_date, tzid)?, None))
            }
        })
        .collect()
}

/// A UTC-OFFSET (`+0100`, `-053000`) in seconds.
pub fn utc_offset(value: &str) -> Option<i32> {
    let value = value.trim();
    let (sign, digits) = match value.as_bytes().first()? {
        b'+' => (1, &value[1..]),
        b'-' => (-1, &value[1..]),
        _ => return None,
    };
    if !(digits.len() == 4 || digits.len() == 6) || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let hours: i32 = digits[0..2].parse().ok()?;
    let minutes: i32 = digits[2..4].parse().ok()?;
    let seconds: i32 = if digits.len() == 6 {
        digits[4..6].parse().ok()?
    } else {
        0
    };
    Some(sign * (hours * 3600 + minutes * 60 + seconds))
}

/// Formats seconds as a UTC-OFFSET.
pub fn format_utc_offset(seconds: i32) -> String {
    let sign = if seconds < 0 { '-' } else { '+' };
    let s = seconds.unsigned_abs();
    let (h, m, rest) = (s / 3600, s % 3600 / 60, s % 60);
    if rest == 0 {
        format!("{sign}{h:02}{m:02}")
    } else {
        format!("{sign}{h:02}{m:02}{rest:02}")
    }
}

/// The address of a `mailto:` calendar user address, lowercase; `None`
/// for other schemes or one without `@`.
pub fn cal_address(value: &str) -> Option<String> {
    let value = value.trim();
    let scheme = value.get(..7)?;
    if !scheme.eq_ignore_ascii_case("mailto:") {
        return None;
    }
    let address = value[7..].trim().to_lowercase();
    (address.contains('@') && !address.starts_with('@') && !address.ends_with('@'))
        .then_some(address)
}

/// `mailto:` plus the address.
pub fn mailto(address: &str) -> String {
    format!("mailto:{address}")
}
