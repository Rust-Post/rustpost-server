//! Dates for the `date` extension (RFC 5260): RFC 2822 date-time
//! parsing, zone offsets and date parts. Civil arithmetic is done here on
//! Unix seconds; jiff supplies the local zone's offset.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DatePart {
    Year,
    Month,
    Day,
    Date,
    Julian,
    Hour,
    Minute,
    Second,
    Time,
    Iso8601,
    Std11,
    Zone,
    Weekday,
}

impl DatePart {
    pub fn from_name(name: &str) -> Option<DatePart> {
        Some(match name.to_ascii_lowercase().as_str() {
            "year" => DatePart::Year,
            "month" => DatePart::Month,
            "day" => DatePart::Day,
            "date" => DatePart::Date,
            "julian" => DatePart::Julian,
            "hour" => DatePart::Hour,
            "minute" => DatePart::Minute,
            "second" => DatePart::Second,
            "time" => DatePart::Time,
            "iso8601" => DatePart::Iso8601,
            "std11" => DatePart::Std11,
            "zone" => DatePart::Zone,
            "weekday" => DatePart::Weekday,
            _ => return None,
        })
    }
}

/// `time-zone = ( "+" / "-" ) 4DIGIT` (RFC 5260 §4.1), as seconds east
/// of UTC.
pub(crate) fn parse_zone(s: &str) -> Option<i32> {
    let b = s.as_bytes();
    if b.len() != 5 || !b[1..].iter().all(u8::is_ascii_digit) {
        return None;
    }
    let sign = match b[0] {
        b'+' => 1,
        b'-' => -1,
        _ => return None,
    };
    let hours = i32::from(b[1] - b'0') * 10 + i32::from(b[2] - b'0');
    let minutes = i32::from(b[3] - b'0') * 10 + i32::from(b[4] - b'0');
    if minutes > 59 {
        return None;
    }
    Some(sign * (hours * 3600 + minutes * 60))
}

/// Days since 1970-01-01 of a proleptic Gregorian date.
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, i64, i64) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

fn days_in_month(y: i64, m: i64) -> i64 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        _ if (y % 4 == 0 && y % 100 != 0) || y % 400 == 0 => 29,
        _ => 28,
    }
}

const MONTHS: [&str; 12] = [
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec",
];
const MONTH_NAMES: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const DAY_NAMES: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];

/// A point in time with the zone offset it is shown in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Moment {
    /// Unix seconds.
    pub seconds: i64,
    /// Seconds east of UTC.
    pub offset: i32,
}

/// Removes comments (nested parentheses).
fn strip_comments(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut depth = 0u32;
    for c in s.chars() {
        match c {
            '(' => depth += 1,
            ')' if depth > 0 => depth -= 1,
            _ if depth > 0 => {}
            c => out.push(c),
        }
    }
    out
}

/// The date-time of a header field: the whole value, or what follows
/// the last semicolon (a `Received` field). RFC 2822 §3.3 with its
/// obsolete forms (two-digit years, named zones). None when it is not a
/// valid date.
pub(crate) fn parse_header_date(value: &str) -> Option<Moment> {
    let text = match value.rfind(';') {
        Some(i) => &value[i + 1..],
        None => value,
    };
    let text = strip_comments(text);
    let mut words: Vec<&str> = text
        .split([' ', '\t', '\r', '\n'])
        .filter(|w| !w.is_empty())
        .collect();
    // Optional day of week.
    if let Some(first) = words.first() {
        let w = first.trim_end_matches(',');
        if w.len() >= 3 && w.chars().all(|c| c.is_ascii_alphabetic()) {
            words.remove(0);
        } else if let Some(rest) = first.split_once(',').map(|(_, r)| r) {
            // "Tue,1" without a space.
            if !rest.is_empty() {
                words[0] = rest;
            }
        }
    }
    if let Some(w) = words.first()
        && *w == ","
    {
        words.remove(0);
    }
    // "1 Apr 1997 09:06:31 -0800" or with "1-Apr-1997".
    let (day, month, year, rest) = if words.len() >= 3 {
        (words[0], words[1], words[2], &words[3..])
    } else if words.len() == 2 {
        let mut parts = words[0].split('-');
        let (d, m, y) = (parts.next()?, parts.next()?, parts.next()?);
        (d, m, y, &words[1..])
    } else {
        return None;
    };
    let day: i64 = parse_digits(day, 1, 2)?;
    let month = MONTHS.iter().position(|m| month.eq_ignore_ascii_case(m))? as i64 + 1;
    let year_digits = year.len();
    let mut year: i64 = parse_digits(year, 2, 4)?;
    if year_digits == 2 {
        year += if year < 50 { 2000 } else { 1900 };
    } else if year_digits == 3 {
        year += 1900;
    }
    if day > days_in_month(year, month) {
        return None;
    }
    let (time, zone) = match rest {
        [time, zone, ..] => (*time, Some(*zone)),
        [time] => (*time, None),
        [] => return None,
    };
    let mut hms = time.split(':');
    let hour: i64 = parse_digits(hms.next()?, 1, 2)?;
    let minute: i64 = parse_digits(hms.next()?, 1, 2)?;
    let second: i64 = match hms.next() {
        Some(s) => parse_digits(s, 1, 2)?,
        None => 0,
    };
    if hms.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    let offset = match zone {
        Some(z) => zone_offset(z)?,
        None => 0,
    };
    let local = days_from_civil(year, month, day) * 86_400 + hour * 3600 + minute * 60 + second;
    Some(Moment {
        seconds: local - i64::from(offset),
        offset,
    })
}

fn parse_digits(s: &str, min: usize, max: usize) -> Option<i64> {
    (s.len() >= min && s.len() <= max && s.bytes().all(|b| b.is_ascii_digit()))
        .then(|| s.parse().ok())?
}

/// A zone of RFC 2822 §3.3 or §4.3: `+hhmm`, `-hhmm`, `UT`, `GMT`, the
/// US zones, or a military letter (taken as `-0000`).
fn zone_offset(z: &str) -> Option<i32> {
    if let Some(offset) = parse_zone(z) {
        return Some(offset);
    }
    let hours = match z.to_ascii_uppercase().as_str() {
        "UT" | "GMT" | "Z" => 0,
        "EDT" => -4,
        "EST" | "CDT" => -5,
        "CST" | "MDT" => -6,
        "MST" | "PDT" => -7,
        "PST" => -8,
        s if s.len() == 1 && s.bytes().all(|b| b.is_ascii_alphabetic() && b != b'J') => 0,
        _ => return None,
    };
    Some(hours * 3600)
}

/// `+hhmm` / `-hhmm`; zero is `+0000`.
pub(crate) fn format_zone(offset: i32) -> String {
    let sign = if offset < 0 { '-' } else { '+' };
    let abs = offset.unsigned_abs();
    format!("{sign}{:02}{:02}", abs / 3600, (abs % 3600) / 60)
}

/// The value of `part` for `moment` shown at its offset.
pub(crate) fn part(moment: Moment, part: DatePart) -> String {
    let local = moment.seconds + i64::from(moment.offset);
    let days = local.div_euclid(86_400);
    let secs = local.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    let (hh, mm, ss) = (secs / 3600, (secs % 3600) / 60, secs % 60);
    let weekday = (days + 4).rem_euclid(7);
    match part {
        DatePart::Year => format!("{y:04}"),
        DatePart::Month => format!("{m:02}"),
        DatePart::Day => format!("{d:02}"),
        DatePart::Date => format!("{y:04}-{m:02}-{d:02}"),
        DatePart::Julian => (days - days_from_civil(1858, 11, 17)).to_string(),
        DatePart::Hour => format!("{hh:02}"),
        DatePart::Minute => format!("{mm:02}"),
        DatePart::Second => format!("{ss:02}"),
        DatePart::Time => format!("{hh:02}:{mm:02}:{ss:02}"),
        DatePart::Iso8601 => {
            let zone = if moment.offset == 0 {
                "Z".to_owned()
            } else {
                let z = format_zone(moment.offset);
                format!("{}:{}", &z[..3], &z[3..])
            };
            format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}{zone}")
        }
        DatePart::Std11 => format!(
            "{}, {d} {} {y:04} {hh:02}:{mm:02}:{ss:02} {}",
            DAY_NAMES[weekday as usize],
            MONTH_NAMES[(m - 1) as usize],
            format_zone(moment.offset)
        ),
        DatePart::Zone => format_zone(moment.offset),
        DatePart::Weekday => weekday.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str, what: DatePart) -> String {
        part(parse_header_date(s).unwrap_or_else(|| panic!("{s}")), what)
    }

    #[test]
    fn parses_rfc2822_dates() {
        let m = parse_header_date("Tue, 1 Apr 1997 09:06:31 -0800 (PST)").unwrap();
        assert_eq!(m.offset, -8 * 3600);
        assert_eq!(part(m, DatePart::Std11), "Tue, 1 Apr 1997 09:06:31 -0800");
        assert_eq!(part(m, DatePart::Iso8601), "1997-04-01T09:06:31-08:00");
        assert_eq!(
            part(Moment { offset: 0, ..m }, DatePart::Iso8601),
            "1997-04-01T17:06:31Z"
        );
        assert_eq!(
            p(" Mon, 31 Mar 1997 18:26:10 -0800", DatePart::Date),
            "1997-03-31"
        );
        assert_eq!(
            p(
                "from a by b; Sun, 6 Jan 2008 23:59:00 +0100",
                DatePart::Weekday
            ),
            "0"
        );
        assert_eq!(p("6 Jan 08 23:59 GMT", DatePart::Year), "2008");
        assert_eq!(p("6 Jan 99 23:59 EST", DatePart::Zone), "-0500");
        assert_eq!(p("1 jan 2000 00:00:00 +0000", DatePart::Julian), "51544");
        assert_eq!(p("17 Nov 1858 00:00:00 +0000", DatePart::Julian), "0");
        assert_eq!(p("Sat,29 Feb 2020 12:00:00 +0000", DatePart::Day), "29");
        for bad in [
            "",
            "yesterday",
            "32 Jan 2020 00:00 +0000",
            "29 Feb 2021 00:00 +0000",
            "1 Foo 2020 00:00 +0000",
            "1 Jan 2020 24:00 +0000",
            "1 Jan 2020 12:00 +01",
        ] {
            assert_eq!(parse_header_date(bad), None, "{bad}");
        }
    }

    #[test]
    fn zones() {
        assert_eq!(parse_zone("+0100"), Some(3600));
        assert_eq!(parse_zone("-0530"), Some(-(5 * 3600 + 30 * 60)));
        assert_eq!(parse_zone("+01:00"), None);
        assert_eq!(parse_zone("0100"), None);
        assert_eq!(parse_zone("+0160"), None);
        assert_eq!(format_zone(0), "+0000");
        assert_eq!(format_zone(-3600), "-0100");
    }

    #[test]
    fn civil_round_trip() {
        for days in [-719_468, -1, 0, 1, 10_957, 2_932_896] {
            let (y, m, d) = civil_from_days(days);
            assert_eq!(days_from_civil(y, m, d), days);
        }
        assert_eq!(civil_from_days(0), (1970, 1, 1));
    }
}
