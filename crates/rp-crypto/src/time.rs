//! The few date formats crypto reads: RFC 3339 (from `rp_mime`'s `Date`
//! conversion) and ASN.1 UTCTime / GeneralizedTime (OCSP and CRLs).

/// Days since 1970-01-01 of a proleptic Gregorian date (H. Hinnant's
/// `days_from_civil`).
pub fn days_from_civil(year: i64, month: u32, day: u32) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year - era * 400;
    let month = i64::from(month);
    let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn num(text: &str) -> Option<u32> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

fn seconds(year: i64, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> Option<i64> {
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        return None;
    }
    Some(
        days_from_civil(year, month, day) * 86_400
            + i64::from(hour) * 3600
            + i64::from(minute) * 60
            + i64::from(second),
    )
}

/// `2026-11-28T10:00:00+01:00` (or `Z`), fractions ignored.
pub fn parse_rfc3339(text: &str) -> Option<i64> {
    let (date, rest) = text.split_once(['T', 't', ' '])?;
    let mut d = date.split('-');
    let (year, month, day) = (num(d.next()?)?, num(d.next()?)?, num(d.next()?)?);
    let (clock, offset) = rest.split_at(rest.find(['Z', 'z', '+', '-'])?);
    let clock = clock.split('.').next()?;
    let mut c = clock.split(':');
    let (hour, minute, second) = (num(c.next()?)?, num(c.next()?)?, num(c.next()?)?);
    let base = seconds(i64::from(year), month, day, hour, minute, second)?;
    let offset = match offset.chars().next()? {
        'Z' | 'z' => 0,
        sign => {
            let (h, m) = offset[1..].split_once(':')?;
            let minutes = i64::from(num(h)?) * 60 + i64::from(num(m)?);
            if sign == '-' { -minutes } else { minutes }
        }
    };
    Some(base - offset * 60)
}

/// ASN.1 UTCTime (tag 0x17, `YYMMDDHHMMSSZ`) or GeneralizedTime (tag 0x18,
/// `YYYYMMDDHHMMSSZ`, fractions ignored).
pub fn parse_asn1(tag: u8, contents: &[u8]) -> Option<i64> {
    let text = std::str::from_utf8(contents).ok()?;
    let text = text.strip_suffix('Z')?;
    let text = text.split('.').next()?;
    let (year, rest) = match tag {
        0x17 if text.len() == 12 => {
            let yy = i64::from(num(&text[..2])?);
            (if yy >= 50 { 1900 + yy } else { 2000 + yy }, &text[2..])
        }
        0x18 if text.len() == 14 => (i64::from(num(&text[..4])?), &text[4..]),
        _ => return None,
    };
    let part = |at: usize| num(&rest[at..at + 2]);
    seconds(year, part(0)?, part(2)?, part(4)?, part(6)?, part(8)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(parse_rfc3339("2026-11-01T00:00:00Z"), Some(1_793_491_200));
        assert_eq!(
            parse_rfc3339("2026-11-01T01:30:00+01:30"),
            Some(1_793_491_200)
        );
        assert_eq!(
            parse_rfc3339("2026-10-31T23:00:00.5-01:00"),
            Some(1_793_491_200)
        );
        assert_eq!(parse_rfc3339("yesterday"), None);
        assert_eq!(parse_asn1(0x18, b"20261101000000Z"), Some(1_793_491_200));
        assert_eq!(parse_asn1(0x17, b"261101000000Z"), Some(1_793_491_200));
        assert_eq!(parse_asn1(0x17, b"991231235959Z"), Some(946_684_799));
        assert_eq!(parse_asn1(0x18, b"2026110100000Z"), None);
    }
}
