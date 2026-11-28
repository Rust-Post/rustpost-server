//! Time zones: resolving a TZID to zone rules (docs/calendar.md 7.1), and
//! VTIMEZONEs for the objects the server writes.
//!
//! The rules are jiff's: the system's zoneinfo when present, else the copy
//! bundled into the binary. Embedded VTIMEZONE definitions are kept in the
//! stored text but not evaluated, except for the fallback of rule 5.

use crate::value::{self, DateOrDateTime};
use crate::{Component, IcalObject, Line, windows::WINDOWS_ZONES};
use jiff::Timestamp;
use jiff::civil::DateTime;
use jiff::tz::{Offset, TimeZone};

/// Where the system keeps zoneinfo, as jiff searches it.
const ZONEINFO_DIRS: [&str; 4] = [
    "/usr/share/zoneinfo",
    "/usr/lib/zoneinfo",
    "/usr/share/lib/zoneinfo",
    "/etc/zoneinfo",
];

/// The version of the zone database in use, for logs and `doctor`:
/// `system 2026a` or `bundled 2026a`.
pub fn tzdb_version() -> String {
    let dirs = std::env::var("TZDIR")
        .ok()
        .into_iter()
        .chain(ZONEINFO_DIRS.iter().map(|d| (*d).to_owned()));
    for dir in dirs {
        let dir = std::path::Path::new(&dir);
        if let Ok(version) = std::fs::read_to_string(dir.join("+VERSION")) {
            return format!("system {}", version.trim());
        }
        if let Ok(data) = std::fs::read_to_string(dir.join("tzdata.zi"))
            && let Some(version) = data
                .lines()
                .next()
                .and_then(|l| l.strip_prefix("# version "))
        {
            return format!("system {}", version.trim());
        }
        if dir.join("UTC").exists() {
            return "system (unknown version)".into();
        }
    }
    format!("bundled {}", jiff_tzdb::VERSION)
}

/// A resolved TZID. `iana` is `None` when only a fixed offset was found.
#[derive(Clone, Debug)]
pub struct Resolved {
    pub zone: TimeZone,
    pub iana: Option<String>,
}

/// An IANA zone by name, case-insensitive, links included.
pub fn iana(name: &str) -> Option<TimeZone> {
    let name = name.trim();
    if name.is_empty() || name.len() > 128 {
        return None;
    }
    // The system database first, so zone rule updates arrive with the OS;
    // then the bundled one, which also has the legacy links (`US/Eastern`)
    // that some distributions ship in a separate package (Debian's
    // tzdata-legacy) or not at all.
    jiff::tz::db()
        .get(name)
        .or_else(|_| bundled().get(name))
        .ok()
}

fn bundled() -> &'static jiff::tz::TimeZoneDatabase {
    static BUNDLED: std::sync::OnceLock<jiff::tz::TimeZoneDatabase> = std::sync::OnceLock::new();
    BUNDLED.get_or_init(jiff::tz::TimeZoneDatabase::bundled)
}

fn found(zone: TimeZone) -> Resolved {
    let iana = zone.iana_name().map(str::to_owned);
    Resolved { zone, iana }
}

/// Section 7.1: the TZID as an IANA name; its longest IANA suffix; a
/// Windows name or display name; the VTIMEZONE's `X-LIC-LOCATION` or
/// `TZID-ALIAS-OF`; else a fixed offset from the VTIMEZONE (or UTC).
/// Never fails. A result without `iana` deserves a warning in the log.
pub fn resolve(tzid: &str, object: &IcalObject) -> Resolved {
    if let Some(zone) = by_name(tzid) {
        return found(zone);
    }
    if let Some(resolved) = windows(tzid) {
        return resolved;
    }
    let vtimezone = object.timezone(tzid);
    if let Some(vtimezone) = vtimezone {
        for name in ["X-LIC-LOCATION", "TZID-ALIAS-OF"] {
            if let Some(zone) = vtimezone.value(name).and_then(by_name) {
                return found(zone);
            }
        }
    }
    let offset = vtimezone.and_then(|v| {
        v.children_named("STANDARD")
            .last()
            .or_else(|| v.children.last())
            .and_then(|c| c.value("TZOFFSETTO"))
            .and_then(value::utc_offset)
    });
    let zone = offset
        .and_then(|s| Offset::from_seconds(s).ok())
        .map_or(TimeZone::UTC, TimeZone::fixed);
    Resolved { zone, iana: None }
}

/// Rules 1 and 2: the name, then its suffixes after each `/`.
fn by_name(tzid: &str) -> Option<TimeZone> {
    let tzid = tzid.trim().trim_matches('"');
    if let Some(zone) = iana(tzid) {
        return Some(zone);
    }
    let mut rest = tzid;
    while let Some((_, suffix)) = rest.split_once('/') {
        if let Some(zone) = iana(suffix) {
            return Some(zone);
        }
        rest = suffix;
    }
    None
}

/// Rule 3: a Windows zone name or display name, else the offset that
/// leads a display name.
fn windows(tzid: &str) -> Option<Resolved> {
    let tzid = tzid.trim();
    let entry = WINDOWS_ZONES.iter().find(|(name, _, display)| {
        name.eq_ignore_ascii_case(tzid) || display.eq_ignore_ascii_case(tzid)
    });
    if let Some((_, zone, _)) = entry
        && let Some(zone) = iana(zone)
    {
        return Some(found(zone));
    }
    let rest = tzid
        .strip_prefix("(UTC")
        .or_else(|| tzid.strip_prefix("(GMT"))?;
    if rest.starts_with(')') {
        return Some(found(TimeZone::UTC));
    }
    let (sign, rest) = match rest.as_bytes().first()? {
        b'+' => (1, &rest[1..]),
        b'-' => (-1, &rest[1..]),
        _ => return None,
    };
    let (offset, _) = rest.split_once(')')?;
    let (hours, minutes) = offset.split_once(':').unwrap_or((offset, "0"));
    let hours: i32 = hours.parse().ok()?;
    let minutes: i32 = minutes.parse().ok()?;
    if hours > 14 || minutes > 59 {
        return None;
    }
    let zone = TimeZone::fixed(Offset::from_seconds(sign * (hours * 3600 + minutes * 60)).ok()?);
    Some(Resolved { zone, iana: None })
}

/// The zone a value's wall clock is read in: UTC for `Z`, the resolved
/// TZID, else `floating` (floating times and dates).
pub fn zone_of(value: &DateOrDateTime, object: &IcalObject, floating: &TimeZone) -> TimeZone {
    match value {
        DateOrDateTime::DateTime { utc: true, .. } => TimeZone::UTC,
        DateOrDateTime::DateTime {
            tzid: Some(tzid), ..
        } => resolve(tzid, object).zone,
        _ => floating.clone(),
    }
}

/// The instant of a civil time in a zone, in UTC seconds. A time in a gap
/// lands after it and a repeated time is its first occurrence
/// (`Disambiguation::Compatible`).
pub fn to_instant(local: DateTime, zone: &TimeZone) -> i64 {
    zone.to_ambiguous_timestamp(local)
        .compatible()
        .map(|ts| ts.as_second())
        .unwrap_or_else(|_| {
            TimeZone::UTC
                .to_timestamp(local)
                .map_or(0, |ts| ts.as_second())
        })
}

/// The wall clock of an instant in a zone.
pub fn to_local(instant: i64, zone: &TimeZone) -> DateTime {
    let ts = Timestamp::from_second(instant).unwrap_or(Timestamp::UNIX_EPOCH);
    zone.to_datetime(ts)
}

/// The instant of a value.
pub fn instant(value: &DateOrDateTime, object: &IcalObject, floating: &TimeZone) -> i64 {
    to_instant(value.local(), &zone_of(value, object, floating))
}

/// A value's wall clock in `zone`: converted when the value has its own
/// zone or is UTC, as written when it is floating or a date.
pub fn local_in(value: &DateOrDateTime, object: &IcalObject, zone: &TimeZone) -> DateTime {
    match value {
        DateOrDateTime::Date(_) => value.local(),
        DateOrDateTime::DateTime {
            utc: false,
            tzid: None,
            local,
        } => *local,
        _ => to_local(instant(value, object, &TimeZone::UTC), zone),
    }
}

/// One transition, with the wall clock just before it.
struct Transition {
    local: DateTime,
    from: i32,
    to: i32,
    dst: bool,
    name: String,
}

/// A VTIMEZONE for an IANA zone, valid from `from_year` (section 7.1):
/// yearly STANDARD and DAYLIGHT rules when the next six transitions follow
/// one pattern, else one STANDARD with the offset in force on 1 January.
pub fn vtimezone(iana_name: &str, from_year: i16) -> Option<Component> {
    let zone = iana(iana_name)?;
    let name = zone.iana_name().unwrap_or(iana_name).to_owned();
    let start = jiff::civil::Date::new(from_year, 1, 1).ok()?.at(0, 0, 0, 0);
    let start = TimeZone::UTC.to_timestamp(start).ok()?;
    let mut transitions = Vec::new();
    for t in zone.following(start).take(6) {
        let at = t.timestamp();
        let before = zone.to_offset(Timestamp::from_second(at.as_second() - 1).ok()?);
        transitions.push(Transition {
            local: before.to_datetime(at),
            from: before.seconds(),
            to: t.offset().seconds(),
            dst: t.dst().is_dst(),
            name: t.abbreviation().to_owned(),
        });
    }
    let mut vtimezone = Component::new("VTIMEZONE");
    vtimezone.push(Line::new("TZID", name.as_str()));
    match yearly(&transitions) {
        Some(rules) => {
            for (first, byday) in rules {
                let kind = if first.dst { "DAYLIGHT" } else { "STANDARD" };
                let mut rule = Component::new(kind);
                rule.push(Line::new(
                    "TZOFFSETFROM",
                    value::format_utc_offset(first.from),
                ));
                rule.push(Line::new("TZOFFSETTO", value::format_utc_offset(first.to)));
                if !first.name.is_empty() {
                    rule.push(Line::new("TZNAME", value::escape(&first.name)));
                }
                rule.push(Line::new("DTSTART", value::format_date_time(first.local)));
                rule.push(Line::new(
                    "RRULE",
                    format!("FREQ=YEARLY;BYMONTH={};BYDAY={byday}", first.local.month()),
                ));
                vtimezone.children.push(rule);
            }
        }
        None => {
            let offset = zone.to_offset(start);
            let info = zone.to_offset_info(start);
            let mut standard = Component::new("STANDARD");
            let text = value::format_utc_offset(offset.seconds());
            standard.push(Line::new("TZOFFSETFROM", text.as_str()));
            standard.push(Line::new("TZOFFSETTO", text.as_str()));
            let abbreviation = info.abbreviation();
            if !abbreviation.is_empty() {
                standard.push(Line::new("TZNAME", value::escape(abbreviation)));
            }
            standard.push(Line::new("DTSTART", format!("{from_year:04}0101T000000")));
            vtimezone.children.push(standard);
        }
    }
    Some(vtimezone)
}

/// The two yearly rules, each as its first transition and its BYDAY, when
/// six transitions alternate and each kind repeats the same month, weekday,
/// week and time.
fn yearly(transitions: &[Transition]) -> Option<Vec<(&Transition, String)>> {
    if transitions.len() < 6 {
        return None;
    }
    let mut rules = Vec::new();
    for parity in 0..2 {
        let group: Vec<&Transition> = transitions.iter().skip(parity).step_by(2).collect();
        let first = group[0];
        let same = group.iter().all(|t| {
            t.dst == first.dst
                && t.from == first.from
                && t.to == first.to
                && t.local.month() == first.local.month()
                && t.local.weekday() == first.local.weekday()
                && t.local.time() == first.local.time()
        });
        if !same {
            return None;
        }
        let last = group
            .iter()
            .all(|t| i16::from(t.local.day()) + 7 > i16::from(t.local.date().days_in_month()));
        let nth = |t: &&Transition| (t.local.day() - 1) / 7 + 1;
        let ordinal = if last {
            -1
        } else if group.iter().all(|t| nth(t) == nth(&first)) {
            nth(&first)
        } else {
            return None;
        };
        let day = match first.local.weekday() {
            jiff::civil::Weekday::Monday => "MO",
            jiff::civil::Weekday::Tuesday => "TU",
            jiff::civil::Weekday::Wednesday => "WE",
            jiff::civil::Weekday::Thursday => "TH",
            jiff::civil::Weekday::Friday => "FR",
            jiff::civil::Weekday::Saturday => "SA",
            jiff::civil::Weekday::Sunday => "SU",
        };
        rules.push((first, format!("{ordinal}{day}")));
    }
    if rules[0].0.dst == rules[1].0.dst {
        return None;
    }
    Some(rules)
}
