//! Recurrence expansion (docs/calendar.md 7.3).
//!
//! Instances are generated in the event's wall-clock time and only then
//! turned into instants with jiff, so a weekly 09:00 meeting stays at 09:00
//! across DST changes. `rrule` does the rule arithmetic, fed local times as
//! if they were UTC; its zone data (chrono-tz) is never consulted.

use crate::value::{self, DateOrDateTime, PeriodEnd};
use crate::{Component, IcalObject, MAX_DATE, MIN_DATE, tz};
use chrono::{Datelike, TimeZone as _, Timelike};
use jiff::Span;
use jiff::civil::DateTime;
use jiff::tz::TimeZone;
use std::collections::BTreeMap;

/// A wall-clock time.
pub type Local = DateTime;

/// Instances one object may produce in one call, at most.
pub const MAX_INSTANCES: usize = 1_000;

/// One occurrence of an object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instance {
    /// RECURRENCE-ID in the master's local time; None for a non-recurring
    /// event.
    pub recurrence_id: Option<Local>,
    /// UTC seconds, end exclusive.
    pub start: i64,
    pub end: i64,
    /// Wall clock in the event's zone.
    pub local_start: Local,
    pub all_day: bool,
    pub floating: bool,
    /// Index into [`IcalObject::events`] (master first, then overrides) of
    /// the component that describes it.
    pub component: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Expansion {
    pub instances: Vec<Instance>,
    /// Some instances were left out: the cap, or the rule's step limit.
    pub truncated: bool,
}

/// How long an instance lasts.
#[derive(Clone, Copy, Debug)]
enum Length {
    /// Calendar days from the local start, then exact seconds (which may be
    /// negative: "22:00 to 06:00" is one day minus 16 hours).
    Nominal { days: i64, seconds: i64 },
    /// Exact seconds from the start.
    Exact(i64),
}

impl Length {
    fn approx(self) -> i64 {
        match self {
            Length::Nominal { days, seconds } => days * 86_400 + seconds,
            Length::Exact(seconds) => seconds,
        }
    }
}

/// The time of one VEVENT.
struct Timing {
    zone: TimeZone,
    local: Local,
    length: Length,
    all_day: bool,
    floating: bool,
}

impl Timing {
    fn of(event: &Component, object: &IcalObject, floating: &TimeZone) -> Option<Timing> {
        let start = DateOrDateTime::from_line(event.prop("DTSTART")?)?;
        let zone = tz::zone_of(&start, object, floating);
        let local = start.local();
        let length = if let Some(end) = event.prop("DTEND").and_then(DateOrDateTime::from_line) {
            let same_zone = match (&start, &end) {
                (DateOrDateTime::Date(_), DateOrDateTime::Date(_)) => true,
                (
                    DateOrDateTime::DateTime {
                        utc: a, tzid: x, ..
                    },
                    DateOrDateTime::DateTime {
                        utc: b, tzid: y, ..
                    },
                ) => a == b && x == y,
                _ => false,
            };
            if same_zone {
                let end = end.local();
                let days = i64::from(
                    local
                        .date()
                        .until(end.date())
                        .map_or(0, |span| span.get_days()),
                );
                let seconds = seconds_of_day(end) - seconds_of_day(local);
                Length::Nominal { days, seconds }
            } else {
                let begin = tz::to_instant(local, &zone);
                Length::Exact(tz::instant(&end, object, floating) - begin)
            }
        } else if let Some(d) = event
            .value("DURATION")
            .and_then(value::Duration::parse)
            .filter(|d| !d.negative)
        {
            Length::Nominal {
                days: d.days,
                seconds: d.seconds,
            }
        } else if start.is_date() {
            Length::Nominal {
                days: 1,
                seconds: 0,
            }
        } else {
            Length::Exact(0)
        };
        Some(Timing {
            zone,
            local,
            length,
            all_day: start.is_date(),
            floating: start.is_date() || start.is_floating(),
        })
    }

    fn start(&self, local: Local) -> i64 {
        tz::to_instant(local, &self.zone)
    }

    fn end(&self, local: Local, length: Length) -> i64 {
        match length {
            Length::Nominal { days, seconds } => {
                let day = add_days(local, days);
                tz::to_instant(day, &self.zone) + seconds
            }
            Length::Exact(seconds) => self.start(local) + seconds,
        }
    }
}

fn seconds_of_day(t: Local) -> i64 {
    i64::from(t.hour()) * 3600 + i64::from(t.minute()) * 60 + i64::from(t.second())
}

fn add_days(local: Local, days: i64) -> Local {
    local
        .checked_add(Span::new().days(days.clamp(-100_000, 100_000)))
        .unwrap_or(local)
}

/// The instant overlaps `[from, to)`. A zero-length instance overlaps when
/// it starts inside it (RFC 4791 §9.9).
fn overlaps(start: i64, end: i64, from: i64, to: i64) -> bool {
    if end > start {
        start < to && end > from
    } else {
        start >= from && start < to
    }
}

/// The local times of a rule's instances in `[lo, hi]`, at most `limit`.
/// `Err` when the rule cannot be expanded (then the event counts as its
/// first instance only); the flag says the result was cut short.
fn rule_starts(
    rule: &str,
    timing: &Timing,
    lo: Local,
    hi: Local,
    limit: u16,
) -> Result<(Vec<Local>, bool), ()> {
    let mut parts = Vec::new();
    for part in rule.split(';').filter(|p| !p.is_empty()) {
        let (key, val) = part.split_once('=').ok_or(())?;
        let key = key.trim().to_ascii_uppercase();
        match key.as_str() {
            // Only the Gregorian scale, without SKIP, can be expanded.
            "RSCALE" if val.eq_ignore_ascii_case("GREGORIAN") => continue,
            "RSCALE" | "SKIP" => return Err(()),
            "UNTIL" => parts.push(format!("UNTIL={}", until(val, timing)?)),
            _ => parts.push(format!("{key}={}", val.trim())),
        }
    }
    let text = format!(
        "DTSTART:{}Z\nRRULE:{}",
        value::format_date_time(timing.local),
        parts.join(";")
    );
    let set: rrule::RRuleSet = text.parse().map_err(|_| ())?;
    let result = set.after(as_utc(lo)?).before(as_utc(hi)?).all(limit);
    let starts = result
        .dates
        .iter()
        .filter_map(|d| {
            let n = d.naive_utc();
            let date = jiff::civil::Date::new(
                i16::try_from(n.year()).ok()?,
                n.month() as i8,
                n.day() as i8,
            )
            .ok()?;
            Some(date.at(n.hour() as i8, n.minute() as i8, n.second() as i8, 0))
        })
        .collect();
    Ok((starts, result.limited))
}

/// UNTIL in the event's wall clock: a UTC UNTIL is converted into the
/// event's zone, and a date means the end of that day for a date-time
/// start.
fn until(value: &str, timing: &Timing) -> Result<String, ()> {
    let parsed = DateOrDateTime::parse(value, false, None).ok_or(())?;
    let local = match &parsed {
        DateOrDateTime::Date(date) if timing.all_day => date.at(0, 0, 0, 0),
        DateOrDateTime::Date(date) => date.at(23, 59, 59, 0),
        DateOrDateTime::DateTime {
            utc: true, local, ..
        } => {
            let instant = tz::to_instant(*local, &TimeZone::UTC);
            tz::to_local(instant, &timing.zone)
        }
        DateOrDateTime::DateTime { local, .. } => *local,
    };
    Ok(format!("{}Z", value::format_date_time(local)))
}

fn as_utc(local: Local) -> Result<chrono::DateTime<rrule::Tz>, ()> {
    rrule::Tz::UTC
        .with_ymd_and_hms(
            i32::from(local.year()),
            local.month() as u32,
            local.day() as u32,
            local.hour() as u32,
            local.minute() as u32,
            local.second() as u32,
        )
        .single()
        .ok_or(())
}

/// The master's own instance set: DTSTART, the rule's instances in the
/// window, RDATEs, without EXDATEs. The value is a length for RDATE
/// periods that bring their own.
struct Generated {
    starts: BTreeMap<Local, Option<Length>>,
    truncated: bool,
}

fn generate(
    master: &Component,
    timing: &Timing,
    object: &IcalObject,
    window: Option<(i64, i64)>,
    limit: u16,
) -> Generated {
    let mut starts = BTreeMap::new();
    let mut truncated = false;
    starts.insert(timing.local, None);
    if let Some(rule) = master.value("RRULE") {
        let (lo, hi) = match window {
            Some((from, to)) => {
                let pad = timing.length.approx().max(0) + 2 * 86_400;
                (
                    tz::to_local(from - pad, &timing.zone),
                    tz::to_local(to + 2 * 86_400, &timing.zone),
                )
            }
            None => (
                tz::to_local(MIN_DATE - 86_400, &TimeZone::UTC),
                tz::to_local(MAX_DATE + 86_400, &TimeZone::UTC),
            ),
        };
        if let Ok((locals, cut)) = rule_starts(rule, timing, lo, hi, limit) {
            truncated |= cut;
            for local in locals {
                starts.entry(local).or_insert(None);
            }
        }
    }
    for line in master.props("RDATE") {
        for (at, end) in value::periods(line) {
            let local = tz::local_in(&at, object, &timing.zone);
            let length = end.map(|end| match end {
                PeriodEnd::Duration(d) => Length::Nominal {
                    days: d.days,
                    seconds: d.seconds,
                },
                PeriodEnd::At(end) => Length::Exact(
                    tz::instant(&end, object, &timing.zone) - tz::to_instant(local, &timing.zone),
                ),
            });
            starts.insert(local, length);
        }
    }
    for line in master.props("EXDATE") {
        for ex in DateOrDateTime::list(line) {
            match ex {
                DateOrDateTime::Date(date) if !timing.all_day => {
                    starts.retain(|local, _| local.date() != date);
                }
                _ => {
                    starts.remove(&tz::local_in(&ex, object, &timing.zone));
                }
            }
        }
    }
    Generated { starts, truncated }
}

/// An override's RECURRENCE-ID in the master's wall clock.
fn recurrence_local(event: &Component, object: &IcalObject, zone: &TimeZone) -> Option<Local> {
    let id = DateOrDateTime::from_line(event.recurrence_id()?)?;
    Some(tz::local_in(&id, object, zone))
}

/// Instances that end after `from` and start before `to`, ascending, at
/// most `cap`. `floating` is the zone for floating and all-day times.
pub fn expand(
    object: &IcalObject,
    from: i64,
    to: i64,
    floating: &TimeZone,
    cap: usize,
) -> Expansion {
    let from = from.max(MIN_DATE);
    let to = to.min(MAX_DATE);
    let mut expansion = Expansion::default();
    if from >= to {
        return expansion;
    }
    let events = object.events();
    let master = object.master();
    let master_timing = master.and_then(|m| Timing::of(m, object, floating));
    let zone = master_timing
        .as_ref()
        .map_or(TimeZone::UTC, |t| t.zone.clone());
    let first_override = usize::from(master.is_some());
    let overrides: Vec<(usize, Option<Local>)> = events
        .iter()
        .enumerate()
        .skip(first_override)
        .map(|(i, e)| (i, recurrence_local(e, object, &zone)))
        .collect();
    let mut instances = Vec::new();

    if let (Some(master), Some(timing)) = (master, &master_timing) {
        let recurring = master.prop("RRULE").is_some()
            || master.prop("RDATE").is_some()
            || !overrides.is_empty();
        if recurring {
            let limit = (cap + overrides.len() + 64).min(usize::from(u16::MAX)) as u16;
            let generated = generate(master, timing, object, Some((from, to)), limit);
            expansion.truncated |= generated.truncated;
            for (local, length) in &generated.starts {
                if overrides.iter().any(|(_, id)| id.as_ref() == Some(local)) {
                    continue;
                }
                let start = timing.start(*local);
                let end = timing.end(*local, length.unwrap_or(timing.length));
                if overlaps(start, end, from, to) {
                    instances.push(Instance {
                        recurrence_id: Some(*local),
                        start,
                        end,
                        local_start: *local,
                        all_day: timing.all_day,
                        floating: timing.floating,
                        component: 0,
                    });
                }
            }
        } else {
            let start = timing.start(timing.local);
            let end = timing.end(timing.local, timing.length);
            if overlaps(start, end, from, to) {
                instances.push(Instance {
                    recurrence_id: None,
                    start,
                    end,
                    local_start: timing.local,
                    all_day: timing.all_day,
                    floating: timing.floating,
                    component: 0,
                });
            }
        }
    }
    for (index, id) in &overrides {
        let Some(timing) = Timing::of(events[*index], object, floating) else {
            continue;
        };
        let start = timing.start(timing.local);
        let end = timing.end(timing.local, timing.length);
        if overlaps(start, end, from, to) {
            instances.push(Instance {
                recurrence_id: *id,
                start,
                end,
                local_start: timing.local,
                all_day: timing.all_day,
                floating: timing.floating,
                component: *index,
            });
        }
    }
    instances.sort_by_key(|i| (i.start, i.end, i.component));
    if instances.len() > cap {
        instances.truncate(cap);
        expansion.truncated = true;
    }
    expansion.instances = instances;
    expansion
}

/// Is `id` an instance of the object (from the rule, an RDATE or an
/// override)? An EXDATE removes it.
pub fn is_instance(object: &IcalObject, id: &Local) -> bool {
    let floating = TimeZone::UTC;
    let master = object.master();
    let timing = master.and_then(|m| Timing::of(m, object, &floating));
    let zone = timing.as_ref().map_or(TimeZone::UTC, |t| t.zone.clone());
    if object
        .overrides()
        .any(|o| recurrence_local(o, object, &zone).as_ref() == Some(id))
    {
        return true;
    }
    let (Some(master), Some(timing)) = (master, timing) else {
        return false;
    };
    let at = timing.start(*id);
    let generated = generate(master, &timing, object, Some((at - 1, at + 1)), 64);
    generated.starts.contains_key(id)
}

/// A lower bound of every instance's start and an upper bound of every
/// end, `None` when the series never ends. Floating and all-day objects
/// are bounded for every zone: their local times read as UTC, minus 14
/// hours and plus 12.
pub(crate) fn bounds(object: &IcalObject) -> (i64, Option<i64>) {
    let utc = TimeZone::UTC;
    let mut first = i64::MAX;
    let mut last: Option<i64> = Some(i64::MIN);
    let mut floating = false;
    let extend = |start: i64, end: i64, first: &mut i64, last: &mut Option<i64>| {
        *first = (*first).min(start).min(end);
        if let Some(l) = last.as_mut() {
            *l = (*l).max(end).max(start);
        }
    };
    for event in object.events() {
        let Some(timing) = Timing::of(event, object, &utc) else {
            continue;
        };
        floating |= timing.floating;
        let is_master = event.recurrence_id().is_none();
        if is_master && (event.prop("RRULE").is_some() || event.prop("RDATE").is_some()) {
            let generated = generate(event, &timing, object, None, u16::MAX);
            for (local, length) in &generated.starts {
                let start = timing.start(*local);
                let end = timing.end(*local, length.unwrap_or(timing.length));
                extend(start, end, &mut first, &mut last);
            }
            if let Some(rule) = event.value("RRULE") {
                let upper = rule.to_ascii_uppercase();
                let bounded = upper.contains("COUNT=") || upper.contains("UNTIL=");
                let expandable = rule_starts(rule, &timing, timing.local, timing.local, 1).is_ok();
                if expandable && (!bounded || generated.truncated) {
                    last = None;
                }
            }
        } else {
            let start = timing.start(timing.local);
            let end = timing.end(timing.local, timing.length);
            extend(start, end, &mut first, &mut last);
        }
    }
    if first == i64::MAX {
        return (0, Some(0));
    }
    if floating {
        first -= 14 * 3600;
        last = last.map(|l| l + 12 * 3600);
    }
    (first, last)
}
