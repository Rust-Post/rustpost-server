//! Every word of the invitation emails (docs/calendar.md section 6.8), in
//! English, in one place so `rp-i18n` can replace it.

use rp_ical::jiff;

use super::ical as ic;
use jiff::civil::DateTime;
use jiff::tz::TimeZone;
use rp_ical::value::{DateOrDateTime, Duration};
use rp_ical::{Component, IcalObject};

/// The event as the emails describe it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Described {
    pub title: String,
    /// "Tue 1 Dec 2026 10:00 – 11:00 (CET)".
    pub when: String,
    /// "Tue 1 Dec 2026 10:00", for replies.
    pub start: String,
    pub recurrence: Option<String>,
    pub location: Option<String>,
    pub organizer: Option<String>,
    pub attendees: Vec<String>,
    pub description: Option<String>,
}

const NO_TITLE: &str = "(No title)";

fn person(line: &rp_ical::Line) -> Option<String> {
    let address = ic::address(line)?;
    Some(
        match ic::param(line, "CN").filter(|cn| !cn.trim().is_empty()) {
            Some(name) => format!("{name} <{address}>"),
            None => address,
        },
    )
}

fn short_date(local: DateTime) -> String {
    local.strftime("%a %-d %b %Y").to_string()
}

fn short_time(local: DateTime) -> String {
    local.strftime("%H:%M").to_string()
}

/// Start and end of the component in its own zone, and the zone's label.
fn span(
    object: &IcalObject,
    event: &Component,
) -> Option<(DateOrDateTime, DateTime, Option<String>)> {
    let start_line = ic::prop(event, "DTSTART")?;
    let start = ic::date_value(start_line)?;
    let zone = ic::line_zone(object, start_line, &TimeZone::UTC);
    let floating = start_line.param("TZID").is_none()
        && matches!(start, DateOrDateTime::DateTime { utc: false, .. });
    let local = start.local();
    let end = match (ic::prop(event, "DTEND"), ic::prop(event, "DURATION")) {
        (Some(end), _) => ic::local_in(object, end, &zone)?,
        (None, Some(duration)) => {
            let duration = Duration::parse(&duration.value)?;
            let days = jiff::Span::new().days(duration.days);
            local
                .checked_add(days)
                .ok()?
                .checked_add(jiff::SignedDuration::from_secs(duration.seconds))
                .ok()?
        }
        (None, None) if start.is_date() => local.checked_add(jiff::Span::new().days(1)).ok()?,
        (None, None) => local,
    };
    let label = if start.is_date() || floating {
        None
    } else {
        zone.to_ambiguous_zoned_datetime(local)
            .compatible()
            .ok()
            .map(|zoned| zoned.strftime("%Z").to_string())
    };
    Some((start, end, label))
}

fn when(object: &IcalObject, event: &Component) -> (String, String) {
    let Some((start, end, label)) = span(object, event) else {
        return (String::new(), String::new());
    };
    let local = start.local();
    if start.is_date() {
        let last = end
            .checked_sub(jiff::Span::new().days(1))
            .unwrap_or(end)
            .max(local);
        let text = if last.date() == local.date() {
            short_date(local)
        } else {
            format!("{} – {}", short_date(local), short_date(last))
        };
        return (text.clone(), text);
    }
    let first = format!("{} {}", short_date(local), short_time(local));
    let mut text = if end.date() == local.date() {
        format!("{first} – {}", short_time(end))
    } else {
        format!("{first} – {} {}", short_date(end), short_time(end))
    };
    if let Some(label) = label {
        text.push_str(&format!(" ({label})"));
    }
    (text, first)
}

fn ordinal(n: i64) -> String {
    match n {
        1 => "first".into(),
        2 => "second".into(),
        3 => "third".into(),
        4 => "fourth".into(),
        5 => "fifth".into(),
        -1 => "last".into(),
        n => format!("{n}th"),
    }
}

fn weekday(code: &str) -> Option<&'static str> {
    Some(match code {
        "MO" => "Monday",
        "TU" => "Tuesday",
        "WE" => "Wednesday",
        "TH" => "Thursday",
        "FR" => "Friday",
        "SA" => "Saturday",
        "SU" => "Sunday",
        _ => return None,
    })
}

/// The recurrence in words for the simple rules of section 7.3; "Repeats"
/// for anything else.
pub fn recurrence(rule: &str) -> String {
    let parts: Vec<(String, String)> = rule
        .split(';')
        .filter_map(|part| part.split_once('='))
        .map(|(k, v)| (k.trim().to_ascii_uppercase(), v.trim().to_ascii_uppercase()))
        .collect();
    let get = |key: &str| {
        parts
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    };
    let known = [
        "FREQ",
        "INTERVAL",
        "COUNT",
        "UNTIL",
        "BYDAY",
        "BYMONTHDAY",
        "WKST",
    ];
    if parts.iter().any(|(k, _)| !known.contains(&k.as_str())) {
        return "Repeats".into();
    }
    let interval: i64 = get("INTERVAL").and_then(|v| v.parse().ok()).unwrap_or(1);
    let (unit, every) = match get("FREQ") {
        Some("DAILY") => ("day", "daily"),
        Some("WEEKLY") => ("week", "weekly"),
        Some("MONTHLY") => ("month", "monthly"),
        Some("YEARLY") => ("year", "yearly"),
        _ => return "Repeats".into(),
    };
    let mut text = if interval == 1 {
        format!("Repeats {every}")
    } else {
        format!("Repeats every {interval} {unit}s")
    };
    if let Some(days) = get("BYDAY") {
        let mut names = Vec::new();
        for day in days.split(',') {
            let code = &day[day.len().saturating_sub(2)..];
            let Some(name) = weekday(code) else {
                return "Repeats".into();
            };
            let nth = &day[..day.len() - code.len()];
            if nth.is_empty() {
                names.push(name.to_owned());
            } else {
                let Ok(n) = nth.parse::<i64>() else {
                    return "Repeats".into();
                };
                names.push(format!("the {} {name}", ordinal(n)));
            }
        }
        text.push_str(&format!(" on {}", names.join(", ")));
    }
    if let Some(day) = get("BYMONTHDAY") {
        text.push_str(&format!(" on day {day}"));
    }
    if let Some(count) = get("COUNT") {
        text.push_str(&format!(", {count} times"));
    } else if let Some(until) = get("UNTIL").and_then(ic::parse_value) {
        text.push_str(&format!(", until {}", short_date(until.local())));
    }
    text
}

/// What the emails say about an iTIP object's main component.
pub fn describe(object: &IcalObject) -> Described {
    let Some(event) = object.master().or_else(|| ic::events(object).next()) else {
        return Described::default();
    };
    let (when, start) = when(object, event);
    Described {
        title: ic::text(event, "SUMMARY")
            .filter(|t| !t.trim().is_empty())
            .unwrap_or_else(|| NO_TITLE.into()),
        when,
        start,
        recurrence: ic::prop_value(event, "RRULE").map(recurrence),
        location: ic::text(event, "LOCATION").filter(|t| !t.trim().is_empty()),
        organizer: ic::prop(event, "ORGANIZER").and_then(person),
        attendees: ic::props(event, "ATTENDEE").filter_map(person).collect(),
        description: ic::text(event, "DESCRIPTION").filter(|t| !t.trim().is_empty()),
    }
}

fn reply_verb(partstat: &str) -> &'static str {
    match partstat {
        "ACCEPTED" => "accepted",
        "TENTATIVE" => "tentatively accepted",
        "DECLINED" => "declined",
        "DELEGATED" => "delegated",
        _ => "replied to",
    }
}

/// The subject line (section 6.8).
pub fn subject(method: &str, object: &IcalObject, updated: bool, partstat: Option<&str>) -> String {
    let described = describe(object);
    match method {
        "REQUEST" => {
            let prefix = if updated {
                "Updated invitation"
            } else {
                "Invitation"
            };
            format!("{prefix}: {} @ {}", described.title, described.when)
        }
        "CANCEL" => format!("Cancelled: {} @ {}", described.title, described.when),
        "REPLY" => {
            let prefix = match partstat.unwrap_or("") {
                "ACCEPTED" => "Accepted",
                "TENTATIVE" => "Tentatively accepted",
                "DECLINED" => "Declined",
                _ => "Reply",
            };
            format!("{prefix}: {}", described.title)
        }
        _ => described.title,
    }
}

/// The plain-text part.
pub fn text(method: &str, object: &IcalObject, replier: Option<(&str, &str)>) -> String {
    let d = describe(object);
    if method == "REPLY" {
        let (who, partstat) = replier.unwrap_or(("The attendee", ""));
        return format!(
            "{who} has {}: {}, {}\r\n",
            reply_verb(partstat),
            d.title,
            d.start
        );
    }
    let mut out = String::new();
    if method == "CANCEL" {
        out.push_str("This event has been cancelled.\r\n\r\n");
    }
    out.push_str(&format!("{}\r\n\r\n", d.title));
    out.push_str(&format!("When: {}\r\n", d.when));
    if let Some(recurrence) = &d.recurrence {
        out.push_str(&format!("      {recurrence}\r\n"));
    }
    if let Some(location) = &d.location {
        out.push_str(&format!("Where: {location}\r\n"));
    }
    if let Some(organizer) = &d.organizer {
        out.push_str(&format!("Organizer: {organizer}\r\n"));
    }
    if !d.attendees.is_empty() {
        out.push_str("Attendees:\r\n");
        for attendee in &d.attendees {
            out.push_str(&format!("  {attendee}\r\n"));
        }
    }
    if let Some(description) = &d.description {
        out.push_str(&format!("\r\n{description}\r\n"));
    }
    out.push_str(
        "\r\nThe attached calendar file (invite.ics) can be opened with any calendar application.\r\n",
    );
    out
}

fn escape_html(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The HTML part: the same as the text, in a table with inline styles; no
/// images, remote content or links.
pub fn html(method: &str, object: &IcalObject, replier: Option<(&str, &str)>) -> String {
    let d = describe(object);
    let cell = "padding:4px 12px 4px 0;vertical-align:top;color:#555";
    let mut out = String::from(
        "<!DOCTYPE html><html><body style=\"font-family:sans-serif;font-size:14px;color:#222\">",
    );
    if method == "REPLY" {
        let (who, partstat) = replier.unwrap_or(("The attendee", ""));
        out.push_str(&format!(
            "<p>{} has {}: <b>{}</b>, {}</p></body></html>",
            escape_html(who),
            reply_verb(partstat),
            escape_html(&d.title),
            escape_html(&d.start)
        ));
        return out;
    }
    if method == "CANCEL" {
        out.push_str("<p style=\"color:#a00\">This event has been cancelled.</p>");
    }
    out.push_str(&format!(
        "<h2 style=\"font-size:18px;margin:0 0 12px\">{}</h2><table style=\"border-collapse:collapse\">",
        escape_html(&d.title)
    ));
    let mut row = |label: &str, value: &str| {
        out.push_str(&format!(
            "<tr><td style=\"{cell}\">{label}</td><td style=\"padding:4px 0\">{}</td></tr>",
            escape_html(value).replace('\n', "<br>")
        ));
    };
    let mut when = d.when.clone();
    if let Some(recurrence) = &d.recurrence {
        when.push('\n');
        when.push_str(recurrence);
    }
    row("When", &when);
    if let Some(location) = &d.location {
        row("Where", location);
    }
    if let Some(organizer) = &d.organizer {
        row("Organizer", organizer);
    }
    if !d.attendees.is_empty() {
        row("Attendees", &d.attendees.join("\n"));
    }
    out.push_str("</table>");
    if let Some(description) = &d.description {
        out.push_str(&format!(
            "<p style=\"white-space:pre-wrap\">{}</p>",
            escape_html(description)
        ));
    }
    out.push_str(
        "<p style=\"color:#555;font-size:12px\">The attached calendar file (invite.ics) can be opened with any calendar application.</p></body></html>",
    );
    out
}
