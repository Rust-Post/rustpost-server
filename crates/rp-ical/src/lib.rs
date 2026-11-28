//! iCalendar (RFC 5545) for RustPost: a lossless content-line model with
//! its parser and writer, the rules a stored object must follow, time zone
//! resolution, recurrence expansion and free/busy arithmetic. No I/O.
//!
//! The model keeps what clients send. Every line remembers the exact text
//! it was parsed from, and [`IcalObject::to_text`] writes that text back
//! for every line that was not changed, so an object that is parsed and
//! written unchanged is byte for byte what came in (with CRLF line ends).
//! Build new lines and components with [`Line::new`] and
//! [`Component::new`].
//!
//! This is the only crate that may parse iCalendar or use `rrule` and
//! `chrono-tz` (docs/calendar.md, section 2.1).

pub mod freebusy;
mod parse;
pub mod recur;
pub mod tz;
pub mod value;
mod windows;

pub use jiff;
pub use jiff::tz::TimeZone;
pub use parse::parse;

use std::fmt;
use std::sync::Arc;
use value::DateOrDateTime;

/// 1900-01-01T00:00:00Z: no stored date may be earlier.
pub const MIN_DATE: i64 = -2_208_988_800;
/// 2100-01-01T00:00:00Z: no stored date may be later.
pub const MAX_DATE: i64 = 4_102_444_800;

/// The `PRODID` of objects the server writes.
pub const PRODID: &str = "-//RustPost//Calendar//EN";

/// One parameter of a content line. `name` is uppercase; `values` are
/// unquoted and have RFC 6868 carets decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Param {
    pub name: String,
    pub values: Vec<String>,
}

impl Param {
    pub fn new(name: &str, value: impl Into<String>) -> Self {
        Self {
            name: name.to_ascii_uppercase(),
            values: vec![value.into()],
        }
    }

    /// The first value, or "" when the parameter has none.
    pub fn value(&self) -> &str {
        self.values.first().map_or("", String::as_str)
    }
}

/// What a line looked like when it was parsed.
#[derive(Debug)]
struct RawLine {
    /// The exact text, folds included, without the final CRLF.
    text: String,
    name: String,
    params: Vec<Param>,
    value: String,
}

/// One content line. `name` is uppercase; `value` is the raw value text
/// (still escaped, see [`value::text`]).
#[derive(Clone, Debug)]
pub struct Line {
    pub name: String,
    pub params: Vec<Param>,
    pub value: String,
    raw: Option<Arc<RawLine>>,
}

impl PartialEq for Line {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && self.params == other.params && self.value == other.value
    }
}

impl Eq for Line {}

impl Line {
    pub fn new(name: &str, value: impl Into<String>) -> Self {
        Self {
            name: name.to_ascii_uppercase(),
            params: Vec::new(),
            value: value.into(),
            raw: None,
        }
    }

    /// A line whose value is TEXT, escaped here.
    pub fn text_value(name: &str, text: &str) -> Self {
        Self::new(name, value::escape(text))
    }

    pub fn with_param(mut self, name: &str, value: impl Into<String>) -> Self {
        self.set_param(name, value);
        self
    }

    /// The first value of a parameter.
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
            .map(Param::value)
    }

    /// Every value of a parameter.
    pub fn param_values(&self, name: &str) -> &[String] {
        self.params
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
            .map_or(&[], |p| p.values.as_slice())
    }

    /// Sets a parameter to one value, where it was or at the end.
    pub fn set_param(&mut self, name: &str, value: impl Into<String>) {
        let value = value.into();
        match self
            .params
            .iter_mut()
            .find(|p| p.name.eq_ignore_ascii_case(name))
        {
            Some(param) => param.values = vec![value],
            None => self.params.push(Param::new(name, value)),
        }
    }

    pub fn remove_param(&mut self, name: &str) {
        self.params.retain(|p| !p.name.eq_ignore_ascii_case(name));
    }

    /// The value as TEXT, unescaped.
    pub fn text(&self) -> String {
        value::text(&self.value)
    }

    /// Whether the line differs from the text it was parsed from (always
    /// true for lines built in code).
    pub fn is_modified(&self) -> bool {
        match &self.raw {
            Some(raw) => {
                raw.name != self.name || raw.params != self.params || raw.value != self.value
            }
            None => true,
        }
    }

    /// The line unfolded, as `NAME;PARAM=VALUE:value`.
    pub fn unfolded(&self) -> String {
        let mut out = self.name.clone();
        for param in &self.params {
            out.push(';');
            out.push_str(&param.name);
            out.push('=');
            for (i, v) in param.values.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&value::quote_param(v));
            }
        }
        out.push(':');
        out.push_str(&self.value);
        out
    }

    fn write(&self, out: &mut String) {
        if let Some(raw) = &self.raw
            && !self.is_modified()
        {
            out.push_str(&raw.text);
            out.push_str("\r\n");
            return;
        }
        fold(&self.unfolded(), out);
    }
}

/// Writes one logical line folded at 75 octets, continuation lines
/// starting with a space, never splitting a UTF-8 sequence.
fn fold(line: &str, out: &mut String) {
    let mut width = 0;
    for c in line.chars() {
        let len = c.len_utf8();
        if width + len > 75 {
            out.push_str("\r\n ");
            width = 1;
        }
        out.push(c);
        width += len;
    }
    out.push_str("\r\n");
}

#[derive(Debug)]
struct RawComponent {
    begin: String,
    end: String,
    /// For each child, how many lines came before it.
    positions: Vec<usize>,
}

/// A component (`VCALENDAR`, `VEVENT`, `VALARM`…). `name` is uppercase.
#[derive(Clone, Debug)]
pub struct Component {
    pub name: String,
    pub lines: Vec<Line>,
    pub children: Vec<Component>,
    raw: Option<Arc<RawComponent>>,
}

impl PartialEq for Component {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name && self.lines == other.lines && self.children == other.children
    }
}

impl Eq for Component {}

impl Component {
    pub fn new(name: &str) -> Self {
        Self {
            name: name.to_ascii_uppercase(),
            lines: Vec::new(),
            children: Vec::new(),
            raw: None,
        }
    }

    pub fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }

    /// The first line with this name.
    pub fn prop(&self, name: &str) -> Option<&Line> {
        self.lines
            .iter()
            .find(|l| l.name.eq_ignore_ascii_case(name))
    }

    pub fn prop_mut(&mut self, name: &str) -> Option<&mut Line> {
        self.lines
            .iter_mut()
            .find(|l| l.name.eq_ignore_ascii_case(name))
    }

    /// Every line with this name, in order.
    pub fn props<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Line> + 'a {
        self.lines
            .iter()
            .filter(move |l| l.name.eq_ignore_ascii_case(name))
    }

    /// The raw value of the first line with this name.
    pub fn value(&self, name: &str) -> Option<&str> {
        self.prop(name).map(|l| l.value.as_str())
    }

    /// Replaces the first line with this name (keeping its place) and
    /// removes the others; appends it if there was none.
    pub fn set(&mut self, line: Line) {
        let name = line.name.clone();
        match self.lines.iter().position(|l| l.name == name) {
            Some(at) => {
                self.lines[at] = line;
                let mut i = 0;
                self.lines.retain(|l| {
                    i += 1;
                    i - 1 == at || l.name != name
                });
            }
            None => self.lines.push(line),
        }
    }

    pub fn push(&mut self, line: Line) {
        self.lines.push(line);
    }

    /// Removes every line with this name and says how many went.
    pub fn remove(&mut self, name: &str) -> usize {
        let before = self.lines.len();
        self.lines.retain(|l| !l.name.eq_ignore_ascii_case(name));
        before - self.lines.len()
    }

    pub fn children_named<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Component> + 'a {
        self.children.iter().filter(move |c| c.is(name))
    }

    pub fn uid(&self) -> Option<&str> {
        self.value("UID")
    }

    pub fn recurrence_id(&self) -> Option<&Line> {
        self.prop("RECURRENCE-ID")
    }

    pub fn to_text(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out
    }

    fn write(&self, out: &mut String) {
        let raw = self.raw.as_deref();
        match raw {
            Some(raw) => {
                out.push_str(&raw.begin);
                out.push_str("\r\n");
            }
            None => {
                out.push_str("BEGIN:");
                out.push_str(&self.name);
                out.push_str("\r\n");
            }
        }
        let positions = raw
            .map(|r| r.positions.as_slice())
            .filter(|p| p.len() == self.children.len());
        match positions {
            Some(positions) => {
                let mut child = 0;
                for (i, line) in self.lines.iter().enumerate() {
                    while child < self.children.len() && positions[child] <= i {
                        self.children[child].write(out);
                        child += 1;
                    }
                    line.write(out);
                }
                for c in &self.children[child..] {
                    c.write(out);
                }
            }
            None => {
                for line in &self.lines {
                    line.write(out);
                }
                for c in &self.children {
                    c.write(out);
                }
            }
        }
        match raw.filter(|r| !r.end.is_empty()) {
            Some(raw) => {
                out.push_str(&raw.end);
                out.push_str("\r\n");
            }
            None => {
                out.push_str("END:");
                out.push_str(&self.name);
                out.push_str("\r\n");
            }
        }
    }
}

/// One iCalendar object: the `VCALENDAR`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IcalObject {
    pub root: Component,
}

/// Input limits (docs/calendar.md, section 2.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Octets of text.
    pub max_size: usize,
    /// Content lines, unfolded, including BEGIN and END.
    pub max_lines: usize,
    /// VEVENTs with a RECURRENCE-ID.
    pub max_overrides: usize,
    /// ATTENDEE lines per component.
    pub max_attendees: usize,
}

impl Limits {
    /// The limits of a stored object.
    pub const STORED: Limits = Limits {
        max_size: 1_048_576,
        max_lines: 20_000,
        max_overrides: 500,
        max_attendees: 100,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::STORED
    }
}

/// Why text is not an acceptable iCalendar object. Each variant names the
/// CalDAV precondition it maps to (RFC 4791 §5.3.2.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IcalError {
    /// `C:max-resource-size`.
    TooLarge,
    /// `C:valid-calendar-data`.
    TooManyLines,
    /// `C:valid-calendar-data`: the text is not iCalendar. `line` is the
    /// 1-based unfolded line.
    Syntax { line: usize, reason: &'static str },
    /// `C:valid-calendar-object-resource`.
    TooManyOverrides,
    /// `C:max-attendees-per-instance`.
    TooManyAttendees,
    /// `C:supported-calendar-component`: VTODO, VJOURNAL, VFREEBUSY.
    UnsupportedComponent(String),
    /// `C:valid-calendar-object-resource`.
    InvalidObject(&'static str),
    /// `C:min-date-time`.
    BeforeMinDate,
    /// `C:max-date-time`.
    AfterMaxDate,
}

impl fmt::Display for IcalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => f.write_str("the object is too large"),
            Self::TooManyLines => f.write_str("the object has too many lines"),
            Self::Syntax { line, reason } => write!(f, "line {line}: {reason}"),
            Self::TooManyOverrides => f.write_str("the object has too many overrides"),
            Self::TooManyAttendees => f.write_str("a component has too many attendees"),
            Self::UnsupportedComponent(name) => write!(f, "{name} is not supported"),
            Self::InvalidObject(reason) => f.write_str(reason),
            Self::BeforeMinDate => f.write_str("a date is before 1900"),
            Self::AfterMaxDate => f.write_str("a date is after 2100"),
        }
    }
}

impl std::error::Error for IcalError {}

/// What the store indexes about an object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectIndex {
    pub uid: String,
    /// UTC seconds; a lower bound of every instance's start.
    pub first_start: i64,
    /// UTC seconds; an upper bound of every instance's end. `None`: the
    /// series never ends.
    pub last_end: Option<i64>,
    pub is_recurring: bool,
    /// Lowercase address of ORGANIZER without `mailto:`.
    pub organizer: Option<String>,
    /// The largest SEQUENCE of its events, 0 if none has one.
    pub sequence: i64,
}

impl Default for IcalObject {
    fn default() -> Self {
        Self::new()
    }
}

impl IcalObject {
    /// An empty VCALENDAR with VERSION and our PRODID.
    pub fn new() -> Self {
        let mut root = Component::new("VCALENDAR");
        root.push(Line::new("VERSION", "2.0"));
        root.push(Line::new("PRODID", PRODID));
        Self { root }
    }

    /// CRLF line ends, folded at 75 octets; unchanged lines exactly as read.
    pub fn to_text(&self) -> String {
        self.root.to_text()
    }

    pub fn method(&self) -> Option<&str> {
        self.root.value("METHOD")
    }

    /// The UID of the first VEVENT.
    pub fn uid(&self) -> Option<&str> {
        self.vevents().find_map(Component::uid)
    }

    fn vevents(&self) -> impl Iterator<Item = &Component> {
        self.root.children_named("VEVENT")
    }

    /// The VEVENT without RECURRENCE-ID.
    pub fn master(&self) -> Option<&Component> {
        self.vevents().find(|c| c.recurrence_id().is_none())
    }

    pub fn master_mut(&mut self) -> Option<&mut Component> {
        self.root
            .children
            .iter_mut()
            .find(|c| c.is("VEVENT") && c.recurrence_id().is_none())
    }

    /// The VEVENTs with a RECURRENCE-ID, in document order.
    pub fn overrides(&self) -> impl Iterator<Item = &Component> {
        self.vevents().filter(|c| c.recurrence_id().is_some())
    }

    /// The master (if any) followed by the overrides: what
    /// [`recur::Instance::component`] indexes.
    pub fn events(&self) -> Vec<&Component> {
        self.master().into_iter().chain(self.overrides()).collect()
    }

    /// Every VEVENT, in document order.
    pub fn events_mut(&mut self) -> impl Iterator<Item = &mut Component> {
        self.root.children.iter_mut().filter(|c| c.is("VEVENT"))
    }

    pub fn timezones(&self) -> impl Iterator<Item = &Component> {
        self.root.children_named("VTIMEZONE")
    }

    /// The VTIMEZONE with this TZID.
    pub fn timezone(&self, tzid: &str) -> Option<&Component> {
        self.timezones()
            .find(|c| c.value("TZID") == Some(tzid))
            .or_else(|| {
                self.timezones().find(|c| {
                    c.value("TZID")
                        .is_some_and(|t| t.eq_ignore_ascii_case(tzid))
                })
            })
    }

    /// A scheduling object: some VEVENT has an ORGANIZER and an ATTENDEE
    /// other than the organizer (RFC 6638 §3.1).
    pub fn is_scheduling(&self) -> bool {
        self.vevents().any(|event| {
            let Some(organizer) = event.value("ORGANIZER").and_then(value::cal_address) else {
                return false;
            };
            event
                .props("ATTENDEE")
                .filter_map(|a| value::cal_address(&a.value))
                .any(|a| a != organizer)
        })
    }

    /// Checks the rules of docs/calendar.md section 4.6 for a stored
    /// object. Size, line and attendee limits are checked by [`parse`].
    pub fn validate_stored(&self) -> Result<(), IcalError> {
        if !self.root.is("VCALENDAR") {
            return Err(IcalError::InvalidObject("not a VCALENDAR"));
        }
        if self.method().is_some() {
            return Err(IcalError::InvalidObject("a stored object has no METHOD"));
        }
        for child in &self.root.children {
            match child.name.as_str() {
                "VEVENT" | "VTIMEZONE" => {}
                "VTODO" | "VJOURNAL" | "VFREEBUSY" => {
                    return Err(IcalError::UnsupportedComponent(child.name.clone()));
                }
                _ => return Err(IcalError::InvalidObject("unexpected component")),
            }
        }
        let events: Vec<&Component> = self.vevents().collect();
        let Some(first) = events.first() else {
            return Err(IcalError::InvalidObject("no VEVENT"));
        };
        let uid = first
            .uid()
            .ok_or(IcalError::InvalidObject("VEVENT without UID"))?;
        if !valid_uid(uid) {
            return Err(IcalError::InvalidObject(
                "UID is empty, too long or has controls",
            ));
        }
        let mut masters = 0;
        let mut ids: Vec<jiff::civil::DateTime> = Vec::new();
        for event in &events {
            if event.uid() != Some(uid) {
                return Err(IcalError::InvalidObject("VEVENTs with different UIDs"));
            }
            match event.recurrence_id() {
                None => masters += 1,
                Some(line) => {
                    let id = DateOrDateTime::from_line(line)
                        .ok_or(IcalError::InvalidObject("unreadable RECURRENCE-ID"))?;
                    check_range(tz::instant(&id, self, &TimeZone::UTC))?;
                    let key = tz::local_in(&id, self, &self.master_zone());
                    if ids.contains(&key) {
                        return Err(IcalError::InvalidObject("repeated RECURRENCE-ID"));
                    }
                    ids.push(key);
                }
            }
            self.validate_event(event)?;
        }
        if masters > 1 {
            return Err(IcalError::InvalidObject(
                "more than one VEVENT without RECURRENCE-ID",
            ));
        }
        Ok(())
    }

    /// The zone the master's DTSTART is in (UTC for floating and dates).
    fn master_zone(&self) -> TimeZone {
        self.master()
            .and_then(|m| m.prop("DTSTART"))
            .and_then(DateOrDateTime::from_line)
            .map(|start| tz::zone_of(&start, self, &TimeZone::UTC))
            .unwrap_or(TimeZone::UTC)
    }

    fn validate_event(&self, event: &Component) -> Result<(), IcalError> {
        let start = event
            .prop("DTSTART")
            .ok_or(IcalError::InvalidObject("VEVENT without DTSTART"))?;
        let start = DateOrDateTime::from_line(start)
            .ok_or(IcalError::InvalidObject("unreadable DTSTART"))?;
        if event.prop("DTEND").is_some() && event.prop("DURATION").is_some() {
            return Err(IcalError::InvalidObject("both DTEND and DURATION"));
        }
        if event.props("RRULE").count() > 1 {
            return Err(IcalError::InvalidObject("more than one RRULE"));
        }
        let utc = TimeZone::UTC;
        let begin = tz::instant(&start, self, &utc);
        check_range(begin)?;
        if let Some(end) = event.prop("DTEND") {
            let end = DateOrDateTime::from_line(end)
                .ok_or(IcalError::InvalidObject("unreadable DTEND"))?;
            if end.is_date() != start.is_date() {
                return Err(IcalError::InvalidObject(
                    "DTSTART and DTEND of different types",
                ));
            }
            let finish = tz::instant(&end, self, &utc);
            check_range(finish)?;
            if finish < begin {
                return Err(IcalError::InvalidObject("DTEND before DTSTART"));
            }
        }
        if let Some(duration) = event.prop("DURATION") {
            let duration = value::Duration::parse(&duration.value)
                .ok_or(IcalError::InvalidObject("unreadable DURATION"))?;
            if duration.negative {
                return Err(IcalError::InvalidObject("negative DURATION"));
            }
        }
        for line in event.props("RDATE") {
            for (at, _) in value::periods(line) {
                check_range(tz::instant(&at, self, &utc))?;
            }
        }
        Ok(())
    }

    /// What the store indexes. `floating` is accepted for symmetry with
    /// [`recur::expand`]: floating and all-day times are indexed so that
    /// the range holds in every zone (local time read as UTC, widened by
    /// 14 hours before and 12 after).
    pub fn index(&self, floating: &TimeZone) -> ObjectIndex {
        let _ = floating;
        let events = self.events();
        let uid = self.uid().unwrap_or_default().to_owned();
        let organizer = events
            .iter()
            .find_map(|e| e.value("ORGANIZER"))
            .and_then(value::cal_address);
        let sequence = events
            .iter()
            .filter_map(|e| e.value("SEQUENCE"))
            .filter_map(|s| s.trim().parse::<i64>().ok())
            .max()
            .unwrap_or(0);
        let master = self.master();
        let is_recurring =
            master.is_some_and(|m| m.prop("RRULE").is_some() || m.prop("RDATE").is_some());
        let (first_start, last_end) = recur::bounds(self);
        ObjectIndex {
            uid,
            first_start,
            last_end,
            is_recurring,
            organizer,
            sequence,
        }
    }
}

fn check_range(at: i64) -> Result<(), IcalError> {
    if at < MIN_DATE {
        Err(IcalError::BeforeMinDate)
    } else if at > MAX_DATE {
        Err(IcalError::AfterMaxDate)
    } else {
        Ok(())
    }
}

/// 1 to 512 octets without control characters (docs/calendar.md 2.4).
pub fn valid_uid(uid: &str) -> bool {
    !uid.is_empty() && uid.len() <= 512 && !uid.chars().any(char::is_control)
}

#[cfg(test)]
mod tests;
