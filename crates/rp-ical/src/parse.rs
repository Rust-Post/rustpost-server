//! The parser: physical lines to logical lines to components.

use crate::{Component, IcalError, IcalObject, Limits, Line, Param, RawComponent, RawLine};
use std::sync::Arc;

/// Components nest at most this deep (VCALENDAR > VEVENT > VALARM is 3).
const MAX_DEPTH: usize = 8;

fn syntax(line: usize, reason: &'static str) -> IcalError {
    IcalError::Syntax { line, reason }
}

/// Parses one VCALENDAR within `limits`. Line ends may be CRLF, LF or CR;
/// folded lines are unfolded; empty lines are skipped.
pub fn parse(text: &str, limits: &Limits) -> Result<IcalObject, IcalError> {
    if text.len() > limits.max_size {
        return Err(IcalError::TooLarge);
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut stack: Vec<(Component, String, Vec<usize>)> = Vec::new();
    let mut root: Option<Component> = None;
    let mut count = 0usize;
    for logical in logical_lines(text) {
        let (unfolded, raw) = logical;
        if unfolded.is_empty() {
            continue;
        }
        count += 1;
        if count > limits.max_lines {
            return Err(IcalError::TooManyLines);
        }
        if root.is_some() {
            return Err(syntax(count, "text after the end of the VCALENDAR"));
        }
        let line = content_line(&unfolded, count)?;
        if line.name == "BEGIN" {
            let name = line.value.trim().to_ascii_uppercase();
            if !valid_name(&name) {
                return Err(syntax(count, "invalid component name"));
            }
            if stack.is_empty() && name != "VCALENDAR" {
                return Err(syntax(count, "the object must be a VCALENDAR"));
            }
            if stack.len() >= MAX_DEPTH {
                return Err(syntax(count, "components nested too deep"));
            }
            stack.push((Component::new(&name), raw, Vec::new()));
            continue;
        }
        if line.name == "END" {
            let name = line.value.trim().to_ascii_uppercase();
            let Some((mut component, begin, positions)) = stack.pop() else {
                return Err(syntax(count, "END without BEGIN"));
            };
            if component.name != name {
                return Err(syntax(count, "END does not match BEGIN"));
            }
            let attendees = component.props("ATTENDEE").count();
            if attendees > limits.max_attendees {
                return Err(IcalError::TooManyAttendees);
            }
            component.raw = Some(Arc::new(RawComponent {
                begin,
                end: raw,
                positions,
            }));
            match stack.last_mut() {
                Some((parent, _, positions)) => {
                    positions.push(parent.lines.len());
                    parent.children.push(component);
                }
                None => root = Some(component),
            }
            continue;
        }
        let Some((component, _, _)) = stack.last_mut() else {
            return Err(syntax(count, "a line outside BEGIN:VCALENDAR"));
        };
        let mut line = line;
        line.raw = Some(Arc::new(RawLine {
            text: raw,
            name: line.name.clone(),
            params: line.params.clone(),
            value: line.value.clone(),
        }));
        component.lines.push(line);
    }
    if !stack.is_empty() {
        return Err(syntax(count, "missing END"));
    }
    let root = root.ok_or(syntax(count, "no VCALENDAR"))?;
    let overrides = root
        .children_named("VEVENT")
        .filter(|c| c.recurrence_id().is_some())
        .count();
    if overrides > limits.max_overrides {
        return Err(IcalError::TooManyOverrides);
    }
    Ok(IcalObject { root })
}

/// Splits into logical lines: `(unfolded, raw)` where `raw` keeps the
/// folds, joined with CRLF.
fn logical_lines(text: &str) -> impl Iterator<Item = (String, String)> + '_ {
    let mut physical = physical_lines(text).peekable();
    std::iter::from_fn(move || {
        let first = physical.next()?;
        let mut unfolded = first.to_owned();
        let mut raw = first.to_owned();
        while let Some(next) = physical.peek() {
            let Some(rest) = next.strip_prefix([' ', '\t']) else {
                break;
            };
            // A fold right after an empty line is not a continuation of it.
            if raw.is_empty() {
                break;
            }
            unfolded.push_str(rest);
            raw.push_str("\r\n");
            raw.push_str(next);
            physical.next();
        }
        Some((unfolded, raw))
    })
}

fn physical_lines(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        match rest.find(['\r', '\n']) {
            Some(at) => {
                let line = &rest[..at];
                let skip = if rest[at..].starts_with("\r\n") { 2 } else { 1 };
                rest = &rest[at + skip..];
                Some(line)
            }
            None => {
                let line = rest;
                rest = "";
                Some(line)
            }
        }
    })
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `name *(";" param) ":" value`.
fn content_line(text: &str, number: usize) -> Result<Line, IcalError> {
    let end = text
        .find([';', ':'])
        .ok_or(syntax(number, "a line without ':'"))?;
    let name = &text[..end];
    if !valid_name(name) {
        return Err(syntax(number, "invalid property name"));
    }
    let mut line = Line::new(name, "");
    let mut rest = &text[end..];
    while let Some(after) = rest.strip_prefix(';') {
        let eq = after
            .find(['=', ':', ';'])
            .filter(|&i| after.as_bytes()[i] == b'=')
            .ok_or(syntax(number, "a parameter without '='"))?;
        let pname = &after[..eq];
        if !valid_name(pname) {
            return Err(syntax(number, "invalid parameter name"));
        }
        let mut param = Param {
            name: pname.to_ascii_uppercase(),
            values: Vec::new(),
        };
        let mut cursor = &after[eq + 1..];
        loop {
            let (value, next) = if let Some(quoted) = cursor.strip_prefix('"') {
                let close = quoted
                    .find('"')
                    .ok_or(syntax(number, "an unterminated quoted parameter"))?;
                (&quoted[..close], &quoted[close + 1..])
            } else {
                let stop = cursor.find([',', ';', ':']).unwrap_or(cursor.len());
                (&cursor[..stop], &cursor[stop..])
            };
            param.values.push(decode_carets(value));
            match next.strip_prefix(',') {
                Some(more) => cursor = more,
                None => {
                    cursor = next;
                    break;
                }
            }
        }
        line.params.push(param);
        rest = cursor;
    }
    let value = rest
        .strip_prefix(':')
        .ok_or(syntax(number, "a parameter value is followed by junk"))?;
    line.value = value.to_owned();
    Ok(line)
}

/// RFC 6868: `^n` is a newline, `^^` a caret, `^'` a double quote.
fn decode_carets(value: &str) -> String {
    if !value.contains('^') {
        return value.to_owned();
    }
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '^' {
            out.push(c);
            continue;
        }
        match chars.peek() {
            Some('n') | Some('N') => {
                out.push('\n');
                chars.next();
            }
            Some('^') => {
                out.push('^');
                chars.next();
            }
            Some('\'') => {
                out.push('"');
                chars.next();
            }
            _ => out.push('^'),
        }
    }
    out
}
