//! vCard (RFC 2426, RFC 6350) for RustPost: a lossless content-line model
//! with its parser and writer, the rules a stored card must follow, the
//! 3.0 ↔ 4.0 conversion, the two group forms, binary placeholders, folding
//! and search tokens, and typed accessors for the JSContact projection.
//! No I/O.
//!
//! The model keeps what clients send. Every line remembers the exact text
//! it was parsed from, and [`Card::to_text`] writes that text back for
//! every line that was not changed, so a card that is parsed and written
//! unchanged is byte for byte what came in (with CRLF line ends). Build new
//! lines with [`Line::new`], [`Line::text_value`] and [`Line::with_param`].
//!
//! This is the only crate that parses vCard (docs/contacts.md, section 2.1).
//! The content-line helpers (folding, RFC 6868 carets, TEXT escaping) are
//! copied from `rp-ical`, which is our own code; the two crates do not
//! depend on each other.

mod binary;
mod convert;
mod index;
mod parse;
mod props;
mod search;
mod v21;
pub mod value;

pub use binary::{BLOB_THRESHOLD, placeholder_count, placeholder_index};
pub use index::CardIndex;
pub use parse::{parse, parse_many};
pub use props::{
    Address, Binary, BinaryData, Contexts, Email, Features, Kind, Name, NameComponent, NameKind,
    Org, PartialDate, Phone,
};
pub use search::{
    MAX_TOKEN, MAX_TOKENS, START, Tokens, fold, image_type, query_terms, sort_keys, tokens,
};

use std::fmt;
use std::sync::Arc;

/// The `PRODID` of cards the server writes.
pub const PRODID: &str = "-//RustPost//Contacts//EN";

/// The name of the placeholder line that stands for a binary value kept in
/// the blob store (docs/contacts.md 2.6). Clients may not send it.
pub const PLACEHOLDER: &str = "X-RUSTPOST-BLOB";

/// The vCard versions the server stores.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Version {
    V3,
    V4,
}

impl Version {
    /// `"3.0"` or `"4.0"`: the `VERSION` value and the `version` column.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V3 => "3.0",
            Self::V4 => "4.0",
        }
    }

    /// Reads `"3.0"` or `"4.0"` (surrounding blanks allowed).
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim() {
            "3.0" => Some(Self::V3),
            "4.0" => Some(Self::V4),
            _ => None,
        }
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One parameter of a content line. `name` is uppercase; `values` are
/// unquoted and have RFC 6868 carets decoded. A parameter written without
/// a name (`TEL;WORK:…`, as vCard 2.1 and some 3.0 writers do) is read as
/// `TYPE`.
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
    group: Option<String>,
    name: String,
    /// The name as it was spelled (`X-ABLabel`).
    spelled: String,
    params: Vec<Param>,
    value: String,
}

/// One content line. `group` is as written (`item1`); `name` is uppercase;
/// `value` is the raw value text (still escaped, see [`value::text`]).
#[derive(Clone, Debug)]
pub struct Line {
    pub group: Option<String>,
    pub name: String,
    pub params: Vec<Param>,
    pub value: String,
    raw: Option<Arc<RawLine>>,
}

impl PartialEq for Line {
    fn eq(&self, other: &Self) -> bool {
        self.name == other.name
            && self.params == other.params
            && self.value == other.value
            && same_group(self.group.as_deref(), other.group.as_deref())
    }
}

impl Eq for Line {}

fn same_group(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => a.eq_ignore_ascii_case(b),
        _ => false,
    }
}

impl Line {
    pub fn new(name: &str, value: impl Into<String>) -> Self {
        Self {
            group: None,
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

    pub fn with_group(mut self, group: Option<&str>) -> Self {
        self.group = group.map(str::to_owned);
        self
    }

    /// Whether the line has this name (case-insensitive).
    pub fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }

    /// The first value of a parameter.
    pub fn param(&self, name: &str) -> Option<&str> {
        self.params
            .iter()
            .find(|p| p.name.eq_ignore_ascii_case(name))
            .map(Param::value)
    }

    /// Every value of every parameter with this name, in order.
    pub fn param_values(&self, name: &str) -> Vec<&str> {
        self.params
            .iter()
            .filter(|p| p.name.eq_ignore_ascii_case(name))
            .flat_map(|p| p.values.iter().map(String::as_str))
            .collect()
    }

    /// The `TYPE` values, split at commas (a quoted `TYPE="work,voice"` is
    /// one parameter value holding two types), lowercase.
    pub fn types(&self) -> Vec<String> {
        self.param_values("TYPE")
            .into_iter()
            .flat_map(|v| v.split(','))
            .map(|t| t.trim().to_ascii_lowercase())
            .filter(|t| !t.is_empty())
            .collect()
    }

    pub fn has_type(&self, ty: &str) -> bool {
        self.types().iter().any(|t| t.eq_ignore_ascii_case(ty))
    }

    /// Sets a parameter to one value, where it was or at the end; other
    /// parameters with the same name are removed.
    pub fn set_param(&mut self, name: &str, value: impl Into<String>) {
        let value = value.into();
        match self
            .params
            .iter()
            .position(|p| p.name.eq_ignore_ascii_case(name))
        {
            Some(at) => {
                self.params[at].values = vec![value];
                let mut i = 0;
                self.params.retain(|p| {
                    i += 1;
                    i - 1 == at || !p.name.eq_ignore_ascii_case(name)
                });
            }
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

    /// The value split into structured components (`;`), each unescaped.
    pub fn components(&self) -> Vec<String> {
        value::split_components(&self.value)
            .into_iter()
            .map(value::text)
            .collect()
    }

    /// Whether the line differs from the text it was parsed from (always
    /// true for lines built in code).
    pub fn is_modified(&self) -> bool {
        match &self.raw {
            Some(raw) => {
                raw.name != self.name
                    || raw.params != self.params
                    || raw.value != self.value
                    || raw.group != self.group
            }
            None => true,
        }
    }

    /// The line unfolded, as `group.NAME;PARAM=VALUE:value`. A parsed
    /// line keeps the spelling its name had (`X-ABLabel`).
    pub fn unfolded(&self) -> String {
        let mut out = String::new();
        if let Some(group) = &self.group {
            out.push_str(group);
            out.push('.');
        }
        match &self.raw {
            Some(raw) if raw.spelled.eq_ignore_ascii_case(&self.name) => out.push_str(&raw.spelled),
            _ => out.push_str(&self.name),
        }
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

    /// The line as it is written, folds included, without the final CRLF.
    pub fn written(&self) -> String {
        let mut out = String::new();
        self.write(&mut out);
        out.truncate(out.len() - 2);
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
        fold_line(&self.unfolded(), out);
    }

    /// Forgets the source text, so the line is written from its fields.
    fn detach(&mut self) {
        self.raw = None;
    }
}

/// Writes one logical line folded at 75 octets, continuation lines
/// starting with a space, never splitting a UTF-8 sequence.
fn fold_line(line: &str, out: &mut String) {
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
struct RawCard {
    begin: String,
    end: String,
}

/// One vCard: the lines between `BEGIN:VCARD` and `END:VCARD`, in order.
#[derive(Clone, Debug)]
pub struct Card {
    pub lines: Vec<Line>,
    raw: Option<Arc<RawCard>>,
}

impl PartialEq for Card {
    fn eq(&self, other: &Self) -> bool {
        self.lines == other.lines
    }
}

impl Eq for Card {}

/// Input limits (docs/contacts.md, section 2.11).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    /// Octets of text of one card.
    pub max_size: usize,
    /// Content lines, unfolded, including BEGIN and END.
    pub max_lines: usize,
    /// `MEMBER` and `X-ADDRESSBOOKSERVER-MEMBER` lines.
    pub max_members: usize,
}

impl Limits {
    /// The limits of a stored card.
    pub const STORED: Limits = Limits {
        max_size: 1_048_576,
        max_lines: 5_000,
        max_members: 5_000,
    };
}

impl Default for Limits {
    fn default() -> Self {
        Self::STORED
    }
}

/// Why text is not an acceptable vCard. Each variant names the CardDAV
/// precondition it maps to (RFC 6352 §6.3.2.1), see
/// [`VCardError::precondition`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum VCardError {
    /// `R:valid-address-data`: the text is not vCard. `line` is the
    /// 1-based unfolded line.
    Syntax { line: usize, reason: &'static str },
    /// `R:valid-address-data`.
    TooManyLines,
    /// `R:valid-address-data`.
    TooManyMembers,
    /// `R:valid-address-data`: a line named [`PLACEHOLDER`].
    Reserved,
    /// `R:valid-address-data`.
    MissingVersion,
    /// `R:valid-address-data`: not exactly one `BEGIN:VCARD`…`END:VCARD`.
    NotOneCard,
    /// `R:valid-address-data`: something we cannot store coherently (an
    /// unusable UID).
    Invalid(&'static str),
    /// `R:max-resource-size`.
    TooLarge,
    /// `R:supported-address-data`: a `VERSION` other than 3.0 and 4.0
    /// (2.1 is accepted only by [`parse_many`]).
    UnsupportedVersion(String),
    /// [`parse_many`] only: the file has more cards than allowed.
    TooManyCards,
}

impl VCardError {
    /// The CardDAV precondition element (in the CardDAV namespace).
    pub fn precondition(&self) -> &'static str {
        match self {
            Self::TooLarge => "max-resource-size",
            Self::UnsupportedVersion(_) => "supported-address-data",
            _ => "valid-address-data",
        }
    }
}

impl fmt::Display for VCardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Syntax { line, reason } => write!(f, "line {line}: {reason}"),
            Self::TooManyLines => f.write_str("the card has too many lines"),
            Self::TooManyMembers => f.write_str("the group has too many members"),
            Self::Reserved => write!(f, "{PLACEHOLDER} is reserved"),
            Self::MissingVersion => f.write_str("the card has no VERSION"),
            Self::NotOneCard => f.write_str("the text is not exactly one vCard"),
            Self::Invalid(reason) => f.write_str(reason),
            Self::TooLarge => f.write_str("the card is too large"),
            Self::UnsupportedVersion(v) => write!(f, "vCard version {v:?} is not supported"),
            Self::TooManyCards => f.write_str("the file has too many cards"),
        }
    }
}

impl std::error::Error for VCardError {}

impl Card {
    /// An empty card with `VERSION` and our `PRODID`.
    pub fn new(version: Version) -> Card {
        Card {
            lines: vec![
                Line::new("VERSION", version.as_str()),
                Line::new("PRODID", PRODID),
            ],
            raw: None,
        }
    }

    /// The version of the `VERSION` line. Cards from [`parse`] always have
    /// 3.0 or 4.0; a card without a readable one reads as 3.0.
    pub fn version(&self) -> Version {
        self.value("VERSION")
            .and_then(Version::parse)
            .unwrap_or(Version::V3)
    }

    /// CRLF line ends, folded at 75 octets; unchanged lines exactly as read.
    pub fn to_text(&self) -> String {
        let mut out = String::new();
        match &self.raw {
            Some(raw) => {
                out.push_str(&raw.begin);
                out.push_str("\r\n");
            }
            None => out.push_str("BEGIN:VCARD\r\n"),
        }
        for line in &self.lines {
            line.write(&mut out);
        }
        match &self.raw {
            Some(raw) => {
                out.push_str(&raw.end);
                out.push_str("\r\n");
            }
            None => out.push_str("END:VCARD\r\n"),
        }
        out
    }

    /// The first line with this name.
    pub fn prop(&self, name: &str) -> Option<&Line> {
        self.lines.iter().find(|l| l.is(name))
    }

    pub fn prop_mut(&mut self, name: &str) -> Option<&mut Line> {
        self.lines.iter_mut().find(|l| l.is(name))
    }

    /// Every line with this name, in order.
    pub fn props<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a Line> + 'a {
        self.lines.iter().filter(move |l| l.is(name))
    }

    /// The raw value of the first line with this name.
    pub fn value(&self, name: &str) -> Option<&str> {
        self.prop(name).map(|l| l.value.as_str())
    }

    /// Replaces the first line with this name (keeping its place) and
    /// removes the others; appends it if there was none.
    pub fn set(&mut self, line: Line) {
        let name = line.name.clone();
        match self.lines.iter().position(|l| l.is(&name)) {
            Some(at) => {
                self.lines[at] = line;
                let mut i = 0;
                self.lines.retain(|l| {
                    i += 1;
                    i - 1 == at || !l.is(&name)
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
        self.lines.retain(|l| !l.is(name));
        before - self.lines.len()
    }

    /// The `UID` value, trimmed of surrounding blanks.
    pub fn uid(&self) -> Option<&str> {
        self.value("UID").map(str::trim).filter(|u| !u.is_empty())
    }

    /// Sets the `UID` line (where it was, or after `VERSION`).
    pub fn set_uid(&mut self, uid: &str) {
        if self.uid() == Some(uid) {
            return;
        }
        let line = Line::new("UID", uid);
        if self.prop("UID").is_some() {
            self.set(line);
        } else {
            let at = self
                .lines
                .iter()
                .position(|l| l.is("VERSION"))
                .map_or(0, |i| i + 1);
            self.lines.insert(at, line);
        }
    }

    /// Checks the rules of docs/contacts.md section 4.6 for a stored card.
    /// Size, line and member limits are checked by [`parse`].
    pub fn validate_stored(&self) -> Result<(), VCardError> {
        let version = self.value("VERSION").ok_or(VCardError::MissingVersion)?;
        if Version::parse(version).is_none() {
            return Err(VCardError::UnsupportedVersion(version.trim().to_owned()));
        }
        if self.props("VERSION").count() > 1 {
            return Err(VCardError::Invalid("more than one VERSION"));
        }
        if self.lines.iter().any(|l| l.is(PLACEHOLDER)) {
            return Err(VCardError::Reserved);
        }
        if let Some(line) = self.prop("UID")
            && !valid_uid(line.value.trim())
        {
            return Err(VCardError::Invalid(
                "UID is empty, too long or has controls",
            ));
        }
        Ok(())
    }

    /// Drops every line whose name is not in `props` (the `address-data`
    /// `prop` children). `VERSION`, `UID` and `FN` are always kept.
    pub fn only(&self, props: &[String]) -> Card {
        let keep = |l: &Line| {
            l.is("VERSION") || l.is("UID") || l.is("FN") || props.iter().any(|p| l.is(p.trim()))
        };
        Card {
            lines: self.lines.iter().filter(|l| keep(l)).cloned().collect(),
            raw: self.raw.clone(),
        }
    }

    /// The `REV` line, set to `now` (Unix seconds) in UTC basic format.
    pub fn touch(&mut self, now: i64) {
        self.set(Line::new("REV", value::format_timestamp(now)));
    }
}

/// 1 to 512 octets without control characters (docs/contacts.md 2.4).
pub fn valid_uid(uid: &str) -> bool {
    !uid.is_empty() && uid.len() <= 512 && !uid.chars().any(char::is_control)
}

#[cfg(test)]
mod tests;
