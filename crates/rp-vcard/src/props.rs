//! Typed accessors and editors for the properties the webmail shows
//! (docs/contacts.md 5.3). They mirror the JSContact shapes (RFC 9553) and
//! follow the vCard mapping of RFC 9555.
//!
//! Every editor replaces only the lines behind it. Untouched lines keep
//! their bytes, and an entry whose value did not change keeps its line,
//! together with the other lines of its group (Apple's `itemN.X-ABLabel`).
//! A changed entry is written over the line it replaces, so parameters the
//! editor does not know (`X-…`, unknown `TYPE` values) survive.

use crate::{Card, Line, Param, Version, value};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;

/// The `KIND` of a card.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Kind {
    Individual,
    Group,
    Org,
    /// Any other value, lowercase (`location`, `x-…`).
    Other(String),
}

impl Kind {
    /// The `kind` column value: `individual`, `group`, `org` or the value.
    pub fn as_str(&self) -> &str {
        match self {
            Self::Individual => "individual",
            Self::Group => "group",
            Self::Org => "org",
            Self::Other(v) => v,
        }
    }

    pub fn from_value(text: &str) -> Kind {
        match text.trim().to_ascii_lowercase().as_str() {
            "" | "individual" => Self::Individual,
            "group" => Self::Group,
            "org" => Self::Org,
            other => Self::Other(other.to_owned()),
        }
    }
}

/// The kind of a name component (RFC 9553 §2.2.1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum NameKind {
    /// Honorific prefix (`N` field 4).
    Title,
    /// `N` field 2.
    Given,
    /// Additional names (`N` field 3).
    Given2,
    /// Family name (`N` field 1).
    Surname,
    /// Secondary surname (`N` field 6, RFC 9554; read only from 4.0).
    Surname2,
    /// Generation (`N` field 7, RFC 9554; read only from 4.0).
    Generation,
    /// Honorific suffix (`N` field 5).
    Credential,
}

impl NameKind {
    /// The JSContact kind name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Title => "title",
            Self::Given => "given",
            Self::Given2 => "given2",
            Self::Surname => "surname",
            Self::Surname2 => "surname2",
            Self::Generation => "generation",
            Self::Credential => "credential",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "title" => Self::Title,
            "given" => Self::Given,
            "given2" => Self::Given2,
            "surname" => Self::Surname,
            "surname2" => Self::Surname2,
            "generation" => Self::Generation,
            "credential" => Self::Credential,
            _ => return None,
        })
    }

    /// The `N` field (0-based) that holds this kind.
    fn field(self) -> usize {
        match self {
            Self::Surname => 0,
            Self::Given => 1,
            Self::Given2 => 2,
            Self::Title => 3,
            Self::Credential => 4,
            Self::Surname2 => 5,
            Self::Generation => 6,
        }
    }
}

/// The order components are listed in: given name first, as RFC 9555
/// lists the `N` mapping.
const NAME_ORDER: [NameKind; 7] = [
    NameKind::Title,
    NameKind::Given,
    NameKind::Given2,
    NameKind::Surname,
    NameKind::Surname2,
    NameKind::Generation,
    NameKind::Credential,
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameComponent {
    pub kind: NameKind,
    pub value: String,
}

/// `FN` (`full`) and `N` (`components`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Name {
    pub full: Option<String>,
    pub components: Vec<NameComponent>,
}

impl Name {
    /// The values of one kind, in order.
    pub fn of(&self, kind: NameKind) -> Vec<&str> {
        self.components
            .iter()
            .filter(|c| c.kind == kind)
            .map(|c| c.value.as_str())
            .collect()
    }

    /// The components joined, given name first: "Ana María García".
    pub fn built(&self) -> String {
        let order = [
            NameKind::Title,
            NameKind::Given,
            NameKind::Given2,
            NameKind::Surname,
            NameKind::Surname2,
            NameKind::Generation,
            NameKind::Credential,
        ];
        let mut words = Vec::new();
        for kind in order {
            for c in self.components.iter().filter(|c| c.kind == kind) {
                if !c.value.trim().is_empty() {
                    words.push(c.value.trim());
                }
            }
        }
        words.join(" ")
    }

    /// The seven `N` fields as lists.
    fn fields(&self) -> Vec<Vec<String>> {
        let mut fields = vec![Vec::new(); 7];
        for c in &self.components {
            fields[c.kind.field()].push(c.value.clone());
        }
        fields
    }
}

/// `work` and `private` (`TYPE=work`, `TYPE=home`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Contexts {
    pub work: bool,
    pub private: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Email {
    pub address: String,
    pub contexts: Contexts,
    /// `PREF` (4.0) or 1 for `TYPE=pref` (3.0).
    pub pref: Option<u32>,
    /// `X-ABLabel` of the line's group, or the `LABEL` parameter (4.0).
    pub label: Option<String>,
    /// RFC 9554 `PROP-ID`. Read from the line; written only on new 4.0
    /// lines, and ignored when entries are compared.
    pub prop_id: Option<String>,
}

/// `TYPE` values of `TEL` that are JSContact features.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Features {
    /// `cell`.
    pub mobile: bool,
    pub voice: bool,
    pub fax: bool,
    pub pager: bool,
    pub text: bool,
    pub video: bool,
    pub textphone: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Phone {
    /// As typed; a `tel:` URI is read without its scheme.
    pub number: String,
    pub features: Features,
    pub contexts: Contexts,
    pub pref: Option<u32>,
    pub label: Option<String>,
    pub prop_id: Option<String>,
}

/// One `ADR` (its seven fields, RFC 9555 Table 2).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Address {
    pub po_box: String,
    /// The extended address (`apartment`).
    pub extended: String,
    /// The street (`name`).
    pub street: String,
    pub locality: String,
    pub region: String,
    pub postcode: String,
    pub country: String,
    /// `CC` (4.0, RFC 8605) or Apple's `X-ABADR` in the line's group.
    pub country_code: Option<String>,
    pub contexts: Contexts,
    pub pref: Option<u32>,
    /// `X-ABLabel` of the line's group (in 4.0 `LABEL` is the formatted
    /// address, not a label).
    pub label: Option<String>,
    pub prop_id: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Org {
    pub name: String,
    pub units: Vec<String>,
}

/// A date with any part missing (`--0315` is March 15 of no year).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct PartialDate {
    pub year: Option<u16>,
    pub month: Option<u8>,
    pub day: Option<u8>,
}

/// A `PHOTO`, `LOGO`, `SOUND` or `KEY` value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Binary {
    /// `image/jpeg`, `application/pgp-keys`…, when known.
    pub media_type: Option<String>,
    pub data: BinaryData,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BinaryData {
    Inline(Vec<u8>),
    /// A URI that is not a `data:` URI. Never fetched.
    Uri(String),
}

// --- helpers -------------------------------------------------------------

fn contexts_of(line: &Line) -> Contexts {
    let types = line.types();
    Contexts {
        work: types.iter().any(|t| t == "work"),
        private: types.iter().any(|t| t == "home"),
    }
}

fn pref_of(line: &Line) -> Option<u32> {
    if let Some(p) = line.param("PREF")
        && let Ok(n) = p.trim().parse::<u32>()
        && (1..=100).contains(&n)
    {
        return Some(n);
    }
    line.has_type("pref").then_some(1)
}

/// Apple writes its standard labels as `_$!<Other>!$_`.
fn unwrap_label(text: &str) -> String {
    text.strip_prefix("_$!<")
        .and_then(|t| t.strip_suffix(">!$_"))
        .unwrap_or(text)
        .to_owned()
}

fn group_line<'a>(card: &'a Card, group: &str, name: &str) -> Option<&'a Line> {
    card.lines.iter().find(|l| {
        l.is(name)
            && l.group
                .as_deref()
                .is_some_and(|g| g.eq_ignore_ascii_case(group))
    })
}

fn group_text(card: &Card, line: &Line, name: &str) -> Option<String> {
    let group = line.group.as_deref()?;
    let found = group_line(card, group, name)?;
    let text = unwrap_label(&found.text());
    (!text.is_empty()).then_some(text)
}

/// Rewrites the `TYPE` parameters of `line`: values in `known` are dropped
/// (case-insensitive), the others kept in order, then `add` appended. The
/// result is one `TYPE` parameter where the first one was (or at the end),
/// or none.
fn rewrite_types(line: &mut Line, known: &[&str], add: &[String]) {
    let mut keep: Vec<String> = Vec::new();
    let mut at: Option<usize> = None;
    let mut out: Vec<Param> = Vec::new();
    for param in std::mem::take(&mut line.params) {
        if param.name == "TYPE" {
            at.get_or_insert(out.len());
            for v in &param.values {
                for t in v.split(',') {
                    let t = t.trim();
                    if !t.is_empty() && !known.iter().any(|k| k.eq_ignore_ascii_case(t)) {
                        keep.push(t.to_owned());
                    }
                }
            }
        } else {
            out.push(param);
        }
    }
    keep.extend(add.iter().cloned());
    if !keep.is_empty() {
        let at = at.unwrap_or(out.len());
        out.insert(
            at,
            Param {
                name: "TYPE".to_owned(),
                values: keep,
            },
        );
    }
    line.params = out;
}

fn type_word(version: Version, word: &str) -> String {
    match version {
        Version::V3 => word.to_ascii_uppercase(),
        Version::V4 => word.to_ascii_lowercase(),
    }
}

/// The types and `PREF` of an entry, written in the card's version.
fn write_common(line: &mut Line, version: Version, contexts: Contexts, pref: Option<u32>) {
    let mut add = Vec::new();
    if contexts.work {
        add.push(type_word(version, "work"));
    }
    if contexts.private {
        add.push(type_word(version, "home"));
    }
    match version {
        Version::V3 => {
            if pref == Some(1) {
                add.push("pref".to_owned());
            }
            rewrite_types(line, &["work", "home", "pref"], &add);
            line.remove_param("PREF");
        }
        Version::V4 => {
            rewrite_types(line, &["work", "home", "pref"], &add);
            match pref {
                Some(n) => line.set_param("PREF", n.to_string()),
                None => line.remove_param("PREF"),
            }
        }
    }
}

fn next_group(card: &Card, taken: &[String]) -> String {
    let mut max = 0u32;
    for g in card
        .lines
        .iter()
        .filter_map(|l| l.group.as_deref())
        .chain(taken.iter().map(String::as_str))
    {
        if let Some(n) = g
            .get(..4)
            .filter(|p| p.eq_ignore_ascii_case("item"))
            .and_then(|_| g[4..].parse::<u32>().ok())
        {
            max = max.max(n);
        }
    }
    format!("item{}", max + 1)
}

// --- multi-entry properties ---------------------------------------------

/// A property with several entries (`EMAIL`, `TEL`, `ADR`, `URL`).
trait Entry: Clone {
    const NAME: &'static str;
    /// Lines of the entry's group the entry reads (`X-ABLABEL`…).
    const ATTACHED: &'static [&'static str];
    /// Whether a 4.0 line may carry its label in a `LABEL` parameter.
    const LABEL_PARAM: bool;
    fn read(card: &Card, line: &Line) -> Self;
    /// The attached value named in [`Entry::ATTACHED`], when it is kept in
    /// the group rather than in a parameter in this version.
    fn attached(&self, name: &str, version: Version) -> Option<Option<String>>;
    /// The entry's own line: `base` (the line it replaces) changed, or a
    /// new line.
    fn line(&self, version: Version, base: Option<&Line>) -> Line;
    /// Equal for the editor (ignoring `prop_id`).
    fn matches(&self, other: &Self) -> bool;
}

fn read_entries<E: Entry>(card: &Card) -> Vec<E> {
    card.lines
        .iter()
        .filter(|l| l.is(E::NAME))
        .map(|l| E::read(card, l))
        .collect()
}

/// Where an attached value goes for one line.
enum Slot {
    /// A line of the entry's group already holds it: edit that line.
    GroupLine(String),
    /// The `LABEL` parameter of the line itself (4.0 `EMAIL`, `TEL`).
    Param,
    /// A line in the entry's group, created (with the group) if needed.
    NewGroupLine,
}

fn slot<E: Entry>(card: &Card, line: &Line, name: &str, version: Version) -> Slot {
    if let Some(g) = &line.group
        && group_line(card, g, name).is_some()
    {
        return Slot::GroupLine(g.to_ascii_lowercase());
    }
    if version == Version::V4 && E::LABEL_PARAM && name.eq_ignore_ascii_case("X-ABLABEL") {
        return Slot::Param;
    }
    Slot::NewGroupLine
}

/// The editor shared by the multi-entry properties.
fn set_entries<E: Entry>(card: &mut Card, new: &[E]) {
    let version = card.version();
    let positions: Vec<usize> = card
        .lines
        .iter()
        .enumerate()
        .filter(|(_, l)| l.is(E::NAME))
        .map(|(i, _)| i)
        .collect();
    let old: Vec<E> = positions
        .iter()
        .map(|&i| E::read(card, &card.lines[i]))
        .collect();
    // Pass 1: unchanged entries keep their lines. Pass 2: changed entries
    // take the first line left over as their base.
    let mut used = vec![false; old.len()];
    let mut pairing: Vec<Option<(usize, bool)>> = vec![None; new.len()];
    for (n, entry) in new.iter().enumerate() {
        if let Some(i) = (0..old.len()).find(|&i| !used[i] && old[i].matches(entry)) {
            used[i] = true;
            pairing[n] = Some((i, true));
        }
    }
    for slot in pairing.iter_mut() {
        if slot.is_none()
            && let Some(i) = (0..old.len()).find(|&i| !used[i])
        {
            used[i] = true;
            *slot = Some((i, false));
        }
    }
    let mut produced: Vec<Line> = Vec::new();
    let mut new_groups: Vec<String> = Vec::new();
    // (group, attached name, new value) for lines already in the card.
    let mut edits: Vec<(String, &'static str, Option<String>)> = Vec::new();
    let mut live_groups: Vec<String> = Vec::new();
    for (entry, pair) in new.iter().zip(&pairing) {
        if let Some((i, true)) = pair {
            let line = card.lines[positions[*i]].clone();
            if let Some(g) = &line.group {
                live_groups.push(g.to_ascii_lowercase());
            }
            produced.push(line);
            continue;
        }
        let base = pair.map(|(i, _)| &card.lines[positions[i]]);
        let mut line = entry.line(version, base);
        let mut extra = Vec::new();
        for name in E::ATTACHED {
            let Some(value) = entry.attached(name, version) else {
                continue;
            };
            let before = pair
                .and_then(|(i, _)| old[i].attached(name, version))
                .flatten();
            if base.is_some() && before == value {
                continue;
            }
            match slot::<E>(card, &line, name, version) {
                Slot::GroupLine(g) => edits.push((g, name, value)),
                Slot::Param => match value {
                    Some(v) => line.set_param("LABEL", v),
                    None => line.remove_param("LABEL"),
                },
                Slot::NewGroupLine => {
                    let Some(v) = value else {
                        continue;
                    };
                    let g = match &line.group {
                        Some(g) => g.clone(),
                        None => {
                            let g = next_group(card, &new_groups);
                            new_groups.push(g.clone());
                            line.group = Some(g.clone());
                            g
                        }
                    };
                    extra.push(Line::text_value(name, &v).with_group(Some(&g)));
                }
            }
        }
        if let Some(g) = &line.group {
            live_groups.push(g.to_ascii_lowercase());
        }
        produced.push(line);
        produced.extend(extra);
    }
    // Groups of removed lines go with them, unless something else lives
    // in the group.
    let mut dead_groups: Vec<String> = Vec::new();
    for (i, &pos) in positions.iter().enumerate() {
        if used[i] {
            continue;
        }
        let Some(g) = card.lines[pos]
            .group
            .as_deref()
            .map(str::to_ascii_lowercase)
        else {
            continue;
        };
        if live_groups.contains(&g) {
            continue;
        }
        let others = card.lines.iter().enumerate().any(|(j, l)| {
            !positions.contains(&j)
                && l.group
                    .as_deref()
                    .is_some_and(|lg| lg.eq_ignore_ascii_case(&g))
                && !is_attachment(&l.name)
        });
        if !others {
            dead_groups.push(g);
        }
    }
    let first = positions.first().copied();
    let mut lines = Vec::with_capacity(card.lines.len() + produced.len());
    let mut produced = Some(produced);
    for (i, line) in std::mem::take(&mut card.lines).into_iter().enumerate() {
        if Some(i) == first {
            lines.extend(produced.take().unwrap_or_default());
        }
        if positions.contains(&i) {
            continue;
        }
        let group = line.group.as_deref().map(str::to_ascii_lowercase);
        if let Some(g) = &group {
            if dead_groups.contains(g) {
                continue;
            }
            if let Some((_, _, value)) = edits.iter().find(|(eg, name, _)| eg == g && line.is(name))
            {
                if let Some(v) = value {
                    let mut line = line;
                    line.value = value::escape(v);
                    lines.push(line);
                }
                continue;
            }
        }
        lines.push(line);
    }
    if let Some(rest) = produced {
        lines.extend(rest);
    }
    card.lines = lines;
}

fn is_attachment(name: &str) -> bool {
    name.eq_ignore_ascii_case("X-ABLABEL") || name.eq_ignore_ascii_case("X-ABADR")
}

/// The label of a line: its group's `X-ABLabel`, else (outside `ADR`) the
/// `LABEL` parameter.
fn label_of(card: &Card, line: &Line, param: bool) -> Option<String> {
    group_text(card, line, "X-ABLABEL").or_else(|| {
        param
            .then(|| line.param("LABEL").map(str::to_owned))
            .flatten()
            .filter(|l| !l.is_empty())
    })
}

impl Entry for Email {
    const NAME: &'static str = "EMAIL";
    const ATTACHED: &'static [&'static str] = &["X-ABLABEL"];
    const LABEL_PARAM: bool = true;

    fn read(card: &Card, line: &Line) -> Self {
        let address = line.text().trim().to_owned();
        let address = address
            .strip_prefix("mailto:")
            .map(str::to_owned)
            .unwrap_or(address);
        Email {
            address,
            contexts: contexts_of(line),
            pref: pref_of(line),
            label: label_of(card, line, true),
            prop_id: line.param("PROP-ID").map(str::to_owned),
        }
    }

    fn attached(&self, _name: &str, _version: Version) -> Option<Option<String>> {
        Some(self.label.clone())
    }

    fn line(&self, version: Version, base: Option<&Line>) -> Line {
        let mut line = match base {
            Some(b) => b.clone(),
            None => {
                let mut l = Line::new("EMAIL", "");
                if version == Version::V3 {
                    l.params.push(Param::new("TYPE", "INTERNET"));
                }
                if version == Version::V4
                    && let Some(id) = &self.prop_id
                {
                    l.params.push(Param::new("PROP-ID", id.clone()));
                }
                l
            }
        };
        line.value = value::escape(&self.address);
        write_common(&mut line, version, self.contexts, self.pref);
        line
    }

    fn matches(&self, other: &Self) -> bool {
        self.address == other.address
            && self.contexts == other.contexts
            && self.pref == other.pref
            && self.label == other.label
    }
}

type FeatureFlag = fn(&Features) -> bool;

const FEATURES: [(&str, FeatureFlag); 7] = [
    ("cell", |f| f.mobile),
    ("voice", |f| f.voice),
    ("fax", |f| f.fax),
    ("pager", |f| f.pager),
    ("text", |f| f.text),
    ("video", |f| f.video),
    ("textphone", |f| f.textphone),
];

impl Entry for Phone {
    const NAME: &'static str = "TEL";
    const ATTACHED: &'static [&'static str] = &["X-ABLABEL"];
    const LABEL_PARAM: bool = true;

    fn read(card: &Card, line: &Line) -> Self {
        let raw = line.text().trim().to_owned();
        let number = match raw.get(..4) {
            Some(p) if p.eq_ignore_ascii_case("tel:") => raw[4..].to_owned(),
            _ => raw,
        };
        let types = line.types();
        let has = |t: &str| types.iter().any(|x| x == t);
        Phone {
            number,
            features: Features {
                mobile: has("cell"),
                voice: has("voice"),
                fax: has("fax"),
                pager: has("pager"),
                text: has("text"),
                video: has("video"),
                textphone: has("textphone"),
            },
            contexts: contexts_of(line),
            pref: pref_of(line),
            label: label_of(card, line, true),
            prop_id: line.param("PROP-ID").map(str::to_owned),
        }
    }

    fn attached(&self, _name: &str, _version: Version) -> Option<Option<String>> {
        Some(self.label.clone())
    }

    fn line(&self, version: Version, base: Option<&Line>) -> Line {
        let mut line = match base {
            Some(b) => b.clone(),
            None => {
                let mut l = Line::new("TEL", "");
                if version == Version::V4
                    && let Some(id) = &self.prop_id
                {
                    l.params.push(Param::new("PROP-ID", id.clone()));
                }
                l
            }
        };
        let uri = version == Version::V4
            && value::is_tel_uri_number(&self.number)
            && base.is_none_or(|b| {
                b.param("VALUE")
                    .is_none_or(|v| v.eq_ignore_ascii_case("uri"))
            });
        if uri {
            line.set_param("VALUE", "uri");
            line.value = format!("tel:{}", self.number);
        } else {
            if line
                .param("VALUE")
                .is_some_and(|v| v.eq_ignore_ascii_case("uri"))
            {
                line.remove_param("VALUE");
            }
            line.value = value::escape(&self.number);
        }
        // Feature types first (CELL before WORK, as clients write them),
        // then the other types the line had.
        let known: Vec<&str> = FEATURES.iter().map(|(t, _)| *t).collect();
        let mut types: Vec<String> = FEATURES
            .iter()
            .filter(|(_, on)| on(&self.features))
            .map(|(t, _)| type_word(version, t))
            .collect();
        types.extend(
            line.types_raw()
                .into_iter()
                .filter(|t| !known.iter().any(|k| k.eq_ignore_ascii_case(t))),
        );
        line.remove_param("TYPE");
        if !types.is_empty() {
            line.params.push(Param {
                name: "TYPE".to_owned(),
                values: types,
            });
        }
        write_common(&mut line, version, self.contexts, self.pref);
        line
    }

    fn matches(&self, other: &Self) -> bool {
        self.number == other.number
            && self.features == other.features
            && self.contexts == other.contexts
            && self.pref == other.pref
            && self.label == other.label
    }
}

impl Line {
    /// The `TYPE` values as written (not lowercased), split at commas.
    fn types_raw(&self) -> Vec<String> {
        self.param_values("TYPE")
            .into_iter()
            .flat_map(|v| v.split(','))
            .map(|t| t.trim().to_owned())
            .filter(|t| !t.is_empty())
            .collect()
    }
}

impl Entry for Address {
    const NAME: &'static str = "ADR";
    const ATTACHED: &'static [&'static str] = &["X-ABLABEL", "X-ABADR"];
    const LABEL_PARAM: bool = false;

    fn read(card: &Card, line: &Line) -> Self {
        let parts: Vec<String> = value::split_components(&line.value)
            .into_iter()
            .map(value::text)
            .collect();
        let part = |i: usize| parts.get(i).cloned().unwrap_or_default();
        let country_code = line
            .param("CC")
            .map(str::to_owned)
            .or_else(|| group_text(card, line, "X-ABADR"))
            .filter(|c| !c.is_empty());
        Address {
            po_box: part(0),
            extended: part(1),
            street: part(2),
            locality: part(3),
            region: part(4),
            postcode: part(5),
            country: part(6),
            country_code,
            contexts: contexts_of(line),
            pref: pref_of(line),
            label: label_of(card, line, false),
            prop_id: line.param("PROP-ID").map(str::to_owned),
        }
    }

    fn attached(&self, name: &str, version: Version) -> Option<Option<String>> {
        if name.eq_ignore_ascii_case("X-ABADR") {
            (version == Version::V3).then(|| self.country_code.clone())
        } else {
            Some(self.label.clone())
        }
    }

    fn line(&self, version: Version, base: Option<&Line>) -> Line {
        let mut line = match base {
            Some(b) => b.clone(),
            None => {
                let mut l = Line::new("ADR", "");
                if version == Version::V4
                    && let Some(id) = &self.prop_id
                {
                    l.params.push(Param::new("PROP-ID", id.clone()));
                }
                l
            }
        };
        line.value = [
            &self.po_box,
            &self.extended,
            &self.street,
            &self.locality,
            &self.region,
            &self.postcode,
            &self.country,
        ]
        .iter()
        .map(|c| value::escape(c))
        .collect::<Vec<_>>()
        .join(";");
        write_common(&mut line, version, self.contexts, self.pref);
        if version == Version::V4 {
            match &self.country_code {
                Some(cc) => line.set_param("CC", cc.clone()),
                None => line.remove_param("CC"),
            }
        }
        line
    }

    fn matches(&self, other: &Self) -> bool {
        let mut a = self.clone();
        let mut b = other.clone();
        a.prop_id = None;
        b.prop_id = None;
        a == b
    }
}

/// A `URL` entry; the public API is plain strings.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Url(String);

impl Entry for Url {
    const NAME: &'static str = "URL";
    const ATTACHED: &'static [&'static str] = &[];
    const LABEL_PARAM: bool = false;

    fn read(_card: &Card, line: &Line) -> Self {
        Url(line.text().trim().to_owned())
    }

    fn attached(&self, _name: &str, _version: Version) -> Option<Option<String>> {
        None
    }

    fn line(&self, _version: Version, base: Option<&Line>) -> Line {
        let mut line = base.cloned().unwrap_or_else(|| Line::new("URL", ""));
        line.value = self.0.clone();
        line
    }

    fn matches(&self, other: &Self) -> bool {
        self == other
    }
}

// --- binaries ------------------------------------------------------------

const MEDIA_TOKENS: &[(&str, &str)] = &[
    ("image/jpeg", "JPEG"),
    ("image/png", "PNG"),
    ("image/gif", "GIF"),
    ("image/webp", "WEBP"),
    ("image/bmp", "BMP"),
    ("image/tiff", "TIFF"),
    ("application/pgp-keys", "PGP-KEYS"),
    ("application/pkix-cert", "X509"),
];

/// A 3.0 `TYPE` token as a media type, for property `name`.
pub(crate) fn media_type_of_token(name: &str, token: &str) -> Option<String> {
    let token = token.trim();
    if token.contains('/') {
        return Some(token.to_ascii_lowercase());
    }
    let upper = token.to_ascii_uppercase();
    if let Some((mt, _)) = MEDIA_TOKENS.iter().find(|(_, t)| *t == upper) {
        return Some((*mt).to_owned());
    }
    match upper.as_str() {
        "PGP" => return Some("application/pgp-keys".to_owned()),
        "X.509" => return Some("application/pkix-cert".to_owned()),
        "JPG" => return Some("image/jpeg".to_owned()),
        _ => {}
    }
    if token.is_empty() {
        return None;
    }
    match name.to_ascii_uppercase().as_str() {
        "PHOTO" | "LOGO" => Some(format!("image/{}", token.to_ascii_lowercase())),
        "SOUND" => Some(format!("audio/{}", token.to_ascii_lowercase())),
        _ => None,
    }
}

/// A media type as a 3.0 `TYPE` token.
pub(crate) fn token_of_media_type(media_type: &str) -> String {
    let lower = media_type.trim().to_ascii_lowercase();
    if let Some((_, t)) = MEDIA_TOKENS.iter().find(|(m, _)| *m == lower) {
        return (*t).to_owned();
    }
    match lower.split_once('/') {
        Some(("image" | "audio", sub)) => sub.to_ascii_uppercase(),
        _ => lower,
    }
}

pub(crate) fn is_base64_encoding(line: &Line) -> bool {
    line.param("ENCODING")
        .is_some_and(|e| matches!(e.to_ascii_uppercase().as_str(), "B" | "BASE64"))
}

pub(crate) fn decode_base64(text: &str) -> Option<Vec<u8>> {
    let clean: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    STANDARD
        .decode(clean.as_bytes())
        .or_else(|_| {
            base64::engine::general_purpose::STANDARD_NO_PAD.decode(clean.trim_end_matches('='))
        })
        .ok()
}

/// `data:<type>[;base64],<data>` → (type, bytes).
pub(crate) fn parse_data_uri(uri: &str) -> Option<(Option<String>, Vec<u8>)> {
    uri.get(..5).filter(|p| p.eq_ignore_ascii_case("data:"))?;
    let rest = &uri[5..];
    let (meta, data) = rest.split_once(',')?;
    let mut parts = meta.split(';');
    let media_type = parts
        .next()
        .map(|m| m.trim().to_ascii_lowercase())
        .filter(|m| !m.is_empty());
    let base64 = parts.any(|p| p.trim().eq_ignore_ascii_case("base64"));
    let bytes = if base64 {
        decode_base64(data)?
    } else {
        percent_decode(data)
    };
    Some((media_type, bytes))
}

fn percent_decode(text: &str) -> Vec<u8> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(b) = u8::from_str_radix(&text[i + 1..i + 3], 16)
        {
            out.push(b);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    out
}

/// Guesses a key's media type from its bytes.
fn sniff_key(bytes: &[u8]) -> Option<String> {
    if bytes.starts_with(b"-----BEGIN PGP") {
        Some("application/pgp-keys".to_owned())
    } else if bytes.starts_with(b"-----BEGIN CERTIFICATE") || bytes.first() == Some(&0x30) {
        Some("application/pkix-cert".to_owned())
    } else if bytes.first().is_some_and(|b| b & 0x80 != 0) {
        // An OpenPGP packet header.
        Some("application/pgp-keys".to_owned())
    } else {
        None
    }
}

/// The binary value of a `PHOTO`, `LOGO`, `SOUND` or `KEY` line.
pub(crate) fn binary_of(line: &Line) -> Option<Binary> {
    let is_key = line.is("KEY");
    let is_image = line.is("PHOTO") || line.is("LOGO");
    let typed = || {
        line.param("MEDIATYPE")
            .map(|m| m.to_ascii_lowercase())
            .or_else(|| {
                line.types_raw()
                    .iter()
                    .find_map(|t| media_type_of_token(&line.name, t))
            })
    };
    let value = line.value.trim();
    let (media_type, data) = if is_base64_encoding(line) {
        let bytes = decode_base64(value)?;
        (typed(), BinaryData::Inline(bytes))
    } else if value.len() >= 5 && value[..5].eq_ignore_ascii_case("data:") {
        let (mt, bytes) = parse_data_uri(value)?;
        (mt.or_else(typed), BinaryData::Inline(bytes))
    } else if line
        .param("VALUE")
        .is_some_and(|v| v.eq_ignore_ascii_case("text"))
        || (is_key && !value.contains(':'))
    {
        (typed(), BinaryData::Inline(value::text(value).into_bytes()))
    } else {
        (typed(), BinaryData::Uri(value::text(value)))
    };
    let media_type = media_type.or_else(|| match &data {
        BinaryData::Inline(bytes) if is_image => crate::image_type(bytes).map(str::to_owned),
        BinaryData::Inline(bytes) if is_key => sniff_key(bytes),
        _ => None,
    });
    Some(Binary { media_type, data })
}

/// A binary value as a new line of `name` in `version`.
pub(crate) fn binary_line(name: &str, binary: &Binary, version: Version) -> Line {
    match (&binary.data, version) {
        (BinaryData::Inline(bytes), Version::V3) => {
            let mut line = Line::new(name, STANDARD.encode(bytes)).with_param("ENCODING", "b");
            if let Some(mt) = &binary.media_type {
                line.params
                    .push(Param::new("TYPE", token_of_media_type(mt)));
            }
            line
        }
        (BinaryData::Inline(bytes), Version::V4) => {
            let mt = binary
                .media_type
                .as_deref()
                .unwrap_or("application/octet-stream");
            Line::new(name, format!("data:{mt};base64,{}", STANDARD.encode(bytes)))
        }
        (BinaryData::Uri(uri), Version::V3) => {
            let mut line = Line::new(name, uri.clone()).with_param("VALUE", "uri");
            if let Some(mt) = &binary.media_type {
                line.params
                    .push(Param::new("TYPE", token_of_media_type(mt)));
            }
            line
        }
        (BinaryData::Uri(uri), Version::V4) => {
            let mut line = Line::new(name, uri.clone());
            if let Some(mt) = &binary.media_type {
                line.params.push(Param::new("MEDIATYPE", mt.clone()));
            }
            line
        }
    }
}

// --- dates ---------------------------------------------------------------

fn digits(text: &str) -> Option<u32> {
    (!text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()))
        .then(|| text.parse().ok())
        .flatten()
}

/// Reads `BDAY`-style dates: `19850315`, `1985-03-15`, `--0315`,
/// `--03-15`, `---15`, `1985`, `1985-03`, optionally with a time.
pub(crate) fn parse_partial_date(text: &str) -> Option<PartialDate> {
    let text = text.trim();
    let date = text.split(['T', 't']).next().unwrap_or("");
    let check = |d: PartialDate| {
        let month_ok = d.month.is_none_or(|m| (1..=12).contains(&m));
        let day_ok = d.day.is_none_or(|x| (1..=31).contains(&x));
        let any = d.year.is_some() || d.month.is_some() || d.day.is_some();
        (month_ok && day_ok && any).then_some(d)
    };
    if let Some(rest) = date.strip_prefix("---") {
        return check(PartialDate {
            year: None,
            month: None,
            day: Some(digits(rest)? as u8),
        });
    }
    if let Some(rest) = date.strip_prefix("--") {
        let rest = rest.replace('-', "");
        return match rest.len() {
            2 => check(PartialDate {
                year: None,
                month: Some(digits(&rest)? as u8),
                day: None,
            }),
            4 => check(PartialDate {
                year: None,
                month: Some(digits(&rest[..2])? as u8),
                day: Some(digits(&rest[2..])? as u8),
            }),
            _ => None,
        };
    }
    let compact = date.replace('-', "");
    let year = |s: &str| {
        digits(s)
            .filter(|&y| y <= u16::MAX as u32)
            .map(|y| y as u16)
    };
    match compact.len() {
        4 => check(PartialDate {
            year: Some(year(&compact)?),
            month: None,
            day: None,
        }),
        6 if date.contains('-') => check(PartialDate {
            year: Some(year(&compact[..4])?),
            month: Some(digits(&compact[4..])? as u8),
            day: None,
        }),
        8 => check(PartialDate {
            year: Some(year(&compact[..4])?),
            month: Some(digits(&compact[4..6])? as u8),
            day: Some(digits(&compact[6..])? as u8),
        }),
        _ => None,
    }
}

/// Apple's marker year for a birthday without a year.
const APPLE_NO_YEAR: &str = "1604";

fn birthday_line(date: PartialDate, version: Version, base: Option<&Line>) -> Line {
    let mut line = base.cloned().unwrap_or_else(|| Line::new("BDAY", ""));
    line.remove_param("X-APPLE-OMIT-YEAR");
    line.remove_param("VALUE");
    let m = date.month.map(|m| format!("{m:02}"));
    let d = date.day.map(|d| format!("{d:02}"));
    line.value = match (version, date.year) {
        (Version::V4, Some(y)) => match (m, d) {
            (Some(m), Some(d)) => format!("{y:04}{m}{d}"),
            (Some(m), None) => format!("{y:04}-{m}"),
            _ => format!("{y:04}"),
        },
        (Version::V4, None) => match (m, d) {
            (Some(m), Some(d)) => format!("--{m}{d}"),
            (Some(m), None) => format!("--{m}"),
            (None, Some(d)) => format!("---{d}"),
            (None, None) => String::new(),
        },
        (Version::V3, Some(y)) => match (m, d) {
            (Some(m), Some(d)) => format!("{y:04}-{m}-{d}"),
            (Some(m), None) => format!("{y:04}-{m}"),
            _ => format!("{y:04}"),
        },
        (Version::V3, None) => {
            line.params
                .insert(0, Param::new("X-APPLE-OMIT-YEAR", APPLE_NO_YEAR));
            format!(
                "{APPLE_NO_YEAR}-{}-{}",
                m.unwrap_or_else(|| "01".to_owned()),
                d.unwrap_or_else(|| "01".to_owned())
            )
        }
    };
    line
}

// --- single-value helpers ---------------------------------------------

/// Replaces the first `name` line's value (keeping its parameters and
/// group), adding one when there is none; `None` removes every `name` line.
fn set_text(card: &mut Card, name: &str, current: Option<String>, new: Option<&str>) {
    if current.as_deref() == new {
        return;
    }
    match new {
        Some(text) => match card.prop_mut(name) {
            Some(line) => line.value = value::escape(text),
            None => card.push(Line::text_value(name, text)),
        },
        None => {
            card.remove(name);
        }
    }
}

fn first_text(card: &Card, name: &str) -> Option<String> {
    card.prop(name).map(Line::text).filter(|t| !t.is_empty())
}

impl Card {
    /// `FN` and `N` (RFC 9555 §2.2.1, §2.2.2).
    pub fn name(&self) -> Name {
        let full = first_text(self, "FN");
        let mut components = Vec::new();
        if let Some(n) = self.prop("N") {
            let fields: Vec<Vec<String>> = value::split_components(&n.value)
                .into_iter()
                .map(|f| value::split_list(f).into_iter().map(value::text).collect())
                .collect();
            for kind in NAME_ORDER {
                let Some(list) = fields.get(kind.field()) else {
                    continue;
                };
                for v in list {
                    let v = v.trim();
                    if !v.is_empty() {
                        components.push(NameComponent {
                            kind,
                            value: v.to_owned(),
                        });
                    }
                }
            }
        }
        Name { full, components }
    }

    /// Writes `FN` and `N`. With `full` `None`, `FN` is built from the
    /// components (vCard 3.0 requires one), or removed when there are none.
    /// An `N` without components is removed.
    pub fn set_name(&mut self, n: &Name) {
        let full = n.full.clone().or_else(|| {
            let built = n.built();
            (!built.is_empty()).then_some(built)
        });
        let current_full = first_text(self, "FN");
        if current_full != full {
            match &full {
                Some(text) => match self.prop_mut("FN") {
                    Some(line) => line.value = value::escape(text),
                    None => {
                        let at = self
                            .lines
                            .iter()
                            .position(|l| l.is("VERSION"))
                            .map_or(0, |i| i + 1);
                        self.lines.insert(at, Line::text_value("FN", text));
                    }
                },
                None => {
                    self.remove("FN");
                }
            }
        }
        let current = self.name();
        let mut want = n.fields();
        let mut have = current.fields();
        let trim = |f: &mut Vec<Vec<String>>| {
            for list in f.iter_mut() {
                list.retain(|v| !v.trim().is_empty());
            }
        };
        trim(&mut want);
        trim(&mut have);
        if want == have {
            return;
        }
        if n.components.is_empty() {
            self.remove("N");
            return;
        }
        let used = if self.version() == Version::V4 && (!want[5].is_empty() || !want[6].is_empty())
        {
            7
        } else {
            5
        };
        let text = value::join_components(&want[..used]);
        match self.prop_mut("N") {
            Some(line) => line.value = text,
            None => {
                let at = self
                    .lines
                    .iter()
                    .position(|l| l.is("FN"))
                    .or_else(|| self.lines.iter().position(|l| l.is("VERSION")))
                    .map_or(0, |i| i + 1);
                self.lines.insert(at, Line::new("N", text));
            }
        }
    }

    pub fn emails(&self) -> Vec<Email> {
        read_entries(self)
    }

    pub fn set_emails(&mut self, e: &[Email]) {
        set_entries(self, e);
    }

    pub fn phones(&self) -> Vec<Phone> {
        read_entries(self)
    }

    pub fn set_phones(&mut self, p: &[Phone]) {
        set_entries(self, p);
    }

    pub fn addresses(&self) -> Vec<Address> {
        read_entries(self)
    }

    pub fn set_addresses(&mut self, a: &[Address]) {
        set_entries(self, a);
    }

    /// The first `ORG`.
    pub fn organization(&self) -> Option<Org> {
        let line = self.prop("ORG")?;
        let parts = line.components();
        let name = parts.first().cloned().unwrap_or_default().trim().to_owned();
        let units: Vec<String> = parts
            .iter()
            .skip(1)
            .map(|u| u.trim().to_owned())
            .filter(|u| !u.is_empty())
            .collect();
        (!name.is_empty() || !units.is_empty()).then_some(Org { name, units })
    }

    pub fn set_organization(&mut self, o: Option<&Org>) {
        if self.organization().as_ref() == o {
            return;
        }
        match o {
            Some(org) => {
                let mut parts = vec![value::escape(&org.name)];
                parts.extend(org.units.iter().map(|u| value::escape(u)));
                let text = parts.join(";");
                match self.prop_mut("ORG") {
                    Some(line) => line.value = text,
                    None => self.push(Line::new("ORG", text)),
                }
            }
            None => {
                self.remove("ORG");
            }
        }
    }

    pub fn title(&self) -> Option<String> {
        first_text(self, "TITLE")
    }

    pub fn set_title(&mut self, t: Option<&str>) {
        set_text(self, "TITLE", self.title(), t);
    }

    /// The first nickname of the first `NICKNAME`.
    pub fn nickname(&self) -> Option<String> {
        let line = self.prop("NICKNAME")?;
        value::split_list(&line.value)
            .into_iter()
            .map(|v| value::text(v).trim().to_owned())
            .find(|v| !v.is_empty())
    }

    pub fn set_nickname(&mut self, n: Option<&str>) {
        set_text(self, "NICKNAME", self.nickname(), n);
    }

    /// `BDAY`. Apple's `X-APPLE-OMIT-YEAR` year reads as no year; a
    /// `VALUE=text` birthday is not a date.
    pub fn birthday(&self) -> Option<PartialDate> {
        let line = self.prop("BDAY")?;
        if line
            .param("VALUE")
            .is_some_and(|v| v.eq_ignore_ascii_case("text"))
        {
            return None;
        }
        let mut date = parse_partial_date(&line.value)?;
        if let (Some(omit), Some(year)) = (line.param("X-APPLE-OMIT-YEAR"), date.year)
            && omit.trim().parse::<u16>().ok() == Some(year)
        {
            date.year = None;
        }
        Some(date)
    }

    pub fn set_birthday(&mut self, d: Option<PartialDate>) {
        if self.birthday() == d {
            return;
        }
        let version = self.version();
        match d {
            Some(date) => {
                let line = birthday_line(date, version, self.prop("BDAY"));
                self.set(line);
            }
            None => {
                self.remove("BDAY");
            }
        }
    }

    pub fn note(&self) -> Option<String> {
        first_text(self, "NOTE")
    }

    pub fn set_note(&mut self, n: Option<&str>) {
        set_text(self, "NOTE", self.note(), n);
    }

    pub fn urls(&self) -> Vec<String> {
        read_entries::<Url>(self).into_iter().map(|u| u.0).collect()
    }

    pub fn set_urls(&mut self, u: &[String]) {
        let entries: Vec<Url> = u.iter().cloned().map(Url).collect();
        set_entries(self, &entries);
    }

    /// Every `CATEGORIES` value, in order, without repeats.
    pub fn categories(&self) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        for line in self.props("CATEGORIES") {
            for v in value::split_list(&line.value) {
                let v = value::text(v).trim().to_owned();
                if !v.is_empty() && !out.contains(&v) {
                    out.push(v);
                }
            }
        }
        out
    }

    pub fn set_categories(&mut self, c: &[String]) {
        if self.categories() == c {
            return;
        }
        if c.is_empty() {
            self.remove("CATEGORIES");
            return;
        }
        let text = c
            .iter()
            .map(|v| value::escape(v))
            .collect::<Vec<_>>()
            .join(",");
        match self.lines.iter().position(|l| l.is("CATEGORIES")) {
            Some(at) => {
                let mut line = self.lines[at].clone();
                line.value = text;
                self.set(line);
            }
            None => self.push(Line::new("CATEGORIES", text)),
        }
    }

    /// The first `PHOTO` (placeholders must be expanded first).
    pub fn photo(&self) -> Option<Binary> {
        self.prop("PHOTO").and_then(binary_of)
    }

    /// Writes the photo inline (`ENCODING=b` in 3.0, a `data:` URI in 4.0)
    /// in place of every `PHOTO`; `None` removes them.
    pub fn set_photo(&mut self, p: Option<Binary>) {
        if self.photo() == p {
            return;
        }
        match p {
            Some(binary) => {
                let mut line = binary_line("PHOTO", &binary, self.version());
                line.group = self.prop("PHOTO").and_then(|l| l.group.clone());
                self.set(line);
            }
            None => {
                self.remove("PHOTO");
            }
        }
    }

    /// Every `KEY`, in order (read only).
    pub fn keys(&self) -> Vec<Binary> {
        self.props("KEY").filter_map(binary_of).collect()
    }

    /// `KIND` (any version), Apple's `X-ADDRESSBOOKSERVER-KIND`, or
    /// `X-ABShowAs:COMPANY` (an organization).
    pub fn kind(&self) -> Kind {
        if let Some(k) = self.value("KIND") {
            return Kind::from_value(k);
        }
        if let Some(k) = self.value("X-ADDRESSBOOKSERVER-KIND") {
            return Kind::from_value(k);
        }
        if self
            .value("X-ABSHOWAS")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("COMPANY"))
        {
            return Kind::Org;
        }
        Kind::Individual
    }

    /// Writes the kind in the card's form: `KIND` in 4.0; in 3.0 a group is
    /// `X-ADDRESSBOOKSERVER-KIND:group` and an organization
    /// `X-ABShowAs:COMPANY`.
    pub fn set_kind(&mut self, kind: &Kind) {
        if self.kind() == *kind {
            return;
        }
        match self.version() {
            Version::V4 => {
                self.remove("X-ADDRESSBOOKSERVER-KIND");
                if *kind == Kind::Individual && self.prop("KIND").is_none() {
                    return;
                }
                self.set(Line::new("KIND", kind.as_str()));
            }
            Version::V3 => {
                self.remove("KIND");
                self.remove("X-ADDRESSBOOKSERVER-KIND");
                self.remove("X-ABSHOWAS");
                match kind {
                    Kind::Individual => {}
                    Kind::Org => self.push(Line::new("X-ABShowAs", "COMPANY")),
                    other => self.push(Line::new("X-ADDRESSBOOKSERVER-KIND", other.as_str())),
                }
            }
        }
    }

    /// `MEMBER` and `X-ADDRESSBOOKSERVER-MEMBER` values, as written.
    pub fn members(&self) -> Vec<String> {
        self.lines
            .iter()
            .filter(|l| l.is("MEMBER") || l.is("X-ADDRESSBOOKSERVER-MEMBER"))
            .map(|l| l.value.trim().to_owned())
            .filter(|v| !v.is_empty())
            .collect()
    }

    /// Writes members in the card's own form: `MEMBER` for a 4.0 card
    /// that does not use Apple's form, `X-ADDRESSBOOKSERVER-MEMBER`
    /// otherwise. Lines of members that stay are kept; new members are
    /// added after the last member line.
    pub fn set_members(&mut self, m: &[String]) {
        let apple = self.version() == Version::V3
            || self.prop("X-ADDRESSBOOKSERVER-KIND").is_some()
            || self.prop("X-ADDRESSBOOKSERVER-MEMBER").is_some();
        let is_member = |l: &Line| l.is("MEMBER") || l.is("X-ADDRESSBOOKSERVER-MEMBER");
        let mut seen: Vec<String> = Vec::new();
        let mut last: Option<usize> = None;
        let mut lines = Vec::with_capacity(self.lines.len());
        for line in std::mem::take(&mut self.lines) {
            if is_member(&line) {
                let v = line.value.trim().to_owned();
                if m.contains(&v) && !seen.contains(&v) {
                    seen.push(v);
                    lines.push(line);
                    last = Some(lines.len() - 1);
                }
                continue;
            }
            lines.push(line);
        }
        let name = if apple {
            "X-ADDRESSBOOKSERVER-MEMBER"
        } else {
            "MEMBER"
        };
        let mut at = last.map_or(lines.len(), |i| i + 1);
        for v in m {
            if seen.contains(v) {
                continue;
            }
            seen.push(v.clone());
            lines.insert(at, Line::new(name, v.clone()));
            at += 1;
        }
        self.lines = lines;
    }

    /// The RFC 9554 `PROP-ID` of each line named `name`, in order (the
    /// JMAP map keys of `emails`, `phones`, `addresses` and `links`).
    pub fn prop_ids(&self, name: &str) -> Vec<Option<String>> {
        self.props(name)
            .map(|l| l.param("PROP-ID").map(str::to_owned))
            .collect()
    }
}
