//! JSContact (RFC 9553) cards as projections of stored vCards
//! (docs/contacts.md section 5.3), and JMAP changes applied back to the
//! vCard model.
//!
//! The vCard is the truth. Reading builds the JSON from `rp_vcard`'s typed
//! accessors; writing goes through its editors, which replace only the
//! lines behind the property that changed, so whatever a CardDAV client
//! stored that the table does not show survives a webmail edit.
//!
//! Map keys of `emails`, `phones`, `addresses` and `links` are the line's
//! RFC 9554 `PROP-ID`, else `e1`, `p1`, `a1`, `l1`… by position. The
//! webmail writes those maps whole. Without `serde_json`'s
//! `preserve_order` the order of a map's keys is lost on the way in, so
//! written entries follow their keys in natural order (`e2` before `e10`).

use crate::request::set_error;
use rp_vcard::{
    Address, Binary, BinaryData, Card, Contexts, Email, Features, Kind, Line, Name, NameComponent,
    NameKind, Org, PartialDate, Phone, Version,
};
use serde_json::{Map, Value, json};

/// At most this many of each, as the webmail writes them (section 5.3).
pub(crate) const MAX_EMAILS: usize = 20;
pub(crate) const MAX_PHONES: usize = 20;
pub(crate) const MAX_ADDRESSES: usize = 10;
pub(crate) const MAX_LINKS: usize = 10;
pub(crate) const MAX_NOTE: usize = 32_768;
/// A photo uploaded through JMAP (section 2.11).
pub(crate) const MAX_PHOTO: usize = 262_144;

/// Every property of a card, as `properties` may name them.
pub(crate) const CARD_PROPERTIES: &[&str] = &[
    "@type",
    "version",
    "id",
    "addressBookIds",
    "uid",
    "kind",
    "created",
    "updated",
    "name",
    "nicknames",
    "organizations",
    "titles",
    "emails",
    "phones",
    "addresses",
    "anniversaries",
    "notes",
    "links",
    "keywords",
    "media",
    "members",
    "rustpost:hasKey",
];

/// Languages whose names are written family name first (section 5.3).
const SURNAME_FIRST: &[&str] = &["hu", "ja", "ko", "zh", "vi"];

/// What the projection needs besides the vCard.
pub(crate) struct Facts<'a> {
    /// `N<id>` or `G<entry>`.
    pub id: String,
    /// `A<book>` or `AD`.
    pub book: String,
    pub uid: &'a str,
    pub created: Option<i64>,
    pub updated: i64,
    /// The photo's blob id (`Y<card>`), when photos are shown.
    pub photo_blob: Option<String>,
}

fn utc(seconds: i64) -> String {
    rp_mime::timestamp_rfc3339(seconds)
}

/// Keys of a map property: the `PROP-ID` of each line, else `<prefix><n>`.
fn keys(card: &Card, name: &str, prefix: char) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for (n, id) in card.prop_ids(name).into_iter().enumerate() {
        let positional = format!("{prefix}{}", n + 1);
        let key = id
            .filter(|id| valid_key(id) && !out.contains(id))
            .unwrap_or(positional);
        out.push(key);
    }
    out
}

/// A JMAP-safe map key (RFC 9553 `Id` syntax).
fn valid_key(key: &str) -> bool {
    (1..=255).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn contexts_json(contexts: Contexts) -> Option<Value> {
    let mut map = Map::new();
    if contexts.work {
        map.insert("work".into(), json!(true));
    }
    if contexts.private {
        map.insert("private".into(), json!(true));
    }
    (!map.is_empty()).then_some(Value::Object(map))
}

/// Adds `contexts`, `pref` and `label` when they have a value.
fn common(
    entry: &mut Map<String, Value>,
    contexts: Contexts,
    pref: Option<u32>,
    label: &Option<String>,
) {
    if let Some(c) = contexts_json(contexts) {
        entry.insert("contexts".into(), c);
    }
    if let Some(p) = pref {
        entry.insert("pref".into(), json!(p));
    }
    if let Some(l) = label.as_ref().filter(|l| !l.is_empty()) {
        entry.insert("label".into(), json!(l));
    }
}

fn email_json(email: &Email) -> Value {
    let mut entry = Map::new();
    entry.insert("address".into(), json!(email.address));
    common(&mut entry, email.contexts, email.pref, &email.label);
    Value::Object(entry)
}

fn features_json(f: Features) -> Option<Value> {
    let mut map = Map::new();
    for (on, name) in [
        (f.mobile, "mobile"),
        (f.voice, "voice"),
        (f.fax, "fax"),
        (f.pager, "pager"),
        (f.text, "text"),
        (f.video, "video"),
        (f.textphone, "textphone"),
    ] {
        if on {
            map.insert(name.into(), json!(true));
        }
    }
    (!map.is_empty()).then_some(Value::Object(map))
}

fn phone_json(phone: &Phone) -> Value {
    let mut entry = Map::new();
    entry.insert("number".into(), json!(phone.number));
    if let Some(f) = features_json(phone.features) {
        entry.insert("features".into(), f);
    }
    common(&mut entry, phone.contexts, phone.pref, &phone.label);
    Value::Object(entry)
}

/// The seven `ADR` fields as JSContact component kinds (RFC 9555 Table 2).
fn address_parts(a: &Address) -> [(&'static str, &str); 7] {
    [
        ("postOfficeBox", a.po_box.as_str()),
        ("apartment", a.extended.as_str()),
        ("name", a.street.as_str()),
        ("locality", a.locality.as_str()),
        ("region", a.region.as_str()),
        ("postcode", a.postcode.as_str()),
        ("country", a.country.as_str()),
    ]
}

fn address_json(a: &Address) -> Value {
    let components: Vec<Value> = address_parts(a)
        .into_iter()
        .filter(|(_, v)| !v.trim().is_empty())
        .map(|(kind, value)| json!({ "kind": kind, "value": value }))
        .collect();
    let mut entry = Map::new();
    entry.insert("components".into(), json!(components));
    if let Some(cc) = &a.country_code {
        entry.insert("countryCode".into(), json!(cc));
    }
    common(&mut entry, a.contexts, a.pref, &a.label);
    Value::Object(entry)
}

fn keyed(keys: Vec<String>, values: Vec<Value>) -> Value {
    Value::Object(keys.into_iter().zip(values).collect())
}

fn surname_first(card: &Card) -> bool {
    card.value("LANGUAGE").is_some_and(|lang| {
        let primary = lang.trim().split(['-', '_']).next().unwrap_or("");
        SURNAME_FIRST
            .iter()
            .any(|l| l.eq_ignore_ascii_case(primary))
    })
}

/// `name.full`: `FN` as stored, else built from `N` (family name first for
/// the languages above), else the organization, else the first email.
pub(crate) fn full_name(card: &Card, name: &Name) -> String {
    if let Some(full) = name.full.as_ref().filter(|f| !f.trim().is_empty()) {
        return full.clone();
    }
    let built = if surname_first(card) {
        let mut words: Vec<&str> = Vec::new();
        for kind in [
            NameKind::Surname,
            NameKind::Surname2,
            NameKind::Given,
            NameKind::Given2,
        ] {
            words.extend(name.of(kind).into_iter().filter(|w| !w.trim().is_empty()));
        }
        words.join(" ")
    } else {
        name.built()
    };
    if !built.is_empty() {
        return built;
    }
    if let Some(org) = card.organization().filter(|o| !o.name.is_empty()) {
        return org.name;
    }
    card.emails()
        .into_iter()
        .map(|e| e.address)
        .find(|a| !a.is_empty())
        .unwrap_or_default()
}

fn name_json(card: &Card) -> Value {
    let name = card.name();
    let components: Vec<Value> = name
        .components
        .iter()
        .map(|c| json!({ "kind": c.kind.as_str(), "value": c.value }))
        .collect();
    json!({
        "components": components,
        "full": full_name(card, &name),
        "isOrdered": false,
    })
}

fn partial_date_json(date: PartialDate) -> Value {
    let mut map = Map::new();
    map.insert("@type".into(), json!("PartialDate"));
    if let Some(y) = date.year {
        map.insert("year".into(), json!(y));
    }
    if let Some(m) = date.month {
        map.insert("month".into(), json!(m));
    }
    if let Some(d) = date.day {
        map.insert("day".into(), json!(d));
    }
    Value::Object(map)
}

fn null_or<T>(value: Option<T>, f: impl FnOnce(T) -> Value) -> Value {
    value.map(f).unwrap_or(Value::Null)
}

/// The photo's media type when it is one of the four image types.
pub(crate) fn photo_type(photo: &Binary) -> Option<String> {
    match &photo.data {
        BinaryData::Inline(bytes) => rp_vcard::image_type(bytes)
            .map(str::to_owned)
            .or_else(|| photo.media_type.clone()),
        BinaryData::Uri(_) => None,
    }
}

/// The whole JSContact card (section 5.3).
pub(crate) fn to_json(card: &Card, facts: &Facts<'_>) -> Map<String, Value> {
    let kind = card.kind();
    let is_group = kind == Kind::Group;
    let emails = card.emails();
    let phones = card.phones();
    let addresses = card.addresses();
    let urls = card.urls();
    let media = match (&facts.photo_blob, card.photo()) {
        // A photo given by a remote URL is neither returned nor fetched.
        (Some(blob), Some(photo)) if matches!(photo.data, BinaryData::Inline(_)) => {
            let mut entry = json!({ "@type": "Media", "kind": "photo", "blobId": blob });
            if let Some(mt) = photo_type(&photo) {
                entry["mediaType"] = json!(mt);
            }
            json!({ "photo": entry })
        }
        _ => Value::Null,
    };
    let keywords: Map<String, Value> = card
        .categories()
        .into_iter()
        .map(|c| (c, json!(true)))
        .collect();
    let members: Map<String, Value> = card
        .members()
        .into_iter()
        .map(|m| (m, json!(true)))
        .collect();
    let mut out = Map::new();
    out.insert("@type".into(), json!("Card"));
    out.insert("version".into(), json!("1.0"));
    out.insert("id".into(), json!(facts.id));
    out.insert("addressBookIds".into(), json!({ &facts.book: true }));
    out.insert("uid".into(), json!(facts.uid));
    out.insert("kind".into(), json!(kind.as_str()));
    out.insert("created".into(), null_or(facts.created, |t| json!(utc(t))));
    out.insert("updated".into(), json!(utc(facts.updated)));
    out.insert("name".into(), name_json(card));
    out.insert(
        "nicknames".into(),
        null_or(card.nickname(), |n| json!({ "k1": { "name": n } })),
    );
    out.insert(
        "organizations".into(),
        null_or(card.organization(), |o| {
            let units: Vec<Value> = o.units.iter().map(|u| json!({ "name": u })).collect();
            json!({ "o1": { "name": o.name, "units": units } })
        }),
    );
    out.insert(
        "titles".into(),
        null_or(
            card.title(),
            |t| json!({ "t1": { "name": t, "kind": "title" } }),
        ),
    );
    out.insert(
        "emails".into(),
        keyed(
            keys(card, "EMAIL", 'e'),
            emails.iter().map(email_json).collect(),
        ),
    );
    out.insert(
        "phones".into(),
        keyed(
            keys(card, "TEL", 'p'),
            phones.iter().map(phone_json).collect(),
        ),
    );
    out.insert(
        "addresses".into(),
        keyed(
            keys(card, "ADR", 'a'),
            addresses.iter().map(address_json).collect(),
        ),
    );
    out.insert(
        "anniversaries".into(),
        null_or(card.birthday(), |d| {
            json!({ "birth": { "@type": "Anniversary", "kind": "birth", "date": partial_date_json(d) } })
        }),
    );
    out.insert(
        "notes".into(),
        null_or(card.note(), |n| json!({ "n1": { "note": n } })),
    );
    out.insert(
        "links".into(),
        keyed(
            keys(card, "URL", 'l'),
            urls.iter().map(|u| json!({ "uri": u })).collect(),
        ),
    );
    out.insert(
        "keywords".into(),
        if keywords.is_empty() {
            Value::Null
        } else {
            Value::Object(keywords)
        },
    );
    out.insert("media".into(), media);
    out.insert(
        "members".into(),
        if is_group {
            Value::Object(members)
        } else {
            Value::Null
        },
    );
    out.insert("rustpost:hasKey".into(), json!(!card.keys().is_empty()));
    out
}

// --- writing ------------------------------------------------------------

/// A set of ids or values, replaced whole or patched member by member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SetChange {
    Replace(Vec<String>),
    /// `(member, present)` in the order given.
    Patch(Vec<(String, bool)>),
}

impl SetChange {
    pub(crate) fn apply(&self, current: &[String]) -> Vec<String> {
        match self {
            Self::Replace(all) => all.clone(),
            Self::Patch(patches) => {
                let mut out = current.to_vec();
                for (member, present) in patches {
                    if *present {
                        if !out.contains(member) {
                            out.push(member.clone());
                        }
                    } else {
                        out.retain(|m| m != member);
                    }
                }
                out
            }
        }
    }

    fn add(slot: &mut Option<SetChange>, member: String, present: bool) -> Result<(), ()> {
        match slot.get_or_insert_with(|| SetChange::Patch(Vec::new())) {
            SetChange::Patch(list) => {
                list.push((member, present));
                Ok(())
            }
            SetChange::Replace(_) => Err(()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum PhotoChange {
    /// An upload (`U…`) to check and store.
    Upload(String),
    /// The card's own photo blob id: nothing changes.
    Keep(String),
    Remove,
}

/// A validated JMAP create or update, not yet applied.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Changes {
    pub books: Option<SetChange>,
    /// Create only.
    pub uid: Option<String>,
    /// Create only: individual or group.
    pub kind: Option<Kind>,
    pub name: Option<Option<Name>>,
    pub nickname: Option<Option<String>>,
    pub organization: Option<Option<Org>>,
    pub title: Option<Option<String>>,
    pub emails: Option<Vec<Email>>,
    pub phones: Option<Vec<Phone>>,
    pub addresses: Option<Vec<Address>>,
    pub birthday: Option<Option<PartialDate>>,
    pub note: Option<Option<String>>,
    pub links: Option<Vec<String>>,
    pub keywords: Option<SetChange>,
    pub members: Option<SetChange>,
    pub photo: Option<PhotoChange>,
}

impl Changes {
    /// Whether anything besides the address book changes.
    pub(crate) fn touches_card(&self) -> bool {
        let only_books = Changes {
            books: self.books.clone(),
            ..Changes::default()
        };
        *self != only_books
    }
}

type SetResult<T> = Result<T, Value>;

fn invalid(property: &str, why: impl Into<String>) -> Value {
    set_error("invalidProperties", why, &[property])
}

fn object<'a>(value: &'a Value, property: &str) -> SetResult<&'a Map<String, Value>> {
    value
        .as_object()
        .ok_or_else(|| invalid(property, format!("{property} must be an object")))
}

/// Keys of an object that are not `@type`, with `@type` checked when given.
fn check_type(map: &Map<String, Value>, expected: &str, property: &str) -> SetResult<()> {
    match map.get("@type") {
        None => Ok(()),
        Some(Value::String(t)) if t == expected => Ok(()),
        Some(_) => Err(invalid(property, format!("@type must be {expected}"))),
    }
}

fn only_keys(map: &Map<String, Value>, allowed: &[&str], property: &str) -> SetResult<()> {
    match map
        .keys()
        .find(|k| *k != "@type" && !allowed.contains(&k.as_str()))
    {
        Some(k) => Err(invalid(
            property,
            format!("{k} is not supported in {property}"),
        )),
        None => Ok(()),
    }
}

fn string_of(value: &Value, property: &str) -> SetResult<String> {
    value
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| invalid(property, format!("{property} must be a string")))
}

fn text_ok(text: &str, property: &str, max: usize) -> SetResult<()> {
    if text.chars().count() > max {
        return Err(invalid(property, format!("{property} is too long")));
    }
    if text
        .chars()
        .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        return Err(invalid(
            property,
            format!("{property} has control characters"),
        ));
    }
    Ok(())
}

/// Natural order of map keys: `e2` before `e10`.
fn natural(a: &str, b: &str) -> std::cmp::Ordering {
    let split = |s: &str| {
        let digits = s.len() - s.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        let (head, tail) = s.split_at(s.len() - digits);
        (head.to_owned(), tail.parse::<u64>().ok())
    };
    let (ha, na) = split(a);
    let (hb, nb) = split(b);
    ha.cmp(&hb).then(na.cmp(&nb)).then(a.cmp(b))
}

/// The entries of a map property in natural key order; `null` is none.
fn entries<'a>(
    value: &'a Value,
    property: &str,
    max: usize,
) -> SetResult<Vec<&'a Map<String, Value>>> {
    let map = match value {
        Value::Null => return Ok(Vec::new()),
        Value::Object(map) => map,
        _ => return Err(invalid(property, format!("{property} must be an object"))),
    };
    if map.len() > max {
        return Err(invalid(property, format!("at most {max} {property}")));
    }
    let mut keys: Vec<&String> = map.keys().collect();
    keys.sort_by(|a, b| natural(a, b));
    keys.into_iter()
        .map(|k| object(&map[k], property))
        .collect()
}

fn contexts_of(entry: &Map<String, Value>, property: &str) -> SetResult<Contexts> {
    let mut contexts = Contexts::default();
    match entry.get("contexts") {
        None | Some(Value::Null) => {}
        Some(Value::Object(map)) => {
            for (key, on) in map {
                if on != &Value::Bool(true) {
                    return Err(invalid(property, "context values must be true"));
                }
                match key.as_str() {
                    "work" => contexts.work = true,
                    "private" => contexts.private = true,
                    other => return Err(invalid(property, format!("unknown context {other}"))),
                }
            }
        }
        Some(_) => return Err(invalid(property, "contexts must be an object")),
    }
    Ok(contexts)
}

fn pref_of(entry: &Map<String, Value>, property: &str) -> SetResult<Option<u32>> {
    match entry.get("pref") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_u64()
            .filter(|n| (1..=100).contains(n))
            .map(|n| Some(n as u32))
            .ok_or_else(|| invalid(property, "pref is 1 to 100")),
    }
}

fn label_of(entry: &Map<String, Value>, property: &str) -> SetResult<Option<String>> {
    match entry.get("label") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let label = string_of(v, property)?;
            text_ok(&label, property, 255)?;
            Ok(Some(label).filter(|l| !l.is_empty()))
        }
    }
}

fn parse_name(value: &Value) -> SetResult<Option<Name>> {
    const P: &str = "name";
    let map = match value {
        Value::Null => return Ok(None),
        value => object(value, P)?,
    };
    check_type(map, "Name", P)?;
    only_keys(
        map,
        &["components", "full", "isOrdered", "defaultSeparator"],
        P,
    )?;
    let mut name = Name::default();
    match map.get("components") {
        None | Some(Value::Null) => {}
        Some(Value::Array(list)) => {
            for item in list {
                let c = object(item, P)?;
                check_type(c, "NameComponent", P)?;
                only_keys(c, &["kind", "value", "phonetic"], P)?;
                let kind = c.get("kind").and_then(Value::as_str).unwrap_or("");
                let value = string_of(c.get("value").unwrap_or(&Value::Null), P)?;
                text_ok(&value, P, 255)?;
                if kind == "separator" {
                    continue;
                }
                let kind = NameKind::from_name(kind)
                    .ok_or_else(|| invalid(P, format!("unknown name component {kind}")))?;
                if !value.trim().is_empty() {
                    name.components.push(NameComponent { kind, value });
                }
            }
        }
        Some(_) => return Err(invalid(P, "components must be an array")),
    }
    if let Some(full) = map.get("full").filter(|v| !v.is_null()) {
        let full = string_of(full, P)?;
        text_ok(&full, P, 1024)?;
        name.full = Some(full).filter(|f| !f.trim().is_empty());
    }
    if name.full.is_none() && name.components.is_empty() {
        return Ok(None);
    }
    Ok(Some(name))
}

/// A map property with at most one entry written (the first in key order).
fn first_entry<'a>(value: &'a Value, property: &str) -> SetResult<Option<&'a Map<String, Value>>> {
    Ok(entries(value, property, usize::MAX)?.into_iter().next())
}

fn parse_nickname(value: &Value) -> SetResult<Option<String>> {
    const P: &str = "nicknames";
    let Some(entry) = first_entry(value, P)? else {
        return Ok(None);
    };
    check_type(entry, "Nickname", P)?;
    only_keys(entry, &["name", "contexts", "pref"], P)?;
    let name = string_of(entry.get("name").unwrap_or(&Value::Null), P)?;
    text_ok(&name, P, 255)?;
    Ok(Some(name).filter(|n| !n.trim().is_empty()))
}

fn parse_organization(value: &Value) -> SetResult<Option<Org>> {
    const P: &str = "organizations";
    let Some(entry) = first_entry(value, P)? else {
        return Ok(None);
    };
    check_type(entry, "Organization", P)?;
    only_keys(entry, &["name", "units", "sortAs", "contexts"], P)?;
    let name = match entry.get("name") {
        None | Some(Value::Null) => String::new(),
        Some(v) => string_of(v, P)?,
    };
    text_ok(&name, P, 255)?;
    let mut units = Vec::new();
    match entry.get("units") {
        None | Some(Value::Null) => {}
        Some(Value::Array(list)) => {
            for unit in list {
                let unit = object(unit, P)?;
                check_type(unit, "OrgUnit", P)?;
                only_keys(unit, &["name", "sortAs"], P)?;
                let u = string_of(unit.get("name").unwrap_or(&Value::Null), P)?;
                text_ok(&u, P, 255)?;
                if !u.trim().is_empty() {
                    units.push(u);
                }
            }
        }
        Some(_) => return Err(invalid(P, "units must be an array")),
    }
    if name.trim().is_empty() && units.is_empty() {
        return Ok(None);
    }
    Ok(Some(Org { name, units }))
}

fn parse_title(value: &Value) -> SetResult<Option<String>> {
    const P: &str = "titles";
    let Some(entry) = first_entry(value, P)? else {
        return Ok(None);
    };
    check_type(entry, "Title", P)?;
    only_keys(entry, &["name", "kind", "organizationId"], P)?;
    if entry
        .get("kind")
        .is_some_and(|k| !k.is_null() && k != "title")
    {
        return Err(invalid(P, "only titles of kind title are written"));
    }
    let name = string_of(entry.get("name").unwrap_or(&Value::Null), P)?;
    text_ok(&name, P, 255)?;
    Ok(Some(name).filter(|n| !n.trim().is_empty()))
}

fn parse_emails(value: &Value) -> SetResult<Vec<Email>> {
    const P: &str = "emails";
    let mut out = Vec::new();
    for entry in entries(value, P, MAX_EMAILS)? {
        check_type(entry, "EmailAddress", P)?;
        only_keys(entry, &["address", "contexts", "pref", "label"], P)?;
        let address = string_of(entry.get("address").unwrap_or(&Value::Null), P)?;
        let address = address.trim().to_owned();
        if address.is_empty() || address.chars().any(char::is_control) || address.len() > 254 {
            return Err(invalid(P, "an email needs an address"));
        }
        out.push(Email {
            address,
            contexts: contexts_of(entry, P)?,
            pref: pref_of(entry, P)?,
            label: label_of(entry, P)?,
            prop_id: None,
        });
    }
    Ok(out)
}

fn parse_features(entry: &Map<String, Value>) -> SetResult<Features> {
    const P: &str = "phones";
    let mut f = Features::default();
    match entry.get("features") {
        None | Some(Value::Null) => {}
        Some(Value::Object(map)) => {
            for (key, on) in map {
                if on != &Value::Bool(true) {
                    return Err(invalid(P, "feature values must be true"));
                }
                match key.as_str() {
                    "mobile" => f.mobile = true,
                    "voice" => f.voice = true,
                    "fax" => f.fax = true,
                    "pager" => f.pager = true,
                    "text" => f.text = true,
                    "video" => f.video = true,
                    "textphone" => f.textphone = true,
                    other => return Err(invalid(P, format!("unknown phone feature {other}"))),
                }
            }
        }
        Some(_) => return Err(invalid(P, "features must be an object")),
    }
    Ok(f)
}

fn parse_phones(value: &Value) -> SetResult<Vec<Phone>> {
    const P: &str = "phones";
    let mut out = Vec::new();
    for entry in entries(value, P, MAX_PHONES)? {
        check_type(entry, "Phone", P)?;
        only_keys(
            entry,
            &["number", "features", "contexts", "pref", "label"],
            P,
        )?;
        let number = string_of(entry.get("number").unwrap_or(&Value::Null), P)?;
        text_ok(&number, P, 100)?;
        if number.trim().is_empty() {
            return Err(invalid(P, "a phone needs a number"));
        }
        out.push(Phone {
            number: number.trim().to_owned(),
            features: parse_features(entry)?,
            contexts: contexts_of(entry, P)?,
            pref: pref_of(entry, P)?,
            label: label_of(entry, P)?,
            prop_id: None,
        });
    }
    Ok(out)
}

fn parse_addresses(value: &Value) -> SetResult<Vec<Address>> {
    const P: &str = "addresses";
    let mut out = Vec::new();
    for entry in entries(value, P, MAX_ADDRESSES)? {
        check_type(entry, "Address", P)?;
        only_keys(
            entry,
            &[
                "components",
                "countryCode",
                "contexts",
                "pref",
                "label",
                "isOrdered",
                "defaultSeparator",
                "full",
            ],
            P,
        )?;
        let mut address = Address {
            contexts: contexts_of(entry, P)?,
            pref: pref_of(entry, P)?,
            label: label_of(entry, P)?,
            ..Address::default()
        };
        match entry.get("components") {
            None | Some(Value::Null) => {}
            Some(Value::Array(list)) => {
                for item in list {
                    let c = object(item, P)?;
                    check_type(c, "AddressComponent", P)?;
                    only_keys(c, &["kind", "value", "phonetic"], P)?;
                    let kind = c.get("kind").and_then(Value::as_str).unwrap_or("");
                    let value = string_of(c.get("value").unwrap_or(&Value::Null), P)?;
                    text_ok(&value, P, 255)?;
                    let field = match kind {
                        "postOfficeBox" => &mut address.po_box,
                        "apartment" => &mut address.extended,
                        "name" => &mut address.street,
                        "locality" => &mut address.locality,
                        "region" => &mut address.region,
                        "postcode" => &mut address.postcode,
                        "country" => &mut address.country,
                        "separator" => continue,
                        other => {
                            return Err(invalid(
                                P,
                                format!("unsupported address component {other}"),
                            ));
                        }
                    };
                    if !field.is_empty() {
                        field.push(' ');
                    }
                    field.push_str(value.trim());
                }
            }
            Some(_) => return Err(invalid(P, "components must be an array")),
        }
        if let Some(cc) = entry.get("countryCode").filter(|v| !v.is_null()) {
            let cc = string_of(cc, P)?;
            if cc.len() != 2 || !cc.bytes().all(|b| b.is_ascii_alphabetic()) {
                return Err(invalid(P, "countryCode is two letters"));
            }
            address.country_code = Some(cc.to_ascii_lowercase());
        }
        out.push(address);
    }
    Ok(out)
}

fn parse_birthday(value: &Value) -> SetResult<Option<PartialDate>> {
    const P: &str = "anniversaries";
    let map = match value {
        Value::Null => return Ok(None),
        value => object(value, P)?,
    };
    let mut found = None;
    for entry in map.values() {
        let entry = object(entry, P)?;
        check_type(entry, "Anniversary", P)?;
        only_keys(entry, &["kind", "date"], P)?;
        if entry.get("kind").and_then(Value::as_str) != Some("birth") {
            return Err(invalid(P, "only the birthday is written"));
        }
        if found.is_some() {
            return Err(invalid(P, "one birthday only"));
        }
        let date = object(entry.get("date").unwrap_or(&Value::Null), P)?;
        check_type(date, "PartialDate", P)?;
        only_keys(date, &["year", "month", "day", "calendarScale"], P)?;
        let part = |key: &str, range: std::ops::RangeInclusive<u64>| -> SetResult<Option<u64>> {
            match date.get(key) {
                None | Some(Value::Null) => Ok(None),
                Some(v) => v
                    .as_u64()
                    .filter(|n| range.contains(n))
                    .map(Some)
                    .ok_or_else(|| invalid(P, format!("invalid {key}"))),
            }
        };
        let year = part("year", 1..=9999)?.map(|y| y as u16);
        let month = part("month", 1..=12)?.map(|m| m as u8);
        let day = part("day", 1..=31)?.map(|d| d as u8);
        if month.is_none() || (year.is_none() && day.is_none()) {
            return Err(invalid(P, "a birthday needs a month and a day or a year"));
        }
        found = Some(PartialDate { year, month, day });
    }
    Ok(found)
}

fn parse_note(value: &Value) -> SetResult<Option<String>> {
    const P: &str = "notes";
    let Some(entry) = first_entry(value, P)? else {
        return Ok(None);
    };
    check_type(entry, "Note", P)?;
    only_keys(entry, &["note", "created", "author"], P)?;
    let note = string_of(entry.get("note").unwrap_or(&Value::Null), P)?;
    if note.chars().count() > MAX_NOTE {
        return Err(invalid(P, "the note is too long"));
    }
    Ok(Some(note).filter(|n| !n.is_empty()))
}

fn parse_links(value: &Value) -> SetResult<Vec<String>> {
    const P: &str = "links";
    let mut out = Vec::new();
    for entry in entries(value, P, MAX_LINKS)? {
        check_type(entry, "Link", P)?;
        only_keys(
            entry,
            &["uri", "contexts", "pref", "label", "kind", "mediaType"],
            P,
        )?;
        let uri = string_of(entry.get("uri").unwrap_or(&Value::Null), P)?;
        let lower = uri.to_ascii_lowercase();
        let http = lower.starts_with("http://") || lower.starts_with("https://");
        if !http || uri.len() > 2048 || uri.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(invalid(P, "links are http(s) URLs"));
        }
        out.push(uri);
    }
    Ok(out)
}

fn parse_flags(value: &Value, property: &str) -> SetResult<Vec<String>> {
    match value {
        Value::Null => Ok(Vec::new()),
        Value::Object(map) => {
            let mut out = Vec::new();
            for (key, on) in map {
                if on != &Value::Bool(true) {
                    return Err(invalid(property, format!("{property} values must be true")));
                }
                text_ok(key, property, 1024)?;
                if key.trim().is_empty() {
                    return Err(invalid(property, format!("empty {property} entry")));
                }
                out.push(key.clone());
            }
            Ok(out)
        }
        _ => Err(invalid(property, format!("{property} must be an object"))),
    }
}

fn parse_photo(value: &Value) -> SetResult<PhotoChange> {
    const P: &str = "media";
    let map = match value {
        Value::Null => return Ok(PhotoChange::Remove),
        value => object(value, P)?,
    };
    if map.is_empty() {
        return Ok(PhotoChange::Remove);
    }
    if map.len() > 1 {
        return Err(invalid(P, "one photo only"));
    }
    let entry = object(map.values().next().unwrap_or(&Value::Null), P)?;
    check_type(entry, "Media", P)?;
    only_keys(
        entry,
        &[
            "kind",
            "blobId",
            "mediaType",
            "uri",
            "label",
            "contexts",
            "pref",
        ],
        P,
    )?;
    if entry.get("kind").and_then(Value::as_str) != Some("photo") {
        return Err(invalid(P, "only a photo can be written"));
    }
    if entry.get("uri").is_some_and(|u| !u.is_null()) {
        return Err(invalid(P, "photos are uploaded, not given by URI"));
    }
    let blob = string_of(entry.get("blobId").unwrap_or(&Value::Null), P)?;
    Ok(if blob.starts_with('U') {
        PhotoChange::Upload(blob)
    } else {
        PhotoChange::Keep(blob)
    })
}

/// Reads a create (`creating`) or an update patch into [`Changes`]. `Err`
/// is the SetError.
pub(crate) fn parse_changes(object: &Value, creating: bool) -> SetResult<Changes> {
    let Value::Object(object) = object else {
        return Err(set_error("invalidArguments", "expected an object", &[]));
    };
    let mut c = Changes::default();
    for (key, value) in object {
        let (top, rest) = match key.split_once('/') {
            Some((top, rest)) => (top, Some(rest)),
            None => (key.as_str(), None),
        };
        if let Some(member) = rest {
            if creating {
                return Err(set_error(
                    "invalidPatch",
                    format!("{key}: a create is not a patch"),
                    &[],
                ));
            }
            let member = member.replace("~1", "/").replace("~0", "~");
            let present = match value {
                Value::Bool(true) => true,
                Value::Null => false,
                _ => {
                    return Err(set_error(
                        "invalidPatch",
                        format!("{key} must be true or null"),
                        &[],
                    ));
                }
            };
            let slot = match top {
                "addressBookIds" => &mut c.books,
                "members" => &mut c.members,
                "keywords" => &mut c.keywords,
                _ => {
                    return Err(set_error(
                        "invalidPatch",
                        format!(
                            "{key}: only addressBookIds, members and keywords take deeper paths"
                        ),
                        &[],
                    ));
                }
            };
            if SetChange::add(slot, member, present).is_err() {
                return Err(set_error(
                    "invalidPatch",
                    format!("{top} is both replaced and patched"),
                    &[],
                ));
            }
            continue;
        }
        let replace = |slot: &mut Option<SetChange>, list: Vec<String>| -> SetResult<()> {
            if slot.is_some() {
                return Err(set_error(
                    "invalidPatch",
                    format!("{top} is both replaced and patched"),
                    &[],
                ));
            }
            *slot = Some(SetChange::Replace(list));
            Ok(())
        };
        match top {
            "@type" if value == "Card" => {}
            "version" if creating && value == "1.0" => {}
            "addressBookIds" => replace(&mut c.books, parse_flags(value, top)?)?,
            "uid" if creating => {
                let uid = string_of(value, top)?;
                if !rp_vcard::valid_uid(&uid) {
                    return Err(invalid(
                        top,
                        "uid is 1 to 512 octets without control characters",
                    ));
                }
                c.uid = Some(uid);
            }
            "kind" if creating => {
                c.kind = Some(match value.as_str() {
                    Some("individual") => Kind::Individual,
                    Some("group") => Kind::Group,
                    _ => return Err(invalid(top, "kind is individual or group")),
                })
            }
            "name" => c.name = Some(parse_name(value)?),
            "nicknames" => c.nickname = Some(parse_nickname(value)?),
            "organizations" => c.organization = Some(parse_organization(value)?),
            "titles" => c.title = Some(parse_title(value)?),
            "emails" => c.emails = Some(parse_emails(value)?),
            "phones" => c.phones = Some(parse_phones(value)?),
            "addresses" => c.addresses = Some(parse_addresses(value)?),
            "anniversaries" => c.birthday = Some(parse_birthday(value)?),
            "notes" => c.note = Some(parse_note(value)?),
            "links" => c.links = Some(parse_links(value)?),
            "keywords" => replace(&mut c.keywords, parse_flags(value, top)?)?,
            "members" => replace(&mut c.members, parse_flags(value, top)?)?,
            "media" => c.photo = Some(parse_photo(value)?),
            "id" | "uid" | "kind" | "created" | "updated" | "rustpost:hasKey" | "version"
            | "@type" => {
                return Err(invalid(
                    top,
                    format!("{top} is set by the server or immutable"),
                ));
            }
            other => return Err(invalid(other, format!("{other} is not supported"))),
        }
    }
    Ok(c)
}

/// Applies everything in `changes` but the address book to `card`. The
/// photo is given resolved: `Some(None)` removes it, `Some(Some(_))` sets
/// it, `None` leaves it.
pub(crate) fn apply(card: &mut Card, changes: &Changes, photo: Option<Option<Binary>>) {
    if let Some(name) = &changes.name {
        card.set_name(&name.clone().unwrap_or_default());
    }
    if let Some(n) = &changes.nickname {
        card.set_nickname(n.as_deref());
    }
    if let Some(o) = &changes.organization {
        card.set_organization(o.as_ref());
    }
    if let Some(t) = &changes.title {
        card.set_title(t.as_deref());
    }
    if let Some(e) = &changes.emails {
        card.set_emails(e);
    }
    if let Some(p) = &changes.phones {
        card.set_phones(p);
    }
    if let Some(a) = &changes.addresses {
        card.set_addresses(a);
    }
    if let Some(b) = changes.birthday {
        card.set_birthday(b);
    }
    if let Some(n) = &changes.note {
        card.set_note(n.as_deref());
    }
    if let Some(l) = &changes.links {
        card.set_urls(l);
    }
    if let Some(k) = &changes.keywords {
        let next = k.apply(&card.categories());
        card.set_categories(&next);
    }
    if let Some(m) = &changes.members {
        let next = m.apply(&card.members());
        card.set_members(&next);
    }
    if let Some(photo) = photo {
        card.set_photo(photo);
    }
}

/// A new card for a create (section 2.2): vCard 3.0 with our `PRODID`, the
/// UID, the kind, the fields, and an `FN` and `N` as 3.0 requires.
pub(crate) fn new_card(
    uid: &str,
    changes: &Changes,
    photo: Option<Option<Binary>>,
    now: i64,
) -> Card {
    let mut card = Card::new(Version::V3);
    card.set_uid(uid);
    if let Some(kind) = &changes.kind {
        card.set_kind(kind);
    }
    apply(&mut card, changes, photo);
    if card.prop("FN").is_none() {
        let full = full_name(&card, &card.name());
        let at = card
            .lines
            .iter()
            .position(|l| l.is("UID"))
            .map_or(0, |i| i + 1);
        card.lines.insert(at, Line::text_value("FN", &full));
    }
    if card.prop("N").is_none() {
        let at = card
            .lines
            .iter()
            .position(|l| l.is("FN"))
            .map_or(0, |i| i + 1);
        card.lines.insert(at, Line::new("N", ";;;;"));
    }
    card.touch(now);
    card
}

#[cfg(test)]
#[path = "jscontact_tests.rs"]
mod tests;
