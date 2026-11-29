//! The shared `dir-<org>` directory account (docs/contacts.md section 5.6):
//! its cards are generated from directory entries, and its queries go to
//! `Directory::search` or the sorted window.

use crate::ids;
use crate::jscontact::{self, Facts};
use crate::request::{Ctx, MethodError};
use crate::rp_contacts::{Entry, Field, Filter, SortBy, View};
use rp_core::OrgId;
use rp_vcard::Version;
use serde_json::{Map, Value, json};

pub(crate) fn view(ctx: &Ctx<'_>, org: OrgId) -> View {
    View::Authenticated {
        org,
        viewer: ctx.account.id,
    }
}

/// A directory card as JSContact: the generated vCard's projection,
/// without what directory cards never have (section 5.6).
pub(crate) async fn card_json(
    ctx: &Ctx<'_>,
    org: OrgId,
    entry: &Entry,
) -> Result<Map<String, Value>, MethodError> {
    let directory = ctx.contacts().directory();
    let keys = directory.keys(org, entry.id).await?;
    let card = directory.card(entry, &keys, Version::V3);
    let facts = Facts {
        id: ids::directory_card(entry.id),
        book: ids::DIRECTORY_BOOK.to_owned(),
        uid: &entry.uid,
        created: None,
        updated: entry.updated_at,
        photo_blob: None,
    };
    let mut object = jscontact::to_json(&card, &facts);
    object.insert("kind".into(), json!("individual"));
    for absent in ["media", "notes", "addresses", "members"] {
        object.insert(absent.into(), Value::Null);
    }
    object.insert(
        "rustpost:hasKey".into(),
        json!(entry.has_keys || !keys.is_empty()),
    );
    Ok(object)
}

/// What a directory filter asks for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Plan {
    Everything,
    Nothing,
    Search(Filter),
}

impl Plan {
    pub(crate) fn and(parts: Vec<Plan>) -> Plan {
        let mut filters = Vec::new();
        for part in parts {
            match part {
                Plan::Nothing => return Plan::Nothing,
                Plan::Everything => {}
                Plan::Search(f) => filters.push(f),
            }
        }
        match filters.len() {
            0 => Plan::Everything,
            1 => Plan::Search(filters.remove(0)),
            _ => Plan::Search(Filter::And(filters)),
        }
    }

    pub(crate) fn or(parts: Vec<Plan>) -> Plan {
        let mut filters = Vec::new();
        for part in parts {
            match part {
                Plan::Everything => return Plan::Everything,
                Plan::Nothing => {}
                Plan::Search(f) => filters.push(f),
            }
        }
        match filters.len() {
            0 => Plan::Nothing,
            1 => Plan::Search(filters.remove(0)),
            _ => Plan::Search(Filter::Or(filters)),
        }
    }

    pub(crate) fn not(part: Plan) -> Plan {
        match part {
            Plan::Everything => Plan::Nothing,
            Plan::Nothing => Plan::Everything,
            Plan::Search(f) => Plan::Search(Filter::Not(Box::new(f))),
        }
    }
}

/// Every word of `text` a prefix of one of `fields`.
fn words_in(text: &str, fields: &[Field]) -> Plan {
    let words = rp_vcard::tokens(&[text]);
    if words.is_empty() {
        return Plan::Nothing;
    }
    Plan::and(
        words
            .into_iter()
            .map(|w| {
                Plan::or(
                    fields
                        .iter()
                        .map(|f| Plan::Search(Filter::Prefix(f.clone(), w.clone())))
                        .collect(),
                )
            })
            .collect(),
    )
}

/// One condition of section 5.4 in the directory account.
pub(crate) fn condition(key: &str, value: &str) -> Result<Plan, MethodError> {
    Ok(match key {
        "inAddressBook" if value == ids::DIRECTORY_BOOK => Plan::Everything,
        "inAddressBook" => Plan::Nothing,
        "uid" => Plan::Search(Filter::Equals(Field::Uid, value.to_owned())),
        "kind" if value == "individual" => Plan::Everything,
        "kind" => Plan::Nothing,
        "text" => Plan::Search(Filter::Text(value.to_owned())),
        "name" => words_in(value, &[Field::Name, Field::GivenName, Field::Surname]),
        "email" if value.contains('@') => Plan::Search(Filter::Equals(
            Field::Email,
            rp_core::normalize_address(value),
        )),
        "email" => Plan::Search(Filter::Prefix(Field::Email, value.to_lowercase())),
        "phone" => {
            let digits: String = value.chars().filter(char::is_ascii_digit).collect();
            if digits.is_empty() {
                Plan::Nothing
            } else {
                Plan::Search(Filter::Prefix(Field::Phone, digits))
            }
        }
        other => {
            return Err(MethodError::new(
                "unsupportedFilter",
                format!("{other} is not a filter of the directory"),
            ));
        }
    })
}

/// The ids of one query window in the directory, and the total.
pub(crate) async fn query(
    ctx: &Ctx<'_>,
    org: OrgId,
    plan: Plan,
    sort: SortBy,
    ascending: bool,
    position: u64,
    limit: usize,
) -> Result<(Vec<String>, u64), MethodError> {
    let directory = ctx.contacts().directory();
    let view = view(ctx, org);
    let entries: Vec<Entry> = match plan {
        Plan::Nothing => return Ok((Vec::new(), 0)),
        Plan::Everything if ascending => {
            let (window, total) = directory.window(&view, sort, position, limit).await?;
            return Ok((
                window.iter().map(|e| ids::directory_card(e.id)).collect(),
                total,
            ));
        }
        Plan::Everything => {
            let (_, total) = directory.window(&view, sort, 0, 0).await?;
            directory.window(&view, sort, 0, total as usize).await?.0
        }
        Plan::Search(filter) => {
            let query = crate::rp_contacts::Query {
                filter,
                sort,
                after: None,
            };
            directory
                .search(&view, &query, crate::contact_card::MAX_DIRECTORY_RESULTS)
                .await?
                .entries
        }
    };
    let mut entries = entries;
    if !ascending {
        entries.reverse();
    }
    let total = entries.len() as u64;
    Ok((
        entries
            .iter()
            .skip(position as usize)
            .take(limit)
            .map(|e| ids::directory_card(e.id))
            .collect(),
        total,
    ))
}
