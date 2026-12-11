//! `Note/get` and `Note/query` (docs/virtual-folders.md 7): what the
//! message of an assistant's note does not say, for the webmail's tabs,
//! chips, sources and cards. A note's id is its email's id, so the ids of
//! an `Email/query` can be passed to `Note/get` as they are; an email that
//! is not a note is in `notFound`. Notes are written only over MCP and
//! removed as emails are, so there is no `Note/set`.

use crate::ids;
use crate::request::{
    Args, Ctx, MethodError, MethodResult, into_map, opt_ids, opt_uint, properties, select,
};
use rp_mail::note::{NOTE_KINDS, NoteQuery, NoteRecord};
use serde_json::{Map, Value, json};

const NOTE_PROPERTIES: &[&str] = &[
    "id",
    "kind",
    "key",
    "clientId",
    "clientName",
    "createdAt",
    "about",
    "sources",
    "inNotesFolder",
];

/// Largest page of `Note/query`.
const MAX_QUERY_LIMIT: u64 = 256;

fn note_object(note: &NoteRecord) -> Map<String, Value> {
    let emails = |list: &[i64]| list.iter().map(|id| ids::email(*id)).collect::<Vec<_>>();
    into_map(json!({
        "id": ids::email(note.email_id),
        "kind": note.kind,
        "key": note.key,
        "clientId": note.client_id,
        "clientName": note.client_name,
        "createdAt": rp_mime::timestamp_rfc3339(note.created_at),
        "about": emails(&note.about),
        "sources": emails(&note.sources),
        "inNotesFolder": note.in_folder,
    }))
}

pub(crate) async fn get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let wanted = properties(args, "properties", NOTE_PROPERTIES)?;
    let Some(requested) = opt_ids(args, "ids")? else {
        return Err(MethodError::invalid(
            "ids is required: Note/query lists notes",
        ));
    };
    crate::check_get_limit(Some(&requested))?;
    let state = crate::mailbox::email_state(ctx).await?;
    let wanted_ids: Vec<i64> = requested
        .iter()
        .filter_map(|id| ctx.resolve_id(id).and_then(|id| ids::parse_email(&id)))
        .collect();
    let (notes, _) = ctx
        .mail
        .notes(
            ctx.account.id,
            NoteQuery {
                ids: Some(wanted_ids),
                ..NoteQuery::default()
            },
        )
        .await?;
    let mut list = Vec::new();
    let mut not_found = Vec::new();
    for id in requested {
        let found = ctx
            .resolve_id(&id)
            .and_then(|id| ids::parse_email(&id))
            .and_then(|email| notes.iter().find(|note| note.email_id == email));
        match found {
            Some(note) => list.push(select(note_object(note), wanted.as_deref())),
            None => not_found.push(json!(id)),
        }
    }
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "state": state,
        "list": list,
        "notFound": not_found,
    }))
}

pub(crate) async fn query(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    if args.get("sort").is_some_and(|sort| !sort.is_null()) {
        return Err(MethodError::new(
            "unsupportedSort",
            "notes are ordered newest first",
        ));
    }
    let unsupported = |why: String| MethodError::new("unsupportedFilter", why);
    let mut query = NoteQuery::default();
    match args.get("filter") {
        None | Some(Value::Null) => {}
        Some(Value::Object(filter)) => {
            for (name, value) in filter {
                match (name.as_str(), value) {
                    ("kind", Value::String(kind)) => {
                        if !NOTE_KINDS.iter().any(|(known, _)| known == kind) {
                            return Err(unsupported(format!(
                                "kind is one of {}",
                                NOTE_KINDS.map(|(known, _)| known).join(", ")
                            )));
                        }
                        query.kind = Some(kind.clone());
                    }
                    ("about", Value::String(id)) => {
                        let email = ctx.resolve_id(id).and_then(|id| ids::parse_email(&id));
                        // An id that is no email matches nothing.
                        query.about = Some(email.unwrap_or(-1));
                    }
                    ("clientId", Value::String(client)) => query.client_id = Some(client.clone()),
                    ("inNotesFolder", Value::Bool(inside)) => query.in_folder = Some(*inside),
                    _ => return Err(unsupported(format!("cannot filter notes by {name}"))),
                }
            }
        }
        Some(_) => return Err(MethodError::invalid("filter must be an object")),
    }
    let position = match args.get("position") {
        None | Some(Value::Null) => 0,
        Some(value) => value
            .as_u64()
            .ok_or_else(|| MethodError::invalid("position must be 0 or more"))?,
    };
    query.position = position;
    let limit = opt_uint(args, "limit")?
        .unwrap_or(MAX_QUERY_LIMIT)
        .min(MAX_QUERY_LIMIT);
    query.limit = Some(limit);
    let state = crate::mailbox::email_state(ctx).await?;
    let (notes, total) = ctx.mail.notes(ctx.account.id, query).await?;
    let found: Vec<String> = notes.iter().map(|note| ids::email(note.email_id)).collect();
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "queryState": state,
        "canCalculateChanges": false,
        "position": position,
        "ids": found,
        "total": total,
        "limit": limit,
    }))
}
