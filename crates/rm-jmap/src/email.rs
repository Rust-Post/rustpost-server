//! `Email/get`, `Email/query` and `Email/set`.

use crate::body::{BODY_PROPERTIES, Part, Structure, part_object};
use crate::ids;
use crate::mailbox::email_state;
use crate::request::{
    Args, Ctx, MethodError, MethodResult, opt_bool, opt_ids, opt_int, opt_uint, properties,
};
use rm_core::{EmailId, flags};
use rm_mail::{EmailRecord, FlagChange, FlagOp, MessageMeta, header_block};
use rm_mime::Addr;
use serde_json::{Map, Value, json};

const EMAIL_PROPERTIES: &[&str] = &[
    "id",
    "blobId",
    "threadId",
    "mailboxIds",
    "keywords",
    "size",
    "receivedAt",
    "messageId",
    "inReplyTo",
    "references",
    "sender",
    "from",
    "to",
    "cc",
    "bcc",
    "replyTo",
    "subject",
    "sentAt",
    "hasAttachment",
    "preview",
    "bodyValues",
    "textBody",
    "htmlBody",
    "attachments",
];

/// Properties answered from the email row alone.
const ROW_PROPERTIES: &[&str] = &[
    "id",
    "blobId",
    "threadId",
    "mailboxIds",
    "keywords",
    "size",
    "receivedAt",
];

/// Properties that need the message bytes, not just the cached metadata.
const RAW_PROPERTIES: &[&str] = &[
    "references",
    "preview",
    "bodyValues",
    "textBody",
    "htmlBody",
    "attachments",
];

const KEYWORDS: [(&str, i64); 4] = [
    ("$seen", flags::SEEN),
    ("$answered", flags::ANSWERED),
    ("$flagged", flags::FLAGGED),
    ("$draft", flags::DRAFT),
];
const KEYWORD_FLAGS: i64 = flags::SEEN | flags::ANSWERED | flags::FLAGGED | flags::DRAFT;

/// Default and maximum page size of `Email/query`.
pub const MAX_QUERY_LIMIT: u64 = 256;
const PREVIEW_CHARS: usize = 256;
/// The preview needs only the start of an HTML body; converting all of a
/// huge one would be wasted work.
const PREVIEW_HTML_BYTES: usize = 256 * 1024;

fn keyword_flag(keyword: &str) -> Option<i64> {
    let keyword = keyword.to_ascii_lowercase();
    KEYWORDS
        .iter()
        .find(|(name, _)| *name == keyword)
        .map(|(_, flag)| *flag)
}

fn keywords(sys_flags: i64) -> Value {
    KEYWORDS
        .iter()
        .filter(|(_, flag)| sys_flags & flag != 0)
        .map(|(name, _)| ((*name).to_owned(), Value::Bool(true)))
        .collect::<Map<_, _>>()
        .into()
}

fn addresses(list: &[Addr]) -> Value {
    if list.is_empty() {
        return Value::Null;
    }
    list.iter()
        .filter(|a| a.name.is_some() || a.address.is_some())
        .map(|a| json!({ "name": a.name, "email": a.address.as_deref().unwrap_or_default() }))
        .collect::<Vec<_>>()
        .into()
}

fn id_list(ids: Vec<String>) -> Value {
    if ids.is_empty() {
        Value::Null
    } else {
        json!(ids)
    }
}

struct BodyOptions {
    text: bool,
    html: bool,
    all: bool,
    /// 0 means no limit.
    max_bytes: usize,
}

pub(crate) async fn get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let Some(ids) = opt_ids(args, "ids")? else {
        return Err(MethodError::invalid("ids is required for Email/get"));
    };
    crate::check_get_limit(Some(&ids))?;
    let wanted = properties(args, "properties", EMAIL_PROPERTIES)?
        .unwrap_or_else(|| EMAIL_PROPERTIES.iter().map(|p| (*p).to_owned()).collect());
    let body_wanted = properties(args, "bodyProperties", BODY_PROPERTIES)?
        .unwrap_or_else(|| BODY_PROPERTIES.iter().map(|p| (*p).to_owned()).collect());
    let options = BodyOptions {
        text: opt_bool(args, "fetchTextBodyValues")?,
        html: opt_bool(args, "fetchHTMLBodyValues")?,
        all: opt_bool(args, "fetchAllBodyValues")?,
        max_bytes: opt_uint(args, "maxBodyValueBytes")?
            .map_or(0, |n| usize::try_from(n).unwrap_or(usize::MAX)),
    };

    let state = email_state(ctx).await?;
    let mut list = Vec::new();
    let mut not_found = Vec::new();
    for id in ids {
        let record = match ids::parse_email(&id) {
            Some(n) => ctx.mail.email(ctx.account.id, n).await?,
            None => None,
        };
        match record {
            Some(record) => {
                list.push(email_object(ctx, &record, &wanted, &body_wanted, &options).await?)
            }
            None => not_found.push(id),
        }
    }
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "state": state,
        "list": list,
        "notFound": not_found,
    }))
}

async fn email_object(
    ctx: &Ctx<'_>,
    record: &EmailRecord,
    wanted: &[String],
    body_wanted: &[String],
    options: &BodyOptions,
) -> Result<Value, MethodError> {
    let needs = |set: &[&str]| wanted.iter().any(|p| set.contains(&p.as_str()));
    let meta = if wanted.iter().any(|p| !ROW_PROPERTIES.contains(&p.as_str())) {
        ctx.mail.email_meta(ctx.account.id, record.id).await?
    } else {
        MessageMeta::default()
    };
    let raw = if needs(RAW_PROPERTIES) {
        ctx.mail.email_raw(ctx.account.org_id, record).await?
    } else {
        Vec::new()
    };
    let structure = Structure::of(&meta);
    let envelope = &meta.envelope;
    let parts = |list: &[Part<'_>]| -> Value {
        list.iter()
            .map(|part| part_object(record.id, part, &raw, body_wanted))
            .collect::<Vec<_>>()
            .into()
    };

    let mut object = Map::new();
    object.insert("id".into(), json!(ids::email(record.id)));
    for property in wanted {
        let value = match property.as_str() {
            "id" => continue,
            "blobId" => json!(ids::blob(record.id)),
            "threadId" => json!(ids::thread(record.id)),
            "mailboxIds" => record
                .mailboxes
                .iter()
                .map(|m| (ids::mailbox(m.mailbox_id), Value::Bool(true)))
                .collect::<Map<_, _>>()
                .into(),
            "keywords" => keywords(record.sys_flags),
            "size" => json!(record.size),
            "receivedAt" => json!(rm_mime::timestamp_rfc3339(record.internal_date)),
            "messageId" => id_list(
                envelope
                    .message_id
                    .as_deref()
                    .map(rm_mime::message_ids)
                    .unwrap_or_default(),
            ),
            "inReplyTo" => id_list(
                envelope
                    .in_reply_to
                    .as_deref()
                    .map(rm_mime::message_ids)
                    .unwrap_or_default(),
            ),
            "references" => id_list(rm_mime::references(&header_block(&raw, &meta))),
            "sender" => addresses(&envelope.sender),
            "from" => addresses(&envelope.from),
            "to" => addresses(&envelope.to),
            "cc" => addresses(&envelope.cc),
            "bcc" => addresses(&envelope.bcc),
            "replyTo" => addresses(&envelope.reply_to),
            "subject" => json!(envelope.subject),
            "sentAt" => json!(envelope.date.as_deref().and_then(rm_mime::date_rfc3339)),
            "hasAttachment" => json!(structure.has_attachment()),
            "preview" => json!(preview(&structure, &raw)),
            "textBody" => parts(&structure.text),
            "htmlBody" => parts(&structure.html),
            "attachments" => parts(&structure.attachments),
            "bodyValues" => body_values(&structure, &raw, options),
            _ => continue,
        };
        object.insert(property.clone(), value);
    }
    Ok(Value::Object(object))
}

fn is_html(part: &Part<'_>) -> bool {
    part.node.media_subtype == "html"
}

/// Plain text from the first text part: the plain body if there is one,
/// else the HTML body without its markup.
fn preview(structure: &Structure<'_>, raw: &[u8]) -> String {
    let Some(part) = structure
        .text
        .iter()
        .chain(&structure.html)
        .find(|part| part.is_text())
    else {
        return String::new();
    };
    let text = rm_mime::part_text(raw, part.node).text;
    if is_html(part) {
        let html = &text[..text.floor_char_boundary(PREVIEW_HTML_BYTES)];
        rm_mime::preview(&rm_mime::html_to_text(html), PREVIEW_CHARS)
    } else {
        rm_mime::preview(&text, PREVIEW_CHARS)
    }
}

fn body_values(structure: &Structure<'_>, raw: &[u8], options: &BodyOptions) -> Value {
    let mut chosen: Vec<&Part<'_>> = Vec::new();
    if options.text || options.all {
        chosen.extend(&structure.text);
    }
    if options.html || options.all {
        chosen.extend(&structure.html);
    }
    if options.all {
        chosen.extend(&structure.attachments);
    }
    let mut values = Map::new();
    for part in chosen.into_iter().filter(|part| part.is_text()) {
        let key = ids::part_id(&part.path);
        if values.contains_key(&key) {
            continue;
        }
        let decoded = rm_mime::part_text(raw, part.node);
        let mut value = decoded.text;
        // Cut at a character boundary, so the value stays valid UTF-8.
        let truncated = options.max_bytes > 0 && value.len() > options.max_bytes;
        if truncated {
            value.truncate(value.floor_char_boundary(options.max_bytes));
        }
        values.insert(
            key,
            json!({
                "value": value,
                "isEncodingProblem": decoded.problem,
                "isTruncated": truncated,
            }),
        );
    }
    Value::Object(values)
}

fn unsupported_filter(description: impl Into<String>) -> MethodError {
    MethodError::new("unsupportedFilter", description)
}

struct Filter {
    mailbox: String,
    text: Option<String>,
}

fn parse_filter(args: &Args) -> Result<Filter, MethodError> {
    let Some(Value::Object(filter)) = args.get("filter") else {
        return Err(unsupported_filter("filter with inMailbox is required"));
    };
    if let Some(key) = filter
        .keys()
        .find(|k| !["inMailbox", "text"].contains(&k.as_str()))
    {
        return Err(unsupported_filter(format!("{key} is not supported")));
    }
    let mailbox = match filter.get("inMailbox") {
        Some(Value::String(id)) => id.clone(),
        Some(_) => return Err(MethodError::invalid("inMailbox must be an id")),
        None => return Err(unsupported_filter("inMailbox is required")),
    };
    let text = match filter.get("text") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => Some(text.to_lowercase()),
        Some(_) => return Err(MethodError::invalid("text must be a string")),
    };
    Ok(Filter { mailbox, text })
}

fn check_sort(args: &Args) -> Result<(), MethodError> {
    let sort = match args.get("sort") {
        None | Some(Value::Null) => return Ok(()),
        Some(Value::Array(sort)) => sort,
        Some(_) => return Err(MethodError::invalid("sort must be an array")),
    };
    let newest_first = |c: &Value| {
        c.get("property").and_then(Value::as_str) == Some("receivedAt")
            && c.get("isAscending").and_then(Value::as_bool) == Some(false)
            && c.as_object().is_some_and(|c| {
                c.keys()
                    .all(|k| ["property", "isAscending"].contains(&k.as_str()))
            })
    };
    match sort.as_slice() {
        [] => Ok(()),
        [only] if newest_first(only) => Ok(()),
        _ => Err(MethodError::new(
            "unsupportedSort",
            "only receivedAt, newest first, is supported",
        )),
    }
}

/// Case-insensitive match on the subject and on sender and recipient names
/// and addresses, all from the cached envelope.
fn matches_text(meta: &MessageMeta, needle: &str) -> bool {
    let envelope = &meta.envelope;
    let hit = |value: &Option<String>| {
        value
            .as_deref()
            .is_some_and(|v| v.to_lowercase().contains(needle))
    };
    hit(&envelope.subject)
        || [
            &envelope.from,
            &envelope.sender,
            &envelope.to,
            &envelope.cc,
            &envelope.bcc,
        ]
        .into_iter()
        .flatten()
        .any(|addr| hit(&addr.name) || hit(&addr.address))
}

pub(crate) async fn query(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let filter = parse_filter(args)?;
    check_sort(args)?;
    opt_bool(args, "collapseThreads")?;
    let position = opt_int(args, "position")?.unwrap_or(0);
    let anchor = match args.get("anchor") {
        None | Some(Value::Null) => None,
        Some(Value::String(anchor)) => Some(anchor.clone()),
        Some(_) => return Err(MethodError::invalid("anchor must be an id")),
    };
    let anchor_offset = opt_int(args, "anchorOffset")?.unwrap_or(0);
    let requested_limit = opt_uint(args, "limit")?;
    let limit = requested_limit.map_or(MAX_QUERY_LIMIT, |n| n.min(MAX_QUERY_LIMIT));
    let calculate_total = opt_bool(args, "calculateTotal")?;

    let state = email_state(ctx).await?;
    let mut rows = match ids::parse_mailbox(&filter.mailbox) {
        Some(mailbox) => ctx.mail.messages(ctx.account.id, mailbox).await?,
        None => Vec::new(),
    };
    rows.sort_by_key(|row| std::cmp::Reverse((row.internal_date, row.email_id)));
    let mut seen = std::collections::HashSet::new();
    let mut found: Vec<EmailId> = Vec::new();
    for row in rows {
        if !seen.insert(row.email_id) {
            continue;
        }
        if let Some(needle) = &filter.text {
            let meta = ctx.mail.email_meta(ctx.account.id, row.email_id).await?;
            if !matches_text(&meta, needle) {
                continue;
            }
        }
        found.push(row.email_id);
    }

    let total = found.len() as i64;
    let start = match anchor {
        Some(anchor) => {
            let index = ids::parse_email(&anchor)
                .and_then(|id| found.iter().position(|&e| e == id))
                .ok_or_else(|| {
                    MethodError::new("anchorNotFound", "anchor is not in the results")
                })?;
            (index as i64).saturating_add(anchor_offset).max(0)
        }
        None if position < 0 => total.saturating_add(position).max(0),
        None => position,
    };
    let from = start.min(total) as usize;
    let to = start.saturating_add(limit as i64).min(total) as usize;
    let page: Vec<String> = found[from..to].iter().map(|&id| ids::email(id)).collect();

    let mut response = json!({
        "accountId": ctx.account.id.to_string(),
        "queryState": state,
        "canCalculateChanges": false,
        "position": start,
        "ids": page,
    });
    if calculate_total {
        response["total"] = json!(total);
    }
    if requested_limit != Some(limit) {
        response["limit"] = json!(limit);
    }
    Ok(response)
}

fn set_error(kind: &str, description: &str, properties: Option<&str>) -> Value {
    let mut error = json!({ "type": kind, "description": description });
    if let Some(property) = properties {
        error["properties"] = json!([property]);
    }
    error
}

fn null_if_empty(map: Map<String, Value>) -> Value {
    if map.is_empty() {
        Value::Null
    } else {
        Value::Object(map)
    }
}

pub(crate) async fn set(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let old_state = email_state(ctx).await?;
    match args.get("ifInState") {
        None | Some(Value::Null) => {}
        Some(Value::String(state)) if *state == old_state => {}
        Some(Value::String(_)) => {
            return Err(MethodError::new(
                "stateMismatch",
                "ifInState does not match",
            ));
        }
        Some(_) => return Err(MethodError::invalid("ifInState must be a string")),
    }
    let object = |key: &str| match args.get(key) {
        None | Some(Value::Null) => Ok(Map::new()),
        Some(Value::Object(map)) => Ok(map.clone()),
        Some(_) => Err(MethodError::invalid(format!("{key} must be an object"))),
    };
    let create = object("create")?;
    let update = object("update")?;
    let destroy = opt_ids(args, "destroy")?.unwrap_or_default();
    if create.len() + update.len() + destroy.len() > crate::MAX_OBJECTS_IN_SET {
        return Err(MethodError::new(
            "requestTooLarge",
            format!(
                "at most {} objects per Email/set",
                crate::MAX_OBJECTS_IN_SET
            ),
        ));
    }

    let forbidden = || set_error("forbidden", "only keyword updates are supported", None);
    let (created, not_created) = crate::compose::create(ctx, create).await?;
    let not_destroyed: Map<_, _> = destroy.into_iter().map(|id| (id, forbidden())).collect();
    let mut updated = Map::new();
    let mut not_updated = Map::new();
    for (id, patch) in update {
        match update_one(ctx, &id, &patch).await? {
            Ok(()) => {
                updated.insert(id, Value::Null);
            }
            Err(error) => {
                not_updated.insert(id, error);
            }
        }
    }

    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "oldState": old_state,
        "newState": email_state(ctx).await?,
        "created": null_if_empty(created),
        "updated": null_if_empty(updated),
        "destroyed": null,
        "notCreated": null_if_empty(not_created),
        "notUpdated": null_if_empty(not_updated),
        "notDestroyed": null_if_empty(not_destroyed),
    }))
}

/// The outer error is a server failure; the inner one is the `SetError`
/// for this email alone.
async fn update_one(
    ctx: &Ctx<'_>,
    id: &str,
    patch: &Value,
) -> Result<Result<(), Value>, MethodError> {
    let Value::Object(patch) = patch else {
        return Ok(Err(set_error(
            "invalidPatch",
            "a patch must be an object",
            None,
        )));
    };
    let record = match ids::parse_email(id) {
        Some(n) => ctx.mail.email(ctx.account.id, n).await?,
        None => None,
    };
    let Some(record) = record else {
        return Ok(Err(set_error("notFound", "no such email", None)));
    };
    let desired = match apply_patch(record.sys_flags, patch) {
        Ok(desired) => desired,
        Err(error) => return Ok(Err(error)),
    };

    let add = desired & !record.sys_flags;
    let remove = record.sys_flags & !desired;
    // Flags live on the email, so the first mailbox already changes them
    // everywhere; the rest are no-ops kept so a per-mailbox store stays
    // correct too.
    for placement in &record.mailboxes {
        for (op, sys_flags) in [(FlagOp::Add, add), (FlagOp::Remove, remove)] {
            if sys_flags == 0 {
                continue;
            }
            let change = FlagChange {
                op,
                sys_flags,
                deleted: false,
            };
            ctx.mail
                .store_flags(
                    ctx.account.id,
                    placement.mailbox_id,
                    vec![placement.uid],
                    change,
                )
                .await?;
        }
    }
    Ok(Ok(()))
}

/// The system flags after applying a keywords patch: the whole `keywords`
/// object, or `keywords/<name>` set to `true` or `null`.
fn apply_patch(current: i64, patch: &Map<String, Value>) -> Result<i64, Value> {
    let whole = patch.contains_key("keywords");
    let mut desired = current;
    for (key, value) in patch {
        if key == "keywords" {
            let Value::Object(map) = value else {
                return Err(set_error(
                    "invalidProperties",
                    "keywords must be an object",
                    Some(key),
                ));
            };
            desired &= !KEYWORD_FLAGS;
            for (keyword, set) in map {
                let flag = keyword_flag(keyword).ok_or_else(|| {
                    set_error("invalidProperties", "unsupported keyword", Some(key))
                })?;
                if *set != Value::Bool(true) {
                    return Err(set_error(
                        "invalidProperties",
                        "keyword values must be true",
                        Some(key),
                    ));
                }
                desired |= flag;
            }
        } else if let Some(keyword) = key.strip_prefix("keywords/") {
            if whole {
                return Err(set_error(
                    "invalidPatch",
                    "keywords is patched and replaced at once",
                    Some(key),
                ));
            }
            let keyword = keyword.replace("~1", "/").replace("~0", "~");
            match (value, keyword_flag(&keyword)) {
                (Value::Bool(true), Some(flag)) => desired |= flag,
                (Value::Bool(true), None) => {
                    return Err(set_error(
                        "invalidProperties",
                        "unsupported keyword",
                        Some(key),
                    ));
                }
                (Value::Null, Some(flag)) => desired &= !flag,
                (Value::Null, None) => {}
                _ => {
                    return Err(set_error(
                        "invalidPatch",
                        "a keyword is set with true or removed with null",
                        Some(key),
                    ));
                }
            }
        } else {
            return Err(set_error(
                "forbidden",
                "only keywords can be changed",
                Some(key),
            ));
        }
    }
    Ok(desired)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn patch(value: Value) -> Map<String, Value> {
        crate::request::into_map(value)
    }

    #[test]
    fn keyword_patches() {
        let seen = json!({ "keywords/$seen": true, "keywords/$flagged": null });
        assert_eq!(apply_patch(flags::FLAGGED, &patch(seen)), Ok(flags::SEEN));
        let whole = json!({ "keywords": { "$Draft": true } });
        assert_eq!(apply_patch(flags::SEEN, &patch(whole)), Ok(flags::DRAFT));
        let unknown_removal = json!({ "keywords/$junk": null });
        assert_eq!(apply_patch(0, &patch(unknown_removal)), Ok(0));
    }

    #[test]
    fn bad_patches_are_set_errors() {
        let kind = |value: Value| apply_patch(0, &patch(value)).unwrap_err()["type"].clone();
        assert_eq!(kind(json!({ "mailboxIds": {} })), "forbidden");
        assert_eq!(kind(json!({ "keywords/$junk": true })), "invalidProperties");
        assert_eq!(kind(json!({ "keywords/$seen": false })), "invalidPatch");
        assert_eq!(
            kind(json!({ "keywords": {}, "keywords/$seen": true })),
            "invalidPatch"
        );
    }
}
