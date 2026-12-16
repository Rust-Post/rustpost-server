//! `Email/get`, `Email/query` and `Email/set`.

use crate::body::{BODY_PROPERTIES, Part, Structure, part_object};
use crate::ids;
use crate::mailbox::email_state;
use crate::request::{
    Args, Ctx, MethodError, MethodResult, opt_bool, opt_ids, opt_int, opt_uint, properties,
};
use rp_core::{EmailId, MailboxId};
use rp_mail::{EmailChange, EmailRecord, KeywordSet, MessageMeta, Refusal, header_block, keyword};
use rp_mime::{Addr, Protection};
use serde_json::{Map, Value, json};
use std::collections::{BTreeMap, BTreeSet};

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
    // Only with the crypto capability in `using` (docs/crypto.md 5.2).
    "security",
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

/// Default and maximum page size of `Email/query`.
pub const MAX_QUERY_LIMIT: u64 = 256;
const PREVIEW_CHARS: usize = 256;
/// The preview needs only the start of an HTML body; converting all of a
/// huge one would be wasted work.
const PREVIEW_HTML_BYTES: usize = 256 * 1024;

/// The system flags as their keywords, then the user keywords.
fn keywords(record: &EmailRecord) -> Value {
    keyword::system_keywords(record.sys_flags)
        .map(str::to_owned)
        .chain(record.keywords.iter().cloned())
        .map(|name| (name, Value::Bool(true)))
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

/// The one `header:` property of v1 (docs/sieve.md section 5.5): the
/// header name is case-insensitive, the form is not.
fn header_property(property: &str) -> Option<&'static str> {
    let rest = property.strip_prefix("header:")?;
    let name = rest.strip_suffix(":asText")?;
    name.eq_ignore_ascii_case("List-Id").then_some("List-Id")
}

/// `properties` of `Email/get`: the listed ones plus `header:List-Id:asText`.
fn email_properties(args: &Args, known: &[&str]) -> Result<Option<Vec<String>>, MethodError> {
    let Some(list) = opt_ids(args, "properties")? else {
        return Ok(None);
    };
    if let Some(unknown) = list
        .iter()
        .find(|p| !known.contains(&p.as_str()) && header_property(p).is_none())
    {
        return Err(MethodError::invalid(format!(
            "unknown or unsupported property {unknown}"
        )));
    }
    Ok(Some(list))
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
    // Without the crypto capability, `security` does not exist (RFC 8620
    // §3.3: properties of capabilities not in `using` are unknown).
    let known = if ctx.crypto_on() {
        EMAIL_PROPERTIES
    } else {
        &EMAIL_PROPERTIES[..EMAIL_PROPERTIES.len() - 1]
    };
    let wanted = email_properties(args, known)?
        .unwrap_or_else(|| known.iter().map(|p| (*p).to_owned()).collect());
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
    let meta = if wanted.iter().any(|p| !ROW_PROPERTIES.contains(&p.as_str())) {
        ctx.mail.email_meta(ctx.account.id, record.id).await?
    } else {
        MessageMeta::default()
    };
    // The preview of an encrypted message is empty, so it needs no bytes.
    let encrypted = meta.protection.is_encrypted();
    let needs_raw = wanted
        .iter()
        .any(|p| RAW_PROPERTIES.contains(&p.as_str()) && (p != "preview" || !encrypted));
    let wants_header = wanted.iter().any(|p| header_property(p).is_some());
    let raw = if needs_raw || wants_header {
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
            "keywords" => keywords(record),
            "size" => json!(record.size),
            "receivedAt" => json!(rp_mime::timestamp_rfc3339(record.internal_date)),
            "messageId" => id_list(
                envelope
                    .message_id
                    .as_deref()
                    .map(rp_mime::message_ids)
                    .unwrap_or_default(),
            ),
            "inReplyTo" => id_list(
                envelope
                    .in_reply_to
                    .as_deref()
                    .map(rp_mime::message_ids)
                    .unwrap_or_default(),
            ),
            "references" => id_list(rp_mime::references(&header_block(&raw, &meta))),
            "sender" => addresses(&envelope.sender),
            "from" => addresses(&envelope.from),
            "to" => addresses(&envelope.to),
            "cc" => addresses(&envelope.cc),
            "bcc" => addresses(&envelope.bcc),
            "replyTo" => addresses(&envelope.reply_to),
            "subject" => json!(envelope.subject),
            "sentAt" => json!(envelope.date.as_deref().and_then(rp_mime::date_rfc3339)),
            "hasAttachment" => json!(has_attachment(&meta, &structure)),
            "preview" => json!(preview(&meta, &structure, &raw)),
            "security" => json!(meta.protection.as_str()),
            "textBody" => parts(&structure.text),
            "htmlBody" => parts(&structure.html),
            "attachments" => parts(&structure.attachments),
            "bodyValues" => body_values(&structure, &raw, options),
            other => match header_property(other) {
                Some(name) => json!(rp_mime::header_as_text(&header_block(&raw, &meta), name)),
                None => continue,
            },
        };
        object.insert(property.clone(), value);
    }
    Ok(Value::Object(object))
}

fn is_html(part: &Part<'_>) -> bool {
    part.node.media_subtype == "html"
}

/// Whether the message has attachments a person would call so
/// (docs/crypto.md section 4.1). Encrypted and opaque-signed messages have
/// none that the server can see: their parts are the protocol's, and the
/// real ones show only after decryption or unwrapping. Signature parts of
/// signed messages are not attachments.
fn has_attachment(meta: &MessageMeta, structure: &Structure<'_>) -> bool {
    match meta.protection {
        Protection::None | Protection::PgpInlineSigned => structure.has_attachment(),
        Protection::PgpSigned | Protection::SmimeSigned => structure
            .attachments
            .iter()
            .filter(|part| !is_signature(part))
            .any(Part::is_real_attachment),
        Protection::PgpEncrypted
        | Protection::PgpInlineEncrypted
        | Protection::SmimeEncrypted
        | Protection::SmimeSignedOpaque => false,
    }
}

fn is_signature(part: &Part<'_>) -> bool {
    let media = part.media();
    [
        "application/pgp-signature",
        "application/pkcs7-signature",
        "application/x-pkcs7-signature",
    ]
    .iter()
    .any(|signature| media.eq_ignore_ascii_case(signature))
}

/// Plain text from the first text part: the plain body if there is one,
/// else the HTML body without its markup. Empty for encrypted messages,
/// whose text the server cannot read.
fn preview(meta: &MessageMeta, structure: &Structure<'_>, raw: &[u8]) -> String {
    if meta.protection.is_encrypted() {
        return String::new();
    }
    let Some(part) = structure
        .text
        .iter()
        .chain(&structure.html)
        .find(|part| part.is_text())
    else {
        return String::new();
    };
    let text = rp_mime::part_text(raw, part.node).text;
    if is_html(part) {
        let html = &text[..text.floor_char_boundary(PREVIEW_HTML_BYTES)];
        rp_mime::preview(&rp_mime::html_to_text(html), PREVIEW_CHARS)
    } else {
        rp_mime::preview(&text, PREVIEW_CHARS)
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
        let decoded = rp_mime::part_text(raw, part.node);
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

pub(crate) fn set_error(kind: &str, description: &str, properties: Option<&str>) -> Value {
    let mut error = json!({ "type": kind, "description": description });
    if let Some(property) = properties {
        error["properties"] = json!([property]);
    }
    error
}

pub(crate) fn null_if_empty(map: Map<String, Value>) -> Value {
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

    // RFC 8620 §5.3 order: create, then update, then destroy.
    let (created, not_created) = crate::compose::create(ctx, create).await?;

    let (mailboxes, roles): (BTreeSet<MailboxId>, Roles) = if update.is_empty() {
        (BTreeSet::new(), Roles::new())
    } else {
        let all = ctx.mail.mailboxes(ctx.account.id).await?;
        (
            all.iter().map(|m| m.id).collect(),
            all.iter().map(|m| (m.id, m.role.clone())).collect(),
        )
    };
    let mut updated = Map::new();
    let mut not_updated = Map::new();
    for (id, patch) in update {
        match update_one(ctx, &id, &patch, &mailboxes, &roles).await? {
            Ok(()) => {
                updated.insert(id, Value::Null);
            }
            Err(error) => {
                not_updated.insert(id, error);
            }
        }
    }

    let (destroyed, not_destroyed) = destroy_emails(ctx, destroy).await?;

    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "oldState": old_state,
        "newState": email_state(ctx).await?,
        "created": null_if_empty(created),
        "updated": null_if_empty(updated),
        "destroyed": if destroyed.is_empty() { Value::Null } else { json!(destroyed) },
        "notCreated": null_if_empty(not_created),
        "notUpdated": null_if_empty(not_updated),
        "notDestroyed": null_if_empty(not_destroyed),
    }))
}

async fn destroy_emails(
    ctx: &Ctx<'_>,
    ids: Vec<String>,
) -> Result<(Vec<String>, Map<String, Value>), MethodError> {
    let not_found = || set_error("notFound", "no such email", None);
    let mut not_destroyed = Map::new();
    let mut wanted = Vec::new();
    for id in ids {
        match ids::parse_email(&id) {
            Some(email) => wanted.push((id, email)),
            None => {
                not_destroyed.insert(id, not_found());
            }
        }
    }
    let gone = ctx
        .mail
        .destroy_emails(ctx.account.id, wanted.iter().map(|(_, e)| *e).collect())
        .await?;
    let mut destroyed = Vec::new();
    for (id, email) in wanted {
        if gone.contains(&email) {
            destroyed.push(id);
        } else {
            not_destroyed.insert(id, not_found());
        }
    }
    Ok((destroyed, not_destroyed))
}

/// The outer error is a server failure; the inner one is the `SetError`
/// for this email alone.
async fn update_one(
    ctx: &Ctx<'_>,
    id: &str,
    patch: &Value,
    mailboxes: &BTreeSet<MailboxId>,
    roles: &Roles,
) -> Result<Result<(), Value>, MethodError> {
    let not_found = || set_error("notFound", "no such email", None);
    let Value::Object(patch) = patch else {
        return Ok(Err(set_error(
            "invalidPatch",
            "a patch must be an object",
            None,
        )));
    };
    let Some(email) = ids::parse_email(id) else {
        return Ok(Err(not_found()));
    };
    let change = match parse_patch(patch, mailboxes) {
        Ok(change) => change,
        // An email that does not exist is notFound whatever its patch
        // says, as when the email was read before its patch was parsed.
        // Only a refused patch pays for the read.
        Err(error) => {
            return Ok(Err(match ctx.mail.email(ctx.account.id, email).await? {
                Some(_) => error,
                None => not_found(),
            }));
        }
    };
    // The store applies the patch to the email as it is under the
    // account's lock, and refuses there what only the current email can
    // tell: a patch that takes away its last mailbox, or one that leaves
    // it with too many keywords.
    // A move into or out of Junk teaches the classifiers
    // (docs/spam-engine.md 8): what the email's mailboxes were before is
    // read only when the patch could be one.
    // Queueing never fails the user's change (docs/spam-engine.md 8): a
    // read that fails here or after the update only loses the lesson.
    // (While no worker runs, `Mail::spam_feedback` queues nothing.)
    let learns = ctx.origin == crate::Origin::Client;
    let before = if learns && touches_junk(&change, roles) {
        ctx.mail
            .email(ctx.account.id, email)
            .await
            .unwrap_or_else(|error| {
                tracing::warn!(%error, "no spam feedback: the email could not be read");
                None
            })
    } else {
        None
    };
    match ctx.mail.update_email(ctx.account.id, email, change).await {
        Ok(_) => {
            if let Some(before) = before {
                spam_feedback(ctx, email, &before, roles).await;
            }
            Ok(Ok(()))
        }
        Err(error) => match error.refusal() {
            Some(Refusal::TooManyKeywords) => Ok(Err(too_many_keywords())),
            Some(Refusal::NoMailboxes) => Ok(Err(no_mailboxes())),
            Some(Refusal::NotesMailbox) => Ok(Err(crate::compose::notes_folder_refused())),
            Some(_) => Ok(Err(set_error(
                "invalidProperties",
                "no such mailbox",
                Some("mailboxIds"),
            ))),
            None if error.is_not_found() => Ok(Err(not_found())),
            None => Err(error.into()),
        },
    }
}

/// Every mailbox of the account and its role.
type Roles = BTreeMap<MailboxId, Option<String>>;

/// Whether a change could move an email into or out of Junk.
fn touches_junk(change: &EmailChange, roles: &Roles) -> bool {
    let junk = |id: &MailboxId| roles.get(id).is_some_and(|r| r.as_deref() == Some("junk"));
    let has_junk = roles.values().any(|r| r.as_deref() == Some("junk"));
    has_junk
        && (change.mailboxes.is_some()
            || change.add_mailboxes.iter().any(junk)
            || change.remove_mailboxes.iter().any(junk))
}

/// Queues what the change of an email's mailboxes teaches, if anything.
async fn spam_feedback(
    ctx: &Ctx<'_>,
    email: rp_core::EmailId,
    before: &EmailRecord,
    roles: &Roles,
) {
    let after = match ctx.mail.email(ctx.account.id, email).await {
        Ok(Some(after)) => after,
        Ok(None) => return,
        Err(error) => {
            tracing::warn!(%error, "no spam feedback: the email could not be read");
            return;
        }
    };
    let with_roles = |record: &EmailRecord| -> Vec<(MailboxId, Option<&str>)> {
        record
            .mailboxes
            .iter()
            .map(|m| {
                let role = roles.get(&m.mailbox_id).and_then(|r| r.as_deref());
                (m.mailbox_id, role)
            })
            .collect()
    };
    if let Some((label, from)) =
        rp_mail::spam_bayes::label_for_change(&with_roles(before), &with_roles(&after))
    {
        ctx.mail
            .spam_feedback(ctx.account.id, &[email], label, from.as_deref())
            .await;
    }
}

fn too_many_keywords() -> Value {
    set_error(
        "tooManyKeywords",
        &format!(
            "at most {} keywords besides $seen, $answered, $flagged and $draft",
            keyword::MAX_KEYWORDS
        ),
        Some("keywords"),
    )
}

fn no_mailboxes() -> Value {
    set_error(
        "invalidProperties",
        "an email must stay in at least one mailbox",
        Some("mailboxIds"),
    )
}

/// Undoes JSON pointer escaping in a patch path segment (RFC 6901).
fn unescape(token: &str) -> String {
    token.replace("~1", "/").replace("~0", "~")
}

/// The change a patch asks for: `keywords` and `mailboxIds` as whole
/// objects, or `keywords/<name>` and `mailboxIds/<id>` set to `true` or
/// `null`. Nothing else of an email can change.
///
/// The change does not depend on the email as read here: a whole object
/// is a replacement, and a path is a delta (an `add_*` or `remove_*` of
/// [`EmailChange`]) that the store applies under the account's lock. A
/// patch of `$seen` alone therefore cannot undo a `$flagged` that another
/// session set after this request began.
fn parse_patch(
    patch: &Map<String, Value>,
    mailboxes: &BTreeSet<MailboxId>,
) -> Result<EmailChange, Value> {
    let bad_keyword = |key: &str| set_error("invalidProperties", "not a valid keyword", Some(key));
    let no_mailbox = || set_error("invalidProperties", "no such mailbox", Some("mailboxIds"));
    let mut whole_keywords: Option<Keywords> = None;
    let (mut add_keywords, mut remove_keywords) = (Keywords::default(), Keywords::default());
    let mut whole_mailboxes: Option<BTreeSet<MailboxId>> = None;
    let (mut add_mailboxes, mut remove_mailboxes) = (BTreeSet::new(), BTreeSet::new());
    let replaces_keywords = patch.contains_key("keywords");
    let replaces_mailboxes = patch.contains_key("mailboxIds");

    for (key, value) in patch {
        if key == "keywords" {
            let Value::Object(map) = value else {
                return Err(set_error(
                    "invalidProperties",
                    "keywords must be an object",
                    Some(key),
                ));
            };
            let mut keywords = Keywords::default();
            for (name, on) in map {
                let name = keyword::normalize(name).ok_or_else(|| bad_keyword(key))?;
                if *on != Value::Bool(true) {
                    return Err(set_error(
                        "invalidProperties",
                        "keyword values must be true",
                        Some(key),
                    ));
                }
                keywords.set(&name, true);
            }
            if keywords.user.len() > keyword::MAX_KEYWORDS {
                return Err(too_many_keywords());
            }
            whole_keywords = Some(keywords);
        } else if let Some(name) = key.strip_prefix("keywords/") {
            if replaces_keywords {
                return Err(set_error(
                    "invalidPatch",
                    "keywords is patched and replaced at once",
                    Some(key),
                ));
            }
            let name = keyword::normalize(&unescape(name)).ok_or_else(|| bad_keyword(key))?;
            let on = match value {
                Value::Bool(true) => true,
                Value::Null => false,
                _ => {
                    return Err(set_error(
                        "invalidPatch",
                        "a keyword is set with true or removed with null",
                        Some(key),
                    ));
                }
            };
            // Two spellings of one keyword: the later one wins.
            add_keywords.set(&name, on);
            remove_keywords.set(&name, !on);
        } else if key == "mailboxIds" {
            let Value::Object(map) = value else {
                return Err(set_error(
                    "invalidProperties",
                    "mailboxIds must be an object",
                    Some(key),
                ));
            };
            let mut held = BTreeSet::new();
            for (id, on) in map {
                let mailbox = ids::parse_mailbox(id)
                    .filter(|m| mailboxes.contains(m))
                    .ok_or_else(no_mailbox)?;
                if *on != Value::Bool(true) {
                    return Err(set_error(
                        "invalidProperties",
                        "mailboxIds values must be true",
                        Some(key),
                    ));
                }
                held.insert(mailbox);
            }
            if held.is_empty() {
                return Err(no_mailboxes());
            }
            whole_mailboxes = Some(held);
        } else if let Some(id) = key.strip_prefix("mailboxIds/") {
            if replaces_mailboxes {
                return Err(set_error(
                    "invalidPatch",
                    "mailboxIds is patched and replaced at once",
                    Some(key),
                ));
            }
            let mailbox = ids::parse_mailbox(&unescape(id)).ok_or_else(no_mailbox)?;
            match value {
                Value::Bool(true) if mailboxes.contains(&mailbox) => {
                    add_mailboxes.insert(mailbox);
                    remove_mailboxes.remove(&mailbox);
                }
                Value::Bool(true) => return Err(no_mailbox()),
                Value::Null => {
                    remove_mailboxes.insert(mailbox);
                    add_mailboxes.remove(&mailbox);
                }
                _ => {
                    return Err(set_error(
                        "invalidPatch",
                        "a mailbox is added with true or removed with null",
                        Some(key),
                    ));
                }
            }
        } else {
            return Err(set_error(
                "invalidProperties",
                "only keywords and mailboxIds can be changed",
                Some(key),
            ));
        }
    }

    Ok(EmailChange {
        keywords: whole_keywords.map(Keywords::into_set),
        add_keywords: add_keywords.into_set(),
        remove_keywords: remove_keywords.into_set(),
        mailboxes: whole_mailboxes.map(|held| held.into_iter().collect()),
        add_mailboxes: add_mailboxes.into_iter().collect(),
        remove_mailboxes: remove_mailboxes.into_iter().collect(),
    })
}

/// Keywords as a patch names them: the four system ones as flag bits, the
/// rest by name.
#[derive(Default)]
struct Keywords {
    sys_flags: i64,
    user: BTreeSet<String>,
}

impl Keywords {
    fn set(&mut self, name: &str, on: bool) {
        match keyword::system_flag(name) {
            Some(flag) if on => self.sys_flags |= flag,
            Some(flag) => self.sys_flags &= !flag,
            None if on => {
                self.user.insert(name.to_owned());
            }
            None => {
                self.user.remove(name);
            }
        }
    }

    fn into_set(self) -> KeywordSet {
        KeywordSet {
            sys_flags: self.sys_flags,
            keywords: self.user.into_iter().collect(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rp_core::flags;

    fn parse(value: Value) -> Result<EmailChange, Value> {
        let mailboxes = BTreeSet::from([1, 2, 3]);
        parse_patch(&crate::request::into_map(value), &mailboxes)
    }

    fn set(sys_flags: i64, keywords: &[&str]) -> KeywordSet {
        KeywordSet {
            sys_flags,
            keywords: keywords.iter().map(|k| (*k).to_owned()).collect(),
        }
    }

    #[test]
    fn keyword_paths_are_deltas() {
        let change = parse(
            json!({ "keywords/$seen": true, "keywords/$flagged": null, "keywords/$Junk": true }),
        )
        .unwrap();
        assert!(change.keywords.is_none());
        assert_eq!(change.add_keywords, set(flags::SEEN, &["$junk"]));
        assert_eq!(change.remove_keywords, set(flags::FLAGGED, &[]));

        let change = parse(json!({ "keywords/work": null, "keywords/a~1b": null })).unwrap();
        assert_eq!(change.add_keywords, set(0, &[]));
        assert_eq!(change.remove_keywords, set(0, &["a/b", "work"]));

        // Two spellings of one keyword: the later one (in key order) wins.
        let change = parse(json!({ "keywords/Work": true, "keywords/work": null })).unwrap();
        assert_eq!(change.add_keywords, set(0, &[]));
        assert_eq!(change.remove_keywords, set(0, &["work"]));
    }

    #[test]
    fn a_keywords_object_replaces_them_all() {
        let change = parse(json!({ "keywords": { "$Draft": true, "a~b": true } })).unwrap();
        assert_eq!(change.keywords, Some(set(flags::DRAFT, &["a~b"])));
        assert_eq!(change.add_keywords, KeywordSet::default());
        assert_eq!(change.remove_keywords, KeywordSet::default());
        assert!(change.mailboxes.is_none());
    }

    #[test]
    fn mailbox_patches() {
        let change = parse(json!({ "mailboxIds/M3": true, "mailboxIds/M1": null })).unwrap();
        assert!(change.mailboxes.is_none());
        assert_eq!(change.add_mailboxes, vec![3]);
        assert_eq!(change.remove_mailboxes, vec![1]);
        assert!(change.keywords.is_none());
        // Removing a mailbox the email may not be in is not an error here:
        // only the store knows what the email holds.
        let change = parse(json!({ "mailboxIds/M9": null })).unwrap();
        assert_eq!(change.remove_mailboxes, vec![9]);
        let change = parse(json!({ "mailboxIds": { "M2": true, "M3": true } })).unwrap();
        assert_eq!(change.mailboxes, Some(vec![2, 3]));
        assert!(change.add_mailboxes.is_empty() && change.remove_mailboxes.is_empty());
        let change = parse(json!({ "keywords/$seen": true })).unwrap();
        assert!(change.mailboxes.is_none() && change.add_mailboxes.is_empty());
    }

    #[test]
    fn bad_patches_are_set_errors() {
        let kind = |value: Value| parse(value).unwrap_err()["type"].clone();
        assert_eq!(kind(json!({ "mailboxIds": {} })), "invalidProperties");
        assert_eq!(kind(json!({ "mailboxIds/M9": true })), "invalidProperties");
        assert_eq!(
            kind(json!({ "mailboxIds": { "M1": false } })),
            "invalidProperties"
        );
        assert_eq!(kind(json!({ "mailboxIds/M2": false })), "invalidPatch");
        assert_eq!(kind(json!({ "keywords/a b": true })), "invalidProperties");
        assert_eq!(kind(json!({ "keywords/$seen": false })), "invalidPatch");
        assert_eq!(
            kind(json!({ "keywords": { "$seen": false } })),
            "invalidProperties"
        );
        assert_eq!(
            kind(json!({ "keywords": {}, "keywords/$seen": true })),
            "invalidPatch"
        );
        assert_eq!(kind(json!({ "subject": "x" })), "invalidProperties");
        let many: Map<String, Value> = (0..=keyword::MAX_KEYWORDS)
            .map(|i| (format!("k{i}"), Value::Bool(true)))
            .collect();
        assert_eq!(kind(json!({ "keywords": many })), "tooManyKeywords");
    }
}
