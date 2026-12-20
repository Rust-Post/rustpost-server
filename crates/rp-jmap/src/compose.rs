//! `Email/set` `create` (RFC 8621 §4.6): builds a MIME message from a JMAP
//! Email object and stores it. The webmail uses this for drafts, which
//! `EmailSubmission/set` then sends.

use crate::ids;
use crate::request::{Ctx, MethodError, set_error, unix_now};
use rp_core::{BlobHash, EmailId, MailboxId, domain_of, normalize_address};
use rp_mail::{KeywordSet, Placement, Refusal, keyword};
use rp_mime::{Attachment, Body, Mailbox, Message};
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::sync::Arc;

/// What a new Email object may set. Everything else is server-set or not
/// supported here.
const CREATE_PROPERTIES: &[&str] = &[
    "mailboxIds",
    "keywords",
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
    "bodyValues",
    "textBody",
    "htmlBody",
    "attachments",
];

const ATTACHMENT_PROPERTIES: &[&str] = &[
    "blobId",
    "type",
    "name",
    "disposition",
    "cid",
    "charset",
    // Echoed back from `Email/get` by clients; ignored.
    "size",
    "partId",
    "language",
    "location",
];

/// The SetError for one email; the outer `Result` of the functions here is
/// a failure of the whole method.
type SetResult<T> = Result<T, Value>;

fn invalid(property: &str, description: impl Into<String>) -> Value {
    set_error("invalidProperties", description, &[property])
}

/// What the whole `create` argument shares, loaded once.
struct Account {
    mailboxes: Vec<MailboxId>,
    /// The notes folder, which takes no email from JMAP.
    notes: Option<MailboxId>,
    addresses: HashSet<String>,
}

/// Creates every email in `create`, recording each creation id for later
/// `#id` references. Returns the `created` and `notCreated` maps.
pub(crate) async fn create(
    ctx: &Ctx<'_>,
    create: Map<String, Value>,
) -> Result<(Map<String, Value>, Map<String, Value>), MethodError> {
    let mut created = Map::new();
    let mut not_created = Map::new();
    if create.is_empty() {
        return Ok((created, not_created));
    }
    let all = ctx.mail.mailboxes(ctx.account.id).await?;
    let account = Account {
        mailboxes: all.iter().map(|m| m.id).collect(),
        notes: notes_folder(&all),
        addresses: ctx
            .mail
            .identities(ctx.account)
            .await?
            .into_iter()
            .map(|identity| normalize_address(&identity.address))
            .collect(),
    };
    for (creation_id, object) in create {
        match create_one(ctx, &account, &object).await? {
            Ok(email) => {
                if let Some(id) = email["id"].as_str() {
                    ctx.record_created(&creation_id, id);
                }
                created.insert(creation_id, email);
            }
            Err(error) => {
                not_created.insert(creation_id, error);
            }
        }
    }
    Ok((created, not_created))
}

/// Replaces `#creationId` references in the `update` keys and `destroy`
/// ids of an `Email/set` with the ids they created. Unknown references stay
/// as they are, so they answer `notFound`.
pub(crate) fn resolve_set_references(ctx: &Ctx<'_>, args: &mut Map<String, Value>) {
    let resolve = |id: &str| ctx.resolve_id(id).unwrap_or_else(|| id.to_owned());
    if let Some(Value::Object(update)) = args.get_mut("update")
        && update.keys().any(|k| k.starts_with('#'))
    {
        *update = std::mem::take(update)
            .into_iter()
            .map(|(id, patch)| (resolve(&id), patch))
            .collect();
    }
    if let Some(Value::Array(destroy)) = args.get_mut("destroy") {
        for id in destroy.iter_mut() {
            if let Some(resolved) = id.as_str().filter(|id| id.starts_with('#')).map(resolve) {
                *id = Value::String(resolved);
            }
        }
    }
}

async fn create_one(
    ctx: &Ctx<'_>,
    account: &Account,
    object: &Value,
) -> Result<SetResult<Value>, MethodError> {
    let Value::Object(object) = object else {
        return Ok(Err(set_error(
            "invalidProperties",
            "an Email must be an object",
            &[],
        )));
    };
    let draft = match parse(ctx, account, object) {
        Ok(draft) => draft,
        Err(error) => return Ok(Err(error)),
    };
    let (attachments, uploads) = match fetch_attachments(ctx, object).await? {
        Ok(found) => found,
        Err(error) => return Ok(Err(error)),
    };
    let (inline, files): (Vec<Attachment>, Vec<Attachment>) = attachments
        .into_iter()
        .partition(|part| part.inline && part.cid.is_some());
    let message = Message {
        body: Body::standard(draft.text, draft.html, inline, files),
        ..draft.message
    };
    let raw = rp_mime::build(&message);
    let size = raw.len();
    let email_id = match store(
        ctx,
        raw,
        &draft.mailboxes,
        draft.keywords,
        draft.received_at,
    )
    .await?
    {
        Ok(email_id) => email_id,
        Err(error) => return Ok(Err(error)),
    };
    for hash in uploads {
        ctx.mail
            .keep_upload(ctx.account.id, &hash, email_id)
            .await?;
    }
    Ok(Ok(json!({
        "id": ids::email(email_id),
        "blobId": ids::blob(email_id),
        "threadId": ids::thread(email_id),
        "size": size,
    })))
}

/// Stores a finished message into all of `mailboxes` with all of its
/// keywords, in one transaction. Both were checked by the caller, so only
/// the store can fail here. Shared by `Email/set` `create` and
/// `Email/import`.
///
/// A message that does not fit in the account's quota is the SetError
/// `overQuota` (RFC 8620 5.3) for this email alone: the store rolled the
/// whole write back, and the other emails of the call go on
/// (docs/quota.md 4). Any other failure fails the method.
///
/// One transaction, not the message and then a change to it: a change
/// made in between by another session (keywords up to the limit, a
/// mailbox deleted) could refuse the second step after the message was
/// stored, and the create would fail with a message left behind.
pub(crate) async fn store(
    ctx: &Ctx<'_>,
    raw: Vec<u8>,
    mailboxes: &[MailboxId],
    keywords: KeywordSet,
    received_at: Option<i64>,
) -> Result<SetResult<EmailId>, MethodError> {
    let (first, others) = mailboxes
        .split_first()
        .ok_or_else(|| MethodError::new("serverFail", "an email without a mailbox"))?;
    let placement = Placement {
        mailbox: *first,
        others: others.to_vec(),
        keywords,
        internal_date: received_at,
    };
    match ctx
        .mail
        .append_to(ctx.account, placement, Arc::new(raw))
        .await
    {
        Ok(delivered) => Ok(Ok(delivered.email_id)),
        Err(error) if error.refusal() == Some(Refusal::OverQuota) => Ok(Err(over_quota())),
        Err(error) => Err(error.into()),
    }
}

/// The SetError for an email that does not fit in the quota.
fn over_quota() -> Value {
    set_error(
        "overQuota",
        "the mailbox is full: delete mail to make room",
        &[],
    )
}

/// The parts of a new email that need no blob.
struct Draft {
    /// At least one.
    mailboxes: Vec<MailboxId>,
    keywords: KeywordSet,
    received_at: Option<i64>,
    text: Option<String>,
    html: Option<String>,
    /// Everything but the body.
    message: Message,
}

fn parse(ctx: &Ctx<'_>, account: &Account, object: &Map<String, Value>) -> SetResult<Draft> {
    let unknown: Vec<&str> = object
        .keys()
        .map(String::as_str)
        .filter(|key| !CREATE_PROPERTIES.contains(key))
        .collect();
    if !unknown.is_empty() {
        return Err(set_error(
            "invalidProperties",
            "these properties cannot be set on a new email",
            &unknown,
        ));
    }

    let mailboxes = parse_mailboxes(
        ctx,
        &account.mailboxes,
        account.notes,
        object.get("mailboxIds"),
    )?;
    let keywords = parse_keywords(object.get("keywords"))?;
    let received_at = match object.get("receivedAt") {
        None | Some(Value::Null) => None,
        Some(Value::String(date)) => Some(
            rp_mime::parse_rfc3339(date)
                .ok_or_else(|| invalid("receivedAt", "receivedAt must be a UTCDate"))?
                .1,
        ),
        Some(_) => return Err(invalid("receivedAt", "receivedAt must be a UTCDate")),
    };

    let list = |key: &str| addresses(object.get(key), key);
    let from = list("from")?;
    let sender = list("sender")?;
    if from.len() > 1 {
        return Err(invalid("from", "a new email has one From address"));
    }
    if sender.len() > 1 {
        return Err(invalid("sender", "a new email has one Sender address"));
    }
    for (key, mailbox) in from
        .iter()
        .map(|m| ("from", m))
        .chain(sender.iter().map(|m| ("sender", m)))
    {
        if !account
            .addresses
            .contains(&normalize_address(&mailbox.email))
        {
            return Err(set_error(
                "forbidden",
                format!("{} is not one of your addresses", mailbox.email),
                &[key],
            ));
        }
    }

    let subject = match object.get("subject") {
        None | Some(Value::Null) => None,
        Some(Value::String(subject)) => Some(subject.clone()),
        Some(_) => return Err(invalid("subject", "subject must be a string")),
    };
    let date = match object.get("sentAt") {
        None | Some(Value::Null) => rp_mime::date_rfc5322(unix_now()),
        Some(Value::String(date)) => {
            rp_mime::parse_rfc3339(date)
                .ok_or_else(|| invalid("sentAt", "sentAt must be a Date"))?
                .0
        }
        Some(_) => return Err(invalid("sentAt", "sentAt must be a Date")),
    };
    let message_id = match message_ids(object.get("messageId"), "messageId")?.as_slice() {
        [] => {
            // The sender's own domain, so the id is unique without knowing
            // the server's name.
            let domain = from
                .first()
                .and_then(|m| domain_of(&m.email))
                .or_else(|| domain_of(&ctx.account.login))
                .unwrap_or("localhost");
            format!("{}@{domain}", uuid::Uuid::now_v7().simple())
        }
        [id] => id.clone(),
        _ => return Err(invalid("messageId", "a new email has one Message-ID")),
    };

    let body_values = parse_body_values(object.get("bodyValues"))?;
    let text = body_text(
        object.get("textBody"),
        "textBody",
        "text/plain",
        &body_values,
    )?;
    let html = body_text(
        object.get("htmlBody"),
        "htmlBody",
        "text/html",
        &body_values,
    )?;

    Ok(Draft {
        mailboxes,
        keywords,
        received_at,
        text,
        html,
        message: Message {
            from,
            sender: sender.into_iter().next(),
            to: list("to")?,
            cc: list("cc")?,
            bcc: list("bcc")?,
            reply_to: list("replyTo")?,
            subject,
            date,
            message_id,
            in_reply_to: message_ids(object.get("inReplyTo"), "inReplyTo")?,
            references: message_ids(object.get("references"), "references")?,
            body: Body::Text {
                html: false,
                text: String::new(),
            },
            boundary_seed: uuid::Uuid::now_v7().simple().to_string(),
        },
    })
}

/// The account's notes folder (docs/virtual-folders.md), if it has one.
pub(crate) fn notes_folder(mailboxes: &[rp_mail::Mailbox]) -> Option<MailboxId> {
    mailboxes
        .iter()
        .find(|m| m.role.as_deref() == Some(rp_mail::note::NOTES_ROLE))
        .map(|m| m.id)
}

/// The SetError for an email put into the notes folder.
pub(crate) fn notes_folder_refused() -> Value {
    invalid(
        "mailboxIds",
        "the notes folder takes only notes an assistant writes",
    )
}

/// The mailboxes of the new email, without repeats, in the order given.
pub(crate) fn parse_mailboxes(
    ctx: &Ctx<'_>,
    existing: &[MailboxId],
    notes: Option<MailboxId>,
    value: Option<&Value>,
) -> SetResult<Vec<MailboxId>> {
    let Some(Value::Object(map)) = value else {
        return Err(invalid("mailboxIds", "mailboxIds is required"));
    };
    let mut chosen = Vec::new();
    for (id, set) in map {
        if *set != Value::Bool(true) {
            return Err(invalid("mailboxIds", "mailboxIds values must be true"));
        }
        let mailbox = ctx
            .resolve_id(id)
            .and_then(|id| ids::parse_mailbox(&id))
            .filter(|m| existing.contains(m))
            .ok_or_else(|| invalid("mailboxIds", format!("no such mailbox {id}")))?;
        if Some(mailbox) == notes {
            return Err(notes_folder_refused());
        }
        if !chosen.contains(&mailbox) {
            chosen.push(mailbox);
        }
    }
    if chosen.is_empty() {
        return Err(invalid("mailboxIds", "an email must be in a mailbox"));
    }
    Ok(chosen)
}

/// Any RFC 8621 keyword; the four system ones become flags.
pub(crate) fn parse_keywords(value: Option<&Value>) -> SetResult<KeywordSet> {
    let map = match value {
        None | Some(Value::Null) => return Ok(KeywordSet::default()),
        Some(Value::Object(map)) => map,
        Some(_) => return Err(invalid("keywords", "keywords must be an object")),
    };
    let mut names = Vec::with_capacity(map.len());
    for (name, set) in map {
        if *set != Value::Bool(true) {
            return Err(invalid("keywords", "keyword values must be true"));
        }
        names.push(
            keyword::normalize(name)
                .ok_or_else(|| invalid("keywords", format!("not a valid keyword: {name}")))?,
        );
    }
    let set = keyword::split(names);
    if set.keywords.len() > keyword::MAX_KEYWORDS {
        return Err(set_error(
            "tooManyKeywords",
            format!(
                "at most {} keywords besides the system ones",
                keyword::MAX_KEYWORDS
            ),
            &["keywords"],
        ));
    }
    Ok(set)
}

/// A plain `local@domain` address: quoted local parts, comments and
/// addresses beyond ASCII are not accepted.
fn valid_address(email: &str) -> bool {
    let Some((local, domain)) = email.rsplit_once('@') else {
        return false;
    };
    !local.is_empty()
        && !domain.is_empty()
        && email.len() <= 254
        && email
            .bytes()
            .all(|b| b.is_ascii_graphic() && !b"<>()[]\\,;:\"".contains(&b))
}

fn addresses(value: Option<&Value>, key: &str) -> SetResult<Vec<Mailbox>> {
    let items = match value {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(items)) => items,
        Some(_) => return Err(invalid(key, format!("{key} must be a list of addresses"))),
    };
    items
        .iter()
        .map(|item| {
            let bad = || invalid(key, format!("{key} has an invalid address"));
            let Value::Object(item) = item else {
                return Err(bad());
            };
            if item.keys().any(|k| k != "name" && k != "email") {
                return Err(bad());
            }
            let email = item
                .get("email")
                .and_then(Value::as_str)
                .filter(|e| valid_address(e))
                .ok_or_else(bad)?;
            let name = match item.get("name") {
                None | Some(Value::Null) => None,
                Some(Value::String(name)) => Some(name.clone()).filter(|n| !n.trim().is_empty()),
                Some(_) => return Err(bad()),
            };
            Ok(Mailbox {
                name,
                email: email.to_owned(),
            })
        })
        .collect()
}

/// Message ids without angle brackets, as JMAP writes them.
fn message_ids(value: Option<&Value>, key: &str) -> SetResult<Vec<String>> {
    let items = match value {
        None | Some(Value::Null) => return Ok(Vec::new()),
        Some(Value::Array(items)) => items,
        Some(_) => return Err(invalid(key, format!("{key} must be a list of ids"))),
    };
    items
        .iter()
        .map(|item| {
            item.as_str()
                .filter(|id| {
                    !id.is_empty()
                        && id.len() <= 250
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_graphic() && b != b'<' && b != b'>')
                })
                .map(str::to_owned)
                .ok_or_else(|| invalid(key, format!("{key} has an invalid message id")))
        })
        .collect()
}

fn parse_body_values(value: Option<&Value>) -> SetResult<Map<String, Value>> {
    let map = match value {
        None | Some(Value::Null) => return Ok(Map::new()),
        Some(Value::Object(map)) => map,
        Some(_) => return Err(invalid("bodyValues", "bodyValues must be an object")),
    };
    for value in map.values() {
        let ok = value.get("value").is_some_and(Value::is_string)
            && ["isEncodingProblem", "isTruncated"]
                .iter()
                .all(|flag| matches!(value.get(*flag), None | Some(Value::Bool(false))));
        if !ok {
            return Err(invalid(
                "bodyValues",
                "each body value needs a value string and no problem flags",
            ));
        }
    }
    Ok(map.clone())
}

/// The text of `textBody` or `htmlBody`: one part that names its value in
/// `bodyValues`.
fn body_text(
    value: Option<&Value>,
    key: &str,
    media: &str,
    body_values: &Map<String, Value>,
) -> SetResult<Option<String>> {
    let parts = match value {
        None | Some(Value::Null) => return Ok(None),
        Some(Value::Array(parts)) => parts,
        Some(_) => return Err(invalid(key, format!("{key} must be a list of parts"))),
    };
    let [part] = parts.as_slice() else {
        return Err(invalid(key, format!("{key} must have exactly one part")));
    };
    let Some(part) = part.as_object() else {
        return Err(invalid(key, format!("{key} must have exactly one part")));
    };
    if part.keys().any(|k| k != "partId" && k != "type") {
        return Err(invalid(
            key,
            format!("{key} parts have only partId and type"),
        ));
    }
    match part.get("type") {
        None | Some(Value::Null) => {}
        Some(Value::String(t)) if t.eq_ignore_ascii_case(media) => {}
        Some(_) => return Err(invalid(key, format!("{key} must be {media}"))),
    }
    let text = part
        .get("partId")
        .and_then(Value::as_str)
        .and_then(|id| body_values.get(id))
        .and_then(|v| v.get("value"))
        .and_then(Value::as_str)
        .ok_or_else(|| invalid(key, format!("{key} must name a value in bodyValues")))?;
    Ok(Some(text.to_owned()))
}

fn is_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 127
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b))
}

fn is_media_type(value: &str) -> bool {
    value
        .split_once('/')
        .is_some_and(|(kind, sub)| is_token(kind) && is_token(sub))
}

/// The attachments with their bytes, and the uploads they came from.
async fn fetch_attachments(
    ctx: &Ctx<'_>,
    object: &Map<String, Value>,
) -> Result<SetResult<(Vec<Attachment>, Vec<BlobHash>)>, MethodError> {
    let items = match object.get("attachments") {
        None | Some(Value::Null) => return Ok(Ok((Vec::new(), Vec::new()))),
        Some(Value::Array(items)) => items,
        Some(_) => {
            return Ok(Err(invalid(
                "attachments",
                "attachments must be a list of parts",
            )));
        }
    };
    let mut attachments = Vec::with_capacity(items.len());
    let mut uploads = Vec::new();
    let mut not_found = Vec::new();
    let mut total: u64 = 0;
    for item in items {
        let part = match parse_attachment(item) {
            Ok(part) => part,
            Err(error) => return Ok(Err(error)),
        };
        let Some(blob) = crate::blob(ctx.mail, ctx.account, &part.blob_id).await? else {
            not_found.push(part.blob_id);
            continue;
        };
        total = total.saturating_add(blob.bytes.len() as u64);
        if total > crate::MAX_SIZE_UPLOAD {
            return Ok(Err(set_error(
                "tooLarge",
                format!(
                    "attachments are limited to {} bytes",
                    crate::MAX_SIZE_UPLOAD
                ),
                &["attachments"],
            )));
        }
        uploads.extend(ids::parse_upload_blob(&part.blob_id));
        // A blob's own type is only a fallback: it may carry parameters.
        let essence = blob
            .content_type
            .split(';')
            .next()
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase();
        let media_type = part.media_type.unwrap_or(if is_media_type(&essence) {
            essence
        } else {
            "application/octet-stream".to_owned()
        });
        attachments.push(Attachment {
            media_type,
            charset: part.charset,
            name: part.name,
            inline: part.inline,
            cid: part.cid,
            bytes: blob.bytes,
        });
    }
    if !not_found.is_empty() {
        let mut error = set_error("blobNotFound", "no such blob", &["attachments"]);
        error["notFound"] = json!(not_found);
        return Ok(Err(error));
    }
    Ok(Ok((attachments, uploads)))
}

struct AttachmentSpec {
    blob_id: String,
    media_type: Option<String>,
    charset: Option<String>,
    name: Option<String>,
    inline: bool,
    cid: Option<String>,
}

fn parse_attachment(item: &Value) -> SetResult<AttachmentSpec> {
    let bad = |what: &str| invalid("attachments", format!("an attachment has {what}"));
    let Value::Object(part) = item else {
        return Err(bad("the wrong shape"));
    };
    if part
        .keys()
        .any(|k| !ATTACHMENT_PROPERTIES.contains(&k.as_str()))
    {
        return Err(bad("unsupported properties"));
    }
    let string = |key: &str| -> SetResult<Option<String>> {
        match part.get(key) {
            None | Some(Value::Null) => Ok(None),
            Some(Value::String(value)) => Ok(Some(value.clone())),
            Some(_) => Err(bad(&format!("a {key} that is not a string"))),
        }
    };
    let blob_id = string("blobId")?.ok_or_else(|| bad("no blobId"))?;
    let media_type = string("type")?
        .map(|t| t.to_ascii_lowercase())
        .map(|t| {
            if is_media_type(&t) {
                Ok(t)
            } else {
                Err(bad("an invalid type"))
            }
        })
        .transpose()?;
    let charset = string("charset")?
        .map(|c| {
            if is_token(&c) {
                Ok(c)
            } else {
                Err(bad("an invalid charset"))
            }
        })
        .transpose()?;
    let inline = match string("disposition")?.as_deref() {
        None | Some("attachment") => false,
        Some("inline") => true,
        Some(_) => return Err(bad("a disposition other than attachment or inline")),
    };
    let cid = string("cid")?
        .map(|cid| {
            let cid = cid.trim().trim_start_matches('<').trim_end_matches('>');
            let ok = !cid.is_empty()
                && cid.len() <= 250
                && cid
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && b != b'<' && b != b'>');
            if ok {
                Ok(cid.to_owned())
            } else {
                Err(bad("an invalid cid"))
            }
        })
        .transpose()?;
    let name = string("name")?
        .map(|name| name.chars().filter(|c| !c.is_control()).collect::<String>())
        .filter(|name| !name.trim().is_empty());
    Ok(AttachmentSpec {
        blob_id,
        media_type,
        charset,
        name,
        inline,
        cid,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_are_checked() {
        assert!(valid_address("ana@example.org"));
        assert!(valid_address("a.b+tag@sub.example.org"));
        for bad in [
            "",
            "ana",
            "@example.org",
            "ana@",
            "ana @example.org",
            "ana@example.org>",
            "a,b@example.org",
            "\"a\"@example.org",
            "añá@example.org",
        ] {
            assert!(!valid_address(bad), "{bad}");
        }
    }

    #[test]
    fn any_keyword_is_accepted() {
        let keywords = json!({ "$draft": true, "$Seen": true, "$Junk": true });
        let set = parse_keywords(Some(&keywords)).unwrap();
        assert_eq!(set.sys_flags, rp_core::flags::DRAFT | rp_core::flags::SEEN);
        assert_eq!(set.keywords, vec!["$junk"]);
        let bad = json!({ "a b": true });
        assert_eq!(
            parse_keywords(Some(&bad)).unwrap_err()["type"],
            "invalidProperties"
        );
        let unset = json!({ "$seen": false });
        assert!(parse_keywords(Some(&unset)).is_err());
        let many: Map<String, Value> = (0..=keyword::MAX_KEYWORDS)
            .map(|i| (format!("k{i}"), Value::Bool(true)))
            .collect();
        let many = Value::Object(many);
        assert_eq!(
            parse_keywords(Some(&many)).unwrap_err()["type"],
            "tooManyKeywords"
        );
    }

    #[test]
    fn attachment_specs() {
        let spec = parse_attachment(&json!({
            "blobId": "U00", "type": "Image/PNG", "disposition": "inline",
            "cid": "<logo@x>", "name": "logo\r\n.png", "size": 3,
        }))
        .unwrap();
        assert_eq!(spec.media_type.as_deref(), Some("image/png"));
        assert_eq!(spec.cid.as_deref(), Some("logo@x"));
        assert_eq!(spec.name.as_deref(), Some("logo.png"));
        assert!(spec.inline);
        for bad in [
            json!({ "type": "image/png" }),
            json!({ "blobId": "U00", "type": "image" }),
            json!({ "blobId": "U00", "disposition": "weird" }),
            json!({ "blobId": "U00", "cid": "a b" }),
            json!({ "blobId": "U00", "headers": [] }),
        ] {
            assert!(parse_attachment(&bad).is_err(), "{bad}");
        }
    }
}
