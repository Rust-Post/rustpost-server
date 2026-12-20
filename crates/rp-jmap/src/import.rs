//! `Email/import` (RFC 8621 §4.8): stores a message the client built, byte
//! for byte. The webmail sends signed and encrypted mail this way
//! (docs/crypto.md section 5.6): the bytes go to `Mail::append` unchanged,
//! with no line ending rewrite, no header added and no MIME rebuilt.

use crate::compose::{parse_keywords, parse_mailboxes, store};
use crate::ids;
use crate::mailbox::email_state;
use crate::request::{
    Args, Ctx, MethodError, MethodResult, check_if_in_state, null_if_empty, opt_object, set_error,
};
use rp_core::MailboxId;
use serde_json::{Map, Value, json};

const IMPORT_PROPERTIES: &[&str] = &["blobId", "mailboxIds", "keywords", "receivedAt"];

fn invalid(property: &str, description: impl Into<String>) -> Value {
    set_error("invalidProperties", description, &[property])
}

pub(crate) async fn import(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let old_state = email_state(ctx).await?;
    check_if_in_state(args, &old_state)?;
    let emails = opt_object(args, "emails")?;
    if !args.contains_key("emails") {
        return Err(MethodError::invalid("emails is required"));
    }
    if emails.len() > crate::MAX_OBJECTS_IN_SET {
        return Err(MethodError::new(
            "requestTooLarge",
            format!(
                "at most {} emails per Email/import",
                crate::MAX_OBJECTS_IN_SET
            ),
        ));
    }
    let all = if emails.is_empty() {
        Vec::new()
    } else {
        ctx.mail.mailboxes(ctx.account.id).await?
    };
    let notes = crate::compose::notes_folder(&all);
    let mailboxes: Vec<MailboxId> = all.iter().map(|m| m.id).collect();
    let mut created = Map::new();
    let mut not_created = Map::new();
    for (creation_id, object) in emails {
        match import_one(ctx, &mailboxes, notes, &object).await? {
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
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "oldState": old_state,
        "newState": email_state(ctx).await?,
        "created": null_if_empty(created),
        "notCreated": null_if_empty(not_created),
    }))
}

/// Whether the bytes start like a message: a header field name and a
/// colon on the first line. Everything else about them is the client's
/// business, and may be signed.
fn looks_like_message(raw: &[u8]) -> bool {
    let line = raw.split(|&b| b == b'\n').next().unwrap_or_default();
    match line.iter().position(|&b| b == b':') {
        Some(colon) if colon > 0 => line[..colon]
            .iter()
            .all(|&b| b.is_ascii_graphic() && b != b':'),
        _ => false,
    }
}

/// The created object, or the SetError for this one email.
async fn import_one(
    ctx: &Ctx<'_>,
    mailboxes: &[MailboxId],
    notes: Option<MailboxId>,
    object: &Value,
) -> Result<Result<Value, Value>, MethodError> {
    let Value::Object(object) = object else {
        return Ok(Err(set_error(
            "invalidProperties",
            "an EmailImport must be an object",
            &[],
        )));
    };
    let unknown: Vec<&str> = object
        .keys()
        .map(String::as_str)
        .filter(|key| !IMPORT_PROPERTIES.contains(key))
        .collect();
    if !unknown.is_empty() {
        return Ok(Err(set_error(
            "invalidProperties",
            "these properties cannot be imported",
            &unknown,
        )));
    }
    let Some(blob_id) = object.get("blobId").and_then(Value::as_str) else {
        return Ok(Err(invalid("blobId", "blobId is required")));
    };
    let chosen = match parse_mailboxes(ctx, mailboxes, notes, object.get("mailboxIds")) {
        Ok(chosen) => chosen,
        Err(error) => return Ok(Err(error)),
    };
    let keywords = match parse_keywords(object.get("keywords")) {
        Ok(keywords) => keywords,
        Err(error) => return Ok(Err(error)),
    };
    let received_at = match object.get("receivedAt") {
        None | Some(Value::Null) => None,
        Some(Value::String(date)) => match rp_mime::parse_rfc3339(date) {
            Some((_, seconds)) => Some(seconds),
            None => return Ok(Err(invalid("receivedAt", "receivedAt must be a UTCDate"))),
        },
        Some(_) => return Ok(Err(invalid("receivedAt", "receivedAt must be a UTCDate"))),
    };

    // Only this account's uploads: a message the client just built. The
    // id of a stored message or of another account's upload is not found.
    let resolved = ctx.resolve_id(blob_id).unwrap_or_default();
    let upload = match ids::parse_upload_blob(&resolved) {
        Some(hash) => ctx.mail.upload(ctx.account.id, &hash).await?,
        None => None,
    };
    let Some(upload) = upload else {
        let mut error = set_error("blobNotFound", "no such upload", &["blobId"]);
        error["notFound"] = json!([blob_id]);
        return Ok(Err(error));
    };
    if upload.size > crate::MAX_SIZE_UPLOAD {
        return Ok(Err(set_error(
            "tooLarge",
            format!("messages are limited to {} bytes", crate::MAX_SIZE_UPLOAD),
            &["blobId"],
        )));
    }
    let raw = ctx.mail.upload_bytes(ctx.account, &upload).await?;
    if !looks_like_message(&raw) {
        return Ok(Err(set_error(
            "invalidEmail",
            "the blob is not an RFC 5322 message",
            &["blobId"],
        )));
    }
    let size = raw.len();
    let email_id = match store(ctx, raw, &chosen, keywords, received_at).await? {
        Ok(email_id) => email_id,
        Err(error) => return Ok(Err(error)),
    };
    // The email holds on to the upload, so it does not expire.
    ctx.mail
        .keep_upload(ctx.account.id, &upload.blob_hash, email_id)
        .await?;
    Ok(Ok(json!({
        "id": ids::email(email_id),
        "blobId": ids::blob(email_id),
        "threadId": ids::thread(email_id),
        "size": size,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn message_shape() {
        assert!(looks_like_message(b"From: a@b\r\n\r\nx"));
        assert!(looks_like_message(b"X-A:b\n"));
        assert!(!looks_like_message(b""));
        assert!(!looks_like_message(b"\r\nFrom: a@b\r\n"));
        assert!(!looks_like_message(b": x\r\n"));
        assert!(!looks_like_message(b"From a@b Sat Nov 28\r\n"));
        assert!(!looks_like_message(b"%PDF-1.4\n"));
    }
}
