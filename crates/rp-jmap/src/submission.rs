//! `EmailSubmission/get` and `EmailSubmission/set` (RFC 8621 §7): sending
//! a stored email through [`rp_mail::Mail::submit`].

use crate::identity;
use crate::ids;
use crate::request::{
    Args, Ctx, MethodError, MethodResult, check_if_in_state, into_map, null_if_empty, opt_ids,
    opt_object, properties, select, set_error, unix_now,
};
use rp_core::normalize_address;
use rp_mail::{Identity, MailError, NewSubmission, Submission, SubmitEnvelope};
use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::sync::Arc;

const SUBMISSION_PROPERTIES: &[&str] = &[
    "id",
    "identityId",
    "emailId",
    "threadId",
    "envelope",
    "sendAt",
    "undoStatus",
    "deliveryStatus",
    "dsnBlobIds",
    "mdnBlobIds",
];

const CREATE_PROPERTIES: &[&str] = &["identityId", "emailId", "envelope"];

/// RFC 8621 `tooManyRecipients` limit, from docs/web-api.md.
pub(crate) const MAX_RECIPIENTS: usize = 100;

pub(crate) async fn submission_state(ctx: &Ctx<'_>) -> Result<String, MailError> {
    Ok(ctx
        .mail
        .state(ctx.account.id, "submission")
        .await?
        .to_string())
}

fn parse_json(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

fn submission_object(submission: &Submission) -> Map<String, Value> {
    into_map(json!({
        "id": ids::submission(submission.id),
        "identityId": ids::identity(&submission.identity),
        "emailId": ids::email(submission.email_id),
        "threadId": ids::thread(submission.email_id),
        "envelope": parse_json(&submission.envelope),
        "sendAt": rp_mime::timestamp_rfc3339(submission.send_at),
        // Nothing is ever held back for undo: maxDelayedSend is 0.
        "undoStatus": "final",
        "deliveryStatus": parse_json(&submission.delivery),
        "dsnBlobIds": [],
        "mdnBlobIds": [],
    }))
}

pub(crate) async fn get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let wanted = properties(args, "properties", SUBMISSION_PROPERTIES)?;
    let ids = opt_ids(args, "ids")?;
    crate::check_get_limit(ids.as_deref())?;
    let state = submission_state(ctx).await?;
    let mut list = Vec::new();
    let mut not_found = Vec::new();
    match ids {
        None => {
            for submission in ctx.mail.submissions(ctx.account.id).await? {
                list.push(select(submission_object(&submission), wanted.as_deref()));
            }
        }
        Some(ids) => {
            for id in ids {
                let found = match ids::parse_submission(&id) {
                    Some(n) => ctx.mail.submission(ctx.account.id, n).await?,
                    None => None,
                };
                match found {
                    Some(submission) => {
                        list.push(select(submission_object(&submission), wanted.as_deref()))
                    }
                    None => not_found.push(id),
                }
            }
        }
    }
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "state": state,
        "list": list,
        "notFound": not_found,
    }))
}

/// The response, and the arguments of the implicit `Email/set` that
/// `onSuccessUpdateEmail` and `onSuccessDestroyEmail` ask for (RFC 8621
/// §7.5), if they ask for anything.
pub(crate) async fn set(ctx: &Ctx<'_>, args: &Args) -> Result<(Value, Option<Args>), MethodError> {
    ctx.check_account(args)?;
    let old_state = submission_state(ctx).await?;
    check_if_in_state(args, &old_state)?;
    let create = opt_object(args, "create")?;
    let update = opt_object(args, "update")?;
    let destroy = opt_ids(args, "destroy")?.unwrap_or_default();
    if create.len() + update.len() + destroy.len() > crate::MAX_OBJECTS_IN_SET {
        return Err(MethodError::new(
            "requestTooLarge",
            format!(
                "at most {} objects per EmailSubmission/set",
                crate::MAX_OBJECTS_IN_SET
            ),
        ));
    }
    let on_update = opt_object(args, "onSuccessUpdateEmail")?;
    let on_destroy = opt_ids(args, "onSuccessDestroyEmail")?.unwrap_or_default();

    let identities = ctx.mail.identities(ctx.account).await?;
    let mut created = Map::new();
    let mut not_created = Map::new();
    // Submission id to the email it sent, for the onSuccess arguments.
    let mut sent: Vec<(String, String)> = Vec::new();
    for (creation_id, object) in create {
        match create_one(ctx, &identities, &object).await? {
            Ok((submission, email)) => {
                let id = submission["id"].as_str().unwrap_or_default().to_owned();
                ctx.record_created(&creation_id, &id);
                sent.push((id, email));
                created.insert(creation_id, submission);
            }
            Err(error) => {
                not_created.insert(creation_id, error);
            }
        }
    }

    // Sent mail cannot be recalled, and the record of it stays.
    let mut not_updated = Map::new();
    for (id, patch) in update {
        let exists = match ids::parse_submission(&id) {
            Some(n) => ctx.mail.submission(ctx.account.id, n).await?.is_some(),
            None => false,
        };
        let error = if !exists {
            set_error("notFound", "no such submission", &[])
        } else if patch.get("undoStatus").is_some() {
            set_error("cannotUnsend", "the message was already sent", &[])
        } else {
            set_error("invalidProperties", "only undoStatus can change", &[])
        };
        not_updated.insert(id, error);
    }
    let mut not_destroyed = Map::new();
    for id in destroy {
        let exists = match ids::parse_submission(&id) {
            Some(n) => ctx.mail.submission(ctx.account.id, n).await?.is_some(),
            None => false,
        };
        let error = if exists {
            set_error("forbidden", "submissions are kept", &[])
        } else {
            set_error("notFound", "no such submission", &[])
        };
        not_destroyed.insert(id, error);
    }

    // Only submissions that succeeded in this call count; `#x` names one
    // by its creation id.
    let email_of = |id: &str| {
        let id = ctx.resolve_id(id)?;
        sent.iter()
            .find(|(submission, _)| *submission == id)
            .map(|(_, email)| email.clone())
    };
    let mut email_update = Map::new();
    for (id, patch) in on_update {
        if let Some(email) = email_of(&id) {
            email_update.insert(email, patch);
        }
    }
    let email_destroy: Vec<String> = on_destroy.iter().filter_map(|id| email_of(id)).collect();
    let follow_up = (!email_update.is_empty() || !email_destroy.is_empty()).then(|| {
        into_map(json!({
            "accountId": ctx.account.id.to_string(),
            "update": email_update,
            "destroy": email_destroy,
        }))
    });

    let response = json!({
        "accountId": ctx.account.id.to_string(),
        "oldState": old_state,
        "newState": submission_state(ctx).await?,
        "created": null_if_empty(created),
        "updated": null,
        "destroyed": null,
        "notCreated": null_if_empty(not_created),
        "notUpdated": null_if_empty(not_updated),
        "notDestroyed": null_if_empty(not_destroyed),
    });
    Ok((response, follow_up))
}

fn invalid(property: &str, description: impl Into<String>) -> Value {
    set_error("invalidProperties", description, &[property])
}

/// An SMTP envelope address: `{"email": ..., "parameters": null}`. SMTP
/// parameters are not supported.
fn envelope_address(value: &Value) -> Option<String> {
    let map = value.as_object()?;
    if map.keys().any(|k| k != "email" && k != "parameters") {
        return None;
    }
    if !matches!(map.get("parameters"), None | Some(Value::Null)) {
        return None;
    }
    let email = map.get("email")?.as_str()?;
    let ok = !email.is_empty()
        && email.len() <= 254
        && email
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'<' && b != b'>');
    ok.then(|| email.to_owned())
}

/// The created submission object and the email id it sent, or the
/// SetError.
async fn create_one(
    ctx: &Ctx<'_>,
    identities: &[Identity],
    object: &Value,
) -> Result<Result<(Value, String), Value>, MethodError> {
    let Value::Object(object) = object else {
        return Ok(Err(set_error(
            "invalidProperties",
            "an EmailSubmission must be an object",
            &[],
        )));
    };
    let unknown: Vec<&str> = object
        .keys()
        .map(String::as_str)
        .filter(|key| !CREATE_PROPERTIES.contains(key))
        .collect();
    if !unknown.is_empty() {
        return Ok(Err(set_error(
            "invalidProperties",
            "these properties are set by the server",
            &unknown,
        )));
    }
    let Some(identity) = object
        .get("identityId")
        .and_then(Value::as_str)
        .and_then(|id| identity::find(identities, id))
    else {
        return Ok(Err(invalid("identityId", "no such identity")));
    };
    let Some(email) = object
        .get("emailId")
        .and_then(Value::as_str)
        .and_then(|id| ctx.resolve_id(id))
        .and_then(|id| ids::parse_email(&id))
    else {
        return Ok(Err(invalid("emailId", "no such email")));
    };
    // The message is queued before its submission is recorded, so a
    // conditional destroy of the email (`Mail::destroy_unsent_email`, the
    // cleanup of MCP's refused send) could otherwise remove it in between
    // and leave a message that left with no email and no Sent copy. The
    // mark is taken under the account's lock before the email is read and
    // makes that destroy keep the email until the send ends.
    let Some(mark) = ctx.mail.begin_sending(ctx.account.id, email).await? else {
        return Ok(Err(invalid("emailId", "no such email")));
    };
    let mut queued = Queued::No;
    let outcome = send_marked(ctx, identities, identity, object, email, &mut queued).await;
    // The mark ends only when nothing keeps the email otherwise and
    // nothing can be leaving: the submission is recorded, which keeps the
    // email from that destroy by itself, or nothing was handed to the
    // queue. A send that failed once the queue may have taken the message
    // leaves its mark: with no submission recorded, the mark is all that
    // tells that destroy the message may be leaving. Nothing else reads
    // marks, and they are deleted by age (`Mail::purge_sending_marks`).
    if queued == Queued::Unknown {
        tracing::warn!(account = %ctx.account.id, "a send failed after its message may have been queued; its mark stays");
        return outcome;
    }
    // A mark left behind keeps only this email from that destroy, the safe
    // side, so failing to end it does not fail a send that happened.
    if let Err(error) = ctx.mail.end_sending(ctx.account.id, mark).await {
        tracing::warn!(account = %ctx.account.id, %error, "a send's mark was left behind");
    }
    outcome
}

/// Whether the outbound queue may hold the message of a send whose
/// submission is not recorded.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Queued {
    /// Nothing was handed to the queue, or the submission is recorded.
    No,
    /// The message was handed to the queue and no submission is recorded
    /// for it: the queue took it, or failed in a way that does not tell.
    Unknown,
}

/// [`create_one`] for an email that [`rp_mail::Mail::begin_sending`]
/// marked. `queued` is left saying whether the queue may hold a message
/// with no submission recorded, however the send ended.
async fn send_marked(
    ctx: &Ctx<'_>,
    identities: &[Identity],
    identity: &Identity,
    object: &Map<String, Value>,
    email: rp_core::EmailId,
    queued: &mut Queued,
) -> Result<Result<(Value, String), Value>, MethodError> {
    let Some(record) = ctx.mail.email(ctx.account.id, email).await? else {
        return Ok(Err(invalid("emailId", "no such email")));
    };

    let own: HashSet<String> = identities
        .iter()
        .map(|identity| normalize_address(&identity.address))
        .collect();
    let meta = ctx.mail.email_meta(ctx.account.id, record.id).await?;
    let header = &meta.envelope;
    if header.from.is_empty() {
        return Ok(Err(set_error(
            "invalidEmail",
            "the email has no From address",
            &["from"],
        )));
    }
    let foreign = header.from.iter().chain(&header.sender).find(|addr| {
        !addr
            .address
            .as_deref()
            .is_some_and(|a| own.contains(&normalize_address(a)))
    });
    if foreign.is_some() {
        return Ok(Err(set_error(
            "forbiddenFrom",
            "the email is not from one of your addresses",
            &[],
        )));
    }

    let (mail_from, rcpt_to) = match object.get("envelope") {
        None | Some(Value::Null) => {
            // Every recipient once, in header order.
            let mut seen = HashSet::new();
            let rcpt_to: Vec<String> = header
                .to
                .iter()
                .chain(&header.cc)
                .chain(&header.bcc)
                .filter_map(|addr| addr.address.clone())
                .filter(|addr| seen.insert(normalize_address(addr)))
                .collect();
            (identity.address.clone(), rcpt_to)
        }
        Some(envelope) => {
            let Some(mail_from) = envelope.get("mailFrom").and_then(envelope_address) else {
                return Ok(Err(invalid("envelope", "envelope.mailFrom is invalid")));
            };
            let rcpt_to = match envelope.get("rcptTo") {
                Some(Value::Array(list)) => list.iter().map(envelope_address).collect(),
                _ => None,
            };
            let Some(rcpt_to) = rcpt_to else {
                return Ok(Err(invalid("envelope", "envelope.rcptTo is invalid")));
            };
            if !own.contains(&normalize_address(&mail_from)) {
                return Ok(Err(set_error(
                    "forbiddenMailFrom",
                    "the envelope is not from one of your addresses",
                    &[],
                )));
            }
            (mail_from, rcpt_to)
        }
    };
    if rcpt_to.is_empty() {
        return Ok(Err(set_error(
            "noRecipients",
            "the email has no recipients",
            &[],
        )));
    }
    if rcpt_to.len() > MAX_RECIPIENTS {
        let mut error = set_error(
            "tooManyRecipients",
            format!("at most {MAX_RECIPIENTS} recipients"),
            &[],
        );
        error["maxRecipients"] = json!(MAX_RECIPIENTS);
        return Ok(Err(error));
    }

    // The sender's copy keeps Bcc; the one that leaves must not.
    let raw = ctx.mail.email_raw(ctx.account.org_id, &record).await?;
    let outgoing = rp_mime::remove_header(&raw, "Bcc");
    let envelope = SubmitEnvelope {
        mail_from: mail_from.clone(),
        rcpt_to: rcpt_to.clone(),
    };
    // From here until the submission is recorded, any way out but a
    // refusal or `NotQueued` may leave the message in the queue: `submit`
    // refuses (`Submission`, `Attachment`, `RateLimited`) and fails with
    // `NotQueued` only before it queues, and any other error of its may be
    // the queue's, made after the message was stored.
    *queued = Queued::Unknown;
    let submitted = match ctx
        .mail
        .submit(ctx.account, envelope, Arc::new(outgoing))
        .await
    {
        Ok(submitted) => submitted,
        Err(MailError::Submission(reason)) => {
            *queued = Queued::No;
            return Ok(Err(set_error("forbiddenToSend", reason, &[])));
        }
        // The refusal as data too (docs/attachments.md 3): clients name
        // files from `path`, never from `description`.
        Err(MailError::Attachment(refusal)) => {
            *queued = Queued::No;
            let mut error = set_error("forbiddenToSend", refusal.text(), &[]);
            error["attachmentRefusal"] = json!({
                "reason": refusal.kind.as_str(),
                "path": refusal.path,
            });
            return Ok(Err(error));
        }
        Err(MailError::RateLimited) => {
            *queued = Queued::No;
            let reason = "sending rate exceeded; try again later".to_owned();
            return Ok(Err(set_error("forbiddenToSend", reason, &[])));
        }
        // A failure before the queue: nothing was sent, so the client is
        // told so, as a SetError, not as a failed method (which may have
        // sent it).
        Err(MailError::NotQueued(error)) => {
            *queued = Queued::No;
            tracing::error!(account = %ctx.account.id, %error, "a send failed before it was queued");
            let reason = "the server failed before sending; nothing was sent".to_owned();
            return Ok(Err(set_error("serverFail", reason, &[])));
        }
        Err(error) => return Err(error.into()),
    };

    let send_at = unix_now();
    let envelope_json = json!({
        "mailFrom": { "email": mail_from, "parameters": null },
        "rcptTo": rcpt_to
            .iter()
            .map(|email| json!({ "email": email, "parameters": null }))
            .collect::<Vec<_>>(),
    });
    // Accepted means queued: the outbound engine owns delivery from here.
    let delivery: Map<String, Value> = rcpt_to
        .iter()
        .map(|email| {
            let status = json!({
                "smtpReply": "250 2.0.0 Accepted for delivery",
                "delivered": "queued",
                "displayed": "unknown",
            });
            (email.clone(), status)
        })
        .collect();
    let id = ctx
        .mail
        .record_submission(NewSubmission {
            account_id: ctx.account.id,
            email_id: record.id,
            identity: identity.address.clone(),
            envelope: envelope_json.to_string(),
            send_at,
            delivery: Value::Object(delivery).to_string(),
            outbound_id: submitted.id,
        })
        .await?;
    *queued = Queued::No;
    let created = json!({
        "id": ids::submission(id),
        "threadId": ids::thread(record.id),
        "sendAt": rp_mime::timestamp_rfc3339(send_at),
        "undoStatus": "final",
    });
    Ok(Ok((created, ids::email(record.id))))
}
