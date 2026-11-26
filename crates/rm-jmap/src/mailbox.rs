//! `Mailbox/get`, plus `Thread/get` and `Identity/get`, which are as small.

use crate::ids;
use crate::request::{Args, Ctx, MethodError, MethodResult, into_map, opt_ids, properties, select};
use rm_mail::{MailError, Mailbox};
use serde_json::{Map, Value, json};

const MAILBOX_PROPERTIES: &[&str] = &[
    "id",
    "name",
    "parentId",
    "role",
    "sortOrder",
    "totalEmails",
    "unreadEmails",
    "totalThreads",
    "unreadThreads",
    "myRights",
    "isSubscribed",
];

const THREAD_PROPERTIES: &[&str] = &["id", "emailIds"];

const IDENTITY_PROPERTIES: &[&str] = &[
    "id",
    "name",
    "email",
    "replyTo",
    "bcc",
    "textSignature",
    "htmlSignature",
    "mayDelete",
];

/// Mailbox counts move with every email change, and flag changes are only
/// logged as email changes, so the mailbox state follows both. Both come
/// from the account's one sequence, so the larger is the newer.
pub(crate) async fn mailbox_state(ctx: &Ctx<'_>) -> Result<String, MailError> {
    let account = ctx.account.id;
    let mailbox = ctx.mail.state(account, "mailbox").await?;
    let email = ctx.mail.state(account, "email").await?;
    Ok(mailbox.max(email).to_string())
}

pub(crate) async fn email_state(ctx: &Ctx<'_>) -> Result<String, MailError> {
    Ok(ctx.mail.state(ctx.account.id, "email").await?.to_string())
}

/// Well-known folders first, in the order people expect them.
fn sort_order(role: Option<&str>) -> u32 {
    match role {
        Some("inbox") => 1,
        Some("drafts") => 2,
        Some("sent") => 3,
        Some("archive") => 4,
        Some("junk") => 5,
        Some("trash") => 6,
        _ => 10,
    }
}

fn mailbox_object(mailbox: &Mailbox) -> Map<String, Value> {
    let rights = [
        "mayReadItems",
        "mayAddItems",
        "mayRemoveItems",
        "maySetSeen",
        "maySetKeywords",
        "mayCreateChild",
        "mayRename",
        "mayDelete",
        "maySubmit",
    ]
    .into_iter()
    .map(|right| (right.to_owned(), Value::Bool(true)))
    .collect::<Map<_, _>>();
    // Every email is its own thread in v1, so thread counts equal email
    // counts. Unread counts the store's unseen counter, which includes
    // drafts (RFC 8621 leaves `$draft` emails out).
    let object = json!({
        "id": ids::mailbox(mailbox.id),
        "name": mailbox.name,
        "parentId": null,
        "role": mailbox.role,
        "sortOrder": sort_order(mailbox.role.as_deref()),
        "totalEmails": mailbox.total,
        "unreadEmails": mailbox.unseen,
        "totalThreads": mailbox.total,
        "unreadThreads": mailbox.unseen,
        "myRights": rights,
        "isSubscribed": true,
    });
    into_map(object)
}

pub(crate) async fn get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let wanted = properties(args, "properties", MAILBOX_PROPERTIES)?;
    let ids = opt_ids(args, "ids")?;
    crate::check_get_limit(ids.as_deref())?;
    let state = mailbox_state(ctx).await?;
    let mailboxes = ctx.mail.mailboxes(ctx.account.id).await?;

    let (found, not_found): (Vec<_>, Vec<_>) = match ids {
        None => (mailboxes.iter().collect(), vec![]),
        Some(ids) => {
            let mut found = Vec::new();
            let mut not_found = Vec::new();
            for id in ids {
                match ids::parse_mailbox(&id).and_then(|n| mailboxes.iter().find(|m| m.id == n)) {
                    Some(mailbox) => found.push(mailbox),
                    None => not_found.push(id),
                }
            }
            (found, not_found)
        }
    };
    let list: Vec<Value> = found
        .into_iter()
        .map(|m| select(mailbox_object(m), wanted.as_deref()))
        .collect();
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "state": state,
        "list": list,
        "notFound": not_found,
    }))
}

pub(crate) async fn thread_get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let wanted = properties(args, "properties", THREAD_PROPERTIES)?;
    let Some(ids) = opt_ids(args, "ids")? else {
        return Err(MethodError::invalid("ids is required for Thread/get"));
    };
    crate::check_get_limit(Some(&ids))?;
    let state = email_state(ctx).await?;
    let mut list = Vec::new();
    let mut not_found = Vec::new();
    for id in ids {
        let email = match ids::parse_thread(&id) {
            Some(n) => ctx.mail.email(ctx.account.id, n).await?,
            None => None,
        };
        match email {
            Some(email) => {
                let object = json!({ "id": id, "emailIds": [ids::email(email.id)] });
                list.push(select(into_map(object), wanted.as_deref()));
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

pub(crate) async fn identity_get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let wanted = properties(args, "properties", IDENTITY_PROPERTIES)?;
    let ids = opt_ids(args, "ids")?;
    crate::check_get_limit(ids.as_deref())?;
    let identity = json!({
        "id": ids::IDENTITY,
        "name": ctx.account.display_name,
        "email": ctx.account.login,
        "replyTo": null,
        "bcc": null,
        "textSignature": "",
        "htmlSignature": "",
        "mayDelete": false,
    });
    let (found, not_found): (Vec<String>, Vec<String>) = match ids {
        None => (vec![ids::IDENTITY.to_owned()], vec![]),
        Some(ids) => ids.into_iter().partition(|id| id == ids::IDENTITY),
    };
    let list: Vec<Value> = found
        .iter()
        .map(|_| select(into_map(identity.clone()), wanted.as_deref()))
        .collect();
    // The identity only changes with the account, which v1 cannot edit.
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "state": "0",
        "list": list,
        "notFound": not_found,
    }))
}
