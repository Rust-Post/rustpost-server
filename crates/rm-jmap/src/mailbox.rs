//! `Mailbox/get` and `Mailbox/set`, plus `Thread/get` and `Identity/get`,
//! which are as small.
//!
//! JMAP sees the folder tree as `name` (one segment) and `parentId`; the
//! store keeps the full `/`-joined path for IMAP, and `rm-mail` keeps the
//! two in step.

use crate::email::{null_if_empty, set_error};
use crate::ids;
use crate::request::{
    Args, Ctx, MethodError, MethodResult, into_map, opt_bool, opt_ids, properties, select,
};
use rm_core::MailboxId;
use rm_mail::{MailError, Mailbox, MailboxChange, Refusal};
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
    // Role mailboxes cannot be renamed, moved or destroyed; everything
    // else is the owner's to do.
    let fixed = mailbox.role.is_some();
    let rights = [
        ("mayReadItems", true),
        ("mayAddItems", true),
        ("mayRemoveItems", true),
        ("maySetSeen", true),
        ("maySetKeywords", true),
        ("mayCreateChild", true),
        ("mayRename", !fixed),
        ("mayDelete", !fixed),
        ("maySubmit", true),
    ]
    .into_iter()
    .map(|(right, allowed)| (right.to_owned(), Value::Bool(allowed)))
    .collect::<Map<_, _>>();
    // Every email is its own thread in v1, so thread counts equal email
    // counts. Unread counts the store's unseen counter, which includes
    // drafts (RFC 8621 leaves `$draft` emails out).
    let object = json!({
        "id": ids::mailbox(mailbox.id),
        "name": mailbox.leaf(),
        "parentId": mailbox.parent_id.map(ids::mailbox),
        "role": mailbox.role,
        "sortOrder": sort_order(mailbox.role.as_deref()),
        "totalEmails": mailbox.total,
        "unreadEmails": mailbox.unseen,
        "totalThreads": mailbox.total,
        "unreadThreads": mailbox.unseen,
        "myRights": rights,
        "isSubscribed": mailbox.subscribed,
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

/// The SetError for a refused mailbox change.
fn mailbox_refusal(why: Refusal) -> Value {
    match why {
        Refusal::NameTaken => set_error(
            "invalidProperties",
            "a sibling already has this name",
            Some("name"),
        ),
        Refusal::InvalidName => set_error(
            "invalidProperties",
            "names are 1 to 255 characters, without / or control characters",
            Some("name"),
        ),
        Refusal::NoMailbox => set_error("invalidProperties", "no such parent", Some("parentId")),
        Refusal::ParentCycle => set_error(
            "invalidProperties",
            "a mailbox cannot move under itself",
            Some("parentId"),
        ),
        Refusal::RoleMailbox => set_error(
            "forbidden",
            "mailboxes with a role cannot be renamed, moved or destroyed",
            None,
        ),
        Refusal::HasChild => set_error("mailboxHasChild", "the mailbox has children", None),
        Refusal::HasEmail => set_error("mailboxHasEmail", "the mailbox holds email", None),
        Refusal::NoMailboxes | Refusal::TooManyKeywords => {
            set_error("invalidProperties", "not a mailbox change", None)
        }
    }
}

/// The per-object outcome of a store call: refusals and missing objects are
/// the client's SetError, anything else fails the whole method.
fn outcome<T>(result: Result<T, MailError>) -> Result<Result<T, Value>, MethodError> {
    match result {
        Ok(value) => Ok(Ok(value)),
        Err(error) => match error.refusal() {
            Some(why) => Ok(Err(mailbox_refusal(why))),
            None if error.is_not_found() => Ok(Err(set_error("notFound", "no such mailbox", None))),
            None => Err(error.into()),
        },
    }
}

/// A `parentId` value: null, an id, or `#k` for a mailbox created earlier
/// in the same call. `Err` is the SetError.
fn parent_id(
    value: &Value,
    created: &Map<String, Value>,
) -> Result<Option<Option<MailboxId>>, Value> {
    let invalid = || set_error("invalidProperties", "no such parent", Some("parentId"));
    match value {
        Value::Null => Ok(Some(None)),
        Value::String(id) => {
            let id = match id.strip_prefix('#') {
                Some(reference) => created
                    .get(reference)
                    .and_then(|object| object["id"].as_str())
                    .ok_or_else(invalid)?,
                None => id.as_str(),
            };
            ids::parse_mailbox(id)
                .map(|id| Some(Some(id)))
                .ok_or_else(invalid)
        }
        _ => Err(invalid()),
    }
}

/// The creation id a `parentId` waits for, if it is a reference.
fn pending_parent(object: &Value) -> Option<&str> {
    object.get("parentId")?.as_str()?.strip_prefix('#')
}

/// Reads a create or update object. Only `name`, `parentId` and
/// `isSubscribed` can be set; `role` may be given only as null.
fn mailbox_change(
    object: &Value,
    created: &Map<String, Value>,
    creating: bool,
) -> Result<MailboxChange, Value> {
    let Value::Object(object) = object else {
        return Err(set_error("invalidArguments", "expected an object", None));
    };
    let mut change = MailboxChange::default();
    for (key, value) in object {
        match key.as_str() {
            "name" => match value {
                Value::String(name) => change.name = Some(name.clone()),
                _ => {
                    return Err(set_error(
                        "invalidProperties",
                        "name must be a string",
                        Some(key),
                    ));
                }
            },
            "parentId" => change.parent_id = parent_id(value, created)?,
            "isSubscribed" => match value {
                Value::Bool(subscribed) => change.subscribed = Some(*subscribed),
                _ => {
                    return Err(set_error(
                        "invalidProperties",
                        "isSubscribed must be a boolean",
                        Some(key),
                    ));
                }
            },
            "role" if creating && value.is_null() => {}
            _ => {
                return Err(set_error(
                    "invalidProperties",
                    "only name, parentId and isSubscribed can be set",
                    Some(key),
                ));
            }
        }
    }
    if creating && change.name.is_none() {
        return Err(set_error(
            "invalidProperties",
            "name is required",
            Some("name"),
        ));
    }
    Ok(change)
}

pub(crate) async fn set(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let old_state = mailbox_state(ctx).await?;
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
    let remove_emails = opt_bool(args, "onDestroyRemoveEmails")?;
    if create.len() + update.len() + destroy.len() > crate::MAX_OBJECTS_IN_SET {
        return Err(MethodError::new(
            "requestTooLarge",
            format!(
                "at most {} objects per Mailbox/set",
                crate::MAX_OBJECTS_IN_SET
            ),
        ));
    }
    let account = ctx.account.id;

    // A child may name a parent created in the same call, in any order:
    // each pass creates what is ready, until nothing more can be.
    let mut created = Map::new();
    let mut not_created = Map::new();
    let mut waiting: Vec<(String, Value)> = create.into_iter().collect();
    while !waiting.is_empty() {
        let pending: std::collections::HashSet<String> =
            waiting.iter().map(|(key, _)| key.clone()).collect();
        let mut later = Vec::new();
        let mut progressed = false;
        for (key, object) in waiting {
            if let Some(parent) = pending_parent(&object)
                && pending.contains(parent)
                && !created.contains_key(parent)
                && !not_created.contains_key(parent)
            {
                later.push((key, object));
                continue;
            }
            progressed = true;
            let change = match mailbox_change(&object, &created, true) {
                Ok(change) => change,
                Err(error) => {
                    not_created.insert(key, error);
                    continue;
                }
            };
            let name = change.name.clone().unwrap_or_default();
            let parent = change.parent_id.flatten();
            let subscribed = change.subscribed.unwrap_or(true);
            let result = ctx
                .mail
                .create_mailbox(account, parent, &name, subscribed)
                .await;
            match outcome(result)? {
                Ok(mailbox) => {
                    created.insert(key, Value::Object(mailbox_object(&mailbox)));
                }
                Err(error) => {
                    not_created.insert(key, error);
                }
            }
        }
        if !progressed {
            // Only references in a cycle are left.
            for (key, _) in later {
                not_created.insert(
                    key,
                    set_error("invalidProperties", "no such parent", Some("parentId")),
                );
            }
            break;
        }
        waiting = later;
    }

    let mut updated = Map::new();
    let mut not_updated = Map::new();
    for (id, patch) in update {
        let change = match mailbox_change(&patch, &created, false) {
            Ok(change) => change,
            Err(error) => {
                not_updated.insert(id, error);
                continue;
            }
        };
        let Some(mailbox) = ids::parse_mailbox(&id) else {
            not_updated.insert(id, set_error("notFound", "no such mailbox", None));
            continue;
        };
        match outcome(ctx.mail.update_mailbox(account, mailbox, change).await)? {
            Ok(_) => {
                updated.insert(id, Value::Null);
            }
            Err(error) => {
                not_updated.insert(id, error);
            }
        }
    }

    let mut destroyed = Vec::new();
    let mut not_destroyed = Map::new();
    for id in destroy {
        let Some(mailbox) = ids::parse_mailbox(&id) else {
            not_destroyed.insert(id, set_error("notFound", "no such mailbox", None));
            continue;
        };
        let result = ctx
            .mail
            .destroy_mailbox(account, mailbox, remove_emails)
            .await;
        match outcome(result)? {
            Ok(()) => destroyed.push(Value::String(id)),
            Err(error) => {
                not_destroyed.insert(id, error);
            }
        }
    }

    Ok(json!({
        "accountId": account.to_string(),
        "oldState": old_state,
        "newState": mailbox_state(ctx).await?,
        "created": null_if_empty(created),
        "updated": null_if_empty(updated),
        "destroyed": if destroyed.is_empty() { Value::Null } else { Value::Array(destroyed) },
        "notCreated": null_if_empty(not_created),
        "notUpdated": null_if_empty(not_updated),
        "notDestroyed": null_if_empty(not_destroyed),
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
