//! `Identity/get` and `Identity/set` (RFC 8621 §6): one identity per
//! address of the account. Addresses come from the admin, so identities
//! can be changed but not created or destroyed here.

use crate::ids;
use crate::request::{
    Args, Ctx, MethodError, MethodResult, check_if_in_state, into_map, null_if_empty, opt_ids,
    opt_object, properties, select, set_error,
};
use rp_mail::{Identity, MailError};
use serde_json::{Map, Value, json};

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

const MAX_NAME_CHARS: usize = 256;
const MAX_SIGNATURE_BYTES: usize = 64 * 1024;

pub(crate) async fn identity_state(ctx: &Ctx<'_>) -> Result<String, MailError> {
    Ok(ctx
        .mail
        .state(ctx.account.id, "identity")
        .await?
        .to_string())
}

fn identity_object(identity: &Identity) -> Map<String, Value> {
    into_map(json!({
        "id": ids::identity(&identity.address),
        "name": identity.name,
        "email": identity.address,
        "replyTo": null,
        "bcc": null,
        "textSignature": identity.text_signature,
        "htmlSignature": identity.html_signature,
        "mayDelete": false,
    }))
}

/// The account's identity with this JMAP id, if any.
pub(crate) fn find<'a>(identities: &'a [Identity], id: &str) -> Option<&'a Identity> {
    identities
        .iter()
        .find(|identity| ids::identity(&identity.address) == id)
}

pub(crate) async fn get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let wanted = properties(args, "properties", IDENTITY_PROPERTIES)?;
    let ids = opt_ids(args, "ids")?;
    crate::check_get_limit(ids.as_deref())?;
    let state = identity_state(ctx).await?;
    let identities = ctx.mail.identities(ctx.account).await?;
    let (found, not_found): (Vec<&Identity>, Vec<String>) = match ids {
        None => (identities.iter().collect(), vec![]),
        Some(ids) => {
            let mut found = Vec::new();
            let mut not_found = Vec::new();
            for id in ids {
                match find(&identities, &id) {
                    Some(identity) => found.push(identity),
                    None => not_found.push(id),
                }
            }
            (found, not_found)
        }
    };
    let list: Vec<Value> = found
        .into_iter()
        .map(|identity| select(identity_object(identity), wanted.as_deref()))
        .collect();
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "state": state,
        "list": list,
        "notFound": not_found,
    }))
}

pub(crate) async fn set(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let old_state = identity_state(ctx).await?;
    check_if_in_state(args, &old_state)?;
    let create = opt_object(args, "create")?;
    let update = opt_object(args, "update")?;
    let destroy = opt_ids(args, "destroy")?.unwrap_or_default();
    if create.len() + update.len() + destroy.len() > crate::MAX_OBJECTS_IN_SET {
        return Err(MethodError::new(
            "requestTooLarge",
            format!(
                "at most {} objects per Identity/set",
                crate::MAX_OBJECTS_IN_SET
            ),
        ));
    }

    let not_created: Map<String, Value> = create
        .keys()
        .map(|key| {
            let error = set_error("forbidden", "addresses are managed by the admin", &[]);
            (key.clone(), error)
        })
        .collect();
    let not_destroyed: Map<String, Value> = destroy
        .into_iter()
        .map(|id| {
            let error = set_error("forbidden", "addresses are managed by the admin", &[]);
            (id, error)
        })
        .collect();

    let identities = ctx.mail.identities(ctx.account).await?;
    let mut updated = Map::new();
    let mut not_updated = Map::new();
    for (id, patch) in update {
        let Some(identity) = find(&identities, &id) else {
            not_updated.insert(id, set_error("notFound", "no such identity", &[]));
            continue;
        };
        match apply_patch(identity, &patch) {
            Ok(changed) => {
                if changed != *identity {
                    ctx.mail.save_identity(ctx.account, changed).await?;
                }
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
        "newState": identity_state(ctx).await?,
        "created": null,
        "updated": null_if_empty(updated),
        "destroyed": null,
        "notCreated": null_if_empty(not_created),
        "notUpdated": null_if_empty(not_updated),
        "notDestroyed": null_if_empty(not_destroyed),
    }))
}

/// `name`, `textSignature` and `htmlSignature` can change; nothing else.
fn apply_patch(identity: &Identity, patch: &Value) -> Result<Identity, Value> {
    let Value::Object(patch) = patch else {
        return Err(set_error("invalidPatch", "a patch must be an object", &[]));
    };
    let mut changed = identity.clone();
    for (key, value) in patch {
        let (target, limit_ok): (&mut String, fn(&str) -> bool) = match key.as_str() {
            "name" => (&mut changed.name, |v| {
                v.chars().count() <= MAX_NAME_CHARS && !v.chars().any(char::is_control)
            }),
            "textSignature" => (&mut changed.text_signature, |v| {
                v.len() <= MAX_SIGNATURE_BYTES
            }),
            "htmlSignature" => (&mut changed.html_signature, |v| {
                v.len() <= MAX_SIGNATURE_BYTES
            }),
            _ => {
                return Err(set_error(
                    "invalidProperties",
                    "only name, textSignature and htmlSignature can change",
                    &[key.as_str()],
                ));
            }
        };
        // `null` resets to the default, which is empty for all three.
        let value = match value {
            Value::String(value) => value.as_str(),
            Value::Null => "",
            _ => {
                return Err(set_error(
                    "invalidProperties",
                    format!("{key} must be a string"),
                    &[key.as_str()],
                ));
            }
        };
        if !limit_ok(value) {
            return Err(set_error(
                "invalidProperties",
                format!("{key} is too long or has control characters"),
                &[key.as_str()],
            ));
        }
        *target = value.to_owned();
    }
    Ok(changed)
}
