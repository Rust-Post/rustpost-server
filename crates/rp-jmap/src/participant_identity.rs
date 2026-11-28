//! `ParticipantIdentity/get` and `/set` (docs/calendar.md section 5.6):
//! one identity per address of the viewing user, also in shared accounts.

use crate::calendar_event::mine;
use crate::ids;
use crate::request::{Args, Ctx, MethodResult, null_if_empty, opt_ids, opt_object, set_error};
use serde_json::{Map, Value, json};

pub(crate) async fn get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    let owner = ctx.calendar_account(args)?;
    let ids = opt_ids(args, "ids")?;
    let addresses = mine(ctx).await?;
    let identities = ctx.mail.identities(ctx.account).await?;
    let mut all = Vec::new();
    for (i, address) in addresses.iter().enumerate() {
        let name = identities
            .iter()
            .find(|identity| rp_core::normalize_address(&identity.address) == *address)
            .map(|identity| identity.name.clone())
            .unwrap_or_else(|| ctx.account.display_name.clone());
        all.push(json!({
            "id": ids::participant_identity(address),
            "name": name,
            "calendarAddress": rp_ical::value::mailto(address),
            "isDefault": i == 0,
        }));
    }
    let (list, not_found): (Vec<Value>, Vec<Value>) = match ids {
        None => (all, Vec::new()),
        Some(ids) => {
            let mut found = Vec::new();
            let mut missing = Vec::new();
            for id in ids {
                match all.iter().find(|identity| identity["id"] == json!(id)) {
                    Some(identity) => found.push(identity.clone()),
                    None => missing.push(json!(id)),
                }
            }
            (found, missing)
        }
    };
    Ok(json!({
        "accountId": owner.id.to_string(),
        "state": "0",
        "list": list,
        "notFound": not_found,
    }))
}

pub(crate) async fn set(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    let owner = ctx.calendar_account(args)?;
    let forbidden = || {
        set_error(
            "forbidden",
            "participant identities come from your addresses",
            &[],
        )
    };
    let create = opt_object(args, "create")?;
    let update = opt_object(args, "update")?;
    let destroy = opt_ids(args, "destroy")?.unwrap_or_default();
    let refuse = |keys: Vec<String>| -> Map<String, Value> {
        keys.into_iter().map(|k| (k, forbidden())).collect()
    };
    Ok(json!({
        "accountId": owner.id.to_string(),
        "oldState": "0",
        "newState": "0",
        "created": null,
        "updated": null,
        "destroyed": null,
        "notCreated": null_if_empty(refuse(create.keys().cloned().collect())),
        "notUpdated": null_if_empty(refuse(update.keys().cloned().collect())),
        "notDestroyed": null_if_empty(refuse(destroy)),
    }))
}
