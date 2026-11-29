//! `CryptoSettings/get` and `CryptoSettings/set` (docs/crypto.md section
//! 5.8): one object per account, `singleton`.

use crate::crypto_api::{CryptoError, Refusal, Settings, SettingsChange};
use crate::crypto_key::{kind_name, method_error, parse_kind, refusal_code, state};
use crate::request::{
    Args, Ctx, MethodResult, check_if_in_state, into_map, null_if_empty, opt_ids, opt_object,
    properties, select, set_error,
};
use serde_json::{Map, Value, json};

pub(crate) const KIND_SETTINGS: &str = rp_crypto::KIND_CRYPTO_SETTINGS;
const SINGLETON: &str = "singleton";
const UNLOCK_MINUTES: [u32; 4] = [5, 15, 60, 0];

const SETTINGS_PROPERTIES: &[&str] = &[
    "id",
    "defaultType",
    "signByDefault",
    "encryptByDefault",
    "autocryptSend",
    "autocryptCollect",
    "lookupWkd",
    "lookupKeyserver",
    "unlockMinutes",
    "smimeHideSubject",
];

fn settings_object(settings: &Settings) -> Map<String, Value> {
    into_map(json!({
        "id": SINGLETON,
        "defaultType": kind_name(settings.default_kind),
        "signByDefault": settings.sign_by_default,
        "encryptByDefault": settings.encrypt_by_default,
        "autocryptSend": settings.autocrypt_send,
        "autocryptCollect": settings.autocrypt_collect,
        "lookupWkd": settings.lookup_wkd,
        "lookupKeyserver": settings.lookup_keyserver,
        "unlockMinutes": settings.unlock_minutes,
        "smimeHideSubject": settings.smime_hide_subject,
    }))
}

pub(crate) async fn get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let wanted = properties(args, "properties", SETTINGS_PROPERTIES)?;
    let ids = opt_ids(args, "ids")?;
    crate::check_get_limit(ids.as_deref())?;
    let state = state(ctx, KIND_SETTINGS).await?;
    let settings = ctx
        .crypto()
        .settings(ctx.account)
        .await
        .map_err(method_error)?;
    let (found, not_found): (bool, Vec<String>) = match ids {
        None => (true, Vec::new()),
        Some(ids) => (
            ids.iter().any(|id| id == SINGLETON),
            ids.into_iter().filter(|id| id != SINGLETON).collect(),
        ),
    };
    let list: Vec<Value> = if found {
        vec![select(settings_object(&settings), wanted.as_deref())]
    } else {
        Vec::new()
    };
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "state": state,
        "list": list,
        "notFound": not_found,
    }))
}

fn invalid(property: &str, description: impl Into<String>) -> Value {
    set_error("invalidProperties", description, &[property])
}

fn parse_patch(patch: &Value) -> Result<SettingsChange, Value> {
    let Value::Object(patch) = patch else {
        return Err(set_error("invalidPatch", "a patch must be an object", &[]));
    };
    let mut change = SettingsChange::default();
    for (key, value) in patch {
        let flag = || {
            value
                .as_bool()
                .ok_or_else(|| invalid(key, format!("{key} must be a boolean")))
        };
        match key.as_str() {
            "id" if value == SINGLETON => {}
            "defaultType" => {
                change.default_kind = Some(
                    value
                        .as_str()
                        .and_then(parse_kind)
                        .ok_or_else(|| invalid(key, "defaultType is openpgp or smime"))?,
                );
            }
            "signByDefault" => change.sign_by_default = Some(flag()?),
            "encryptByDefault" => change.encrypt_by_default = Some(flag()?),
            "autocryptSend" => change.autocrypt_send = Some(flag()?),
            "autocryptCollect" => change.autocrypt_collect = Some(flag()?),
            "lookupWkd" => change.lookup_wkd = Some(flag()?),
            "lookupKeyserver" => change.lookup_keyserver = Some(flag()?),
            "smimeHideSubject" => change.smime_hide_subject = Some(flag()?),
            "unlockMinutes" => {
                change.unlock_minutes = Some(
                    value
                        .as_u64()
                        .and_then(|m| u32::try_from(m).ok())
                        .filter(|m| UNLOCK_MINUTES.contains(m))
                        .ok_or_else(|| invalid(key, "unlockMinutes is 5, 15, 60 or 0"))?,
                );
            }
            _ => return Err(invalid(key, format!("{key} cannot be changed"))),
        }
    }
    Ok(change)
}

pub(crate) async fn set(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let old_state = state(ctx, KIND_SETTINGS).await?;
    check_if_in_state(args, &old_state)?;
    let create = opt_object(args, "create")?;
    let update = opt_object(args, "update")?;
    let destroy = opt_ids(args, "destroy")?.unwrap_or_default();
    let forbidden = || set_error("forbidden", "the settings object always exists", &[]);
    let not_created: Map<String, Value> = create.keys().map(|k| (k.clone(), forbidden())).collect();
    let not_destroyed: Map<String, Value> =
        destroy.into_iter().map(|id| (id, forbidden())).collect();

    let mut updated = Map::new();
    let mut not_updated = Map::new();
    for (id, patch) in update {
        if id != SINGLETON {
            not_updated.insert(id, set_error("notFound", "the id is singleton", &[]));
            continue;
        }
        let change = match parse_patch(&patch) {
            Ok(change) => change,
            Err(error) => {
                not_updated.insert(id, error);
                continue;
            }
        };
        match ctx.crypto().set_settings(ctx.account, change).await {
            Ok(_) => {
                updated.insert(id, Value::Null);
            }
            Err(CryptoError::Refused(refusal @ Refusal::KeyserverDisabled)) => {
                let error = set_error("forbidden", refusal_code(&refusal), &["lookupKeyserver"]);
                not_updated.insert(id, error);
            }
            Err(CryptoError::Refused(refusal)) => {
                not_updated.insert(
                    id,
                    set_error("invalidProperties", refusal_code(&refusal), &[]),
                );
            }
            Err(error) => return Err(method_error(error)),
        }
    }

    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "oldState": old_state,
        "newState": state(ctx, KIND_SETTINGS).await?,
        "created": null,
        "updated": null_if_empty(updated),
        "destroyed": null,
        "notCreated": null_if_empty(not_created),
        "notUpdated": null_if_empty(not_updated),
        "notDestroyed": null_if_empty(not_destroyed),
    }))
}
