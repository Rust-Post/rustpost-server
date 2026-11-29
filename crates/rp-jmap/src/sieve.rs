//! `SieveScript/get`, `/query`, `/set` and `/validate` (RFC 9661, with the
//! RustPost additions of docs/sieve.md section 5.2).
//!
//! Every read and change goes through the `rp-mail` sieve API, which
//! ManageSieve uses too, so both see one model of scripts. Script content
//! is a blob, `H<id>-<modseq>`, served from the row.

use crate::ids;
use crate::request::{
    Args, Ctx, MethodError, MethodResult, check_if_in_state, opt_ids, opt_object, opt_uint, select,
    set_error,
};
use rp_mail::sieve::{FilterPolicy, PutScript, ScriptId, ScriptMeta, ScriptRefusal};
use serde_json::{Map, Value, json};

const PROPERTIES: &[&str] = &["id", "name", "blobId", "isActive"];
/// Read-only, and only with `https://rustpost.org/ns/jmap/sieve` in `using`.
const EXTRA_PROPERTIES: &[&str] = &[
    "size",
    "updatedAt",
    "isGenerated",
    "errorCount",
    "lastError",
    "lastErrorAt",
];
pub(crate) const MAX_NAME_OCTETS: usize = rp_mail::sieve::MAX_SCRIPT_NAME;
const MAX_QUERY_LIMIT: u64 = 100;

pub(crate) async fn state(ctx: &Ctx<'_>) -> Result<String, MethodError> {
    Ok(ctx.mail.script_state(ctx.account).await?.to_string())
}

/// The account's policy, or `accountNotSupportedByMethod` when filters
/// are off for it (section 5.1).
pub(crate) async fn policy(ctx: &Ctx<'_>, args: &Args) -> Result<FilterPolicy, MethodError> {
    ctx.check_account(args)?;
    let policy = ctx.mail.filter_policy(ctx.account).await?;
    if !policy.enabled {
        return Err(MethodError::new(
            "accountNotSupportedByMethod",
            "mail filters are turned off for this account",
        ));
    }
    Ok(policy)
}

fn utc(seconds: i64) -> Value {
    json!(rp_mime::timestamp_rfc3339(seconds))
}

pub(crate) fn script_object(meta: &ScriptMeta) -> Map<String, Value> {
    let mut object = Map::new();
    object.insert("id".into(), json!(ids::script(meta.id)));
    object.insert("name".into(), json!(meta.name));
    object.insert(
        "blobId".into(),
        json!(ids::script_blob(meta.id, meta.modseq)),
    );
    object.insert("isActive".into(), json!(meta.is_active));
    object.insert("size".into(), json!(meta.size));
    object.insert("updatedAt".into(), utc(meta.updated_at));
    object.insert("isGenerated".into(), json!(meta.generated));
    object.insert("errorCount".into(), json!(meta.error_count));
    object.insert("lastError".into(), json!(meta.last_error));
    object.insert(
        "lastErrorAt".into(),
        meta.last_error_at.map_or(Value::Null, utc),
    );
    object
}

/// `properties`, checked: the extra ones need the RustPost capability.
/// `None` asks for all that the request may see.
fn wanted_properties(ctx: &Ctx<'_>, args: &Args) -> Result<Vec<String>, MethodError> {
    let rustpost = ctx.using.rustpost_sieve;
    let Some(list) = opt_ids(args, "properties")? else {
        let mut all: Vec<String> = PROPERTIES.iter().map(|p| (*p).to_owned()).collect();
        if rustpost {
            all.extend(EXTRA_PROPERTIES.iter().map(|p| (*p).to_owned()));
        }
        return Ok(all);
    };
    for property in &list {
        let extra = EXTRA_PROPERTIES.contains(&property.as_str());
        if !PROPERTIES.contains(&property.as_str()) && !(extra && rustpost) {
            let hint = if extra {
                format!("{property} needs https://rustpost.org/ns/jmap/sieve in using")
            } else {
                format!("unknown property {property}")
            };
            return Err(MethodError::invalid(hint));
        }
    }
    Ok(list)
}

pub(crate) async fn get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    policy(ctx, args).await?;
    let ids = opt_ids(args, "ids")?;
    crate::check_get_limit(ids.as_deref())?;
    let wanted = wanted_properties(ctx, args)?;
    let state = state(ctx).await?;
    let scripts = ctx.mail.scripts(ctx.account).await?;
    let mut list = Vec::new();
    let mut not_found = Vec::new();
    match ids {
        None => list.extend(
            scripts
                .iter()
                .map(|meta| select(script_object(meta), Some(&wanted))),
        ),
        Some(ids) => {
            for id in ids {
                let meta =
                    ids::parse_script(&id).and_then(|n| scripts.iter().find(|meta| meta.id == n));
                match meta {
                    Some(meta) => list.push(select(script_object(meta), Some(&wanted))),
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

pub(crate) async fn query(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    policy(ctx, args).await?;
    let mut name_filter: Option<String> = None;
    let mut active_filter: Option<bool> = None;
    match args.get("filter") {
        None | Some(Value::Null) => {}
        Some(Value::Object(filter)) => {
            for (key, value) in filter {
                match (key.as_str(), value) {
                    ("name", Value::String(text)) => name_filter = Some(text.to_lowercase()),
                    ("isActive", Value::Bool(active)) => active_filter = Some(*active),
                    _ => {
                        return Err(MethodError::new(
                            "unsupportedFilter",
                            format!("cannot filter on {key} like that"),
                        ));
                    }
                }
            }
        }
        Some(_) => return Err(MethodError::invalid("filter must be an object")),
    }
    let mut sort: Vec<(String, bool)> = Vec::new();
    match args.get("sort") {
        None | Some(Value::Null) => {}
        Some(Value::Array(items)) => {
            for item in items {
                let property = item.get("property").and_then(Value::as_str);
                let ascending = item
                    .get("isAscending")
                    .and_then(Value::as_bool)
                    .unwrap_or(true);
                match property {
                    Some(p @ ("name" | "isActive")) => sort.push((p.to_owned(), ascending)),
                    _ => {
                        return Err(MethodError::new(
                            "unsupportedSort",
                            "scripts sort by name or isActive",
                        ));
                    }
                }
            }
        }
        Some(_) => return Err(MethodError::invalid("sort must be an array")),
    }
    let position = opt_uint(args, "position")?.unwrap_or(0);
    let limit = opt_uint(args, "limit")?
        .unwrap_or(MAX_QUERY_LIMIT)
        .min(MAX_QUERY_LIMIT);
    let calculate_total = matches!(args.get("calculateTotal"), Some(Value::Bool(true)));

    let state = state(ctx).await?;
    let mut scripts: Vec<ScriptMeta> = ctx
        .mail
        .scripts(ctx.account)
        .await?
        .into_iter()
        .filter(|meta| {
            name_filter
                .as_deref()
                .is_none_or(|text| meta.name.to_lowercase().contains(text))
                && active_filter.is_none_or(|active| meta.is_active == active)
        })
        .collect();
    // Without a sort, the store's order (by id) is the stable order.
    scripts.sort_by(|a, b| {
        for (property, ascending) in &sort {
            let order = match property.as_str() {
                "name" => a.name.cmp(&b.name),
                _ => a.is_active.cmp(&b.is_active),
            };
            let order = if *ascending { order } else { order.reverse() };
            if order.is_ne() {
                return order;
            }
        }
        a.id.cmp(&b.id)
    });
    let total = scripts.len();
    let ids: Vec<String> = scripts
        .iter()
        .skip(usize::try_from(position).unwrap_or(usize::MAX))
        .take(usize::try_from(limit).unwrap_or(usize::MAX))
        .map(|meta| ids::script(meta.id))
        .collect();
    let mut response = json!({
        "accountId": ctx.account.id.to_string(),
        "queryState": state,
        "canCalculateChanges": false,
        "position": position,
        "ids": ids,
        "limit": limit,
    });
    if calculate_total {
        response["total"] = json!(total);
    }
    Ok(response)
}

/// A diagnostic as JSON (section 5.6).
pub(crate) fn diagnostic(d: &rp_sieve::Diagnostic) -> Value {
    json!({
        "line": d.line,
        "column": d.column,
        "code": d.code.as_str(),
        "message": d.message,
    })
}

/// The `line L, column C: message` text of a diagnostic.
pub(crate) fn diagnostic_text(d: &rp_sieve::Diagnostic) -> String {
    format!("line {}, column {}: {}", d.line, d.column, d.message)
}

/// The `invalidSieve` SetError: the first error in `description`, all in
/// `rustpostDiagnostics`.
pub(crate) fn invalid_sieve(errors: &[rp_sieve::Diagnostic]) -> Value {
    let description = errors
        .first()
        .map(diagnostic_text)
        .unwrap_or_else(|| "the script does not compile".into());
    json!({
        "type": "invalidSieve",
        "description": description,
        "rustpostDiagnostics": errors.iter().take(10).map(diagnostic).collect::<Vec<_>>(),
    })
}

/// Script content from a blob id: an upload of this account or one of its
/// scripts' current content. `Err` is the SetError to answer.
pub(crate) async fn blob_text(ctx: &Ctx<'_>, blob_id: &str) -> Result<String, Value> {
    let bad = |why: &str| set_error("invalidProperties", why, &["blobId"]);
    let bytes = match crate::blob(ctx.mail, ctx.account, blob_id).await {
        Ok(Some(download)) => download.bytes,
        Ok(None) => return Err(bad("no such blob")),
        Err(error) => {
            tracing::error!(%error, "reading a script blob failed");
            return Err(set_error("serverFail", "internal server error", &[]));
        }
    };
    String::from_utf8(bytes).map_err(|_| bad("a script must be UTF-8 text"))
}

/// The SetError for a refused script change.
fn refusal_error(refusal: ScriptRefusal, policy: &FilterPolicy) -> Value {
    match refusal {
        ScriptRefusal::NameTaken { existing } => {
            let mut error = set_error(
                "alreadyExists",
                "a script with this name already exists",
                &["name"],
            );
            error["existingId"] = json!(ids::script(existing));
            error
        }
        ScriptRefusal::InvalidName => set_error(
            "invalidProperties",
            "a name is 1 to 512 octets without control characters",
            &["name"],
        ),
        ScriptRefusal::TooLarge => set_error(
            "tooLarge",
            format!("scripts can be at most {} bytes", policy.max_script_bytes),
            &[],
        ),
        ScriptRefusal::TooManyScripts => set_error(
            "overQuota",
            format!("at most {} scripts", policy.max_scripts),
            &[],
        ),
        ScriptRefusal::Invalid(errors) => invalid_sieve(&errors),
        ScriptRefusal::IsActive => set_error(
            "sieveIsActive",
            "the active script cannot be destroyed",
            &[],
        ),
        ScriptRefusal::NotFound => set_error("notFound", "no such script", &[]),
        ScriptRefusal::Disabled => set_error(
            "forbidden",
            "mail filters are turned off for this account",
            &[],
        ),
    }
}

fn suspended_error(policy: &FilterPolicy) -> Option<Value> {
    let suspension = policy.suspended.as_ref()?;
    let reason = suspension
        .reason
        .clone()
        .filter(|r| !r.is_empty())
        .unwrap_or_else(|| "an administrator paused your mail filters".into());
    Some(set_error("forbidden", reason, &[]))
}

/// RFC 9661 §2: 1 to 512 octets, none of U+0000–001F, U+007F–009F,
/// U+2028, U+2029.
pub(crate) fn valid_name(name: &str) -> bool {
    (1..=MAX_NAME_OCTETS).contains(&name.len())
        && !name.chars().any(
            |c| matches!(c, '\u{0}'..='\u{1f}' | '\u{7f}'..='\u{9f}' | '\u{2028}' | '\u{2029}'),
        )
}

/// The name and content a create or update asks for; `Err` is its SetError.
async fn read_object(
    ctx: &Ctx<'_>,
    object: &Value,
    creating: bool,
) -> Result<(Option<String>, Option<String>), Value> {
    let Value::Object(object) = object else {
        return Err(set_error("invalidProperties", "not an object", &[]));
    };
    let mut name = None;
    let mut blob = None;
    for (key, value) in object {
        match (key.as_str(), value) {
            ("name", Value::String(text)) => name = Some(text.clone()),
            ("name", Value::Null) if creating => {}
            ("blobId", Value::String(id)) => blob = Some(id.clone()),
            ("isActive", _) => {
                return Err(set_error(
                    "invalidProperties",
                    "isActive is set with onSuccessActivateScript",
                    &["isActive"],
                ));
            }
            (other, _) => {
                return Err(set_error(
                    "invalidProperties",
                    format!("{other} cannot be set"),
                    &[other],
                ));
            }
        }
    }
    if let Some(name) = &name
        && !valid_name(name)
    {
        return Err(set_error(
            "invalidProperties",
            "a name is 1 to 512 octets without control characters",
            &["name"],
        ));
    }
    let content = match blob {
        Some(id) => {
            let id = ctx.resolve_id(&id).unwrap_or(id);
            Some(blob_text(ctx, &id).await?)
        }
        None if creating => {
            return Err(set_error(
                "invalidProperties",
                "blobId is required",
                &["blobId"],
            ));
        }
        None => None,
    };
    Ok((name, content))
}

/// The id an activation argument names: a script id or `#creationId`.
fn activation_target(args: &Args) -> Result<Option<String>, MethodError> {
    match args.get("onSuccessActivateScript") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(id)) => Ok(Some(id.clone())),
        Some(_) => Err(MethodError::invalid(
            "onSuccessActivateScript must be an id",
        )),
    }
}

pub(crate) async fn set(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    let policy = policy(ctx, args).await?;
    let old_state = state(ctx).await?;
    check_if_in_state(args, &old_state)?;
    let create = opt_object(args, "create")?;
    let update = opt_object(args, "update")?;
    let destroy = opt_ids(args, "destroy")?.unwrap_or_default();
    if create.len() + update.len() + destroy.len() > crate::MAX_OBJECTS_IN_SET {
        return Err(MethodError::new(
            "requestTooLarge",
            format!(
                "at most {} objects per SieveScript/set",
                crate::MAX_OBJECTS_IN_SET
            ),
        ));
    }
    let activate = activation_target(args)?;
    let deactivate = match args.get("onSuccessDeactivateScript") {
        None | Some(Value::Null) => false,
        Some(Value::Bool(value)) => *value,
        Some(_) => {
            return Err(MethodError::invalid(
                "onSuccessDeactivateScript must be a boolean",
            ));
        }
    };
    let suspended = suspended_error(&policy);

    let mut created = Map::new();
    let mut not_created = Map::new();
    // Creation id to script id, for `#id` in onSuccessActivateScript.
    let mut created_ids: Vec<(String, ScriptId)> = Vec::new();
    for (creation_id, object) in &create {
        if let Some(error) = &suspended {
            not_created.insert(creation_id.clone(), error.clone());
            continue;
        }
        let (name, content) = match read_object(ctx, object, true).await {
            Ok(parts) => parts,
            Err(error) => {
                not_created.insert(creation_id.clone(), error);
                continue;
            }
        };
        let put = PutScript {
            id: None,
            name,
            content,
            activate: false,
        };
        match ctx.mail.put_script(ctx.account, put).await? {
            Ok((meta, _warnings)) => {
                ctx.record_created(creation_id, &ids::script(meta.id));
                created_ids.push((creation_id.clone(), meta.id));
                created.insert(
                    creation_id.clone(),
                    json!({
                        "id": ids::script(meta.id),
                        "blobId": ids::script_blob(meta.id, meta.modseq),
                        "isActive": meta.is_active,
                    }),
                );
            }
            Err(refusal) => {
                not_created.insert(creation_id.clone(), refusal_error(refusal, &policy));
            }
        }
    }

    let mut updated = Map::new();
    let mut not_updated = Map::new();
    for (id, object) in &update {
        if let Some(error) = &suspended {
            not_updated.insert(id.clone(), error.clone());
            continue;
        }
        let Some(script) = ids::parse_script(id) else {
            not_updated.insert(id.clone(), set_error("notFound", "no such script", &[]));
            continue;
        };
        let (name, content) = match read_object(ctx, object, false).await {
            Ok(parts) => parts,
            Err(error) => {
                not_updated.insert(id.clone(), error);
                continue;
            }
        };
        let changes_content = content.is_some();
        let put = PutScript {
            id: Some(script),
            name,
            content,
            activate: false,
        };
        match ctx.mail.put_script(ctx.account, put).await? {
            Ok((meta, _warnings)) => {
                let answer = if changes_content {
                    json!({ "blobId": ids::script_blob(meta.id, meta.modseq) })
                } else {
                    Value::Null
                };
                updated.insert(id.clone(), answer);
            }
            Err(refusal) => {
                not_updated.insert(id.clone(), refusal_error(refusal, &policy));
            }
        }
    }

    let mut destroyed = Vec::new();
    let mut not_destroyed = Map::new();
    for id in destroy {
        if let Some(error) = &suspended {
            not_destroyed.insert(id, error.clone());
            continue;
        }
        let Some(script) = ids::parse_script(&id) else {
            not_destroyed.insert(id, set_error("notFound", "no such script", &[]));
            continue;
        };
        match ctx.mail.delete_script(ctx.account, script).await? {
            Ok(()) => destroyed.push(json!(id)),
            Err(refusal) => {
                not_destroyed.insert(id, refusal_error(refusal, &policy));
            }
        }
    }

    // RFC 9661 §2.4: only when everything else succeeded; deactivation
    // first.
    let all_ok = not_created.is_empty() && not_updated.is_empty() && not_destroyed.is_empty();
    if all_ok && (deactivate || activate.is_some()) {
        if let Some(error) = &suspended {
            return Err(MethodError::new(
                "forbidden",
                error["description"].as_str().unwrap_or_default().to_owned(),
            ));
        }
        let before = active_script(ctx).await?;
        let mut activation_error = None;
        if deactivate
            && before.is_some()
            && let Err(refusal) = ctx.mail.activate_script(ctx.account, None).await?
        {
            activation_error = Some((None, refusal));
        }
        if let Some(target) = &activate
            && activation_error.is_none()
        {
            let script = ctx.resolve_id(target).and_then(|id| ids::parse_script(&id));
            match script {
                Some(script) => {
                    if let Err(refusal) =
                        ctx.mail.activate_script(ctx.account, Some(script)).await?
                    {
                        activation_error = Some((Some(target.clone()), refusal));
                    }
                }
                None => activation_error = Some((Some(target.clone()), ScriptRefusal::NotFound)),
            }
        }
        let after = active_script(ctx).await?;
        if before != after {
            for (script, active) in [(before, false), (after, true)] {
                let Some(script) = script else { continue };
                if let Some((creation_id, _)) = created_ids.iter().find(|(_, id)| *id == script) {
                    if let Some(Value::Object(object)) = created.get_mut(creation_id) {
                        object.insert("isActive".into(), json!(active));
                    }
                    continue;
                }
                let id = ids::script(script);
                match updated.get_mut(&id) {
                    Some(Value::Object(object)) => {
                        object.insert("isActive".into(), json!(active));
                    }
                    _ => {
                        updated.insert(id, json!({ "isActive": active }));
                    }
                }
            }
        }
        if let Some((target, refusal)) = activation_error {
            let id = target.unwrap_or_default();
            not_updated.insert(id, refusal_error(refusal, &policy));
        }
    }

    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "oldState": old_state,
        "newState": state(ctx).await?,
        "created": crate::request::null_if_empty(created),
        "updated": crate::request::null_if_empty(updated),
        "destroyed": if destroyed.is_empty() { Value::Null } else { json!(destroyed) },
        "notCreated": crate::request::null_if_empty(not_created),
        "notUpdated": crate::request::null_if_empty(not_updated),
        "notDestroyed": crate::request::null_if_empty(not_destroyed),
    }))
}

async fn active_script(ctx: &Ctx<'_>) -> Result<Option<ScriptId>, MethodError> {
    Ok(ctx
        .mail
        .scripts(ctx.account)
        .await?
        .iter()
        .find(|meta| meta.is_active)
        .map(|meta| meta.id))
}

pub(crate) async fn validate(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    policy(ctx, args).await?;
    let Some(Value::String(blob_id)) = args.get("blobId") else {
        return Err(MethodError::invalid("blobId is required"));
    };
    let blob_id = ctx.resolve_id(blob_id).unwrap_or_else(|| blob_id.clone());
    let content = match blob_text(ctx, &blob_id).await {
        Ok(content) => content,
        Err(error) => {
            return Err(MethodError::invalid(
                error["description"]
                    .as_str()
                    .unwrap_or("bad blob")
                    .to_owned(),
            ));
        }
    };
    let (error, warnings) = match ctx.mail.check_script(ctx.account, &content).await? {
        Ok(warnings) => (Value::Null, warnings),
        Err(errors) => (invalid_sieve(&errors), Vec::new()),
    };
    let mut response = json!({
        "accountId": ctx.account.id.to_string(),
        "error": error,
    });
    if ctx.using.rustpost_sieve {
        response["rustpostWarnings"] = warnings.iter().map(diagnostic).collect();
    }
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_rfc_9661() {
        assert!(valid_name("rustpost-rules"));
        assert!(valid_name("Año \"2026\" \\ rules"));
        assert!(valid_name(&"a".repeat(512)));
        assert!(!valid_name(&"a".repeat(513)));
        assert!(!valid_name(&"é".repeat(257)), "octets, not characters");
        assert!(!valid_name(""));
        for bad in [
            "a\u{0}",
            "a\tb",
            "a\u{7f}",
            "a\u{85}",
            "a\u{2028}",
            "a\u{2029}",
        ] {
            assert!(!valid_name(bad), "{bad:?}");
        }
    }
}
