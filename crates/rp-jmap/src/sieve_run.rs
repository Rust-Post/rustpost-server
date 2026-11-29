//! `SieveRun/get` and `/set`: running one rule on a folder (RustPost,
//! `https://rustpost.org/ns/jmap/sieve`; docs/sieve.md sections 3.10 and
//! 5.4). The job itself is `rp-mail`'s.

use crate::ids;
use crate::request::{
    Args, Ctx, MethodError, MethodResult, check_if_in_state, opt_ids, opt_object, properties,
    select, set_error,
};
use crate::sieve::invalid_sieve;
use rp_mail::sieve::{RunMeta, RunRefusal};
use serde_json::{Map, Value, json};

const PROPERTIES: &[&str] = &[
    "id",
    "mailboxId",
    "name",
    "state",
    "total",
    "processed",
    "matched",
    "error",
    "createdAt",
    "finishedAt",
];
const MAX_NAME_CHARS: usize = rp_mail::sieve::MAX_RUN_NAME;

async fn state(ctx: &Ctx<'_>) -> Result<String, MethodError> {
    Ok(ctx.mail.run_state(ctx.account).await?.to_string())
}

fn utc(seconds: i64) -> Value {
    json!(rp_mime::timestamp_rfc3339(seconds))
}

fn object(run: &RunMeta) -> Map<String, Value> {
    let mut object = Map::new();
    object.insert("id".into(), json!(ids::run(run.id)));
    object.insert("mailboxId".into(), json!(ids::mailbox(run.mailbox_id)));
    object.insert("name".into(), json!(run.name));
    object.insert("state".into(), json!(run.state.as_str()));
    object.insert("total".into(), json!(run.total));
    object.insert("processed".into(), json!(run.processed));
    object.insert("matched".into(), json!(run.matched));
    object.insert("error".into(), json!(run.error));
    object.insert("createdAt".into(), utc(run.created_at));
    object.insert(
        "finishedAt".into(),
        run.finished_at.map_or(Value::Null, utc),
    );
    object
}

pub(crate) async fn get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    crate::sieve::policy(ctx, args).await?;
    let ids = opt_ids(args, "ids")?;
    crate::check_get_limit(ids.as_deref())?;
    let wanted = properties(args, "properties", PROPERTIES)?;
    let state = state(ctx).await?;
    let mut list = Vec::new();
    let mut not_found = Vec::new();
    match ids {
        None => {
            // The last 7 days, newest first.
            let runs = ctx.mail.runs(ctx.account).await?;
            list.extend(
                runs.iter()
                    .map(|run| select(object(run), wanted.as_deref())),
            );
        }
        Some(ids) => {
            for id in ids {
                let run = match ids::parse_run(&id) {
                    Some(n) => ctx.mail.run(ctx.account, n).await?,
                    None => None,
                };
                match run {
                    Some(run) => list.push(select(object(&run), wanted.as_deref())),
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

/// The mailbox, name and script a create asks for; `Err` is its SetError.
fn read_create(object: &Value) -> Result<(i64, String, String), Value> {
    let Value::Object(object) = object else {
        return Err(set_error("invalidProperties", "not an object", &[]));
    };
    if let Some(other) = object
        .keys()
        .find(|k| !matches!(k.as_str(), "mailboxId" | "name" | "script"))
    {
        return Err(set_error(
            "invalidProperties",
            format!("{other} cannot be set"),
            &[other],
        ));
    }
    let text = |key: &str| object.get(key).and_then(Value::as_str);
    let mailbox = text("mailboxId")
        .and_then(ids::parse_mailbox)
        .ok_or_else(|| set_error("invalidProperties", "no such mailbox", &["mailboxId"]))?;
    let name = text("name")
        .filter(|n| !n.is_empty() && n.chars().count() <= MAX_NAME_CHARS)
        .ok_or_else(|| {
            set_error(
                "invalidProperties",
                "a name is 1 to 255 characters",
                &["name"],
            )
        })?;
    let script = text("script")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| set_error("invalidProperties", "script is required", &["script"]))?;
    Ok((mailbox, name.to_owned(), script.to_owned()))
}

fn refusal_error(refusal: RunRefusal, max_bytes: u64) -> Value {
    match refusal {
        RunRefusal::Invalid(errors) => invalid_sieve(&errors),
        RunRefusal::NotAllowed(found) => {
            let diagnostics: Vec<Value> = found
                .iter()
                .map(|f| {
                    json!({ "line": f.line, "column": f.column,
                            "code": "not_allowed_in_run", "message": f.message })
                })
                .collect();
            let description = found
                .first()
                .map(|f| format!("line {}, column {}: {}", f.line, f.column, f.message))
                .unwrap_or_default();
            json!({ "type": "invalidSieve", "description": description,
                    "rustpostDiagnostics": diagnostics })
        }
        RunRefusal::InvalidName => set_error(
            "invalidProperties",
            "a name is 1 to 255 characters",
            &["name"],
        ),
        RunRefusal::UnknownMailbox => {
            set_error("invalidProperties", "no such mailbox", &["mailboxId"])
        }
        RunRefusal::Busy => set_error(
            "overQuota",
            "a run is already queued or running for this account",
            &[],
        ),
        RunRefusal::TooLarge => set_error(
            "tooLarge",
            format!("scripts can be at most {max_bytes} bytes"),
            &["script"],
        ),
        RunRefusal::Disabled => set_error(
            "forbidden",
            "mail filters are off or paused for this account",
            &[],
        ),
    }
}

pub(crate) async fn set(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    let policy = crate::sieve::policy(ctx, args).await?;
    let old_state = state(ctx).await?;
    check_if_in_state(args, &old_state)?;
    let create = opt_object(args, "create")?;
    let update = opt_object(args, "update")?;
    let destroy = opt_ids(args, "destroy")?.unwrap_or_default();

    let mut created = Map::new();
    let mut not_created = Map::new();
    for (creation_id, object) in &create {
        if let Some(suspension) = &policy.suspended {
            let reason = suspension
                .reason
                .clone()
                .filter(|r| !r.is_empty())
                .unwrap_or_else(|| "an administrator paused your mail filters".into());
            not_created.insert(creation_id.clone(), set_error("forbidden", reason, &[]));
            continue;
        }
        let (mailbox, name, script) = match read_create(object) {
            Ok(parts) => parts,
            Err(error) => {
                not_created.insert(creation_id.clone(), error);
                continue;
            }
        };
        if script.len() as u64 > policy.max_script_bytes {
            not_created.insert(
                creation_id.clone(),
                refusal_error(RunRefusal::TooLarge, policy.max_script_bytes),
            );
            continue;
        }
        match ctx
            .mail
            .start_run(ctx.account, mailbox, &name, &script)
            .await?
        {
            Ok(run) => {
                ctx.record_created(creation_id, &ids::run(run.id));
                created.insert(
                    creation_id.clone(),
                    json!({ "id": ids::run(run.id), "state": run.state.as_str(), "total": run.total }),
                );
            }
            Err(refusal) => {
                not_created.insert(
                    creation_id.clone(),
                    refusal_error(refusal, policy.max_script_bytes),
                );
            }
        }
    }
    let not_updated: Map<String, Value> = update
        .keys()
        .map(|id| {
            (
                id.clone(),
                set_error("forbidden", "runs cannot be changed", &[]),
            )
        })
        .collect();
    let mut destroyed = Vec::new();
    let mut not_destroyed = Map::new();
    for id in destroy {
        let found = match ids::parse_run(&id) {
            Some(run) => ctx.mail.cancel_run(ctx.account, run).await?,
            None => false,
        };
        if found {
            destroyed.push(json!(id));
        } else {
            not_destroyed.insert(id, set_error("notFound", "no such run", &[]));
        }
    }
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "oldState": old_state,
        "newState": state(ctx).await?,
        "created": crate::request::null_if_empty(created),
        "updated": null,
        "destroyed": if destroyed.is_empty() { Value::Null } else { json!(destroyed) },
        "notCreated": crate::request::null_if_empty(not_created),
        "notUpdated": crate::request::null_if_empty(not_updated),
        "notDestroyed": crate::request::null_if_empty(not_destroyed),
    }))
}
