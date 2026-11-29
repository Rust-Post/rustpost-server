//! `VacationResponse/get` and `/set` (RFC 8621 §8, with the RustPost
//! `replyIntervalDays` of docs/sieve.md section 5.3). Out of office is one
//! object per account, id `singleton`, stored by `rp-mail`.

use crate::request::{
    Args, Ctx, MethodError, MethodResult, check_if_in_state, opt_ids, opt_object, select, set_error,
};
use rp_mail::sieve::{VacationChange, VacationRefusal, VacationResponse};
use serde_json::{Map, Value, json};

pub(crate) const SINGLETON: &str = "singleton";
const PROPERTIES: &[&str] = &[
    "id",
    "isEnabled",
    "fromDate",
    "toDate",
    "subject",
    "textBody",
    "htmlBody",
];
const EXTRA_PROPERTIES: &[&str] = &["replyIntervalDays"];
const MAX_SUBJECT_CHARS: usize = rp_mail::sieve::MAX_VACATION_SUBJECT;
const MAX_TEXT_BYTES: usize = rp_mail::sieve::MAX_VACATION_BODY;

async fn state(ctx: &Ctx<'_>) -> Result<String, MethodError> {
    Ok(ctx.mail.vacation_state(ctx.account).await?.to_string())
}

async fn policy(ctx: &Ctx<'_>, args: &Args) -> Result<rp_mail::sieve::FilterPolicy, MethodError> {
    ctx.check_account(args)?;
    let policy = ctx.mail.filter_policy(ctx.account).await?;
    if !policy.vacation {
        return Err(MethodError::new(
            "accountNotSupportedByMethod",
            "out of office is not allowed for this account",
        ));
    }
    Ok(policy)
}

fn utc(seconds: Option<i64>) -> Value {
    seconds.map_or(Value::Null, |s| json!(rp_mime::timestamp_rfc3339(s)))
}

fn object(vacation: &VacationResponse) -> Map<String, Value> {
    let mut object = Map::new();
    object.insert("id".into(), json!(SINGLETON));
    object.insert("isEnabled".into(), json!(vacation.is_enabled));
    object.insert("fromDate".into(), utc(vacation.from_date));
    object.insert("toDate".into(), utc(vacation.to_date));
    object.insert("subject".into(), json!(vacation.subject));
    object.insert("textBody".into(), json!(vacation.text_body));
    object.insert("htmlBody".into(), Value::Null);
    object.insert(
        "replyIntervalDays".into(),
        json!(vacation.reply_interval_days),
    );
    object
}

pub(crate) async fn get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    policy(ctx, args).await?;
    let rustpost = ctx.using.rustpost_sieve;
    let wanted: Vec<String> = match opt_ids(args, "properties")? {
        None => PROPERTIES
            .iter()
            .chain(if rustpost { EXTRA_PROPERTIES } else { &[] })
            .map(|p| (*p).to_owned())
            .collect(),
        Some(list) => {
            for property in &list {
                let extra = EXTRA_PROPERTIES.contains(&property.as_str());
                if !PROPERTIES.contains(&property.as_str()) && !(extra && rustpost) {
                    return Err(MethodError::invalid(if extra {
                        format!("{property} needs https://rustpost.org/ns/jmap/sieve in using")
                    } else {
                        format!("unknown property {property}")
                    }));
                }
            }
            list
        }
    };
    let state = state(ctx).await?;
    let vacation = ctx.mail.vacation_response(ctx.account).await?;
    let (list, not_found) = match opt_ids(args, "ids")? {
        None => (vec![select(object(&vacation), Some(&wanted))], Vec::new()),
        Some(ids) => {
            let (found, missing): (Vec<String>, Vec<String>) =
                ids.into_iter().partition(|id| id == SINGLETON);
            let list = found
                .iter()
                .map(|_| select(object(&vacation), Some(&wanted)))
                .collect();
            (list, missing)
        }
    };
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "state": state,
        "list": list,
        "notFound": not_found,
    }))
}

fn invalid(property: &str, why: impl Into<String>) -> Value {
    set_error("invalidProperties", why, &[property])
}

/// A UTCDate or null (RFC 8620 §1.4: `Z`, no offset).
fn date(property: &str, value: &Value) -> Result<Option<i64>, Value> {
    match value {
        Value::Null => Ok(None),
        Value::String(text) if text.ends_with('Z') => rp_mime::parse_rfc3339(text)
            .map(|(_, seconds)| Some(seconds))
            .ok_or_else(|| invalid(property, "not a UTCDate")),
        _ => Err(invalid(property, "not a UTCDate")),
    }
}

/// The change a patch asks for, checked (section 5.3).
fn read_patch(
    patch: &Value,
    current: &VacationResponse,
    rustpost: bool,
) -> Result<VacationChange, Value> {
    let Value::Object(patch) = patch else {
        return Err(set_error("invalidProperties", "not an object", &[]));
    };
    let mut change = VacationChange::default();
    for (key, value) in patch {
        match key.as_str() {
            "isEnabled" => match value {
                Value::Bool(enabled) => change.is_enabled = Some(*enabled),
                _ => return Err(invalid(key, "must be a boolean")),
            },
            "fromDate" => change.from_date = Some(date(key, value)?),
            "toDate" => change.to_date = Some(date(key, value)?),
            "subject" => match value {
                Value::Null => change.subject = Some(None),
                Value::String(text) => {
                    if text.chars().count() > MAX_SUBJECT_CHARS || text.contains(['\r', '\n']) {
                        return Err(invalid(key, "at most 255 characters, without line breaks"));
                    }
                    change.subject = Some(Some(text.clone()));
                }
                _ => return Err(invalid(key, "must be a string or null")),
            },
            "textBody" => match value {
                Value::Null => change.text_body = Some(None),
                Value::String(text) if text.len() <= MAX_TEXT_BYTES => {
                    change.text_body = Some(Some(text.clone()));
                }
                Value::String(_) => return Err(invalid(key, "at most 16 KiB")),
                _ => return Err(invalid(key, "must be a string or null")),
            },
            "htmlBody" => match value {
                Value::Null => {}
                _ => return Err(invalid(key, "HTML replies are not supported")),
            },
            "replyIntervalDays" if rustpost => match value.as_u64() {
                Some(days) if (1..=30).contains(&days) => {
                    change.reply_interval_days = Some(days as u32)
                }
                _ => return Err(invalid(key, "1 to 30 days")),
            },
            "id" if value == SINGLETON => {}
            other => return Err(invalid(other, format!("{other} cannot be set"))),
        }
    }
    let from = change.from_date.unwrap_or(current.from_date);
    let to = change.to_date.unwrap_or(current.to_date);
    if let (Some(from), Some(to)) = (from, to)
        && from >= to
    {
        return Err(invalid("toDate", "toDate must be after fromDate"));
    }
    Ok(change)
}

pub(crate) async fn set(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    let policy = policy(ctx, args).await?;
    let old_state = state(ctx).await?;
    check_if_in_state(args, &old_state)?;
    let create = opt_object(args, "create")?;
    let update = opt_object(args, "update")?;
    let destroy = opt_ids(args, "destroy")?.unwrap_or_default();
    let only_singleton = |what: &str| {
        set_error(
            "forbidden",
            format!("the vacation response cannot be {what}"),
            &[],
        )
    };
    let not_created: Map<String, Value> = create
        .keys()
        .map(|key| (key.clone(), only_singleton("created")))
        .collect();
    let not_destroyed: Map<String, Value> = destroy
        .into_iter()
        .map(|id| (id, only_singleton("destroyed")))
        .collect();
    let mut updated = Map::new();
    let mut not_updated = Map::new();
    for (id, patch) in update {
        if id != SINGLETON {
            not_updated.insert(id, set_error("notFound", "the only id is singleton", &[]));
            continue;
        }
        if let Some(suspension) = &policy.suspended {
            let reason = suspension
                .reason
                .clone()
                .filter(|r| !r.is_empty())
                .unwrap_or_else(|| "an administrator paused your mail filters".into());
            not_updated.insert(id, set_error("forbidden", reason, &[]));
            continue;
        }
        let current = ctx.mail.vacation_response(ctx.account).await?;
        let change = match read_patch(&patch, &current, ctx.using.rustpost_sieve) {
            Ok(change) => change,
            Err(error) => {
                not_updated.insert(id, error);
                continue;
            }
        };
        match ctx.mail.set_vacation_response(ctx.account, change).await? {
            Ok(_) => {
                updated.insert(id, Value::Null);
            }
            Err(refusal) => {
                not_updated.insert(id, refusal_error(refusal));
            }
        }
    }
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "oldState": old_state,
        "newState": state(ctx).await?,
        "created": null,
        "updated": crate::request::null_if_empty(updated),
        "destroyed": null,
        "notCreated": crate::request::null_if_empty(not_created),
        "notUpdated": crate::request::null_if_empty(not_updated),
        "notDestroyed": crate::request::null_if_empty(not_destroyed),
    }))
}

fn refusal_error(refusal: VacationRefusal) -> Value {
    match refusal {
        VacationRefusal::InvalidProperty(property) => {
            invalid(property, format!("{property} is not valid"))
        }
        VacationRefusal::Disabled => set_error(
            "forbidden",
            "out of office cannot be changed for this account",
            &[],
        ),
    }
}
