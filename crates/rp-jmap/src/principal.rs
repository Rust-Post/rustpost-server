//! `Principal/get` and `Principal/query` (docs/calendar.md section 5.3): a
//! minimal slice of RFC 9670, on the own account only, for the sharing
//! dialogs of calendars and address books and attendee autocomplete. It
//! exists whenever calendars or contacts are enabled.

use crate::ids;
use crate::request::{
    Args, Ctx, MethodError, MethodResult, into_map, opt_ids, opt_uint, properties, select,
};
use rp_mail::admin::{AccountInfo, ListQuery};
use serde_json::{Value, json};

const PRINCIPAL_PROPERTIES: &[&str] = &[
    "id",
    "type",
    "name",
    "email",
    "description",
    "timeZone",
    "capabilities",
    "accounts",
];

const MAX_RESULTS: u64 = 20;

fn principal_object(ctx: &Ctx<'_>, info: &AccountInfo) -> serde_json::Map<String, Value> {
    let email = &info.account.login;
    let mut capabilities = serde_json::Map::new();
    if ctx.calendars.is_some() {
        capabilities.insert(
            crate::CALENDARS.into(),
            json!({
                "accountId": null,
                "mayGetAvailability": true,
                "mayShareWith": true,
                "calendarAddress": rp_ical::value::mailto(email),
            }),
        );
    }
    if ctx.contacts.is_some() {
        capabilities.insert(
            crate::CONTACTS.into(),
            json!({ "accountId": null, "mayShareWith": true }),
        );
    }
    into_map(json!({
        "id": ids::principal(info.account.id),
        "type": "individual",
        "name": info.account.display_name,
        "email": email,
        "description": null,
        "timeZone": null,
        "capabilities": capabilities,
        "accounts": null,
    }))
}

pub(crate) async fn get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let wanted = properties(args, "properties", PRINCIPAL_PROPERTIES)?;
    let Some(ids) = opt_ids(args, "ids")? else {
        return Err(MethodError::invalid(
            "ids is required: principals are not listed",
        ));
    };
    crate::check_get_limit(Some(&ids))?;
    let mut list = Vec::new();
    let mut not_found = Vec::new();
    for id in ids {
        let info = match ids::parse_principal(&id) {
            Some(account) => ctx.mail.user(account).await?,
            None => None,
        };
        match info.filter(|info| !info.disabled) {
            Some(info) => list.push(select(principal_object(ctx, &info), wanted.as_deref())),
            None => not_found.push(json!(id)),
        }
    }
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "state": "0",
        "list": list,
        "notFound": not_found,
    }))
}

pub(crate) async fn query(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let unsupported = |why: &str| MethodError::new("unsupportedFilter", why);
    if args.get("sort").is_some_and(|s| !s.is_null()) {
        return Err(MethodError::new(
            "unsupportedSort",
            "principals are ordered by name",
        ));
    }
    let limit = opt_uint(args, "limit")?
        .unwrap_or(MAX_RESULTS)
        .min(MAX_RESULTS) as usize;
    let filter = match args.get("filter") {
        Some(Value::Object(map)) if map.len() == 1 => map,
        _ => return Err(unsupported("filter is { \"email\": … } or { \"text\": … }")),
    };
    let mut found: Vec<AccountInfo> = Vec::new();
    let mut add = |info: AccountInfo| {
        if !info.disabled && !found.iter().any(|f| f.account.id == info.account.id) {
            found.push(info);
        }
    };
    if let Some(email) = filter.get("email") {
        let email = email
            .as_str()
            .ok_or_else(|| unsupported("email must be a string"))?;
        if let Some(account) = ctx
            .mail
            .lookup_recipient(&rp_core::normalize_address(email))
            .await?
            && let Some(info) = ctx.mail.user(account.id).await?
        {
            add(info);
        }
    } else if let Some(text) = filter.get("text") {
        let text = text
            .as_str()
            .ok_or_else(|| unsupported("text must be a string"))?;
        if text.chars().count() >= 2 {
            let query = ListQuery {
                domains: None,
                q: Some(text.to_owned()),
                after: None,
                limit: 100,
                hidden: None,
            };
            for info in ctx.mail.users(query.clone()).await?.items {
                add(info);
            }
            for alias in ctx.mail.aliases(query).await?.items {
                if let Some(info) = ctx.mail.user(alias.account_id).await? {
                    add(info);
                }
            }
        }
    } else {
        return Err(unsupported("filter is { \"email\": … } or { \"text\": … }"));
    }
    found.sort_by(|a, b| {
        a.account
            .display_name
            .to_lowercase()
            .cmp(&b.account.display_name.to_lowercase())
            .then(a.account.login.cmp(&b.account.login))
    });
    let total = found.len();
    let ids: Vec<String> = found
        .iter()
        .take(limit)
        .map(|info| ids::principal(info.account.id))
        .collect();
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "queryState": "0",
        "canCalculateChanges": false,
        "position": 0,
        "ids": ids,
        "total": total,
    }))
}
