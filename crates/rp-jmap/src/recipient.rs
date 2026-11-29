//! `Recipient/suggest` and `Recipient/forget` (docs/contacts.md section
//! 5.7): ranked compose suggestions, and forgetting recent recipients.

use crate::ids;
use crate::request::{Args, Ctx, MethodError, MethodResult, opt_uint};
use crate::rp_contacts::{SuggestionRef, SuggestionSource};
use rp_mail::{MemoryRateLimiter, RateLimiter};
use serde_json::{Value, json};
use std::sync::OnceLock;
use std::time::Duration;

pub(crate) const MAX_SUGGESTIONS: u64 = 20;
const DEFAULT_SUGGESTIONS: u64 = 8;
const MAX_TEXT: usize = 100;
/// Calls a minute per user, per node (section 2.11).
pub(crate) const SUGGEST_PER_MINUTE: u32 = 120;
const MAX_FORGET: usize = 100;

/// The per-node buckets: the one piece of contacts state that lives in
/// memory (section 2.13).
fn limiter() -> &'static MemoryRateLimiter {
    static LIMITER: OnceLock<MemoryRateLimiter> = OnceLock::new();
    LIMITER.get_or_init(|| MemoryRateLimiter::new(SUGGEST_PER_MINUTE, Duration::from_secs(60)))
}

pub(crate) async fn suggest(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let text = match args.get("text") {
        Some(Value::String(text)) if (1..=MAX_TEXT).contains(&text.chars().count()) => text,
        _ => return Err(MethodError::invalid("text is 1 to 100 characters")),
    };
    let limit = opt_uint(args, "limit")?.unwrap_or(DEFAULT_SUGGESTIONS);
    if !(1..=MAX_SUGGESTIONS).contains(&limit) {
        return Err(MethodError::invalid("limit is 1 to 20"));
    }
    if !limiter().try_acquire(&ctx.account.id.to_string(), 1) {
        return Err(MethodError::new(
            "rateLimit",
            "too many suggestion requests; try again in a moment",
        ));
    }
    let found = ctx
        .contacts()
        .suggest(&ctx.contacts_actor(), text, limit as usize)
        .await?;
    let list: Vec<Value> = found
        .into_iter()
        .map(|s| {
            let (account, contact) = match s.contact {
                Some(SuggestionRef::Card { owner, id }) => {
                    (Some(owner.to_string()), Some(ids::card(id)))
                }
                Some(SuggestionRef::Directory { org, entry }) => (
                    Some(ids::directory_account(org)),
                    Some(ids::directory_card(entry)),
                ),
                None => (None, None),
            };
            let source = if s.source == SuggestionSource::Recent && contact.is_some() {
                SuggestionSource::Personal
            } else {
                s.source
            };
            json!({
                "name": s.name,
                "email": s.email,
                "source": source.as_str(),
                "accountId": account,
                "contactId": contact,
                "isGroup": s.is_group,
                "memberCount": s.member_count,
            })
        })
        .collect();
    Ok(json!({ "accountId": ctx.account.id.to_string(), "list": list }))
}

pub(crate) async fn forget(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let addresses: Option<Vec<String>> = match args.get("addresses") {
        Some(Value::Null) => None,
        Some(Value::Array(list)) if (1..=MAX_FORGET).contains(&list.len()) => Some(
            list.iter()
                .map(|a| {
                    a.as_str()
                        .map(str::to_owned)
                        .ok_or_else(|| MethodError::invalid("addresses must be strings"))
                })
                .collect::<Result<_, _>>()?,
        ),
        _ => {
            return Err(MethodError::invalid(
                "addresses is 1 to 100 addresses, or null for all",
            ));
        }
    };
    let contacts = ctx.contacts();
    let actor = ctx.contacts_actor();
    let forgotten = match addresses {
        None => contacts.forget_recent(&actor, None).await?,
        Some(list) => {
            let mut n = 0;
            for address in list {
                n += contacts.forget_recent(&actor, Some(&address)).await?;
            }
            n
        }
    };
    Ok(json!({ "accountId": ctx.account.id.to_string(), "forgotten": forgotten }))
}
