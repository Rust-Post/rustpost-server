//! `FreeBusy/get` (docs/calendar.md section 5.7): busy periods of a list of
//! addresses, `null` for those that are not local users.

use crate::jscalendar::{parse_utc, utc_iso};
use crate::request::{Args, Ctx, MethodError, MethodResult};
use rp_ical::freebusy::Busy;
use rp_mail::{MemoryRateLimiter, RateLimiter};
use serde_json::{Map, Value, json};
use std::sync::OnceLock;
use std::time::Duration;

const MAX_ADDRESSES: usize = 50;
const MAX_WINDOW: i64 = 62 * 86_400;
/// Calls per minute per user, counted per node.
const CALLS_PER_MINUTE: u32 = 60;

fn limiter() -> &'static MemoryRateLimiter {
    static LIMITER: OnceLock<MemoryRateLimiter> = OnceLock::new();
    LIMITER.get_or_init(|| MemoryRateLimiter::new(CALLS_PER_MINUTE, Duration::from_secs(60)))
}

fn busy_status(busy: Busy) -> &'static str {
    match busy {
        Busy::Confirmed => "confirmed",
        Busy::Tentative => "tentative",
        Busy::Unavailable => "unavailable",
    }
}

pub(crate) async fn get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let addresses: Vec<String> = match args.get("addresses") {
        Some(Value::Array(list)) if (1..=MAX_ADDRESSES).contains(&list.len()) => list
            .iter()
            .map(|a| a.as_str().map(str::to_owned))
            .collect::<Option<_>>()
            .ok_or_else(|| MethodError::invalid("addresses must be strings"))?,
        _ => return Err(MethodError::invalid("addresses: 1 to 50 email addresses")),
    };
    if addresses.iter().any(|a| !rp_mail::valid_address(a.trim())) {
        return Err(MethodError::invalid("addresses must be email addresses"));
    }
    let time = |key: &str| {
        args.get(key)
            .and_then(Value::as_str)
            .and_then(parse_utc)
            .ok_or_else(|| MethodError::invalid(format!("{key} must be a UTCDateTime")))
    };
    let (start, end) = (time("utcStart")?, time("utcEnd")?);
    if start >= end {
        return Err(MethodError::invalid("utcStart must be before utcEnd"));
    }
    if end - start > MAX_WINDOW {
        return Err(MethodError::new("tooLarge", "at most 62 days"));
    }
    let exclude = match args.get("excludeUid") {
        None | Some(Value::Null) => None,
        Some(Value::String(uid)) => Some(uid.as_str()),
        Some(_) => return Err(MethodError::invalid("excludeUid must be a string")),
    };
    if !limiter().try_acquire(&ctx.account.id.to_string(), 1) {
        return Err(MethodError::new(
            "rateLimit",
            "too many free/busy requests; wait a minute",
        ));
    }
    let calendars = ctx.calendars();
    let actor = ctx.actor();
    let mut list = Map::new();
    for address in addresses {
        let periods = calendars
            .free_busy(&actor, address.trim(), start, end, exclude)
            .await?;
        let value = match periods {
            None => Value::Null,
            Some(periods) => periods
                .into_iter()
                .map(|p| {
                    json!({
                        "utcStart": utc_iso(p.start.max(start)),
                        "utcEnd": utc_iso(p.end.min(end)),
                        "busyStatus": busy_status(p.busy),
                    })
                })
                .collect(),
        };
        list.insert(address, value);
    }
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "utcStart": utc_iso(start),
        "utcEnd": utc_iso(end),
        "list": list,
    }))
}
