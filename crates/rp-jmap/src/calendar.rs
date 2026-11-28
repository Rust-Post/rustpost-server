//! `Calendar/get` and `Calendar/set` (docs/calendar.md section 5.2), and
//! what the calendar methods share: states, rights and error mapping.

use crate::ids;
use crate::request::{
    Args, Ctx, MethodError, MethodResult, check_if_in_state, into_map, null_if_empty, opt_bool,
    opt_ids, opt_object, properties, select, set_error,
};
use rp_calendar::{
    Access, Account, Availability, CalendarChange, CalendarError, CalendarView, NewCalendar,
    Refusal, ShareAccess,
};
use serde_json::{Map, Value, json};

const CALENDAR_PROPERTIES: &[&str] = &[
    "id",
    "name",
    "description",
    "color",
    "sortOrder",
    "isSubscribed",
    "isVisible",
    "isDefault",
    "includeInAvailability",
    "defaultAlertsWithTime",
    "defaultAlertsWithoutTime",
    "timeZone",
    "shareWith",
    "myRights",
];

impl From<CalendarError> for MethodError {
    /// Refusals are answered per object; what reaches here failed.
    fn from(error: CalendarError) -> Self {
        match error {
            CalendarError::NotFound => MethodError::new("notFound", "not found"),
            CalendarError::Forbidden => MethodError::new("forbidden", "not allowed"),
            other => {
                tracing::error!(error = %other, "jmap calendar method failed");
                MethodError::new("serverFail", "internal server error")
            }
        }
    }
}

/// The SetError for a refused change (section 5.9), or the method error
/// for a failure.
pub(crate) fn set_failure(error: CalendarError, property: &str) -> Result<Value, MethodError> {
    let props: &[&str] = &[property];
    Ok(match error {
        CalendarError::NotFound => set_error("notFound", "not found", &[]),
        CalendarError::Forbidden => set_error("forbidden", "not allowed", &[]),
        CalendarError::PreconditionFailed => {
            set_error("stateMismatch", "the event changed meanwhile", &[])
        }
        CalendarError::Invalid(why) => set_error("invalidProperties", why.to_string(), props),
        CalendarError::Refused(why) => match why {
            Refusal::ScheduledEventInSharedCalendar => set_error(
                "forbidden",
                "events with participants cannot be changed in a shared calendar",
                &[],
            ),
            Refusal::PrivateEvent => set_error(
                "forbidden",
                "private events can only be changed by the owner",
                &[],
            ),
            Refusal::NotOrganizerChange => {
                set_error("forbidden", "Only the organizer can change this event", &[])
            }
            Refusal::DefaultCalendar => {
                set_error("forbidden", "the default calendar cannot be destroyed", &[])
            }
            Refusal::UidConflict { existing } | Refusal::UidInOtherCalendar { existing } => {
                let mut error = set_error("alreadyExists", "an event with this uid exists", &[]);
                // The core names the existing object by its id.
                error["existingId"] = json!(format!("K{existing}"));
                error
            }
            Refusal::TooLarge => set_error("tooLarge", "the event is too large", &[]),
            Refusal::TooManyObjects | Refusal::TooManyCalendars => {
                set_error("overQuota", "too many calendars or events", &[])
            }
            Refusal::CalendarHasEvents => {
                set_error("calendarHasEvent", "the calendar has events", &[])
            }
            Refusal::InvalidName => set_error("invalidProperties", "invalid name", &["name"]),
            Refusal::InvalidColor => set_error("invalidProperties", "invalid color", &["color"]),
            Refusal::InvalidTimeZone => {
                set_error("invalidProperties", "unknown time zone", &["timeZone"])
            }
            Refusal::NotLocalUser | Refusal::ShareWithSelf => set_error(
                "invalidProperties",
                "calendars are shared with other local users",
                &["shareWith"],
            ),
            other => set_error("invalidProperties", format!("{other:?}"), props),
        },
        other => return Err(other.into()),
    })
}

/// The change-log kinds behind the JMAP states (docs/calendar.md 2.3),
/// as the calendar store logs them.
pub(crate) const KIND_CALENDAR: &str = "calendar";
pub(crate) const KIND_EVENT: &str = "calendar_event";
pub(crate) const KIND_SHARE: &str = "calendar_share";
/// Shares per calendar (docs/calendar.md 2.6).
const MAX_SHARES: usize = 100;

pub(crate) async fn state(
    ctx: &Ctx<'_>,
    owner: &Account,
    kind: &str,
) -> Result<String, MethodError> {
    Ok(ctx.mail.state(owner.id, kind).await?.to_string())
}

fn rights(view: &CalendarView) -> Value {
    let (write, owner) = match view.access {
        Access::Owner => (true, true),
        Access::Write => (true, false),
        Access::Read => (false, false),
    };
    json!({
        "mayReadFreeBusy": true,
        "mayReadItems": true,
        "mayWriteAll": write,
        "mayWriteOwn": write,
        "mayUpdatePrivate": write,
        "mayRSVP": write,
        "mayShare": owner,
        "mayDelete": owner && !view.is_default,
    })
}

fn share_rights(access: ShareAccess) -> Value {
    let write = access == ShareAccess::Write;
    json!({
        "mayReadFreeBusy": true,
        "mayReadItems": true,
        "mayWriteAll": write,
        "mayWriteOwn": write,
        "mayUpdatePrivate": write,
        "mayRSVP": write,
        "mayShare": false,
        "mayDelete": false,
    })
}

fn share_with(view: &CalendarView) -> Value {
    if view.access != Access::Owner || view.shares.is_empty() {
        return Value::Null;
    }
    let map: Map<String, Value> = view
        .shares
        .iter()
        .map(|share| (ids::principal(share.grantee), share_rights(share.access)))
        .collect();
    Value::Object(map)
}

pub(crate) fn calendar_object(view: &CalendarView) -> Map<String, Value> {
    let availability = match (view.access, view.availability) {
        (Access::Owner, Availability::All) => "all",
        _ => "none",
    };
    into_map(json!({
        "id": ids::calendar(view.id),
        "name": view.name,
        "description": view.description,
        "color": view.color,
        "sortOrder": view.sort_order,
        "isSubscribed": view.is_subscribed,
        "isVisible": view.is_visible,
        "isDefault": view.is_default,
        "includeInAvailability": availability,
        "defaultAlertsWithTime": null,
        "defaultAlertsWithoutTime": null,
        "timeZone": view.time_zone,
        "shareWith": share_with(view),
        "myRights": rights(view),
    }))
}

pub(crate) async fn get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    let owner = ctx.calendar_account(args)?;
    let wanted = properties(args, "properties", CALENDAR_PROPERTIES)?;
    let ids = opt_ids(args, "ids")?;
    crate::check_get_limit(ids.as_deref())?;
    let state = state(ctx, owner, crate::calendar::KIND_CALENDAR).await?;
    let all = ctx.calendars().calendars_of(&ctx.actor(), owner.id).await?;
    let (found, not_found): (Vec<&CalendarView>, Vec<String>) = match ids {
        None => (all.iter().collect(), Vec::new()),
        Some(ids) => {
            let mut found = Vec::new();
            let mut missing = Vec::new();
            for id in ids {
                match ids::parse_calendar(&id).and_then(|n| all.iter().find(|c| c.id == n)) {
                    Some(view) => found.push(view),
                    None => missing.push(id),
                }
            }
            (found, missing)
        }
    };
    Ok(json!({
        "accountId": owner.id.to_string(),
        "state": state,
        "list": found.into_iter().map(|v| select(calendar_object(v), wanted.as_deref())).collect::<Vec<_>>(),
        "notFound": not_found,
    }))
}

/// A `shareWith` value: the preset it names (section 5.2).
fn share_access(value: &Value) -> Result<ShareAccess, Value> {
    let bad = || {
        set_error(
            "invalidProperties",
            "invalid sharing rights",
            &["shareWith"],
        )
    };
    let Value::Object(rights) = value else {
        return Err(bad());
    };
    let flag = |name: &str| rights.get(name).and_then(Value::as_bool).unwrap_or(false);
    if !flag("mayReadItems") || flag("mayShare") || flag("mayDelete") {
        return Err(bad());
    }
    Ok(if flag("mayWriteAll") {
        ShareAccess::Write
    } else {
        ShareAccess::Read
    })
}

/// The calendar fields of a create or update. `Err` is the SetError.
#[derive(Default)]
struct Fields {
    change: CalendarChange,
    /// `None` leaves shares alone; `Some(map)` replaces them; patches are
    /// listed one by one.
    share_replace: Option<Vec<(rp_core::AccountId, ShareAccess)>>,
    share_patches: Vec<(rp_core::AccountId, Option<ShareAccess>)>,
}

fn principal_of(id: &str) -> Result<rp_core::AccountId, Value> {
    ids::parse_principal(id)
        .ok_or_else(|| set_error("invalidProperties", "unknown principal", &["shareWith"]))
}

fn fields(object: &Value, owner: bool, creating: bool) -> Result<Fields, Value> {
    let Value::Object(object) = object else {
        return Err(set_error("invalidArguments", "expected an object", &[]));
    };
    let mut out = Fields::default();
    let sharee_may = ["name", "color", "sortOrder", "isVisible", "isSubscribed"];
    for (key, value) in object {
        let bad = |what: &str| set_error("invalidProperties", what.to_owned(), &[key.as_str()]);
        let top = key.split('/').next().unwrap_or(key);
        if !owner && !sharee_may.contains(&top) {
            return Err(set_error(
                "forbidden",
                format!("{top} can only be changed by the owner"),
                &[],
            ));
        }
        match key.as_str() {
            "name" => {
                out.change.name = Some(match value {
                    // A sharee's null shows the owner's name again.
                    Value::Null if !owner => None,
                    Value::String(name) => Some(name.clone()),
                    _ => return Err(bad("name must be a string")),
                })
            }
            "description" => {
                out.change.description = Some(match value {
                    Value::Null => None,
                    Value::String(s) => Some(s.clone()),
                    _ => return Err(bad("description must be a string or null")),
                })
            }
            "color" => {
                out.change.color = Some(match value {
                    Value::Null => None,
                    Value::String(s) => Some(s.clone()),
                    _ => return Err(bad("color must be #RRGGBB or null")),
                })
            }
            "sortOrder" => {
                let order = value.as_u64().and_then(|n| u32::try_from(n).ok());
                out.change.sort_order =
                    Some(order.ok_or_else(|| bad("sortOrder must be an unsigned integer"))?);
            }
            "isVisible" => {
                out.change.is_visible = Some(
                    value
                        .as_bool()
                        .ok_or_else(|| bad("isVisible must be a boolean"))?,
                )
            }
            "isSubscribed" => {
                let subscribed = value
                    .as_bool()
                    .ok_or_else(|| bad("isSubscribed must be a boolean"))?;
                if owner && !subscribed {
                    return Err(bad("own calendars are always subscribed"));
                }
                if !owner {
                    out.change.is_subscribed = Some(subscribed);
                }
            }
            "includeInAvailability" => {
                out.change.availability = Some(match value.as_str() {
                    Some("all") => Availability::All,
                    Some("none") => Availability::None,
                    _ => return Err(bad("includeInAvailability is all or none")),
                })
            }
            "timeZone" => {
                out.change.time_zone = Some(match value {
                    Value::Null => None,
                    Value::String(s) => Some(s.clone()),
                    _ => return Err(bad("timeZone must be a string or null")),
                })
            }
            "defaultAlertsWithTime" | "defaultAlertsWithoutTime" => {
                if !value.is_null() {
                    return Err(bad("default alerts are not supported"));
                }
            }
            "shareWith" => {
                let map = match value {
                    Value::Null => Map::new(),
                    Value::Object(map) => map.clone(),
                    _ => return Err(bad("shareWith must be an object or null")),
                };
                let mut shares = Vec::new();
                for (principal, rights) in map {
                    shares.push((principal_of(&principal)?, share_access(&rights)?));
                }
                out.share_replace = Some(shares);
            }
            path if path.starts_with("shareWith/") && !creating => {
                let principal = principal_of(&path["shareWith/".len()..])?;
                let access = match value {
                    Value::Null => None,
                    rights => Some(share_access(rights)?),
                };
                out.share_patches.push((principal, access));
            }
            "id" | "isDefault" | "myRights" if creating => {
                return Err(bad("set by the server"));
            }
            _ => return Err(bad("unknown or read-only property")),
        }
    }
    if creating && out.change.name.is_none() {
        return Err(set_error(
            "invalidProperties",
            "name is required",
            &["name"],
        ));
    }
    if out.share_replace.is_some() && !out.share_patches.is_empty() {
        return Err(set_error(
            "invalidPatch",
            "shareWith is both replaced and patched",
            &[],
        ));
    }
    Ok(out)
}

/// Applies the sharing part of a create or update.
async fn apply_shares(
    ctx: &Ctx<'_>,
    view: &CalendarView,
    fields: &Fields,
) -> Result<Result<(), Value>, MethodError> {
    let calendars = ctx.calendars();
    let actor = ctx.actor();
    let mut wanted: Vec<(rp_core::AccountId, Option<ShareAccess>)> = fields.share_patches.clone();
    if let Some(all) = &fields.share_replace {
        for share in &view.shares {
            if !all.iter().any(|(grantee, _)| *grantee == share.grantee) {
                wanted.push((share.grantee, None));
            }
        }
        wanted.extend(
            all.iter()
                .map(|(grantee, access)| (*grantee, Some(*access))),
        );
    }
    let mut grantees: Vec<rp_core::AccountId> = view.shares.iter().map(|s| s.grantee).collect();
    for (grantee, access) in &wanted {
        match access {
            Some(_) if !grantees.contains(grantee) => grantees.push(*grantee),
            Some(_) => {}
            None => grantees.retain(|g| g != grantee),
        }
    }
    if grantees.len() > MAX_SHARES {
        return Ok(Err(set_error(
            "invalidProperties",
            "at most 100 shares",
            &["shareWith"],
        )));
    }
    for (grantee, access) in wanted {
        let result = match access {
            Some(access) => calendars.share(&actor, view.id, grantee, access).await,
            None => calendars.unshare(&actor, view.id, grantee).await,
        };
        if let Err(error) = result {
            return Ok(Err(set_failure(error, "shareWith")?));
        }
    }
    Ok(Ok(()))
}

pub(crate) async fn set(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    let owner = ctx.calendar_account(args)?;
    let own = owner.id == ctx.account.id;
    let old_state = state(ctx, owner, crate::calendar::KIND_CALENDAR).await?;
    check_if_in_state(args, &old_state)?;
    let create = opt_object(args, "create")?;
    let update = opt_object(args, "update")?;
    let destroy = opt_ids(args, "destroy")?.unwrap_or_default();
    let remove_events = opt_bool(args, "onDestroyRemoveEvents")?;
    if create.len() + update.len() + destroy.len() > crate::MAX_OBJECTS_IN_SET {
        return Err(MethodError::new(
            "requestTooLarge",
            "too many objects in one Calendar/set",
        ));
    }
    let calendars = ctx.calendars();
    let actor = ctx.actor();

    let mut created = Map::new();
    let mut not_created = Map::new();
    for (key, object) in create {
        if !own {
            not_created.insert(
                key,
                set_error(
                    "forbidden",
                    "calendars are created in your own account",
                    &[],
                ),
            );
            continue;
        }
        let fields = match fields(&object, true, true) {
            Ok(fields) => fields,
            Err(error) => {
                not_created.insert(key, error);
                continue;
            }
        };
        let change = fields.change.clone();
        let new = NewCalendar {
            name: change.name.flatten().unwrap_or_default(),
            description: change.description.flatten(),
            color: change.color.flatten(),
            sort_order: change.sort_order.unwrap_or(0),
            is_visible: change.is_visible.unwrap_or(true),
            availability: change.availability.unwrap_or(Availability::All),
            time_zone: change.time_zone.flatten(),
            slug: None,
        };
        let view = match calendars.create_calendar(&actor, new).await {
            Ok(view) => view,
            Err(error) => {
                not_created.insert(key, set_failure(error, "name")?);
                continue;
            }
        };
        if let Err(error) = apply_shares(ctx, &view, &fields).await? {
            not_created.insert(key, error);
            let _ = calendars.destroy_calendar(&actor, view.id, true).await;
            continue;
        }
        let view = calendars.calendar(&actor, owner.id, view.id).await?;
        ctx.record_created(&key, &ids::calendar(view.id));
        created.insert(
            key,
            json!({
                "id": ids::calendar(view.id),
                "isDefault": view.is_default,
                "isSubscribed": view.is_subscribed,
                "myRights": rights(&view),
            }),
        );
    }

    let mut updated = Map::new();
    let mut not_updated = Map::new();
    for (id, patch) in update {
        let resolved = ctx.resolve_id(&id).unwrap_or_default();
        let Some(number) = ids::parse_calendar(&resolved) else {
            not_updated.insert(id, set_error("notFound", "no such calendar", &[]));
            continue;
        };
        let view = match calendars.calendar(&actor, owner.id, number).await {
            Ok(view) => view,
            Err(CalendarError::NotFound) => {
                not_updated.insert(id, set_error("notFound", "no such calendar", &[]));
                continue;
            }
            Err(error) => return Err(error.into()),
        };
        let fields = match fields(&patch, view.access == Access::Owner, false) {
            Ok(fields) => fields,
            Err(error) => {
                not_updated.insert(id, error);
                continue;
            }
        };
        if fields.change != CalendarChange::default()
            && let Err(error) = calendars
                .update_calendar(&actor, owner.id, number, fields.change.clone())
                .await
        {
            not_updated.insert(id, set_failure(error, "name")?);
            continue;
        }
        let sharing = fields.share_replace.is_some() || !fields.share_patches.is_empty();
        if sharing && let Err(error) = apply_shares(ctx, &view, &fields).await? {
            not_updated.insert(id, error);
            continue;
        }
        let answer = if sharing {
            let view = calendars.calendar(&actor, owner.id, number).await?;
            json!({ "shareWith": share_with(&view) })
        } else {
            Value::Null
        };
        updated.insert(id, answer);
    }

    let mut destroyed = Vec::new();
    let mut not_destroyed = Map::new();
    for id in destroy {
        let Some(number) = ids::parse_calendar(&id) else {
            not_destroyed.insert(id, set_error("notFound", "no such calendar", &[]));
            continue;
        };
        if !own {
            let error = match calendars.calendar(&actor, owner.id, number).await {
                Ok(_) => set_error(
                    "forbidden",
                    "remove a shared calendar with isSubscribed: false",
                    &[],
                ),
                Err(_) => set_error("notFound", "no such calendar", &[]),
            };
            not_destroyed.insert(id, error);
            continue;
        }
        match calendars
            .destroy_calendar(&actor, number, remove_events)
            .await
        {
            Ok(()) => destroyed.push(json!(id)),
            Err(error) => {
                not_destroyed.insert(id, set_failure(error, "id")?);
            }
        }
    }

    if let Some(default) = args.get("onSuccessSetIsDefault").and_then(Value::as_str)
        && own
    {
        let resolved = ctx.resolve_id(default).unwrap_or_default();
        if let Some(number) = ids::parse_calendar(&resolved) {
            calendars.set_default_calendar(&actor, number).await?;
        }
    }

    Ok(json!({
        "accountId": owner.id.to_string(),
        "oldState": old_state,
        "newState": state(ctx, owner, crate::calendar::KIND_CALENDAR).await?,
        "created": null_if_empty(created),
        "updated": null_if_empty(updated),
        "destroyed": if destroyed.is_empty() { Value::Null } else { Value::Array(destroyed) },
        "notCreated": null_if_empty(not_created),
        "notUpdated": null_if_empty(not_updated),
        "notDestroyed": null_if_empty(not_destroyed),
    }))
}
