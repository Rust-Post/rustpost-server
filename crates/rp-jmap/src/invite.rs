//! `CalendarInvite/get` and `CalendarInvite/act` (docs/calendar.md section
//! 5.8): invitations as the mail view shows them.

use crate::calendar_event::mine;
use crate::ids;
use crate::jscalendar::{self as js, View};
use crate::request::{Args, Ctx, MethodError, MethodResult, opt_ids};
use rp_calendar::sched::ical as ic;
use rp_calendar::{CalendarError, Invite, InviteAction, Refusal};
use serde_json::{Map, Value, json};

const MAX_EMAILS: usize = 20;

/// The calendar part as a CalendarEvent (section 5.4 properties plus
/// `method`; `id`, `calendarIds`, `isOrigin`, `isDraft` are null).
fn event_of(invite: &Invite, view: &View<'_>) -> Value {
    let itip = &invite.itip;
    let mut event = match itip.master() {
        Some(master) => js::event_json(itip, master, view, true),
        None => {
            let local = itip.overrides().find_map(|o| ic::recurrence_local(itip, o));
            match local.and_then(|local| js::instance_json(itip, local, view)) {
                Some(event) => event,
                None => Map::new(),
            }
        }
    };
    for key in ["id", "calendarIds", "isOrigin", "isDraft", "baseEventId"] {
        event.insert(key.into(), Value::Null);
    }
    event.insert(
        "method".into(),
        json!(itip.method().unwrap_or_default().to_ascii_lowercase()),
    );
    Value::Object(event)
}

fn invite_object(invite: &Invite, view: &View<'_>) -> Value {
    json!({
        "emailId": ids::email(invite.email_id),
        "method": invite.method.as_str(),
        "event": event_of(invite, view),
        "trust": invite.trust.as_str(),
        "state": invite.state.as_str(),
        "calendarEventId": invite.event.as_ref().map(|meta| ids::event(meta.id)),
        "myParticipationStatus": invite.my_partstat.as_ref().map(|p| p.to_ascii_lowercase()),
        "reply": invite.reply.as_ref().map(|reply| json!({
            "calendarAddress": rp_ical::value::mailto(&reply.address),
            "name": reply.name,
            "participationStatus": reply.partstat.to_ascii_lowercase(),
            "recurrenceId": reply.recurrence_id.map(js::local_iso),
        })),
        "allowedActions": invite.allowed.iter().map(|a| a.as_str()).collect::<Vec<_>>(),
    })
}

pub(crate) async fn get(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let Some(ids) = opt_ids(args, "emailIds")? else {
        return Err(MethodError::invalid("emailIds is required"));
    };
    if ids.len() > MAX_EMAILS {
        return Err(MethodError::new("requestTooLarge", "at most 20 emails"));
    }
    let mine = mine(ctx).await?;
    let view = View {
        mine: &mine,
        sharee: false,
    };
    let actor = ctx.actor();
    let mut list = Vec::new();
    let mut not_found = Vec::new();
    for id in ids {
        let invite = match ids::parse_email(&id) {
            Some(email) => ctx.calendars().invite(&actor, email).await?,
            None => None,
        };
        match invite {
            Some(invite) => list.push(invite_object(&invite, &view)),
            None => not_found.push(json!(id)),
        }
    }
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "list": list,
        "notFound": not_found,
    }))
}

pub(crate) async fn act(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let email_text = args
        .get("emailId")
        .and_then(Value::as_str)
        .ok_or_else(|| MethodError::invalid("emailId is required"))?;
    let email = ctx
        .resolve_id(email_text)
        .and_then(|id| ids::parse_email(&id))
        .ok_or_else(|| MethodError::new("notFound", "no such email"))?;
    let action = args
        .get("action")
        .and_then(Value::as_str)
        .and_then(InviteAction::parse)
        .ok_or_else(|| {
            MethodError::invalid("action is accept, tentative, decline, apply or remove")
        })?;
    let calendar = match args.get("calendarId") {
        None | Some(Value::Null) => None,
        Some(Value::String(id)) => Some(
            ctx.resolve_id(id)
                .and_then(|id| ids::parse_calendar(&id))
                .ok_or_else(|| MethodError::invalid("no such calendar"))?,
        ),
        Some(_) => return Err(MethodError::invalid("calendarId must be an id")),
    };
    let actor = ctx.actor();
    let outcome = match ctx
        .calendars()
        .act_on_invite(&actor, email, action, calendar)
        .await
    {
        Ok(outcome) => outcome,
        Err(CalendarError::NotFound) => {
            return Err(MethodError::new(
                "notFound",
                "no such email, or it carries no invitation",
            ));
        }
        Err(CalendarError::Forbidden) => {
            return Err(MethodError::new(
                "forbidden",
                format!(
                    "{} is not one of the invitation's allowed actions",
                    action.as_str()
                ),
            ));
        }
        Err(CalendarError::Refused(Refusal::TooManyObjects | Refusal::TooManyCalendars)) => {
            return Err(MethodError::new("overQuota", "too many events"));
        }
        Err(CalendarError::Refused(why)) => {
            return Err(MethodError::invalid(format!(
                "the event was refused: {why:?}"
            )));
        }
        Err(CalendarError::Invalid(why)) => {
            return Err(MethodError::invalid(format!(
                "the event was refused: {why}"
            )));
        }
        Err(other) => return Err(other.into()),
    };
    let mine = mine(ctx).await?;
    let view = View {
        mine: &mine,
        sharee: false,
    };
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "emailId": ids::email(email),
        "calendarEventId": outcome
            .event
            .as_ref()
            .or(outcome.invite.event.as_ref())
            .map(|meta| ids::event(meta.id)),
        "invite": invite_object(&outcome.invite, &view),
    }))
}
