//! Invitations as the mail view sees them (docs/calendar.md section 5.8):
//! what an email's calendar part is to the user, and acting on it.

use rp_ical::jiff;

use super::apply::{self, newer};
use super::ical as ic;
use super::itip;
pub use super::trust::Trust;
use super::unix_now;
use crate::{
    Actor, CalendarError, CalendarId, Calendars, ObjectMeta, Precondition, PutOptions, Result,
};
use jiff::civil::DateTime;
use rp_core::EmailId;
use rp_ical::{Component, IcalObject};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InviteMethod {
    Request,
    Reply,
    Cancel,
    /// COUNTER, REFRESH, ADD, PUBLISH…: shown, not actionable.
    Other,
}

impl InviteMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::Reply => "reply",
            Self::Cancel => "cancel",
            Self::Other => "other",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InviteState {
    New,
    Current,
    Outdated,
    Cancelled,
    Applied,
    NotForMe,
}

impl InviteState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::New => "new",
            Self::Current => "current",
            Self::Outdated => "outdated",
            Self::Cancelled => "cancelled",
            Self::Applied => "applied",
            Self::NotForMe => "notForMe",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InviteAction {
    Accept,
    Tentative,
    Decline,
    Apply,
    Remove,
}

impl InviteAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::Tentative => "tentative",
            Self::Decline => "decline",
            Self::Apply => "apply",
            Self::Remove => "remove",
        }
    }

    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "accept" => Self::Accept,
            "tentative" => Self::Tentative,
            "decline" => Self::Decline,
            "apply" => Self::Apply,
            "remove" => Self::Remove,
            _ => return None,
        })
    }

    fn partstat(self) -> Option<&'static str> {
        match self {
            Self::Accept => Some("ACCEPTED"),
            Self::Tentative => Some("TENTATIVE"),
            Self::Decline => Some("DECLINED"),
            _ => None,
        }
    }
}

/// For a REPLY: who answered what.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteReply {
    pub address: String,
    pub name: Option<String>,
    pub partstat: String,
    /// The instance the reply is about, in the event's local time.
    pub recurrence_id: Option<DateTime>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    pub email_id: EmailId,
    pub method: InviteMethod,
    /// The calendar part, as received.
    pub itip: IcalObject,
    pub trust: Trust,
    pub state: InviteState,
    /// The event in the user's calendar with this UID.
    pub event: Option<ObjectMeta>,
    pub my_partstat: Option<String>,
    pub reply: Option<InviteReply>,
    pub allowed: Vec<InviteAction>,
    /// The email is in the Junk mailbox: nothing is offered.
    pub in_junk: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteOutcome {
    pub event: Option<ObjectMeta>,
    pub invite: Invite,
}

fn main(object: &IcalObject) -> Option<&Component> {
    object.master().or_else(|| ic::events(object).next())
}

fn cancelled(object: &IcalObject) -> bool {
    main(object).is_some_and(|event| {
        ic::prop_value(event, "STATUS").is_some_and(|s| s.eq_ignore_ascii_case("CANCELLED"))
    })
}

/// The stored component the message's main component is about.
fn stored_for<'a>(stored: &'a IcalObject, message: &IcalObject) -> Option<&'a Component> {
    let event = main(message)?;
    match ic::prop(event, "RECURRENCE-ID") {
        None => main(stored),
        Some(line) => {
            let zone = ic::master_zone(stored, &jiff::tz::TimeZone::UTC);
            let local = ic::local_in(message, line, &zone)?;
            stored
                .overrides()
                .find(|o| ic::recurrence_local(stored, o) == Some(local))
                .or(stored.master())
        }
    }
}

impl Calendars {
    /// The invitation an email of the actor carries, if it has a parsable
    /// calendar part with a METHOD and a VEVENT.
    pub async fn invite(&self, actor: &Actor<'_>, email: EmailId) -> Result<Option<Invite>> {
        let account = actor.account;
        let Some(received) = self.received(account, email).await? else {
            return Ok(None);
        };
        let mine = self.addresses(account.id).await?;
        let itip = received.itip;
        let method = match received.method.as_str() {
            "REQUEST" => InviteMethod::Request,
            "REPLY" => InviteMethod::Reply,
            "CANCEL" => InviteMethod::Cancel,
            _ => InviteMethod::Other,
        };
        let uid = itip.uid().unwrap_or_default().to_owned();
        let stored = self.object_by_uid(actor, account.id, &uid).await?;
        let organizer = ic::object_organizer(&itip);
        let i_organize = organizer.as_ref().is_some_and(|o| mine.contains(o));
        let i_attend = ic::events(&itip).any(|e| ic::my_attendee(e, &mine).is_some());
        let mut reply = None;
        let mut allowed = Vec::new();
        let state = match method {
            InviteMethod::Request => {
                if !i_attend || i_organize {
                    InviteState::NotForMe
                } else {
                    let state = match &stored {
                        None => InviteState::New,
                        Some(stored) if cancelled(&stored.ical) => InviteState::Cancelled,
                        Some(stored) => {
                            let (message, copy) = (main(&itip), stored_for(&stored.ical, &itip));
                            match (message, copy) {
                                (Some(message), Some(copy))
                                    if newer(copy, message) && !newer(message, copy) =>
                                {
                                    InviteState::Outdated
                                }
                                _ => InviteState::Current,
                            }
                        }
                    };
                    if matches!(state, InviteState::New | InviteState::Current) && !received.in_junk
                    {
                        allowed = vec![
                            InviteAction::Accept,
                            InviteAction::Tentative,
                            InviteAction::Decline,
                        ];
                    }
                    state
                }
            }
            InviteMethod::Reply => {
                let replier = apply::replier(&itip);
                if let Some((address, partstat)) = &replier {
                    reply = Some(InviteReply {
                        address: address.clone(),
                        name: super::message::name_in(&itip, address),
                        partstat: partstat.clone(),
                        recurrence_id: main(&itip).and_then(|event| {
                            let line = ic::prop(event, "RECURRENCE-ID")?;
                            let zone = match &stored {
                                Some(stored) => {
                                    ic::master_zone(&stored.ical, &jiff::tz::TimeZone::UTC)
                                }
                                None => jiff::tz::TimeZone::UTC,
                            };
                            ic::local_in(&itip, line, &zone)
                        }),
                    });
                }
                match (&stored, &replier) {
                    (None, _) => InviteState::Outdated,
                    (Some(stored), Some((address, partstat)))
                        if ic::object_organizer(&stored.ical)
                            .is_some_and(|o| mine.contains(&o)) =>
                    {
                        let copy = stored_for(&stored.ical, &itip);
                        let line = copy.and_then(|c| ic::attendee(c, address));
                        match (line, main(&itip)) {
                            (None, _) => InviteState::NotForMe,
                            (Some(line), Some(message)) => {
                                let recorded = ic::param(line, "X-RUSTPOST-REPLY-DTSTAMP")
                                    .and_then(ic::utc_seconds);
                                let stamp = ic::dtstamp(message);
                                if ic::partstat(line) == *partstat
                                    && (recorded.is_some() || stamp.is_none())
                                    && recorded >= stamp
                                {
                                    InviteState::Applied
                                } else if copy
                                    .is_some_and(|c| ic::sequence(message) < ic::sequence(c))
                                    || recorded.zip(stamp).is_some_and(|(r, s)| s < r)
                                {
                                    InviteState::Outdated
                                } else {
                                    if received.from.as_deref() == Some(address.as_str())
                                        && !received.in_junk
                                    {
                                        allowed = vec![InviteAction::Apply];
                                    }
                                    InviteState::New
                                }
                            }
                            (Some(_), None) => InviteState::NotForMe,
                        }
                    }
                    (Some(_), _) => InviteState::NotForMe,
                }
            }
            InviteMethod::Cancel => {
                if i_organize {
                    InviteState::NotForMe
                } else {
                    match &stored {
                        None => InviteState::New,
                        Some(stored) => {
                            let applied = apply::apply(&itip, Some(&stored.ical), &mine);
                            if applied.change == apply::Change::Nothing {
                                InviteState::Applied
                            } else {
                                if !received.in_junk {
                                    allowed = vec![InviteAction::Apply, InviteAction::Remove];
                                }
                                InviteState::Current
                            }
                        }
                    }
                }
            }
            InviteMethod::Other => match &stored {
                None => InviteState::New,
                Some(_) => InviteState::Current,
            },
        };
        let my_partstat = if state == InviteState::NotForMe {
            None
        } else {
            stored
                .as_ref()
                .and_then(|s| stored_for(&s.ical, &itip))
                .and_then(|c| ic::my_attendee(c, &mine))
                .or_else(|| main(&itip).and_then(|c| ic::my_attendee(c, &mine)))
                .map(ic::partstat)
        };
        Ok(Some(Invite {
            email_id: email,
            method,
            itip,
            trust: received.trust,
            state,
            event: stored.map(|s| s.meta),
            my_partstat,
            reply,
            allowed,
            in_junk: received.in_junk,
        }))
    }

    /// Acts on an invitation (section 5.8). `Forbidden` when the action is
    /// not in the invite's allowed actions.
    pub async fn act_on_invite(
        &self,
        actor: &Actor<'_>,
        email: EmailId,
        action: InviteAction,
        calendar: Option<CalendarId>,
    ) -> Result<InviteOutcome> {
        let invite = self
            .invite(actor, email)
            .await?
            .ok_or(CalendarError::NotFound)?;
        if !invite.allowed.contains(&action) {
            return Err(CalendarError::Forbidden);
        }
        let account = actor.account;
        let mine = self.addresses(account.id).await?;
        let event = match (invite.method, action.partstat()) {
            (InviteMethod::Request, Some(partstat)) => {
                self.answer(actor, &invite, &mine, partstat, calendar)
                    .await?
            }
            (InviteMethod::Reply | InviteMethod::Cancel, None) if action == InviteAction::Apply => {
                self.deliver_itip(account, &invite.itip, calendar).await?.1
            }
            (InviteMethod::Cancel, None) => {
                if let Some(meta) = &invite.event {
                    let options = PutOptions {
                        precondition: Precondition::None,
                        schedule: false,
                        schedule_reply: false,
                    };
                    self.delete(
                        actor,
                        account.id,
                        meta.calendar,
                        &meta.resource_name,
                        options,
                    )
                    .await?;
                }
                None
            }
            _ => return Err(CalendarError::Forbidden),
        };
        let invite = self
            .invite(actor, email)
            .await?
            .ok_or(CalendarError::NotFound)?;
        Ok(InviteOutcome { event, invite })
    }

    /// Accept, tentative or decline: the user's copy gets their status and
    /// the planner sends the REPLY.
    async fn answer(
        &self,
        actor: &Actor<'_>,
        invite: &Invite,
        mine: &[String],
        partstat: &str,
        calendar: Option<CalendarId>,
    ) -> Result<Option<ObjectMeta>> {
        let account = actor.account;
        let set_mine = |object: &mut IcalObject| {
            for event in ic::events_mut(object) {
                let Some(address) = ic::my_attendee(event, mine).and_then(ic::address) else {
                    continue;
                };
                if let Some(line) = ic::attendee_mut(event, &address) {
                    ic::set_param(line, "PARTSTAT", partstat);
                    ic::remove_param(line, "RSVP");
                }
            }
        };
        let uid = invite.itip.uid().unwrap_or_default().to_owned();
        match self.object_by_uid(actor, account.id, &uid).await? {
            Some(stored) => {
                let mut ical = stored.ical.clone();
                set_mine(&mut ical);
                let options = PutOptions {
                    precondition: Precondition::IfMatch(stored.meta.etag()),
                    schedule: true,
                    schedule_reply: true,
                };
                let result = self
                    .put(
                        actor,
                        account.id,
                        stored.meta.calendar,
                        &stored.meta.resource_name,
                        ical,
                        options,
                    )
                    .await?;
                Ok(Some(result.meta))
            }
            None if partstat == "DECLINED" => {
                // Nothing is stored; the organizer still hears the answer.
                let now = unix_now();
                let mut messages = Vec::new();
                let organizer = ic::object_organizer(&invite.itip).unwrap_or_default();
                for event in ic::events(&invite.itip) {
                    let Some(line) = ic::my_attendee(event, mine) else {
                        continue;
                    };
                    let Some(sender) = ic::address(line) else {
                        continue;
                    };
                    let reply = itip::reply(&invite.itip, event, line, partstat, now);
                    messages.push(crate::OutboxMessage {
                        uid: uid.clone(),
                        method: "REPLY".into(),
                        sender,
                        recipient: organizer.clone(),
                        itip: reply.to_text(),
                        send_email: !itip::all_past(&invite.itip, now),
                    });
                }
                if !organizer.is_empty() && !mine.contains(&organizer) {
                    self.store
                        .enqueue_sched_messages(account.id, messages, now)
                        .await?;
                }
                Ok(None)
            }
            None => {
                let mut ical = apply::without_method(&invite.itip);
                set_mine(&mut ical);
                let calendar = match calendar {
                    Some(calendar) => calendar,
                    None => self.default_calendar_of(account).await?,
                };
                let result = self
                    .put(
                        actor,
                        account.id,
                        calendar,
                        &super::worker::resource_name(&uid),
                        ical,
                        PutOptions {
                            precondition: Precondition::IfNoneMatch,
                            schedule: true,
                            schedule_reply: true,
                        },
                    )
                    .await?;
                Ok(Some(result.meta))
            }
        }
    }

    async fn default_calendar_of(&self, account: &rp_mail::Account) -> Result<CalendarId> {
        let actor = Actor { account };
        let own = self.calendars_of(&actor, account.id).await?;
        own.iter()
            .find(|c| c.is_default)
            .or(own.first())
            .map(|c| c.id)
            .ok_or(CalendarError::NotFound)
    }
}
