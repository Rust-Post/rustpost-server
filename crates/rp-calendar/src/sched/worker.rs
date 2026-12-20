//! The outbox worker (section 6.1) and the iMIP inbox worker (section
//! 6.5), run by the node's scheduler role. Both claim rows with a lease,
//! so any number of nodes can run them.

use super::apply::{self, Change, Outcome};
use super::ical as ic;
use super::message::{self, Party};
use super::trust::{self, Trust};
use super::unix_now;
use crate::{
    Actor, CalendarError, Calendars, ObjectMeta, Precondition, PutOptions, Refusal, Result,
};
use rp_ical::IcalObject;
use rp_mail::{Account, MailError, SubmitEnvelope};
use rp_store::calendar::{CalendarStoreError, ImipRow, ImipState, SchedFinish, SchedOutboxRow};
use std::sync::Arc;

/// How long a claimed row is ours.
const LEASE: i64 = 300;
const BATCH: i64 = 32;
/// Outbox rows are retried this long, then fail for good.
const GIVE_UP_AFTER: i64 = 24 * 3600;
/// iMIP rows that keep failing are given up after this many attempts.
const IMIP_ATTEMPTS: i64 = 5;
/// Finished queue rows are kept this long, for support.
const KEEP_FINISHED: i64 = 7 * 24 * 3600;

/// Parsing limits for iTIP messages we generated or received.
pub(crate) fn itip_limits() -> rp_ical::Limits {
    rp_ical::Limits::STORED
}

/// The retry delay after `attempts` failed attempts, as the mail queue's
/// schedule grows: one minute, then doubling, at most an hour.
fn backoff(attempts: i64) -> i64 {
    (60_i64 << attempts.clamp(0, 6)).min(3600)
}

enum Failure {
    /// May pass: retry with backoff.
    Temporary(String),
    /// Will not pass.
    Permanent(String),
}

impl From<CalendarError> for Failure {
    fn from(error: CalendarError) -> Self {
        match error {
            CalendarError::Store(_)
            | CalendarError::Mail(_)
            | CalendarError::PreconditionFailed => Failure::Temporary(error.to_string()),
            other => Failure::Permanent(other.to_string()),
        }
    }
}

impl From<CalendarStoreError> for Failure {
    fn from(error: CalendarStoreError) -> Self {
        Failure::Temporary(error.to_string())
    }
}

impl From<rp_store::StoreError> for Failure {
    fn from(error: rp_store::StoreError) -> Self {
        Failure::Temporary(error.to_string())
    }
}

impl From<MailError> for Failure {
    fn from(error: MailError) -> Self {
        match error {
            MailError::Submission(why) => Failure::Permanent(why),
            MailError::Attachment(refusal) => Failure::Permanent(refusal.text()),
            other => Failure::Temporary(other.to_string()),
        }
    }
}

/// A received scheduling email, as the iMIP worker and the mail view's
/// invitation banner read it.
pub(crate) struct Received {
    pub itip: IcalObject,
    pub method: String,
    /// The single `From` address, lowercase; `None` with zero or several.
    pub from: Option<String>,
    pub trust: Trust,
    /// `Auto-Submitted` other than `no`.
    pub automatic: bool,
    pub in_junk: bool,
}

/// Leaf parts of the message's own tree with a calendar media type, in
/// order.
fn calendar_parts(node: &rp_mime::BodyNode, out: &mut Vec<rp_mime::BodyNode>) {
    if node.is_multipart() {
        for child in &node.children {
            calendar_parts(child, out);
        }
        return;
    }
    let (kind, sub) = (node.media_type.as_str(), node.media_subtype.as_str());
    if (kind.eq_ignore_ascii_case("text") && sub.eq_ignore_ascii_case("calendar"))
        || (kind.eq_ignore_ascii_case("application") && sub.eq_ignore_ascii_case("ics"))
    {
        out.push(node.clone());
    }
}

impl Calendars {
    /// The default calendar of the account.
    async fn default_calendar(&self, account: &Account) -> Result<crate::CalendarId> {
        let actor = Actor { account };
        let own = self.calendars_of(&actor, account.id).await?;
        own.iter()
            .find(|c| c.is_default)
            .or(own.first())
            .map(|c| c.id)
            .ok_or(CalendarError::NotFound)
    }

    /// Applies an iTIP message to the calendar of `account` (section 6.4)
    /// and stores the result, without scheduling anything in turn. New
    /// events go to `calendar`, else to the default calendar.
    pub(crate) async fn deliver_itip(
        &self,
        account: &Account,
        itip: &IcalObject,
        calendar: Option<crate::CalendarId>,
    ) -> Result<(Outcome, Option<ObjectMeta>)> {
        let actor = Actor { account };
        let mine = self.addresses(account.id).await?;
        let Some(uid) = itip.uid().map(str::to_owned) else {
            return Ok((Outcome::Unparsable, None));
        };
        let quiet = |precondition| PutOptions {
            precondition,
            schedule: false,
            schedule_reply: false,
        };
        for _ in 0..3 {
            let existing = self.object_by_uid(&actor, account.id, &uid).await?;
            let applied = apply::apply(itip, existing.as_ref().map(|o| &o.ical), &mine);
            let stored = match applied.change {
                Change::Nothing => return Ok((applied.outcome, existing.map(|o| o.meta))),
                Change::Create(object) => {
                    let calendar = match calendar {
                        Some(calendar) => calendar,
                        None => self.default_calendar(account).await?,
                    };
                    let name = resource_name(&uid);
                    self.put(
                        &actor,
                        account.id,
                        calendar,
                        &name,
                        object,
                        quiet(Precondition::IfNoneMatch),
                    )
                    .await
                }
                Change::Replace(object) => {
                    let Some(existing) = existing else {
                        continue;
                    };
                    self.put(
                        &actor,
                        account.id,
                        existing.meta.calendar,
                        &existing.meta.resource_name,
                        object,
                        quiet(Precondition::IfMatch(existing.meta.etag())),
                    )
                    .await
                }
            };
            match stored {
                Ok(result) => return Ok((applied.outcome, Some(result.meta))),
                // Someone changed the copy meanwhile: read it again.
                Err(CalendarError::PreconditionFailed)
                | Err(CalendarError::Refused(Refusal::UidConflict { .. }))
                | Err(CalendarError::Refused(Refusal::UidInOtherCalendar { .. })) => continue,
                Err(other) => return Err(other),
            }
        }
        Err(CalendarError::PreconditionFailed)
    }

    // --- the outbox worker -----------------------------------------------

    /// Works through due outbox rows; returns how many it handled.
    pub async fn run_sched_outbox(&self, node: &str) -> Result<usize> {
        let now = unix_now();
        let rows = self
            .store
            .claim_sched_outbox(node, now, now + LEASE, BATCH)
            .await?;
        let count = rows.len();
        for row in rows {
            let finish = match self.send_row(node, &row).await {
                Ok(()) => SchedFinish::Done,
                Err(Failure::Temporary(error)) if now - row.created_at < GIVE_UP_AFTER => {
                    tracing::warn!(id = row.id, %error, "scheduling message will be retried");
                    SchedFinish::Retry {
                        next_attempt_at: now + backoff(row.attempts),
                        error,
                    }
                }
                Err(Failure::Temporary(error) | Failure::Permanent(error)) => {
                    tracing::warn!(id = row.id, %error, "scheduling message failed for good");
                    self.mark_failed(&row).await;
                    SchedFinish::Failed { error }
                }
            };
            self.store.finish_sched_outbox(node, row.id, finish).await?;
        }
        Ok(count)
    }

    async fn send_row(&self, node: &str, row: &SchedOutboxRow) -> std::result::Result<(), Failure> {
        let message = &row.message;
        let itip = rp_ical::parse(&message.itip, &itip_limits())
            .map_err(|e| Failure::Permanent(e.to_string()))?;
        let recipient = self.mail.lookup_recipient(&message.recipient).await?;
        if !row.delivered_locally
            && let Some(recipient) = &recipient
        {
            let (outcome, _) = self.deliver_itip(recipient, &itip, None).await?;
            tracing::debug!(id = row.id, outcome = outcome.code(), "delivered locally");
            self.store
                .mark_sched_delivered_locally(node, row.id)
                .await?;
        }
        if !message.send_email {
            return Ok(());
        }
        let Some(sender) = self.mail.user(row.account_id).await? else {
            return Err(Failure::Permanent("the sending account is gone".into()));
        };
        let from = Party {
            name: message::name_in(&itip, &message.sender)
                .or_else(|| Some(sender.account.display_name.clone()).filter(|n| !n.is_empty())),
            address: message.sender.clone(),
        };
        let to = Party {
            name: message::name_in(&itip, &message.recipient),
            address: message.recipient.clone(),
        };
        let raw = message::build(&message.method, &itip, from, to, unix_now());
        let envelope = SubmitEnvelope {
            mail_from: message.sender.clone(),
            rcpt_to: vec![message.recipient.clone()],
        };
        self.mail
            .submit(&sender.account, envelope, Arc::new(raw))
            .await?;
        Ok(())
    }

    /// `SCHEDULE-STATUS=5.1` for the recipient on the sender's copy, when
    /// an organizer's message could not be delivered.
    async fn mark_failed(&self, row: &SchedOutboxRow) {
        if row.message.method == "REPLY" {
            return;
        }
        let result: Result<()> = async {
            let Some(info) = self.mail.user(row.account_id).await? else {
                return Ok(());
            };
            let actor = Actor {
                account: &info.account,
            };
            let Some(stored) = self
                .object_by_uid(&actor, info.account.id, &row.message.uid)
                .await?
            else {
                return Ok(());
            };
            let mut ical = stored.ical.clone();
            for event in ic::events_mut(&mut ical) {
                if let Some(line) = ic::attendee_mut(event, &row.message.recipient) {
                    ic::set_param(line, "SCHEDULE-STATUS", "5.1");
                }
            }
            if ical != stored.ical {
                let options = PutOptions {
                    precondition: Precondition::IfMatch(stored.meta.etag()),
                    schedule: false,
                    schedule_reply: false,
                };
                self.put(
                    &actor,
                    info.account.id,
                    stored.meta.calendar,
                    &stored.meta.resource_name,
                    ical,
                    options,
                )
                .await?;
            }
            Ok(())
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(%error, "could not record a scheduling failure");
        }
    }

    // --- the iMIP inbox worker -------------------------------------------

    /// Reads the first calendar part with a METHOD of an email of
    /// `account`, with what the trust checks need.
    pub(crate) async fn received(
        &self,
        account: &Account,
        email: rp_core::EmailId,
    ) -> Result<Option<Received>> {
        let Some(record) = self.mail.email(account.id, email).await? else {
            return Ok(None);
        };
        let meta = self.mail.email_meta(account.id, email).await?;
        let raw = self.mail.email_raw(account.org_id, &record).await?;
        let mut parts = Vec::new();
        calendar_parts(&meta.body, &mut parts);
        let mut found = None;
        for part in parts {
            let text = rp_mime::part_text(&raw, &part).text;
            let Ok(itip) = rp_ical::parse(&text, &itip_limits()) else {
                continue;
            };
            let Some(method) = itip.method().map(str::to_ascii_uppercase) else {
                continue;
            };
            if ic::events(&itip).next().is_some() {
                found = Some((itip, method));
                break;
            }
        }
        let Some((itip, method)) = found else {
            return Ok(None);
        };
        let senders: Vec<String> = meta
            .envelope
            .from
            .iter()
            .filter_map(|addr| addr.address.as_deref())
            .map(rp_core::normalize_address)
            .collect();
        let from = (senders.len() == 1).then(|| senders[0].clone());
        let trust = match &from {
            Some(from) => {
                let local = match self.mail.lookup_recipient(from).await? {
                    Some(owner) => self.addresses(owner.id).await?,
                    None => Vec::new(),
                };
                let results = rp_mime::header_values(&raw, "Authentication-Results");
                trust::evaluate(&results, &self.authserv_id, from, &local)
            }
            None => Trust::Unverified,
        };
        let automatic = rp_mime::header_values(&raw, "Auto-Submitted")
            .first()
            .is_some_and(|value| {
                let kind = value.split(';').next().unwrap_or("").trim();
                !kind.eq_ignore_ascii_case("no")
            });
        let mailboxes = self.mail.mailboxes(account.id).await?;
        let junk: Vec<i64> = mailboxes
            .iter()
            .filter(|m| m.role.as_deref() == Some("junk"))
            .map(|m| m.id)
            .collect();
        let in_junk = record
            .mailboxes
            .iter()
            .any(|m| junk.contains(&m.mailbox_id));
        Ok(Some(Received {
            itip,
            method,
            from,
            trust,
            automatic,
            in_junk,
        }))
    }

    /// Works through delivered scheduling emails; returns how many.
    pub async fn run_imip_inbox(&self, node: &str) -> Result<usize> {
        let now = unix_now();
        let rows = self
            .store
            .claim_imip_inbox(node, now, now + LEASE, BATCH)
            .await?;
        let count = rows.len();
        for row in rows {
            match self.process_imip(&row).await {
                Ok((state, outcome)) => {
                    tracing::debug!(email = row.email_id, outcome = outcome.code(), "imip");
                    self.store
                        .finish_imip_inbox(
                            node,
                            row.account_id,
                            row.email_id,
                            state,
                            outcome.code(),
                        )
                        .await?;
                }
                Err(error) if row.attempts + 1 < IMIP_ATTEMPTS => {
                    tracing::warn!(email = row.email_id, %error, "imip message will be retried");
                    self.store
                        .retry_imip_inbox(
                            node,
                            row.account_id,
                            row.email_id,
                            now + backoff(row.attempts),
                        )
                        .await?;
                }
                Err(error) => {
                    tracing::warn!(email = row.email_id, %error, "imip message failed");
                    self.store
                        .finish_imip_inbox(
                            node,
                            row.account_id,
                            row.email_id,
                            ImipState::Failed,
                            Outcome::Unparsable.code(),
                        )
                        .await?;
                }
            }
        }
        Ok(count)
    }

    /// The table of section 6.5.
    async fn process_imip(&self, row: &ImipRow) -> Result<(ImipState, Outcome)> {
        let ignored = |outcome| Ok((ImipState::Ignored, outcome));
        let Some(info) = self.mail.user(row.account_id).await? else {
            return ignored(Outcome::Unparsable);
        };
        let account = &info.account;
        let Some(received) = self.received(account, row.email_id).await? else {
            return ignored(Outcome::Unparsable);
        };
        if received.automatic || received.in_junk {
            return ignored(Outcome::Unsupported);
        }
        let mine = self.addresses(account.id).await?;
        let itip = &received.itip;
        let organizer = ic::object_organizer(itip);
        let from = received.from.as_deref();
        let trusted = received.trust.is_trusted();
        let outcome = match received.method.as_str() {
            "REPLY" => {
                let replier = apply::replier(itip).map(|(address, _)| address);
                if trusted && from.is_some() && from == replier.as_deref() {
                    self.deliver_itip(account, itip, None).await?.0
                } else {
                    Outcome::Unverified
                }
            }
            "REQUEST" | "CANCEL" => {
                let actor = Actor { account };
                let uid = itip.uid().unwrap_or_default();
                let existing = self.object_by_uid(&actor, account.id, uid).await?;
                if organizer.as_ref().is_some_and(|o| mine.contains(o)) {
                    Outcome::Loop
                } else if existing.is_none() {
                    if received.method == "REQUEST" {
                        Outcome::New
                    } else {
                        Outcome::UnknownEvent
                    }
                } else if trusted && from.is_some() && from == organizer.as_deref() {
                    self.deliver_itip(account, itip, None).await?.0
                } else {
                    Outcome::Unverified
                }
            }
            _ => Outcome::Unsupported,
        };
        let state = if outcome == Outcome::Applied {
            ImipState::Applied
        } else {
            ImipState::Ignored
        };
        Ok((state, outcome))
    }

    /// Deletes finished scheduling queue rows older than a week; `purge`
    /// calls it with the tombstones.
    pub(crate) async fn purge_queues(&self, now: i64) -> Result<u64> {
        Ok(self.store.purge_sched_queues(now - KEEP_FINISHED).await?)
    }
}

/// `<uid>.ics` with anything outside `[A-Za-z0-9._@-]` replaced.
pub(crate) fn resource_name(uid: &str) -> String {
    let safe: String = uid
        .chars()
        .take(200)
        .map(|c| {
            if c.is_ascii_alphanumeric() || "._@-".contains(c) {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{safe}.ics")
}
