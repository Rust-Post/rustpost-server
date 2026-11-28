//! Scheduling and iMIP (docs/calendar.md, section 6): work package B.
//!
//! Package A ships this module as placeholders so the call sites exist:
//! the workers find nothing to do and no email carries an invitation yet.
//! Package B replaces this file (and adds the planner, iTIP generation,
//! `apply`, trust evaluation and the wording) without touching the rest of
//! the crate.

use crate::{Actor, CalendarId, Calendars, EmailId, Result};

/// An invitation found in an email (docs/calendar.md 5.8). Placeholder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invite {
    pub email_id: EmailId,
}

/// What the user does with an invitation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InviteAction {
    Accept,
    Tentative,
    Decline,
    Apply,
    Remove,
}

/// The result of acting on an invitation. Placeholder.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InviteOutcome {
    pub invite: Invite,
}

impl Calendars {
    /// The invitation carried by an email, if any. Nothing until B lands.
    pub async fn invite(&self, _actor: &Actor<'_>, _email: EmailId) -> Result<Option<Invite>> {
        Ok(None)
    }

    pub async fn act_on_invite(
        &self,
        _actor: &Actor<'_>,
        _email: EmailId,
        _action: InviteAction,
        _calendar: Option<CalendarId>,
    ) -> Result<InviteOutcome> {
        Err(crate::CalendarError::NotFound)
    }

    /// Delivers due rows of `calendar_sched_outbox` and says how many.
    /// Nothing until B lands: no planner writes rows yet.
    pub async fn run_sched_outbox(&self, _node: &str) -> Result<usize> {
        Ok(0)
    }

    /// Applies due rows of `calendar_imip_inbox`. Nothing until B lands.
    pub async fn run_imip_inbox(&self, _node: &str) -> Result<usize> {
        Ok(0)
    }

    /// Deletes finished queue rows. Nothing until B lands.
    pub(crate) async fn purge_queues(&self, _now: i64) -> Result<u64> {
        Ok(0)
    }
}
