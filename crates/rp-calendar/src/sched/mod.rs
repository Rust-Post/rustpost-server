//! Scheduling (docs/calendar.md section 6), work package B: the planner
//! behind `put` and `delete`, iTIP messages, applying them to a calendar,
//! the outbox and iMIP workers, trust in incoming mail, the invitation
//! emails, and acting on invitations from the mail view.

pub mod apply;
pub mod ical;
pub mod invite;
pub mod itip;
mod message;
mod planner;
/// Moved to `rp_mailauth::trust` (docs/crypto.md 3.3); re-exported here.
pub use rp_mailauth::trust;
pub mod wording;
mod worker;

pub use invite::{Invite, InviteAction, InviteMethod, InviteOutcome, InviteReply, InviteState};
pub use planner::SchedulingPlanner;
pub use trust::Trust;

pub(crate) fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests;
