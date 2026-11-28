//! The scheduling hook (docs/calendar.md 3.4): the seam between the
//! calendar core and scheduling. `put` and `delete` call the planner
//! before they write; what it returns is stored in the same transaction.
//!
//! [`NoScheduling`] sends nothing. The real planner lives in [`crate::sched`].

use crate::{Account, IcalObject, OutboxMessage, Refusal};

/// One change to an object, as the planner sees it.
pub struct ObjectChange<'a> {
    pub owner: &'a Account,
    /// Every address of the owner, lowercase.
    pub owner_addresses: &'a [String],
    /// The attendee addresses (of `old` and `new`, lowercase) that belong to
    /// local accounts, looked up before planning so the planner stays pure
    /// and can still write `SCHEDULE-STATUS=1.2` for them. Settled during
    /// implementation (docs/calendar.md section 3.4).
    pub local_attendees: &'a [String],
    pub old: Option<&'a IcalObject>,
    /// None: delete.
    pub new: Option<&'a IcalObject>,
    pub schedule_reply: bool,
    pub now: i64,
}

#[derive(Clone, Debug, Default)]
pub struct Plan {
    /// The object to store instead of `new` (SEQUENCE, SCHEDULE-STATUS …).
    pub rewritten: Option<IcalObject>,
    /// Rows for calendar_sched_outbox.
    pub messages: Vec<OutboxMessage>,
    /// Moves schedule_seq.
    pub schedule_changed: bool,
}

pub trait Planner: Send + Sync + 'static {
    /// Pure: no I/O. Refuses illegal changes (`NotOrganizerChange`).
    fn plan(&self, change: &ObjectChange<'_>) -> Result<Plan, Refusal>;
}

/// Sends nothing and rewrites nothing. Every change counts as one that
/// matters to scheduling, so Schedule-Tag follows the ETag.
pub struct NoScheduling;

impl Planner for NoScheduling {
    fn plan(&self, _change: &ObjectChange<'_>) -> Result<Plan, Refusal> {
        Ok(Plan {
            rewritten: None,
            messages: Vec::new(),
            schedule_changed: true,
        })
    }
}
