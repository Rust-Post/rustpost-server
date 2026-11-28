//! Calendar storage (docs/calendar.md, sections 2 and 3). A trait of its
//! own so calendar code never touches the mail trait. Only `rp-calendar`
//! may call it: permissions, validation and scheduling live there, and the
//! store only enforces what must hold under concurrency (preconditions,
//! UID uniqueness, limits), inside the change's transaction.
//!
//! Every change reserves from the owner's `change_seq`, which takes the
//! account row lock, so writes to one account are serialised and commit in
//! sequence order. Changes that also touch another account (a share starts
//! or ends) lock the accounts in id order.

use crate::{Account, StoreError};
use async_trait::async_trait;
use rp_core::{AccountId, CalendarId, CalendarObjectId, EmailId, Seq};
use thiserror::Error;

/// Calendars per account (docs/calendar.md 2.6).
pub const MAX_CALENDARS: i64 = 100;
/// Objects per calendar.
pub const MAX_OBJECTS: i64 = 50_000;
/// Shares per calendar.
pub const MAX_SHARES: i64 = 100;

/// `change_log` kinds.
pub const KIND_CALENDAR: &str = "calendar";
pub const KIND_CALENDAR_EVENT: &str = "calendar_event";
/// Logged in the sharee's account when a share starts or ends.
pub const KIND_CALENDAR_SHARE: &str = "calendar_share";

pub const ACCESS_READ: &str = "read";
pub const ACCESS_WRITE: &str = "write";

pub const AVAILABILITY_ALL: &str = "all";
pub const AVAILABILITY_NONE: &str = "none";

/// Why the store refused a calendar change.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CalendarRefusal {
    /// The object is not in the expected version (or exists, or does not).
    PreconditionFailed,
    /// Another resource of the same calendar has this UID.
    UidConflict {
        id: CalendarObjectId,
        resource_name: String,
    },
    /// A resource of another calendar of the account has this UID.
    UidInOtherCalendar {
        id: CalendarObjectId,
        calendar_id: CalendarId,
        resource_name: String,
    },
    /// A replace would change the resource's UID.
    UidChanged,
    TooManyObjects,
    TooManyCalendars,
    TooManyShares,
    DefaultCalendar,
    CalendarHasEvents,
    /// The account has a calendar with this slug.
    SlugTaken,
    /// A move's destination name is taken.
    DestinationExists,
}

#[derive(Debug, Error)]
pub enum CalendarStoreError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error("refused: {0:?}")]
    Refused(CalendarRefusal),
}

pub type CalendarResult<T> = std::result::Result<T, CalendarStoreError>;

/// An account as calendars need it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalendarAccount {
    pub account: Account,
    pub disabled: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalendarRecord {
    pub id: CalendarId,
    pub slug: String,
    pub name: String,
    pub description: Option<String>,
    pub color: Option<String>,
    pub sort_order: i64,
    pub is_default: bool,
    pub is_visible: bool,
    /// [`AVAILABILITY_ALL`] or [`AVAILABILITY_NONE`].
    pub availability: String,
    pub time_zone: Option<String>,
    pub created_at: i64,
    pub modseq: Seq,
    pub tombstone_floor: Seq,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewCalendarRecord {
    pub slug: String,
    pub name: String,
    pub description: Option<String>,
    pub color: Option<String>,
    pub sort_order: i64,
    pub is_visible: bool,
    pub availability: String,
    pub time_zone: Option<String>,
    pub now: i64,
}

/// `None` leaves a field alone; `Some(None)` clears it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CalendarUpdate {
    pub name: Option<String>,
    pub description: Option<Option<String>>,
    pub color: Option<Option<String>>,
    pub sort_order: Option<i64>,
    pub is_visible: Option<bool>,
    pub availability: Option<String>,
    pub time_zone: Option<Option<String>>,
}

impl CalendarUpdate {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// A share and the sharee's own view of the calendar.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShareRecord {
    pub owner: AccountId,
    pub calendar_id: CalendarId,
    pub grantee: AccountId,
    pub grantee_login: String,
    pub grantee_name: String,
    /// [`ACCESS_READ`] or [`ACCESS_WRITE`].
    pub access: String,
    pub created_at: i64,
    pub name: Option<String>,
    pub color: Option<String>,
    pub sort_order: i64,
    pub is_subscribed: bool,
    pub is_visible: bool,
}

/// The sharee's view of a share. `Some(None)` clears an override.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShareViewUpdate {
    pub name: Option<Option<String>>,
    pub color: Option<Option<String>>,
    pub sort_order: Option<i64>,
    pub is_subscribed: Option<bool>,
    pub is_visible: Option<bool>,
}

/// A calendar shared with an account, with its owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SharedCalendar {
    pub owner: CalendarAccount,
    pub calendar: CalendarRecord,
    pub share: ShareRecord,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectMetaRecord {
    pub id: CalendarObjectId,
    pub calendar_id: CalendarId,
    pub resource_name: String,
    pub uid: String,
    pub size: u64,
    pub modseq: Seq,
    pub schedule_seq: Seq,
    pub created_at: i64,
    pub updated_at: i64,
    pub organizer: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectRecord {
    pub meta: ObjectMetaRecord,
    pub ical: String,
}

/// An object to create or replace, with what `rp_ical` indexed of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewObject {
    pub calendar_id: CalendarId,
    pub resource_name: String,
    pub uid: String,
    pub ical: String,
    pub first_start: i64,
    pub last_end: Option<i64>,
    pub is_recurring: bool,
    pub organizer: Option<String>,
    /// Moves `schedule_seq` (always for a new object).
    pub schedule_changed: bool,
    pub now: i64,
}

/// What must be true of the resource for a write to go ahead.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Expect {
    /// Whatever is there.
    Any,
    /// Nothing is at that name.
    Absent,
    /// The object at that name is this version.
    Version { id: CalendarObjectId, modseq: Seq },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutOutcome {
    pub meta: ObjectMetaRecord,
    pub created: bool,
}

/// A scheduling message for `calendar_sched_outbox` (docs/calendar.md 6.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxMessage {
    pub uid: String,
    /// `REQUEST`, `CANCEL` or `REPLY`.
    pub method: String,
    /// Lowercase address.
    pub sender: String,
    /// Lowercase address.
    pub recipient: String,
    pub itip: String,
    pub send_email: bool,
}

/// One page of changes to a calendar after a sync token.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChangesPage {
    /// Objects created or changed, by ascending modseq.
    pub changed: Vec<ObjectMetaRecord>,
    /// Resource names deleted or moved away.
    pub removed: Vec<String>,
    /// The token to continue from.
    pub token: Seq,
    /// Changes remain after `token`.
    pub more: bool,
}

#[async_trait]
pub trait CalendarStore: Send + Sync + 'static {
    // --- accounts, as calendars see them ---------------------------------
    async fn calendar_account(&self, id: AccountId) -> CalendarResult<Option<CalendarAccount>>;
    async fn calendar_account_by_address(
        &self,
        address: &str,
    ) -> CalendarResult<Option<CalendarAccount>>;
    /// Every address of the account, lowercase: the login first, then the
    /// others sorted.
    async fn account_addresses(&self, id: AccountId) -> CalendarResult<Vec<String>>;
    /// Enabled accounts whose display name or any address contains `text`
    /// (case-insensitive), ordered by display name, at most `limit`.
    async fn search_accounts(&self, text: &str, limit: u32)
    -> CalendarResult<Vec<CalendarAccount>>;

    // --- calendars -------------------------------------------------------
    /// The owner's calendars, by sort order then id.
    async fn calendars(&self, owner: AccountId) -> CalendarResult<Vec<CalendarRecord>>;
    async fn calendar(
        &self,
        owner: AccountId,
        id: CalendarId,
    ) -> CalendarResult<Option<CalendarRecord>>;
    async fn calendar_by_slug(
        &self,
        owner: AccountId,
        slug: &str,
    ) -> CalendarResult<Option<CalendarRecord>>;
    /// `TooManyCalendars`, `SlugTaken`. Logs a `calendar` change.
    async fn create_calendar(
        &self,
        owner: AccountId,
        new: NewCalendarRecord,
    ) -> CalendarResult<CalendarRecord>;
    /// Logs a `calendar` change and moves the calendar's modseq.
    async fn update_calendar(
        &self,
        owner: AccountId,
        id: CalendarId,
        change: CalendarUpdate,
    ) -> CalendarResult<CalendarRecord>;
    /// `DefaultCalendar`; `CalendarHasEvents` unless `remove_events`.
    /// Removes the objects, tombstones and shares with it; each sharee
    /// gets a `calendar_share` change.
    async fn destroy_calendar(
        &self,
        owner: AccountId,
        id: CalendarId,
        remove_events: bool,
    ) -> CalendarResult<()>;
    async fn set_default_calendar(&self, owner: AccountId, id: CalendarId) -> CalendarResult<()>;

    // --- sharing ---------------------------------------------------------
    /// Every share of the owner's calendars, by calendar then grantee login.
    async fn shares_by_owner(&self, owner: AccountId) -> CalendarResult<Vec<ShareRecord>>;
    /// Calendars of other accounts shared with `grantee`, with their
    /// owners, whether subscribed or not.
    async fn shared_with(&self, grantee: AccountId) -> CalendarResult<Vec<SharedCalendar>>;
    /// Grants or changes a share. `TooManyShares`. Logs `calendar` in the
    /// owner's account and, for a new share, `calendar_share` in the
    /// grantee's.
    async fn share(
        &self,
        owner: AccountId,
        calendar: CalendarId,
        grantee: AccountId,
        access: &str,
        now: i64,
    ) -> CalendarResult<()>;
    /// Says whether there was a share. Logs like [`Self::share`].
    async fn unshare(
        &self,
        owner: AccountId,
        calendar: CalendarId,
        grantee: AccountId,
    ) -> CalendarResult<bool>;
    /// `NotFound` without a share. Logs `calendar` in the owner's account.
    async fn update_share_view(
        &self,
        owner: AccountId,
        calendar: CalendarId,
        grantee: AccountId,
        change: ShareViewUpdate,
    ) -> CalendarResult<()>;

    // --- objects ---------------------------------------------------------
    async fn objects(
        &self,
        owner: AccountId,
        calendar: CalendarId,
    ) -> CalendarResult<Vec<ObjectMetaRecord>>;
    async fn object(
        &self,
        owner: AccountId,
        id: CalendarObjectId,
    ) -> CalendarResult<Option<ObjectRecord>>;
    async fn object_by_name(
        &self,
        owner: AccountId,
        calendar: CalendarId,
        resource_name: &str,
    ) -> CalendarResult<Option<ObjectRecord>>;
    /// The objects with these names that exist, in no particular order.
    async fn objects_by_names(
        &self,
        owner: AccountId,
        calendar: CalendarId,
        names: &[String],
    ) -> CalendarResult<Vec<ObjectRecord>>;
    async fn object_by_uid(
        &self,
        owner: AccountId,
        uid: &str,
    ) -> CalendarResult<Option<ObjectRecord>>;
    /// Objects whose stored range overlaps `[from, to)` widened by a day on
    /// each side (docs/calendar.md 2.2): candidates for expansion.
    async fn objects_in_range(
        &self,
        owner: AccountId,
        calendars: &[CalendarId],
        from: i64,
        to: i64,
    ) -> CalendarResult<Vec<ObjectRecord>>;
    /// Changes after `since` (0: everything), at most `limit` entries.
    async fn changes(
        &self,
        owner: AccountId,
        calendar: CalendarId,
        since: Seq,
        limit: usize,
    ) -> CalendarResult<ChangesPage>;
    /// Creates or replaces, writes the outbox rows, logs, moves the
    /// calendar's modseq, all in one transaction. `PreconditionFailed`,
    /// `UidConflict`, `UidInOtherCalendar`, `UidChanged`,
    /// `TooManyObjects`; `NotFound` for an unknown calendar.
    async fn put_object(
        &self,
        owner: AccountId,
        object: NewObject,
        expect: Expect,
        outbox: Vec<OutboxMessage>,
    ) -> CalendarResult<PutOutcome>;
    /// Deletes and leaves a tombstone. `NotFound`, `PreconditionFailed`.
    async fn delete_object(
        &self,
        owner: AccountId,
        calendar: CalendarId,
        resource_name: &str,
        expect: Expect,
        outbox: Vec<OutboxMessage>,
        now: i64,
    ) -> CalendarResult<ObjectMetaRecord>;
    /// Moves within the owner's account, keeping the object's id and UID;
    /// the source keeps a tombstone. `NotFound`, `PreconditionFailed`,
    /// `DestinationExists`, `TooManyObjects`.
    #[allow(clippy::too_many_arguments)]
    async fn move_object(
        &self,
        owner: AccountId,
        from: CalendarId,
        resource_name: &str,
        to: CalendarId,
        new_name: &str,
        expect: Expect,
        now: i64,
    ) -> CalendarResult<ObjectMetaRecord>;
    /// Deletes tombstones from before `before` and raises each calendar's
    /// `tombstone_floor` to the highest modseq it removed.
    async fn purge_calendar_tombstones(&self, before: i64) -> CalendarResult<u64>;

    // --- scheduling queues (work package B) -----------------------------

    /// Adds outbox rows sent by `account`, all due at `now`, outside any
    /// object change: a REPLY declining an invitation that was never
    /// stored (docs/calendar.md section 5.8).
    async fn enqueue_sched_messages(
        &self,
        account: AccountId,
        messages: Vec<OutboxMessage>,
        now: i64,
    ) -> CalendarResult<()>;

    /// Leases up to `limit` due outbox rows to `lease_owner` until
    /// `lease_until`. A row is due when it is pending, its next attempt (or
    /// the end of an abandoned lease) is at or before `now`, and no older
    /// pending row exists for the same account, UID and recipient, so the
    /// messages of one conversation leave in order. Two concurrent callers
    /// never get the same row.
    async fn claim_sched_outbox(
        &self,
        lease_owner: &str,
        now: i64,
        lease_until: i64,
        limit: i64,
    ) -> CalendarResult<Vec<SchedOutboxRow>>;
    /// Records that the local delivery of a leased row happened. False if
    /// `lease_owner` lost the lease.
    async fn mark_sched_delivered_locally(
        &self,
        lease_owner: &str,
        id: i64,
    ) -> CalendarResult<bool>;
    /// Ends an attempt at a leased row: `Done` and `Failed` are final,
    /// `Retry` makes it due again later. Counts the attempt and releases the
    /// lease. False if `lease_owner` lost the lease.
    async fn finish_sched_outbox(
        &self,
        lease_owner: &str,
        id: i64,
        finish: SchedFinish,
    ) -> CalendarResult<bool>;
    /// Leases up to `limit` pending iMIP rows, oldest first, like
    /// [`Self::claim_sched_outbox`].
    async fn claim_imip_inbox(
        &self,
        lease_owner: &str,
        now: i64,
        lease_until: i64,
        limit: i64,
    ) -> CalendarResult<Vec<ImipRow>>;
    /// Ends the work on a leased iMIP row with a final state and an outcome
    /// code. False if `lease_owner` lost the lease.
    async fn finish_imip_inbox(
        &self,
        lease_owner: &str,
        account: AccountId,
        email: EmailId,
        state: ImipState,
        outcome: &str,
    ) -> CalendarResult<bool>;
    /// Gives a leased iMIP row back for another attempt at `next_attempt_at`
    /// (a failure that may pass, such as a store error). Counts the attempt.
    async fn retry_imip_inbox(
        &self,
        lease_owner: &str,
        account: AccountId,
        email: EmailId,
        next_attempt_at: i64,
    ) -> CalendarResult<bool>;
    /// The iMIP row of an email, if it has one.
    async fn imip_status(
        &self,
        account: AccountId,
        email: EmailId,
    ) -> CalendarResult<Option<ImipStatus>>;
    /// Deletes finished rows of both queues (`done`, `failed`, `applied`,
    /// `ignored`) created before `before`, and returns how many.
    async fn purge_sched_queues(&self, before: i64) -> CalendarResult<u64>;
}

// ---------------------------------------------------------------------------
// Scheduling queues (work package B, docs/calendar.md section 6).
// ---------------------------------------------------------------------------

/// A leased `calendar_sched_outbox` row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SchedOutboxRow {
    pub id: i64,
    /// The account that made the change and sends the message.
    pub account_id: AccountId,
    pub message: OutboxMessage,
    pub created_at: i64,
    /// Attempts that finished before this one.
    pub attempts: i64,
    /// The local part already happened; a retry only sends the email.
    pub delivered_locally: bool,
}

/// How an attempt at an outbox row ended.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SchedFinish {
    Done,
    /// Try again at `next_attempt_at`.
    Retry {
        next_attempt_at: i64,
        error: String,
    },
    /// Given up for good.
    Failed {
        error: String,
    },
}

/// A leased `calendar_imip_inbox` row: a delivered email with a calendar
/// part, waiting for the iMIP worker (section 6.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImipRow {
    pub account_id: AccountId,
    pub email_id: EmailId,
    pub created_at: i64,
    /// Attempts that finished before this one.
    pub attempts: i64,
}

/// Final states of an iMIP row; the outcome code says why (section 6.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImipState {
    Applied,
    Ignored,
    Failed,
}

impl ImipState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::Ignored => "ignored",
            Self::Failed => "failed",
        }
    }
}

/// What the iMIP worker recorded about one email.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImipStatus {
    /// `pending`, `applied`, `ignored` or `failed`.
    pub state: String,
    pub outcome: Option<String>,
}
