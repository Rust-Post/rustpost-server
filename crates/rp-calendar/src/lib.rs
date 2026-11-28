//! The calendar domain: the only API that reads or changes calendars
//! (docs/calendar.md, section 3). CalDAV (`rp-dav`) and JMAP (`rp-jmap`)
//! are thin layers over it, as IMAP and JMAP are over `rp-mail`.
//!
//! Every operation takes the [`Actor`] asking and goes through one
//! permission check ([`access`]); there is no unchecked variant. Writes
//! call the scheduling [`Planner`] before they reach the store, and publish
//! the owner's account on the bus after they commit.

pub mod access;
mod calendars;
mod freebusy;
mod objects;
pub mod plan;
pub mod sched;

pub use calendars::valid_slug;
pub use objects::valid_resource_name;
pub use plan::{NoScheduling, ObjectChange, Plan, Planner};
pub use rp_core::{AccountId, CalendarId, Seq};
pub use rp_ical::freebusy::{Busy, Period};
pub use rp_ical::recur::Instance;
pub use rp_ical::{IcalError, IcalObject, TimeZone};
pub use rp_store::Account;
pub use rp_store::calendar::OutboxMessage;
pub use sched::{
    Invite, InviteAction, InviteMethod, InviteOutcome, InviteReply, InviteState, Trust,
};

use rp_mail::{Mail, MailError};
use rp_store::StoreError;
use rp_store::calendar::{CalendarRefusal, CalendarStore, CalendarStoreError};
use std::sync::Arc;
use thiserror::Error;

pub type ObjectId = rp_core::CalendarObjectId;
pub type EmailId = rp_core::EmailId;

/// Instances one request may return in total (docs/calendar.md 2.6).
pub const MAX_INSTANCES_PER_REQUEST: usize = 10_000;
/// The widest free/busy window, in seconds (62 days).
pub const MAX_FREE_BUSY_WINDOW: i64 = 62 * 86_400;
/// Tombstones are kept this long, in seconds (30 days).
pub const TOMBSTONE_RETENTION: i64 = 30 * 86_400;
/// Octets of iCalendar text per object.
pub const MAX_OBJECT_SIZE: usize = rp_ical::Limits::STORED.max_size;
/// ATTENDEEs per component.
pub const MAX_ATTENDEES: usize = rp_ical::Limits::STORED.max_attendees;

/// Who is asking. Every operation takes it; there is no unchecked variant.
#[derive(Clone, Copy, Debug)]
pub struct Actor<'a> {
    pub account: &'a Account,
}

impl<'a> Actor<'a> {
    pub fn new(account: &'a Account) -> Self {
        Self { account }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Availability {
    /// Events here make the owner busy.
    All,
    None,
}

impl Availability {
    pub fn as_str(self) -> &'static str {
        match self {
            Availability::All => rp_store::calendar::AVAILABILITY_ALL,
            Availability::None => rp_store::calendar::AVAILABILITY_NONE,
        }
    }

    fn parse(value: &str) -> Self {
        if value == rp_store::calendar::AVAILABILITY_NONE {
            Availability::None
        } else {
            Availability::All
        }
    }
}

/// What the viewer may do with a calendar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Owner,
    Write,
    Read,
}

impl Access {
    pub fn can_write(self) -> bool {
        matches!(self, Access::Owner | Access::Write)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShareAccess {
    Read,
    Write,
}

impl ShareAccess {
    pub fn as_str(self) -> &'static str {
        match self {
            ShareAccess::Read => rp_store::calendar::ACCESS_READ,
            ShareAccess::Write => rp_store::calendar::ACCESS_WRITE,
        }
    }

    fn parse(value: &str) -> Self {
        if value == rp_store::calendar::ACCESS_WRITE {
            ShareAccess::Write
        } else {
            ShareAccess::Read
        }
    }
}

/// A calendar as one user sees it: the owner's row merged with that user's
/// share row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CalendarView {
    pub owner: AccountId,
    pub id: CalendarId,
    pub slug: String,
    pub name: String,
    pub description: Option<String>,
    pub color: Option<String>,
    pub sort_order: u32,
    pub is_default: bool,
    pub is_subscribed: bool,
    pub is_visible: bool,
    /// Always `None` for a sharee.
    pub availability: Availability,
    pub time_zone: Option<String>,
    pub access: Access,
    pub modseq: Seq,
    pub tombstone_floor: Seq,
    /// Filled for the owner only.
    pub shares: Vec<Share>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Share {
    pub grantee: AccountId,
    pub login: String,
    pub display_name: String,
    pub access: ShareAccess,
}

/// A new calendar. `slug` is the CalDAV path segment; `None` makes a
/// lowercase UUID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NewCalendar {
    pub name: String,
    pub slug: Option<String>,
    pub description: Option<String>,
    /// `#RRGGBB`.
    pub color: Option<String>,
    pub sort_order: u32,
    pub is_visible: bool,
    pub availability: Availability,
    /// An IANA name.
    pub time_zone: Option<String>,
}

impl NewCalendar {
    pub fn named(name: &str) -> Self {
        Self {
            name: name.to_owned(),
            slug: None,
            description: None,
            color: None,
            sort_order: 0,
            is_visible: true,
            availability: Availability::All,
            time_zone: None,
        }
    }
}

/// `None` leaves a field alone; `Some(None)` clears it. A sharee may only
/// change `name`, `color`, `sort_order`, `is_subscribed` and `is_visible`;
/// `Some(None)` for name or colour then shows the owner's again.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CalendarChange {
    pub name: Option<Option<String>>,
    pub description: Option<Option<String>>,
    pub color: Option<Option<String>>,
    pub sort_order: Option<u32>,
    pub is_subscribed: Option<bool>,
    pub is_visible: Option<bool>,
    pub availability: Option<Availability>,
    pub time_zone: Option<Option<String>>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjectMeta {
    pub owner: AccountId,
    pub calendar: CalendarId,
    pub id: ObjectId,
    pub resource_name: String,
    pub uid: String,
    pub modseq: Seq,
    pub schedule_seq: Seq,
    pub size: u64,
    pub created_at: i64,
    pub updated_at: i64,
}

impl ObjectMeta {
    /// `"<id>-<modseq>"`, quotes included: a strong validator, the same for
    /// every reader.
    pub fn etag(&self) -> String {
        format!("\"{}-{}\"", self.id, self.modseq)
    }

    /// `"<id>-<schedule_seq>"`, quotes included.
    pub fn schedule_tag(&self) -> String {
        format!("\"{}-{}\"", self.id, self.schedule_seq)
    }

    fn from_record(owner: AccountId, record: rp_store::calendar::ObjectMetaRecord) -> Self {
        Self {
            owner,
            calendar: record.calendar_id,
            id: record.id,
            resource_name: record.resource_name,
            uid: record.uid,
            modseq: record.modseq,
            schedule_seq: record.schedule_seq,
            size: record.size,
            created_at: record.created_at,
            updated_at: record.updated_at,
        }
    }
}

/// An object as the actor may see it (redacted for sharees).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoredObject {
    pub meta: ObjectMeta,
    pub ical: IcalObject,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Precondition {
    None,
    /// An ETag as the client sent it, or `*`.
    IfMatch(String),
    IfNoneMatch,
    IfScheduleTagMatch(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutOptions {
    pub precondition: Precondition,
    /// false: no scheduling at all (JMAP sendSchedulingMessages=false).
    pub schedule: bool,
    /// CalDAV `Schedule-Reply: F` on DELETE.
    pub schedule_reply: bool,
}

impl Default for PutOptions {
    fn default() -> Self {
        Self {
            precondition: Precondition::None,
            schedule: true,
            schedule_reply: true,
        }
    }
}

impl PutOptions {
    pub fn with(precondition: Precondition) -> Self {
        Self {
            precondition,
            ..Self::default()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutResult {
    pub meta: ObjectMeta,
    pub created: bool,
    /// The stored text differs from what was given.
    pub rewritten: bool,
}

/// Changes after a sync token.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SyncPage {
    pub changed: Vec<ObjectMeta>,
    /// Resource names deleted or moved away.
    pub removed: Vec<String>,
    pub token: Seq,
    pub more: bool,
}

/// Why a change was refused (docs/calendar.md 3.2). Each protocol maps
/// these to its own errors.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The UID is taken by another resource of the same calendar.
    /// `existing` is that object's id, in decimal.
    UidConflict {
        existing: String,
    },
    /// The UID is taken in another calendar of the account; `existing` is
    /// that object's id, in decimal.
    UidInOtherCalendar {
        existing: String,
    },
    UidChanged,
    TooLarge,
    TooManyAttendees,
    TooManyObjects,
    TooManyCalendars,
    /// More than 100 shares on one calendar.
    TooManyShares,
    /// More instances than one request may return.
    TooManyInstances,
    DefaultCalendar,
    CalendarHasEvents,
    /// A calendar name, slug or resource name that is not allowed.
    InvalidName,
    InvalidColor,
    InvalidTimeZone,
    NotLocalUser,
    ShareWithSelf,
    ScheduledEventInSharedCalendar,
    PrivateEvent,
    NotOrganizerChange,
    DateOutOfRange,
}

#[derive(Debug, Error)]
pub enum CalendarError {
    #[error("not found")]
    NotFound,
    #[error("forbidden")]
    Forbidden,
    #[error("precondition failed")]
    PreconditionFailed,
    #[error("refused: {0:?}")]
    Refused(Refusal),
    #[error("invalid iCalendar: {0}")]
    Invalid(IcalError),
    #[error(transparent)]
    Store(StoreError),
    #[error(transparent)]
    Mail(#[from] MailError),
}

pub type Result<T> = std::result::Result<T, CalendarError>;

impl From<StoreError> for CalendarError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::NotFound(_) => CalendarError::NotFound,
            other => CalendarError::Store(other),
        }
    }
}

impl From<CalendarStoreError> for CalendarError {
    fn from(error: CalendarStoreError) -> Self {
        match error {
            CalendarStoreError::Store(error) => error.into(),
            CalendarStoreError::Refused(why) => match why {
                CalendarRefusal::PreconditionFailed | CalendarRefusal::DestinationExists => {
                    CalendarError::PreconditionFailed
                }
                CalendarRefusal::UidConflict { id, .. } => {
                    CalendarError::Refused(Refusal::UidConflict {
                        existing: id.to_string(),
                    })
                }
                CalendarRefusal::UidInOtherCalendar { id, .. } => {
                    CalendarError::Refused(Refusal::UidInOtherCalendar {
                        existing: id.to_string(),
                    })
                }
                CalendarRefusal::UidChanged => CalendarError::Refused(Refusal::UidChanged),
                CalendarRefusal::TooManyObjects => CalendarError::Refused(Refusal::TooManyObjects),
                CalendarRefusal::TooManyCalendars => {
                    CalendarError::Refused(Refusal::TooManyCalendars)
                }
                CalendarRefusal::TooManyShares => CalendarError::Refused(Refusal::TooManyShares),
                CalendarRefusal::DefaultCalendar => {
                    CalendarError::Refused(Refusal::DefaultCalendar)
                }
                CalendarRefusal::CalendarHasEvents => {
                    CalendarError::Refused(Refusal::CalendarHasEvents)
                }
                // A taken slug only happens on a CalDAV path that exists.
                CalendarRefusal::SlugTaken => CalendarError::PreconditionFailed,
            },
        }
    }
}

impl From<IcalError> for CalendarError {
    fn from(error: IcalError) -> Self {
        match error {
            IcalError::TooLarge => CalendarError::Refused(Refusal::TooLarge),
            IcalError::TooManyAttendees => CalendarError::Refused(Refusal::TooManyAttendees),
            IcalError::BeforeMinDate | IcalError::AfterMaxDate => CalendarError::Invalid(error),
            other => CalendarError::Invalid(other),
        }
    }
}

/// Settings of the `[calendar]` section.
#[derive(Clone, Debug)]
pub struct Config {
    /// The zone floating and all-day times are read in when the calendar
    /// has none (an IANA name).
    pub default_time_zone: String,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            default_time_zone: "Etc/UTC".into(),
        }
    }
}

#[derive(Clone)]
pub struct Calendars {
    pub(crate) store: Arc<dyn CalendarStore>,
    pub(crate) mail: Mail,
    pub(crate) planner: Arc<dyn Planner>,
    pub(crate) default_zone: TimeZone,
    pub(crate) default_zone_name: String,
    /// The authserv-id of our own `Authentication-Results` fields, which
    /// the iMIP trust checks read (docs/calendar.md section 6.6).
    pub(crate) authserv_id: String,
}

impl Calendars {
    /// Fails when the default time zone is not a known IANA name.
    pub fn new(
        store: Arc<dyn CalendarStore>,
        mail: Mail,
        config: Config,
    ) -> std::result::Result<Self, String> {
        let zone = rp_ical::tz::iana(&config.default_time_zone).ok_or_else(|| {
            format!(
                "{} is not a time zone this server knows",
                config.default_time_zone
            )
        })?;
        Ok(Self {
            store,
            mail,
            planner: Arc::new(NoScheduling),
            default_zone: zone,
            default_zone_name: config.default_time_zone,
            authserv_id: "localhost".into(),
        })
    }

    /// The server's hostname, which inbound SMTP and local delivery put in
    /// their `Authentication-Results` fields.
    pub fn with_authserv_id(mut self, hostname: &str) -> Self {
        self.authserv_id = hostname.to_owned();
        self
    }

    /// Replaces the planner (package B's scheduling).
    pub fn with_planner(mut self, planner: Arc<dyn Planner>) -> Self {
        self.planner = planner;
        self
    }

    pub fn mail(&self) -> &Mail {
        &self.mail
    }

    /// The server's zone for floating and all-day times.
    pub fn default_time_zone(&self) -> &TimeZone {
        &self.default_zone
    }

    pub fn default_time_zone_name(&self) -> &str {
        &self.default_zone_name
    }

    /// The zone floating and all-day times of a calendar are read in: its
    /// own, else the server's.
    pub fn floating_zone(&self, view: &CalendarView) -> TimeZone {
        view.time_zone
            .as_deref()
            .and_then(rp_ical::tz::iana)
            .unwrap_or_else(|| self.default_zone.clone())
    }

    /// Wakes sessions of the account after a commit.
    pub(crate) fn changed(&self, owner: AccountId) {
        self.mail.publish(owner);
    }

    // --- accounts as calendars see them ---------------------------------

    /// Every address of an account, lowercase, the login first.
    pub async fn addresses(&self, account: AccountId) -> Result<Vec<String>> {
        Ok(self.store.account_addresses(account).await?)
    }

    /// An enabled local account by id, for principals. Any authenticated
    /// user may look one up.
    pub async fn principal(&self, _actor: &Actor<'_>, id: AccountId) -> Result<Option<Account>> {
        Ok(self
            .store
            .calendar_account(id)
            .await?
            .filter(|a| !a.disabled)
            .map(|a| a.account))
    }

    /// An enabled local account by any of its addresses.
    pub async fn principal_by_address(
        &self,
        _actor: &Actor<'_>,
        address: &str,
    ) -> Result<Option<Account>> {
        Ok(self
            .store
            .calendar_account_by_address(address)
            .await?
            .filter(|a| !a.disabled)
            .map(|a| a.account))
    }

    /// Enabled accounts whose name or an address contains `text`
    /// (case-insensitive), by name. Fewer than 2 characters finds nothing.
    pub async fn search_principals(
        &self,
        _actor: &Actor<'_>,
        text: &str,
        limit: u32,
    ) -> Result<Vec<Account>> {
        if text.trim().chars().count() < 2 {
            return Ok(Vec::new());
        }
        Ok(self
            .store
            .search_accounts(text.trim(), limit.min(100))
            .await?
            .into_iter()
            .map(|a| a.account)
            .collect())
    }

    // --- maintenance ----------------------------------------------------

    /// Deletes tombstones older than [`TOMBSTONE_RETENTION`] (raising each
    /// calendar's floor) and finished scheduling queue rows.
    pub async fn purge(&self, now: i64) -> Result<u64> {
        let tombstones = self
            .store
            .purge_calendar_tombstones(now - TOMBSTONE_RETENTION)
            .await?;
        let queues = self.purge_queues(now).await?;
        Ok(tombstones + queues)
    }
}

pub(crate) fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests;
