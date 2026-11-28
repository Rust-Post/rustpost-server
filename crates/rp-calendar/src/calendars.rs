//! Calendars and sharing.

use crate::access::{Operation, check};
use crate::{
    Access, Account, AccountId, Actor, Availability, CalendarChange, CalendarError, CalendarId,
    CalendarView, Calendars, NewCalendar, Refusal, Result, Share, ShareAccess, unix_now,
};
use rp_store::calendar::{
    CalendarRecord, CalendarUpdate, NewCalendarRecord, ShareRecord, ShareViewUpdate,
};

/// Calendar names: 1 to 255 octets, no control characters.
pub(crate) fn valid_name(name: &str) -> bool {
    !name.trim().is_empty() && name.len() <= 255 && !name.chars().any(char::is_control)
}

/// CalDAV slugs: `[A-Za-z0-9._-]{1,64}`, not `inbox`, `outbox` or
/// `shared.*` (docs/calendar.md 4.1).
pub fn valid_slug(slug: &str) -> bool {
    (1..=64).contains(&slug.len())
        && slug
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        && !matches!(slug, "inbox" | "outbox" | "." | "..")
        && !slug.starts_with("shared.")
}

/// `#RRGGBB`, uppercased; anything else is refused.
pub(crate) fn normalize_color(color: &str) -> Result<String> {
    let color = color.trim();
    let hex = color
        .strip_prefix('#')
        .filter(|h| h.len() == 6 && h.bytes().all(|b| b.is_ascii_hexdigit()));
    match hex {
        Some(hex) => Ok(format!("#{}", hex.to_ascii_uppercase())),
        None => Err(CalendarError::Refused(Refusal::InvalidColor)),
    }
}

fn check_zone(zone: &str) -> Result<String> {
    rp_ical::tz::iana(zone)
        .and_then(|z| z.iana_name().map(str::to_owned))
        .ok_or(CalendarError::Refused(Refusal::InvalidTimeZone))
}

fn order(value: i64) -> u32 {
    u32::try_from(value.max(0)).unwrap_or(u32::MAX)
}

fn share_of(record: &ShareRecord) -> Share {
    Share {
        grantee: record.grantee,
        login: record.grantee_login.clone(),
        display_name: record.grantee_name.clone(),
        access: ShareAccess::parse(&record.access),
    }
}

pub(crate) fn owner_view(
    owner: AccountId,
    record: CalendarRecord,
    shares: Vec<Share>,
) -> CalendarView {
    CalendarView {
        owner,
        id: record.id,
        slug: record.slug,
        name: record.name,
        description: record.description,
        color: record.color,
        sort_order: order(record.sort_order),
        is_default: record.is_default,
        is_subscribed: true,
        is_visible: record.is_visible,
        availability: Availability::parse(&record.availability),
        time_zone: record.time_zone,
        access: Access::Owner,
        modseq: record.modseq,
        tombstone_floor: record.tombstone_floor,
        shares,
    }
}

pub(crate) fn sharee_view(
    owner: AccountId,
    record: CalendarRecord,
    share: &ShareRecord,
) -> CalendarView {
    CalendarView {
        owner,
        id: record.id,
        slug: record.slug,
        name: share.name.clone().unwrap_or(record.name),
        description: record.description,
        color: share.color.clone().or(record.color),
        sort_order: order(share.sort_order),
        is_default: false,
        is_subscribed: share.is_subscribed,
        is_visible: share.is_visible,
        availability: Availability::None,
        time_zone: record.time_zone,
        access: if share.access == rp_store::calendar::ACCESS_WRITE {
            Access::Write
        } else {
            Access::Read
        },
        modseq: record.modseq,
        tombstone_floor: record.tombstone_floor,
        shares: Vec::new(),
    }
}

impl Calendars {
    async fn own_calendars(&self, owner: AccountId) -> Result<Vec<CalendarView>> {
        let records = self.store.calendars(owner).await?;
        let shares = self.store.shares_by_owner(owner).await?;
        Ok(records
            .into_iter()
            .map(|record| {
                let of_it = shares
                    .iter()
                    .filter(|s| s.calendar_id == record.id)
                    .map(share_of)
                    .collect();
                owner_view(owner, record, of_it)
            })
            .collect())
    }

    async fn shared_calendars(&self, actor: &Actor<'_>) -> Result<Vec<CalendarView>> {
        Ok(self
            .store
            .shared_with(actor.account.id)
            .await?
            .into_iter()
            .filter(|s| !s.owner.disabled)
            .map(|s| sharee_view(s.owner.account.id, s.calendar, &s.share))
            .collect())
    }

    /// Own calendars plus those shared with the actor (subscribed or not).
    pub async fn calendars(&self, actor: &Actor<'_>) -> Result<Vec<CalendarView>> {
        let mut all = self.own_calendars(actor.account.id).await?;
        all.extend(self.shared_calendars(actor).await?);
        Ok(all)
    }

    /// Calendars of `owner` the actor can see (all of them if actor is
    /// owner).
    pub async fn calendars_of(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
    ) -> Result<Vec<CalendarView>> {
        if owner == actor.account.id {
            return self.own_calendars(owner).await;
        }
        Ok(self
            .shared_calendars(actor)
            .await?
            .into_iter()
            .filter(|c| c.owner == owner)
            .collect())
    }

    /// One calendar, or `NotFound` when the actor cannot see it.
    pub async fn calendar(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        id: CalendarId,
    ) -> Result<CalendarView> {
        if owner == actor.account.id {
            let record = self
                .store
                .calendar(owner, id)
                .await?
                .ok_or(CalendarError::NotFound)?;
            let shares = self
                .store
                .shares_by_owner(owner)
                .await?
                .iter()
                .filter(|s| s.calendar_id == id)
                .map(share_of)
                .collect();
            return Ok(owner_view(owner, record, shares));
        }
        self.calendars_of(actor, owner)
            .await?
            .into_iter()
            .find(|c| c.id == id)
            .ok_or(CalendarError::NotFound)
    }

    /// The actor's own calendar by its CalDAV slug.
    pub async fn calendar_by_slug(
        &self,
        actor: &Actor<'_>,
        slug: &str,
    ) -> Result<Option<CalendarView>> {
        let owner = actor.account.id;
        let Some(record) = self.store.calendar_by_slug(owner, slug).await? else {
            return Ok(None);
        };
        self.calendar(actor, owner, record.id).await.map(Some)
    }

    pub async fn create_calendar(
        &self,
        actor: &Actor<'_>,
        new: NewCalendar,
    ) -> Result<CalendarView> {
        if !valid_name(&new.name) {
            return Err(CalendarError::Refused(Refusal::InvalidName));
        }
        let slug = match new.slug {
            Some(slug) if valid_slug(&slug) => slug,
            Some(_) => return Err(CalendarError::Refused(Refusal::InvalidName)),
            None => uuid::Uuid::new_v4().to_string(),
        };
        let color = new.color.as_deref().map(normalize_color).transpose()?;
        let time_zone = new.time_zone.as_deref().map(check_zone).transpose()?;
        let owner = actor.account.id;
        let record = self
            .store
            .create_calendar(
                owner,
                NewCalendarRecord {
                    slug,
                    name: new.name,
                    description: new.description,
                    color,
                    sort_order: i64::from(new.sort_order),
                    is_visible: new.is_visible,
                    availability: new.availability.as_str().into(),
                    time_zone,
                    now: unix_now(),
                },
            )
            .await?;
        self.changed(owner);
        Ok(owner_view(owner, record, Vec::new()))
    }

    /// Owner: everything. Sharee: name, color, sort_order, is_subscribed,
    /// is_visible, stored on the share row.
    pub async fn update_calendar(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        id: CalendarId,
        change: CalendarChange,
    ) -> Result<CalendarView> {
        let view = self.calendar(actor, owner, id).await?;
        let manages = change.description.is_some()
            || change.availability.is_some()
            || change.time_zone.is_some();
        check(
            Some(view.access),
            if manages {
                Operation::ManageCalendar
            } else {
                Operation::ChangeOwnView
            },
        )?;
        let color = match &change.color {
            Some(Some(color)) => Some(Some(normalize_color(color)?)),
            Some(None) => Some(None),
            None => None,
        };
        if let Some(Some(name)) = &change.name
            && !valid_name(name)
        {
            return Err(CalendarError::Refused(Refusal::InvalidName));
        }
        if view.access == Access::Owner {
            let name = match change.name {
                Some(Some(name)) => Some(name),
                Some(None) => return Err(CalendarError::Refused(Refusal::InvalidName)),
                None => None,
            };
            let time_zone = match change.time_zone {
                Some(Some(zone)) => Some(Some(check_zone(&zone)?)),
                other => other,
            };
            let update = CalendarUpdate {
                name,
                description: change.description,
                color,
                sort_order: change.sort_order.map(i64::from),
                is_visible: change.is_visible,
                availability: change.availability.map(|a| a.as_str().to_owned()),
                time_zone,
            };
            if !update.is_empty() {
                self.store.update_calendar(owner, id, update).await?;
                self.changed(owner);
            }
        } else {
            let update = ShareViewUpdate {
                name: change.name,
                color,
                sort_order: change.sort_order.map(i64::from),
                is_subscribed: change.is_subscribed,
                is_visible: change.is_visible,
            };
            if update != ShareViewUpdate::default() {
                self.store
                    .update_share_view(owner, id, actor.account.id, update)
                    .await?;
                self.changed(owner);
            }
        }
        self.calendar(actor, owner, id).await
    }

    /// Owner only. Never sends scheduling messages. The default calendar
    /// cannot be destroyed (`Refused(DefaultCalendar)`).
    pub async fn destroy_calendar(
        &self,
        actor: &Actor<'_>,
        id: CalendarId,
        remove_events: bool,
    ) -> Result<()> {
        let owner = actor.account.id;
        let view = self.calendar(actor, owner, id).await?;
        check(Some(view.access), Operation::ManageCalendar)?;
        if view.is_default {
            return Err(CalendarError::Refused(Refusal::DefaultCalendar));
        }
        self.store
            .destroy_calendar(owner, id, remove_events)
            .await?;
        self.changed(owner);
        for share in &view.shares {
            self.changed(share.grantee);
        }
        Ok(())
    }

    pub async fn set_default_calendar(&self, actor: &Actor<'_>, id: CalendarId) -> Result<()> {
        let owner = actor.account.id;
        let view = self.calendar(actor, owner, id).await?;
        check(Some(view.access), Operation::ManageCalendar)?;
        self.store.set_default_calendar(owner, id).await?;
        self.changed(owner);
        Ok(())
    }

    /// Grants or changes a share. Owner only; any enabled local account
    /// but the owner.
    pub async fn share(
        &self,
        actor: &Actor<'_>,
        id: CalendarId,
        grantee: AccountId,
        access: ShareAccess,
    ) -> Result<()> {
        let owner = actor.account.id;
        let view = self.calendar(actor, owner, id).await?;
        check(Some(view.access), Operation::ManageCalendar)?;
        if grantee == owner {
            return Err(CalendarError::Refused(Refusal::ShareWithSelf));
        }
        let local = self.store.calendar_account(grantee).await?;
        if !local.is_some_and(|a| !a.disabled) {
            return Err(CalendarError::Refused(Refusal::NotLocalUser));
        }
        self.store
            .share(owner, id, grantee, access.as_str(), unix_now())
            .await?;
        self.changed(owner);
        self.changed(grantee);
        Ok(())
    }

    pub async fn unshare(
        &self,
        actor: &Actor<'_>,
        id: CalendarId,
        grantee: AccountId,
    ) -> Result<()> {
        let owner = actor.account.id;
        let view = self.calendar(actor, owner, id).await?;
        check(Some(view.access), Operation::ManageCalendar)?;
        if self.store.unshare(owner, id, grantee).await? {
            self.changed(owner);
            self.changed(grantee);
        }
        Ok(())
    }

    /// Owners whose calendars the actor can see, for the JMAP session.
    pub async fn sharers(&self, actor: &Actor<'_>) -> Result<Vec<Account>> {
        let mut owners: Vec<Account> = Vec::new();
        for shared in self.store.shared_with(actor.account.id).await? {
            if !shared.owner.disabled && !owners.iter().any(|o| o.id == shared.owner.account.id) {
                owners.push(shared.owner.account);
            }
        }
        Ok(owners)
    }
}
