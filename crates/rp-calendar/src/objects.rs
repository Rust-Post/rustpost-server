//! Objects: reads, writes and sync.

use crate::access::{self, Operation, check, for_sharee, is_private, keep_owner_alarms};
use crate::plan::{ObjectChange, Plan};
use crate::{
    Access, AccountId, Actor, CalendarError, CalendarId, CalendarView, Calendars, Instance,
    MAX_ATTENDEES, MAX_INSTANCES_PER_REQUEST, MAX_OBJECT_SIZE, ObjectId, ObjectMeta, Precondition,
    PutOptions, PutResult, Refusal, Result, Seq, StoredObject, SyncPage, TimeZone, unix_now,
};
use rp_ical::recur::{MAX_INSTANCES, expand};
use rp_ical::{IcalObject, Limits};
use rp_store::calendar::{CalendarRefusal, CalendarStoreError, Expect, NewObject, ObjectRecord};

/// Times a write is retried when another write got in between its read
/// and its commit.
const ATTEMPTS: usize = 4;

/// Resource names: 1 to 255 octets, no `/`, no control characters.
pub fn valid_resource_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && !name.contains('/')
        && !name.chars().any(char::is_control)
}

/// An ETag or Schedule-Tag the client sent, as `(id, seq)`. Weak tags and
/// anything we did not make never match.
fn parse_tag(tag: &str) -> Option<(ObjectId, Seq)> {
    let inner = tag.trim().strip_prefix('"')?.strip_suffix('"')?;
    let (id, seq) = inner.split_once('-')?;
    Some((id.parse().ok()?, seq.parse().ok()?))
}

/// The client's precondition against the version just read.
fn precondition_holds(precondition: &Precondition, old: Option<&ObjectMeta>) -> bool {
    match precondition {
        Precondition::None => true,
        Precondition::IfNoneMatch => old.is_none(),
        Precondition::IfMatch(tags) => old.is_some_and(|old| {
            tags.split(',').any(|tag| {
                let tag = tag.trim();
                tag == "*" || parse_tag(tag) == Some((old.id, old.modseq))
            })
        }),
        Precondition::IfScheduleTagMatch(tag) => {
            old.is_some_and(|old| parse_tag(tag) == Some((old.id, old.schedule_seq)))
        }
    }
}

fn expect_of(old: Option<&ObjectMeta>) -> Expect {
    match old {
        Some(old) => Expect::Version {
            id: old.id,
            modseq: old.modseq,
        },
        None => Expect::Absent,
    }
}

fn is_race(error: &CalendarStoreError) -> bool {
    matches!(
        error,
        CalendarStoreError::Refused(CalendarRefusal::PreconditionFailed)
    )
}

/// A stored object's text, parsed. Objects were validated when written,
/// so a failure here is corruption; it is reported, not hidden.
pub(crate) fn parse_stored(record: &ObjectRecord) -> Result<IcalObject> {
    rp_ical::parse(
        &record.ical,
        &Limits {
            max_size: usize::MAX,
            max_lines: usize::MAX,
            max_overrides: usize::MAX,
            max_attendees: usize::MAX,
        },
    )
    .map_err(CalendarError::Invalid)
}

/// The checks every stored object passes besides permissions.
fn validate(object: &IcalObject) -> Result<()> {
    object.validate_stored()?;
    if !access::attendees_within(object, MAX_ATTENDEES) {
        return Err(CalendarError::Refused(Refusal::TooManyAttendees));
    }
    Ok(())
}

impl Calendars {
    fn meta(owner: AccountId, record: &ObjectRecord) -> ObjectMeta {
        ObjectMeta::from_record(owner, record.meta.clone())
    }

    /// The object as the actor may see it.
    fn visible(&self, view: &CalendarView, record: ObjectRecord) -> Result<StoredObject> {
        let ical = parse_stored(&record)?;
        let ical = if view.access == Access::Owner {
            ical
        } else {
            for_sharee(&ical)
        };
        Ok(StoredObject {
            meta: Self::meta(view.owner, &record),
            ical,
        })
    }

    pub async fn object(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        id: ObjectId,
    ) -> Result<StoredObject> {
        let record = self
            .store
            .object(owner, id)
            .await?
            .ok_or(CalendarError::NotFound)?;
        let view = self.calendar(actor, owner, record.meta.calendar_id).await?;
        check(Some(view.access), Operation::Read)?;
        self.visible(&view, record)
    }

    pub async fn object_by_name(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        calendar: CalendarId,
        resource_name: &str,
    ) -> Result<StoredObject> {
        let view = self.calendar(actor, owner, calendar).await?;
        let record = self
            .store
            .object_by_name(owner, calendar, resource_name)
            .await?
            .ok_or(CalendarError::NotFound)?;
        self.visible(&view, record)
    }

    /// Several objects of one calendar by name, for multiget. Names that do
    /// not exist are left out.
    pub async fn objects_by_names(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        calendar: CalendarId,
        names: &[String],
    ) -> Result<Vec<StoredObject>> {
        let view = self.calendar(actor, owner, calendar).await?;
        let records = self.store.objects_by_names(owner, calendar, names).await?;
        records
            .into_iter()
            .map(|r| self.visible(&view, r))
            .collect()
    }

    /// The object with this UID in any calendar of `owner` the actor can
    /// see.
    pub async fn object_by_uid(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        uid: &str,
    ) -> Result<Option<StoredObject>> {
        let Some(record) = self.store.object_by_uid(owner, uid).await? else {
            return Ok(None);
        };
        match self.calendar(actor, owner, record.meta.calendar_id).await {
            Ok(view) => self.visible(&view, record).map(Some),
            Err(CalendarError::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Metadata of every object, for PROPFIND and full sync.
    pub async fn list(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        calendar: CalendarId,
    ) -> Result<Vec<ObjectMeta>> {
        self.calendar(actor, owner, calendar).await?;
        Ok(self
            .store
            .objects(owner, calendar)
            .await?
            .into_iter()
            .map(|m| ObjectMeta::from_record(owner, m))
            .collect())
    }

    /// Objects with an instance in `[from, to)`, unexpanded. Floating and
    /// all-day times are read in the calendar's zone.
    pub async fn in_range(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        calendar: CalendarId,
        from: i64,
        to: i64,
    ) -> Result<Vec<StoredObject>> {
        let view = self.calendar(actor, owner, calendar).await?;
        let zone = self.floating_zone(&view);
        let mut found = Vec::new();
        for record in self
            .store
            .objects_in_range(owner, &[calendar], from, to)
            .await?
        {
            let ical = parse_stored(&record)?;
            if !expand(&ical, from, to, &zone, 1).instances.is_empty() {
                found.push(self.visible(&view, record)?);
            }
        }
        Ok(found)
    }

    /// Instances in `[from, to)` across calendars of one owner, ascending.
    /// `floating` is the zone for floating and all-day times.
    pub async fn instances(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        calendars: &[CalendarId],
        from: i64,
        to: i64,
        floating: &TimeZone,
    ) -> Result<Vec<(ObjectMeta, Instance)>> {
        let visible = self.calendars_of(actor, owner).await?;
        let wanted: Vec<CalendarId> = calendars
            .iter()
            .copied()
            .filter(|id| visible.iter().any(|v| v.id == *id))
            .collect();
        if wanted.len() != calendars.len() {
            return Err(CalendarError::NotFound);
        }
        let mut out = Vec::new();
        for record in self
            .store
            .objects_in_range(owner, &wanted, from, to)
            .await?
        {
            let ical = parse_stored(&record)?;
            let expansion = expand(&ical, from, to, floating, MAX_INSTANCES);
            if expansion.truncated {
                tracing::info!(object = record.meta.id, "expansion truncated");
            }
            let meta = Self::meta(owner, &record);
            for instance in expansion.instances {
                out.push((meta.clone(), instance));
            }
            if out.len() > MAX_INSTANCES_PER_REQUEST {
                return Err(CalendarError::Refused(Refusal::TooManyInstances));
            }
        }
        out.sort_by_key(|(meta, i)| (i.start, i.end, meta.id, i.component));
        Ok(out)
    }

    /// Changes after `since` (None: everything), for sync-collection.
    /// A token below the calendar's tombstone floor, or ahead of it, is
    /// `PreconditionFailed`: the client must sync from scratch.
    pub async fn changes(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        calendar: CalendarId,
        since: Option<Seq>,
        limit: usize,
    ) -> Result<SyncPage> {
        let view = self.calendar(actor, owner, calendar).await?;
        let since = since.unwrap_or(0);
        if since != 0 && (since < view.tombstone_floor || since > view.modseq) {
            return Err(CalendarError::PreconditionFailed);
        }
        let page = self.store.changes(owner, calendar, since, limit).await?;
        Ok(SyncPage {
            changed: page
                .changed
                .into_iter()
                .map(|m| ObjectMeta::from_record(owner, m))
                .collect(),
            // A full sync lists only what exists.
            removed: if since == 0 { Vec::new() } else { page.removed },
            token: page.token,
            more: page.more,
        })
    }

    async fn plan(
        &self,
        owner: AccountId,
        old: Option<&IcalObject>,
        new: Option<&IcalObject>,
        options: &PutOptions,
    ) -> Result<Plan> {
        if !options.schedule {
            return Ok(Plan {
                schedule_changed: true,
                ..Plan::default()
            });
        }
        let account = self
            .store
            .calendar_account(owner)
            .await?
            .ok_or(CalendarError::NotFound)?
            .account;
        let addresses = self.store.account_addresses(owner).await?;
        let mut local = Vec::new();
        for object in [old, new].into_iter().flatten() {
            for event in object.events() {
                for line in event.props("ATTENDEE") {
                    let Some(address) = rp_ical::value::cal_address(&line.value) else {
                        continue;
                    };
                    if !local.contains(&address)
                        && self
                            .store
                            .calendar_account_by_address(&address)
                            .await?
                            .is_some()
                    {
                        local.push(address);
                    }
                }
            }
        }
        let change = ObjectChange {
            owner: &account,
            owner_addresses: &addresses,
            local_attendees: &local,
            old,
            new,
            schedule_reply: options.schedule_reply,
            now: unix_now(),
        };
        self.planner.plan(&change).map_err(CalendarError::Refused)
    }

    /// Creates or replaces an object. Validates, enforces permissions,
    /// uniqueness and limits, plans scheduling, stores, logs, publishes.
    pub async fn put(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        calendar: CalendarId,
        resource_name: &str,
        ical: IcalObject,
        options: PutOptions,
    ) -> Result<PutResult> {
        if !valid_resource_name(resource_name) {
            return Err(CalendarError::Refused(Refusal::InvalidName));
        }
        let view = self.calendar(actor, owner, calendar).await?;
        check(Some(view.access), Operation::Read)?;
        if !view.access.can_write() {
            return Err(CalendarError::Forbidden);
        }
        validate(&ical)?;
        let given = ical.to_text();
        if given.len() > MAX_OBJECT_SIZE {
            return Err(CalendarError::Refused(Refusal::TooLarge));
        }
        let uid = ical
            .uid()
            .ok_or(CalendarError::Invalid(rp_ical::IcalError::InvalidObject(
                "no UID",
            )))?
            .to_owned();
        let zone = self.floating_zone(&view);
        for _ in 0..ATTEMPTS {
            let old_record = self
                .store
                .object_by_name(owner, calendar, resource_name)
                .await?;
            let old_meta = old_record.as_ref().map(|r| Self::meta(owner, r));
            if !precondition_holds(&options.precondition, old_meta.as_ref()) {
                return Err(CalendarError::PreconditionFailed);
            }
            let old = old_record.as_ref().map(parse_stored).transpose()?;
            let scheduling =
                ical.is_scheduling() || old.as_ref().is_some_and(IcalObject::is_scheduling);
            let private = is_private(&ical) || old.as_ref().is_some_and(is_private);
            check(
                Some(view.access),
                Operation::WriteObject {
                    scheduling,
                    private,
                },
            )?;
            let mut new = ical.clone();
            if view.access != Access::Owner {
                keep_owner_alarms(&mut new, old.as_ref());
            }
            let plan = self.plan(owner, old.as_ref(), Some(&new), &options).await?;
            let stored = plan.rewritten.unwrap_or(new);
            let text = stored.to_text();
            if text.len() > MAX_OBJECT_SIZE {
                return Err(CalendarError::Refused(Refusal::TooLarge));
            }
            let index = stored.index(&zone);
            let object = NewObject {
                calendar_id: calendar,
                resource_name: resource_name.to_owned(),
                uid: uid.clone(),
                ical: text.clone(),
                first_start: index.first_start,
                last_end: index.last_end,
                is_recurring: index.is_recurring,
                organizer: index.organizer,
                schedule_changed: plan.schedule_changed || old.is_none(),
                now: unix_now(),
            };
            match self
                .store
                .put_object(owner, object, expect_of(old_meta.as_ref()), plan.messages)
                .await
            {
                Ok(outcome) => {
                    self.changed(owner);
                    return Ok(PutResult {
                        meta: ObjectMeta::from_record(owner, outcome.meta),
                        created: outcome.created,
                        rewritten: text != given,
                    });
                }
                Err(error) if is_race(&error) => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Err(CalendarError::PreconditionFailed)
    }

    pub async fn delete(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        calendar: CalendarId,
        resource_name: &str,
        options: PutOptions,
    ) -> Result<()> {
        let view = self.calendar(actor, owner, calendar).await?;
        for _ in 0..ATTEMPTS {
            let old_record = self
                .store
                .object_by_name(owner, calendar, resource_name)
                .await?
                .ok_or(CalendarError::NotFound)?;
            let old_meta = Self::meta(owner, &old_record);
            if !precondition_holds(&options.precondition, Some(&old_meta)) {
                return Err(CalendarError::PreconditionFailed);
            }
            let old = parse_stored(&old_record)?;
            check(
                Some(view.access),
                Operation::WriteObject {
                    scheduling: old.is_scheduling(),
                    private: is_private(&old),
                },
            )?;
            let plan = self.plan(owner, Some(&old), None, &options).await?;
            match self
                .store
                .delete_object(
                    owner,
                    calendar,
                    resource_name,
                    expect_of(Some(&old_meta)),
                    plan.messages,
                    unix_now(),
                )
                .await
            {
                Ok(_) => {
                    self.changed(owner);
                    return Ok(());
                }
                Err(error) if is_race(&error) => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Err(CalendarError::PreconditionFailed)
    }

    /// Within one owner only; needs write on both calendars. An existing
    /// destination is `PreconditionFailed` (`Overwrite: F`).
    #[allow(clippy::too_many_arguments)]
    pub async fn move_object(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        from: CalendarId,
        resource_name: &str,
        to: CalendarId,
        new_name: &str,
        precondition: Precondition,
    ) -> Result<PutResult> {
        if !valid_resource_name(new_name) {
            return Err(CalendarError::Refused(Refusal::InvalidName));
        }
        let source = self.calendar(actor, owner, from).await?;
        let target = self.calendar(actor, owner, to).await?;
        for _ in 0..ATTEMPTS {
            let record = self
                .store
                .object_by_name(owner, from, resource_name)
                .await?
                .ok_or(CalendarError::NotFound)?;
            let meta = Self::meta(owner, &record);
            if !precondition_holds(&precondition, Some(&meta)) {
                return Err(CalendarError::PreconditionFailed);
            }
            let object = parse_stored(&record)?;
            let operation = Operation::WriteObject {
                scheduling: object.is_scheduling(),
                private: is_private(&object),
            };
            check(Some(source.access), operation)?;
            check(Some(target.access), operation)?;
            match self
                .store
                .move_object(
                    owner,
                    from,
                    resource_name,
                    to,
                    new_name,
                    expect_of(Some(&meta)),
                    unix_now(),
                )
                .await
            {
                Ok(moved) => {
                    self.changed(owner);
                    return Ok(PutResult {
                        meta: ObjectMeta::from_record(owner, moved),
                        created: true,
                        rewritten: false,
                    });
                }
                Err(CalendarStoreError::Refused(CalendarRefusal::PreconditionFailed)) => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Err(CalendarError::PreconditionFailed)
    }
}
