//! Free/busy (docs/calendar.md 6.7).

use crate::access::{Operation, check};
use crate::objects::parse_stored;
use crate::{
    Actor, Availability, Busy, CalendarError, CalendarId, CalendarView, Calendars,
    MAX_FREE_BUSY_WINDOW, Period, Refusal, Result,
};
use rp_core::AccountId;
use rp_ical::freebusy::{clip, merge};
use rp_ical::recur::{MAX_INSTANCES, expand};
use rp_ical::{Component, IcalObject, value};

fn check_window(from: i64, to: i64) -> Result<()> {
    if to <= from || to - from > MAX_FREE_BUSY_WINDOW {
        return Err(CalendarError::Refused(Refusal::TooLarge));
    }
    Ok(())
}

/// The user's own PARTSTAT in a component, if they are an attendee.
fn own_partstat(event: &Component, addresses: &[String]) -> Option<String> {
    event
        .props("ATTENDEE")
        .find(|a| value::cal_address(&a.value).is_some_and(|x| addresses.contains(&x)))
        .map(|a| {
            a.param("PARTSTAT")
                .unwrap_or("NEEDS-ACTION")
                .to_ascii_uppercase()
        })
}

/// How busy one instance of `event` makes the user, or `None` when it
/// does not count.
fn busy_of(event: &Component, addresses: &[String]) -> Option<Busy> {
    let upper = |name: &str| event.value(name).map(|v| v.trim().to_ascii_uppercase());
    if upper("TRANSP").as_deref() == Some("TRANSPARENT") {
        return None;
    }
    let status = upper("STATUS");
    if status.as_deref() == Some("CANCELLED") {
        return None;
    }
    let partstat = own_partstat(event, addresses);
    match partstat.as_deref() {
        Some("DECLINED") | Some("DELEGATED") => None,
        Some("TENTATIVE") | Some("NEEDS-ACTION") => Some(Busy::Tentative),
        _ if status.as_deref() == Some("TENTATIVE") => Some(Busy::Tentative),
        _ => Some(Busy::Confirmed),
    }
}

impl Calendars {
    async fn busy_in(
        &self,
        owner: AccountId,
        views: &[CalendarView],
        addresses: &[String],
        from: i64,
        to: i64,
        exclude_uid: Option<&str>,
    ) -> Result<Vec<Period>> {
        let mut periods = Vec::new();
        for view in views {
            let zone = self.floating_zone(view);
            for record in self
                .store
                .objects_in_range(owner, &[view.id], from, to)
                .await?
            {
                if exclude_uid == Some(record.meta.uid.as_str()) {
                    continue;
                }
                let object: IcalObject = parse_stored(&record)?;
                let events = object.events();
                for instance in expand(&object, from, to, &zone, MAX_INSTANCES).instances {
                    let Some(event) = events.get(instance.component) else {
                        continue;
                    };
                    if let Some(busy) = busy_of(event, addresses) {
                        periods.push(Period {
                            start: instance.start,
                            end: instance.end.max(instance.start),
                            busy,
                        });
                    }
                }
            }
        }
        Ok(clip(merge(periods), from, to))
    }

    /// Busy periods of a local user between two instants, merged. `None`
    /// if the address is not a local account. Any authenticated local user
    /// may ask about any local user; only times and status leave.
    pub async fn free_busy(
        &self,
        _actor: &Actor<'_>,
        address: &str,
        from: i64,
        to: i64,
        exclude_uid: Option<&str>,
    ) -> Result<Option<Vec<Period>>> {
        check_window(from, to)?;
        let Some(user) = self
            .store
            .calendar_account_by_address(address)
            .await?
            .filter(|a| !a.disabled)
        else {
            return Ok(None);
        };
        let owner = user.account.id;
        let addresses = self.store.account_addresses(owner).await?;
        let actor = Actor::new(&user.account);
        let views: Vec<CalendarView> = self
            .calendars_of(&actor, owner)
            .await?
            .into_iter()
            .filter(|v| v.availability == Availability::All)
            .collect();
        self.busy_in(owner, &views, &addresses, from, to, exclude_uid)
            .await
            .map(Some)
    }

    /// The same for one calendar the actor can read (CalDAV
    /// free-busy-query), whatever its availability.
    pub async fn calendar_free_busy(
        &self,
        actor: &Actor<'_>,
        owner: AccountId,
        calendar: CalendarId,
        from: i64,
        to: i64,
    ) -> Result<Vec<Period>> {
        check_window(from, to)?;
        let view = self.calendar(actor, owner, calendar).await?;
        check(Some(view.access), Operation::Read)?;
        let addresses = self.store.account_addresses(owner).await?;
        self.busy_in(owner, &[view], &addresses, from, to, None)
            .await
    }
}
