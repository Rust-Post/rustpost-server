//! Recent recipients (docs/contacts.md 2.10): the `SubmitObserver` and
//! `forget_recent`. Package B's: this is the stub package A ships. The
//! store side (`ContactStore::record_recipients`, `recent_recipients`,
//! `recent_by_addresses`, `forget_recent`) is in place.

use crate::{Actor, Contacts, Result};

impl Contacts {
    /// Deletes one address (or all with `None`) from the actor's recent
    /// recipients; returns how many went.
    pub async fn forget_recent(&self, actor: &Actor<'_>, address: Option<&str>) -> Result<u64> {
        let _ = (actor, address);
        Ok(0)
    }
}
