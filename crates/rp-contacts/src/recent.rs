//! Recent recipients (docs/contacts.md section 2.10): collected from every
//! accepted submission through `rp_mail::SubmitObserver`, never contacts,
//! shown only as suggestions, forgotten on request.

use crate::{Actor, Contacts, Result};
use async_trait::async_trait;
use rp_core::normalize_address;
use rp_mail::{Account, SentRecipient, SubmitObserver};

#[async_trait]
impl SubmitObserver for Contacts {
    /// Records every recipient, best-effort: a failure is logged and never
    /// fails the send, which has already succeeded.
    async fn submitted(&self, account: &Account, recipients: Vec<SentRecipient>) {
        let rows: Vec<(String, Option<String>)> = recipients
            .into_iter()
            .map(|r| (normalize_address(&r.address), r.name))
            .collect();
        if let Err(error) = self
            .store
            .record_recipients(account.id, &rows, crate::unix_now())
            .await
        {
            tracing::warn!(%error, account = %account.id, "recording recent recipients failed");
        }
    }
}

impl Contacts {
    /// Deletes one address (or all with `None`) from the actor's recent
    /// recipients; returns how many went. Contacts and the directory are
    /// not affected.
    pub async fn forget_recent(&self, actor: &Actor<'_>, address: Option<&str>) -> Result<u64> {
        let addresses = address.map(|a| vec![normalize_address(a)]);
        Ok(self
            .store
            .forget_recent(actor.account.id, addresses.as_deref())
            .await?)
    }
}

#[cfg(test)]
mod tests {
    use crate::{Actor, Config, ContactStore, Contacts};
    use rp_mail::{SentRecipient, SubmitObserver};
    use rp_store::Store;
    use std::sync::Arc;

    fn sent(address: &str, name: Option<&str>) -> SentRecipient {
        SentRecipient {
            address: address.into(),
            name: name.map(str::to_owned),
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn sends_are_recorded_capped_and_forgotten() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(rp_store_postgres::testing::store().await);
        let org = store.create_org("example.org").await.unwrap();
        store.add_domain(org, "example.org").await.unwrap();
        let ana = store
            .create_account(org, "ana@example.org", "Ana")
            .await
            .unwrap();
        let contacts = Contacts::new(
            store.clone() as Arc<dyn ContactStore>,
            Arc::new(rp_blob::FsBlobStore::new(dir.path())),
            Arc::new(rp_bus::LocalBus::new()),
            Config::default(),
        );
        let actor = Actor::new(&ana);

        // A name is kept when a later send has none; counts add up.
        contacts
            .submitted(&ana, vec![sent("Zed@Remote.test", Some("Zed Stranger"))])
            .await;
        contacts
            .submitted(&ana, vec![sent("zed@remote.test", None)])
            .await;
        let rows = store
            .recent_by_addresses(ana.id, &["zed@remote.test".into()])
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].name.as_deref(), Some("Zed Stranger"));
        assert_eq!(rows[0].send_count, 2);
        let found = contacts.suggest(&actor, "zed", 8).await.unwrap();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].email.as_deref(), Some("zed@remote.test"));
        assert_eq!(found[0].source, crate::SuggestionSource::Recent);

        // At most 500 rows: the oldest go.
        let many: Vec<SentRecipient> = (0..510)
            .map(|n| sent(&format!("r{n:03}@bulk.test"), None))
            .collect();
        contacts.submitted(&ana, many).await;
        let all = store.recent_recipients(ana.id, "", 1000).await.unwrap();
        assert_eq!(all.len(), 500);
        let kept = all
            .iter()
            .find(|r| r.address.starts_with('r'))
            .unwrap()
            .address
            .clone();

        // Forget one, then all; recent rows are never contacts.
        assert_eq!(
            contacts
                .forget_recent(&actor, Some(&kept.to_uppercase()))
                .await
                .unwrap(),
            1
        );
        assert_eq!(contacts.forget_recent(&actor, None).await.unwrap(), 499);
        assert!(contacts.suggest(&actor, "zed", 8).await.unwrap().is_empty());
        let books = contacts.books(&actor).await.unwrap();
        for book in books {
            assert!(
                contacts
                    .list(&actor, ana.id, book.id)
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
    }
}
