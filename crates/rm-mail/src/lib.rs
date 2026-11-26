//! The mail domain: the single API through which protocols read and change
//! mail. Keeping every mutation here is what stops IMAP and JMAP from
//! drifting apart.

use rm_blob::{BlobError, BlobStore};
use rm_core::{AccountId, EmailId, MailboxId, OrgId, Seq, Uid, domain_of};
use rm_store::{Delivered, NewEmail, Store, StoreError};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub use rm_mime::{BodyNode, Envelope, MessageMeta, filter_headers, header_block};
pub use rm_store::{Account, EmailRecord, FlagChange, FlagOp, InMailbox, Mailbox, MessageRow};

#[derive(Debug, Error)]
pub enum MailError {
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    Blob(#[from] BlobError),
    #[error("password hashing failed: {0}")]
    Hash(String),
    #[error("corrupt message metadata")]
    CorruptMeta,
}

pub type Result<T> = std::result::Result<T, MailError>;

#[derive(Clone)]
pub struct Mail {
    store: Arc<dyn Store>,
    blobs: Arc<dyn BlobStore>,
}

impl Mail {
    pub fn new(store: Arc<dyn Store>, blobs: Arc<dyn BlobStore>) -> Self {
        Self { store, blobs }
    }

    pub async fn create_org(&self, name: &str) -> Result<OrgId> {
        Ok(self.store.create_org(name).await?)
    }

    pub async fn add_domain(&self, org: OrgId, domain: &str) -> Result<()> {
        Ok(self.store.add_domain(org, domain).await?)
    }

    pub async fn create_user(
        &self,
        org: OrgId,
        address: &str,
        display_name: &str,
        password: String,
    ) -> Result<Account> {
        let hash = rm_identity::hash_password(password)
            .await
            .map_err(MailError::Hash)?;
        let account = self
            .store
            .create_account(org, address, display_name)
            .await?;
        self.store
            .set_credential(account.id, "password", &hash)
            .await?;
        Ok(account)
    }

    /// Returns the account only if the password is right. Unknown logins take
    /// as long as wrong passwords.
    pub async fn authenticate(&self, login: &str, password: String) -> Result<Option<Account>> {
        let Some(account) = self.store.account_by_login(login).await? else {
            rm_identity::verify_dummy(password).await;
            return Ok(None);
        };
        let Some(stored) = self.store.credential(account.id, "password").await? else {
            rm_identity::verify_dummy(password).await;
            return Ok(None);
        };
        Ok(rm_identity::verify_password(password, stored)
            .await
            .then_some(account))
    }

    pub async fn lookup_recipient(&self, address: &str) -> Result<Option<Account>> {
        Ok(self.store.account_by_address(address).await?)
    }

    pub async fn is_local_domain(&self, address: &str) -> Result<bool> {
        match domain_of(address) {
            Some(domain) => Ok(self.store.domain_exists(domain).await?),
            None => Ok(false),
        }
    }

    pub async fn org_of_domain(&self, domain: &str) -> Result<Option<OrgId>> {
        Ok(self.store.org_of_domain(domain).await?)
    }

    /// Delivers to the account's INBOX.
    pub async fn deliver(&self, account: &Account, raw: Arc<Vec<u8>>) -> Result<Delivered> {
        let inbox = self
            .store
            .mailbox_by_name(account.id, "INBOX")
            .await?
            .ok_or(StoreError::NotFound("INBOX"))?;
        self.append(account, inbox.id, raw, 0, None).await
    }

    /// Adds a message to a mailbox. The blob is durable before metadata
    /// commits, so a crash can leave an orphan blob but never a message that
    /// points at nothing.
    pub async fn append(
        &self,
        account: &Account,
        mailbox: MailboxId,
        raw: Arc<Vec<u8>>,
        sys_flags: i64,
        internal_date: Option<i64>,
    ) -> Result<Delivered> {
        let meta = rm_mime::encode_meta(&rm_mime::parse(&raw));
        let size = raw.len() as u64;
        let blob_hash = self.blobs.put(account.org_id, raw).await?;
        let internal_date = internal_date.unwrap_or_else(|| {
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0)
        });
        Ok(self
            .store
            .deliver(NewEmail {
                org_id: account.org_id,
                account_id: account.id,
                mailbox_id: mailbox,
                blob_hash,
                size,
                internal_date,
                sys_flags,
                meta,
            })
            .await?)
    }

    pub async fn mailboxes(&self, account: AccountId) -> Result<Vec<Mailbox>> {
        Ok(self.store.mailboxes(account).await?)
    }

    pub async fn mailbox(&self, account: AccountId, name: &str) -> Result<Option<Mailbox>> {
        Ok(self.store.mailbox_by_name(account, name).await?)
    }

    pub async fn messages(
        &self,
        account: AccountId,
        mailbox: MailboxId,
    ) -> Result<Vec<MessageRow>> {
        Ok(self.store.messages(account, mailbox).await?)
    }

    pub async fn meta(&self, account: AccountId, row: &MessageRow) -> Result<MessageMeta> {
        let json = self.store.email_meta(account, row.email_id).await?;
        rm_mime::decode_meta(&json).ok_or(MailError::CorruptMeta)
    }

    pub async fn raw(&self, org: OrgId, row: &MessageRow) -> Result<Vec<u8>> {
        Ok(self.blobs.get(org, &row.blob_hash).await?)
    }

    /// Looks an email up by id, for protocols that do not address mail by
    /// mailbox and UID.
    pub async fn email(&self, account: AccountId, email: EmailId) -> Result<Option<EmailRecord>> {
        Ok(self.store.email(account, email).await?)
    }

    pub async fn email_meta(&self, account: AccountId, email: EmailId) -> Result<MessageMeta> {
        let json = self.store.email_meta(account, email).await?;
        rm_mime::decode_meta(&json).ok_or(MailError::CorruptMeta)
    }

    pub async fn email_raw(&self, org: OrgId, email: &EmailRecord) -> Result<Vec<u8>> {
        Ok(self.blobs.get(org, &email.blob_hash).await?)
    }

    /// The account's change sequence for one kind of object; it moves
    /// whenever an object of that kind changes.
    pub async fn state(&self, account: AccountId, kind: &str) -> Result<Seq> {
        Ok(self.store.state(account, kind).await?)
    }

    pub async fn store_flags(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        uids: Vec<Uid>,
        change: FlagChange,
    ) -> Result<Vec<MessageRow>> {
        Ok(self
            .store
            .store_flags(account, mailbox, uids, change)
            .await?)
    }

    pub async fn expunge(
        &self,
        account: AccountId,
        mailbox: MailboxId,
        only: Option<Vec<Uid>>,
    ) -> Result<Vec<Uid>> {
        Ok(self.store.expunge(account, mailbox, only).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rm_blob::FsBlobStore;
    use rm_store_sqlite::SqliteStore;

    async fn mail() -> (tempfile::TempDir, Mail) {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&dir.path().join("t.db")).await.unwrap();
        let blobs = FsBlobStore::new(dir.path().join("blobs"));
        (dir, Mail::new(Arc::new(store), Arc::new(blobs)))
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn authenticates_with_the_right_password_only() {
        let (_dir, mail) = mail().await;
        let org = mail.create_org("o").await.unwrap();
        mail.add_domain(org, "example.org").await.unwrap();
        mail.create_user(org, "ana@example.org", "Ana", "s3creta".into())
            .await
            .unwrap();

        let ok = mail.authenticate("ANA@example.org", "s3creta".into()).await;
        assert!(ok.unwrap().is_some());
        let wrong = mail.authenticate("ana@example.org", "mal".into()).await;
        assert!(wrong.unwrap().is_none());
        let unknown = mail.authenticate("eva@example.org", "x".into()).await;
        assert!(unknown.unwrap().is_none());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn delivered_message_reads_back_byte_for_byte() {
        let (_dir, mail) = mail().await;
        let org = mail.create_org("o").await.unwrap();
        mail.add_domain(org, "example.org").await.unwrap();
        let account = mail
            .create_user(org, "ana@example.org", "Ana", "x".into())
            .await
            .unwrap();

        let raw = b"Subject: Hola\r\n\r\nCuerpo\r\n".to_vec();
        let delivered = mail.deliver(&account, Arc::new(raw.clone())).await.unwrap();
        assert_eq!(delivered.uid, 1);

        let inbox = mail.mailbox(account.id, "INBOX").await.unwrap().unwrap();
        let rows = mail.messages(account.id, inbox.id).await.unwrap();
        assert_eq!(mail.raw(org, &rows[0]).await.unwrap(), raw);
        let meta = mail.meta(account.id, &rows[0]).await.unwrap();
        assert_eq!(meta.envelope.subject.as_deref(), Some("Hola"));
    }
}
