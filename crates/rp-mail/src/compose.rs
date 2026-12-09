//! Composing and sending: uploads, identities and the record of what was
//! sent. Building messages is `rp-mime`'s; handing them to delivery is
//! [`Mail::submit`]'s.

use crate::{Account, Mail, Result, secs, unix_now};
use rp_blob::BlobWriter;
use rp_core::{AccountId, BlobHash, EmailId, OrgId, Seq, normalize_address};
use rp_store::{IdentityRecord, NewSubmission, NewUpload, Submission, Upload};
use std::time::Duration;

/// How long an upload no email was built from stays usable.
pub const UPLOAD_TTL: Duration = Duration::from_secs(24 * 3600);

/// How long the mark of a send that never ended it is kept
/// ([`Mail::purge_sending_marks`]): far longer than any call lasts, a send
/// or the removal of a refused send's draft that the mark is there to stop.
pub const SENDING_MARK_KEPT: Duration = Duration::from_secs(24 * 3600);

/// One address of an account, as it presents itself when sending.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Identity {
    pub address: String,
    pub name: String,
    pub text_signature: String,
    pub html_signature: String,
}

impl Mail {
    /// Starts storing an upload's bytes; see [`Mail::record_upload`].
    pub async fn upload_writer(&self, org: OrgId) -> Result<Box<dyn BlobWriter + '_>> {
        Ok(self.blobs.writer(org).await?)
    }

    /// Makes stored bytes an upload of `account`, usable for
    /// [`UPLOAD_TTL`] or for as long as an email built from it exists.
    pub async fn record_upload(
        &self,
        account: &Account,
        hash: BlobHash,
        media_type: &str,
        size: u64,
    ) -> Result<Upload> {
        let now = unix_now();
        let upload = NewUpload {
            org_id: account.org_id,
            account_id: account.id,
            blob_hash: hash,
            media_type: media_type.to_owned(),
            size,
            created_at: now,
            expires_at: now.saturating_add(secs(UPLOAD_TTL)),
        };
        self.store.create_upload(upload.clone()).await?;
        Ok(Upload {
            blob_hash: upload.blob_hash,
            media_type: upload.media_type,
            size,
            created_at: now,
            expires_at: upload.expires_at,
            email_id: None,
        })
    }

    pub async fn upload(&self, account: AccountId, hash: &BlobHash) -> Result<Option<Upload>> {
        Ok(self.store.upload(account, hash, unix_now()).await?)
    }

    pub async fn upload_bytes(&self, account: &Account, upload: &Upload) -> Result<Vec<u8>> {
        Ok(self.blobs.get(account.org_id, &upload.blob_hash).await?)
    }

    /// Keeps the upload for as long as `email`, which was built from it,
    /// exists.
    pub async fn keep_upload(
        &self,
        account: AccountId,
        hash: &BlobHash,
        email: EmailId,
    ) -> Result<()> {
        Ok(self.store.reference_upload(account, hash, email).await?)
    }

    /// Deletes expired uploads and returns how many.
    pub async fn purge_uploads(&self) -> Result<u64> {
        Ok(self.store.delete_expired_uploads(unix_now()).await?)
    }

    /// One identity per address of the account, the login address first.
    pub async fn identities(&self, account: &Account) -> Result<Vec<Identity>> {
        let mut records = self.store.identities(account.id).await?;
        let login = normalize_address(&account.login);
        records.sort_by_key(|record| (record.address != login, record.address.clone()));
        Ok(records
            .into_iter()
            .map(|record| Identity {
                name: record.name.unwrap_or_else(|| account.display_name.clone()),
                address: record.address,
                text_signature: record.text_signature,
                html_signature: record.html_signature,
            })
            .collect())
    }

    /// Saves an identity of one of the account's addresses.
    pub async fn save_identity(&self, account: &Account, identity: Identity) -> Result<()> {
        let record = IdentityRecord {
            address: identity.address,
            name: Some(identity.name),
            text_signature: identity.text_signature,
            html_signature: identity.html_signature,
        };
        Ok(self.store.set_identity(account.id, record).await?)
    }

    /// Notes that a send of the stored `email` begins: call it before
    /// reading the email to send, and [`Mail::end_sending`] once the
    /// submission is recorded, or refused before anything was queued. `None` when there is no such
    /// email. Until it ends, [`Mail::destroy_unsent_email`] keeps the email,
    /// whose message may be in the outbound queue before its submission is
    /// recorded.
    pub async fn begin_sending(
        &self,
        account: AccountId,
        email: EmailId,
    ) -> Result<Option<crate::SendingMark>> {
        Ok(self.store.begin_sending(account, email).await?)
    }

    /// Ends a send that [`Mail::begin_sending`] began. Not for a send that
    /// failed once the queue may have taken its message: its mark stays,
    /// and [`Mail::purge_sending_marks`] deletes it.
    pub async fn end_sending(&self, account: AccountId, mark: crate::SendingMark) -> Result<()> {
        Ok(self.store.end_sending(account, mark).await?)
    }

    /// Deletes the marks of sends that began more than
    /// [`SENDING_MARK_KEPT`] ago, and returns how many. Such a mark was
    /// left by a send that did not end it, and only
    /// [`Mail::destroy_unsent_email`] reads marks: it is called for an
    /// email its caller stored moments before, so by then no call is left
    /// that the mark could stop.
    pub async fn purge_sending_marks(&self) -> Result<u64> {
        let before = unix_now().saturating_sub(secs(SENDING_MARK_KEPT));
        Ok(self.store.delete_sending_marks(before).await?)
    }

    /// Records a submission that [`Mail::submit`] accepted.
    pub async fn record_submission(&self, submission: NewSubmission) -> Result<Seq> {
        Ok(self.store.create_submission(submission).await?)
    }

    pub async fn submission(&self, account: AccountId, id: Seq) -> Result<Option<Submission>> {
        Ok(self.store.submission(account, id).await?)
    }

    pub async fn submissions(&self, account: AccountId) -> Result<Vec<Submission>> {
        Ok(self.store.submissions(account).await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rp_blob::FsBlobStore;
    use std::sync::Arc;

    #[tokio::test(flavor = "multi_thread")]
    async fn identities_put_the_login_first_and_keep_changes() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(rp_store_postgres::testing::store().await);
        let blobs = FsBlobStore::new(dir.path().join("blobs"));
        let mail = Mail::new(store.clone(), Arc::new(blobs));
        let org = mail.create_org("o").await.unwrap();
        mail.add_domain(org, "example.org").await.unwrap();
        let account = mail
            .create_user(
                org,
                "zoe@example.org",
                "Zoe",
                rp_core::AccountId::generate().to_string(),
            )
            .await
            .unwrap();
        rp_store::Store::add_address(&*store, account.id, "abc@example.org")
            .await
            .unwrap();

        let list = mail.identities(&account).await.unwrap();
        let addresses: Vec<&str> = list.iter().map(|i| i.address.as_str()).collect();
        assert_eq!(addresses, ["zoe@example.org", "abc@example.org"]);
        assert!(list.iter().all(|i| i.name == "Zoe"));

        let mut changed = list[1].clone();
        changed.name = "Zoe (ventas)".into();
        changed.text_signature = "-- \nZoe".into();
        mail.save_identity(&account, changed.clone()).await.unwrap();
        let list = mail.identities(&account).await.unwrap();
        assert_eq!(list[1], changed);
        assert_eq!(list[0].name, "Zoe");
    }
}
