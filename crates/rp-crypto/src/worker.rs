//! The workers the node's scheduler role runs: the Autocrypt inbox
//! (docs/crypto.md 4.6) and the daily purge (2.6).

use crate::autocrypt::{self, Update};
use crate::types::{KeyKind, KeyStatus};
use crate::{Crypto, CryptoError, MAX_PEER_KEYS, Refusal, Result, inspect, unix_now};
use rp_mailauth::trust::{self, Trust};
use rp_store::Account;
use rp_store::crypto::{
    self as rec, AutocryptWrite, CryptoInboxRow, INBOX_DONE, INBOX_FAILED, NewPeerKeyRecord,
};

/// Rows per run, and how long a node holds them.
const BATCH: i64 = 50;
const LEASE: i64 = 120;
/// Tries before a row is given up.
const ATTEMPTS: i64 = 5;
/// The purge job's lease name (docs/crypto.md 2.6).
pub const PURGE_JOB: &str = "crypto-purge";
const PURGE_LEASE: i64 = 1800;
/// Accounts whose directory keys are published again per purge.
const DIRECTORY_BATCH: i64 = 500;

fn backoff(attempts: i64) -> i64 {
    60 * (1 << attempts.clamp(0, 6))
}

/// Why a message gave nothing; for the debug log.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    Collected,
    LastSeen,
    Unchanged,
    Disabled,
    Gone,
    Report,
    NoSender,
    Untrusted,
}

impl Crypto {
    /// Works through delivered messages waiting for the Autocrypt worker;
    /// returns how many it took.
    pub async fn run_inbox(&self, node: &str) -> Result<usize> {
        let now = unix_now();
        let rows = self
            .store
            .claim_crypto_inbox(node, now, now + LEASE, BATCH)
            .await?;
        let count = rows.len();
        for row in rows {
            match self.process(&row).await {
                Ok(outcome) => {
                    tracing::debug!(email = row.email_id, ?outcome, "autocrypt");
                    self.store
                        .finish_crypto_inbox(node, row.account_id, row.email_id, INBOX_DONE)
                        .await?;
                }
                Err(error) if row.attempts + 1 < ATTEMPTS => {
                    tracing::warn!(email = row.email_id, %error, "autocrypt message will be retried");
                    self.store
                        .retry_crypto_inbox(
                            node,
                            row.account_id,
                            row.email_id,
                            now + backoff(row.attempts),
                        )
                        .await?;
                }
                Err(error) => {
                    tracing::warn!(email = row.email_id, %error, "autocrypt message failed");
                    self.store
                        .finish_crypto_inbox(node, row.account_id, row.email_id, INBOX_FAILED)
                        .await?;
                }
            }
        }
        Ok(count)
    }

    pub(crate) async fn process(&self, row: &CryptoInboxRow) -> Result<Outcome> {
        let Some(account) = self.account(row.account_id).await? else {
            return Ok(Outcome::Gone);
        };
        if !self.settings(&account).await?.autocrypt_collect {
            return Ok(Outcome::Disabled);
        }
        let Some(record) = self.mail.email(account.id, row.email_id).await? else {
            return Ok(Outcome::Gone);
        };
        let meta = self.mail.email_meta(account.id, row.email_id).await?;
        let raw = self.mail.email_raw(account.org_id, &record).await?;
        if autocrypt::is_report(&meta) {
            return Ok(Outcome::Report);
        }
        let Some(from) = autocrypt::from_address(&meta) else {
            return Ok(Outcome::NoSender);
        };
        // Level 1 trusts the header blindly; we want our own
        // Authentication-Results to vouch for the From domain first.
        let local = match self.store.crypto_account_by_address(&from).await? {
            Some(owner) => self.store.crypto_account_addresses(owner.id).await?,
            None => Vec::new(),
        };
        let results = rp_mime::header_values(&raw, "Authentication-Results");
        let trust = trust::evaluate(&results, &self.config.authserv_id, &from, &local);
        if !matches!(trust, Trust::Verified | Trust::Local) {
            return Ok(Outcome::Untrusted);
        }
        let now = unix_now();
        let date = meta
            .envelope
            .date
            .as_deref()
            .and_then(rp_mime::date_rfc3339)
            .and_then(|d| crate::time::parse_rfc3339(&d));
        let effective = date.map_or(record.internal_date, |d| d.min(record.internal_date));

        // A header counts only with a key that binds the address.
        let header = autocrypt::header(&raw, &meta).and_then(|header| {
            let key = inspect(KeyKind::OpenPgp, &header.keydata, now).ok()?;
            (key.info.binds(&from) && key.info.status(now) == KeyStatus::Active)
                .then_some((header, key))
        });
        let state = self
            .store
            .autocrypt_peer(account.id, &from)
            .await?
            .as_ref()
            .map(crate::autocrypt_state);
        let outcome =
            match autocrypt::update(state.as_ref(), header.as_ref().map(|(h, _)| h), effective) {
                Update::None => Outcome::Unchanged,
                Update::LastSeen(last_seen) => {
                    self.store
                        .write_autocrypt(
                            account.id,
                            AutocryptWrite::LastSeen {
                                address: from.clone(),
                                last_seen,
                            },
                        )
                        .await?;
                    Outcome::LastSeen
                }
                Update::Replace { state, .. } => {
                    let Some((_, key)) = header else {
                        return Ok(Outcome::Unchanged);
                    };
                    let write = AutocryptWrite::Replace {
                        last_seen: state.last_seen,
                        autocrypt_timestamp: state.autocrypt_timestamp,
                        prefer_encrypt: state.prefer_encrypt.as_str().to_owned(),
                        key: Box::new(NewPeerKeyRecord {
                            kind: rec::KEY_KIND_OPENPGP.into(),
                            address: from.clone(),
                            fingerprint: key.fingerprint,
                            public_data: key.public,
                            chain_data: None,
                            source: rec::PEER_SOURCE_AUTOCRYPT.into(),
                            verified: false,
                            expires_at: key.info.expires_at,
                            revoked_at: key.info.revoked_at,
                            max_peer_keys: MAX_PEER_KEYS as i64,
                            now,
                        }),
                    };
                    match self.store.write_autocrypt(account.id, write).await {
                        Err(error) => match CryptoError::from(error) {
                            // Every peer key is one the user keeps: nothing to do.
                            CryptoError::Refused(Refusal::TooManyPeerKeys) => {
                                return Ok(Outcome::Unchanged);
                            }
                            other => return Err(other),
                        },
                        Ok(()) => Outcome::Collected,
                    }
                }
            };
        if outcome != Outcome::Unchanged {
            self.mail.publish(account.id);
        }
        Ok(outcome)
    }

    /// The daily purge, under the `crypto-purge` lease: expired cache rows,
    /// finished inbox rows, stale address rows; then directory publication
    /// for accounts left unsynced. Returns how many rows went.
    pub async fn purge(&self, now: i64) -> Result<u64> {
        if !self
            .store
            .claim_crypto_job(PURGE_JOB, &self.node, now, now + PURGE_LEASE)
            .await?
        {
            return Ok(0);
        }
        let removed = self.store.purge_crypto(now).await?;
        if self.directory.is_some() {
            for id in self
                .store
                .unsynced_directory_accounts(DIRECTORY_BATCH)
                .await?
            {
                let Some(account) = self.account(id).await? else {
                    continue;
                };
                if let Err(error) = self.publish_directory(&account).await {
                    tracing::debug!(%error, "directory publication deferred");
                    break;
                }
            }
        }
        Ok(removed)
    }

    /// For tests and tools: the Autocrypt worker's state of one email.
    pub async fn inbox_state(
        &self,
        account: &Account,
        email: rp_core::EmailId,
    ) -> Result<Option<String>> {
        Ok(self.store.crypto_inbox_state(account.id, email).await?)
    }
}
