//! DKIM keys, kept in the database so every node signs with the same key.
//!
//! A domain's first RSA-2048 and Ed25519 keys are created on first use and
//! sign at once. Later keys are rotated in: created `pending`, published in
//! DNS by the administrator, then activated, which retires the key they
//! replace. Mail is signed with the `active` key of each algorithm; retired
//! keys only stay so their DNS records can be told apart from strangers'.
//!
//! The private key is stored as base64 PKCS #8; encryption at rest comes
//! with the rest of the secrets (scaling contract, item 4).

use crate::admin::FieldError;
use crate::{AdminError, AdminResult, Mail, MailError, Result, unix_now};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rp_mailauth::{Algorithm, DkimKey};
use rp_store::{
    CONFLICT_DKIM_ACTIVE, CONFLICT_DKIM_NOT_PENDING, DKIM_ACTIVE, DKIM_PENDING, DKIM_RETIRED,
    DkimKeyRecord, StoreError,
};
use time::OffsetDateTime;

/// A domain's signing key with its selector.
pub(crate) struct DomainKey {
    pub selector: String,
    pub key: DkimKey,
}

/// Where a key is in its life.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DkimState {
    /// Created and waiting for its DNS record; does not sign yet.
    Pending,
    /// Signs mail.
    Active,
    /// Replaced; kept so mail already sent keeps verifying.
    Retired,
}

impl DkimState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => DKIM_PENDING,
            Self::Active => DKIM_ACTIVE,
            Self::Retired => DKIM_RETIRED,
        }
    }

    fn parse(state: &str) -> Result<Self> {
        match state {
            DKIM_PENDING => Ok(Self::Pending),
            DKIM_ACTIVE => Ok(Self::Active),
            DKIM_RETIRED => Ok(Self::Retired),
            _ => Err(MailError::CorruptMeta),
        }
    }
}

/// A key as the administration sees it: everything but the private part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DkimKeyInfo {
    pub selector: String,
    /// `rsa` or `ed25519`.
    pub algorithm: &'static str,
    pub state: DkimState,
    pub created_at: i64,
    /// `None` while pending.
    pub activated_at: Option<i64>,
    /// The TXT value to publish at `<selector>._domainkey.<domain>`.
    pub dns_value: String,
}

const ALGORITHMS: [Algorithm; 2] = [Algorithm::Rsa, Algorithm::Ed25519];

/// How often a key is stored again after losing its selector to a key made
/// at the same moment.
const SELECTOR_ATTEMPTS: usize = 3;

/// `rsa-20261127`: the algorithm and creation date, so a rotated key gets a
/// new selector and both can be published while mail signed with the old
/// one is still in flight.
fn selector(algorithm: Algorithm, now: i64) -> String {
    let date = OffsetDateTime::from_unix_timestamp(now)
        .map(|t| format!("{:04}{:02}{:02}", t.year(), u8::from(t.month()), t.day()))
        .unwrap_or_else(|_| "0".into());
    let prefix = match algorithm {
        Algorithm::Rsa => "rsa",
        Algorithm::Ed25519 => "ed",
    };
    format!("{prefix}-{date}")
}

/// The selector for a key made now: the dated one, or `rsa-20261127-2` and
/// so on when the domain already made a key of that algorithm today.
fn free_selector(algorithm: Algorithm, now: i64, stored: &[DkimKeyRecord]) -> String {
    let base = selector(algorithm, now);
    let taken = |name: &str| stored.iter().any(|r| r.selector == name);
    if !taken(&base) {
        return base;
    }
    (2..)
        .map(|n| format!("{base}-{n}"))
        .find(|name| !taken(name))
        .unwrap_or(base)
}

fn algorithm_of(record: &DkimKeyRecord) -> Result<Algorithm> {
    Algorithm::parse(&record.algorithm).map_err(|_| MailError::CorruptMeta)
}

fn decode(record: &DkimKeyRecord) -> Result<DomainKey> {
    let algorithm = algorithm_of(record)?;
    let der = STANDARD
        .decode(&record.private_key)
        .map_err(|_| MailError::CorruptMeta)?;
    let key = DkimKey::from_pkcs8(algorithm, der).map_err(|_| MailError::CorruptMeta)?;
    Ok(DomainKey {
        selector: record.selector.clone(),
        key,
    })
}

fn info(record: &DkimKeyRecord) -> Result<DkimKeyInfo> {
    let key = decode(record)?;
    Ok(DkimKeyInfo {
        algorithm: key.key.algorithm().as_str(),
        dns_value: key.key.dns_record().map_err(|_| MailError::CorruptMeta)?,
        selector: key.selector,
        state: DkimState::parse(&record.state)?,
        created_at: record.created_at,
        activated_at: record.activated_at,
    })
}

async fn generate(algorithm: Algorithm) -> Result<DkimKey> {
    // RSA generation is slow enough to stall the executor.
    tokio::task::spawn_blocking(move || DkimKey::generate(algorithm))
        .await
        .map_err(|e| MailError::Random(e.to_string()))?
        .map_err(|e| MailError::Random(e.to_string()))
}

fn admin_error(error: StoreError) -> AdminError {
    match error {
        StoreError::Conflict(CONFLICT_DKIM_NOT_PENDING) => AdminError::Conflict("dkim.not_pending"),
        StoreError::Conflict(CONFLICT_DKIM_ACTIVE) => AdminError::Conflict("dkim.active"),
        other => other.into(),
    }
}

impl Mail {
    /// Stores a new key for `domain` in `state` and returns its selector,
    /// or `None` if the domain already has a key of that algorithm in that
    /// state (another node or request got there first).
    async fn store_new_dkim_key(
        &self,
        domain: &str,
        algorithm: Algorithm,
        state: DkimState,
    ) -> Result<Option<String>> {
        let key = generate(algorithm).await?;
        for _ in 0..SELECTOR_ATTEMPTS {
            let stored = self.store.dkim_keys(domain).await?;
            let same_state =
                |r: &DkimKeyRecord| r.algorithm == algorithm.as_str() && r.state == state.as_str();
            if stored.iter().any(same_state) {
                return Ok(None);
            }
            let now = unix_now();
            let record = DkimKeyRecord {
                domain: domain.to_owned(),
                algorithm: algorithm.as_str().into(),
                selector: free_selector(algorithm, now, &stored),
                private_key: STANDARD.encode(key.pkcs8()),
                created_at: now,
                state: state.as_str().into(),
                activated_at: (state == DkimState::Active).then_some(now),
            };
            let selector = record.selector.clone();
            if self.store.add_dkim_key(record).await? {
                tracing::info!(
                    %domain,
                    algorithm = algorithm.as_str(),
                    %selector,
                    state = state.as_str(),
                    "created DKIM key"
                );
                return Ok(Some(selector));
            }
            // Lost either the state's slot or only the selector; look again.
        }
        Err(MailError::Random("no free DKIM selector".into()))
    }

    /// Every key of `domain` (already normalized) in any state, newest
    /// first, after creating the active key of any algorithm that lacks
    /// one. `None` if the domain is not one of ours.
    async fn dkim_records(&self, domain: &str) -> Result<Option<Vec<DkimKeyRecord>>> {
        if !self.store.domain_exists(domain).await? {
            return Ok(None);
        }
        let stored = self.store.dkim_keys(domain).await?;
        let missing: Vec<_> = ALGORITHMS
            .into_iter()
            .filter(|a| {
                !stored
                    .iter()
                    .any(|r| r.algorithm == a.as_str() && r.state == DKIM_ACTIVE)
            })
            .collect();
        if missing.is_empty() {
            return Ok(Some(stored));
        }
        for algorithm in missing {
            self.store_new_dkim_key(domain, algorithm, DkimState::Active)
                .await?;
        }
        // Another node may have won the race; use whatever was stored.
        Ok(Some(self.store.dkim_keys(domain).await?))
    }

    /// The domain's signing keys: the active key of each algorithm, RSA
    /// first, creating any that are missing. `None` if the domain is not
    /// one of ours.
    pub(crate) async fn dkim_keys(&self, domain: &str) -> Result<Option<Vec<DomainKey>>> {
        let domain = rp_core::normalize_address(domain);
        let Some(stored) = self.dkim_records(&domain).await? else {
            return Ok(None);
        };
        let mut keys = stored
            .iter()
            .filter(|r| r.state == DKIM_ACTIVE)
            .map(decode)
            .collect::<Result<Vec<_>>>()?;
        keys.sort_by_key(|k| k.key.algorithm() != Algorithm::Rsa);
        Ok(Some(keys))
    }

    /// The DKIM record to publish for `domain`, as `(selector, TXT value)`,
    /// for the RSA key every verifier understands. The record goes at
    /// `<selector>._domainkey.<domain>`. Creates the key if needed; `None`
    /// if the domain is not local.
    pub async fn dkim_dns_record(&self, domain: &str) -> Result<Option<(String, String)>> {
        Ok(self.dkim_dns_records(domain).await?.into_iter().next())
    }

    /// The DKIM record of each key that signs for `domain`, RSA first. The
    /// Ed25519 one only matters once Ed25519 signing is turned on.
    pub async fn dkim_dns_records(&self, domain: &str) -> Result<Vec<(String, String)>> {
        let Some(keys) = self.dkim_keys(domain).await? else {
            return Ok(Vec::new());
        };
        keys.iter()
            .map(|k| {
                let txt = k.key.dns_record().map_err(|_| MailError::CorruptMeta)?;
                Ok((k.selector.clone(), txt))
            })
            .collect()
    }

    /// Returns `raw` with DKIM signatures for `domain` in front: RSA, plus
    /// Ed25519 when enabled. Unchanged if the domain is not local.
    pub(crate) async fn dkim_sign(&self, domain: &str, raw: Vec<u8>) -> Result<Vec<u8>> {
        let Some(keys) = self.dkim_keys(domain).await? else {
            return Ok(raw);
        };
        let ed25519 = self.policy.dkim_ed25519;
        let domain = rp_core::normalize_address(domain);
        tokio::task::spawn_blocking(move || {
            let mut headers = String::new();
            for k in keys
                .iter()
                .filter(|k| ed25519 || k.key.algorithm() == Algorithm::Rsa)
            {
                let header = k
                    .key
                    .sign(&domain, &k.selector, &raw)
                    .map_err(|e| MailError::Submission(format!("DKIM signing failed: {e}")))?;
                headers.push_str(&header);
            }
            let mut signed = headers.into_bytes();
            signed.extend_from_slice(&raw);
            Ok(signed)
        })
        .await
        .map_err(|e| MailError::Random(e.to_string()))?
    }

    // Administration (docs/admin-api.md, "DNS check and DKIM keys").

    /// Every key of the domain in any state, newest first; keys made at the
    /// same moment list RSA first. Creates the domain's first keys if it
    /// has none. `NotFound` if the domain is not one of ours.
    pub async fn dkim_key_list(&self, domain: &str) -> AdminResult<Vec<DkimKeyInfo>> {
        let domain = rp_core::normalize_address(domain);
        let stored = self
            .dkim_records(&domain)
            .await?
            .ok_or(AdminError::NotFound)?;
        let mut keys = stored.iter().map(info).collect::<Result<Vec<_>>>()?;
        // Stable, so the store's order holds within one second.
        keys.sort_by_key(|k| (std::cmp::Reverse(k.created_at), k.algorithm != "rsa"));
        Ok(keys)
    }

    /// One key by selector. `NotFound` for an unknown domain or selector.
    pub async fn dkim_key(&self, domain: &str, selector: &str) -> AdminResult<DkimKeyInfo> {
        self.dkim_key_list(domain)
            .await?
            .into_iter()
            .find(|k| k.selector == selector)
            .ok_or(AdminError::NotFound)
    }

    /// Creates a `pending` key to rotate in. `algorithm` is `rsa` or
    /// `ed25519`, anything else is invalid; `dkim.pending_exists` if that
    /// algorithm already has a key waiting.
    pub async fn create_dkim_key(&self, domain: &str, algorithm: &str) -> AdminResult<DkimKeyInfo> {
        let Ok(algorithm) = Algorithm::parse(algorithm) else {
            return Err(AdminError::Invalid(vec![FieldError::new(
                "algorithm",
                "value.invalid",
            )]));
        };
        let domain = rp_core::normalize_address(domain);
        // Also makes the first keys, so a pending key always has an active
        // one to replace.
        let stored = self
            .dkim_records(&domain)
            .await?
            .ok_or(AdminError::NotFound)?;
        let pending =
            |r: &DkimKeyRecord| r.algorithm == algorithm.as_str() && r.state == DKIM_PENDING;
        if stored.iter().any(pending) {
            return Err(AdminError::Conflict("dkim.pending_exists"));
        }
        let selector = self
            .store_new_dkim_key(&domain, algorithm, DkimState::Pending)
            .await?
            .ok_or(AdminError::Conflict("dkim.pending_exists"))?;
        self.dkim_key(&domain, &selector).await
    }

    /// Makes a pending key the one that signs and retires the key it
    /// replaces. `dkim.not_pending` for an active or retired key. Whether
    /// its DNS record is published is the caller's business.
    pub async fn activate_dkim_key(
        &self,
        domain: &str,
        selector: &str,
    ) -> AdminResult<DkimKeyInfo> {
        let domain = rp_core::normalize_address(domain);
        let record = self
            .store
            .activate_dkim_key(&domain, selector, unix_now())
            .await
            .map_err(admin_error)?;
        tracing::info!(%domain, %selector, "activated DKIM key");
        Ok(info(&record)?)
    }

    /// Deletes a pending or retired key; `dkim.active` for the one that
    /// signs.
    pub async fn delete_dkim_key(&self, domain: &str, selector: &str) -> AdminResult<()> {
        let domain = rp_core::normalize_address(domain);
        self.store
            .delete_dkim_key(&domain, selector)
            .await
            .map_err(admin_error)?;
        tracing::info!(%domain, %selector, "deleted DKIM key");
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rp_blob::FsBlobStore;
    use rp_store_sqlite::SqliteStore;
    use std::sync::Arc;

    async fn mail() -> (tempfile::TempDir, Mail) {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&dir.path().join("t.db")).await.unwrap();
        let blobs = FsBlobStore::new(dir.path().join("blobs"));
        let mail = Mail::new(Arc::new(store), Arc::new(blobs));
        mail.create_domain("example.org").await.unwrap();
        (dir, mail)
    }

    fn conflict<T: std::fmt::Debug>(result: AdminResult<T>) -> &'static str {
        match result {
            Err(AdminError::Conflict(code)) => code,
            other => panic!("expected a conflict, got {other:?}"),
        }
    }

    /// The `s=` selectors of the signatures in front of a signed message.
    fn signing_selectors(signed: &[u8]) -> Vec<String> {
        let text = String::from_utf8_lossy(signed);
        let headers = text.split("Subject:").next().unwrap().replace("\r\n", "");
        headers
            .split("DKIM-Signature:")
            .skip(1)
            .map(|header| {
                let tag = header.split(';').find_map(|t| t.trim().strip_prefix("s="));
                tag.unwrap().to_owned()
            })
            .collect()
    }

    #[test]
    fn selector_names_algorithm_and_date() {
        assert_eq!(selector(Algorithm::Rsa, 1_795_737_600), "rsa-20261127");
        assert_eq!(selector(Algorithm::Ed25519, 0), "ed-19700101");
    }

    #[test]
    fn a_second_key_of_the_day_gets_a_numbered_selector() {
        let stored = |selectors: &[&str]| -> Vec<DkimKeyRecord> {
            selectors
                .iter()
                .map(|s| DkimKeyRecord {
                    domain: "example.org".into(),
                    algorithm: "rsa".into(),
                    selector: (*s).into(),
                    private_key: String::new(),
                    created_at: 0,
                    state: DKIM_ACTIVE.into(),
                    activated_at: Some(0),
                })
                .collect()
        };
        let free = |selectors: &[&str]| free_selector(Algorithm::Rsa, 0, &stored(selectors));
        assert_eq!(free(&[]), "rsa-19700101");
        assert_eq!(free(&["ed-19700101"]), "rsa-19700101");
        assert_eq!(free(&["rsa-19700101"]), "rsa-19700101-2");
        assert_eq!(free(&["rsa-19700101", "rsa-19700101-2"]), "rsa-19700101-3");
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn first_keys_are_active_and_listed_rsa_first() {
        let (_dir, mail) = mail().await;
        let keys = mail.dkim_key_list("EXAMPLE.org").await.unwrap();
        let summary: Vec<_> = keys.iter().map(|k| (k.algorithm, k.state)).collect();
        assert_eq!(
            summary,
            [("rsa", DkimState::Active), ("ed25519", DkimState::Active)]
        );
        assert!(keys.iter().all(|k| k.activated_at == Some(k.created_at)));
        assert!(keys[0].dns_value.starts_with("v=DKIM1; k=rsa; p="));
        // Asking again creates nothing.
        assert_eq!(mail.dkim_key_list("example.org").await.unwrap(), keys);
        assert!(matches!(
            mail.dkim_key_list("remote.test").await,
            Err(AdminError::NotFound)
        ));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn only_the_active_key_signs_through_a_rotation() {
        let (_dir, mail) = mail().await;
        let message = b"Subject: Hola\r\n\r\nCuerpo\r\n".to_vec();
        let old = mail
            .dkim_dns_record("example.org")
            .await
            .unwrap()
            .unwrap()
            .0;

        let pending = mail.create_dkim_key("example.org", "rsa").await.unwrap();
        assert_eq!(pending.state, DkimState::Pending);
        assert_eq!(pending.activated_at, None);
        assert_ne!(pending.selector, old);
        assert_eq!(
            conflict(mail.create_dkim_key("example.org", "rsa").await),
            "dkim.pending_exists"
        );

        // A pending key neither signs nor counts as a record that signs.
        let signed = mail
            .dkim_sign("example.org", message.clone())
            .await
            .unwrap();
        assert_eq!(signing_selectors(&signed), std::slice::from_ref(&old));
        let published = mail.dkim_dns_records("example.org").await.unwrap();
        assert_eq!(published.len(), 2);
        assert!(published.iter().all(|(s, _)| *s != pending.selector));
        assert_eq!(mail.dkim_key_list("example.org").await.unwrap().len(), 3);

        let active = mail
            .activate_dkim_key("example.org", &pending.selector)
            .await
            .unwrap();
        assert_eq!(active.state, DkimState::Active);
        assert!(active.activated_at.is_some());
        assert_eq!(active.dns_value, pending.dns_value);
        let signed = mail.dkim_sign("example.org", message).await.unwrap();
        assert_eq!(
            signing_selectors(&signed),
            std::slice::from_ref(&pending.selector)
        );
        let retired = mail.dkim_key("example.org", &old).await.unwrap();
        assert_eq!(retired.state, DkimState::Retired);

        assert_eq!(
            conflict(mail.activate_dkim_key("example.org", &old).await),
            "dkim.not_pending"
        );
        assert_eq!(
            conflict(mail.delete_dkim_key("example.org", &pending.selector).await),
            "dkim.active"
        );
        mail.delete_dkim_key("example.org", &old).await.unwrap();
        assert!(matches!(
            mail.delete_dkim_key("example.org", &old).await,
            Err(AdminError::NotFound)
        ));
        // Deleting the retired key does not bring a new one into being.
        assert_eq!(mail.dkim_key_list("example.org").await.unwrap().len(), 2);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_new_key_needs_a_known_algorithm_and_domain() {
        let (_dir, mail) = mail().await;
        match mail.create_dkim_key("example.org", "dsa").await {
            Err(AdminError::Invalid(errors)) => {
                assert_eq!(errors, [FieldError::new("algorithm", "value.invalid")]);
            }
            other => panic!("expected a validation error, got {other:?}"),
        }
        assert!(matches!(
            mail.create_dkim_key("remote.test", "rsa").await,
            Err(AdminError::NotFound)
        ));
        let ed = mail
            .create_dkim_key("example.org", "ed25519")
            .await
            .unwrap();
        assert_eq!((ed.algorithm, ed.state), ("ed25519", DkimState::Pending));
        // One pending key per algorithm, so RSA is still free.
        mail.create_dkim_key("example.org", "rsa").await.unwrap();
    }
}
