//! Blocked attachment types per domain (docs/attachments.md): the
//! policies, their administration, and the checks the protocols make with
//! them. The scan itself is `rp_mime::attachments`.

use crate::{Account, Mail, MailError, Result, unix_now};
use rp_core::{domain_of, normalize_address};
use rp_mime::attachments::{MAX_EXTENSIONS, normalize_extension, scan_all};
use rp_store::{AttachmentPolicyRecord, StoreError};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use thiserror::Error;

pub use rp_mime::attachments::{DEFAULT_BLOCKED, Policy, Refusal, RefusalKind};

/// What an administrator sees of a domain's policy (section 6).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentPolicy {
    pub domain: String,
    pub enabled: bool,
    pub use_defaults: bool,
    /// The list in force, sorted.
    pub extensions: Vec<String>,
    pub block_encrypted: bool,
    /// 0 until the first save.
    pub revision: i64,
    pub updated_at: Option<i64>,
    /// The `save_id` of the save that gave `revision`: `None` before the
    /// first save, or when that save had none.
    pub save_id: Option<String>,
}

/// A whole new policy, saved only over `expected_revision`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttachmentPolicyChange {
    pub enabled: bool,
    pub use_defaults: bool,
    /// Ignored with `use_defaults`.
    pub extensions: Vec<String>,
    pub block_encrypted: bool,
    pub expected_revision: i64,
    /// The client's id for this save, kept with the revision it gives, so
    /// that a client that lost the answer can read whether the save landed.
    pub save_id: Option<String>,
}

/// The longest `save_id`.
pub const MAX_SAVE_ID_CHARS: usize = 64;

/// Whether `id` can be a `save_id`: 1 to 64 characters of `A-Z`, `a-z`,
/// `0-9`, `_` and `-`.
pub fn valid_save_id(id: &str) -> bool {
    (1..=MAX_SAVE_ID_CHARS).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("unknown domain")]
    NotFound,
    /// The extension at this index of the request is not one.
    #[error("invalid extension at {0}")]
    InvalidExtension(usize),
    /// More than [`MAX_EXTENSIONS`] once duplicates are dropped.
    #[error("too many extensions")]
    TooManyExtensions,
    /// The `save_id` is not one ([`valid_save_id`]).
    #[error("invalid save id")]
    InvalidSaveId,
    /// The policy was saved since `expected_revision` (rule 10).
    #[error("the policy changed")]
    Changed,
    #[error(transparent)]
    Mail(#[from] MailError),
}

impl From<StoreError> for PolicyError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::NotFound(_) => Self::NotFound,
            other => Self::Mail(other.into()),
        }
    }
}

/// The policy a domain with `record` (or none, rule 9) has.
fn policy_of(record: Option<&AttachmentPolicyRecord>) -> Policy {
    let Some(record) = record else {
        return Policy::builtin();
    };
    let extensions = match &record.extensions {
        Some(list) => list.iter().cloned().collect(),
        None => Policy::builtin().extensions,
    };
    Policy {
        enabled: record.enabled,
        extensions,
        block_encrypted: record.block_encrypted,
    }
}

fn view(domain: String, record: Option<&AttachmentPolicyRecord>) -> AttachmentPolicy {
    let policy = policy_of(record);
    AttachmentPolicy {
        domain,
        enabled: policy.enabled,
        use_defaults: record.is_none_or(|r| r.extensions.is_none()),
        extensions: policy.extensions.into_iter().collect(),
        block_encrypted: policy.block_encrypted,
        revision: record.map_or(0, |r| r.revision),
        updated_at: record.map(|r| r.updated_at),
        save_id: record.and_then(|r| r.save_id.clone()),
    }
}

/// The custom list of a change: normalised, without duplicates, sorted.
fn custom_list(extensions: &[String]) -> std::result::Result<Vec<String>, PolicyError> {
    let mut list = BTreeSet::new();
    for (i, extension) in extensions.iter().enumerate() {
        list.insert(normalize_extension(extension).ok_or(PolicyError::InvalidExtension(i))?);
    }
    if list.len() > MAX_EXTENSIONS {
        return Err(PolicyError::TooManyExtensions);
    }
    Ok(list.into_iter().collect())
}

/// The recipients of one inbound SMTP transaction under rule 5. It keeps
/// these rules; the session asks it at each `RCPT TO` and at the end of
/// `DATA`, and does no other bookkeeping of policies:
///
/// 1. Every domain admitted had, when its recipient was admitted, a policy
///    with the same effect as the policy the first admitted recipient had
///    then (`Policy::effective`).
/// 2. A recipient whose policy differs is not admitted; the session
///    answers it `452 4.5.3`, and it does not count as the first.
/// 3. Every recipient admitted has its domain listed, an alias of an
///    account already in the transaction too, so that the end of `DATA`
///    reads the policy of each again ([`TransactionPolicies::domains`]).
/// 4. A new transaction starts from a new value: nothing carries over.
#[derive(Clone, Debug, Default)]
pub struct TransactionPolicies {
    first: Option<Policy>,
    domains: BTreeSet<String>,
}

impl TransactionPolicies {
    /// Whether a recipient of `domain` whose policy is now `policy` may
    /// join the transaction; if so, it has.
    pub fn admit(&mut self, domain: &str, policy: &Policy) -> bool {
        let effect = policy.effective();
        match &self.first {
            Some(first) if *first != effect => return false,
            Some(_) => {}
            None => self.first = Some(effect),
        }
        self.domains.insert(normalize_address(domain));
        true
    }

    /// The domains admitted, to read their policies again.
    pub fn domains(&self) -> Vec<String> {
        self.domains.iter().cloned().collect()
    }
}

impl Mail {
    /// A domain's policy as an administrator sees it. `NotFound` for an
    /// unknown domain.
    pub async fn attachment_policy(
        &self,
        domain: &str,
    ) -> std::result::Result<AttachmentPolicy, PolicyError> {
        let domain = self.known_domain(domain).await?;
        let mut records = self
            .store
            .attachment_policies(std::slice::from_ref(&domain))
            .await?;
        Ok(view(domain, records.pop().as_ref()))
    }

    /// Saves a domain's policy if it is still at `expected_revision`
    /// (rule 10), and returns it as saved.
    pub async fn update_attachment_policy(
        &self,
        domain: &str,
        change: AttachmentPolicyChange,
    ) -> std::result::Result<AttachmentPolicy, PolicyError> {
        let domain = self.known_domain(domain).await?;
        if change
            .save_id
            .as_deref()
            .is_some_and(|id| !valid_save_id(id))
        {
            return Err(PolicyError::InvalidSaveId);
        }
        let extensions = if change.use_defaults {
            None
        } else {
            Some(custom_list(&change.extensions)?)
        };
        let record = AttachmentPolicyRecord {
            domain: domain.clone(),
            enabled: change.enabled,
            extensions,
            block_encrypted: change.block_encrypted,
            revision: 0,
            updated_at: unix_now(),
            save_id: change.save_id,
        };
        let saved = self
            .store
            .save_attachment_policy(record, change.expected_revision)
            .await?
            .ok_or(PolicyError::Changed)?;
        tracing::info!(%domain, revision = saved.revision, enabled = saved.enabled,
            block_encrypted = saved.block_encrypted, "attachment policy changed");
        Ok(view(domain, Some(&saved)))
    }

    async fn known_domain(&self, domain: &str) -> std::result::Result<String, PolicyError> {
        let domain = crate::admin::normalize_domain(domain).ok_or(PolicyError::NotFound)?;
        if !self.store.domain_exists(&domain).await? {
            return Err(PolicyError::NotFound);
        }
        Ok(domain)
    }

    /// The policies in force now for `domains` (normalised, as every caller
    /// has them from a normalised address), by domain. A domain that saved
    /// none has the default, as has one that is not ours.
    pub async fn attachment_policies(
        &self,
        domains: &[String],
    ) -> Result<BTreeMap<String, Policy>> {
        let records = self.store.attachment_policies(domains).await?;
        Ok(domains
            .iter()
            .map(|domain| {
                let record = records.iter().find(|r| r.domain == *domain);
                (domain.clone(), policy_of(record))
            })
            .collect())
    }

    /// The policy in force now for `domain`.
    pub async fn attachment_policy_of(&self, domain: &str) -> Result<Policy> {
        let mut all = self.attachment_policies(&[domain.to_owned()]).await?;
        Ok(all.pop_first().map(|(_, p)| p).unwrap_or_default())
    }

    /// The first reason any of `policies` refuses the message. The scan
    /// runs off the async workers; a scan that fails (a bug) is an error,
    /// which callers answer as a temporary failure.
    pub async fn attachment_refusal(
        &self,
        raw: Arc<Vec<u8>>,
        policies: Vec<Policy>,
    ) -> Result<Option<Refusal>> {
        if policies.iter().all(Policy::refuses_nothing) {
            return Ok(None);
        }
        tokio::task::spawn_blocking(move || scan_all(&raw, &policies))
            .await
            .map_err(|error| MailError::Scan(error.to_string()))
    }

    /// Rule 6: the policy of the envelope sender's domain refuses the
    /// message.
    pub(crate) async fn outbound_refusal(
        &self,
        from: &str,
        raw: &Arc<Vec<u8>>,
    ) -> Result<Option<Refusal>> {
        let Some(domain) = domain_of(from) else {
            return Ok(None);
        };
        let policy = self.attachment_policy_of(domain).await?;
        self.attachment_refusal(raw.clone(), vec![policy]).await
    }

    /// The enabled policies of the domains the account has an address in,
    /// for the JMAP session (section 7).
    pub async fn account_attachment_policies(
        &self,
        account: &Account,
    ) -> Result<BTreeMap<String, Policy>> {
        let domains = self.account_domains(account).await?;
        let mut policies = self.attachment_policies(&domains).await?;
        policies.retain(|_, policy| policy.enabled);
        Ok(policies)
    }

    /// The domains the account has an address in (its login is one of its
    /// addresses), sorted.
    async fn account_domains(&self, account: &Account) -> Result<Vec<String>> {
        let domains: BTreeSet<String> = self
            .store
            .identities(account.id)
            .await?
            .iter()
            .filter_map(|identity| domain_of(&identity.address).map(normalize_address))
            .collect();
        Ok(domains.into_iter().collect())
    }

    /// A fingerprint of the stored policies of the account's domains, for
    /// the JMAP session state: it changes when any of them is saved or
    /// deleted, and when the account's domains change. FNV-1a over each
    /// domain and its revision, the same on every node.
    pub async fn account_attachment_state(&self, account: &Account) -> Result<String> {
        let domains = self.account_domains(account).await?;
        let records = self.store.attachment_policies(&domains).await?;
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for domain in &domains {
            let revision = records
                .iter()
                .find(|r| r.domain == *domain)
                .map_or(0, |r| r.revision);
            for byte in format!("{domain}:{revision};").bytes() {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
        }
        Ok(format!("{hash:016x}"))
    }
}

#[cfg(test)]
mod tests;
