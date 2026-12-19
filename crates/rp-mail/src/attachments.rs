//! Blocked attachment types per domain (docs/attachments.md): the
//! policies, their administration, and the checks the protocols make with
//! them. The scan itself is `rp_mime::attachments`.

use crate::{Account, Mail, MailError, Result, unix_now};
use rp_core::normalize_address;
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

/// The policies of an account's domains as the JMAP session gives them
/// (section 7), read once, so that its state always matches them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountAttachments {
    /// The enabled policies, by domain.
    pub policies: BTreeMap<String, Policy>,
    /// A fingerprint of the stored revision of each of the account's
    /// domains (0 for none), and of the built-in list for those that use
    /// it: it changes when any of them is saved or deleted, when the
    /// account's domains change, and when a release changes the built-in
    /// list. FNV-1a over `domain:revision;` (with `defaults:<list>;` after
    /// it for a domain on the built-in list), domains sorted, the same on
    /// every node.
    pub state: String,
}

impl AccountAttachments {
    /// From the account's domains and their stored policies, in any order,
    /// with `defaults` the built-in list.
    fn from_rows(rows: &[(String, Option<AttachmentPolicyRecord>)], defaults: &[&str]) -> Self {
        let mut rows: Vec<&(String, Option<AttachmentPolicyRecord>)> = rows.iter().collect();
        rows.sort_by(|a, b| a.0.cmp(&b.0));
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        let mut policies = BTreeMap::new();
        for (domain, record) in rows {
            let revision = record.as_ref().map_or(0, |r| r.revision);
            let mut entry = format!("{domain}:{revision};");
            if record.as_ref().is_none_or(|r| r.extensions.is_none()) {
                entry.push_str(&format!("defaults:{};", defaults.join(",")));
            }
            for byte in entry.bytes() {
                hash ^= u64::from(byte);
                hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
            }
            let policy = policy_of(record.as_ref());
            if policy.enabled {
                policies.insert(domain.clone(), policy);
            }
        }
        Self {
            policies,
            state: format!("{hash:016x}"),
        }
    }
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
        let domain = crate::admin::normalize_domain(domain).ok_or(PolicyError::NotFound)?;
        // One read: a domain deleted meanwhile is not found, never a
        // domain with the defaults.
        let record = self
            .store
            .domain_attachment_policy(&domain)
            .await?
            .ok_or(PolicyError::NotFound)?;
        Ok(view(domain, record.as_ref()))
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

    /// The scan of `raw` under `policy`, off the async workers: the proof
    /// that these bytes were checked under it, or the refusal.
    pub(crate) async fn attachment_checked(
        &self,
        raw: Arc<Vec<u8>>,
        policy: Policy,
    ) -> Result<std::result::Result<rp_mime::attachments::Checked, Refusal>> {
        #[cfg(test)]
        if let Some(dispatched) = &self.dispatch_hook {
            dispatched();
        }
        #[cfg(test)]
        let hook = self.scan_hook.clone();
        tokio::task::spawn_blocking(move || {
            #[cfg(test)]
            if let Some(hook) = hook {
                hook();
            }
            rp_mime::attachments::checked(&raw, &policy)
        })
        .await
        .map_err(|error| MailError::Scan(error.to_string()))
    }

    /// What the JMAP session tells the account (section 7), from one read
    /// of its domains and their stored policies.
    pub async fn account_attachments(&self, account: &Account) -> Result<AccountAttachments> {
        let rows = self.store.account_attachment_policies(account.id).await?;
        Ok(AccountAttachments::from_rows(&rows, DEFAULT_BLOCKED))
    }
}

#[cfg(test)]
mod tests;
