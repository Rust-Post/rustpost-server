//! The category queue of the local models (docs/classify.md 6): emails
//! delivered to a mailbox other than Junk, waiting for the zero-shot
//! model, and what the worker added to each.
//!
//! The rules of what one application may change are a pure function,
//! [`plan_apply`], which the PostgreSQL store runs inside its transaction
//! and the model test of `rp-mail`'s worker runs in its fake: one decision,
//! tested for ordering where it can be.

use crate::{MAX_KEYWORDS, Result};
use async_trait::async_trait;
use rp_core::{AccountId, EmailId};

pub const CLASSIFY_PENDING: &str = "pending";
pub const CLASSIFY_DONE: &str = "done";
/// Finished without keywords: the email is only in Junk or Trash.
pub const CLASSIFY_SKIPPED: &str = "skipped";
pub const CLASSIFY_FAILED: &str = "failed";

/// A leased row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassifyRow {
    pub account: AccountId,
    pub email: EmailId,
    /// Claims so far, this one included.
    pub attempts: i64,
}

/// A row as the decision sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RowState {
    pub state: String,
    /// The token of the claim that holds it.
    pub lease: Option<String>,
}

/// The email as the decision sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EmailState {
    /// User keywords, lower case.
    pub keywords: Vec<String>,
    /// The roles of the mailboxes holding it (`None`: no role).
    pub roles: Vec<Option<String>>,
}

/// What one application does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ApplyPlan {
    /// The row is gone with its email: nothing to do.
    Gone,
    /// The row is not pending, or another claim holds it: a late or
    /// repeated result, dropped.
    LeaseLost,
    /// Finish the row without keywords, for this reason.
    Skip(&'static str),
    /// Add these keywords (perhaps none) and finish the row.
    Add(Vec<String>),
}

/// The decision of one application (docs/classify.md 6, rules 2-4).
/// `wanted` is in order of preference and lower case.
pub fn plan_apply(
    row: Option<&RowState>,
    token: &str,
    email: Option<&EmailState>,
    wanted: &[String],
) -> ApplyPlan {
    let Some(row) = row else {
        return ApplyPlan::Gone;
    };
    // Rule 2: only the claim that holds a pending row finishes it.
    if row.state != CLASSIFY_PENDING || row.lease.as_deref() != Some(token) {
        return ApplyPlan::LeaseLost;
    }
    let Some(email) = email else {
        return ApplyPlan::Gone;
    };
    // Rule 4: mail the user (or a filter) put in Junk or Trash gets none.
    let filed = email
        .roles
        .iter()
        .any(|role| !matches!(role.as_deref(), Some("junk" | "trash")));
    if !filed {
        return ApplyPlan::Skip("junk");
    }
    // Rule 3: only add, only what is missing, only what fits.
    let room = MAX_KEYWORDS.saturating_sub(email.keywords.len());
    let mut add: Vec<String> = Vec::new();
    for keyword in wanted {
        if add.len() < room && !email.keywords.contains(keyword) && !add.contains(keyword) {
            add.push(keyword.clone());
        }
    }
    ApplyPlan::Add(add)
}

/// What an application did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClassifyApplied {
    Gone,
    LeaseLost,
    Skipped(&'static str),
    /// These keywords were added (the others were there already, or did
    /// not fit).
    Added(Vec<String>),
}

/// The queue at a glance.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClassifyQueueStats {
    pub pending: i64,
    pub done: i64,
    pub skipped: i64,
    pub failed: i64,
    /// `created_at` of the oldest pending row.
    pub oldest_pending: Option<i64>,
}

/// What the queue knows about one email.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassifyRecord {
    pub state: String,
    pub attempts: i64,
    /// Keywords the worker added, lower case.
    pub added: Vec<String>,
    pub error: Option<String>,
}

/// What one node last said about its models (docs/classify.md 1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassifyNodeRecord {
    pub node: String,
    pub hostname: String,
    /// It holds the models: an AI node.
    pub models: bool,
    /// JSON, the node's own report.
    pub status: String,
    pub seen_at: i64,
}

/// How long a node's row stays after its last write.
pub const CLASSIFY_NODE_KEPT: i64 = 24 * 3600;

#[async_trait]
pub trait ClassifyStore: Send + Sync + 'static {
    /// Queues an email unless it has a row already (queued, finished or
    /// failed) or is gone. Whether it queued it.
    async fn enqueue_classify(&self, account: AccountId, email: EmailId, now: i64) -> Result<bool>;
    /// Fails pending rows that were claimed `max_attempts` times already,
    /// then leases up to `limit` due rows (pending, lease ended) for the
    /// claim `token` until `lease_until`, oldest first, counting a claim.
    async fn claim_classify(
        &self,
        token: &str,
        now: i64,
        lease_until: i64,
        limit: i64,
        max_attempts: i64,
    ) -> Result<Vec<ClassifyRow>>;
    /// In one transaction, under the account's lock: decides with
    /// [`plan_apply`] and adds the keywords as a change of the email
    /// (modseq, change log), recording them on the row.
    async fn apply_classify(
        &self,
        token: &str,
        account: AccountId,
        email: EmailId,
        keywords: Vec<String>,
        now: i64,
    ) -> Result<ClassifyApplied>;
    /// Gives a row `token` holds back for another claim from `retry_at`,
    /// with the error. False if `token` does not hold it.
    async fn retry_classify(
        &self,
        token: &str,
        account: AccountId,
        email: EmailId,
        retry_at: i64,
        error: &str,
    ) -> Result<bool>;
    /// Gives back every row `token` holds, without counting the claim
    /// (the worker stopped for a settings change). How many.
    async fn release_classify(&self, token: &str) -> Result<u64>;
    async fn classify_queue_stats(&self) -> Result<ClassifyQueueStats>;
    /// Writes this node's row, and deletes the rows not written for
    /// [`CLASSIFY_NODE_KEPT`].
    async fn put_classify_node(&self, record: &ClassifyNodeRecord) -> Result<()>;
    /// The rows written since `since`, by node.
    async fn classify_nodes(&self, since: i64) -> Result<Vec<ClassifyNodeRecord>>;
    async fn classify_record(
        &self,
        account: AccountId,
        email: EmailId,
    ) -> Result<Option<ClassifyRecord>>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(state: &str, lease: Option<&str>) -> RowState {
        RowState {
            state: state.into(),
            lease: lease.map(str::to_owned),
        }
    }

    fn email(keywords: &[&str], roles: &[Option<&str>]) -> EmailState {
        EmailState {
            keywords: keywords.iter().map(|k| (*k).to_owned()).collect(),
            roles: roles.iter().map(|r| r.map(str::to_owned)).collect(),
        }
    }

    fn wanted(list: &[&str]) -> Vec<String> {
        list.iter().map(|k| (*k).to_owned()).collect()
    }

    #[test]
    fn only_the_holder_of_a_pending_row_applies() {
        let inbox = email(&[], &[Some("inbox")]);
        let want = wanted(&["rp-finance"]);
        assert_eq!(plan_apply(None, "t", Some(&inbox), &want), ApplyPlan::Gone);
        for other in [
            row("pending", Some("u")),
            row("pending", None),
            row("done", Some("t")),
        ] {
            assert_eq!(
                plan_apply(Some(&other), "t", Some(&inbox), &want),
                ApplyPlan::LeaseLost
            );
        }
        let held = row("pending", Some("t"));
        assert_eq!(plan_apply(Some(&held), "t", None, &want), ApplyPlan::Gone);
        assert_eq!(
            plan_apply(Some(&held), "t", Some(&inbox), &want),
            ApplyPlan::Add(want.clone())
        );
    }

    #[test]
    fn junk_and_trash_only_mail_is_skipped() {
        let held = row("pending", Some("t"));
        let want = wanted(&["rp-finance"]);
        for roles in [
            &[Some("junk")][..],
            &[Some("trash")],
            &[Some("junk"), Some("trash")],
            &[],
        ] {
            assert_eq!(
                plan_apply(Some(&held), "t", Some(&email(&[], roles)), &want),
                ApplyPlan::Skip("junk")
            );
        }
        assert_eq!(
            plan_apply(
                Some(&held),
                "t",
                Some(&email(&[], &[Some("junk"), None])),
                &want
            ),
            ApplyPlan::Add(want)
        );
    }

    #[test]
    fn adds_only_what_is_missing_and_fits() {
        let held = row("pending", Some("t"));
        let want = wanted(&["rp-work", "rp-finance", "rp-work"]);
        assert_eq!(
            plan_apply(
                Some(&held),
                "t",
                Some(&email(&["rp-finance"], &[None])),
                &want
            ),
            ApplyPlan::Add(wanted(&["rp-work"]))
        );
        let full: Vec<String> = (0..MAX_KEYWORDS - 1).map(|i| format!("k{i}")).collect();
        let full: Vec<&str> = full.iter().map(String::as_str).collect();
        assert_eq!(
            plan_apply(Some(&held), "t", Some(&email(&full, &[None])), &want),
            ApplyPlan::Add(wanted(&["rp-work"]))
        );
        let mut fuller = full.clone();
        fuller.push("last");
        assert_eq!(
            plan_apply(Some(&held), "t", Some(&email(&fuller, &[None])), &want),
            ApplyPlan::Add(Vec::new())
        );
    }
}
