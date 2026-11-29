//! Running one rule on existing mail (docs/sieve.md 3.10): a leased job
//! per account that walks a folder in UID order, in batches.

use super::message::{
    MailboxView, MessageView, by_path, by_role, parse_mailbox_id, role_of_attribute,
};
use super::plan::{MAX_ACTIONS, MAX_STEPS, keywords_of};
use super::scan::forbidden_in_run;
use super::{lift, normalize_script};
use crate::{Account, EmailChange, Mail, MailError, Result, unix_now};
use rp_core::{MailboxId, Seq};
use rp_sieve::{Action, Code, Diagnostic, Extensions};
use rp_store::KeywordSet;
use rp_store::sieve::{
    NewRun, RUN_DONE, RUN_FAILED, RUN_RUNNING, RunId, RunProgress, RunRecord, SieveRefusal,
};

/// Messages one run looks at, at most.
pub const MAX_RUN_MESSAGES: u64 = 50_000;
/// Messages per committed batch.
const BATCH: usize = 200;
/// How long a worker's lease lasts; renewed after every batch.
const LEASE: i64 = 300;
/// Finished runs are kept this long.
const KEEP_FINISHED: i64 = 7 * 86_400;
/// At most one progress change logged this often.
const LOG_EVERY: i64 = 5;
/// The scheduled job behind the purge.
const PURGE_JOB: &str = "sieve-purge";
/// Longest run name, in characters.
pub const MAX_RUN_NAME: usize = 255;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RunState {
    Queued,
    Running,
    Done,
    Failed,
    Cancelled,
}

impl RunState {
    pub fn as_str(self) -> &'static str {
        match self {
            RunState::Queued => "queued",
            RunState::Running => "running",
            RunState::Done => "done",
            RunState::Failed => "failed",
            RunState::Cancelled => "cancelled",
        }
    }

    fn parse(value: &str) -> Self {
        match value {
            "running" => RunState::Running,
            "done" => RunState::Done,
            "failed" => RunState::Failed,
            "cancelled" => RunState::Cancelled,
            _ => RunState::Queued,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunMeta {
    pub id: RunId,
    pub mailbox_id: MailboxId,
    pub name: String,
    pub state: RunState,
    pub total: u64,
    pub processed: u64,
    pub matched: u64,
    /// `too_many_messages`, `mailbox_gone`.
    pub error: Option<String>,
    pub created_at: i64,
    pub finished_at: Option<i64>,
    pub modseq: Seq,
}

fn run_meta(record: RunRecord) -> RunMeta {
    RunMeta {
        id: record.id,
        mailbox_id: record.mailbox_id,
        name: record.name,
        state: RunState::parse(&record.state),
        total: record.total,
        processed: record.processed,
        matched: record.matched,
        error: record.error,
        created_at: record.created_at,
        finished_at: record.finished_at,
        modseq: record.modseq,
    }
}

/// A use the run's action set does not allow: `redirect`, `vacation`,
/// `reject`, `ereject` or `:create` (code `not_allowed_in_run`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotAllowed {
    pub line: u32,
    pub column: u32,
    pub message: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RunRefusal {
    /// The script does not compile.
    Invalid(Vec<Diagnostic>),
    NotAllowed(Vec<NotAllowed>),
    /// Over `maxSizeScript`.
    TooLarge,
    /// Empty or over 255 characters.
    InvalidName,
    UnknownMailbox,
    /// A run is already queued or running.
    Busy,
    /// Filters off or suspended.
    Disabled,
}

fn run_extensions() -> Extensions {
    Extensions::ALL
        .without("vacation")
        .without("vacation-seconds")
        .without("reject")
        .without("ereject")
}

impl Mail {
    pub async fn start_run(
        &self,
        account: &Account,
        mailbox: MailboxId,
        name: &str,
        script: &str,
    ) -> Result<std::result::Result<RunMeta, RunRefusal>> {
        let policy = self.filter_policy(account).await?;
        if policy.suspended.is_some() || !policy.enabled {
            return Ok(Err(RunRefusal::Disabled));
        }
        let name = name.trim();
        if name.is_empty() || name.chars().count() > MAX_RUN_NAME {
            return Ok(Err(RunRefusal::InvalidName));
        }
        let script = normalize_script(script);
        if script.len() as u64 > policy.max_script_bytes {
            return Ok(Err(RunRefusal::TooLarge));
        }
        let forbidden = forbidden_in_run(&script);
        if !forbidden.is_empty() {
            let found = forbidden
                .into_iter()
                .take(10)
                .map(|f| NotAllowed {
                    line: f.line,
                    column: f.column,
                    message: format!("{} cannot be used when running a rule on a folder", f.what),
                })
                .collect();
            return Ok(Err(RunRefusal::NotAllowed(found)));
        }
        if script.trim().is_empty() {
            return Ok(Err(RunRefusal::Invalid(vec![Diagnostic {
                line: 1,
                column: 1,
                code: Code::Syntax,
                message: "A script cannot be empty".into(),
            }])));
        }
        if let Err(errors) = rp_sieve::compile(&script, run_extensions(), &policy.limits()) {
            return Ok(Err(RunRefusal::Invalid(errors)));
        }
        let mailboxes = self.store.mailboxes(account.id).await?;
        if !mailboxes.iter().any(|m| m.id == mailbox) {
            return Ok(Err(RunRefusal::UnknownMailbox));
        }
        let new = NewRun {
            mailbox_id: mailbox,
            name: name.to_owned(),
            script,
            now: unix_now(),
        };
        match super::split(self.sieve_store().create_sieve_run(account.id, new).await)? {
            Ok(record) => {
                self.changed(account.id);
                Ok(Ok(run_meta(record)))
            }
            Err(SieveRefusal::RunBusy) => Ok(Err(RunRefusal::Busy)),
            Err(why) => Err(MailError::Store(rp_store::StoreError::Backend(format!(
                "unexpected refusal: {why:?}"
            )))),
        }
    }

    /// The account's runs of the last 7 days, newest first.
    pub async fn runs(&self, account: &Account) -> Result<Vec<RunMeta>> {
        let since = unix_now() - KEEP_FINISHED;
        let records = lift(self.sieve_store().sieve_runs(account.id, since).await)?;
        Ok(records.into_iter().map(run_meta).collect())
    }

    pub async fn run(&self, account: &Account, id: RunId) -> Result<Option<RunMeta>> {
        Ok(lift(self.sieve_store().sieve_run(account.id, id).await)?.map(run_meta))
    }

    /// The account's JMAP state for runs (`SieveRun`).
    pub async fn run_state(&self, account: &Account) -> Result<Seq> {
        lift(
            self.sieve_store()
                .sieve_state(account.id, super::STATE_RUNS)
                .await,
        )
    }

    /// Cancels a queued or running run (it stays readable as cancelled),
    /// or removes a finished one. False when there is no such run.
    pub async fn cancel_run(&self, account: &Account, id: RunId) -> Result<bool> {
        let done = lift(
            self.sieve_store()
                .cancel_sieve_run(account.id, id, unix_now())
                .await,
        )?;
        if done {
            self.changed(account.id);
        }
        Ok(done)
    }

    /// The scheduler role: runs due jobs until none is left, and returns
    /// how many it worked on.
    pub async fn run_sieve_jobs(&self, node: &str) -> Result<usize> {
        let mut jobs = 0;
        loop {
            let now = unix_now();
            let claimed = lift(
                self.sieve_store()
                    .claim_sieve_run(node, now, now + LEASE)
                    .await,
            )?;
            let Some(claimed) = claimed else {
                return Ok(jobs);
            };
            jobs += 1;
            if let Err(error) = self.work_run(node, claimed.account_id, claimed.run).await {
                tracing::warn!(%error, "running a rule on a folder failed; it resumes later");
            }
        }
    }

    async fn work_run(
        &self,
        node: &str,
        account_id: rp_core::AccountId,
        run: RunRecord,
    ) -> Result<()> {
        let store = self.sieve_store();
        let mut progress = RunProgress {
            state: RUN_RUNNING.into(),
            total: run.total,
            processed: run.processed,
            matched: run.matched,
            cursor_uid: run.cursor_uid,
            error: None,
            finished_at: None,
            lease_until: unix_now() + LEASE,
            log: true,
        };
        let finish = |progress: &mut RunProgress, state: &str, error: Option<&str>| {
            progress.state = state.into();
            progress.error = error.map(str::to_owned);
            progress.finished_at = Some(unix_now());
            progress.log = true;
        };
        let mailboxes = self.store.mailboxes(account_id).await?;
        let Some(folder) = mailboxes.iter().find(|m| m.id == run.mailbox_id).cloned() else {
            finish(&mut progress, RUN_FAILED, Some("mailbox_gone"));
            lift(
                store
                    .record_sieve_run(account_id, run.id, node, progress)
                    .await,
            )?;
            self.changed(account_id);
            return Ok(());
        };
        let compiled = match rp_sieve::compile(
            &run.script,
            run_extensions(),
            &rp_sieve::CompileLimits {
                max_bytes: usize::MAX,
                ..rp_sieve::CompileLimits::DEFAULT
            },
        ) {
            Ok(checked) => checked.script,
            Err(_) => {
                finish(&mut progress, RUN_FAILED, Some("invalid_script"));
                lift(
                    store
                        .record_sieve_run(account_id, run.id, node, progress)
                        .await,
                )?;
                return Ok(());
            }
        };
        let mut rows = self.store.messages(account_id, folder.id).await?;
        rows.retain(|r| !r.deleted);
        rows.sort_by_key(|r| r.uid);
        if progress.total == 0 && progress.processed == 0 {
            progress.total = (rows.len() as u64).min(MAX_RUN_MESSAGES);
        }
        let over = rows.len() as u64 > MAX_RUN_MESSAGES && run.cursor_uid == 0;
        let pending: Vec<_> = rows
            .into_iter()
            .filter(|r| r.uid > run.cursor_uid)
            .collect();
        let account = self
            .store
            .account_info(account_id)
            .await?
            .map(|info| info.account)
            .ok_or(MailError::Store(rp_store::StoreError::NotFound("account")))?;
        let trash = by_role(&mailboxes, "trash").map(|m| m.id);
        let mut last_log = unix_now();
        let mut stopped_early = false;
        for batch in pending.chunks(BATCH) {
            for row in batch {
                if progress.processed >= progress.total {
                    stopped_early = true;
                    break;
                }
                let matched = self
                    .apply_run(&account, &compiled, &mailboxes, folder.id, trash, row)
                    .await?;
                progress.processed += 1;
                progress.matched += u64::from(matched);
                progress.cursor_uid = row.uid;
            }
            let now = unix_now();
            progress.lease_until = now + LEASE;
            progress.log = now - last_log >= LOG_EVERY;
            if progress.log {
                last_log = now;
            }
            if !lift(
                store
                    .record_sieve_run(account_id, run.id, node, progress.clone())
                    .await,
            )? {
                // Cancelled, or the lease went to another worker.
                self.changed(account_id);
                return Ok(());
            }
            if progress.log {
                self.changed(account_id);
            }
            if stopped_early {
                break;
            }
        }
        let error = (over || (stopped_early && progress.total >= MAX_RUN_MESSAGES))
            .then_some("too_many_messages");
        finish(&mut progress, RUN_DONE, error);
        lift(
            store
                .record_sieve_run(account_id, run.id, node, progress)
                .await,
        )?;
        self.changed(account_id);
        Ok(())
    }

    /// One stored message: flags are added, `fileinto` moves (or with
    /// `:copy` adds a folder), `discard` moves to Trash. Says whether the
    /// rule did anything.
    async fn apply_run(
        &self,
        account: &Account,
        compiled: &rp_sieve::Compiled,
        mailboxes: &[rp_store::Mailbox],
        folder: MailboxId,
        trash: Option<MailboxId>,
        row: &rp_store::MessageRow,
    ) -> Result<bool> {
        let raw = self.raw(account.org_id, row).await?;
        let outcome = {
            let view = MessageView::new(&raw);
            let boxes = MailboxView(mailboxes);
            let ctx = rp_sieve::Context {
                message: &view,
                mailboxes: &boxes,
                envelope: None,
                spam: None,
                now: jiff::Timestamp::from_second(unix_now())
                    .unwrap_or(jiff::Timestamp::UNIX_EPOCH),
                zone: jiff::tz::TimeZone::system(),
                max_steps: MAX_STEPS,
                max_actions: MAX_ACTIONS,
            };
            rp_sieve::run(compiled, &ctx)
        };
        if outcome.error.is_some() {
            return Ok(false);
        }
        let mut flags: Vec<String> = outcome.implicit_keep.clone().unwrap_or_default();
        let mut add: Vec<MailboxId> = Vec::new();
        let mut leave = false;
        let mut matched = !flags.is_empty();
        for action in &outcome.actions {
            matched = true;
            match action {
                Action::Keep { flags: f } => flags.extend(f.iter().cloned()),
                Action::FileInto {
                    mailbox,
                    mailbox_id,
                    special_use,
                    copy,
                    flags: f,
                    ..
                } => {
                    flags.extend(f.iter().cloned());
                    let target = mailbox_id
                        .as_deref()
                        .and_then(parse_mailbox_id)
                        .filter(|id| mailboxes.iter().any(|m| m.id == *id))
                        .or_else(|| {
                            special_use
                                .as_deref()
                                .and_then(role_of_attribute)
                                .and_then(|r| by_role(mailboxes, r))
                                .map(|m| m.id)
                        })
                        .or_else(|| by_path(mailboxes, mailbox).map(|m| m.id));
                    if let Some(target) = target
                        && target != folder
                    {
                        add.push(target);
                        if !copy {
                            leave = true;
                        }
                    }
                }
                Action::Discard => {
                    if let Some(trash) = trash
                        && trash != folder
                    {
                        add.push(trash);
                        leave = true;
                    }
                }
                _ => {}
            }
        }
        if !matched {
            return Ok(false);
        }
        let Some(email) = self.store.email(account.id, row.email_id).await? else {
            return Ok(false);
        };
        let added = keywords_of(&flags);
        let mut keywords: Vec<String> = email.keywords.clone();
        keywords.extend(added.keywords.iter().cloned());
        keywords.sort();
        keywords.dedup();
        let keyword_set = KeywordSet {
            sys_flags: email.sys_flags | added.sys_flags,
            keywords,
        };
        let mut boxes: Vec<MailboxId> = email.mailboxes.iter().map(|m| m.mailbox_id).collect();
        if leave {
            boxes.retain(|m| *m != folder);
        }
        boxes.extend(add);
        boxes.sort_unstable();
        boxes.dedup();
        let change = EmailChange {
            keywords: Some(keyword_set),
            mailboxes: (!boxes.is_empty()).then_some(boxes),
        };
        match self.update_email(account.id, email.id, change).await {
            Ok(_) => Ok(true),
            // Too many keywords on that message: leave it.
            Err(error) if error.refusal().is_some() => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Hourly: expired reply records, old counters and finished runs. Safe
    /// on every node: the holder of the job's lease does the work.
    pub async fn purge_sieve(&self, node: &str, now: i64) -> Result<u64> {
        if !self
            .store
            .claim_job(PURGE_JOB, node, now, now.saturating_add(1800))
            .await?
        {
            return Ok(0);
        }
        lift(
            self.sieve_store()
                .purge_sieve(now, now - KEEP_FINISHED)
                .await,
        )
    }
}
