//! The outbound delivery engine.
//!
//! State lives in the database: workers lease due recipients, deliver them
//! and record the outcome, so any node can run a worker and a crashed one
//! only delays its recipients until their leases run out. Delivery is
//! at-least-once: a crash after the remote server accepted a message but
//! before the outcome committed sends it again.
//!
//! Each claimed batch is grouped by message and destination domain, and
//! each group is one SMTP transaction (or one local delivery round).

mod client;
pub mod dane;
pub mod dns;
pub mod dsn;
mod outcome;
pub mod schedule;
pub mod sts;
pub mod tls;

pub use client::{Credentials, Timeouts};
pub use dns::{
    HickoryResolver, HostAddresses, LookupError, MxAnswer, Resolve, StaticResolver, Status,
    Validated,
};
pub use outcome::{Class, Outcome, classify};
pub use schedule::RetrySchedule;
pub use sts::{MtaSts, PolicyFetch};
pub use tls::{OpportunisticForAll, TlsPolicy, TlsPolicySource, default_roots};

use client::{Attempt, Security};
use rp_core::{domain_of, normalize_address};
use rp_mail::sieve::{Inbound, InboundSource};
use rp_mail::trace::{AttemptResult, AttemptTrace};
use rp_mail::{DeliveryEvent, DeliveryResult, DeliveryUpdate, Mail, QueuedMessage, QueuedRcpt};
use rustls::RootCertStore;
use std::collections::HashMap;
use std::hash::BuildHasher;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio::time::timeout;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SmarthostTls {
    /// TLS from the first byte, usually port 465.
    Implicit,
    /// STARTTLS, usually port 587. Required, never optional.
    StartTls,
}

/// A relay that takes our outgoing mail, for hosts whose port 25 is blocked.
#[derive(Clone, Debug)]
pub struct Smarthost {
    pub host: String,
    pub port: u16,
    pub tls: SmarthostTls,
    pub credentials: Option<Credentials>,
    /// Sender domains relayed through this host. Empty: every sender
    /// domain that no other smarthost lists.
    pub sender_domains: Vec<String>,
}

#[derive(Clone)]
pub struct Config {
    /// Our name in EHLO and in DSNs.
    pub hostname: String,
    /// The authserv-id of the `Authentication-Results` field local delivery
    /// adds: the server's hostname, which inbound SMTP uses too.
    pub authserv_id: String,
    pub smarthosts: Vec<Smarthost>,
    pub resolver: Arc<dyn Resolve>,
    /// Per destination domain: MTA-STS ([`MtaSts`], docs/mta-sts.md). The
    /// default knows no policy, so every domain is opportunistic.
    pub tls_policy: Arc<dyn TlsPolicySource>,
    /// Apply DANE (RFC 7672, docs/dane.md) to MX hosts whose TLSA records
    /// are DNSSEC-signed. Needs a resolver that validates; with one that
    /// does not, every answer is insecure and nothing changes.
    pub dane: bool,
    pub roots: Arc<RootCertStore>,
    /// The port MX hosts are contacted on: 25 except in tests.
    pub smtp_port: u16,
    /// Deliver to loopback addresses. Off, so an MX pointing at 127.0.0.1
    /// cannot make us loop mail back to ourselves; tests turn it on.
    pub allow_loopback: bool,
    pub timeouts: Timeouts,
    pub schedule: RetrySchedule,
    /// A recipient still pending this long after submission gets one delay
    /// DSN.
    pub delay_notice_after: Duration,
    /// How long a claim lasts. An attempt is cut short a little before.
    pub lease: Duration,
    /// Most recipients claimed at once.
    pub batch: usize,
    /// Most deliveries in flight on this node.
    pub concurrency: usize,
    /// Most connections to one MX host from this node.
    pub per_host: usize,
    /// How long to leave a host alone after it answers 4xx before a
    /// transaction (421 and friends).
    pub host_backoff: Duration,
    /// How often to look for due work without a wakeup.
    pub poll_interval: Duration,
    /// How long finished messages stay for the trace.
    pub retention: Duration,
}

impl Config {
    pub fn new(hostname: impl Into<String>, resolver: Arc<dyn Resolve>) -> Self {
        let hostname = hostname.into();
        Self {
            authserv_id: hostname.clone(),
            hostname,
            smarthosts: Vec::new(),
            resolver,
            tls_policy: Arc::new(OpportunisticForAll),
            dane: true,
            roots: Arc::new(default_roots()),
            smtp_port: 25,
            allow_loopback: false,
            timeouts: Timeouts::default(),
            schedule: RetrySchedule::default(),
            delay_notice_after: Duration::from_secs(4 * 3600),
            lease: Duration::from_secs(15 * 60),
            batch: 64,
            concurrency: 32,
            per_host: 4,
            host_backoff: Duration::from_secs(5 * 60),
            poll_interval: Duration::from_secs(30),
            retention: Duration::from_secs(30 * 24 * 3600),
        }
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn secs(duration: Duration) -> i64 {
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
}

/// Per-node state for one MX host.
struct Host {
    slots: Arc<Semaphore>,
    backoff_until: i64,
}

/// Above this many hosts, idle ones are forgotten.
const PRUNE_HOSTS_AT: usize = 10_000;

/// The server a transaction ran with, for the trace.
struct Route {
    host: String,
    ip: IpAddr,
    tls: client::TlsInfo,
}

impl Route {
    fn describe(&self, policy: Option<&str>) -> String {
        let dane = match policy {
            Some("dane") => " (DANE)",
            Some("dane-encrypt-only") => " (DANE, encryption only)",
            Some("required") => " (MTA-STS)",
            Some("mta-sts-testing") => " (MTA-STS, testing)",
            _ => "",
        };
        format!(
            "via {}[{}], {}{dane}",
            self.host,
            self.ip,
            self.tls.describe()
        )
    }
}

/// How a delivery round went about its recipients.
enum Via {
    /// Mailboxes on this server.
    Local,
    /// Another server: the one a transaction ran with, `None` when none
    /// did, and the TLS policy of the last host tried, for the trace.
    Remote(Option<Route>, Option<String>),
}

/// What [`Queue::deliver_remote`] reports.
struct Remote {
    outcomes: Vec<Outcome>,
    route: Option<Route>,
    /// `opportunistic`, `dane`, `dane-encrypt-only`, `required` (an
    /// enforced MTA-STS policy), `mta-sts-testing`, `smarthost`,
    /// `dane-fail: <why>` or `mta-sts-fail: <why>` (docs/admin-api.md,
    /// `attempt`): the policy of the host the transaction ran with or,
    /// when none did, the last one recorded. `None` when none was.
    policy: Option<String>,
}

/// Recipients of one message for one domain, under one lease.
struct Job {
    owner: String,
    message_id: String,
    domain: String,
    rcpts: Vec<QueuedRcpt>,
}

pub struct Queue {
    mail: Mail,
    config: Config,
    node: String,
    hosts: Mutex<HashMap<String, Host>>,
    /// Orders equal-preference MX hosts differently on each node.
    shuffle: std::collections::hash_map::RandomState,
}

impl Queue {
    pub fn new(mail: Mail, config: Config) -> Arc<Self> {
        let node = format!("{}/{}", config.hostname, uuid::Uuid::now_v7().simple());
        Arc::new(Self {
            mail,
            config,
            node,
            hosts: Mutex::new(HashMap::new()),
            shuffle: Default::default(),
        })
    }

    /// Runs the worker until the process stops.
    pub async fn run(self: Arc<Self>) -> anyhow::Result<()> {
        tracing::info!(node = %self.node, "queue worker started");
        let wakeup = self.mail.queue_wakeup();
        let mut inflight = JoinSet::new();
        let mut last_purge = 0;
        loop {
            let now = unix_now();
            if now - last_purge >= 3600 {
                last_purge = now;
                match self
                    .mail
                    .purge_queue(now - secs(self.config.retention))
                    .await
                {
                    Ok(0) => {}
                    Ok(n) => tracing::info!(messages = n, "purged finished queue entries"),
                    Err(error) => tracing::warn!(%error, "queue purge failed"),
                }
            }
            let free = self.config.concurrency.saturating_sub(inflight.len());
            let mut claimed = false;
            if free > 0 {
                let limit = (free * 4).min(self.config.batch).max(1);
                match self.claim(now, limit).await {
                    Ok(jobs) => {
                        claimed = !jobs.is_empty();
                        for job in jobs {
                            let queue = self.clone();
                            inflight.spawn(async move { queue.run_job(job, now).await });
                        }
                    }
                    Err(error) => tracing::error!(%error, "claiming deliveries failed"),
                }
            }
            if claimed && inflight.len() < self.config.concurrency {
                continue;
            }
            tokio::select! {
                Some(_) = inflight.join_next(), if !inflight.is_empty() => {}
                () = wakeup.notified() => {}
                () = tokio::time::sleep(self.config.poll_interval) => {}
            }
        }
    }

    /// Delivers everything due at `now` and waits for it. Returns how many
    /// recipients it handled. The worker loop does the same continuously;
    /// tests call this to control the clock.
    pub async fn run_once(self: &Arc<Self>, now: i64) -> anyhow::Result<usize> {
        let jobs = self.claim(now, self.config.batch).await?;
        let handled = jobs.iter().map(|j| j.rcpts.len()).sum();
        let mut running = JoinSet::new();
        for job in jobs {
            let queue = self.clone();
            running.spawn(async move { queue.run_job(job, now).await });
        }
        while let Some(done) = running.join_next().await {
            done?;
        }
        Ok(handled)
    }

    async fn claim(&self, now: i64, limit: usize) -> anyhow::Result<Vec<Job>> {
        let owner = format!("{}/{}", self.node, uuid::Uuid::now_v7().simple());
        let until = now.saturating_add(secs(self.config.lease));
        let limit = i64::try_from(limit).unwrap_or(i64::MAX);
        let claimed = self
            .mail
            .claim_deliveries(&owner, now, until, limit)
            .await?;
        let mut jobs: Vec<Job> = Vec::new();
        for rcpt in claimed {
            match jobs
                .iter_mut()
                .find(|j| j.message_id == rcpt.message_id && j.domain == rcpt.domain)
            {
                Some(job) => job.rcpts.push(rcpt),
                None => jobs.push(Job {
                    owner: owner.clone(),
                    message_id: rcpt.message_id.clone(),
                    domain: rcpt.domain.clone(),
                    rcpts: vec![rcpt],
                }),
            }
        }
        Ok(jobs)
    }

    async fn run_job(&self, job: Job, now: i64) {
        if let Err(error) = self.try_job(&job, now).await {
            // The lease runs out and the recipients come back by themselves.
            tracing::error!(%error, message = %job.message_id, domain = %job.domain,
                "delivery round failed; will retry after the lease");
        }
    }

    async fn try_job(&self, job: &Job, now: i64) -> anyhow::Result<()> {
        let Some(message) = self.mail.queued_message(&job.message_id).await? else {
            tracing::warn!(message = %job.message_id, "queued recipient without a message");
            return Ok(());
        };
        let addresses: Vec<String> = job.rcpts.iter().map(|r| r.rcpt.clone()).collect();
        let raw = match self.mail.queued_message_raw(&message).await {
            Ok(raw) => raw,
            Err(error) => {
                tracing::error!(%error, message = %message.id, "queued message unreadable");
                let outcome = Outcome::temporary("4.3.0", "queued message is unreadable");
                let outcomes = vec![outcome; addresses.len()];
                let via = Via::Remote(None, None);
                return self.settle(job, &message, &[], outcomes, &via, now).await;
            }
        };
        let local = self.mail.is_local_domain(&addresses[0]).await?;
        let (outcomes, via) = if local {
            let outcomes = self.deliver_local(&message, &addresses, &raw).await;
            (outcomes, Via::Local)
        } else {
            let budget = self.config.lease.saturating_sub(Duration::from_secs(60));
            let attempt = self.deliver_remote(&message, &job.domain, &addresses, &raw, now);
            match timeout(budget.max(Duration::from_secs(1)), attempt).await {
                Ok(remote) => (remote.outcomes, Via::Remote(remote.route, remote.policy)),
                Err(_) => {
                    let outcome = Outcome::temporary("4.4.7", "delivery attempt took too long");
                    (vec![outcome; addresses.len()], Via::Remote(None, None))
                }
            }
        };
        self.settle(job, &message, &raw, outcomes, &via, now).await
    }

    /// Records outcomes and sends the DSNs they call for. DSNs go out
    /// before the outcomes commit: a crash in between repeats the attempt
    /// and maybe the DSN, but never loses it.
    async fn settle(
        &self,
        job: &Job,
        message: &QueuedMessage,
        raw: &[u8],
        outcomes: Vec<Outcome>,
        via: &Via,
        now: i64,
    ) -> anyhow::Result<()> {
        let now = now.max(unix_now());
        let (local, route, policy) = match via {
            Via::Local => (true, None, None),
            Via::Remote(route, policy) => (false, route.as_ref(), policy.as_deref()),
        };
        let note = route.map(|r| r.describe(policy)).unwrap_or_default();
        let mut attempts = Vec::with_capacity(outcomes.len());
        let notice_at = message
            .created_at
            .saturating_add(secs(self.config.delay_notice_after));
        let mut updates = Vec::with_capacity(outcomes.len());
        let mut failed: Vec<(String, Outcome)> = Vec::new();
        let mut delayed: Vec<(String, Outcome)> = Vec::new();

        for (rcpt, outcome) in job.rcpts.iter().zip(outcomes) {
            let mut delay_notified = false;
            let (result, outcome) = match outcome.class {
                Class::Success => (DeliveryResult::Delivered, outcome),
                Class::Permanent => {
                    failed.push((rcpt.rcpt.clone(), outcome.clone()));
                    (DeliveryResult::Failed, outcome)
                }
                Class::Temporary => {
                    let next = self.config.schedule.next_attempt(
                        rcpt.attempts + 1,
                        now,
                        message.expires_at,
                    );
                    match next {
                        None => {
                            let days = (message.expires_at - message.created_at) / 86_400;
                            let expired = Outcome {
                                status: "4.4.7".into(),
                                detail: format!(
                                    "gave up after {days} days; last error: {}",
                                    outcome.detail
                                ),
                                ..outcome
                            };
                            failed.push((rcpt.rcpt.clone(), expired.clone()));
                            (DeliveryResult::Failed, expired)
                        }
                        Some(mut next) => {
                            if !rcpt.delay_notified {
                                if now >= notice_at {
                                    delayed.push((rcpt.rcpt.clone(), outcome.clone()));
                                    delay_notified = true;
                                } else {
                                    // Come back when the delay notice is due.
                                    next = next.min(notice_at);
                                }
                            }
                            let result = DeliveryResult::Deferred {
                                next_attempt_at: next,
                            };
                            (result, outcome)
                        }
                    }
                }
            };
            tracing::info!(
                message = %message.id,
                rcpt = %rcpt.rcpt,
                result = ?result,
                reply = %outcome.detail,
                tls_policy = policy.unwrap_or("none"),
                "delivery attempt"
            );
            let reply = if note.is_empty() {
                outcome.detail.clone()
            } else {
                format!("{} ({note})", outcome.detail)
            };
            attempts.push((result, outcome));
            updates.push(DeliveryUpdate {
                message_id: message.id.clone(),
                rcpt: rcpt.rcpt.clone(),
                result,
                reply,
                now,
                delay_notified,
            });
        }

        let mut notices = Vec::new();
        if !failed.is_empty()
            && self
                .notify(message, raw, dsn::Kind::Failure, &failed, now)
                .await?
        {
            notices.extend(failed.iter().map(|(rcpt, _)| (rcpt.as_str(), "failure")));
        }
        if !delayed.is_empty()
            && self
                .notify(message, raw, dsn::Kind::Delay, &delayed, now)
                .await?
        {
            notices.extend(delayed.iter().map(|(rcpt, _)| (rcpt.as_str(), "delay")));
        }
        for (update, (result, outcome)) in updates.into_iter().zip(&attempts) {
            let rcpt = update.rcpt.clone();
            if !self.mail.finish_delivery(&job.owner, update).await? {
                tracing::warn!(message = %message.id, %rcpt,
                    "lease lost before the outcome was recorded; another attempt will follow");
                continue;
            }
            // The tracking center's record of the attempt, after its
            // outcome committed. A server we had a session with is in
            // `route`; one that only refused us is named by the outcome.
            let result = match *result {
                DeliveryResult::Delivered => AttemptResult::Delivered,
                DeliveryResult::Failed => AttemptResult::Bounced,
                DeliveryResult::Deferred { next_attempt_at } => {
                    AttemptResult::Deferred { next_attempt_at }
                }
            };
            self.mail.trace_attempt(AttemptTrace {
                queue_id: &message.id,
                rcpt: &rcpt,
                at: now,
                result,
                local,
                remote_host: route
                    .map(|r| r.host.as_str())
                    .or(outcome.remote_mta.as_deref()),
                remote_ip: route.map(|r| r.ip),
                tls: route.map(|r| {
                    r.tls.version.clone().map(|version| {
                        let verified = r.tls.verification.as_ref().map(Result::is_ok);
                        (version, verified)
                    })
                }),
                tls_policy: policy,
                reply: &outcome.detail,
            });
        }
        // After the attempts, so the timeline reads in the order things
        // are understood: it failed, then the sender was told.
        for (rcpt, notice) in notices {
            self.mail
                .trace_dsn(&message.id, rcpt, notice, &message.mail_from, now);
        }
        Ok(())
    }

    /// Delivers a DSN to the sender's own mailbox. Submitted mail always
    /// has a local sender, and a null sender never gets one.
    async fn notify(
        &self,
        message: &QueuedMessage,
        raw: &[u8],
        kind: dsn::Kind,
        rcpts: &[(String, Outcome)],
        now: i64,
    ) -> anyhow::Result<bool> {
        if message.mail_from.is_empty() {
            return Ok(false);
        }
        let sender = self.mail.lookup_recipient(&message.mail_from).await?;
        let Some(account) = sender.filter(|a| a.id == message.account_id) else {
            tracing::warn!(message = %message.id, from = %message.mail_from,
                "sender no longer exists; dropping the DSN");
            return Ok(false);
        };
        let unique = uuid::Uuid::now_v7().simple().to_string();
        let report = dsn::Report {
            reporting_mta: &self.config.hostname,
            to: &message.mail_from,
            kind,
            arrival: message.created_at,
            now,
            retry_until: Some(message.expires_at),
            recipients: rcpts
                .iter()
                .map(|(address, outcome)| dsn::Recipient { address, outcome })
                .collect(),
            original: raw,
            unique: &unique,
        }
        .build();
        // Filters run on bounces too (users file them), but nothing
        // replies to or redirects them: the sender is null.
        let inbound = Inbound {
            raw: Arc::new(report),
            envelope_from: "",
            rcpt: &normalize_address(&message.mail_from),
            source: InboundSource::Dsn,
            verdict: None,
            trace: None,
        };
        self.mail.deliver_inbound(&account, &inbound).await?;
        let what = match kind {
            dsn::Kind::Failure => "failure",
            dsn::Kind::Delay => "delay",
        };
        for (address, _) in rcpts {
            self.mail
                .trace_delivery(DeliveryEvent {
                    message_id: message.id.clone(),
                    rcpt: address.clone(),
                    at: now,
                    kind: "dsn".into(),
                    detail: format!("{what} notice sent to <{}>", message.mail_from),
                })
                .await?;
        }
        Ok(true)
    }

    async fn deliver_local(
        &self,
        message: &QueuedMessage,
        rcpts: &[String],
        raw: &[u8],
    ) -> Vec<Outcome> {
        // Local mail never passes inbound SMTP, so this is where it gets
        // the Authentication-Results field that says who sent it: the
        // envelope sender is an address of the submitting account
        // (`Mail::submit` checks). Fields that claim to come from us were
        // forged by the sender; they go first (docs/calendar.md 6.6). So
        // do the content filter's fields, as inbound SMTP removes them: a
        // copied `X-Spam-Copy` field must not reach a mailbox
        // (docs/spam-engine.md 5, "reputation").
        let host = &self.config.authserv_id;
        let (raw, _) = rp_antispam::strip_forged_results(raw, host);
        let raw = rp_mail::spam_reputation::strip_spam_fields(&raw);
        let mut copy = format!(
            "Return-Path: <{0}>\r\nAuthentication-Results: {host}; auth=pass smtp.mailfrom={0}\r\n",
            message.mail_from
        )
        .into_bytes();
        copy.extend_from_slice(&raw);
        let copy = Arc::new(copy);
        // Each account's outcome in this attempt, by account.
        let mut attempted: Vec<(rp_core::AccountId, Outcome)> = Vec::new();
        let mut outcomes = Vec::with_capacity(rcpts.len());
        // Blocked attachment types, by each recipient's domain (docs/
        // attachments.md rule 7), in the copy that is delivered (rule 12);
        // one scan per distinct policy.
        let mut scanned: Vec<(rp_mail::attachments::Policy, Option<String>)> = Vec::new();
        for rcpt in rcpts {
            let address = normalize_address(rcpt);
            // Who the recipient is comes first: an unknown one is told
            // 5.1.1 whatever the message holds.
            let account = match self.mail.lookup_recipient(&address).await {
                Ok(Some(account)) => account,
                Ok(None) => {
                    outcomes.push(Outcome::permanent("5.1.1", "no such user here"));
                    continue;
                }
                Err(error) => {
                    tracing::error!(%error, %rcpt, "recipient lookup failed");
                    outcomes.push(Outcome::temporary("4.3.0", "recipient lookup failed"));
                    continue;
                }
            };
            // Then the policy of this address's domain (docs/attachments.md
            // rule 7): a refusal is permanent, 5.7.1, and no delivery is
            // tried, so the quota is not asked. The quota is the store's,
            // in the delivery below (docs/quota.md 1, rule 5): a full
            // mailbox waits, 4.2.2, for a message no policy refuses.
            match self.attachment_refusal(&address, &copy, &mut scanned).await {
                Ok(None) => {}
                Ok(Some(text)) => {
                    outcomes.push(Outcome::local(Class::Permanent, "5.7.1", &text));
                    continue;
                }
                Err(error) => {
                    tracing::error!(%error, %rcpt, "attachment check failed");
                    outcomes.push(Outcome::temporary("4.3.0", "attachment check failed"));
                    continue;
                }
            }
            // Two addresses of one account get one copy, and share what
            // happened to it: delivered, refused, or waiting (for room,
            // docs/quota.md 1, rule 5) all the same. Each address's own
            // policy was asked above.
            let outcome = match attempted.iter().find(|(id, _)| *id == account.id) {
                Some((_, earlier)) => earlier.clone(),
                None => {
                    let outcome = match self.deliver_filtered(message, rcpt, &account, &copy).await
                    {
                        Ok(outcome) => outcome,
                        Err(error) => {
                            tracing::error!(%error, %rcpt, "local delivery failed");
                            Outcome::temporary("4.3.0", "local delivery failed")
                        }
                    };
                    attempted.push((account.id, outcome.clone()));
                    outcome
                }
            };
            outcomes.push(outcome);
        }
        outcomes
    }

    /// Why the policy of `rcpt`'s domain refuses the message, if it does,
    /// in US-ASCII. `scanned` keeps the verdict of each policy seen.
    async fn attachment_refusal(
        &self,
        rcpt: &str,
        raw: &Arc<Vec<u8>>,
        scanned: &mut Vec<(rp_mail::attachments::Policy, Option<String>)>,
    ) -> rp_mail::Result<Option<String>> {
        let domain = rp_core::domain_of(rcpt).unwrap_or_default();
        let policy = self.mail.attachment_policy_of(domain).await?;
        if let Some((_, verdict)) = scanned.iter().find(|(p, _)| *p == policy) {
            return Ok(verdict.clone());
        }
        let verdict = self
            .mail
            .attachment_refusal(raw.clone(), vec![policy.clone()])
            .await?
            .map(|refusal| refusal.ascii_text());
        scanned.push((policy, verdict.clone()));
        Ok(verdict)
    }

    /// One local recipient through its filters (docs/sieve.md 3.3). A
    /// refusal fails the recipient for good, so the DSN logic tells the
    /// (local, authenticated) sender.
    async fn deliver_filtered(
        &self,
        message: &QueuedMessage,
        rcpt: &str,
        account: &rp_mail::Account,
        copy: &Arc<Vec<u8>>,
    ) -> rp_mail::Result<Outcome> {
        let rcpt = normalize_address(rcpt);
        let inbound = Inbound {
            raw: copy.clone(),
            envelope_from: &message.mail_from,
            rcpt: &rcpt,
            source: InboundSource::Local,
            verdict: None,
            trace: Some(message.id.clone()),
        };
        let outcome = match self.mail.deliver_inbound(account, &inbound).await {
            Ok(outcome) => outcome,
            // Nothing was stored: local mail waits for room on the queue's
            // schedule (docs/quota.md 1, rule 5).
            Err(error) if error.refusal() == Some(rp_mail::Refusal::OverQuota) => {
                return Ok(Outcome {
                    detail: "452 4.2.2 mailbox full".into(),
                    ..Outcome::temporary("4.2.2", "mailbox full")
                });
            }
            Err(error) => return Err(error),
        };
        Ok(match outcome.rejected {
            Some(reject) => Outcome::local(Class::Permanent, "5.7.1", &reject.smtp_text()),
            None if outcome.discarded => Outcome::local(
                Class::Success,
                "2.0.0",
                "discarded by the recipient's filter",
            ),
            None => Outcome::local(Class::Success, "2.0.0", "delivered to mailbox"),
        })
    }

    fn smarthost_for(&self, sender_domain: &str) -> Option<&Smarthost> {
        let hosts = &self.config.smarthosts;
        hosts
            .iter()
            .find(|s| {
                s.sender_domains
                    .iter()
                    .any(|d| d.eq_ignore_ascii_case(sender_domain))
            })
            .or_else(|| hosts.iter().find(|s| s.sender_domains.is_empty()))
    }

    /// The MX hosts to try, best first. `Err` decides for every recipient.
    #[cfg(test)]
    async fn mx_hosts(&self, domain: &str) -> Result<Vec<String>, Outcome> {
        self.mx_set(domain)
            .await
            .map(|(hosts, _)| hosts)
            .map_err(|(outcome, _)| outcome)
    }

    /// The MX hosts best first, and whether DNSSEC vouches for the MX
    /// RRset (the implicit MX: for its absence). `Err` decides for every
    /// recipient, with the TLS policy note for the trace.
    async fn mx_set(
        &self,
        domain: &str,
    ) -> Result<(Vec<String>, Status), (Outcome, Option<String>)> {
        let lookup_failed = |e: &str| {
            let text = format!("DNS lookup for {domain} failed: {e}");
            (Outcome::temporary("4.4.3", &text), None)
        };
        let answer = if self.config.dane {
            match self.config.resolver.mx_validated(domain).await {
                Ok(answer) => answer,
                // RFC 7672, section 2.1.1: never taken for an absence.
                Err(LookupError::Bogus(why)) => {
                    let text =
                        format!("DNSSEC validation of the MX records of {domain} failed: {why}");
                    let policy = format!("dane-fail: {text}");
                    return Err((Outcome::temporary("4.4.3", &text), Some(policy)));
                }
                Err(other) => return Err(lookup_failed(&other.to_string())),
            }
        } else {
            match self.config.resolver.mx(domain).await {
                Ok(answer) => Validated::insecure(answer),
                Err(e) => return Err(lookup_failed(&e)),
            }
        };
        let status = answer.status;
        let mut records = match answer.value {
            MxAnswer::NxDomain => {
                let text = format!("domain {domain} does not exist");
                return Err((Outcome::permanent("5.1.2", &text), None));
            }
            // RFC 5321, section 5.1: the domain itself is the implicit MX.
            MxAnswer::NoRecords => return Ok((vec![domain.to_owned()], status)),
            MxAnswer::Records(records) => records,
        };
        let is_null = |host: &str| host.trim_end_matches('.').is_empty();
        if records.len() == 1 && is_null(&records[0].1) {
            let text = format!("{domain} does not accept mail (null MX)");
            return Err((Outcome::permanent("5.1.10", &text), None));
        }
        // An MX must name a host. Address literals there are a
        // misconfiguration we refuse to follow.
        records.retain(|(_, host)| {
            let host = host.trim_end_matches('.');
            !is_null(host) && host.parse::<IpAddr>().is_err()
        });
        if records.is_empty() {
            let text = format!("the MX records of {domain} name no usable host");
            return Err((Outcome::permanent("5.4.4", &text), None));
        }
        records.sort_by_key(|(preference, host)| (*preference, self.shuffle.hash_one(host)));
        let hosts = records
            .into_iter()
            .map(|(_, host)| host.trim_end_matches('.').to_ascii_lowercase())
            .collect();
        Ok((hosts, status))
    }

    /// The addresses of an MX host and what DANE says about it. `Err` is
    /// why the host cannot be used, and the policy note when DANE is why.
    async fn resolve_host(
        &self,
        host: &str,
        domain: &str,
        mx: Status,
    ) -> Result<(Vec<IpAddr>, dane::HostTls), (Outcome, Option<String>)> {
        if !self.config.dane {
            return match self.config.resolver.ips(host).await {
                Ok(ips) => Ok((ips, dane::HostTls::Default)),
                Err(e) => {
                    let text = format!("DNS lookup for {host} failed: {e}");
                    Err((Outcome::temporary("4.4.3", &text), None))
                }
            };
        }
        let addresses = match self.config.resolver.ips_validated(host).await {
            Ok(addresses) => addresses,
            Err(LookupError::Bogus(why)) => {
                let text = format!("DNSSEC validation of the addresses of {host} failed: {why}");
                let policy = format!("dane-fail: {text}");
                return Err((Outcome::temporary("4.4.3", &text), Some(policy)));
            }
            Err(other) => {
                let text = format!("DNS lookup for {host} failed: {other}");
                return Err((Outcome::temporary("4.4.3", &text), None));
            }
        };
        if addresses.value.ips.is_empty() {
            return Ok((Vec::new(), dane::HostTls::Default));
        }
        match dane::host_tls(&*self.config.resolver, mx, host, domain, &addresses).await {
            Ok(tls) => Ok((addresses.value.ips, tls)),
            Err(why) => {
                let text = format!("{host} cannot be used: {why}");
                Err((
                    Outcome::temporary("4.7.5", &text),
                    Some(format!("dane-fail: {why}")),
                ))
            }
        }
    }

    fn usable(&self, ip: &IpAddr) -> bool {
        !ip.is_unspecified()
            && !ip.is_multicast()
            && (self.config.allow_loopback || !ip.is_loopback())
    }

    fn host_slots(&self, host: &str, now: i64) -> Option<Arc<Semaphore>> {
        let mut hosts = self.hosts.lock().ok()?;
        if hosts.len() > PRUNE_HOSTS_AT {
            let per_host = self.config.per_host;
            hosts.retain(|_, h| h.backoff_until > now || h.slots.available_permits() < per_host);
        }
        let entry = hosts.entry(host.to_owned()).or_insert_with(|| Host {
            slots: Arc::new(Semaphore::new(self.config.per_host.max(1))),
            backoff_until: 0,
        });
        (entry.backoff_until <= now).then(|| entry.slots.clone())
    }

    fn back_off(&self, host: &str, now: i64) {
        if let Ok(mut hosts) = self.hosts.lock()
            && let Some(entry) = hosts.get_mut(host)
        {
            entry.backoff_until = now.saturating_add(secs(self.config.host_backoff));
        }
    }

    /// Tries hosts in order until one runs the transaction. Returns the
    /// outcomes and notes on the route and TLS policy, for the trace.
    async fn deliver_remote(
        &self,
        message: &QueuedMessage,
        domain: &str,
        rcpts: &[String],
        raw: &[u8],
        now: i64,
    ) -> Remote {
        let all = |outcome: Outcome, policy: Option<String>| Remote {
            outcomes: vec![outcome; rcpts.len()],
            route: None,
            policy,
        };
        let bare = domain.trim_start_matches('[').trim_end_matches(']');
        if domain.starts_with('[') || bare.parse::<IpAddr>().is_ok() {
            let text = "address literals are not accepted as destinations";
            return all(Outcome::permanent("5.1.2", text), None);
        }
        let sender_domain = domain_of(&message.mail_from).unwrap_or_default();
        let relay = self.smarthost_for(sender_domain);
        // The domain's MTA-STS policy, for the hosts DANE does not decide.
        let mut sts: Option<Arc<sts::Policy>> = None;
        let (hosts, mx_status, security, credentials, port) = match relay {
            Some(relay) => {
                let security = match relay.tls {
                    SmarthostTls::Implicit => Security::Implicit,
                    SmarthostTls::StartTls => Security::RequireStartTls,
                };
                let hosts = vec![relay.host.clone()];
                let credentials = relay.credentials.as_ref();
                (hosts, Status::Insecure, security, credentials, relay.port)
            }
            None => {
                let (hosts, status) = match self.mx_set(domain).await {
                    Ok(found) => found,
                    Err((outcome, policy)) => return all(outcome, policy),
                };
                let security = match self.config.tls_policy.policy(domain).await {
                    TlsPolicy::Opportunistic => Security::Opportunistic,
                    TlsPolicy::Required => Security::RequireStartTls,
                    TlsPolicy::Sts(policy) => {
                        let security = match policy.mode {
                            sts::Mode::Enforce => Security::RequireStartTls,
                            sts::Mode::Testing | sts::Mode::None => Security::Opportunistic,
                        };
                        sts = Some(policy).filter(|policy| policy.mode != sts::Mode::None);
                        security
                    }
                };
                (hosts, status, security, None, self.config.smtp_port)
            }
        };
        let implicit_mx = relay.is_none() && hosts.len() == 1 && hosts[0] == domain;
        let enforced = sts
            .as_ref()
            .is_some_and(|policy| policy.mode == sts::Mode::Enforce);
        let default_policy = match (relay, security) {
            (Some(_), _) => "smarthost",
            (None, Security::RequireStartTls) => "required",
            (None, _) if sts.is_some() => "mta-sts-testing",
            (None, _) => "opportunistic",
        };

        let mut last = Outcome::temporary("4.4.4", "no mail host could be reached");
        let mut policy: Option<String> = None;
        for host in &hosts {
            let Some(slots) = self.host_slots(host, now) else {
                let text = format!("{host} asked us to slow down; waiting");
                last = Outcome::temporary("4.4.5", &text);
                continue;
            };
            let (ips, host_tls) = if relay.is_some() {
                match self.config.resolver.ips(host).await {
                    Ok(ips) => (ips, dane::HostTls::Default),
                    Err(e) => {
                        let text = format!("DNS lookup for {host} failed: {e}");
                        last = Outcome::temporary("4.4.3", &text);
                        continue;
                    }
                }
            } else {
                match self.resolve_host(host, domain, mx_status).await {
                    Ok(found) => found,
                    Err((outcome, note)) => {
                        last = outcome;
                        policy = note.or(policy);
                        continue;
                    }
                }
            };
            if ips.is_empty() && implicit_mx {
                let text = format!("{domain} has no MX record and no address");
                return all(Outcome::permanent("5.1.2", &text), None);
            }
            let ips: Vec<IpAddr> = ips.into_iter().filter(|ip| self.usable(ip)).collect();
            if ips.is_empty() {
                let text = format!("{host} has no usable address");
                last = Outcome::temporary("4.4.4", &text);
                continue;
            }
            // RFC 8461, section 4.1: under an enforced policy a host the
            // policy does not name gets nothing. A host DANE covers was
            // named by signed DNS, which is what the list stands in for.
            if let (Some(sts), dane::HostTls::Default) = (&sts, &host_tls)
                && !sts.allows(host)
            {
                if enforced {
                    let text =
                        format!("{host} is not an MX host the MTA-STS policy of {domain} names");
                    policy = Some(format!("mta-sts-fail: {text}"));
                    last = Outcome::temporary("4.7.5", &text);
                    continue;
                }
                tracing::info!(%domain, %host,
                    "MTA-STS (testing): this MX host is not in the policy; enforced, it would be skipped");
            }
            let (security, target, sni, host_policy) = match &host_tls {
                dane::HostTls::Default => (security, None, None, default_policy),
                dane::HostTls::Dane(target) => (
                    Security::Dane,
                    Some(target),
                    Some(target.base.as_str()),
                    "dane",
                ),
                dane::HostTls::EncryptOnly { base } => (
                    Security::EncryptOnly,
                    None,
                    Some(base.as_str()),
                    host_tls.label(),
                ),
            };
            let Ok(_permit) = slots.acquire_owned().await else {
                continue;
            };
            'addresses: for ip in ips {
                let mut security = security;
                loop {
                    let attempt = Attempt {
                        ehlo: &self.config.hostname,
                        host,
                        addr: SocketAddr::new(ip, port),
                        security,
                        dane: target,
                        sni,
                        credentials,
                        roots: self.config.roots.clone(),
                        timeouts: self.config.timeouts,
                        mail_from: &message.mail_from,
                        rcpts,
                        message: raw,
                    };
                    match client::deliver(attempt).await {
                        client::Delivery::Transaction { outcomes, tls } => {
                            if host_policy == "mta-sts-testing"
                                && !matches!(tls.verification, Some(Ok(())))
                            {
                                tracing::info!(%domain, %host, tls = %tls.describe(),
                                    "MTA-STS (testing): enforced, this host would have been refused");
                            }
                            let route = Route {
                                host: host.clone(),
                                ip,
                                tls,
                            };
                            return Remote {
                                outcomes,
                                route: Some(route),
                                policy: Some(host_policy.to_owned()),
                            };
                        }
                        client::Delivery::HostFailed {
                            outcome,
                            backoff,
                            tls_broken,
                            tls_unmet,
                        } => {
                            tracing::debug!(%host, %ip, reply = %outcome.detail, "host failed");
                            if tls_broken && security == Security::Opportunistic {
                                // Opportunistic means plaintext beats no delivery.
                                security = Security::Plain;
                                continue;
                            }
                            // A failure is DANE's or MTA-STS's only when the
                            // host could not give the TLS they ask for; a
                            // timeout or a refused greeting keeps the policy.
                            policy = Some(match security {
                                Security::Dane | Security::EncryptOnly if tls_unmet => {
                                    format!("dane-fail: {}", outcome.detail)
                                }
                                Security::RequireStartTls if enforced && tls_unmet => {
                                    format!("mta-sts-fail: {}", outcome.detail)
                                }
                                _ => host_policy.to_owned(),
                            });
                            last = outcome;
                            if backoff {
                                self.back_off(host, now);
                                break 'addresses;
                            }
                            break;
                        }
                    }
                }
            }
        }
        all(last, policy)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use rp_blob::FsBlobStore;

    async fn queue_with(
        resolver: StaticResolver,
        smarthosts: Vec<Smarthost>,
    ) -> (tempfile::TempDir, Arc<Queue>) {
        let dir = tempfile::tempdir().unwrap();
        let store = rp_store_postgres::testing::store().await;
        let blobs = FsBlobStore::new(dir.path().join("blobs"));
        let mail = Mail::new(Arc::new(store), Arc::new(blobs));
        let mut config = Config::new("mail.example.org", Arc::new(resolver));
        config.smarthosts = smarthosts;
        (dir, Queue::new(mail, config))
    }

    #[tokio::test]
    async fn mx_selection_follows_rfc_5321_and_7505() {
        let ip: IpAddr = "192.0.2.1".parse().unwrap();
        let resolver = StaticResolver::default()
            .with_mx(
                "multi.test",
                &[(20, "b.multi.test."), (10, "A.multi.test.")],
            )
            .with_mx("null.test", &[(0, ".")])
            .with_mx("literal.test", &[(10, "192.0.2.7")])
            .with_mx("mixed.test", &[(0, "."), (10, "mx.mixed.test")])
            .with_host("implicit.test", &[ip]);
        let (_dir, queue) = queue_with(resolver, Vec::new()).await;

        assert_eq!(
            queue.mx_hosts("multi.test").await.unwrap(),
            ["a.multi.test", "b.multi.test"]
        );
        let null = queue.mx_hosts("null.test").await.unwrap_err();
        assert_eq!(
            (null.class, null.status.as_str()),
            (Class::Permanent, "5.1.10")
        );
        let missing = queue.mx_hosts("nowhere.test").await.unwrap_err();
        assert_eq!(
            (missing.class, missing.status.as_str()),
            (Class::Permanent, "5.1.2")
        );
        assert_eq!(
            queue.mx_hosts("implicit.test").await.unwrap(),
            ["implicit.test"]
        );
        let literal = queue.mx_hosts("literal.test").await.unwrap_err();
        assert_eq!(literal.class, Class::Permanent);
        assert_eq!(
            queue.mx_hosts("mixed.test").await.unwrap(),
            ["mx.mixed.test"]
        );
    }

    #[tokio::test]
    async fn smarthost_is_chosen_by_sender_domain() {
        let relay = |host: &str, domains: &[&str]| Smarthost {
            host: host.into(),
            port: 587,
            tls: SmarthostTls::StartTls,
            credentials: None,
            sender_domains: domains.iter().map(|d| d.to_string()).collect(),
        };
        let relays = vec![relay("default.test", &[]), relay("b.test", &["B.example"])];
        let (_dir, queue) = queue_with(StaticResolver::default(), relays).await;
        assert_eq!(queue.smarthost_for("b.example").unwrap().host, "b.test");
        assert_eq!(
            queue.smarthost_for("a.example").unwrap().host,
            "default.test"
        );
        let (_dir, queue) = queue_with(StaticResolver::default(), Vec::new()).await;
        assert!(queue.smarthost_for("a.example").is_none());
    }

    #[tokio::test]
    async fn backoff_keeps_a_host_out_until_it_expires() {
        let (_dir, queue) = queue_with(StaticResolver::default(), Vec::new()).await;
        assert!(queue.host_slots("mx.test", 100).is_some());
        queue.back_off("mx.test", 100);
        assert!(queue.host_slots("mx.test", 101).is_none());
        assert!(queue.host_slots("other.test", 101).is_some());
        assert!(queue.host_slots("mx.test", 100 + 300).is_some());
    }

    #[tokio::test]
    async fn refuses_loopback_unless_allowed() {
        let (_dir, queue) = queue_with(StaticResolver::default(), Vec::new()).await;
        assert!(!queue.usable(&"127.0.0.1".parse().unwrap()));
        assert!(!queue.usable(&"0.0.0.0".parse().unwrap()));
        assert!(queue.usable(&"192.0.2.1".parse().unwrap()));
    }

    /// docs/attachments.md rule 7: each local recipient is judged by its
    /// own domain's policy, even when one call holds several domains
    /// (jobs are grouped by domain today, which no rule requires).
    #[tokio::test(flavor = "multi_thread")]
    async fn each_local_recipient_has_its_own_domains_verdict() {
        use rp_mail::attachments::AttachmentPolicyChange;
        let (_dir, queue) = queue_with(StaticResolver::default(), Vec::new()).await;
        let mail = &queue.mail;
        let org = mail.create_org("o").await.unwrap();
        for domain in ["a.test", "b.test"] {
            mail.add_domain(org, domain).await.unwrap();
        }
        let mut sender = None;
        for address in ["ana@a.test", "bob@a.test", "carl@b.test"] {
            let account = mail
                .create_user(
                    org,
                    address,
                    "x",
                    rp_core::AccountId::generate().to_string(),
                )
                .await
                .unwrap();
            sender.get_or_insert(account);
        }
        let allow = AttachmentPolicyChange {
            enabled: true,
            use_defaults: false,
            extensions: vec!["pdf".into()],
            block_encrypted: false,
            expected_revision: 0,
            save_id: None,
        };
        mail.update_attachment_policy("a.test", allow)
            .await
            .unwrap();
        let sender = sender.unwrap();
        let message = QueuedMessage {
            id: "m1".into(),
            org_id: org,
            account_id: sender.id,
            blob_hash: rp_core::BlobHash("unused".into()),
            size: 0,
            mail_from: "ana@a.test".into(),
            created_at: 0,
            expires_at: 0,
            done_at: None,
        };
        let raw = b"From: ana@a.test\r\nMIME-Version: 1.0\r\n\
            Content-Type: application/octet-stream; name=\"run.exe\"\r\n\r\nMZ\r\n";
        for rcpts in [["bob@a.test", "carl@b.test"], ["carl@b.test", "bob@a.test"]] {
            let rcpts: Vec<String> = rcpts.iter().map(|r| r.to_string()).collect();
            let outcomes = queue.deliver_local(&message, &rcpts, raw).await;
            let classes: Vec<(&str, Class)> = rcpts
                .iter()
                .map(String::as_str)
                .zip(outcomes.iter().map(|o| o.class))
                .collect();
            for (rcpt, class) in classes {
                let want = if rcpt == "bob@a.test" {
                    Class::Success
                } else {
                    Class::Permanent
                };
                assert_eq!(class, want, "{rcpts:?}: {rcpt}");
            }
        }
    }

    /// docs/attachments.md 8: two addresses of one account, in domains
    /// with different policies, in one call. Each meets its own domain's
    /// policy before the account's one copy is shared, in either order:
    /// the address whose domain refuses the message gets 5.7.1, not the
    /// other address's "delivered" (review of #42).
    #[tokio::test(flavor = "multi_thread")]
    async fn aliases_of_one_account_each_meet_their_own_policy() {
        use rp_mail::attachments::AttachmentPolicyChange;
        let (_dir, queue) = queue_with(StaticResolver::default(), Vec::new()).await;
        let mail = &queue.mail;
        let org = mail.create_org("o").await.unwrap();
        for domain in ["a.test", "b.test"] {
            mail.add_domain(org, domain).await.unwrap();
        }
        let bob = mail
            .create_user(
                org,
                "bob@a.test",
                "x",
                rp_core::AccountId::generate().to_string(),
            )
            .await
            .unwrap();
        mail.add_alias("bob@b.test", bob.id).await.unwrap();
        let allow = AttachmentPolicyChange {
            enabled: true,
            use_defaults: false,
            extensions: vec!["pdf".into()],
            block_encrypted: false,
            expected_revision: 0,
            save_id: None,
        };
        mail.update_attachment_policy("a.test", allow)
            .await
            .unwrap();
        let message = QueuedMessage {
            id: "m1".into(),
            org_id: org,
            account_id: bob.id,
            blob_hash: rp_core::BlobHash("unused".into()),
            size: 0,
            mail_from: "bob@a.test".into(),
            created_at: 0,
            expires_at: 0,
            done_at: None,
        };
        let raw = b"From: bob@a.test\r\nMIME-Version: 1.0\r\n\
            Content-Type: application/octet-stream; name=\"run.exe\"\r\n\r\nMZ\r\n";
        for rcpts in [["bob@a.test", "bob@b.test"], ["bob@b.test", "bob@a.test"]] {
            let rcpts: Vec<String> = rcpts.iter().map(|r| r.to_string()).collect();
            let outcomes = queue.deliver_local(&message, &rcpts, raw).await;
            for (rcpt, outcome) in rcpts.iter().zip(&outcomes) {
                let want = if rcpt == "bob@a.test" {
                    Class::Success
                } else {
                    Class::Permanent
                };
                assert_eq!(outcome.class, want, "{rcpts:?}: {rcpt}: {outcome:?}");
            }
        }
    }
}
