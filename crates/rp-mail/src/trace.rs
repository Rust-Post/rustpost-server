//! The message trace behind the admin console's tracking center.
//!
//! Protocol code reports what happened to a message with the `trace_*`
//! methods of [`Mail`]. They never wait and never fail: a report goes into
//! a bounded channel that one background task per process drains into the
//! database, a batch per transaction. When the database cannot keep up the
//! channel fills and reports are dropped and counted; when it fails, the
//! batch is logged and dropped. Mail acceptance is never held up or
//! refused because of its trace, and what the tracking center shows is a
//! best-effort record, not a ledger. A crash loses the few reports still
//! in the channel, never mail.
//!
//! The JSON written here (event details and the verdict) uses the field
//! names of docs/admin-api.md, so the admin API passes it on unchanged.

use crate::{Mail, Result, unix_now};
use rp_core::{OrgId, normalize_address};
use rp_store::{
    NewTrace, Store, TRACE_BOUNCED, TRACE_DEFERRED, TRACE_DELIVERED, TRACE_DISCARDED,
    TRACE_INBOUND, TRACE_JUNK, TRACE_OUTBOUND, TRACE_QUEUED, TRACE_REJECTED, TraceEvent, TraceRcpt,
    TraceUpdate, TraceWrite,
};
use serde::Serialize;
use serde_json::json;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{mpsc, oneshot};

pub use rp_store::{Trace, TraceEvent as StoredEvent, TracePage, TraceQuery, TraceSummary};

/// Reports waiting to be written. At a few hundred bytes each this is a
/// few megabytes at most.
const BUFFER: usize = 8192;
/// Reports written in one transaction.
const BATCH: usize = 128;
/// Longest subject and Message-ID kept, in characters.
const MAX_SUBJECT: usize = 200;
const MAX_MESSAGE_ID: usize = 500;
/// Longest SMTP reply kept.
const MAX_REPLY: usize = 500;
/// Traces deleted per transaction when the retention period is enforced.
const PURGE_CHUNK: u32 = 1000;
/// The scheduled job that deletes old traces.
const PURGE_JOB: &str = "trace-purge";

enum Item {
    Write(TraceWrite),
    /// Answered once everything queued before it is in the database.
    Flush(oneshot::Sender<()>),
}

pub(crate) struct Tracer {
    queue: mpsc::Sender<Item>,
    /// Taken by the writer task, which starts with the first report.
    pending: Mutex<Option<mpsc::Receiver<Item>>>,
    dropped: AtomicU64,
}

impl Tracer {
    pub(crate) fn new() -> Self {
        let (queue, pending) = mpsc::channel(BUFFER);
        Self {
            queue,
            pending: Mutex::new(Some(pending)),
            dropped: AtomicU64::new(0),
        }
    }

    fn start(&self, store: &Arc<dyn Store>) {
        let Some(receiver) = self.pending.lock().ok().and_then(|mut slot| slot.take()) else {
            return;
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                runtime.spawn(write_loop(store.clone(), receiver));
            }
            // Nothing can run the writer; reports fill the channel and are
            // dropped. Every caller in this workspace is inside a runtime.
            Err(_) => tracing::warn!("message trace has no runtime to write from"),
        }
    }

    fn send(&self, store: &Arc<dyn Store>, write: TraceWrite) {
        self.start(store);
        if self.queue.try_send(Item::Write(write)).is_err() {
            let dropped = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
            if dropped.is_power_of_two() {
                tracing::warn!(
                    dropped,
                    "message trace is behind; dropping trace records (mail is not affected)"
                );
            }
        }
    }
}

async fn write_loop(store: Arc<dyn Store>, mut queue: mpsc::Receiver<Item>) {
    while let Some(first) = queue.recv().await {
        let mut writes = Vec::new();
        let mut waiting = Vec::new();
        let mut next = Some(first);
        while let Some(item) = next.take() {
            match item {
                Item::Write(write) => writes.push(write),
                Item::Flush(done) => waiting.push(done),
            }
            if writes.len() < BATCH {
                next = queue.try_recv().ok();
            }
        }
        if !writes.is_empty() {
            let records = writes.len();
            if let Err(error) = store.write_traces(writes).await {
                tracing::warn!(%error, records, "could not write message trace records");
            }
        }
        for done in waiting {
            let _ = done.send(());
        }
    }
}

/// The SMTP session mail arrived in.
#[derive(Clone, Debug)]
pub struct TraceClient {
    pub ip: IpAddr,
    pub helo: String,
    pub tls: bool,
}

/// One authentication result of a [`TraceVerdict`].
#[derive(Clone, Debug, Serialize)]
pub struct TraceAuth {
    pub result: String,
    pub domain: String,
    /// DKIM only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    /// DMARC only: `none`, `quarantine` or `reject`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
}

#[derive(Clone, Debug, Serialize)]
pub struct TraceTest {
    pub name: String,
    pub score: f64,
}

/// The inbound filter's verdict, in the shape the admin API shows.
#[derive(Clone, Debug, Serialize)]
pub struct TraceVerdict {
    /// `accept`, `junk` or `reject`.
    pub action: String,
    pub reason: Option<String>,
    pub score: f64,
    pub tests: Vec<TraceTest>,
    pub spf: TraceAuth,
    pub dkim: Vec<TraceAuth>,
    pub dmarc: TraceAuth,
    pub dnsbl: Option<String>,
    /// The content filter's part (docs/spam-engine.md 12): analyzers,
    /// signals, scores and each recipient's decision.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub engine: Option<serde_json::Value>,
}

/// What became of one recipient of an inbound message, when recipients
/// fared differently (the content filter decides per recipient).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RcptFate {
    /// Stored, in Junk or not; takes the next entry of `filters`.
    Stored { junk: bool },
    /// Held in quarantine.
    Quarantined,
    /// Not stored: the client got a 4xx.
    Deferred,
}

/// What became of an inbound message.
#[derive(Clone, Debug)]
pub enum InboundOutcome {
    /// Stored for the first `delivered` recipients. If that is not all of
    /// them, storing failed and the client got `reply` (a 4xx) for the
    /// message.
    Stored {
        junk: bool,
        delivered: usize,
        reply: String,
        /// One per recipient when they fared differently; then `junk` and
        /// `delivered` are not used.
        fates: Vec<RcptFate>,
    },
    /// Refused after DATA. `reason` is `spam`, `dmarc`, `blocked`,
    /// `dnsbl`, `content` when every recipient's content decision was
    /// reject (docs/spam-engine.md 6), or `sieve` when every recipient's
    /// filter refused it.
    Rejected { reason: &'static str, reply: String },
    /// Put off after DATA with `reply` (a 4xx) before anything was stored,
    /// because of `cause` (`attachment_check_failed`: the attachment check
    /// itself failed, such as a policy that could not be read).
    Deferred { cause: &'static str, reply: String },
}

/// An inbound message, complete.
#[derive(Clone, Debug)]
pub struct InboundTrace<'a> {
    /// The trace's id when the caller needs it before (quarantine links to
    /// it); `None` makes one.
    pub id: Option<String>,
    pub client: TraceClient,
    pub sender: &'a str,
    /// The recipients accepted at RCPT, as addressed.
    pub recipients: &'a [String],
    /// The organization of the first recipient.
    pub org: Option<OrgId>,
    /// The message as the client sent it; only its header is read.
    pub raw: &'a [u8],
    pub verdict: Option<TraceVerdict>,
    pub outcome: InboundOutcome,
    /// What each recipient's filter did, in recipient order; empty when
    /// the message never reached the filters.
    pub filters: Vec<crate::sieve::FilterTrace>,
}

/// The events of section 3.9 of docs/sieve.md for one recipient's filter.
pub(crate) fn filter_events(trace: &crate::sieve::FilterTrace, at: i64) -> Vec<TraceEvent> {
    let rcpt = cut(&trace.recipient, 320);
    let mailboxes: Vec<serde_json::Value> = trace
        .mailboxes
        .iter()
        .map(|(path, role)| json!({ "path": path, "role": role }))
        .collect();
    let mut events = vec![event(
        at,
        "sieve",
        &rcpt,
        json!({
            "recipient": rcpt,
            "script": trace.script,
            "result": trace.result,
            "mailboxes": mailboxes,
            "notes": trace.notes,
            "error": trace.error,
            "steps": trace.steps,
        }),
    )];
    if let Some((to, queue_id)) = &trace.redirected {
        events.push(event(
            at,
            "redirected",
            &rcpt,
            json!({ "recipient": rcpt, "to": to, "queueId": queue_id }),
        ));
    }
    if let Some(reply) = &trace.autoreply {
        events.push(event(
            at,
            "autoreply",
            &rcpt,
            json!({ "recipient": rcpt, "source": reply.source, "to": reply.to,
                "sent": reply.sent, "reason": reply.reason, "queueId": reply.queue_id }),
        ));
    }
    if let Some((notice, to)) = &trace.notice {
        events.push(event(
            at,
            "dsn",
            &rcpt,
            json!({ "notice": notice, "to": to }),
        ));
    }
    events
}

/// A mailbox role as the `delivered` event names it.
fn role_name(role: &Option<String>) -> &str {
    role.as_deref().unwrap_or("other")
}

/// Where a submitted message came from.
#[derive(Clone, Debug)]
pub struct SubmitOrigin {
    /// `smtp` or `web`.
    pub source: &'static str,
    /// The client address and HELO name, for SMTP.
    pub client: Option<(IpAddr, String)>,
    pub tls: bool,
}

impl SubmitOrigin {
    /// The webmail and anything else that submits over the web API.
    pub fn web() -> Self {
        Self {
            source: "web",
            client: None,
            tls: true,
        }
    }

    /// A copy a mail filter redirected, or its refusal notice
    /// (docs/sieve.md 3.5, 3.7).
    pub fn filter() -> Self {
        Self {
            source: "filter",
            client: None,
            tls: true,
        }
    }

    /// An automatic reply: out of office or a script's `vacation`. Its
    /// envelope sender is null.
    pub fn auto_reply() -> Self {
        Self {
            source: "autoreply",
            client: None,
            tls: true,
        }
    }
}

/// How one delivery attempt for one recipient ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AttemptResult {
    Delivered,
    Deferred { next_attempt_at: i64 },
    Bounced,
}

/// One delivery attempt of the outbound queue for one recipient.
#[derive(Clone, Debug)]
pub struct AttemptTrace<'a> {
    pub queue_id: &'a str,
    pub rcpt: &'a str,
    pub at: i64,
    pub result: AttemptResult,
    /// A mailbox on this server.
    pub local: bool,
    pub remote_host: Option<&'a str>,
    pub remote_ip: Option<IpAddr>,
    /// `None`: no session. `Some(None)`: plaintext. Otherwise the TLS
    /// version and whether the certificate verified, if it was checked.
    pub tls: Option<Option<(String, Option<bool>)>>,
    /// The TLS policy the last host tried was under: `opportunistic`,
    /// `dane`, `dane-encrypt-only`, `required` (an enforced MTA-STS
    /// policy), `mta-sts-testing`, `smarthost`, or `dane-fail: <why>` and
    /// `mta-sts-fail: <why>` (docs/dane.md, docs/mta-sts.md). `None` for
    /// local delivery.
    pub tls_policy: Option<&'a str>,
    pub reply: &'a str,
}

pub(crate) fn cut(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

/// The subject and Message-ID of a message, from its header alone.
fn header_facts(raw: &[u8]) -> (Option<String>, Option<String>) {
    let end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map_or(raw.len(), |i| i + 4);
    let envelope = rp_mime::parse(&raw[..end]).envelope;
    let subject = envelope
        .subject
        .map(|s| cut(s.trim(), MAX_SUBJECT))
        .filter(|s| !s.is_empty());
    let message_id = envelope
        .message_id
        .map(|id| {
            let id = id.trim();
            let id = id.strip_prefix('<').unwrap_or(id);
            cut(id.strip_suffix('>').unwrap_or(id), MAX_MESSAGE_ID)
        })
        .filter(|id| !id.is_empty());
    (subject, message_id)
}

fn event(at: i64, kind: &str, rcpt: &str, detail: serde_json::Value) -> TraceEvent {
    TraceEvent {
        at,
        kind: kind.into(),
        rcpt: rcpt.into(),
        detail: detail.to_string(),
    }
}

fn new_id() -> String {
    uuid::Uuid::now_v7().simple().to_string()
}

/// A new trace id, for a caller that needs it before the trace is written.
pub fn new_trace_id() -> String {
    new_id()
}

/// The status of a recipient held in quarantine (docs/spam-engine.md 6).
pub const TRACE_QUARANTINED: &str = "quarantined";

impl Mail {
    /// Turns the message trace on or off. It is on by default.
    pub fn with_tracing(mut self, enabled: bool) -> Self {
        self.tracing = enabled;
        self
    }

    fn record(&self, write: TraceWrite) {
        if self.tracing {
            self.tracer.send(&self.store, write);
        }
    }

    /// Waits until every report made so far is in the database (or was
    /// dropped). For tests and orderly shutdown; mail paths never call it.
    pub async fn flush_traces(&self) {
        if !self.tracing {
            return;
        }
        self.tracer.start(&self.store);
        let (done, flushed) = oneshot::channel();
        if self.tracer.queue.send(Item::Flush(done)).await.is_ok() {
            let _ = flushed.await;
        }
    }

    /// A recipient refused on port 25 before DATA. `reason` is
    /// `unknown_recipient`, `relay_denied` or `dnsbl`.
    pub fn trace_refused_recipient(
        &self,
        client: &TraceClient,
        sender: &str,
        rcpt: &str,
        org: Option<OrgId>,
        reason: &str,
        reply: &str,
    ) {
        if !self.tracing {
            return;
        }
        let at = unix_now();
        let rcpt = cut(&normalize_address(rcpt), 320);
        let reply = cut(reply, MAX_REPLY);
        let events = vec![event(
            at,
            "rejected",
            &rcpt,
            json!({ "stage": "rcpt", "reason": reason, "reply": reply }),
        )];
        self.record(TraceWrite::New(Box::new(NewTrace {
            id: new_id(),
            org_id: org,
            direction: TRACE_INBOUND.into(),
            at,
            status: TRACE_REJECTED.into(),
            sender: cut(&normalize_address(sender), 320),
            size: None,
            message_id: None,
            subject: None,
            source: "smtp".into(),
            client_ip: Some(client.ip.to_string()),
            helo: Some(cut(&client.helo, 255)),
            tls: Some(client.tls),
            account: None,
            spam_score: None,
            verdict: None,
            recipients: vec![TraceRcpt {
                rcpt,
                status: TRACE_REJECTED.into(),
                reply: Some(reply),
                next_attempt_at: None,
            }],
            events,
        })));
    }

    /// A message received on port 25, once its fate is known.
    pub fn trace_inbound(&self, trace: InboundTrace<'_>) {
        if !self.tracing {
            return;
        }
        let at = unix_now();
        let client = &trace.client;
        let (subject, message_id) = header_facts(trace.raw);
        let mut events = vec![event(
            at,
            "received",
            "",
            json!({ "clientIp": client.ip.to_string(), "helo": cut(&client.helo, 255),
                "tls": client.tls }),
        )];
        if let Some(verdict) = &trace.verdict {
            events.push(event(
                at,
                "filtered",
                "",
                json!({ "action": verdict.action, "score": verdict.score }),
            ));
        }
        let addresses: Vec<String> = trace
            .recipients
            .iter()
            .map(|rcpt| normalize_address(rcpt))
            .collect();
        let mut recipients = Vec::with_capacity(addresses.len());
        let status = match &trace.outcome {
            InboundOutcome::Rejected { reason, reply } => {
                let reply = cut(reply, MAX_REPLY);
                for filter in &trace.filters {
                    events.extend(filter_events(filter, at));
                }
                events.push(event(
                    at,
                    "rejected",
                    "",
                    json!({ "stage": "data", "reason": reason, "reply": reply }),
                ));
                for rcpt in &addresses {
                    recipients.push(TraceRcpt {
                        rcpt: rcpt.clone(),
                        status: TRACE_REJECTED.into(),
                        reply: Some(reply.clone()),
                        next_attempt_at: None,
                    });
                }
                TRACE_REJECTED
            }
            InboundOutcome::Stored { reply, fates, .. } if !fates.is_empty() => {
                let reply = cut(reply, MAX_REPLY);
                let mut filters = trace.filters.iter();
                let (mut any_junk, mut any_inbox, mut any_held, mut deferred) =
                    (false, false, false, false);
                for (i, rcpt) in addresses.iter().enumerate() {
                    let status = match fates.get(i).copied().unwrap_or(RcptFate::Deferred) {
                        RcptFate::Stored { junk } => {
                            let stored = if junk { TRACE_JUNK } else { TRACE_DELIVERED };
                            match filters.next() {
                                Some(filter) => {
                                    events.extend(filter_events(filter, at));
                                    for (path, role) in &filter.mailboxes {
                                        events.push(event(
                                            at,
                                            "delivered",
                                            rcpt,
                                            json!({ "mailbox": role_name(role), "path": path }),
                                        ));
                                    }
                                    if filter.mailboxes.is_empty() {
                                        TRACE_DISCARDED
                                    } else {
                                        stored
                                    }
                                }
                                None => {
                                    let mailbox = if junk { "junk" } else { "inbox" };
                                    events.push(event(
                                        at,
                                        "delivered",
                                        rcpt,
                                        json!({ "mailbox": mailbox }),
                                    ));
                                    stored
                                }
                            }
                        }
                        RcptFate::Quarantined => {
                            events.push(event(at, "quarantined", rcpt, json!({})));
                            TRACE_QUARANTINED
                        }
                        RcptFate::Deferred => {
                            events.push(event(at, "deferred", rcpt, json!({ "reply": reply })));
                            TRACE_DEFERRED
                        }
                    };
                    match status {
                        TRACE_JUNK => any_junk = true,
                        TRACE_DELIVERED => any_inbox = true,
                        TRACE_QUARANTINED => any_held = true,
                        TRACE_DEFERRED => deferred = true,
                        _ => {}
                    }
                    recipients.push(TraceRcpt {
                        rcpt: rcpt.clone(),
                        status: status.into(),
                        reply: Some(reply.clone()),
                        next_attempt_at: None,
                    });
                }
                if deferred {
                    TRACE_DEFERRED
                } else if any_inbox {
                    TRACE_DELIVERED
                } else if any_junk {
                    TRACE_JUNK
                } else if any_held {
                    TRACE_QUARANTINED
                } else {
                    TRACE_DISCARDED
                }
            }
            InboundOutcome::Deferred { cause, reply } => {
                let reply = cut(reply, MAX_REPLY);
                for rcpt in &addresses {
                    events.push(event(
                        at,
                        "deferred",
                        rcpt,
                        json!({ "reply": reply, "cause": cause }),
                    ));
                    recipients.push(TraceRcpt {
                        rcpt: rcpt.clone(),
                        status: TRACE_DEFERRED.into(),
                        reply: Some(reply.clone()),
                        next_attempt_at: None,
                    });
                }
                TRACE_DEFERRED
            }
            InboundOutcome::Stored {
                junk,
                delivered,
                reply,
                ..
            } => {
                let reply = cut(reply, MAX_REPLY);
                let stored = if *junk { TRACE_JUNK } else { TRACE_DELIVERED };
                let mut any_stored = false;
                for (i, rcpt) in addresses.iter().enumerate() {
                    let filter = trace.filters.get(i);
                    let status = if i < *delivered {
                        match filter {
                            Some(filter) => {
                                events.extend(filter_events(filter, at));
                                for (path, role) in &filter.mailboxes {
                                    events.push(event(
                                        at,
                                        "delivered",
                                        rcpt,
                                        json!({ "mailbox": role_name(role), "path": path }),
                                    ));
                                }
                                if filter.mailboxes.is_empty() {
                                    TRACE_DISCARDED
                                } else {
                                    any_stored = true;
                                    stored
                                }
                            }
                            None => {
                                let mailbox = if *junk { "junk" } else { "inbox" };
                                events.push(event(
                                    at,
                                    "delivered",
                                    rcpt,
                                    json!({ "mailbox": mailbox }),
                                ));
                                any_stored = true;
                                stored
                            }
                        }
                    } else {
                        events.push(event(at, "deferred", rcpt, json!({ "reply": reply })));
                        TRACE_DEFERRED
                    };
                    recipients.push(TraceRcpt {
                        rcpt: rcpt.clone(),
                        status: status.into(),
                        reply: Some(reply.clone()),
                        next_attempt_at: None,
                    });
                }
                if *delivered < addresses.len() {
                    TRACE_DEFERRED
                } else if any_stored || addresses.is_empty() {
                    stored
                } else {
                    TRACE_DISCARDED
                }
            }
        };
        self.record(TraceWrite::New(Box::new(NewTrace {
            id: trace.id.clone().unwrap_or_else(new_id),
            org_id: trace.org,
            direction: TRACE_INBOUND.into(),
            at,
            status: status.into(),
            sender: cut(&normalize_address(trace.sender), 320),
            size: Some(trace.raw.len() as u64),
            message_id,
            subject,
            source: "smtp".into(),
            client_ip: Some(client.ip.to_string()),
            helo: Some(cut(&client.helo, 255)),
            tls: Some(client.tls),
            account: None,
            spam_score: trace.verdict.as_ref().map(|v| v.score),
            verdict: trace
                .verdict
                .as_ref()
                .and_then(|v| serde_json::to_string(v).ok()),
            recipients,
            events,
        })));
    }

    /// A message a user handed in, now in the outbound queue as `queue_id`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn trace_submitted(
        &self,
        queue_id: &str,
        org: OrgId,
        login: &str,
        sender: &str,
        recipients: &[(String, String)],
        raw: &[u8],
        at: i64,
        origin: &SubmitOrigin,
    ) {
        if !self.tracing {
            return;
        }
        let (subject, message_id) = header_facts(raw);
        let (client_ip, helo) = match &origin.client {
            Some((ip, helo)) => (Some(ip.to_string()), Some(cut(helo, 255))),
            None => (None, None),
        };
        let events = vec![
            event(
                at,
                "submitted",
                "",
                json!({ "account": login, "source": origin.source, "clientIp": client_ip,
                    "tls": origin.tls }),
            ),
            event(at, "queued", "", json!({ "queueId": queue_id })),
        ];
        self.record(TraceWrite::New(Box::new(NewTrace {
            id: queue_id.to_owned(),
            org_id: Some(org),
            direction: TRACE_OUTBOUND.into(),
            at,
            status: TRACE_QUEUED.into(),
            sender: sender.to_owned(),
            size: Some(raw.len() as u64),
            message_id,
            subject,
            source: origin.source.into(),
            client_ip,
            helo,
            tls: Some(origin.tls),
            account: Some(login.to_owned()),
            spam_score: None,
            verdict: None,
            recipients: recipients
                .iter()
                .map(|(rcpt, _)| TraceRcpt {
                    rcpt: normalize_address(rcpt),
                    status: TRACE_QUEUED.into(),
                    reply: None,
                    next_attempt_at: None,
                })
                .collect(),
            events,
        })));
    }

    /// One delivery attempt of the outbound queue, after its outcome
    /// committed.
    pub fn trace_attempt(&self, attempt: AttemptTrace<'_>) {
        if !self.tracing {
            return;
        }
        let rcpt = normalize_address(attempt.rcpt);
        let reply = cut(attempt.reply, MAX_REPLY);
        let (result, status, next) = match attempt.result {
            AttemptResult::Delivered => ("delivered", TRACE_DELIVERED, None),
            AttemptResult::Bounced => ("bounced", TRACE_BOUNCED, None),
            AttemptResult::Deferred { next_attempt_at } => {
                ("deferred", TRACE_DEFERRED, Some(next_attempt_at))
            }
        };
        let tls = match &attempt.tls {
            None => json!(null),
            Some(None) => json!(false),
            Some(Some((version, verified))) => json!({ "version": version, "verified": verified }),
        };
        let detail = json!({
            "result": result,
            "local": attempt.local,
            "remoteHost": attempt.remote_host,
            "remoteIp": attempt.remote_ip.map(|ip| ip.to_string()),
            "tls": tls,
            "tlsPolicy": attempt.tls_policy.map(|p| cut(p, MAX_REPLY)),
            "reply": reply,
            "nextAttemptAt": next,
        });
        self.record(TraceWrite::Update(TraceUpdate {
            trace_id: attempt.queue_id.to_owned(),
            at: attempt.at,
            rcpt: Some(TraceRcpt {
                rcpt: rcpt.clone(),
                status: status.into(),
                reply: Some(reply),
                next_attempt_at: next,
            }),
            events: vec![event(attempt.at, "attempt", &rcpt, detail)],
        }));
    }

    /// A delivery status notification about `rcpt` went to the sender's
    /// mailbox. `notice` is `failure` or `delay`.
    pub fn trace_dsn(&self, queue_id: &str, rcpt: &str, notice: &str, to: &str, at: i64) {
        let rcpt = normalize_address(rcpt);
        self.record(TraceWrite::Update(TraceUpdate {
            trace_id: queue_id.to_owned(),
            at,
            rcpt: None,
            events: vec![event(
                at,
                "dsn",
                &rcpt,
                json!({ "notice": notice, "to": to }),
            )],
        }));
    }

    /// The filter events of a delivery through the outbound queue, added
    /// to that message's trace (its `local: true` part).
    pub(crate) fn trace_filter_events(
        &self,
        inbound: &crate::sieve::Inbound<'_>,
        filter: &crate::sieve::FilterTrace,
        at: i64,
    ) {
        let Some(trace_id) = &inbound.trace else {
            return;
        };
        let mut events = filter_events(filter, at);
        for (path, role) in &filter.mailboxes {
            events.push(event(
                at,
                "delivered",
                &filter.recipient,
                json!({ "mailbox": role_name(role), "path": path, "local": true }),
            ));
        }
        self.record(TraceWrite::Update(TraceUpdate {
            trace_id: trace_id.clone(),
            at,
            rcpt: None,
            events,
        }));
    }

    /// See [`rp_store::Store::search_traces`].
    pub async fn search_traces(&self, query: TraceQuery) -> Result<TracePage> {
        Ok(self.store.search_traces(query).await?)
    }

    pub async fn message_trace(&self, id: &str) -> Result<Option<Trace>> {
        Ok(self.store.trace(id).await?)
    }

    /// Deletes traces that began before `before` (Unix seconds) and
    /// returns how many. Safe to run on every node: the node that holds
    /// the job's lease does the work, the others return 0 at once, and
    /// the deletes themselves are idempotent should two ever overlap.
    /// `lease` is how long the lease lasts; it should be shorter than the
    /// interval between calls so a node that died does not block the job.
    pub async fn purge_traces(&self, node: &str, before: i64, lease: i64) -> Result<u64> {
        let now = unix_now();
        if !self
            .store
            .claim_job(PURGE_JOB, node, now, now.saturating_add(lease))
            .await?
        {
            return Ok(0);
        }
        let mut purged = 0;
        loop {
            // Small transactions, so mail is never kept waiting behind a
            // long delete.
            let n = self.store.purge_traces(before, PURGE_CHUNK).await?;
            purged += n;
            if n < u64::from(PURGE_CHUNK) {
                return Ok(purged);
            }
            tokio::task::yield_now().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rp_blob::FsBlobStore;

    async fn mail() -> (tempfile::TempDir, Mail) {
        let dir = tempfile::tempdir().unwrap();
        let store = rp_store_postgres::testing::store().await;
        let blobs = FsBlobStore::new(dir.path().join("blobs"));
        (dir, Mail::new(Arc::new(store), Arc::new(blobs)))
    }

    fn client() -> TraceClient {
        TraceClient {
            ip: "192.0.2.7".parse().unwrap(),
            helo: "mx.remote.test".into(),
            tls: true,
        }
    }

    async fn all(mail: &Mail) -> Vec<TraceSummary> {
        mail.flush_traces().await;
        let query = TraceQuery {
            limit: 100,
            ..Default::default()
        };
        mail.search_traces(query).await.unwrap().items
    }

    #[test]
    fn header_facts_come_from_the_header_only() {
        let raw =
            b"Subject: =?utf-8?q?Caf=C3=A9?=\r\nMessage-ID: <a@b.test>\r\n\r\nSubject: no\r\n";
        assert_eq!(
            header_facts(raw),
            (Some("Caf\u{e9}".into()), Some("a@b.test".into()))
        );
        assert_eq!(header_facts(b"X: y\r\n\r\nbody"), (None, None));
        let long = format!("Subject: {}\r\n\r\n", "x".repeat(500));
        assert_eq!(header_facts(long.as_bytes()).0.unwrap().len(), MAX_SUBJECT);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn inbound_outcomes_become_traces() {
        let (_dir, mail) = mail().await;
        let recipients = ["Ana@example.org".to_owned(), "luis@example.org".to_owned()];
        let raw = b"Subject: Hola\r\nMessage-ID: <1@remote.test>\r\n\r\nx\r\n";
        let inbound = |outcome| InboundTrace {
            id: None,
            client: client(),
            sender: "Eva@Remote.test",
            recipients: &recipients,
            org: None,
            raw,
            verdict: None,
            outcome,
            filters: Vec::new(),
        };
        mail.trace_inbound(inbound(InboundOutcome::Stored {
            junk: true,
            delivered: 2,
            reply: "250 2.0.0 message accepted".into(),
            fates: Vec::new(),
        }));
        mail.trace_inbound(inbound(InboundOutcome::Stored {
            junk: false,
            delivered: 1,
            reply: "451 4.3.0 temporary failure".into(),
            fates: Vec::new(),
        }));
        mail.trace_inbound(inbound(InboundOutcome::Rejected {
            reason: "spam",
            reply: "550 5.7.1 message refused as spam".into(),
        }));
        mail.trace_refused_recipient(
            &client(),
            "eva@remote.test",
            "nadie@example.org",
            None,
            "unknown_recipient",
            "550 5.1.1 unknown recipient",
        );

        let traces = all(&mail).await;
        let states: Vec<&str> = traces.iter().rev().map(|t| t.status.as_str()).collect();
        assert_eq!(states, ["junk", "deferred", "rejected", "rejected"]);
        let junk = traces.last().unwrap();
        assert_eq!(junk.sender, "eva@remote.test");
        assert_eq!(junk.recipients[0].rcpt, "ana@example.org");
        assert_eq!(junk.subject.as_deref(), Some("Hola"));
        assert_eq!(junk.message_id.as_deref(), Some("1@remote.test"));
        let deferred = &traces[2];
        assert_eq!(deferred.recipients[0].status, "delivered");
        assert_eq!(deferred.recipients[1].status, "deferred");
        let refused = &traces[0];
        assert_eq!((refused.size, refused.subject.clone()), (None, None));

        let full = mail.message_trace(&deferred.id).await.unwrap().unwrap();
        let kinds: Vec<&str> = full.events.iter().map(|e| e.kind.as_str()).collect();
        assert_eq!(kinds, ["received", "delivered", "deferred"]);
        assert_eq!(full.client_ip.as_deref(), Some("192.0.2.7"));
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn tracing_can_be_turned_off() {
        let (_dir, mail) = mail().await;
        let mail = mail.with_tracing(false);
        mail.trace_refused_recipient(
            &client(),
            "a@b.test",
            "c@d.test",
            None,
            "relay_denied",
            "550",
        );
        assert!(all(&mail.clone().with_tracing(true)).await.is_empty());
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn purge_runs_under_one_lease() {
        let (_dir, mail) = mail().await;
        mail.trace_refused_recipient(
            &client(),
            "a@b.test",
            "c@d.test",
            None,
            "relay_denied",
            "550",
        );
        assert_eq!(all(&mail).await.len(), 1);
        let later = unix_now() + 10;
        // Another node holds the lease: nothing happens here.
        assert_eq!(mail.purge_traces("node-a", 0, 60).await.unwrap(), 0);
        assert_eq!(mail.purge_traces("node-b", later, 60).await.unwrap(), 0);
        assert_eq!(all(&mail).await.len(), 1);
        assert_eq!(mail.purge_traces("node-a", later, 60).await.unwrap(), 1);
        assert!(all(&mail).await.is_empty());
    }
}
