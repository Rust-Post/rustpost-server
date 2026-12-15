//! The ACME controller (docs/acme.md 5.1): one task per node that gets
//! and renews the server's certificate. It holds the state and makes every
//! decision; the authority, the store, the lease, the clock, the resolver,
//! the challenge responder and the serving nodes are traits, so the model
//! test drives it with fakes, one [`Controller::step`] at a time.
//!
//! What the controller keeps, numbered as the rules of docs/acme.md
//! section 2:
//!
//! 1. It installs only a chain that parses, that names the hostname, that
//!    is valid at that moment and whose key is the stored key the CSR was
//!    made with. A failed order changes nothing that is served.
//! 2. It tells [`Installed`](crate::Installed) exactly the generation the store gave the
//!    install, and only after the install.
//! 3. Every request to the authority is sent while this node holds the
//!    `acme` lease with at least a request's time limit left. The lease is
//!    renewed before it runs out; a lease found expired counts as lost,
//!    even if a renewal would succeed, because another node may have held
//!    it in between.
//! 4. Every request is sent right after a guarded write of the order's
//!    epoch committed (epoch and lease checked in one transaction), so a
//!    stale order sends nothing more; a write that took longer than
//!    [`WRITE_LIMIT`] proves nothing and nothing is sent. The install's
//!    guard carries the order's epoch, never a newer one.
//! 5. It publishes an answer only for a pending challenge of the kind the
//!    settings name, with the authority's key authorization.
//! 6. It publishes to the store first, then to the [`Responder`](crate::Responder), and only
//!    then tells the authority the challenge is ready. It withdraws (the
//!    responder first, then the store) as soon as it sees the
//!    authorization final, and every answer when the attempt ends, in any
//!    way, stale epoch included.
//! 7. It writes an order attempt before sending `newOrder` and an issuance
//!    before sending `finalize`, stamped no earlier than the send, and
//!    starts no order before the failure backoff, the `rateLimited` wait
//!    and the counters allow. Every attempt that ends without a
//!    certificate backs off, and the wait is written.
//! 8. Only the authority's answers about this order change the order's
//!    state. Transport errors, timeouts, `badNonce`, `serverInternal` and
//!    every ARI failure are retried. The order URL is dropped only when
//!    the authority says the order is invalid or gone, after an install,
//!    or when the epoch is stale; a name is marked `validation.failed`
//!    only after the authority said its authorization is invalid.
//! 9. Every request is timed against the [`Clock`]; an attempt ends at
//!    its deadline and keeps the order URL for the next attempt.
//! 10. The CSR is made with the `Current` key. A key is made only when
//!     there is no `Current` key at all; a `Next` key is used only after
//!     the switch made it `Current`.
//! 11. It never sleeps idle past the renewal time of the served
//!     certificate, which is never later than when a third of its
//!     lifetime is left.

use crate::limits;
use crate::plan::{self, Plan};
use crate::preflight::{self, Lookup};
use crate::x509::{self, ChainInfo, X509Error};
use crate::{
    AccountRequest, AcmeError, AcmeState, Authority, AuthzSnapshot, AuthzStatus, ChallengeStatus,
    Clock, LastError, LeftOut, OrderSnapshot, OrderStatus, Parts, Phase, Problem, RenewalWindow,
    ResolveError,
};
use rp_store::StoreError;
use rp_store::tls::{
    CertSource, ChallengeKind, KeyState, KeyType, LeaseGuard, NewCertificate, StoredCertificate,
    StoredChallenge, TlsKey, TlsSettings, TlsStore,
};
use std::collections::{BTreeMap, HashMap};
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::Arc;
use std::task::Poll;

/// How long a claim of the lease lasts.
pub const LEASE_TTL: i64 = 300;
/// Renew the lease when less than this is left.
pub const LEASE_RENEW: i64 = 150;
// The lease outlives every request sent under it, with a margin for
// clocks that differ between nodes (LEASE_RENEW - REQUEST_TIMEOUT).
const _: () = assert!(LEASE_RENEW > WRITE_LIMIT + REQUEST_TIMEOUT + 60);

/// Wait when another node holds the lease.
pub const LEASE_RETRY: i64 = 120;
/// The time limit of one request (rule 9).
pub const REQUEST_TIMEOUT: i64 = 30;
/// The time limit of one attempt at an order (rule 9).
pub const ORDER_DEADLINE: i64 = 1_800;
/// The least time between two polls of one URL; a `Retry-After` of the
/// authority may make it longer (bounded by the attempt's deadline).
pub const POLL_INTERVAL: i64 = 3;
/// The first wait after a transient error inside an attempt; it doubles,
/// and a `Retry-After` of the authority may make it longer.
pub const RETRY_MIN: i64 = 5;
/// The longest the lease renewal and the guarded write before a request may
/// take; the counters are stamped this far ahead, so they are never
/// earlier than the send.
pub const WRITE_LIMIT: i64 = 5;
/// After a store error.
pub const ERROR_RETRY: i64 = 60;
/// After a failed lookup, a name not on the certificate stays out this
/// long.
pub const DNS_FAILED_FOR: i64 = 3_600;
/// The placeholder's validity, days.
pub const PLACEHOLDER_DAYS: i64 = 365;

#[derive(Debug, thiserror::Error)]
pub enum ControllerError {
    #[error("store: {0}")]
    Store(#[from] StoreError),
    #[error("x509: {0}")]
    X509(#[from] X509Error),
}

/// Until the first certificate arrives the server serves a self-signed
/// one for the hostname (docs/acme.md 5.3). Makes the `Current` key if
/// there is none, and installs the placeholder when no certificate exists
/// at all. Returns the placeholder's generation, `None` when a
/// certificate exists already.
pub async fn ensure_placeholder(
    store: &dyn TlsStore,
    hostname: &str,
    now: i64,
) -> Result<Option<i64>, ControllerError> {
    // Most starts have a certificate: no key work for them. The install
    // below checks again, under the store's install lock.
    if store.current_certificate().await?.is_some() {
        return Ok(None);
    }
    let key_type = store
        .tls_settings()
        .await?
        .map_or(KeyType::EcdsaP256, |s| s.key_type);
    let key = current_key(store, key_type, now).await?;
    let names = vec![hostname.to_ascii_lowercase()];
    let chain_pem = x509::self_signed(&key.pkcs8, &names, now, PLACEHOLDER_DAYS)?;
    // Only into a store still without a certificate: an upload or an
    // install of another node meanwhile stays above it.
    Ok(store
        .install_placeholder(
            NewCertificate {
                source: CertSource::SelfSigned,
                key_id: key.id,
                chain_pem,
                names,
                not_before: now,
                not_after: now + PLACEHOLDER_DAYS * 86_400,
            },
            now,
        )
        .await?)
}

/// The `Current` key, made when there is none (rule 10).
async fn current_key(
    store: &dyn TlsStore,
    key_type: KeyType,
    now: i64,
) -> Result<TlsKey, ControllerError> {
    let current = |keys: Vec<TlsKey>| keys.into_iter().find(|k| k.state == KeyState::Current);
    if let Some(key) = current(store.tls_keys().await?) {
        return Ok(key);
    }
    let pkcs8 = x509::generate_key(key_type)?;
    match store
        .add_tls_key(key_type, &pkcs8, KeyState::Current, now)
        .await
    {
        Ok(key) => Ok(key),
        // Made by someone else meanwhile: use theirs.
        Err(StoreError::Conflict(_)) => current(store.tls_keys().await?)
            .ok_or(ControllerError::Store(StoreError::NotFound("tls_key"))),
        Err(e) => Err(e.into()),
    }
}

/// What [`Controller::step`] did, and when to call it again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    /// Unix seconds. [`Clock::wake`] may end the wait earlier.
    pub until: i64,
    pub why: Why,
}

impl Step {
    fn at(until: i64, why: Why) -> Self {
        Self { until, why }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The source is not ACME.
    Disabled,
    /// Nothing is due before `until`.
    NotDue,
    /// Backoff, a `rateLimited` wait or a counter.
    Backoff,
    /// Another node holds the lease, or this node lost it.
    Lease,
    /// The authority or the DNS could not be reached.
    Retry,
    /// The store failed.
    Error,
    /// The settings changed under the work: look again at once.
    Stale,
    /// A certificate was installed: look again at once.
    Installed,
}

/// Why a step stopped short.
#[derive(Debug)]
enum Abort {
    Stale,
    LostLease,
    Store,
}

/// How an attempt ended.
#[derive(Debug)]
enum End {
    /// Installed, as that generation, with what it holds.
    Installed(i64, Box<ChainInfo>),
    Failed {
        code: &'static str,
        problem: Option<Problem>,
        names: Vec<String>,
        /// The authority ended the order: drop its URL.
        final_order: bool,
    },
    RateLimited {
        retry_after: Option<i64>,
        problem: Problem,
    },
    /// Out of time (rule 9); the URL is kept.
    Deadline,
    /// Nothing usable came back and no order exists (the authority or the
    /// DNS unreachable, the account refused): backs off like a failure,
    /// keeping the authority's problem if there is one.
    Retry {
        code: &'static str,
        problem: Option<Problem>,
    },
    /// The weekly count for these names is used up.
    Blocked { until: i64 },
}

fn retry(code: &'static str, detail: Option<String>) -> End {
    End::Retry {
        code,
        problem: detail.map(|detail| Problem {
            kind: code.into(),
            detail: Some(detail),
            subproblems: Vec::new(),
        }),
    }
}

fn failed(code: &'static str, problem: Option<Problem>, final_order: bool) -> End {
    End::Failed {
        code,
        problem,
        names: Vec::new(),
        final_order,
    }
}

/// One request to the authority.
#[derive(Clone, Copy)]
enum Req<'a> {
    NewOrder(&'a [String], Option<&'a [u8]>),
    Order(&'a str),
    Authz(&'a str),
    Ready(&'a str),
    Finalize(&'a str, &'a [u8]),
    Certificate(&'a str),
    RenewalInfo(&'a [u8]),
}

impl Req<'_> {
    /// The URL whose polls are spaced (rule 7).
    fn polled(&self) -> Option<&str> {
        match self {
            Req::Order(url) | Req::Authz(url) => Some(url),
            _ => None,
        }
    }
}

enum Ans {
    Order(OrderSnapshot),
    Authz(AuthzSnapshot),
    Unit,
    Pem(String),
    Window(RenewalWindow),
}

async fn send(authority: &dyn Authority, req: Req<'_>) -> Result<Ans, AcmeError> {
    match req {
        Req::NewOrder(names, replaces) => {
            authority.new_order(names, replaces).await.map(Ans::Order)
        }
        Req::Order(url) => authority.order(url).await.map(Ans::Order),
        Req::Authz(url) => authority.authorization(url).await.map(Ans::Authz),
        Req::Ready(url) => authority.challenge_ready(url).await.map(|()| Ans::Unit),
        Req::Finalize(url, csr) => authority.finalize(url, csr).await.map(Ans::Order),
        Req::Certificate(url) => authority.certificate(url).await.map(Ans::Pem),
        Req::RenewalInfo(der) => authority.renewal_info(der).await.map(Ans::Window),
    }
}

/// The answer to a request after transient errors were retried.
enum Asked {
    Answer(Ans),
    /// A problem document that is an answer about this request.
    Problem(Problem),
    End(End),
}

fn problem_is(problem: &Problem, kind: &str) -> bool {
    problem
        .kind
        .strip_prefix("urn:ietf:params:acme:error:")
        .unwrap_or(&problem.kind)
        == kind
}

/// Problems that say nothing about the order (rule 8).
fn transient(problem: &Problem) -> bool {
    problem_is(problem, "badNonce")
        || problem_is(problem, "serverInternal")
        // No type (a 5xx with a JSON body): not an answer about the order.
        || problem.kind.is_empty()
        || problem.kind == "about:blank"
}

/// The identifiers a problem names (its subproblems, RFC 8555 6.7.1).
fn named_identifiers(problem: &Problem) -> Vec<String> {
    let mut names: Vec<String> = problem
        .subproblems
        .iter()
        .filter_map(|(name, _)| name.as_ref().map(|n| n.to_ascii_lowercase()))
        .collect();
    names.sort();
    names.dedup();
    names
}

/// Runs `fut` with a time limit on `clock`; `None` when it ran out.
async fn timed<T>(clock: &dyn Clock, limit: i64, fut: impl Future<Output = T>) -> Option<T> {
    timed_until(clock, clock.now().saturating_add(limit), fut).await
}

/// Runs `fut` until `deadline` on `clock`; `None` when it passed. `fut` is
/// polled once even then: a caller that must not start it checks first.
async fn timed_until<T>(
    clock: &dyn Clock,
    deadline: i64,
    fut: impl Future<Output = T>,
) -> Option<T> {
    let mut fut = pin!(fut);
    loop {
        let mut sleep = clock.sleep_until(deadline);
        let done = poll_fn(|cx| {
            if let Poll::Ready(value) = fut.as_mut().poll(cx) {
                return Poll::Ready(Some(value));
            }
            match sleep.as_mut().poll(cx) {
                Poll::Ready(()) => Poll::Ready(None),
                Poll::Pending => Poll::Pending,
            }
        })
        .await;
        match done {
            Some(value) => return Some(value),
            // A wake() ends the sleep early; only the time counts.
            None if clock.now() >= deadline => return None,
            None => {}
        }
    }
}

/// The cap on backoff near expiry ([`Controller::cut_near_expiry`]) is
/// applied when a step looks: a step that started before the first second
/// of that window, and would sleep past it, looks again then (at once if
/// the window opened while the step ran, a slow write say), so a 12-hour
/// backoff set just before it is cut without waiting for a wake. A step
/// that started inside the window applied the cap itself.
fn urgent_look(run: &Run, started: i64, step: Step) -> Step {
    let first = run
        .cert
        .as_ref()
        .map(|c| c.not_after - limits::URGENT_WITHIN + 1);
    match first {
        Some(first) if first > started && step.until > first => Step::at(first, step.why),
        _ => step,
    }
}

struct Account {
    directory: String,
    credentials: String,
    authority: Arc<dyn Authority>,
}

struct Published {
    kind: ChallengeKind,
    name: String,
    token: String,
}

/// What one step works with.
struct Run {
    settings: TlsSettings,
    epoch: i64,
    state: AcmeState,
    cert: Option<StoredCertificate>,
    key: Option<TlsKey>,
    authority: Option<Arc<dyn Authority>>,
    /// The attempt's deadline (rule 9).
    deadline: i64,
    /// Answers this attempt published and has not withdrawn.
    published: Vec<Published>,
    /// This step installed a certificate (its state may not be written).
    installed: bool,
}

pub struct Controller {
    p: Parts,
    lease_until: i64,
    account: Option<Account>,
    /// The latest backoff this process set, with the epoch and the served
    /// generation it belongs to: holds even if the write of the state
    /// failed, until the settings change or a certificate is installed.
    hold: Option<(i64, Option<i64>, i64)>,
    /// The latest `rateLimited` wait this process saw, by directory.
    hold_rate: BTreeMap<String, i64>,
    /// When each polled URL was last asked, across steps.
    asked: HashMap<String, i64>,
    /// The authority's Retry-After of its latest answer about an order or
    /// an authorization, by URL.
    retry_after: HashMap<String, i64>,
}

impl Controller {
    pub fn new(parts: Parts) -> Self {
        Self {
            p: parts,
            lease_until: i64::MIN,
            account: None,
            hold: None,
            hold_rate: BTreeMap::new(),
            asked: HashMap::new(),
            retry_after: HashMap::new(),
        }
    }

    /// Runs the controller for good: a step, then a sleep until the step's
    /// time or a [`Clock::wake`].
    pub async fn run(mut self) {
        loop {
            let step = self.step().await;
            if step.until > self.p.clock.now() {
                self.p.clock.sleep_until(step.until).await;
            }
        }
    }

    fn now(&self) -> i64 {
        self.p.clock.now()
    }

    fn hostname(&self) -> String {
        self.p.hostname.to_ascii_lowercase()
    }

    /// Looks at the state and does what is due: at most one attempt at an
    /// order. Returns when the next look is due.
    pub async fn step(&mut self) -> Step {
        let now = self.now();
        let run = match self.load().await {
            Ok(Some(run)) => run,
            Ok(None) => return Step::at(now + plan::MAX_IDLE, Why::Disabled),
            Err(_) => return Step::at(now + ERROR_RETRY, Why::Error),
        };
        if let Some(at) = run.settings.renew_requested_at
            && !plan::renewal_requested(&run.settings, run.cert.as_ref())
        {
            // "Renew now" was answered by a certificate installed since.
            let _ = self.p.store.clear_renewal_request(at).await;
        }
        let plan = self.plan(&run, now);
        // Nothing due, and the console already shows that: no write.
        if !plan.work() && run.state.phase == plan::idle_phase(&run.state, now) {
            return Step::at(plan.wake, Why::NotDue);
        }
        match self.acquire().await {
            Ok(true) => {}
            Ok(false) => return Step::at(self.now() + LEASE_RETRY, Why::Lease),
            Err(_) => return Step::at(self.now() + ERROR_RETRY, Why::Error),
        }
        // Read again under the lease: another node may have written.
        let mut run = match self.load().await {
            Ok(Some(run)) => run,
            Ok(None) => return Step::at(self.now() + plan::MAX_IDLE, Why::Disabled),
            Err(_) => return Step::at(self.now() + ERROR_RETRY, Why::Error),
        };
        let result = self.work(&mut run).await;
        self.withdraw_all(&mut run).await;
        let step = match result {
            Ok(step) => step,
            Err(Abort::Stale) => Step::at(self.now(), Why::Stale),
            Err(Abort::LostLease) => Step::at(self.now() + LEASE_RETRY, Why::Lease),
            // The authority may have acted before the store failed (an
            // account made, a certificate issued): back off like any
            // attempt without a certificate, held in memory if the write
            // of the wait fails too.
            // An install went through: no failure, the next step writes it
            // (or takes it in, see plan::adopt).
            Err(Abort::Store) if run.installed => {
                let _ = self.save(&run).await;
                Step::at(self.now() + ERROR_RETRY, Why::Error)
            }
            Err(Abort::Store) => {
                let now = self.now();
                self.failure(&mut run, now, "store.failed", None, Vec::new(), false);
                let _ = self.save(&run).await;
                Step::at(
                    run.state.next_attempt.unwrap_or(now + ERROR_RETRY),
                    Why::Error,
                )
            }
        };
        urgent_look(&run, now, step)
    }

    async fn load(&mut self) -> Result<Option<Run>, StoreError> {
        let store = &self.p.store;
        let Some(settings) = store.tls_settings().await? else {
            return Ok(None);
        };
        if settings.source != CertSource::Acme || settings.directory_url.is_none() {
            return Ok(None);
        }
        let mut state = store
            .acme_state()
            .await?
            .map(|json| plan::parse_state(&json))
            .unwrap_or_default();
        let now = self.p.clock.now();
        plan::normalize(
            &mut state,
            settings.epoch,
            settings.directory_url.as_deref(),
            now,
        );
        // The waits this process holds in memory (their write may have
        // failed) go into every state it writes from here (rule 7).
        self.hold_rate.retain(|_, until| *until > now);
        for (directory, until) in &self.hold_rate {
            let until = (*until).min(now + limits::RATE_LIMITED_MAX);
            if Some(directory) == settings.directory_url.as_ref() {
                state.rate_limited_until =
                    Some(state.rate_limited_until.map_or(until, |t| t.max(until)));
                state.rate_limited_directory = Some(directory.clone());
                state.next_attempt = Some(state.next_attempt.map_or(until, |t| t.max(until)));
            } else {
                let kept = state
                    .rate_limited_elsewhere
                    .entry(directory.clone())
                    .or_insert(until);
                *kept = (*kept).max(until);
            }
        }
        let cert = store.current_certificate().await?;
        if let Some((epoch, generation, until)) = self.hold
            && epoch == settings.epoch
            && generation == cert.as_ref().map(|c| c.generation)
            && until > now
        {
            state.next_attempt = Some(state.next_attempt.map_or(until, |t| t.max(until)));
        }
        if let Some(cert) = &cert {
            plan::adopt(
                &mut state,
                cert,
                &self.p.hostname.to_ascii_lowercase(),
                self.p.clock.now(),
            );
        }
        let key = store
            .tls_keys()
            .await?
            .into_iter()
            .find(|k| k.state == KeyState::Current);
        Ok(Some(Run {
            epoch: settings.epoch,
            settings,
            state,
            cert,
            key,
            authority: None,
            deadline: i64::MAX,
            published: Vec::new(),
            installed: false,
        }))
    }

    fn plan(&self, run: &Run, now: i64) -> Plan {
        plan::plan(
            &self.hostname(),
            &run.settings,
            &run.state,
            run.cert.as_ref(),
            run.key.as_ref().map(|k| k.id),
            now,
        )
    }

    // -- The lease and the guarded writes (rules 3 and 4) ------------------

    async fn acquire(&mut self) -> Result<bool, StoreError> {
        let now = self.now();
        let until = now + LEASE_TTL;
        let held = self
            .p
            .leases
            .claim(rp_store::tls::ACME_LEASE, &self.p.node, now, until)
            .await?;
        if held {
            self.lease_until = until;
        }
        Ok(held)
    }

    /// Renews the lease when it runs low. A lease that ran out is lost:
    /// someone else may have held it since.
    async fn keep_lease(&mut self) -> Result<(), Abort> {
        let now = self.now();
        if now >= self.lease_until {
            return Err(Abort::LostLease);
        }
        if self.lease_until - now < LEASE_RENEW {
            // A refused renewal shows in the guarded write that follows.
            self.acquire().await.map_err(|_| Abort::Store)?;
        }
        Ok(())
    }

    fn guard(&self, epoch: i64) -> LeaseGuard {
        LeaseGuard {
            epoch,
            owner: self.p.node.clone(),
            now: self.now(),
        }
    }

    /// Why a guarded write was refused.
    async fn refused(&self, run: &Run) -> Abort {
        match self.p.store.tls_settings().await {
            Ok(Some(settings)) if settings.epoch == run.epoch => Abort::LostLease,
            Ok(_) => Abort::Stale,
            Err(_) => Abort::Store,
        }
    }

    async fn save(&self, run: &Run) -> Result<(), Abort> {
        let json = serde_json::to_string(&run.state).map_err(|_| Abort::Store)?;
        match self
            .p
            .store
            .save_acme_state(&self.guard(run.epoch), &json)
            .await
        {
            Ok(true) => Ok(()),
            Ok(false) => Err(self.refused(run).await),
            Err(_) => Err(Abort::Store),
        }
    }

    /// Before every request: the lease renewed if needed, then a guarded
    /// write of the state, which proves the epoch and the lease in one
    /// transaction and persists the counters first (rule 7). Nothing is
    /// awaited between this and the request.
    async fn before_request(&mut self, run: &Run) -> Result<(), Abort> {
        let started = self.now();
        self.keep_lease().await?;
        self.save(run).await?;
        // A write that took long proves nothing for the request: the
        // counters were stamped for a send within WRITE_LIMIT. Within it,
        // the lease (renewed with LEASE_RENEW left) outlives the request.
        let now = self.now();
        if now - started > WRITE_LIMIT {
            return Err(Abort::Store);
        }
        Ok(())
    }

    /// One timed request (rule 9), sent under [`Self::before_request`].
    async fn call(&mut self, run: &mut Run, req: Req<'_>) -> Result<Result<Ans, AcmeError>, Abort> {
        self.before_request(run).await?;
        let authority = run.authority.clone().ok_or(Abort::Store)?;
        if let Some(url) = req.polled() {
            if self.asked.len() > 1_000 {
                self.asked.clear();
            }
            self.asked.insert(url.to_string(), self.now());
        }
        let answer = timed(&*self.p.clock, REQUEST_TIMEOUT, send(&*authority, req))
            .await
            .unwrap_or(Err(AcmeError::Timeout));
        // The latest answer about an order or an authorization says when
        // to ask about it again.
        let told = match &answer {
            Ok(Ans::Order(o)) => Some((o.url.clone(), o.retry_after)),
            Ok(Ans::Authz(a)) => Some((a.url.clone(), a.retry_after)),
            _ => None,
        };
        if let Some((url, retry_after)) = told {
            if self.retry_after.len() > 1_000 {
                self.retry_after.clear();
            }
            match retry_after {
                Some(at) => self.retry_after.insert(url, at),
                None => self.retry_after.remove(&url),
            };
        }
        Ok(answer)
    }

    /// A request for the order, with transient errors retried until the
    /// deadline (rule 8).
    async fn ask(&mut self, run: &mut Run, req: Req<'_>) -> Result<Asked, Abort> {
        let mut retries = 0u32;
        loop {
            // Polls of one URL are spaced, also across steps (rule 7).
            if let Some(url) = req.polled() {
                let spaced = self.asked.get(url).map(|last| last + POLL_INTERVAL);
                let told = self.retry_after.get(url).copied();
                if let Some(at) = spaced.max(told)
                    && self.now() < at
                {
                    self.nap(run, at).await;
                }
            }
            // After every wait, so a process that was paused sends nothing
            // past the deadline, and with room for the guarded write
            // before the request (rule 9).
            if self.now() + WRITE_LIMIT >= run.deadline {
                return Ok(Asked::End(End::Deadline));
            }
            match self.call(run, req).await? {
                Ok(answer) => return Ok(Asked::Answer(answer)),
                Err(AcmeError::Problem {
                    problem,
                    retry_after,
                }) if problem_is(&problem, "rateLimited") => {
                    return Ok(Asked::End(End::RateLimited {
                        retry_after,
                        problem,
                    }));
                }
                Err(AcmeError::Problem { problem, .. }) if !transient(&problem) => {
                    return Ok(Asked::Problem(problem));
                }
                Err(AcmeError::Unsupported(detail)) => {
                    return Ok(Asked::End(retry("acme.unsupported", Some(detail))));
                }
                Err(error) => {
                    retries += 1;
                    let now = self.now();
                    let mut at = now + (RETRY_MIN << retries.min(8));
                    if let AcmeError::Problem {
                        retry_after: Some(t),
                        ..
                    } = error
                    {
                        at = at.max(t);
                    }
                    self.nap(run, at).await;
                }
            }
        }
    }

    /// Sleeps inside an attempt, never past its deadline. A wake does not
    /// shorten it: the spacing of requests holds (rule 7), and a change of
    /// the settings shows at the next guarded write.
    async fn nap(&self, run: &Run, at: i64) {
        let at = at.min(run.deadline);
        while self.now() < at {
            self.p.clock.sleep_until(at).await;
        }
    }

    // -- Challenges (rules 5 and 6) ---------------------------------------

    /// Store first, then this node's memory (rule 6).
    async fn publish(&mut self, run: &mut Run, name: &str, token: &str) -> Result<(), Abort> {
        if run.published.iter().any(|p| p.token == token) {
            return Ok(());
        }
        let authority = run.authority.clone().ok_or(Abort::Store)?;
        let kind = run.settings.challenge;
        let key_authorization = authority.key_authorization(token);
        // Listed before the write, so a write that committed but failed
        // is withdrawn too.
        run.published.push(Published {
            kind,
            name: name.to_string(),
            token: token.to_string(),
        });
        let challenge = StoredChallenge {
            name: name.to_string(),
            kind,
            token: token.to_string(),
            key_authorization: key_authorization.clone(),
            epoch: run.epoch,
            expires_at: run.deadline,
        };
        match self
            .p
            .store
            .put_challenge(&self.guard(run.epoch), challenge)
            .await
        {
            Ok(true) => {}
            Ok(false) => return Err(self.refused(run).await),
            Err(_) => return Err(Abort::Store),
        }
        self.p
            .responder
            .publish(kind, name, token, &key_authorization);
        Ok(())
    }

    /// Withdraws one answer: memory first, then the store. Also removes
    /// an answer an earlier process published (a resumed order).
    async fn withdraw(&self, run: &mut Run, kind: ChallengeKind, name: &str, token: &str) {
        run.published.retain(|p| p.token != token);
        self.p.responder.withdraw(kind, name, token);
        self.unstore(run, &[(kind, name.to_string(), token.to_string())])
            .await;
    }

    /// Removes stored answers, only while the lease is this node's, checked
    /// in each delete's transaction (`withdraw_challenge`) with a guard of
    /// the moment it is sent: a node that lost the lease leaves them to
    /// their expiry or to the next holder, which may have published the
    /// same token again for the same order. No delete is sent or awaited
    /// past this node's lease (the store would refuse it) or the
    /// attempt's deadline (the rows expire then): a delete that waits on
    /// the lease row must not hold the controller. A failure leaves a row
    /// to its expiry, the attempt's deadline.
    async fn unstore(&self, run: &Run, answers: &[(ChallengeKind, String, String)]) {
        let end = self.lease_until.min(run.deadline);
        for (kind, name, token) in answers {
            // One reading of the clock: the guard's time, and the check.
            let guard = self.guard(run.epoch);
            if guard.now >= end {
                return;
            }
            let delete = self.p.store.withdraw_challenge(&guard, name, *kind, token);
            let _ = timed_until(&*self.p.clock, end, delete).await;
        }
    }

    /// The answers for a final authorization.
    async fn withdraw_authz(&self, run: &mut Run, authz: &AuthzSnapshot) {
        let kind = run.settings.challenge;
        for challenge in authz.challenges.iter().filter(|c| c.kind == Some(kind)) {
            self.withdraw(run, kind, &authz.name, &challenge.token)
                .await;
        }
    }

    async fn withdraw_all(&self, run: &mut Run) {
        let published = std::mem::take(&mut run.published);
        for p in &published {
            self.p.responder.withdraw(p.kind, &p.name, &p.token);
        }
        let answers: Vec<_> = published
            .into_iter()
            .map(|p| (p.kind, p.name, p.token))
            .collect();
        self.unstore(run, &answers).await;
    }

    // -- The work of a step ------------------------------------------------

    async fn work(&mut self, run: &mut Run) -> Result<Step, Abort> {
        let now = self.now();
        let key = current_key(&*self.p.store, run.settings.key_type, now)
            .await
            .map_err(|_| Abort::Store)?;
        run.key = Some(key);

        let mut plan = self.plan(run, now);
        if plan.ari_due {
            if let Some(end) = self.check_ari(run).await? {
                return self.finish(run, end).await;
            }
            plan = self.plan(run, self.now());
        }
        if !(plan.reasons.any() || plan.names_changed) {
            run.state.phase = plan::idle_phase(&run.state, self.now());
            self.save(run).await?;
            return Ok(Step::at(plan.wake, Why::NotDue));
        }
        if plan.reasons.requested && run.state.renew_request_seen != run.settings.renew_requested_at
        {
            // "Renew now" is the administrator asking for the names left
            // out again (docs/acme.md 4), whatever the reason (the DNS may
            // just have been fixed): once per press, or a name that keeps
            // failing would block every renewal.
            run.state.renew_request_seen = run.settings.renew_requested_at;
            run.state.left_out.clear();
            plan = self.plan(run, self.now());
        }

        let names = match self.preflight(run, &plan.desired).await {
            Ok(names) => names,
            Err(end) => return self.finish(run, end).await,
        };
        let names_differ = run
            .cert
            .as_ref()
            .filter(|c| c.source == CertSource::Acme)
            .is_none_or(|c| !plan::same_names(&names, &c.names));
        if !plan.reasons.any() && !names_differ {
            // The names that changed were left out by the preflight.
            let now = self.now();
            run.state.phase = plan::idle_phase(&run.state, now);
            self.save(run).await?;
            let plan = self.plan(run, now);
            return Ok(Step::at(plan.wake, Why::NotDue));
        }

        let now = self.now();
        self.cut_near_expiry(run, now);
        let allowed = self.allowed_at(run, &names, now);
        if allowed > now {
            // Written, so a wait held only in memory (a write that failed)
            // survives a restart, and the console sees it.
            let counters = limits::next_order_allowed(&run.state.attempts, now)
                .max(limits::next_issue_allowed(&run.state.issued, &names, now));
            let waits = run
                .state
                .next_attempt
                .into_iter()
                .chain(run.state.rate_limited_until)
                .max()
                .unwrap_or(now);
            if counters > waits {
                // The console says why nothing happens.
                run.state.last_error = Some(LastError {
                    at: now,
                    code: "acme.limit".into(),
                    problem: None,
                    names: names.clone(),
                });
            }
            run.state.next_attempt = Some(allowed);
            run.state.phase = Phase::Backoff;
            self.save(run).await?;
            return Ok(Step::at(allowed, Why::Backoff));
        }
        let end = self.attempt(run, names).await?;
        self.finish(run, end).await
    }

    /// The earliest time an attempt may start (rule 7).
    /// The holds of this process are in the state already (see
    /// [`Self::load`]).
    fn allowed_at(&self, run: &Run, names: &[String], now: i64) -> i64 {
        let state = &run.state;
        let mut at = now;
        if let Some(t) = state.next_attempt {
            at = at.max(t);
        }
        if let Some(t) = state.rate_limited_until {
            at = at.max(t);
        }
        at = at.max(limits::next_order_allowed(&state.attempts, now));
        // An order already finalized (its issuance counted) for these
        // names costs no new issuance: resuming it waits for nothing more.
        let finalized = state.order_finalized && plan::same_names(&state.order_names, names);
        if !finalized {
            at = at.max(limits::next_issue_allowed(&state.issued, names, now));
        }
        at
    }

    /// The ARI window of the served certificate (docs/acme.md 5.2). A
    /// failure changes nothing but the time of the next lookup (rule 8).
    /// `Some` when opening the account ended the step: it backs off like
    /// an attempt (rule 7).
    async fn check_ari(&mut self, run: &mut Run) -> Result<Option<End>, Abort> {
        let now = self.now();
        let Some(cert) = run.cert.clone().filter(|c| c.source == CertSource::Acme) else {
            run.state.ari_check_at = None;
            return Ok(None);
        };
        // A rateLimited wait holds for opening the account too.
        if let Some(until) = run.state.rate_limited_until.filter(|t| *t > now)
            && self
                .account
                .as_ref()
                .is_none_or(|a| Some(&a.directory) != run.settings.directory_url.as_ref())
        {
            run.state.ari_check_at = Some(until);
            self.save(run).await?;
            return Ok(None);
        }
        let authority = match self.authority(run).await? {
            Ok(authority) => authority,
            Err(end) => {
                run.state.ari_check_at = Some(now + plan::ARI_RETRY);
                return Ok(Some(end));
            }
        };
        let der = x509::parse_chain(&cert.chain_pem)
            .ok()
            .and_then(|info| info.chain.into_iter().next());
        let (true, Some(der)) = (authority.directory().ari, der) else {
            run.state.ari_check_at = None;
            self.save(run).await?;
            return Ok(None);
        };
        run.authority = Some(authority);
        // Written with the request (before_request): a lookup whose answer
        // is lost is not repeated at once.
        run.state.ari_check_at = Some(now + plan::ARI_RETRY);
        let answer = self.call(run, Req::RenewalInfo(&der)).await?;
        let now = self.now();
        match answer {
            Ok(Ans::Window(window)) => {
                let floor = plan::renewal_floor(cert.not_before, cert.not_after, &self.hostname());
                let pick = plan::ari_pick(&window, &self.hostname(), now);
                run.state.renew_at = Some(pick.min(floor));
                run.state.renew_for_generation = Some(cert.generation);
                run.state.ari_check_at = Some(plan::ari_next_check(&window, now));
            }
            _ => run.state.ari_check_at = Some(now + plan::ARI_RETRY),
        }
        self.save(run).await?;
        Ok(None)
    }

    /// The account at the settings' directory, opened (and created) once.
    async fn authority(&mut self, run: &mut Run) -> Result<Result<Arc<dyn Authority>, End>, Abort> {
        let directory = run.settings.directory_url.clone().unwrap_or_default();
        let mut stored = self
            .p
            .store
            .acme_account(&directory)
            .await
            .map_err(|_| Abort::Store)?;
        if let Some(account) = &self.account
            && account.directory == directory
        {
            match &stored {
                Some(credentials) if *credentials == account.credentials => {
                    return Ok(Ok(account.authority.clone()));
                }
                // An account this process made whose credentials the store
                // did not keep (the write failed): store them again rather
                // than make another account (the authority acted, rule 7).
                None => {
                    let (credentials, authority) =
                        (account.credentials.clone(), account.authority.clone());
                    let kept = self
                        .p
                        .store
                        .put_acme_account(&directory, &credentials, self.now())
                        .await
                        .map_err(|_| Abort::Store)?;
                    if kept == credentials {
                        return Ok(Ok(authority));
                    }
                    stored = Some(kept);
                }
                // Another node's account was stored first: use that one.
                Some(_) => {}
            }
        }
        // Twice at most: a node that created an account at the same time
        // as another uses the one the store kept.
        for _ in 0..2 {
            let request = AccountRequest {
                directory_url: directory.clone(),
                contact: run.settings.contact.clone(),
                eab: run.settings.eab.clone(),
                credentials: stored.clone(),
            };
            self.before_request(run).await?;
            let opened = match timed(
                &*self.p.clock,
                REQUEST_TIMEOUT,
                self.p.authorities.open(&request),
            )
            .await
            {
                Some(Ok(opened)) => opened,
                Some(Err(AcmeError::Problem {
                    problem,
                    retry_after,
                })) if problem_is(&problem, "rateLimited") => {
                    return Ok(Err(End::RateLimited {
                        retry_after,
                        problem,
                    }));
                }
                Some(Err(AcmeError::Problem { problem, .. })) if !transient(&problem) => {
                    return Ok(Err(End::Retry {
                        code: "acme.account",
                        problem: Some(problem),
                    }));
                }
                _ => {
                    return Ok(Err(retry("acme.unreachable", None)));
                }
            };
            let credentials = match (opened.new_credentials, stored.clone()) {
                (Some(new), _) => {
                    // Kept in memory first: if the write fails, the next
                    // step stores these again instead of making another
                    // account.
                    self.account = Some(Account {
                        directory: directory.clone(),
                        credentials: new.clone(),
                        authority: opened.authority.clone(),
                    });
                    let kept = self
                        .p
                        .store
                        .put_acme_account(&directory, &new, self.now())
                        .await
                        .map_err(|_| Abort::Store)?;
                    if kept != new {
                        stored = Some(kept);
                        continue;
                    }
                    new
                }
                (None, Some(stored)) => stored,
                (None, None) => String::new(),
            };
            self.account = Some(Account {
                directory: directory.clone(),
                credentials,
                authority: opened.authority.clone(),
            });
            return Ok(Ok(opened.authority));
        }
        Ok(Err(retry("acme.account", None)))
    }

    /// The names to order: the hostname, and the optional names whose DNS
    /// points here (docs/acme.md 4).
    async fn preflight(&mut self, run: &mut Run, desired: &[String]) -> Result<Vec<String>, End> {
        let hostname = self.hostname();
        let host = timed(
            &*self.p.clock,
            REQUEST_TIMEOUT,
            self.p.resolver.addresses(&hostname),
        )
        .await;
        let host_addresses = match host {
            Some(Ok(addresses)) if !addresses.is_empty() => addresses,
            Some(Ok(_)) | Some(Err(ResolveError::NotFound)) => {
                return Err(End::Failed {
                    code: "dns.hostname",
                    problem: None,
                    names: vec![hostname],
                    final_order: false,
                });
            }
            Some(Err(ResolveError::Failed(detail))) => {
                return Err(retry("dns.hostname", Some(detail)));
            }
            None => {
                return Err(retry("dns.hostname", Some("timed out".into())));
            }
        };
        let mut lookups = Vec::new();
        for name in desired.iter().filter(|n| **n != hostname) {
            let lookup = match timed(
                &*self.p.clock,
                REQUEST_TIMEOUT,
                self.p.resolver.addresses(name),
            )
            .await
            {
                Some(Ok(addresses)) => Lookup::Addresses(addresses),
                Some(Err(ResolveError::NotFound)) => Lookup::NotFound,
                Some(Err(ResolveError::Failed(detail))) => Lookup::Failed(detail),
                None => Lookup::Failed("timed out".into()),
            };
            lookups.push((name.clone(), lookup));
        }
        let on_certificate = run
            .cert
            .as_ref()
            .filter(|c| c.source == CertSource::Acme)
            .map(|c| c.names.clone())
            .unwrap_or_default();
        let (keep, omitted) = preflight::classify(&host_addresses, &lookups, &on_certificate);
        let now = self.now();
        for omitted in omitted {
            let left_for = if omitted.reason == plan::DNS_FAILED {
                DNS_FAILED_FOR
            } else {
                plan::LEFT_OUT_FOR
            };
            run.state.left_out.insert(
                omitted.name,
                LeftOut {
                    reason: omitted.reason.to_string(),
                    detail: omitted.detail,
                    since: now,
                    until: Some(now + left_for),
                },
            );
        }
        let mut names = vec![hostname];
        names.extend(keep);
        Ok(names)
    }

    /// One attempt at an order: resume the stored one or create one, then
    /// authorize, finalize, download and install.
    async fn attempt(&mut self, run: &mut Run, names: Vec<String>) -> Result<End, Abort> {
        let authority = match self.authority(run).await? {
            Ok(authority) => authority,
            Err(end) => return Ok(end),
        };
        run.authority = Some(authority);
        run.deadline = self.now() + ORDER_DEADLINE;

        let mut resumed = None;
        if let Some(url) = run.state.order_url.clone()
            && plan::same_names(&run.state.order_names, &names)
        {
            run.state.phase = Phase::Ordering;
            match self.ask(run, Req::Order(&url)).await? {
                Asked::Answer(Ans::Order(snap)) => resumed = Some(snap),
                // The authority no longer has it.
                Asked::Problem(_) => plan::clear_order(&mut run.state),
                Asked::End(end) => return Ok(end),
                Asked::Answer(_) => return Ok(failed("acme.answer", None, false)),
            }
        }
        let mut snap = match resumed {
            Some(snap) => snap,
            None => match self.new_order(run, &names).await? {
                Ok(snap) => snap,
                Err(end) => return Ok(end),
            },
        };

        let mut failed_names: Vec<String> = Vec::new();
        loop {
            if self.now() >= run.deadline {
                return Ok(End::Deadline);
            }
            snap = match snap.status {
                OrderStatus::Pending => {
                    run.state.phase = Phase::Authorizing;
                    if let Some(end) = self.authorize(run, &snap, &mut failed_names).await? {
                        return Ok(end);
                    }
                    match self.poll_order(run, &snap).await? {
                        Ok(snap) => snap,
                        Err(end) => return Ok(end),
                    }
                }
                OrderStatus::Ready => match self.finalize(run, &snap).await? {
                    Ok(snap) => snap,
                    Err(end) => return Ok(end),
                },
                OrderStatus::Processing => match self.poll_order(run, &snap).await? {
                    Ok(snap) => snap,
                    Err(end) => return Ok(end),
                },
                OrderStatus::Valid => return self.download(run, &snap).await,
                OrderStatus::Invalid => {
                    return Ok(End::Failed {
                        code: "acme.order_invalid",
                        problem: snap.error.clone(),
                        names: failed_names,
                        final_order: true,
                    });
                }
            };
        }
    }

    async fn new_order(
        &mut self,
        run: &mut Run,
        names: &[String],
    ) -> Result<Result<OrderSnapshot, End>, Abort> {
        let directory = run.settings.directory_url.clone();
        let ari = run.authority.as_ref().is_some_and(|a| a.directory().ari);
        // `replaces` names the served certificate once: an authority
        // refuses it while another order (even an abandoned one) replaces
        // that certificate (RFC 9773, section 5).
        let replaced = run
            .cert
            .as_ref()
            .filter(|c| {
                ari && c.source == CertSource::Acme
                    && run.state.cert_generation == Some(c.generation)
                    && run.state.cert_directory == directory
                    && run.state.replaces_sent_for != Some(c.generation)
            })
            .and_then(|c| {
                let der = x509::parse_chain(&c.chain_pem)
                    .ok()?
                    .chain
                    .into_iter()
                    .next()?;
                Some((c.generation, der))
            });
        let mut replaces = replaced.as_ref().map(|(_, der)| der.clone());
        loop {
            let now = self.now();
            if limits::next_order_allowed(&run.state.attempts, now) > now {
                return Ok(Err(End::Blocked {
                    until: limits::next_order_allowed(&run.state.attempts, now),
                }));
            }
            // Counted before it is sent (rule 7): the write in
            // before_request persists it, with the generation `replaces`
            // was sent for.
            run.state.attempts.push(now + WRITE_LIMIT);
            run.state.phase = Phase::Ordering;
            if replaces.is_some() {
                run.state.replaces_sent_for = replaced.as_ref().map(|(g, _)| *g);
            }
            match self
                .call(run, Req::NewOrder(names, replaces.as_deref()))
                .await?
            {
                Ok(Ans::Order(snap)) => {
                    run.state.order_url = Some(snap.url.clone());
                    run.state.order_epoch = Some(run.epoch);
                    run.state.order_names = names.to_vec();
                    run.state.order_finalized = false;
                    run.state.order_key_id = None;
                    self.save(run).await?;
                    return Ok(Ok(snap));
                }
                Ok(_) => return Ok(Err(failed("acme.answer", None, false))),
                Err(AcmeError::Problem { problem, .. })
                    if problem_is(&problem, "alreadyReplaced") && replaces.is_some() =>
                {
                    // Another order took `replaces` for this certificate:
                    // order without it.
                    replaces = None;
                }
                Err(AcmeError::Problem {
                    problem,
                    retry_after,
                }) if problem_is(&problem, "rateLimited") => {
                    return Ok(Err(End::RateLimited {
                        retry_after,
                        problem,
                    }));
                }
                Err(AcmeError::Problem { problem, .. }) if !transient(&problem) => {
                    return Ok(Err(self.refuse_names(
                        run,
                        "acme.order",
                        problem,
                        names,
                        false,
                    )));
                }
                Err(error) => {
                    return Ok(Err(retry("acme.unreachable", Some(error.to_string()))));
                }
            }
        }
    }

    async fn poll_order(
        &mut self,
        run: &mut Run,
        snap: &OrderSnapshot,
    ) -> Result<Result<OrderSnapshot, End>, Abort> {
        // Spaced in ask, by the authority's Retry-After when it gave one.
        match self.ask(run, Req::Order(&snap.url)).await? {
            Asked::Answer(Ans::Order(next)) => Ok(Ok(next)),
            Asked::Answer(_) => Ok(Err(failed("acme.answer", None, false))),
            Asked::Problem(problem) => Ok(Err(failed("acme.order", Some(problem), false))),
            Asked::End(end) => Ok(Err(end)),
        }
    }

    /// Publishes the answers of the pending authorizations, tells the
    /// authority, and polls until each is final. `None` when all are
    /// valid.
    async fn authorize(
        &mut self,
        run: &mut Run,
        order: &OrderSnapshot,
        failed_names: &mut Vec<String>,
    ) -> Result<Option<End>, Abort> {
        let kind = run.settings.challenge;
        let mut waiting: Vec<String> = Vec::new();
        for url in &order.authorizations {
            let authz = match self.ask(run, Req::Authz(url)).await? {
                Asked::Answer(Ans::Authz(authz)) => authz,
                Asked::Answer(_) => return Ok(Some(failed("acme.answer", None, false))),
                Asked::Problem(problem) => {
                    return Ok(Some(failed("acme.authorization", Some(problem), false)));
                }
                Asked::End(end) => return Ok(Some(end)),
            };
            match authz.status {
                // Seen valid by this attempt already, and withdrawn then.
                AuthzStatus::Valid => {}
                AuthzStatus::Pending => {
                    let Some(challenge) = authz
                        .challenges
                        .iter()
                        .find(|c| c.kind == Some(kind))
                        .cloned()
                    else {
                        return Ok(Some(failed("acme.challenge_kind", None, false)));
                    };
                    if matches!(
                        challenge.status,
                        ChallengeStatus::Pending | ChallengeStatus::Processing
                    ) {
                        self.publish(run, &authz.name, &challenge.token).await?;
                    }
                    if challenge.status == ChallengeStatus::Pending {
                        match self.ask(run, Req::Ready(&challenge.url)).await? {
                            Asked::Answer(_) => {}
                            Asked::Problem(problem) => {
                                return Ok(Some(failed("acme.challenge", Some(problem), false)));
                            }
                            Asked::End(end) => return Ok(Some(end)),
                        }
                    }
                    waiting.push(url.clone());
                }
                AuthzStatus::Invalid => {
                    self.withdraw_authz(run, &authz).await;
                    return Ok(Some(self.invalid_name(run, &authz, failed_names)));
                }
                _ => {
                    self.withdraw_authz(run, &authz).await;
                    return Ok(Some(failed("acme.authorization", None, true)));
                }
            }
        }
        while let Some(url) = waiting.first().cloned() {
            let authz = match self.ask(run, Req::Authz(&url)).await? {
                Asked::Answer(Ans::Authz(authz)) => authz,
                Asked::Answer(_) => return Ok(Some(failed("acme.answer", None, false))),
                Asked::Problem(problem) => {
                    return Ok(Some(failed("acme.authorization", Some(problem), false)));
                }
                Asked::End(end) => return Ok(Some(end)),
            };
            match authz.status {
                AuthzStatus::Pending => {}
                AuthzStatus::Valid => {
                    self.withdraw_authz(run, &authz).await;
                    waiting.remove(0);
                }
                AuthzStatus::Invalid => {
                    self.withdraw_authz(run, &authz).await;
                    return Ok(Some(self.invalid_name(run, &authz, failed_names)));
                }
                _ => {
                    self.withdraw_authz(run, &authz).await;
                    return Ok(Some(failed("acme.authorization", None, true)));
                }
            }
        }
        Ok(None)
    }

    /// A problem about the order. The optional names its subproblems name
    /// (`rejectedIdentifier`, `caa`, ...) stay out for a day, like names
    /// that failed validation, so the hostname alone can still be issued;
    /// the hostname named, or no name, is a failure of the order as a
    /// whole.
    fn refuse_names(
        &self,
        run: &mut Run,
        code: &'static str,
        problem: Problem,
        ordered: &[String],
        final_order: bool,
    ) -> End {
        let hostname = self.hostname();
        let now = self.now();
        let names: Vec<String> = named_identifiers(&problem)
            .into_iter()
            .filter(|n| ordered.iter().any(|o| o.eq_ignore_ascii_case(n)))
            .collect();
        for name in names.iter().filter(|n| **n != hostname) {
            run.state.left_out.insert(
                name.clone(),
                LeftOut {
                    reason: plan::IDENTIFIER_REFUSED.to_string(),
                    detail: problem.detail.clone(),
                    since: now,
                    until: Some(now + plan::LEFT_OUT_FOR),
                },
            );
        }
        End::Failed {
            code,
            problem: Some(problem),
            names,
            final_order,
        }
    }

    /// The authority said a name's authorization is invalid: the order
    /// failed, and an optional name stays out for a day (docs/acme.md 4).
    fn invalid_name(
        &self,
        run: &mut Run,
        authz: &AuthzSnapshot,
        failed_names: &mut Vec<String>,
    ) -> End {
        let problem = authz.challenges.iter().find_map(|c| c.error.clone());
        let name = authz.name.to_ascii_lowercase();
        if name != self.hostname() {
            let now = self.now();
            run.state.left_out.insert(
                name.clone(),
                LeftOut {
                    reason: plan::VALIDATION_FAILED.to_string(),
                    detail: problem.as_ref().and_then(|p| p.detail.clone()),
                    since: now,
                    until: Some(now + plan::LEFT_OUT_FOR),
                },
            );
        }
        failed_names.push(name);
        End::Failed {
            code: "acme.validation",
            problem,
            names: failed_names.clone(),
            final_order: true,
        }
    }

    async fn finalize(
        &mut self,
        run: &mut Run,
        snap: &OrderSnapshot,
    ) -> Result<Result<OrderSnapshot, End>, Abort> {
        let now = self.now();
        let Some(key) = run.key.clone() else {
            return Err(Abort::Store);
        };
        let hostname = self.hostname();
        let mut names: Vec<String> = snap.names.iter().map(|n| n.to_ascii_lowercase()).collect();
        names.sort_by_key(|n| *n != hostname);
        let csr = match x509::csr(&key.pkcs8, &names) {
            Ok(csr) => csr,
            Err(_) => return Ok(Err(failed("acme.csr", None, false))),
        };
        // Counted before it is sent (rule 7). A count written for an
        // earlier send of this order (which may not have gone out: the
        // write commits, its answer fails) moves to this send, so the week
        // never ends early.
        let now = now + WRITE_LIMIT;
        let set = limits::name_set(&snap.names);
        let earlier = run
            .state
            .issued
            .iter_mut()
            .rev()
            .find(|(_, names)| *names == set)
            .filter(|_| run.state.order_finalized);
        match earlier {
            Some(entry) => entry.0 = now,
            None => run.state.issued.push((now, set)),
        }
        run.state.order_finalized = true;
        run.state.order_key_id = Some(key.id);
        run.state.phase = Phase::Finalizing;
        match self.ask(run, Req::Finalize(&snap.url, &csr)).await? {
            Asked::Answer(Ans::Order(next)) => Ok(Ok(next)),
            Asked::Answer(_) => Ok(Err(failed("acme.answer", None, false))),
            // Finalized already (an answer that was lost): look again.
            Asked::Problem(problem) if problem_is(&problem, "orderNotReady") => {
                self.poll_order(run, snap).await
            }
            Asked::Problem(problem) => {
                let names = snap.names.clone();
                Ok(Err(self.refuse_names(
                    run,
                    "acme.finalize",
                    problem,
                    &names,
                    false,
                )))
            }
            Asked::End(end) => Ok(Err(end)),
        }
    }

    /// Downloads the chain, checks it (rule 1) and installs it.
    async fn download(&mut self, run: &mut Run, snap: &OrderSnapshot) -> Result<End, Abort> {
        run.state.phase = Phase::Downloading;
        // Written before the install (with the request below), so a later
        // step knows where a certificate came from even if the write after
        // the install is lost.
        run.state.install_directory = run.settings.directory_url.clone();
        let pem = match self.ask(run, Req::Certificate(&snap.url)).await? {
            Asked::Answer(Ans::Pem(pem)) => pem,
            Asked::Answer(_) => return Ok(failed("acme.answer", None, false)),
            Asked::Problem(problem) => return Ok(failed("acme.download", Some(problem), false)),
            Asked::End(end) => return Ok(end),
        };
        let Some(key) = run.key.clone() else {
            return Err(Abort::Store);
        };
        let bad = |detail: &str| End::Failed {
            code: "acme.bad_certificate",
            problem: Some(Problem {
                kind: "rustpost:bad-certificate".into(),
                detail: Some(detail.to_string()),
                subproblems: Vec::new(),
            }),
            names: Vec::new(),
            final_order: true,
        };
        let Ok(info) = x509::parse_chain(&pem) else {
            return Ok(bad("the chain does not parse"));
        };
        let now = self.now();
        if !info.names.contains(&self.hostname()) {
            return Ok(bad("the certificate does not name the hostname"));
        }
        if !x509::key_matches(&info, &key.pkcs8) {
            return Ok(bad("the certificate is not for the stored key"));
        }
        if !(info.not_before <= now && now < info.not_after) {
            return Ok(bad("the certificate is not valid now"));
        }
        run.state.phase = Phase::Installing;
        let Some(epoch) = run.state.order_epoch else {
            return Err(Abort::Stale);
        };
        let certificate = NewCertificate {
            source: CertSource::Acme,
            key_id: key.id,
            chain_pem: pem,
            names: info.names.clone(),
            not_before: info.not_before,
            not_after: info.not_after,
        };
        match self
            .p
            .store
            .install_acme_certificate(&self.guard(epoch), certificate)
            .await
        {
            Ok(Some(generation)) => {
                run.installed = true;
                self.p.installed.installed(generation);
                Ok(End::Installed(generation, Box::new(info)))
            }
            Ok(None) => Err(self.refused(run).await),
            // It may have committed: the next attempt resumes the order
            // and finds the chain served.
            Err(_) => Err(Abort::Store),
        }
    }

    /// Records how an attempt ended and says when to look again.
    /// The answers are withdrawn by the caller, [`Self::step`], whatever
    /// way the attempt ended.
    async fn finish(&mut self, run: &mut Run, end: End) -> Result<Step, Abort> {
        let now = self.now();
        let hostname = self.hostname();
        let state = &mut run.state;
        let step = match end {
            End::Installed(generation, info) => {
                plan::clear_order(state);
                state.failures = 0;
                state.next_attempt = None;
                state.last_error = None;
                state.phase = Phase::Idle;
                let ari = run.authority.as_ref().is_some_and(|a| a.directory().ari);
                state.cert_generation = Some(generation);
                state.cert_directory = run.settings.directory_url.clone();
                state.install_directory = None;
                state.renew_for_generation = Some(generation);
                state.renew_at = Some(plan::renewal_floor(
                    info.not_before,
                    info.not_after,
                    &hostname,
                ));
                state.ari_check_at = ari.then_some(now);
                self.hold = None;
                Step::at(now, Why::Installed)
            }
            End::Failed {
                code,
                problem,
                names,
                final_order,
            } => {
                self.failure(run, now, code, problem, names, final_order);
                Step::at(run.state.next_attempt.unwrap_or(now), Why::Backoff)
            }
            End::Deadline => {
                self.failure(run, now, "acme.deadline", None, Vec::new(), false);
                Step::at(run.state.next_attempt.unwrap_or(now), Why::Backoff)
            }
            End::RateLimited {
                retry_after,
                problem,
            } => {
                let until = retry_after
                    .filter(|t| *t > now)
                    .unwrap_or(now + limits::RATE_LIMITED_DEFAULT)
                    .min(now + limits::RATE_LIMITED_MAX);
                state.rate_limited_until = Some(until);
                state.rate_limited_directory = run.settings.directory_url.clone();
                state.next_attempt = Some(state.next_attempt.map_or(until, |t| t.max(until)));
                state.last_error = Some(LastError {
                    at: now,
                    code: "acme.rate_limited".into(),
                    problem: Some(problem),
                    names: Vec::new(),
                });
                state.phase = Phase::Backoff;
                if let Some(directory) = &run.settings.directory_url {
                    self.hold_rate.insert(directory.clone(), until);
                    if self.hold_rate.len() > plan::RATE_LIMITED_DIRECTORIES {
                        self.hold_rate.retain(|d, _| d == directory);
                    }
                }
                Step::at(until, Why::Backoff)
            }
            End::Retry { code, problem } => {
                self.failure(run, now, code, problem, Vec::new(), false);
                Step::at(run.state.next_attempt.unwrap_or(now), Why::Retry)
            }
            End::Blocked { until } => {
                state.phase = Phase::Backoff;
                state.last_error = Some(LastError {
                    at: now,
                    code: "acme.limit".into(),
                    problem: None,
                    names: Vec::new(),
                });
                state.next_attempt = Some(state.next_attempt.map_or(until, |t| t.max(until)));
                Step::at(until, Why::Backoff)
            }
        };
        self.save(run).await?;
        Ok(step)
    }

    /// Near expiry, a backoff set earlier, when there was time, is cut to
    /// the cap (rule 7): the one written and the one this process holds
    /// in memory alike, or the certificate could run out behind a 12-hour
    /// wait. A `rateLimited` wait and the counters are not backoff: they
    /// hold by themselves ([`Self::allowed_at`]).
    fn cut_near_expiry(&mut self, run: &mut Run, now: i64) {
        let Some(cap) = limits::urgent_cap(run.cert.as_ref().map(|c| c.not_after - now)) else {
            return;
        };
        if run.state.next_attempt.is_some_and(|t| t > now + cap) {
            run.state.next_attempt = Some(now + cap);
        }
        if let Some((_, _, until)) = self.hold.as_mut()
            && *until > now + cap
        {
            *until = now + cap;
        }
    }

    fn hold_until(&mut self, epoch: i64, generation: Option<i64>, until: i64) {
        let until = match self.hold {
            Some((e, g, held)) if e == epoch && g == generation => held.max(until),
            _ => until,
        };
        self.hold = Some((epoch, generation, until));
    }

    fn failure(
        &mut self,
        run: &mut Run,
        now: i64,
        code: &'static str,
        problem: Option<Problem>,
        names: Vec<String>,
        final_order: bool,
    ) {
        let expires_in = run.cert.as_ref().map(|c| c.not_after - now);
        // Never earlier than a wait already written (another node's
        // backoff, a rateLimited wait, the counters), but near expiry no
        // backoff, an earlier one included, is longer than the cap.
        self.cut_near_expiry(run, now);
        let state = &mut run.state;
        state.failures += 1;
        let wait = limits::backoff(state.failures, expires_in, &self.p.hostname, now);
        state.next_attempt = Some(state.next_attempt.map_or(now + wait, |t| t.max(now + wait)));
        state.last_error = Some(LastError {
            at: now,
            code: code.into(),
            problem,
            names,
        });
        if final_order {
            plan::clear_order(state);
        }
        state.phase = Phase::Backoff;
        let generation = run.cert.as_ref().map(|c| c.generation);
        self.hold_until(run.epoch, generation, now + wait);
    }
}
