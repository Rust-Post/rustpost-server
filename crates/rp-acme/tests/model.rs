//! Model test of the ACME controller (docs/acme.md 10, and the section
//! "Code that can go wrong by timing" of the repository rules).
//!
//! A fake world, driven by a seeded random number generator, runs two
//! controllers (two nodes) against an in-memory store, a lease table that
//! shares the fake clock, a fake authority that acts at its own pace, a
//! fake resolver and one responder per node. Each driver step does one
//! thing (the authority acts on a request, an answer is delivered, lost
//! or held back, the clock moves, the administrator changes something, a
//! node restarts) and then polls both nodes until they block. After every
//! step the rules of docs/acme.md section 2 are checked; a violation is
//! recorded where it is seen and the main loop fails with the seed and the
//! trace. Nothing settles the system before the checks.
//!
//! How faithful it is:
//!
//! - A request carries the state of the moment it was sent: the epoch
//!   label of an order is the store's epoch when `newOrder` was sent.
//! - The authority acts when the driver says so: an order created, a
//!   challenge accepted, a certificate issued. The answer comes later, out
//!   of order, or is lost (before or after the authority acted); a request
//!   whose caller gave up may still act.
//! - The authority validates a challenge against what one of the nodes
//!   serves at that moment: its responder first, then the store.
//! - Store calls are transactions that complete at once; a guarded write
//!   may fail after it committed. A write of the controller state never
//!   fails before it commits (otherwise a crash right after could lose a
//!   backoff the model has no way to know about).
//! - The window between a store answer and the next request is not
//!   modelled: in the model they happen at the same instant.
//!
//! `ACME_MODEL_SEEDS` (default 300) sets how many seeds run,
//! `ACME_MODEL_SEED` runs one seed, `ACME_MODEL_STEPS` (default 1500) the
//! steps per seed, and `ACME_MODEL_TRACE` prints the whole trace of a
//! failure instead of its end.

use async_trait::async_trait;
use rcgen::{
    CertificateParams, DnType, KeyPair, PKCS_ECDSA_P256_SHA256, PKCS_RSA_SHA256, PublicKeyData,
    SignatureAlgorithm,
};
use rp_acme::controller::{
    DNS_FAILED_FOR, ORDER_DEADLINE, POLL_INTERVAL, REQUEST_TIMEOUT, RETRY_MIN, WRITE_LIMIT,
};
use rp_acme::limits::{self, CERTS_PER_NAMES_PER_WEEK, ORDERS_PER_DAY, ORDERS_PER_HOUR};
use rp_acme::plan::VALIDATION_FAILED;
use rp_acme::{
    AccountRequest, AcmeError, AcmeState, Authorities, Authority, AuthzSnapshot, AuthzStatus,
    ChallengeSnapshot, ChallengeStatus, Clock, Controller, DirectoryInfo, Installed, Leases,
    OpenedAccount, OrderSnapshot, OrderStatus, Parts, Problem, RenewalWindow, ResolveError,
    Resolver, Responder, Step, Why, x509,
};
use rp_store::StoreError;
use rp_store::tls::{
    CertSource, ChallengeKind, EabUpdate, KeyState, KeyType, LeaseGuard, NewCertificate,
    SettingsWritten, StoredCertificate, StoredChallenge, TlsKey, TlsSettings, TlsSettingsUpdate,
    TlsStore,
};
use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::task::{Context, Poll, Waker};
use x509_cert::der::Decode;

const HOST: &str = "mail.example.org";
const HOST_IP: &str = "192.0.2.1";
const OTHER_IP: &str = "198.51.100.9";
const OPTIONAL: [&str; 4] = [
    "autoconfig.example.org",
    "autodiscover.example.org",
    "mta-sts.example.org",
    "openpgpkey.example.org",
];
const DIRS: [&str; 2] = ["https://a.test/dir", "https://b.test/dir"];
const T0: i64 = 1_796_083_200; // 2026-12-01
const DAY: i64 = 86_400;
const NODES: usize = 2;

fn acme_error(kind: &str) -> String {
    format!("urn:ietf:params:acme:error:{kind}")
}

fn problem(kind: &str, detail: &str) -> Problem {
    Problem {
        kind: acme_error(kind),
        detail: Some(detail.to_string()),
        subproblems: Vec::new(),
    }
}

fn is_problem(p: &Problem, kind: &str) -> bool {
    p.kind == acme_error(kind)
}

// ---------------------------------------------------------------------------
// Random numbers.

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        // splitmix64
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next() % n as u64) as usize
        }
    }
    fn chance(&mut self, p: f64) -> bool {
        ((self.next() >> 11) as f64 / (1u64 << 53) as f64) < p
    }
    fn range(&mut self, lo: i64, hi: i64) -> i64 {
        lo + (self.next() % ((hi - lo + 1) as u64)) as i64
    }
}

// ---------------------------------------------------------------------------
// Keys and the fake CA, made once per process.

fn pool_keys() -> &'static Vec<Vec<u8>> {
    static KEYS: OnceLock<Vec<Vec<u8>>> = OnceLock::new();
    KEYS.get_or_init(|| {
        (0..8)
            .map(|_| x509::generate_key(KeyType::EcdsaP256).unwrap())
            .collect()
    })
}

fn rsa_key() -> &'static Vec<u8> {
    static KEY: OnceLock<Vec<u8>> = OnceLock::new();
    KEY.get_or_init(|| x509::generate_key(KeyType::Rsa2048).unwrap())
}

struct Ca {
    issuer: rcgen::Issuer<'static, KeyPair>,
    pem: String,
}

fn ca() -> &'static Ca {
    static CA: OnceLock<Ca> = OnceLock::new();
    CA.get_or_init(|| {
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(DnType::CommonName, "Fake CA");
        let pem = params.self_signed(&key).unwrap().pem();
        Ca {
            issuer: rcgen::Issuer::new(params, key),
            pem,
        }
    })
}

/// A public key from a CSR or a stored key, for the fake CA to sign.
#[derive(Clone)]
struct Spki {
    bits: Vec<u8>,
    alg: &'static SignatureAlgorithm,
}

impl PublicKeyData for Spki {
    fn der_bytes(&self) -> &[u8] {
        &self.bits
    }
    fn algorithm(&self) -> &'static SignatureAlgorithm {
        self.alg
    }
}

fn spki_of_pkcs8(pkcs8: &[u8]) -> Option<Spki> {
    let der = rustls_pki_types::PrivatePkcs8KeyDer::from(pkcs8);
    for alg in [&PKCS_ECDSA_P256_SHA256, &PKCS_RSA_SHA256] {
        if let Ok(pair) = KeyPair::from_pkcs8_der_and_sign_algo(&der, alg) {
            return Some(Spki {
                bits: pair.public_key_raw().to_vec(),
                alg,
            });
        }
    }
    None
}

fn spki_of_csr(csr: &[u8]) -> Option<Spki> {
    let request = x509_cert::request::CertReq::from_der(csr).ok()?;
    let spki = &request.info.public_key;
    let alg: &'static SignatureAlgorithm = if spki.algorithm.oid.to_string() == "1.2.840.10045.2.1"
    {
        &PKCS_ECDSA_P256_SHA256
    } else {
        &PKCS_RSA_SHA256
    };
    Some(Spki {
        bits: spki.subject_public_key.raw_bytes().to_vec(),
        alg,
    })
}

fn time(unix: i64) -> time::OffsetDateTime {
    time::OffsetDateTime::from_unix_timestamp(unix).unwrap()
}

// ---------------------------------------------------------------------------
// The fake authority's records.

#[derive(Clone, Debug)]
struct AChallenge {
    kind: ChallengeKind,
    url: String,
    token: String,
    status: ChallengeStatus,
    error: Option<Problem>,
}

#[derive(Clone, Debug)]
struct AAuthz {
    url: String,
    name: String,
    status: AuthzStatus,
    challenges: Vec<AChallenge>,
    order: String,
}

#[derive(Clone, Debug)]
struct AOrder {
    url: String,
    names: Vec<String>,
    authzs: Vec<String>,
    status: OrderStatus,
    expires: i64,
    error: Option<Problem>,
    csr_key: Option<Spki>,
    pem: Option<String>,
    /// The store's epoch when `newOrder` was sent.
    label: i64,
    account: String,
    /// The certificate it replaces (RFC 9773, section 5).
    replaces: Option<Vec<u8>>,
    /// Forgotten by the authority (a day after it expired).
    gone: bool,
}

#[derive(Clone, Debug)]
struct ACert {
    dir: String,
    order: String,
    good: bool,
    key_bits: Vec<u8>,
    names: Vec<String>,
    not_before: i64,
    not_after: i64,
    window: (i64, i64),
}

struct Auth {
    info: DirectoryInfo,
    accounts: BTreeSet<String>,
    orders: BTreeMap<String, AOrder>,
    authzs: BTreeMap<String, AAuthz>,
    /// Challenge URL to authorization URL.
    challenge_urls: BTreeMap<String, String>,
    /// Server certificate DER to its record.
    certs: BTreeMap<Vec<u8>, ACert>,
}

impl std::fmt::Debug for Spki {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Spki({} bytes)", self.bits.len())
    }
}

// ---------------------------------------------------------------------------
// Requests in flight.

#[derive(Clone, Debug)]
enum Call {
    Open {
        dir: String,
        credentials: Option<String>,
    },
    NewOrder {
        dir: String,
        account: String,
        names: Vec<String>,
        replaces: Option<Vec<u8>>,
    },
    Order {
        dir: String,
        url: String,
    },
    Authz {
        dir: String,
        url: String,
    },
    Ready {
        dir: String,
        url: String,
    },
    Finalize {
        dir: String,
        url: String,
        csr: Vec<u8>,
    },
    Certificate {
        dir: String,
        url: String,
    },
    RenewalInfo {
        dir: String,
        der: Vec<u8>,
    },
    Resolve {
        name: String,
    },
}

impl Call {
    fn short(&self) -> String {
        match self {
            Call::Open { dir, .. } => format!("open {dir}"),
            Call::NewOrder { names, .. } => format!("newOrder {names:?}"),
            Call::Order { url, .. } => format!("order {url}"),
            Call::Authz { url, .. } => format!("authz {url}"),
            Call::Ready { url, .. } => format!("ready {url}"),
            Call::Finalize { url, .. } => format!("finalize {url}"),
            Call::Certificate { url, .. } => format!("certificate {url}"),
            Call::RenewalInfo { .. } => "renewalInfo".into(),
            Call::Resolve { name } => format!("resolve {name}"),
        }
    }
    /// The same request again (a retry).
    fn key(&self) -> Option<String> {
        match self {
            Call::Order { url, .. } => Some(format!("order {url}")),
            Call::Authz { url, .. } => Some(format!("authz {url}")),
            Call::Ready { url, .. } => Some(format!("ready {url}")),
            Call::Finalize { url, .. } => Some(format!("finalize {url}")),
            Call::Certificate { url, .. } => Some(format!("certificate {url}")),
            _ => None,
        }
    }

    fn dir(&self) -> Option<&str> {
        match self {
            Call::Open { dir, .. }
            | Call::NewOrder { dir, .. }
            | Call::Order { dir, .. }
            | Call::Authz { dir, .. }
            | Call::Ready { dir, .. }
            | Call::Finalize { dir, .. }
            | Call::Certificate { dir, .. }
            | Call::RenewalInfo { dir, .. } => Some(dir),
            Call::Resolve { .. } => None,
        }
    }

    fn is_order_request(&self) -> bool {
        matches!(
            self,
            Call::NewOrder { .. }
                | Call::Order { .. }
                | Call::Authz { .. }
                | Call::Ready { .. }
                | Call::Finalize { .. }
                | Call::Certificate { .. }
        )
    }
}

#[derive(Clone, Debug)]
enum Reply {
    Opened { new_credentials: Option<String> },
    Order(OrderSnapshot),
    Authz(AuthzSnapshot),
    Unit,
    Pem(String),
    Window(RenewalWindow),
    Addresses(Vec<IpAddr>),
    Acme(AcmeError),
    Dns(ResolveError),
}

#[derive(Clone, Debug)]
enum Stage {
    Sent,
    Acted(Reply),
    Ready(Reply),
    Done,
}

struct Op {
    node: usize,
    inc: u64,
    call: Call,
    sent: i64,
    /// The epoch label of the order the request is about.
    label: Option<i64>,
    stage: Stage,
    dropped: bool,
}

// ---------------------------------------------------------------------------
// The world.

#[derive(Clone, Copy, Debug)]
enum Action {
    Act,
    Deliver,
    Background,
    Tick,
    NextTimer,
    Jump,
    Settings,
    RenewNow,
    Key,
    Upload,
    Dns,
    Validation,
    Restart,
    Expire,
    Revoke,
    Outage,
    Pause,
    Nothing,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Dns {
    Here,
    Elsewhere,
    Missing,
    Flaky,
}

#[derive(Default)]
struct NodeView {
    name: String,
    inc: u64,
    wakes: u64,
    /// Steps this node finished, and when the last one did.
    steps_ended: u64,
    last_step_end: i64,
    /// The end of the lease as this process was told it (a claim's
    /// answer), and the deadline of its attempt (its answers' expiry).
    lease_until: i64,
    attempt_deadline: Option<i64>,
    /// The responder: (kind, name, token) to key authorization.
    memory: BTreeMap<(String, String, String), String>,
    /// Tokens whose authorization this incarnation saw final.
    known_final: BTreeSet<String>,
    /// The newest epoch this incarnation saw.
    observed_epoch: i64,
    notified: Vec<i64>,
    last_install: Option<i64>,
    /// An install whose answer reached the node and is not announced yet.
    unannounced: Option<i64>,
    /// The names of the last state this node wrote: the hostname and the
    /// ticked names not left out.
    wanted: Option<BTreeSet<String>>,
    /// The process is paused (not polled) until then.
    paused_until: i64,
    /// A write of its state failed before it committed: it holds waits
    /// in memory that the store does not have.
    unwritten: bool,
    /// When its last state write started (a slow one ends later).
    last_write_at: i64,
    /// This step: the authority's Retry-After of an order's last answer,
    /// by URL.
    poll_not_before: BTreeMap<String, i64>,
    /// This step: a request whose answer was a transient error (or none),
    /// by request, with the time it may go out again.
    retry_not_before: BTreeMap<String, i64>,
    /// First order request of the current step (rule 9).
    step_order_start: Option<i64>,
    polls: BTreeMap<String, i64>,
    sleeps: BTreeMap<u64, i64>,
    steps_this_poll: u32,
    store_calls_this_poll: u32,
    /// Clock reads in this poll: a loop that never waits reads it forever.
    clock_reads_this_poll: u32,
}

struct Row {
    challenge: StoredChallenge,
    publisher: (usize, u64),
}

#[derive(Default, Clone, Debug)]
struct Stats {
    installs: u64,
    renewals: u64,
    orders: u64,
    failures: u64,
    rate_limited: u64,
    ari_windows: u64,
    restarts: u64,
    stale: u64,
    validations: u64,
    bad_issued: u64,
    already_replaced: u64,
    lost_writes: u64,
}

impl Stats {
    fn add(&mut self, o: &Stats) {
        self.installs += o.installs;
        self.renewals += o.renewals;
        self.orders += o.orders;
        self.failures += o.failures;
        self.rate_limited += o.rate_limited;
        self.ari_windows += o.ari_windows;
        self.restarts += o.restarts;
        self.stale += o.stale;
        self.validations += o.validations;
        self.bad_issued += o.bad_issued;
        self.already_replaced += o.already_replaced;
        self.lost_writes += o.lost_writes;
    }
}

struct World {
    seed: u64,
    rng: Rng,
    /// How often the disruptive things happen, for this seed.
    chaos: f64,
    /// No random problems, losses or bad certificates (the direct tests).
    calm: bool,
    /// Event order, which the clock's whole seconds cannot tell: "Renew
    /// now" presses (order, time) and ACME installs (order).
    events: u64,
    presses: Vec<(u64, i64)>,
    /// (order, generation).
    acme_installs: Vec<(u64, i64)>,
    /// The authority answers nothing before this.
    outage_until: i64,
    /// Fail the next write of the controller state: `true` after it
    /// committed, `false` before.
    fail_next_save: Option<bool>,
    /// The answer of the next write of the controller state takes this
    /// long (a lock wait, a stalled connection).
    slow_save: Option<i64>,
    /// This many next writes of the state fail before they commit.
    fail_saves: u32,
    /// The store keeps failing these writes (the direct tests).
    fail_put_account: bool,
    fail_install: bool,
    /// The credentials another node stores first.
    account_race: Option<String>,
    /// The lease passes to node1 (which publishes the same token again)
    /// right before the next guarded withdrawal.
    steal_before_withdraw: bool,
    /// The answer of the next guarded withdrawal takes this long.
    slow_withdraw: Option<i64>,
    /// Guarded withdrawals get no answer (a lock wait on the lease row).
    hang_withdraws: bool,
    /// The first that hung: the node's lease end and attempt deadline then.
    hung: Option<(i64, Option<i64>)>,
    /// An upload that commits right before the next placeholder install.
    upload_before_placeholder: Option<StoredCertificate>,
    now: i64,
    trace: Vec<String>,
    violations: Vec<String>,
    stats: Stats,

    // The store.
    settings: Option<TlsSettings>,
    keys: Vec<TlsKey>,
    next_key: i64,
    certs: Vec<StoredCertificate>,
    next_generation: i64,
    state_json: Option<String>,
    rows: BTreeMap<(String, &'static str, String), Row>,
    accounts: BTreeMap<String, String>,
    remove_failed: BTreeSet<String>,
    lease: Option<(String, i64)>,

    nodes: Vec<NodeView>,
    auth: BTreeMap<String, Auth>,
    tokens: BTreeMap<String, (String, String)>,
    ops: BTreeMap<u64, Op>,
    next_id: u64,
    dns: BTreeMap<String, Dns>,
    fails_validation: BTreeSet<String>,
    /// Names the authority refuses in an order (rejectedIdentifier, caa).
    refused: BTreeSet<String>,
    ever_refused: BTreeSet<String>,
    /// The last ARI lookup of each certificate.
    ari_asked: BTreeMap<Vec<u8>, i64>,
    lifetimes: Vec<i64>,

    // What the model tracks for the rules.
    order_sends: Vec<i64>,
    finalized: BTreeMap<String, (i64, Vec<String>)>,
    failed_orders: BTreeSet<String>,
    failures_in_row: u32,
    backoff_until: i64,
    /// When the last counted failure was answered.
    last_failure_at: i64,
    /// The `rateLimited` wait the controller must keep: (directory, until).
    rate_limited: BTreeMap<String, i64>,
    ari_earliest: BTreeMap<Vec<u8>, i64>,
    /// The last ARI window delivered for a certificate.
    ari_latest: BTreeMap<Vec<u8>, (i64, i64)>,
    /// When the epoch last changed.
    epoch_changed_at: i64,
    key_bits: BTreeMap<i64, Vec<u8>>,
}

type W = Arc<Mutex<World>>;

fn lock(world: &W) -> MutexGuard<'_, World> {
    world.lock().unwrap_or_else(|e| e.into_inner())
}

impl World {
    fn new(seed: u64) -> Self {
        let mut rng = Rng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D) ^ 0x5DEE_CE66);
        let mut auth = BTreeMap::new();
        for dir in DIRS {
            let ari = rng.chance(0.6);
            auth.insert(
                dir.to_string(),
                Auth {
                    info: DirectoryInfo {
                        ari,
                        terms_of_service: None,
                        eab_required: false,
                    },
                    accounts: BTreeSet::new(),
                    orders: BTreeMap::new(),
                    authzs: BTreeMap::new(),
                    challenge_urls: BTreeMap::new(),
                    certs: BTreeMap::new(),
                },
            );
        }
        let mut dns = BTreeMap::new();
        dns.insert(HOST.to_string(), Dns::Here);
        for name in OPTIONAL {
            let state = match rng.below(10) {
                0 => Dns::Elsewhere,
                1 => Dns::Missing,
                2 => Dns::Flaky,
                _ => Dns::Here,
            };
            dns.insert(name.to_string(), state);
        }
        let lifetimes = match rng.below(4) {
            0 => vec![6],
            1 => vec![45],
            2 => vec![90],
            _ => vec![6, 45, 90],
        };
        let nodes = (0..NODES)
            .map(|i| NodeView {
                name: format!("node{i}"),
                ..NodeView::default()
            })
            .collect();
        let chaos = [0.05, 0.2, 0.5, 1.0][rng.below(4)];
        Self {
            seed,
            rng,
            chaos,
            calm: false,
            events: 0,
            presses: Vec::new(),
            acme_installs: Vec::new(),
            outage_until: i64::MIN,
            fail_next_save: None,
            slow_save: None,
            fail_saves: 0,
            fail_put_account: false,
            account_race: None,
            steal_before_withdraw: false,
            slow_withdraw: None,
            hang_withdraws: false,
            hung: None,
            upload_before_placeholder: None,
            fail_install: false,
            now: T0,
            trace: Vec::new(),
            violations: Vec::new(),
            stats: Stats::default(),
            settings: None,
            keys: Vec::new(),
            next_key: 1,
            certs: Vec::new(),
            next_generation: 1,
            state_json: None,
            rows: BTreeMap::new(),
            accounts: BTreeMap::new(),
            remove_failed: BTreeSet::new(),
            lease: None,
            nodes,
            auth,
            tokens: BTreeMap::new(),
            ops: BTreeMap::new(),
            next_id: 1,
            dns,
            fails_validation: BTreeSet::new(),
            refused: BTreeSet::new(),
            ever_refused: BTreeSet::new(),
            ari_asked: BTreeMap::new(),
            lifetimes,
            order_sends: Vec::new(),
            finalized: BTreeMap::new(),
            failed_orders: BTreeSet::new(),
            failures_in_row: 0,
            backoff_until: i64::MIN,
            last_failure_at: i64::MIN,
            rate_limited: BTreeMap::new(),
            ari_earliest: BTreeMap::new(),
            ari_latest: BTreeMap::new(),
            epoch_changed_at: T0,
            key_bits: BTreeMap::new(),
        }
    }

    fn log(&mut self, line: impl Into<String>) {
        let line = format!("[{:>9}] {}", self.now - T0, line.into());
        self.trace.push(line);
    }

    /// "Renew now", in event order.
    fn press(&mut self, now: i64) {
        if let Some(s) = self.settings.as_mut() {
            s.renew_requested_at = Some(now);
            self.events += 1;
            let order = self.events;
            self.presses.push((order, now));
        }
    }

    fn violate(&mut self, rule: &str, what: impl Into<String>) {
        let line = format!("rule {rule}: {}", what.into());
        self.log(format!("VIOLATION {line}"));
        self.violations.push(line);
    }

    fn epoch(&self) -> i64 {
        self.settings.as_ref().map_or(0, |s| s.epoch)
    }

    fn current_cert(&self) -> Option<&StoredCertificate> {
        self.certs.iter().max_by_key(|c| c.generation)
    }

    fn current_key(&self) -> Option<&TlsKey> {
        self.keys.iter().find(|k| k.state == KeyState::Current)
    }

    fn bits_of_key(&mut self, id: i64) -> Option<Vec<u8>> {
        if let Some(bits) = self.key_bits.get(&id) {
            return Some(bits.clone());
        }
        let key = self.keys.iter().find(|k| k.id == id)?;
        let bits = spki_of_pkcs8(&key.pkcs8)?.bits;
        self.key_bits.insert(id, bits.clone());
        Some(bits)
    }

    fn alive(&self, node: usize, inc: u64) -> bool {
        self.nodes[node].inc == inc
    }

    fn lease_held_by(&self, node: usize, at: i64) -> bool {
        self.lease
            .as_ref()
            .is_some_and(|(owner, until)| *owner == self.nodes[node].name && *until > at)
    }

    fn guard_holds(&self, guard: &LeaseGuard) -> bool {
        guard.epoch == self.epoch()
            && self
                .lease
                .as_ref()
                .is_some_and(|(owner, until)| *owner == guard.owner && *until > guard.now)
    }

    /// The epoch changed: the failure backoff starts over (as the
    /// controller's does); the `rateLimited` wait stays.
    fn epoch_bumped(&mut self) {
        self.epoch_changed_at = self.now;
        self.failures_in_row = 0;
        self.backoff_until = i64::MIN;
    }

    fn wake_some(&mut self) {
        // The administrator's request reaches one node; the other finds the
        // change by itself.
        let woken = self.rng.below(NODES);
        self.nodes[woken].wakes += 1;
        if self.rng.chance(0.5) {
            for node in &mut self.nodes {
                node.wakes += 1;
            }
        }
    }

    fn order_of_token(&self, token: &str) -> Option<&AOrder> {
        let (dir, authz) = self.tokens.get(token)?;
        let auth = self.auth.get(dir)?;
        auth.orders.get(&auth.authzs.get(authz)?.order)
    }

    fn find_order(&self, url: &str) -> Option<&AOrder> {
        self.auth.values().find_map(|a| a.orders.get(url))
    }

    fn find_cert(&self, der: &[u8]) -> Option<&ACert> {
        self.auth.values().find_map(|a| a.certs.get(der))
    }

    fn expected_key_auth(&self, token: &str) -> Option<String> {
        let order = self.order_of_token(token)?;
        Some(format!("{token}.thumb-{}", order.account))
    }

    // -- Rule checks at points where a node blocks -------------------------

    /// Rule 6: what a node serves and stored, at a point where it blocks.
    fn check_withdrawn(&mut self, node: usize, inc: u64, at: &str) {
        if !self.alive(node, inc) {
            return;
        }
        if let Some(generation) = self.nodes[node].unannounced {
            self.violate(
                "2",
                format!("node{node} did not announce generation {generation} ({at})"),
            );
            self.nodes[node].unannounced = None;
        }
        let view = &self.nodes[node];
        let mut problems = Vec::new();
        for (kind, name, token) in view.memory.keys() {
            let label = self.order_of_token(token).map(|o| o.label);
            if view.known_final.contains(token) {
                problems.push(format!("{name}/{kind} {token} still served from memory after its authorization was seen final ({at})"));
            }
            if label.is_some_and(|l| l < view.observed_epoch) {
                problems.push(format!("{name}/{kind} {token} still served from memory after the epoch was seen stale ({at})"));
            }
        }
        let holds = self.lease_held_by(node, self.now);
        for row in self.rows.values() {
            // A node without the lease leaves its rows to their expiry or
            // to the next holder.
            if row.publisher != (node, inc)
                || self.remove_failed.contains(&row.challenge.token)
                || !holds
            {
                continue;
            }
            let token = &row.challenge.token;
            if view.known_final.contains(token) {
                problems.push(format!(
                    "{} {token} still in the store after its authorization was seen final ({at})",
                    row.challenge.name
                ));
            }
            if row.challenge.epoch < view.observed_epoch {
                problems.push(format!(
                    "{} {token} still in the store after the epoch was seen stale ({at})",
                    row.challenge.name
                ));
            }
        }
        for p in problems {
            self.violate("6", format!("node{node}: {p}"));
        }
    }

    // -- Requests ----------------------------------------------------------

    fn label_of(&self, call: &Call) -> Option<i64> {
        match call {
            Call::Order { url, .. }
            | Call::Finalize { url, .. }
            | Call::Certificate { url, .. } => self.find_order(url).map(|o| o.label),
            Call::Authz { dir, url } => {
                let auth = self.auth.get(dir)?;
                auth.orders
                    .get(&auth.authzs.get(url)?.order)
                    .map(|o| o.label)
            }
            Call::Ready { dir, url } => {
                let auth = self.auth.get(dir)?;
                let authz = auth.challenge_urls.get(url)?;
                auth.orders
                    .get(&auth.authzs.get(authz)?.order)
                    .map(|o| o.label)
            }
            Call::NewOrder { .. } => Some(self.epoch()),
            _ => None,
        }
    }

    fn register(&mut self, node: usize, inc: u64, call: Call) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        let label = self.label_of(&call);
        self.log(format!("node{node} sends #{id} {}", call.short()));
        self.check_send(node, inc, &call, label);
        self.ops.insert(
            id,
            Op {
                node,
                inc,
                call,
                sent: self.now,
                label,
                stage: Stage::Sent,
                dropped: false,
            },
        );
        id
    }

    /// The rules a request must keep when it is sent.
    fn check_send(&mut self, node: usize, inc: u64, call: &Call, label: Option<i64>) {
        let now = self.now;
        if !self.alive(node, inc) {
            self.violate(
                "3",
                format!("node{node}: a dead incarnation sent {}", call.short()),
            );
        }
        if matches!(call, Call::Resolve { .. }) {
            return;
        }
        self.check_withdrawn(node, inc, "request");
        // Rule 7: the authority's rateLimited wait holds for every request
        // to it but the ARI lookup.
        if let Some(until) = call.dir().and_then(|d| self.rate_limited.get(d))
            && now < *until
            && !matches!(call, Call::RenewalInfo { .. })
        {
            let early = until - now;
            self.violate(
                "7",
                format!(
                    "node{node} sent {} {early}s before the rateLimited wait ends",
                    call.short()
                ),
            );
        }
        // Rule 3: every request to the authority under the lease.
        if !self.lease_held_by(node, now) {
            self.violate(
                "3",
                format!("node{node} sent {} without the lease", call.short()),
            );
        }
        if call.is_order_request() {
            // Rule 4: the order's epoch is the store's.
            if let Some(label) = label
                && label != self.epoch()
            {
                self.violate(
                    "4",
                    format!(
                        "node{node} sent {} for an order of epoch {label} at epoch {}",
                        call.short(),
                        self.epoch()
                    ),
                );
            }
            // Rule 9: the attempt's deadline.
            let view = &mut self.nodes[node];
            let start = *view.step_order_start.get_or_insert(now);
            if now > start + ORDER_DEADLINE {
                self.violate(
                    "9",
                    format!(
                        "node{node} sent {} {}s after its attempt started",
                        call.short(),
                        now - start
                    ),
                );
            }
        }
        // Rule 7: a request retried after a transient error waits, and
        // honours the authority's Retry-After; an order is polled no
        // earlier than its last answer's Retry-After.
        if let Some(key) = call.key()
            && let Some(at) = self.nodes[node].retry_not_before.get(&key).copied()
            && now < at
        {
            self.violate(
                "7",
                format!("node{node} sent {key} again {}s early", at - now),
            );
        }
        if let Call::Order { url, .. } | Call::Authz { url, .. } = call
            && let Some(at) = self.nodes[node].poll_not_before.get(url).copied()
            && now < at
        {
            self.violate(
                "7",
                format!(
                    "node{node} polled {url} {}s before its Retry-After",
                    at - now
                ),
            );
        }
        // docs/acme.md 5.2: ARI lookups of one certificate are spaced.
        if let Call::RenewalInfo { der, .. } = call {
            if let Some(last) = self.ari_asked.get(der).copied()
                && now - last < rp_acme::plan::ARI_MIN_RECHECK
            {
                self.violate(
                    "7",
                    format!(
                        "node{node} asked ARI again {}s after the last time",
                        now - last
                    ),
                );
            }
            self.ari_asked.insert(der.clone(), now);
        }
        match call {
            Call::NewOrder {
                dir,
                names,
                replaces,
                account,
            } => {
                // Store rule 5: orders belong to the stored account.
                if let Some(stored) = self.accounts.get(dir)
                    && stored != account
                {
                    self.violate(
                        "5",
                        format!(
                            "node{node} ordered with account {account}, the store keeps {stored}"
                        ),
                    );
                }
                if let Some(der) = replaces
                    && !self.auth[dir].certs.contains_key(der)
                {
                    self.violate(
                        "8",
                        format!("node{node} sent replaces for a certificate of another directory"),
                    );
                }
                // docs/acme.md 5.2: `replaces` names the served certificate,
                // and only where the directory has ARI.
                if let Some(der) = replaces {
                    let served = self
                        .current_cert()
                        .and_then(|c| x509::parse_chain(&c.chain_pem).ok())
                        .and_then(|i| i.chain.into_iter().next());
                    if served.as_ref() != Some(der) || !self.auth[dir].info.ari {
                        self.violate(
                            "8",
                            format!("node{node} sent replaces for a certificate not served"),
                        );
                    }
                }
                self.check_new_order(node, names);
            }
            Call::Order { url, .. } | Call::Authz { url, .. } => {
                // Rule 7: polls are spaced.
                if let Some(last) = self.nodes[node].polls.get(url).copied()
                    && now - last < POLL_INTERVAL
                {
                    self.violate(
                        "7",
                        format!(
                            "node{node} polled {url} {}s after the last poll",
                            now - last
                        ),
                    );
                }
                self.nodes[node].polls.insert(url.clone(), now);
            }
            Call::Ready { dir, url } => self.check_ready(node, dir, url),
            Call::Finalize { url, csr, .. } => self.check_finalize(node, url, csr),
            _ => {}
        }
    }

    fn check_new_order(&mut self, node: usize, names: &[String]) {
        let now = self.now;
        self.stats.orders += 1;
        let settings = self.settings.clone().expect("settings");
        // Rule 4 and docs/acme.md 4: the names of this epoch, hostname in.
        if !names.iter().any(|n| n == HOST) {
            self.violate(
                "4",
                format!("node{node} ordered {names:?} without the hostname"),
            );
        }
        for name in names {
            if name != HOST && !settings.names.contains(name) {
                self.violate(
                    "4",
                    format!("node{node} ordered {name}, not in the settings"),
                );
            }
        }
        // Rule 7: counters, backoff, rateLimited.
        self.order_sends.push(now);
        let hour = self
            .order_sends
            .iter()
            .filter(|t| **t > now - 3_600)
            .count();
        let day = self.order_sends.iter().filter(|t| **t > now - DAY).count();
        if hour > ORDERS_PER_HOUR || day > ORDERS_PER_DAY {
            self.violate("7", format!("{hour} orders in an hour, {day} in a day"));
        }
        // Near expiry a backoff (an earlier, longer one too) is cut to the
        // cap, counted from the last failure at the earliest.
        let backoff_until = match self
            .current_cert()
            .filter(|c| c.not_after - now < limits::URGENT_WITHIN)
        {
            Some(_) => self.backoff_until.min(
                self.last_failure_at
                    .saturating_add(limits::backoff_floor(self.failures_in_row, Some(0))),
            ),
            None => self.backoff_until,
        };
        if now < backoff_until {
            self.violate(
                "7",
                format!(
                    "order {}s before the backoff after {} failures ends",
                    self.backoff_until - now,
                    self.failures_in_row
                ),
            );
        }
        // Rule 11 (and 7): a renewal with nothing new starts no earlier
        // than the authority's window or the floor.
        // "Renew now" pending in the store.
        // Pending in event order: no ACME certificate installed after the
        // press. An install in the press's second may be answered again
        // (the controller cannot tell the order there), so it is exempt
        // too.
        let pending_request = self
            .settings
            .as_ref()
            .and_then(|s| s.renew_requested_at)
            .is_some_and(|at| {
                let pressed = self
                    .presses
                    .iter()
                    .rev()
                    .find(|(_, t)| *t == at)
                    .map_or(0, |(order, _)| *order);
                self.current_cert().is_none_or(|c| {
                    let installed = self
                        .acme_installs
                        .iter()
                        .find(|(_, generation)| *generation == c.generation)
                        .map(|(order, _)| *order);
                    c.source != CertSource::Acme
                        || installed.is_none_or(|order| order < pressed)
                        || c.installed_at == at
                })
            });
        let exempt_request = pending_request;
        let current_key = self.current_key().map(|k| k.id);
        if let Some(cert) = self.current_cert().cloned()
            && cert.source == CertSource::Acme
            && !exempt_request
            && limits::name_set(&cert.names) == limits::name_set(names)
            && Some(cert.key_id) == current_key
        {
            let der = x509::parse_chain(&cert.chain_pem)
                .ok()
                .and_then(|i| i.chain.into_iter().next())
                .unwrap_or_default();
            let same_dir = self
                .find_cert(&der)
                .is_some_and(|c| Some(&c.dir) == settings.directory_url.as_ref());
            if same_dir {
                let lifetime = cert.not_after - cert.not_before;
                let floor = cert.not_after - lifetime / 3 - lifetime / 100;
                let earliest = self.ari_earliest.get(&der).map_or(floor, |s| floor.min(*s));
                if now < earliest {
                    self.violate(
                        "11",
                        format!("renewal ordered {}s before it was due", earliest - now),
                    );
                }
            }
        }
    }

    fn check_ready(&mut self, node: usize, dir: &str, url: &str) {
        let Some(auth) = self.auth.get(dir) else {
            return;
        };
        let Some(authz) = auth
            .challenge_urls
            .get(url)
            .and_then(|a| auth.authzs.get(a))
        else {
            return;
        };
        let Some(challenge) = authz.challenges.iter().find(|c| c.url == url) else {
            return;
        };
        let (name, token, kind) = (authz.name.clone(), challenge.token.clone(), challenge.kind);
        let expected = self.expected_key_auth(&token);
        // Rule 6 (store first, then memory, then ready): both serve it.
        let key = (name.clone(), kind.as_str(), token.clone());
        let stored = self.rows.get(&key).is_some_and(|row| {
            Some(&row.challenge.key_authorization) == expected.as_ref()
                && row.challenge.epoch == self.epoch()
                && row.challenge.expires_at > self.now
        });
        let in_memory = self.nodes[node]
            .memory
            .get(&(kind.as_str().to_string(), name.clone(), token.clone()))
            .is_some_and(|k| Some(k) == expected.as_ref());
        if !stored || !in_memory {
            self.violate(
                "6",
                format!(
                    "node{node} said {name} {token} is ready (store: {stored}, memory: {in_memory})"
                ),
            );
        }
    }

    fn check_finalize(&mut self, node: usize, url: &str, csr: &[u8]) {
        let now = self.now;
        // Rule 10: the CSR's key is the Current key.
        let csr_key = spki_of_csr(csr).map(|s| s.bits);
        let current = self.current_key().map(|k| k.id);
        let current_bits = current.and_then(|id| self.bits_of_key(id));
        if csr_key.is_none() || csr_key != current_bits {
            self.violate(
                "10",
                format!("node{node} finalized {url} with a key that is not the Current key"),
            );
        }
        // Rule 7: certificates per set of names.
        if !self.finalized.contains_key(url) {
            let names = self
                .find_order(url)
                .map(|o| limits::name_set(&o.names))
                .unwrap_or_default();
            self.finalized.insert(url.to_string(), (now, names.clone()));
            let week = self
                .finalized
                .values()
                .filter(|(t, n)| *t > now - 7 * DAY && *n == names)
                .count();
            if week > CERTS_PER_NAMES_PER_WEEK {
                self.violate("7", format!("{week} certificates for {names:?} in a week"));
            }
        }
    }

    // -- The authority acts ------------------------------------------------

    fn new_token(&mut self) -> String {
        let id = self.next_id;
        self.next_id += 1;
        format!("tok{id}")
    }

    fn act(&mut self, id: u64) {
        let Some(op) = self.ops.get(&id) else { return };
        let call = op.call.clone();
        let node = op.node;
        let reply = self.answer(&call, node);
        self.log(format!(
            "authority acts on #{id} {}: {}",
            call.short(),
            reply_short(&reply)
        ));
        if let Some(op) = self.ops.get_mut(&id) {
            op.stage = Stage::Acted(reply);
        }
    }

    fn transient_problem(&mut self, new_order: bool) -> Option<Reply> {
        if self.calm {
            return None;
        }
        if self.rng.chance(if new_order { 0.04 } else { 0.004 }) {
            let retry_after = self
                .rng
                .chance(0.5)
                .then(|| self.now + self.rng.range(600, 7_200));
            return Some(Reply::Acme(AcmeError::Problem {
                problem: problem("rateLimited", "too many new orders"),
                retry_after,
            }));
        }
        if self.rng.chance(0.03) {
            return Some(Reply::Acme(AcmeError::Problem {
                problem: problem("badNonce", "bad nonce"),
                retry_after: None,
            }));
        }
        if self.rng.chance(0.02) {
            let retry_after = self
                .rng
                .chance(0.5)
                .then(|| self.now + self.rng.range(5, 120));
            return Some(Reply::Acme(AcmeError::Problem {
                problem: problem("serverInternal", "oops"),
                retry_after,
            }));
        }
        None
    }

    /// The authority forgets orders a day after they expired.
    fn forget_old_orders(&mut self) {
        let now = self.now;
        for auth in self.auth.values_mut() {
            for order in auth.orders.values_mut() {
                if now > order.expires + DAY {
                    order.gone = true;
                }
            }
        }
    }

    fn answer(&mut self, call: &Call, _node: usize) -> Reply {
        self.forget_old_orders();
        if let Call::Resolve { name } = call {
            let ip = |s: &str| s.parse::<IpAddr>().unwrap();
            return match self.dns.get(name).copied().unwrap_or(Dns::Missing) {
                Dns::Here => Reply::Addresses(vec![ip(HOST_IP)]),
                Dns::Elsewhere => Reply::Addresses(vec![ip(OTHER_IP)]),
                Dns::Missing => Reply::Dns(ResolveError::NotFound),
                Dns::Flaky if self.rng.chance(0.5) => Reply::Addresses(vec![ip(HOST_IP)]),
                Dns::Flaky => Reply::Dns(ResolveError::Failed("SERVFAIL".into())),
            };
        }
        if let Some(reply) = self.transient_problem(matches!(call, Call::NewOrder { .. })) {
            return reply;
        }
        let now = self.now;
        match call.clone() {
            Call::Resolve { .. } => unreachable!(),
            Call::Open { dir, credentials } => {
                let auth = self.auth.get_mut(&dir).expect("dir");
                match credentials {
                    None => {
                        let account = format!("acct{}", self.next_id);
                        self.next_id += 1;
                        auth.accounts.insert(account.clone());
                        Reply::Opened {
                            new_credentials: Some(account),
                        }
                    }
                    Some(c) if auth.accounts.contains(&c) => Reply::Opened {
                        new_credentials: None,
                    },
                    Some(_) => Reply::Acme(AcmeError::Problem {
                        problem: problem("accountDoesNotExist", "no such account"),
                        retry_after: None,
                    }),
                }
            }
            Call::NewOrder {
                dir,
                account,
                names,
                replaces,
            } => {
                // RFC 9773, section 5: one order replaces a certificate.
                if let Some(der) = &replaces
                    && self.auth[&dir].orders.values().any(|o| {
                        o.replaces.as_ref() == Some(der)
                            && !o.gone
                            && (o.status == OrderStatus::Valid
                                || (o.status != OrderStatus::Invalid && now < o.expires))
                    })
                {
                    // The controller writes the generation it sent
                    // `replaces` for before it sends it: it never earns
                    // this answer.
                    self.stats.already_replaced += 1;
                    self.violate(
                        "8",
                        "replaces sent again for a certificate already replaced",
                    );
                    return Reply::Acme(AcmeError::Problem {
                        problem: problem("alreadyReplaced", "already replaced"),
                        retry_after: None,
                    });
                }
                // Names the authority refuses, as subproblems.
                let refused: Vec<String> = names
                    .iter()
                    .filter(|n| self.refused.contains(*n))
                    .cloned()
                    .collect();
                if !refused.is_empty() {
                    let kind =
                        ["rejectedIdentifier", "caa", "unsupportedIdentifier"][self.rng.below(3)];
                    self.ever_refused.extend(refused.iter().cloned());
                    let mut p = problem(kind, "an identifier is refused");
                    p.subproblems = refused
                        .iter()
                        .map(|n| (Some(n.clone()), acme_error(kind)))
                        .collect();
                    return Reply::Acme(AcmeError::Problem {
                        problem: p,
                        retry_after: None,
                    });
                }
                let label = self.epoch();
                let n = self.next_id;
                self.next_id += 1;
                let url = format!("{dir}/order/{n}");
                let mut authzs = Vec::new();
                for name in &names {
                    let a = self.next_id;
                    self.next_id += 1;
                    let authz_url = format!("{dir}/authz/{a}");
                    let reused = self.rng.chance(0.15) && !self.fails_validation.contains(name);
                    let mut challenges = Vec::new();
                    for kind in [ChallengeKind::TlsAlpn01, ChallengeKind::Http01] {
                        let token = self.new_token();
                        let challenge_url = format!("{dir}/chall/{token}");
                        self.tokens
                            .insert(token.clone(), (dir.clone(), authz_url.clone()));
                        challenges.push(AChallenge {
                            kind,
                            url: challenge_url,
                            token,
                            status: if reused {
                                ChallengeStatus::Valid
                            } else {
                                ChallengeStatus::Pending
                            },
                            error: None,
                        });
                    }
                    let auth = self.auth.get_mut(&dir).expect("dir");
                    for c in &challenges {
                        auth.challenge_urls.insert(c.url.clone(), authz_url.clone());
                    }
                    auth.authzs.insert(
                        authz_url.clone(),
                        AAuthz {
                            url: authz_url.clone(),
                            name: name.clone(),
                            status: if reused {
                                AuthzStatus::Valid
                            } else {
                                AuthzStatus::Pending
                            },
                            challenges,
                            order: url.clone(),
                        },
                    );
                    authzs.push(authz_url);
                }
                let order = AOrder {
                    url: url.clone(),
                    names,
                    authzs,
                    status: OrderStatus::Pending,
                    expires: now + 7 * DAY,
                    error: None,
                    csr_key: None,
                    pem: None,
                    label,
                    account,
                    replaces,
                    gone: false,
                };
                self.auth
                    .get_mut(&dir)
                    .expect("dir")
                    .orders
                    .insert(url.clone(), order);
                self.update_order(&dir, &url);
                Reply::Order(self.order_snapshot(&dir, &url))
            }
            Call::Order { dir, url } => {
                if self.auth[&dir].orders.get(&url).is_none_or(|o| o.gone) {
                    return Reply::Acme(AcmeError::Problem {
                        problem: problem("malformed", "no such order"),
                        retry_after: None,
                    });
                }
                self.update_order(&dir, &url);
                Reply::Order(self.order_snapshot(&dir, &url))
            }
            Call::Authz { dir, url } => {
                let retry_after =
                    (!self.calm && self.rng.chance(0.3)).then(|| self.now + self.rng.range(1, 30));
                match self.auth[&dir].authzs.get(&url) {
                    Some(authz) if !self.auth[&dir].orders[&authz.order].gone => {
                        let mut snap = authz_snapshot(authz);
                        snap.retry_after = retry_after;
                        Reply::Authz(snap)
                    }
                    _ => Reply::Acme(AcmeError::Problem {
                        problem: problem("malformed", "no such authorization"),
                        retry_after: None,
                    }),
                }
            }
            Call::Ready { dir, url } => {
                let auth = self.auth.get_mut(&dir).expect("dir");
                let Some(authz_url) = auth.challenge_urls.get(&url).cloned() else {
                    return Reply::Acme(AcmeError::Problem {
                        problem: problem("malformed", "no such challenge"),
                        retry_after: None,
                    });
                };
                let authz = auth.authzs.get_mut(&authz_url).expect("authz");
                if authz.status == AuthzStatus::Pending {
                    for c in &mut authz.challenges {
                        if c.url == url && c.status == ChallengeStatus::Pending {
                            c.status = ChallengeStatus::Processing;
                        }
                    }
                }
                Reply::Unit
            }
            Call::Finalize { dir, url, csr } => {
                if self.auth[&dir].orders.get(&url).is_none_or(|o| o.gone) {
                    return Reply::Acme(AcmeError::Problem {
                        problem: problem("malformed", "no such order"),
                        retry_after: None,
                    });
                }
                self.update_order(&dir, &url);
                let status = self.auth[&dir].orders[&url].status;
                if status != OrderStatus::Ready {
                    return Reply::Acme(AcmeError::Problem {
                        problem: problem("orderNotReady", "not ready"),
                        retry_after: None,
                    });
                }
                let Some(key) = spki_of_csr(&csr) else {
                    return Reply::Acme(AcmeError::Problem {
                        problem: problem("badCSR", "unreadable CSR"),
                        retry_after: None,
                    });
                };
                {
                    let order = self
                        .auth
                        .get_mut(&dir)
                        .expect("dir")
                        .orders
                        .get_mut(&url)
                        .expect("order");
                    order.status = OrderStatus::Processing;
                    order.csr_key = Some(key);
                }
                if !self.calm && self.rng.chance(0.3) {
                    self.issue(&dir, &url);
                }
                Reply::Order(self.order_snapshot(&dir, &url))
            }
            Call::Certificate { dir, url } => match self.auth[&dir].orders.get(&url) {
                Some(order) if order.status == OrderStatus::Valid && !order.gone => {
                    Reply::Pem(order.pem.clone().unwrap_or_default())
                }
                _ => Reply::Acme(AcmeError::Problem {
                    problem: problem("malformed", "no certificate"),
                    retry_after: None,
                }),
            },
            Call::RenewalInfo { dir, der } => match self.auth[&dir].certs.get(&der) {
                Some(cert) if self.auth[&dir].info.ari => {
                    // Sometimes the authority asks to be asked again soon.
                    let retry_after = match self.rng.below(10) {
                        0..=4 => None,
                        5..=7 => Some(now + self.rng.range(3_600, 12 * 3_600)),
                        _ => Some(now + self.rng.range(1, 600)),
                    };
                    Reply::Window(RenewalWindow {
                        start: cert.window.0,
                        end: cert.window.1,
                        retry_after,
                    })
                }
                _ => Reply::Acme(AcmeError::Problem {
                    problem: problem("malformed", "no such certificate"),
                    retry_after: None,
                }),
            },
        }
    }

    fn order_snapshot(&mut self, dir: &str, url: &str) -> OrderSnapshot {
        let retry_after = match self.rng.below(10) {
            0..=4 => None,
            5..=8 => Some(self.now + self.rng.range(1, 20)),
            _ => Some(self.now + self.rng.range(60, 600)),
        };
        let order = &self.auth[dir].orders[url];
        OrderSnapshot {
            url: order.url.clone(),
            status: order.status,
            names: order.names.clone(),
            authorizations: order.authzs.clone(),
            error: order.error.clone(),
            expires: Some(order.expires),
            retry_after,
        }
    }

    /// Expiry and the authorizations decide the order's status.
    fn update_order(&mut self, dir: &str, url: &str) {
        let delay = !self.calm && self.rng.chance(0.4);
        let now = self.now;
        let auth = self.auth.get_mut(dir).expect("dir");
        let statuses: Vec<AuthzStatus> = auth.orders[url]
            .authzs
            .iter()
            .map(|a| auth.authzs[a].status)
            .collect();
        let order = auth.orders.get_mut(url).expect("order");
        if matches!(
            order.status,
            OrderStatus::Pending | OrderStatus::Ready | OrderStatus::Processing
        ) && now >= order.expires
        {
            order.status = OrderStatus::Invalid;
            order.error = Some(problem("malformed", "order expired"));
            return;
        }
        if order.status == OrderStatus::Pending {
            if statuses.contains(&AuthzStatus::Invalid) {
                order.status = OrderStatus::Invalid;
                order.error = Some(problem("unauthorized", "an authorization failed"));
            } else if statuses.iter().all(|s| *s == AuthzStatus::Valid) && !delay {
                // Not always at once: the order may stay pending a while
                // after its last authorization turned valid.
                order.status = OrderStatus::Ready;
            }
        }
    }

    /// The authority validates a challenge, against what a node serves now.
    fn validate(&mut self, dir: &str, authz_url: &str) {
        let auth = &self.auth[dir];
        let authz = auth.authzs[authz_url].clone();
        let Some(challenge) = authz
            .challenges
            .iter()
            .find(|c| c.status == ChallengeStatus::Processing)
            .cloned()
        else {
            return;
        };
        let expected = self.expected_key_auth(&challenge.token);
        let node = self.rng.below(NODES);
        let memory_key = (
            challenge.kind.as_str().to_string(),
            authz.name.clone(),
            challenge.token.clone(),
        );
        let in_memory = self.nodes[node].memory.get(&memory_key).cloned();
        let served = match in_memory {
            Some(k) => Some(k),
            None => self
                .rows
                .get(&(
                    authz.name.clone(),
                    challenge.kind.as_str(),
                    challenge.token.clone(),
                ))
                .filter(|r| r.challenge.epoch == self.epoch() && r.challenge.expires_at > self.now)
                .map(|r| r.challenge.key_authorization.clone()),
        };
        let reachable = !self.fails_validation.contains(&authz.name);
        let ok = served.is_some() && served == expected && reachable;
        self.stats.validations += 1;
        self.log(format!(
            "authority validates {} {} via node{node}: {}",
            authz.name,
            challenge.token,
            if ok { "valid" } else { "invalid" }
        ));
        let auth = self.auth.get_mut(dir).expect("dir");
        let a = auth.authzs.get_mut(authz_url).expect("authz");
        for c in &mut a.challenges {
            if c.token == challenge.token {
                c.status = if ok {
                    ChallengeStatus::Valid
                } else {
                    ChallengeStatus::Invalid
                };
                if !ok {
                    c.error = Some(problem(
                        "unauthorized",
                        if served.is_none() {
                            "no answer"
                        } else {
                            "wrong answer"
                        },
                    ));
                }
            }
        }
        a.status = if ok {
            AuthzStatus::Valid
        } else {
            AuthzStatus::Invalid
        };
        let order = a.order.clone();
        self.update_order(dir, &order);
    }

    /// The authority issues the certificate of a processing order.
    fn issue(&mut self, dir: &str, url: &str) {
        let now = self.now;
        let lifetime = if self.calm {
            90 * DAY
        } else {
            self.lifetimes[self.rng.below(self.lifetimes.len())] * DAY
        };
        let order = self.auth[dir].orders[url].clone();
        let Some(mut key) = order.csr_key.clone() else {
            return;
        };
        let mut names = order.names.clone();
        let mut not_before = now - 3_600;
        let mut not_after = not_before + lifetime;
        let mut good = true;
        let mut garbage = false;
        let mode = if self.calm { 99 } else { self.rng.below(100) };
        match mode {
            0 => {
                let other = pool_keys()
                    .iter()
                    .filter_map(|k| spki_of_pkcs8(k))
                    .find(|k| k.bits != key.bits)
                    .unwrap();
                key = other;
                good = false;
            }
            1 => {
                names.retain(|n| n != HOST);
                if names.is_empty() {
                    names.push("other.example.org".into());
                }
                good = false;
            }
            2 => {
                not_before = now - 100 * DAY;
                not_after = now - DAY;
                good = false;
            }
            3 => {
                garbage = true;
                good = false;
            }
            _ => {}
        }
        if !good {
            self.stats.bad_issued += 1;
        }
        let pem = if garbage {
            "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n".to_string()
        } else {
            let mut params = CertificateParams::new(names.clone()).unwrap();
            params.not_before = time(not_before);
            params.not_after = time(not_after);
            let cert = params.signed_by(&key, &ca().issuer).unwrap();
            let (start, end) = if self.rng.chance(0.7) {
                let start = not_before + lifetime * 60 / 100;
                (start, start + lifetime * 5 / 100)
            } else {
                let start = not_before + lifetime * 75 / 100;
                (start, start + lifetime * 5 / 100)
            };
            self.auth.get_mut(dir).expect("dir").certs.insert(
                cert.der().to_vec(),
                ACert {
                    dir: dir.to_string(),
                    order: url.to_string(),
                    good,
                    key_bits: key.bits.clone(),
                    names: names.clone(),
                    not_before,
                    not_after,
                    window: (start, end),
                },
            );
            format!("{}{}", cert.pem(), ca().pem)
        };
        let order = self
            .auth
            .get_mut(dir)
            .expect("dir")
            .orders
            .get_mut(url)
            .expect("order");
        order.status = OrderStatus::Valid;
        order.pem = Some(pem);
        self.log(format!(
            "authority issues {url} ({} days, good: {good})",
            lifetime / DAY
        ));
    }

    // -- Answers arrive ----------------------------------------------------

    /// An answer reaches its caller now: what the caller learns.
    fn delivered(&mut self, id: u64, reply: &Reply) {
        let Some(op) = self.ops.get(&id) else { return };
        if !self.alive(op.node, op.inc) {
            return;
        }
        let (node, call, label) = (op.node, op.call.clone(), op.label);
        let now = self.now;
        // What the node now knows is final (rule 6).
        let mut final_tokens = Vec::new();
        match reply {
            Reply::Authz(a) if a.status != AuthzStatus::Pending => {
                final_tokens.extend(a.challenges.iter().map(|c| c.token.clone()));
            }
            Reply::Order(o) if o.status != OrderStatus::Pending => {
                for authz_url in &o.authorizations {
                    if let Some(a) = self.auth.values().find_map(|a| a.authzs.get(authz_url)) {
                        final_tokens.extend(a.challenges.iter().map(|c| c.token.clone()));
                    }
                }
            }
            _ => {}
        }
        self.nodes[node].known_final.extend(final_tokens);
        // The latest answer about an order decides when to poll it.
        let latest = match reply {
            Reply::Order(o) => Some((o.url.clone(), o.retry_after)),
            Reply::Authz(a) => Some((a.url.clone(), a.retry_after)),
            _ => None,
        };
        if let Some((url, retry_after)) = latest {
            match retry_after {
                Some(at) => self.nodes[node].poll_not_before.insert(url, at),
                None => self.nodes[node].poll_not_before.remove(&url),
            };
        }
        if let Some(key) = call.key() {
            let transient = match reply {
                Reply::Acme(AcmeError::Transport(_) | AcmeError::Timeout) => Some(None),
                Reply::Acme(AcmeError::Problem {
                    problem,
                    retry_after,
                }) if is_problem(problem, "badNonce") || is_problem(problem, "serverInternal") => {
                    Some(*retry_after)
                }
                _ => None,
            };
            if let Some(retry_after) = transient {
                let at = (now + RETRY_MIN).max(retry_after.unwrap_or(i64::MIN));
                self.nodes[node].retry_not_before.insert(key, at);
            }
        }

        if let Reply::Window(window) = reply
            && let Call::RenewalInfo { der, .. } = &call
        {
            self.stats.ari_windows += 1;
            let e = self.ari_earliest.entry(der.clone()).or_insert(window.start);
            *e = (*e).min(window.start);
            self.ari_latest
                .insert(der.clone(), (window.start, window.end));
        }

        // A `rateLimited` answer to any request but the ARI lookup: the
        // controller keeps the wait, if it can (it holds the lease and the
        // request's epoch is current).
        if let Reply::Acme(AcmeError::Problem {
            problem,
            retry_after,
        }) = reply
            && is_problem(problem, "rateLimited")
            && !matches!(
                call,
                Call::NewOrder { .. } | Call::RenewalInfo { .. } | Call::Resolve { .. }
            )
            && self.lease_held_by(node, now)
            && label.is_none_or(|l| l == self.epoch())
        {
            self.stats.rate_limited += 1;
            self.rate_limited_answer(&call, *retry_after, now);
        }
        // Rule 7: failures the controller must back off from. Counted
        // only when the controller can record them: the order's epoch is
        // current and the node holds the lease.
        let countable = label == Some(self.epoch()) && self.lease_held_by(node, now);
        if !countable {
            return;
        }
        let order_url = match &call {
            Call::Order { url, .. } | Call::Finalize { url, .. } => Some(url.clone()),
            Call::Authz { dir, url } => self.auth[dir].authzs.get(url).map(|a| a.order.clone()),
            _ => None,
        };
        let failure = match reply {
            Reply::Order(o) => o.status == OrderStatus::Invalid,
            Reply::Authz(a) => a.status == AuthzStatus::Invalid,
            Reply::Acme(AcmeError::Problem { problem, .. }) => {
                matches!(call, Call::Finalize { .. })
                    && !is_problem(problem, "orderNotReady")
                    && !is_problem(problem, "badNonce")
                    && !is_problem(problem, "serverInternal")
                    && !is_problem(problem, "rateLimited")
            }
            _ => false,
        };
        if failure
            && let Some(url) = order_url
            && self.failed_orders.insert(url)
        {
            self.failures_in_row += 1;
            self.stats.failures += 1;
            let expires_in = self.current_cert().map(|c| c.not_after - now);
            let wait = limits::backoff_floor(self.failures_in_row, expires_in);
            self.backoff_until = self.backoff_until.max(now + wait);
            self.last_failure_at = now;
        }
        if let (
            Call::NewOrder { .. },
            Reply::Acme(AcmeError::Problem {
                problem,
                retry_after,
            }),
        ) = (&call, reply)
            && is_problem(problem, "rateLimited")
        {
            self.stats.rate_limited += 1;
            self.rate_limited_answer(&call, *retry_after, now);
        }
    }
}

impl World {
    fn rate_limited_answer(&mut self, call: &Call, retry_after: Option<i64>, now: i64) {
        let Some(dir) = call.dir() else { return };
        let until = retry_after
            .filter(|t| *t > now)
            .unwrap_or(now + limits::RATE_LIMITED_DEFAULT)
            .min(now + limits::RATE_LIMITED_MAX);
        let kept = self.rate_limited.entry(dir.to_string()).or_insert(until);
        *kept = (*kept).max(until);
    }

    /// The waits a process held only in memory are gone (it restarted, or
    /// another node took the lease): what the model expects falls back to
    /// what the store holds.
    fn relax(&mut self) {
        let state = state_of(self);
        // An ACME certificate newer than the state knows ends the backoff
        // (the controller takes it in, see `plan::adopt`).
        let adopted = self.current_cert().is_some_and(|c| {
            c.source == CertSource::Acme && state.cert_generation < Some(c.generation)
        });
        if state.epoch == self.epoch() && !adopted {
            self.backoff_until = state.next_attempt.unwrap_or(i64::MIN);
            self.failures_in_row = state.failures;
        } else {
            // A new epoch, or an install, starts the failure backoff over.
            self.backoff_until = i64::MIN;
            self.failures_in_row = 0;
        }
        // The controller keeps a wait per directory.
        self.rate_limited = state.rate_limited_elsewhere.clone();
        if let (Some(d), Some(t)) = (state.rate_limited_directory, state.rate_limited_until) {
            self.rate_limited.insert(d, t);
        }
        self.log("the model expects only the waits the store holds");
    }
}

fn authz_snapshot(a: &AAuthz) -> AuthzSnapshot {
    AuthzSnapshot {
        url: a.url.clone(),
        name: a.name.clone(),
        status: a.status,
        challenges: a
            .challenges
            .iter()
            .map(|c| ChallengeSnapshot {
                kind: Some(c.kind),
                url: c.url.clone(),
                token: c.token.clone(),
                status: c.status,
                error: c.error.clone(),
            })
            .collect(),
        expires: None,
        retry_after: None,
    }
}

fn reply_short(reply: &Reply) -> String {
    match reply {
        Reply::Opened { new_credentials } => format!("opened {new_credentials:?}"),
        Reply::Order(o) => format!("order {:?}", o.status),
        Reply::Authz(a) => format!("authz {} {:?}", a.name, a.status),
        Reply::Unit => "ok".into(),
        Reply::Pem(_) => "pem".into(),
        Reply::Window(w) => format!("window {}..{}", w.start - T0, w.end - T0),
        Reply::Addresses(a) => format!("{a:?}"),
        Reply::Acme(e) => format!("{e}"),
        Reply::Dns(e) => format!("{e}"),
    }
}

// ---------------------------------------------------------------------------
// Futures of the fakes.

struct OpFuture {
    world: W,
    id: u64,
}

impl Future for OpFuture {
    type Output = Reply;
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Reply> {
        let mut world = lock(&self.world);
        let reply = match world.ops.get_mut(&self.id) {
            Some(op) => match op.stage.clone() {
                Stage::Ready(reply) => {
                    op.stage = Stage::Done;
                    reply
                }
                _ => return Poll::Pending,
            },
            None => return Poll::Pending,
        };
        // The caller learns the answer now, not when it was sent off.
        world.delivered(self.id, &reply);
        Poll::Ready(reply)
    }
}

impl Drop for OpFuture {
    fn drop(&mut self) {
        let mut world = lock(&self.world);
        let now = world.now;
        let mut gave_up = None;
        if let Some(op) = world.ops.get_mut(&self.id)
            && !matches!(op.stage, Stage::Done)
        {
            op.dropped = true;
            gave_up = op.call.key().map(|key| (op.node, op.inc, key));
        }
        // A request given up (its time limit) is retried like one that
        // failed.
        if let Some((node, inc, key)) = gave_up
            && world.alive(node, inc)
        {
            world.nodes[node]
                .retry_not_before
                .insert(key, now + RETRY_MIN);
        }
    }
}

struct SleepFuture {
    world: W,
    node: usize,
    id: u64,
    at: i64,
    wakes: u64,
}

impl Future for SleepFuture {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let world = lock(&self.world);
        if world.now >= self.at || world.nodes[self.node].wakes != self.wakes {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }
}

impl Drop for SleepFuture {
    fn drop(&mut self) {
        let mut world = lock(&self.world);
        world.nodes[self.node].sleeps.remove(&self.id);
    }
}

// ---------------------------------------------------------------------------
// The fakes, one set per node incarnation.

#[derive(Clone)]
struct Handle {
    world: W,
    node: usize,
    inc: u64,
}

impl Handle {
    fn lock(&self) -> MutexGuard<'_, World> {
        let mut world = lock(&self.world);
        if self.node < NODES {
            world.nodes[self.node].store_calls_this_poll += 1;
        }
        world
    }

    fn is_admin(&self) -> bool {
        self.node >= NODES
    }

    async fn call(&self, call: Call) -> Reply {
        let id = lock(&self.world).register(self.node, self.inc, call);
        OpFuture {
            world: self.world.clone(),
            id,
        }
        .await
    }

    /// A store failure that happens before the write (reads) or, for
    /// writes, after it committed.
    fn flaky(world: &mut World, p: f64) -> bool {
        !world.calm && world.rng.chance(p)
    }
}

fn backend() -> StoreError {
    StoreError::Backend("injected".into())
}

#[async_trait]
impl TlsStore for Handle {
    async fn tls_settings(&self) -> rp_store::Result<Option<TlsSettings>> {
        let mut world = self.lock();
        if !self.is_admin() && Handle::flaky(&mut world, 0.005) {
            return Err(backend());
        }
        let settings = world.settings.clone();
        if !self.is_admin() && world.alive(self.node, self.inc) {
            let epoch = world.epoch();
            let view = &mut world.nodes[self.node];
            view.observed_epoch = view.observed_epoch.max(epoch);
        }
        Ok(settings)
    }

    async fn put_tls_settings(
        &self,
        update: TlsSettingsUpdate,
        now: i64,
    ) -> rp_store::Result<SettingsWritten> {
        let mut world = self.lock();
        let eab = match update.eab {
            EabUpdate::Set(eab) => Some(eab),
            EabUpdate::Clear => None,
            EabUpdate::Keep => world
                .settings
                .as_ref()
                .filter(|s| s.directory_url == update.directory_url)
                .and_then(|s| s.eab.clone()),
        };
        if let Some(stored) = world.settings.as_ref().filter(|s| {
            s.source == update.source
                && s.directory_url == update.directory_url
                && s.contact == update.contact
                && s.eab == eab
                && s.challenge == update.challenge
                && s.key_type == update.key_type
                && s.names == update.names
        }) {
            return Ok(SettingsWritten {
                settings: stored.clone(),
                changed: false,
            });
        }
        let epoch = world.epoch() + 1;
        let settings = TlsSettings {
            source: update.source,
            epoch,
            directory_url: update.directory_url,
            contact: update.contact,
            eab,
            challenge: update.challenge,
            key_type: update.key_type,
            names: update.names,
            renew_requested_at: world.settings.as_ref().and_then(|s| s.renew_requested_at),
            updated_at: now,
        };
        world.settings = Some(settings.clone());
        world.epoch_bumped();
        Ok(SettingsWritten {
            settings,
            changed: true,
        })
    }

    async fn request_renewal(&self, now: i64) -> rp_store::Result<()> {
        let mut world = self.lock();
        world.press(now);
        Ok(())
    }

    async fn clear_renewal_request(&self, requested_at: i64) -> rp_store::Result<()> {
        let mut world = self.lock();
        if let Some(s) = world.settings.as_ref()
            && s.renew_requested_at == Some(requested_at)
        {
            // Only an ACME certificate installed after the press, in event
            // order, answers it: one installed in the same second but
            // before the press does not.
            let pressed = world
                .presses
                .iter()
                .rev()
                .find(|(_, at)| *at == requested_at)
                .map(|(order, _)| *order);
            if let Some(pressed) = pressed
                && !world
                    .acme_installs
                    .iter()
                    .any(|(order, _)| *order > pressed)
            {
                world.violate(
                    "renew-now",
                    format!("the press at {requested_at} was cleared, unanswered"),
                );
            }
            if let Some(s) = world.settings.as_mut() {
                s.renew_requested_at = None;
            }
        }
        Ok(())
    }

    async fn acme_account(&self, directory_url: &str) -> rp_store::Result<Option<String>> {
        let world = self.lock();
        Ok(world.accounts.get(directory_url).cloned())
    }

    async fn put_acme_account(
        &self,
        directory_url: &str,
        credentials: &str,
        _now: i64,
    ) -> rp_store::Result<String> {
        let mut world = self.lock();
        if world.fail_put_account {
            return Err(backend());
        }
        // Another node stored its account first (the direct tests).
        if let Some(other) = world.account_race.take() {
            world.accounts.insert(directory_url.to_string(), other);
        }
        Ok(world
            .accounts
            .entry(directory_url.to_string())
            .or_insert_with(|| credentials.to_string())
            .clone())
    }

    async fn tls_keys(&self) -> rp_store::Result<Vec<TlsKey>> {
        let mut world = self.lock();
        if !self.is_admin() && Handle::flaky(&mut world, 0.005) {
            return Err(backend());
        }
        Ok(world.keys.clone())
    }

    async fn add_tls_key(
        &self,
        key_type: KeyType,
        pkcs8: &[u8],
        state: KeyState,
        now: i64,
    ) -> rp_store::Result<TlsKey> {
        let mut world = self.lock();
        if world.keys.iter().any(|k| k.state == state) {
            return Err(StoreError::Conflict("tls_key"));
        }
        if state == KeyState::Current && !self.is_admin() && world.current_cert().is_some() {
            // Rule 10: a node makes a key only when there is none at all
            // (the placeholder's key is Current).
            let any_current = world.keys.iter().any(|k| k.state == KeyState::Current);
            if any_current {
                world.violate("10", "a node replaced the Current key");
            }
        }
        let key = TlsKey {
            id: world.next_key,
            key_type,
            pkcs8: pkcs8.to_vec(),
            state,
            created_at: now,
            first_seen_in_dns: None,
            rrset_ttl_at_staging: None,
            last_absent_at: None,
        };
        world.next_key += 1;
        world.keys.push(key.clone());
        let line = format!("key {} added as {state:?} by node{}", key.id, self.node);
        world.log(line);
        Ok(key)
    }

    async fn stage_tls_key(
        &self,
        key_type: KeyType,
        pkcs8: &[u8],
        rrset_ttl: Option<i64>,
        now: i64,
    ) -> rp_store::Result<TlsKey> {
        let key = self
            .add_tls_key(key_type, pkcs8, KeyState::Next, now)
            .await?;
        let mut world = self.lock();
        let stored = world.keys.iter_mut().find(|k| k.id == key.id).expect("key");
        stored.rrset_ttl_at_staging = rrset_ttl;
        Ok(stored.clone())
    }

    async fn switch_tls_key(
        &self,
        expected_next: i64,
        expected_seen: Option<i64>,
        now: i64,
    ) -> rp_store::Result<TlsSettings> {
        let mut world = self.lock();
        match world.keys.iter().find(|k| k.state == KeyState::Next) {
            None => return Err(StoreError::NotFound("tls_key")),
            Some(next) if next.id != expected_next => return Err(StoreError::Conflict("tls_key")),
            Some(next) if next.first_seen_in_dns != expected_seen => {
                return Err(StoreError::Conflict("tls_key_seen"));
            }
            Some(_) => {}
        }
        // "Renew now" with the switch, as the store does.
        world.press(now);
        for key in &mut world.keys {
            key.state = match key.state {
                KeyState::Current => KeyState::Retired,
                KeyState::Next => KeyState::Current,
                KeyState::Retired => KeyState::Retired,
            };
        }
        let settings = world.settings.as_mut().expect("settings");
        settings.epoch += 1;
        let settings = settings.clone();
        world.epoch_bumped();
        Ok(settings)
    }

    async fn drop_next_tls_key(&self, expected_next: i64) -> rp_store::Result<()> {
        let mut world = self.lock();
        match world.keys.iter().find(|k| k.state == KeyState::Next) {
            None => return Err(StoreError::NotFound("tls_key")),
            Some(next) if next.id != expected_next => return Err(StoreError::Conflict("tls_key")),
            Some(_) => {}
        }
        world.keys.retain(|k| k.state != KeyState::Next);
        Ok(())
    }

    async fn forget_tls_key_seen(&self, key_id: i64, absent_at: i64) -> rp_store::Result<()> {
        let mut world = self.lock();
        for key in &mut world.keys {
            if key.id == key_id {
                key.last_absent_at = key.last_absent_at.max(Some(absent_at));
                if key.first_seen_in_dns.is_some_and(|seen| seen <= absent_at) {
                    key.first_seen_in_dns = None;
                }
            }
        }
        Ok(())
    }

    async fn mark_tls_key_seen(&self, key_id: i64, at: i64) -> rp_store::Result<Option<i64>> {
        let mut world = self.lock();
        let mut stored = None;
        for key in &mut world.keys {
            if key.id == key_id {
                // Refused at or before the latest absence (rule 8).
                if key.first_seen_in_dns.is_none()
                    && !key.last_absent_at.is_some_and(|absent| at <= absent)
                {
                    key.first_seen_in_dns = Some(at);
                }
                stored = key.first_seen_in_dns;
            }
        }
        Ok(stored)
    }

    async fn current_certificate(&self) -> rp_store::Result<Option<StoredCertificate>> {
        let mut world = self.lock();
        if !self.is_admin() && Handle::flaky(&mut world, 0.005) {
            return Err(backend());
        }
        Ok(world.current_cert().cloned())
    }

    async fn certificate_generation(&self) -> rp_store::Result<Option<i64>> {
        let world = self.lock();
        Ok(world.current_cert().map(|c| c.generation))
    }

    async fn install_acme_certificate(
        &self,
        guard: &LeaseGuard,
        certificate: NewCertificate,
    ) -> rp_store::Result<Option<i64>> {
        let mut world = self.lock();
        let node = self.node;
        if world.fail_install {
            return Err(backend());
        }
        if guard.now != world.now {
            let line = format!(
                "node{node} installed with a guard of time {}",
                guard.now - T0
            );
            world.violate("3", line);
        }
        if !world.guard_holds(guard) {
            world.log(format!("node{node} install refused by the guard"));
            if guard.epoch != world.epoch() && world.alive(node, self.inc) {
                let epoch = world.epoch();
                world.nodes[node].observed_epoch = epoch;
            }
            return Ok(None);
        }
        // Rules 1, 4 and 10, at the moment of the install.
        let now = world.now;
        let der = x509::parse_chain(&certificate.chain_pem)
            .ok()
            .and_then(|i| i.chain.into_iter().next());
        let record = der.as_ref().and_then(|d| world.find_cert(d).cloned());
        match &record {
            None => world.violate(
                "1",
                format!("node{node} installed a chain the authority never issued"),
            ),
            Some(r) => {
                if !r.good {
                    world.violate(
                        "1",
                        format!("node{node} installed a bad certificate of {}", r.order),
                    );
                }
                if !(r.not_before <= now && now < r.not_after) {
                    world.violate(
                        "1",
                        format!("node{node} installed a certificate not valid now"),
                    );
                }
                if !r.names.iter().any(|n| n == HOST) {
                    world.violate(
                        "1",
                        format!("node{node} installed a certificate without the hostname"),
                    );
                }
                if world.bits_of_key(certificate.key_id).as_ref() != Some(&r.key_bits) {
                    world.violate(
                        "1",
                        format!(
                            "node{node} installed a certificate whose key is not key {}",
                            certificate.key_id
                        ),
                    );
                }
                let order_names: Option<BTreeSet<String>> = world
                    .find_order(&r.order)
                    .map(|o| o.names.iter().cloned().collect());
                if world.alive(node, self.inc) && order_names != world.nodes[node].wanted {
                    let wanted = world.nodes[node].wanted.clone();
                    world.violate("4", format!("node{node} installed an order for {order_names:?}, its preflight chose {wanted:?}"));
                }
                let label = world.find_order(&r.order).map(|o| o.label);
                let epoch = world.epoch();
                if label != Some(epoch) {
                    world.violate("4", format!("node{node} installed the certificate of an order of epoch {label:?} at epoch {epoch}"));
                }
            }
        }
        if let Some(der) = &der
            && world.certs.iter().any(|c| {
                x509::parse_chain(&c.chain_pem)
                    .ok()
                    .and_then(|i| i.chain.into_iter().next())
                    .as_ref()
                    == Some(der)
            })
        {
            world.violate(
                "2",
                format!("node{node} installed a certificate installed before"),
            );
        }
        if world.current_key().map(|k| k.id) != Some(certificate.key_id) {
            world.violate(
                "10",
                format!("node{node} installed a certificate for a key that is not Current"),
            );
        }
        let generation = world.next_generation;
        world.next_generation += 1;
        let renewal = world
            .current_cert()
            .is_some_and(|c| c.source == CertSource::Acme);
        world.events += 1;
        let order = world.events;
        world.acme_installs.push((order, generation));
        world.certs.push(StoredCertificate {
            generation,
            source: CertSource::Acme,
            key_id: certificate.key_id,
            chain_pem: certificate.chain_pem,
            names: certificate.names,
            not_before: certificate.not_before,
            not_after: certificate.not_after,
            installed_at: now,
        });
        world.stats.installs += 1;
        if renewal {
            world.stats.renewals += 1;
        }
        world.failures_in_row = 0;
        world.backoff_until = i64::MIN;
        world.log(format!("node{node} installed generation {generation}"));
        if world.alive(node, self.inc) {
            world.nodes[node].last_install = Some(generation);
        }
        if Handle::flaky(&mut world, 0.02) {
            world.log("the install committed but its answer failed");
            return Err(backend());
        }
        if world.alive(node, self.inc) {
            world.nodes[node].unannounced = Some(generation);
        }
        Ok(Some(generation))
    }

    async fn install_placeholder(
        &self,
        certificate: NewCertificate,
        now: i64,
    ) -> rp_store::Result<Option<i64>> {
        {
            let mut world = self.lock();
            // The direct tests: an upload commits just before.
            if let Some(upload) = world.upload_before_placeholder.take() {
                let generation = world.next_generation;
                world.next_generation += 1;
                world.certs.push(StoredCertificate {
                    generation,
                    ..upload
                });
            }
            // Checked and installed in one step, as under the store's lock.
            if world.current_cert().is_some() {
                return Ok(None);
            }
        }
        self.install_certificate(certificate, now).await.map(Some)
    }

    async fn install_certificate(
        &self,
        certificate: NewCertificate,
        now: i64,
    ) -> rp_store::Result<i64> {
        let mut world = self.lock();
        if !self.is_admin() {
            let node = self.node;
            world.violate(
                "3",
                format!("node{node} installed a certificate without a guard"),
            );
        }
        let generation = world.next_generation;
        world.next_generation += 1;
        if certificate.source == CertSource::Uploaded
            && let Some(settings) = world.settings.as_mut()
        {
            settings.source = CertSource::Uploaded;
            settings.epoch += 1;
            world.epoch_bumped();
        }
        world.certs.push(StoredCertificate {
            generation,
            source: certificate.source,
            key_id: certificate.key_id,
            chain_pem: certificate.chain_pem,
            names: certificate.names,
            not_before: certificate.not_before,
            not_after: certificate.not_after,
            installed_at: now,
        });
        Ok(generation)
    }

    async fn acme_state(&self) -> rp_store::Result<Option<String>> {
        let mut world = self.lock();
        if !self.is_admin() && Handle::flaky(&mut world, 0.005) {
            return Err(backend());
        }
        Ok(world.state_json.clone())
    }

    async fn save_acme_state(&self, guard: &LeaseGuard, state: &str) -> rp_store::Result<bool> {
        let mut world = self.lock();
        let node = self.node;
        if guard.now != world.now {
            let line = format!("node{node} wrote with a guard of time {}", guard.now - T0);
            world.violate("3", line);
        }
        let lost = world.fail_next_save == Some(false)
            || world.fail_saves > 0
            || (!world.calm && world.rng.chance(0.005));
        world.fail_saves = world.fail_saves.saturating_sub(1);
        if lost {
            // The controller holds what it meant to write in memory: the
            // model expects the waits it learnt only while that process
            // lives and holds the lease (see `relax`).
            if world.alive(node, self.inc) {
                world.nodes[node].unwritten = true;
            }
            world.stats.lost_writes += 1;
            world.fail_next_save = None;
            world.log(format!(
                "node{node}: the state write fails before it commits"
            ));
            return Err(backend());
        }
        if !world.guard_holds(guard) {
            // Refused: what it meant to write lives only in its memory.
            if world.alive(node, self.inc) {
                world.nodes[node].unwritten = true;
            }
            if guard.epoch != world.epoch() && world.alive(node, self.inc) {
                let epoch = world.epoch();
                world.nodes[node].observed_epoch = epoch;
            }
            return Ok(false);
        }
        world.check_state_write(node, state);
        world.state_json = Some(state.to_string());
        if world.alive(node, self.inc) {
            let now = world.now;
            world.nodes[node].last_write_at = now;
        }
        if world.alive(node, self.inc) {
            world.nodes[node].unwritten = false;
        }
        let slow = match world.slow_save.take() {
            Some(d) => Some(d),
            None if !world.calm && world.rng.chance(0.003) => Some(world.rng.range(100, 400)),
            None if !world.calm && world.rng.chance(0.02) => Some(world.rng.range(1, WRITE_LIMIT)),
            None => None,
        };
        if let Some(d) = slow {
            world.now += d;
            world.log(format!("node{node}: the state write's answer takes {d}s"));
        }
        if world.fail_next_save == Some(true) {
            world.fail_next_save = None;
            world.log(format!(
                "node{node}: the state write commits, its answer fails"
            ));
            return Err(backend());
        }
        if Handle::flaky(&mut world, 0.01) {
            return Err(backend());
        }
        Ok(true)
    }

    async fn put_challenge(
        &self,
        guard: &LeaseGuard,
        challenge: StoredChallenge,
    ) -> rp_store::Result<bool> {
        let mut world = self.lock();
        if Handle::flaky(&mut world, 0.005) {
            return Err(backend());
        }
        if !world.guard_holds(guard) {
            if guard.epoch != world.epoch() && world.alive(self.node, self.inc) {
                let epoch = world.epoch();
                world.nodes[self.node].observed_epoch = epoch;
            }
            return Ok(false);
        }
        world.check_publish(self.node, &challenge);
        if world.alive(self.node, self.inc) {
            world.nodes[self.node].attempt_deadline = Some(challenge.expires_at);
        }
        world.remove_failed.remove(&challenge.token);
        let key = (
            challenge.name.clone(),
            challenge.kind.as_str(),
            challenge.token.clone(),
        );
        world.rows.insert(
            key,
            Row {
                challenge,
                publisher: (self.node, self.inc),
            },
        );
        if Handle::flaky(&mut world, 0.01) {
            return Err(backend());
        }
        Ok(true)
    }

    async fn withdraw_challenge(
        &self,
        guard: &LeaseGuard,
        name: &str,
        kind: ChallengeKind,
        token: &str,
    ) -> rp_store::Result<bool> {
        let node = self.node;
        let hang = {
            let mut world = self.lock();
            if guard.now != world.now {
                world.violate(
                    "3",
                    format!("node{node} withdrew with a guard of another time"),
                );
            }
            // Rule 9: no delete is started past the node's own lease or its
            // attempt's deadline (docs/acme.md 6).
            if world.alive(node, self.inc) {
                let view = &world.nodes[node];
                let budget = view
                    .attempt_deadline
                    .map_or(view.lease_until, |d| d.min(view.lease_until));
                if guard.now >= budget {
                    let late = guard.now - budget;
                    world.violate(
                        "9",
                        format!(
                            "node{node} started a withdrawal {late}s past its lease or deadline"
                        ),
                    );
                }
            }
            if world.hang_withdraws {
                // Unanswered, and cancelled by the controller: like a
                // failed withdrawal, the row is left to its expiry.
                world.remove_failed.insert(token.to_string());
                if world.hung.is_none() {
                    let view = &world.nodes[node];
                    world.hung = Some((view.lease_until, view.attempt_deadline));
                }
            }
            world.hang_withdraws
        };
        if hang {
            std::future::pending::<()>().await;
        }
        let mut world = self.lock();
        // The answer may take long (a lock wait, a stalled connection):
        // the lease can run out meanwhile.
        let slow = match world.slow_withdraw.take() {
            Some(d) => Some(d),
            None if !world.calm && world.rng.chance(0.01) => Some(world.rng.range(1, 400)),
            None => None,
        };
        // The direct tests: the lease passed to another node, which
        // published the same token again, just before this delete runs.
        if world.steal_before_withdraw {
            world.steal_before_withdraw = false;
            let until = world.now + 600;
            world.lease = Some(("node1".into(), until));
            if let Some(row) =
                world
                    .rows
                    .get_mut(&(name.to_string(), kind.as_str(), token.to_string()))
            {
                row.publisher = (1, 0);
            }
        }
        if Handle::flaky(&mut world, 0.01) {
            world.remove_failed.insert(token.to_string());
            return Err(backend());
        }
        // The lease, in the delete's transaction; not the epoch.
        let holds = world
            .lease
            .as_ref()
            .is_some_and(|(owner, until)| *owner == guard.owner && *until > guard.now);
        if holds {
            world
                .rows
                .remove(&(name.to_string(), kind.as_str(), token.to_string()));
        }
        if let Some(d) = slow {
            world.now += d;
            let node = self.node;
            world.log(format!("node{node}: the withdrawal's answer takes {d}s"));
        }
        Ok(holds)
    }

    async fn remove_challenge(
        &self,
        name: &str,
        kind: ChallengeKind,
        token: &str,
    ) -> rp_store::Result<()> {
        let mut world = self.lock();
        if Handle::flaky(&mut world, 0.01) {
            world.remove_failed.insert(token.to_string());
            return Err(backend());
        }
        world
            .rows
            .remove(&(name.to_string(), kind.as_str(), token.to_string()));
        Ok(())
    }

    async fn challenges_for(
        &self,
        name: &str,
        kind: ChallengeKind,
        now: i64,
    ) -> rp_store::Result<Vec<StoredChallenge>> {
        let world = self.lock();
        let epoch = world.epoch();
        Ok(world
            .rows
            .values()
            .map(|r| &r.challenge)
            .filter(|c| c.name == name && c.kind == kind && c.epoch == epoch && c.expires_at > now)
            .cloned()
            .collect())
    }

    async fn http_challenge(
        &self,
        token: &str,
        now: i64,
    ) -> rp_store::Result<Option<StoredChallenge>> {
        let world = self.lock();
        let epoch = world.epoch();
        Ok(world
            .rows
            .values()
            .map(|r| &r.challenge)
            .find(|c| c.token == token && c.epoch == epoch && c.expires_at > now)
            .cloned())
    }

    async fn purge_challenges(&self, now: i64) -> rp_store::Result<u64> {
        let mut world = self.lock();
        let epoch = world.epoch();
        let before = world.rows.len();
        world
            .rows
            .retain(|_, r| r.challenge.epoch == epoch && r.challenge.expires_at > now);
        Ok((before - world.rows.len()) as u64)
    }
}

impl World {
    /// Rules 5 and 6 when an answer is published to the store.
    fn check_publish(&mut self, node: usize, challenge: &StoredChallenge) {
        let token = challenge.token.clone();
        // Rule 6: an answer expires with its attempt.
        if challenge.expires_at > self.now + ORDER_DEADLINE {
            self.violate(
                "6",
                format!("node{node} stored {token} past its attempt's deadline"),
            );
        }
        let expected = self.expected_key_auth(&token);
        let settings_kind = self.settings.as_ref().map(|s| s.challenge);
        let found = self.tokens.get(&token).and_then(|(dir, authz)| {
            let a = self.auth[dir].authzs.get(authz)?;
            let c = a.challenges.iter().find(|c| c.token == token)?;
            Some((a.name.clone(), a.status, c.kind, c.status))
        });
        match found {
            None => self.violate(
                "5",
                format!("node{node} published an unknown token {token}"),
            ),
            Some((name, status, kind, chal_status)) => {
                if name != challenge.name
                    || Some(kind) != settings_kind
                    || kind != challenge.kind
                    || Some(&challenge.key_authorization) != expected.as_ref()
                {
                    self.violate(
                        "5",
                        format!("node{node} published a wrong answer for {name} {token}"),
                    );
                }
                if status != AuthzStatus::Pending
                    || !matches!(
                        chal_status,
                        ChallengeStatus::Pending | ChallengeStatus::Processing
                    )
                {
                    // Allowed only if the node could not know yet.
                    if self.nodes[node].known_final.contains(&token) {
                        self.violate(
                            "6",
                            format!("node{node} published {token} after it saw it final"),
                        );
                    }
                }
            }
        }
    }

    /// Rule 8 when the controller's state is written.
    fn check_state_write(&mut self, node: usize, json: &str) {
        let Ok(new) = serde_json::from_str::<AcmeState>(json) else {
            self.violate("8", format!("node{node} wrote unreadable state"));
            return;
        };
        let old = self
            .state_json
            .as_deref()
            .and_then(|j| serde_json::from_str::<AcmeState>(j).ok())
            .unwrap_or_default();
        // A name is marked failed only after the authority said so.
        for (name, left) in &new.left_out {
            if left.reason == VALIDATION_FAILED
                && !old
                    .left_out
                    .get(name)
                    .is_some_and(|o| o.reason == VALIDATION_FAILED)
            {
                let invalid = self.auth.values().any(|a| {
                    a.authzs
                        .values()
                        .any(|z| z.name == *name && z.status == AuthzStatus::Invalid)
                });
                if !invalid {
                    self.violate(
                        "8",
                        format!("node{node} marked {name} failed without an invalid authorization"),
                    );
                }
            }
            if name == HOST {
                self.violate("4", format!("node{node} left the hostname out"));
            }
        }
        let now = self.now;
        // docs/acme.md 4: names left out come back at the documented
        // times, and a new epoch puts them all back.
        for (name, left) in &new.left_out {
            if new.epoch == self.epoch() && left.since < self.epoch_changed_at {
                self.violate(
                    "4",
                    format!("node{node} kept {name} left out across a new epoch"),
                );
            }
            let fresh = old.left_out.get(name) != Some(left);
            if !fresh {
                continue;
            }
            let limit = if left.reason == rp_acme::plan::DNS_FAILED {
                DNS_FAILED_FOR
            } else {
                rp_acme::plan::LEFT_OUT_FOR
            };
            if left.until.is_none_or(|until| until - left.since > limit) {
                self.violate(
                    "4",
                    format!("node{node} left {name} out for too long ({})", left.reason),
                );
            }
        }
        // Rule 7: near expiry, a failure waits at most an hour (plus the
        // jitter), unless a rateLimited wait or the counters say longer.
        // (Not after a store error: an install may have committed that the
        // controller does not know about yet.)
        if new.failures > old.failures
            && new.epoch == old.epoch
            && new.last_error.as_ref().is_none_or(|e| e.code != "store.failed")
            // (Nor when a wait held in memory, from a write that failed,
            // goes in now.)
            && !self.nodes[node].unwritten
            && let Some(cert) = self.current_cert()
            && cert.not_after - now < limits::URGENT_WITHIN
            && let Some(next) = new.next_attempt
        {
            let counters = limits::next_order_allowed(&new.attempts, now);
            let rate = new.rate_limited_until.unwrap_or(i64::MIN);
            let cap = now + limits::URGENT_BACKOFF + limits::URGENT_BACKOFF / 10 + 1;
            let before = old.next_attempt.unwrap_or(i64::MIN);
            if next > cap.max(counters).max(rate).max(before) {
                self.violate(
                    "7",
                    format!(
                        "node{node} waits {}s after a failure near expiry (failures {}, before {:?}, expires in {})",
                        next - now,
                        new.failures,
                        old.next_attempt.map(|t| t - now),
                        cert.not_after - now
                    ),
                );
            }
        }
        // docs/acme.md 5.2: the renewal time honours the ARI window the
        // authority gave for that certificate.
        if new.renew_at != old.renew_at
            && let (Some(at), Some(generation)) = (new.renew_at, new.renew_for_generation)
            && let Some(cert) = self.certs.iter().find(|c| c.generation == generation)
            && let Some(der) = x509::parse_chain(&cert.chain_pem)
                .ok()
                .and_then(|i| i.chain.into_iter().next())
            && let Some((_, end)) = self.ari_latest.get(&der).copied()
            && at > end.max(now)
        {
            self.violate(
                "11",
                format!("node{node} renews {}s after the ARI window ends", at - end),
            );
        }
        // An install (written, or taken in) ends the failure backoff and
        // the error, and records where the certificate came from.
        if new.cert_generation != old.cert_generation
            && let Some(generation) = new.cert_generation
        {
            // (A failure after it, in the same step, starts the count
            // again: a store error, or the DNS look of settings that
            // changed once a lost install was taken in.)
            let installed_at = self
                .certs
                .iter()
                .find(|c| c.generation == generation)
                .map(|c| c.installed_at);
            let after = new.last_error.as_ref().is_some_and(|e| {
                e.code == "store.failed"
                    || (new.failures == 1 && installed_at.is_some_and(|t| e.at >= t))
            });
            if (new.failures != 0 || new.last_error.is_some()) && !after {
                self.violate(
                    "7",
                    format!(
                        "node{node} kept a failure after the install of generation {generation}"
                    ),
                );
            }
            let directory = self
                .certs
                .iter()
                .find(|c| c.generation == generation)
                .and_then(|c| x509::parse_chain(&c.chain_pem).ok())
                .and_then(|i| i.chain.into_iter().next())
                .and_then(|der| self.find_cert(&der).map(|r| r.dir.clone()));
            if directory.is_some() && new.cert_directory != directory {
                self.violate("11", format!("node{node} recorded generation {generation} from {:?}, it came from {directory:?}", new.cert_directory));
            }
        }
        // A name is left out as refused only after the authority refused it.
        for (name, left) in &new.left_out {
            if left.reason == rp_acme::plan::IDENTIFIER_REFUSED
                && old.left_out.get(name) != Some(left)
                && !self.ever_refused.contains(name)
            {
                self.violate(
                    "8",
                    format!("node{node} left {name} out as refused, never refused"),
                );
            }
        }
        // Rule 7: the counters are never lost while they count.
        for t in old.attempts.iter().filter(|t| **t > now - DAY) {
            if !new.attempts.contains(t) {
                self.violate(
                    "7",
                    format!("node{node} lost the order attempt of {}", t - T0),
                );
            }
        }
        // An issuance may move later (a send again), never away.
        let sets: BTreeSet<&Vec<String>> = old.issued.iter().map(|(_, n)| n).collect();
        for set in sets {
            let times = |state: &AcmeState| {
                let mut t: Vec<i64> = state
                    .issued
                    .iter()
                    .filter(|(t, n)| n == set && *t > now - 7 * DAY)
                    .map(|(t, _)| *t)
                    .collect();
                t.sort_unstable();
                t
            };
            let (before, after) = (times(&old), times(&new));
            let kept = after.len() >= before.len()
                && before
                    .iter()
                    .rev()
                    .zip(after.iter().rev())
                    .all(|(b, a)| a >= b);
            if !kept {
                self.violate("7", format!("node{node} lost an issuance of {set:?}"));
            }
        }
        let directory = self.settings.as_ref().and_then(|s| s.directory_url.clone());
        if old.rate_limited_until.is_some_and(|t| t > now)
            && old.rate_limited_directory == directory
            && new.rate_limited_until
                < old
                    .rate_limited_until
                    .map(|t| t.min(now + limits::RATE_LIMITED_MAX))
        {
            self.violate("7", format!("node{node} shortened the rateLimited wait"));
        }
        // The names this node's preflight chose (docs/acme.md 4).
        if let Some(settings) = &self.settings {
            let mut wanted: BTreeSet<String> = settings
                .names
                .iter()
                .map(|n| n.to_ascii_lowercase())
                .filter(|n| !new.left_out.contains_key(n))
                .collect();
            wanted.insert(HOST.to_string());
            self.nodes[node].wanted = Some(wanted);
        }
        // The order URL is dropped only for an answer, an install or a
        // new epoch.
        if let Some(url) = &old.order_url
            && new.order_url.as_ref() != Some(url)
        {
            let order = self.find_order(url).cloned();
            let finished = order.as_ref().is_none_or(|o| {
                matches!(o.status, OrderStatus::Valid | OrderStatus::Invalid)
                    || self.now >= o.expires
            });
            let stale = old.order_epoch != Some(new.epoch);
            let replaced = new.order_url.as_ref().is_some_and(|v| {
                let v_names = self.find_order(v).map(|o| limits::name_set(&o.names));
                v_names != order.as_ref().map(|o| limits::name_set(&o.names))
            });
            if !(finished || stale || replaced) {
                self.violate("8", format!("node{node} dropped the live order {url}"));
            }
        }
    }
}

#[async_trait]
impl Leases for Handle {
    async fn claim(&self, name: &str, owner: &str, now: i64, until: i64) -> rp_store::Result<bool> {
        let mut world = self.lock();
        if name != rp_store::tls::ACME_LEASE {
            world.violate("3", format!("lease {name}"));
        }
        if Handle::flaky(&mut world, 0.005) {
            return Err(backend());
        }
        let free = match &world.lease {
            None => true,
            Some((holder, expires)) => *expires <= now || holder == owner,
        };
        if free {
            let others_unwritten = world.nodes.iter().any(|n| n.unwritten && n.name != owner);
            if others_unwritten {
                for n in &mut world.nodes {
                    if n.name != owner {
                        n.unwritten = false;
                    }
                }
                world.relax();
            }
            world.lease = Some((owner.to_string(), until));
            if world.alive(self.node, self.inc) {
                world.nodes[self.node].lease_until = until;
            }
        }
        Ok(free)
    }
}

struct FakeAuthority {
    handle: Handle,
    dir: String,
    account: String,
    info: DirectoryInfo,
}

fn expect<T>(reply: Reply, f: impl FnOnce(Reply) -> Option<T>) -> Result<T, AcmeError> {
    match reply {
        Reply::Acme(e) => Err(e),
        other => f(other).ok_or_else(|| AcmeError::Transport("wrong reply".into())),
    }
}

#[async_trait]
impl Authority for FakeAuthority {
    fn directory(&self) -> &DirectoryInfo {
        &self.info
    }
    fn key_authorization(&self, token: &str) -> String {
        format!("{token}.thumb-{}", self.account)
    }
    async fn new_order(
        &self,
        names: &[String],
        replaces: Option<&[u8]>,
    ) -> Result<OrderSnapshot, AcmeError> {
        let reply = self
            .handle
            .call(Call::NewOrder {
                dir: self.dir.clone(),
                account: self.account.clone(),
                names: names.to_vec(),
                replaces: replaces.map(<[u8]>::to_vec),
            })
            .await;
        expect(reply, |r| match r {
            Reply::Order(o) => Some(o),
            _ => None,
        })
    }
    async fn order(&self, url: &str) -> Result<OrderSnapshot, AcmeError> {
        let reply = self
            .handle
            .call(Call::Order {
                dir: self.dir.clone(),
                url: url.to_string(),
            })
            .await;
        expect(reply, |r| match r {
            Reply::Order(o) => Some(o),
            _ => None,
        })
    }
    async fn authorization(&self, url: &str) -> Result<AuthzSnapshot, AcmeError> {
        let reply = self
            .handle
            .call(Call::Authz {
                dir: self.dir.clone(),
                url: url.to_string(),
            })
            .await;
        expect(reply, |r| match r {
            Reply::Authz(a) => Some(a),
            _ => None,
        })
    }
    async fn challenge_ready(&self, url: &str) -> Result<(), AcmeError> {
        let reply = self
            .handle
            .call(Call::Ready {
                dir: self.dir.clone(),
                url: url.to_string(),
            })
            .await;
        expect(reply, |r| match r {
            Reply::Unit => Some(()),
            _ => None,
        })
    }
    async fn finalize(&self, order_url: &str, csr_der: &[u8]) -> Result<OrderSnapshot, AcmeError> {
        let reply = self
            .handle
            .call(Call::Finalize {
                dir: self.dir.clone(),
                url: order_url.to_string(),
                csr: csr_der.to_vec(),
            })
            .await;
        expect(reply, |r| match r {
            Reply::Order(o) => Some(o),
            _ => None,
        })
    }
    async fn certificate(&self, order_url: &str) -> Result<String, AcmeError> {
        let reply = self
            .handle
            .call(Call::Certificate {
                dir: self.dir.clone(),
                url: order_url.to_string(),
            })
            .await;
        expect(reply, |r| match r {
            Reply::Pem(p) => Some(p),
            _ => None,
        })
    }
    async fn renewal_info(&self, certificate_der: &[u8]) -> Result<RenewalWindow, AcmeError> {
        let reply = self
            .handle
            .call(Call::RenewalInfo {
                dir: self.dir.clone(),
                der: certificate_der.to_vec(),
            })
            .await;
        expect(reply, |r| match r {
            Reply::Window(w) => Some(w),
            _ => None,
        })
    }
}

#[async_trait]
impl Authorities for Handle {
    async fn open(&self, request: &AccountRequest) -> Result<OpenedAccount, AcmeError> {
        let reply = self
            .call(Call::Open {
                dir: request.directory_url.clone(),
                credentials: request.credentials.clone(),
            })
            .await;
        let new_credentials = expect(reply, |r| match r {
            Reply::Opened { new_credentials } => Some(new_credentials),
            _ => None,
        })?;
        let account = new_credentials
            .clone()
            .or_else(|| request.credentials.clone())
            .unwrap_or_default();
        let info = lock(&self.world).auth[&request.directory_url].info.clone();
        Ok(OpenedAccount {
            authority: Arc::new(FakeAuthority {
                handle: self.clone(),
                dir: request.directory_url.clone(),
                account,
                info,
            }),
            new_credentials,
        })
    }
}

#[async_trait]
impl Clock for Handle {
    fn now(&self) -> i64 {
        let mut world = lock(&self.world);
        if self.node < NODES {
            let reads = &mut world.nodes[self.node].clock_reads_this_poll;
            *reads += 1;
            if *reads > 100_000 {
                *reads = 0;
                let node = self.node;
                drop(world);
                panic!("rule 9: node{node} loops without waiting");
            }
        }
        world.now
    }
    async fn sleep_until(&self, at: i64) {
        let (id, wakes) = {
            let mut world = lock(&self.world);
            world.check_withdrawn(self.node, self.inc, "sleep");
            let id = world.next_id;
            world.next_id += 1;
            world.nodes[self.node].sleeps.insert(id, at);
            (id, world.nodes[self.node].wakes)
        };
        SleepFuture {
            world: self.world.clone(),
            node: self.node,
            id,
            at,
            wakes,
        }
        .await
    }
    fn wake(&self) {
        lock(&self.world).nodes[self.node].wakes += 1;
    }
}

#[async_trait]
impl Resolver for Handle {
    async fn addresses(&self, name: &str) -> Result<Vec<IpAddr>, ResolveError> {
        match self
            .call(Call::Resolve {
                name: name.to_string(),
            })
            .await
        {
            Reply::Addresses(a) => Ok(a),
            Reply::Dns(e) => Err(e),
            Reply::Acme(e) => Err(ResolveError::Failed(e.to_string())),
            _ => Err(ResolveError::Failed("wrong reply".into())),
        }
    }
}

impl Responder for Handle {
    fn publish(&self, kind: ChallengeKind, name: &str, token: &str, key_authorization: &str) {
        let mut world = lock(&self.world);
        // Rule 6: the store holds it before the memory does.
        let stored = world
            .rows
            .get(&(name.to_string(), kind.as_str(), token.to_string()))
            .is_some_and(|r| r.challenge.key_authorization == key_authorization);
        if !stored {
            let node = self.node;
            world.violate(
                "6",
                format!("node{node} served {name} {token} from memory before the store had it"),
            );
        }
        if world.alive(self.node, self.inc) {
            world.nodes[self.node].memory.insert(
                (
                    kind.as_str().to_string(),
                    name.to_string(),
                    token.to_string(),
                ),
                key_authorization.to_string(),
            );
        }
    }
    fn withdraw(&self, kind: ChallengeKind, name: &str, token: &str) {
        let mut world = lock(&self.world);
        if world.alive(self.node, self.inc) {
            world.nodes[self.node].memory.remove(&(
                kind.as_str().to_string(),
                name.to_string(),
                token.to_string(),
            ));
        }
    }
}

impl Installed for Handle {
    fn installed(&self, generation: i64) {
        let mut world = lock(&self.world);
        let node = self.node;
        // Rule 2: exactly what the install returned, never going back.
        if !world.alive(node, self.inc) {
            return;
        }
        if world.nodes[node].last_install != Some(generation) {
            let last = world.nodes[node].last_install;
            world.violate(
                "2",
                format!(
                    "node{node} announced generation {generation}, its install returned {last:?}"
                ),
            );
        }
        if world.nodes[node]
            .notified
            .last()
            .is_some_and(|g| *g >= generation)
        {
            world.violate(
                "2",
                format!("node{node} announced generation {generation} after a newer one"),
            );
        }
        world.nodes[node].notified.push(generation);
        world.nodes[node].unannounced = None;
    }
}

// ---------------------------------------------------------------------------
// The driver.

type NodeFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

fn spawn(world: &W, node: usize) -> NodeFuture {
    let inc = {
        let mut w = lock(world);
        w.nodes[node].inc += 1;
        w.nodes[node].inc
    };
    let handle = Handle {
        world: world.clone(),
        node,
        inc,
    };
    let parts = Parts {
        hostname: HOST.to_string(),
        node: format!("node{node}"),
        store: Arc::new(handle.clone()),
        leases: Arc::new(handle.clone()),
        authorities: Arc::new(handle.clone()),
        clock: Arc::new(handle.clone()),
        resolver: Arc::new(handle.clone()),
        responder: Arc::new(handle.clone()),
        installed: Arc::new(handle.clone()),
    };
    let world = world.clone();
    Box::pin(async move {
        let mut controller = Controller::new(parts);
        loop {
            {
                let mut w = lock(&world);
                w.nodes[node].step_order_start = None;
                w.nodes[node].attempt_deadline = None;
                w.nodes[node].steps_this_poll += 1;
                w.nodes[node].poll_not_before.clear();
                w.nodes[node].retry_not_before.clear();
            }
            let step = controller.step().await;
            let busy = {
                let mut w = lock(&world);
                w.step_ended(node, inc, step);
                w.nodes[node].steps_this_poll > 50
            };
            let clock = handle.clone();
            let until = if busy {
                lock(&world).violate("9", format!("node{node} loops without waiting"));
                clock.now() + 1
            } else {
                step.until
            };
            if until > clock.now() {
                clock.sleep_until(until).await;
            }
        }
    })
}

impl World {
    fn step_ended(&mut self, node: usize, inc: u64, step: Step) {
        if !self.alive(node, inc) {
            return;
        }
        self.nodes[node].steps_ended += 1;
        self.nodes[node].last_step_end = self.now;
        self.log(format!(
            "node{node} step: {:?} until {}",
            step.why,
            step.until - T0
        ));
        if step.why == Why::Stale {
            self.stats.stale += 1;
        }
        // Rule 6: an attempt leaves nothing published.
        if !self.nodes[node].memory.is_empty() {
            self.violate(
                "6",
                format!("node{node} ended a step with answers in memory"),
            );
        }
        // An expired row (past the attempt's deadline) is no answer: no
        // lookup returns it, and the node leaves it to the purge.
        let holds = self.lease_held_by(node, self.now);
        let leftover: Vec<String> = self
            .rows
            .values()
            .filter(|r| {
                holds
                    && r.publisher == (node, inc)
                    && r.challenge.expires_at > self.now
                    && !self.remove_failed.contains(&r.challenge.token)
            })
            .map(|r| r.challenge.token.clone())
            .collect();
        if !leftover.is_empty() {
            self.violate(
                "6",
                format!("node{node} ended a step with answers in the store: {leftover:?}"),
            );
        }
        if !holds {
            // Left to their expiry or to the next holder: no longer this
            // node's, also if it takes the lease again later.
            for row in self.rows.values_mut() {
                if row.publisher == (node, inc) {
                    row.publisher = (usize::MAX, 0);
                }
            }
        }
        self.check_withdrawn(node, inc, "step end");
        // Rule 7: every attempt that ends without a certificate writes
        // the time it waits for.
        let state = state_of(self);
        if matches!(step.why, Why::Backoff | Why::Retry)
            && !self.nodes[node].unwritten
            && state.next_attempt.is_none_or(|t| t < step.until)
        {
            self.violate(
                "7",
                format!(
                    "node{node} waits until {} but wrote {:?}",
                    step.until - T0,
                    state.next_attempt.map(|t| t - T0)
                ),
            );
        }
        // The console's phase: Backoff only while something waits.
        if step.why == Why::NotDue
            && state.epoch == self.epoch()
            && !self.nodes[node].unwritten
            && state.phase == rp_acme::Phase::Backoff
            // (A wait that ended while the write was under way still
            // counts: the phase was right when it was written.)
            && state
                .next_attempt
                .is_none_or(|t| t <= self.nodes[node].last_write_at)
            && state
                .rate_limited_until
                .is_none_or(|t| t <= self.nodes[node].last_write_at)
        {
            self.violate(
                "phase",
                format!("node{node} idles with the phase Backoff and nothing waiting"),
            );
        }
        // docs/acme.md 4: an idle node wakes when a left-out name is due
        // back.
        if step.why == Why::NotDue
            && state.epoch == self.epoch()
            && let Some(until) = state
                .left_out
                .values()
                .filter_map(|l| l.until)
                .filter(|until| *until > self.now)
                .min()
            && step.until > until
        {
            self.violate(
                "4",
                format!("node{node} idles past the return of a left-out name"),
            );
        }
        // Rule 11: never idle past the renewal floor.
        if step.why == Why::NotDue
            && self
                .settings
                .as_ref()
                .is_some_and(|s| s.source == CertSource::Acme)
            && let Some(cert) = self.current_cert()
            && cert.source == CertSource::Acme
        {
            let floor = cert.not_after - (cert.not_after - cert.not_before) / 3;
            if step.until > floor {
                let late = step.until - floor;
                self.violate(
                    "11",
                    format!("node{node} idles {late}s past the renewal floor"),
                );
            }
        }
        // The state's own renewal time obeys the floor too.
        if let Some(state) = self
            .state_json
            .as_deref()
            .and_then(|j| serde_json::from_str::<AcmeState>(j).ok())
            && let Some(cert) = self.current_cert()
            && state.renew_for_generation == Some(cert.generation)
            && let Some(at) = state.renew_at
        {
            let floor = cert.not_after - (cert.not_after - cert.not_before) / 3;
            if at > floor {
                self.violate(
                    "11",
                    format!("renewal stored {}s past the floor", at - floor),
                );
            }
        }
    }

    /// Rule 9 after the nodes ran: no request outlives its time limit.
    fn check_time_limits(&mut self) {
        let now = self.now;
        let late: Vec<String> = self
            .ops
            .values()
            .filter(|op| {
                !op.dropped
                    && !matches!(op.stage, Stage::Done)
                    && self.alive(op.node, op.inc)
                    && self.nodes[op.node].paused_until <= now
                    && now - op.sent > REQUEST_TIMEOUT
            })
            .map(|op| {
                format!(
                    "node{} waits {}s for {}",
                    op.node,
                    now - op.sent,
                    op.call.short()
                )
            })
            .collect();
        for line in late {
            self.violate("9", line);
        }
        // Forget what can no longer matter.
        self.ops.retain(|_, op| {
            !(matches!(op.stage, Stage::Done) || (op.dropped && now - op.sent > DAY))
        });
    }

    fn pending(&self, f: impl Fn(&Op) -> bool) -> Vec<u64> {
        self.ops
            .iter()
            .filter(|(_, op)| f(op))
            .map(|(id, _)| *id)
            .collect()
    }

    fn earliest_sleep(&self) -> Option<i64> {
        self.nodes
            .iter()
            .flat_map(|n| n.sleeps.values().copied())
            .filter(|at| *at > self.now)
            .min()
    }

    /// One driver step, except restarts (done outside the lock).
    fn act_randomly(&mut self) -> Option<usize> {
        let in_flight = self
            .ops
            .values()
            .any(|op| !op.dropped && matches!(op.stage, Stage::Sent | Stage::Acted(_)));
        let sent = self.pending(|op| matches!(op.stage, Stage::Sent));
        let acted = self.pending(|op| matches!(op.stage, Stage::Acted(_)));
        let background = self.background_work();
        let chaos = self.chaos;
        let outage = self.now < self.outage_until;
        let mut choices: Vec<(f64, Action)> = Vec::new();
        if !sent.is_empty() && !outage {
            choices.push((30.0, Action::Act));
        }
        if !acted.is_empty() && !outage {
            choices.push((30.0, Action::Deliver));
        }
        if !background.is_empty() {
            choices.push((if in_flight { 10.0 } else { 30.0 }, Action::Background));
        }
        choices.push((10.0, Action::Tick));
        choices.push((
            if in_flight && !outage { 1.0 } else { 40.0 },
            Action::NextTimer,
        ));
        choices.push((0.3 * chaos, Action::Outage));
        choices.push((0.5 * chaos, Action::Pause));
        choices.push((if in_flight { 0.3 } else { 2.0 }, Action::Jump));
        choices.push((2.0 * chaos, Action::Settings));
        choices.push((1.5 * chaos, Action::RenewNow));
        choices.push((1.0 * chaos, Action::Key));
        choices.push((0.4 * chaos, Action::Upload));
        choices.push((1.5 * chaos, Action::Dns));
        choices.push((1.5 * chaos, Action::Validation));
        choices.push((1.5 * chaos, Action::Restart));
        choices.push((0.5 * chaos, Action::Expire));
        choices.push((0.3 * chaos, Action::Revoke));
        choices.push((3.0, Action::Nothing));
        let total: f64 = choices.iter().map(|(w, _)| w).sum();
        let mut x = (self.rng.next() >> 11) as f64 / (1u64 << 53) as f64 * total;
        let mut action = Action::Nothing;
        for (w, a) in choices {
            if x < w {
                action = a;
                break;
            }
            x -= w;
        }
        match action {
            Action::Act => {
                let id = sent[self.rng.below(sent.len())];
                if self.rng.chance(0.04) {
                    self.log(format!("#{id} lost before the authority acted"));
                    let reply = lost_reply(&self.ops[&id].call);
                    self.ops.get_mut(&id).expect("op").stage = Stage::Ready(reply);
                } else {
                    self.act(id);
                }
            }
            Action::Deliver => {
                // Any answer, in any order; some are lost.
                let id = acted[self.rng.below(acted.len())];
                let Stage::Acted(reply) = self.ops[&id].stage.clone() else {
                    unreachable!()
                };
                let reply = if self.rng.chance(0.08) {
                    self.log(format!("#{id} answer lost after the authority acted"));
                    lost_reply(&self.ops[&id].call)
                } else {
                    self.log(format!("#{id} answer arrives: {}", reply_short(&reply)));
                    reply
                };
                self.ops.get_mut(&id).expect("op").stage = Stage::Ready(reply);
            }
            Action::Background => {
                let (dir, url, validate) = background[self.rng.below(background.len())].clone();
                if validate {
                    self.validate(&dir, &url);
                } else {
                    self.issue(&dir, &url);
                }
            }
            Action::Tick => {
                let d = self.rng.range(1, 15);
                self.now += d;
                self.log(format!("+{d}s"));
            }
            Action::NextTimer => match self.earliest_sleep() {
                Some(at) => {
                    self.now = at;
                    self.log("time to the next timer");
                }
                None => self.now += 60,
            },
            Action::Jump => {
                let d = self.rng.range(600, 10 * DAY);
                self.now += d;
                self.log(format!("clock jumps +{d}s"));
            }
            Action::Settings => self.change_settings(),
            Action::RenewNow => {
                let now = self.now;
                if self.settings.is_some() {
                    self.press(now);
                    self.log("renew now");
                    self.wake_some();
                }
            }
            Action::Key => self.stage_or_switch_key(),
            Action::Upload => self.upload(),
            Action::Dns => {
                let name = if self.rng.chance(0.1) {
                    HOST.to_string()
                } else {
                    OPTIONAL[self.rng.below(OPTIONAL.len())].to_string()
                };
                let state = match self.rng.below(5) {
                    0 => Dns::Elsewhere,
                    1 => Dns::Missing,
                    2 => Dns::Flaky,
                    _ => Dns::Here,
                };
                self.log(format!("dns: {name} {state:?}"));
                self.dns.insert(name, state);
            }
            Action::Validation => {
                let name = if self.rng.chance(0.15) {
                    HOST.to_string()
                } else {
                    OPTIONAL[self.rng.below(OPTIONAL.len())].to_string()
                };
                if self.rng.chance(0.3) {
                    if self.refused.remove(&name) {
                        self.log(format!("{name} is no longer refused"));
                    } else {
                        self.log(format!("{name} is refused by the authority"));
                        self.refused.insert(name);
                    }
                } else if self.fails_validation.remove(&name) {
                    self.log(format!("{name} validates again"));
                } else {
                    self.log(format!("{name} fails validation"));
                    self.fails_validation.insert(name);
                }
            }
            Action::Restart => {
                let node = self.rng.below(NODES);
                self.log(format!("node{node} restarts"));
                self.stats.restarts += 1;
                return Some(node);
            }
            Action::Expire => {
                let live: Vec<(String, String)> = self
                    .auth
                    .iter()
                    .flat_map(|(d, a)| {
                        a.orders
                            .values()
                            .filter(|o| {
                                matches!(
                                    o.status,
                                    OrderStatus::Pending
                                        | OrderStatus::Ready
                                        | OrderStatus::Processing
                                )
                            })
                            .map(move |o| (d.clone(), o.url.clone()))
                    })
                    .collect();
                if !live.is_empty() {
                    let (dir, url) = live[self.rng.below(live.len())].clone();
                    self.log(format!("authority expires {url}"));
                    let now = self.now;
                    if let Some(order) =
                        self.auth.get_mut(&dir).and_then(|a| a.orders.get_mut(&url))
                    {
                        order.expires = now;
                    }
                    self.update_order(&dir, &url);
                }
            }
            Action::Revoke => {
                // The authority moves a window earlier.
                let der = self
                    .current_cert()
                    .and_then(|c| x509::parse_chain(&c.chain_pem).ok())
                    .and_then(|i| i.chain.into_iter().next());
                let now = self.now;
                if let Some(der) = der
                    && let Some(record) = self.auth.values_mut().find_map(|a| a.certs.get_mut(&der))
                {
                    record.window = (now - 60, now + 3_600);
                    self.log("authority asks for an early renewal");
                }
            }
            Action::Outage => {
                let length = self.rng.range(600, 3_600);
                self.outage_until = self.now + length;
                self.log(format!("the authority is out for {length}s"));
            }
            Action::Pause => {
                let node = self.rng.below(NODES);
                let length = self.rng.range(60, 2_000);
                self.nodes[node].paused_until = self.now + length;
                self.log(format!("node{node} is paused for {length}s"));
            }
            Action::Nothing => {}
        }
        None
    }

    /// (directory, URL, validate or issue) of what the authority could do
    /// by itself now.
    fn background_work(&self) -> Vec<(String, String, bool)> {
        let mut work = Vec::new();
        for (dir, auth) in &self.auth {
            for (url, authz) in &auth.authzs {
                if authz.status == AuthzStatus::Pending
                    && authz
                        .challenges
                        .iter()
                        .any(|c| c.status == ChallengeStatus::Processing)
                {
                    work.push((dir.clone(), url.clone(), true));
                }
            }
            for (url, order) in &auth.orders {
                if order.status == OrderStatus::Processing {
                    work.push((dir.clone(), url.clone(), false));
                }
            }
        }
        work
    }

    fn change_settings(&mut self) {
        let Some(old) = self.settings.clone() else {
            return;
        };
        let mut names: Vec<String> = OPTIONAL
            .iter()
            .filter(|_| self.rng.chance(0.4))
            .map(|n| n.to_string())
            .collect();
        if self.rng.chance(0.2) {
            names.clear();
        }
        let directory = if self.rng.chance(0.15) {
            Some(DIRS[self.rng.below(DIRS.len())].to_string())
        } else {
            old.directory_url.clone()
        };
        let challenge = if self.rng.chance(0.1) {
            ChallengeKind::Http01
        } else {
            ChallengeKind::TlsAlpn01
        };
        let epoch = old.epoch + 1;
        self.settings = Some(TlsSettings {
            source: CertSource::Acme,
            epoch,
            directory_url: directory,
            contact: old.contact.clone(),
            eab: None,
            challenge,
            key_type: old.key_type,
            names,
            renew_requested_at: old.renew_requested_at,
            updated_at: self.now,
        });
        self.epoch_bumped();
        let line = format!(
            "settings: epoch {epoch} {:?}",
            self.settings
                .as_ref()
                .map(|s| (&s.names, &s.directory_url, s.challenge))
        );
        self.log(line);
        self.wake_some();
    }

    fn stage_or_switch_key(&mut self) {
        let has_next = self.keys.iter().any(|k| k.state == KeyState::Next);
        if !has_next {
            let key_type = self
                .settings
                .as_ref()
                .map_or(KeyType::EcdsaP256, |s| s.key_type);
            let pkcs8 = match key_type {
                KeyType::EcdsaP256 => pool_keys()[self.rng.below(pool_keys().len())].clone(),
                KeyType::Rsa2048 => rsa_key().clone(),
                // The settings only name the ACME types.
                other => unreachable!("an ACME setting of {other:?}"),
            };
            let id = self.next_key;
            self.next_key += 1;
            self.keys.push(TlsKey {
                id,
                key_type,
                pkcs8,
                state: KeyState::Next,
                created_at: self.now,
                first_seen_in_dns: None,
                rrset_ttl_at_staging: None,
                last_absent_at: None,
            });
            self.log(format!("key {id} staged"));
        } else if self.rng.chance(0.2) {
            self.keys.retain(|k| k.state != KeyState::Next);
            self.log("staged key dropped");
        } else {
            for key in &mut self.keys {
                key.state = match key.state {
                    KeyState::Current => KeyState::Retired,
                    KeyState::Next => KeyState::Current,
                    KeyState::Retired => KeyState::Retired,
                };
            }
            if let Some(s) = self.settings.as_mut() {
                s.epoch += 1;
            }
            self.epoch_bumped();
            self.log("key switched");
            self.wake_some();
        }
    }

    fn upload(&mut self) {
        let Some(key) = self.current_key().cloned() else {
            return;
        };
        let Some(settings) = self.settings.as_mut() else {
            return;
        };
        if settings.source != CertSource::Acme {
            return;
        }
        settings.source = CertSource::Uploaded;
        settings.epoch += 1;
        let pem = x509::self_signed(&key.pkcs8, &[HOST.to_string()], self.now, 90).unwrap();
        let generation = self.next_generation;
        self.next_generation += 1;
        self.certs.push(StoredCertificate {
            generation,
            source: CertSource::Uploaded,
            key_id: key.id,
            chain_pem: pem,
            names: vec![HOST.to_string()],
            not_before: self.now,
            not_after: self.now + 90 * DAY,
            installed_at: self.now,
        });
        self.epoch_bumped();
        self.log(format!("upload: generation {generation}"));
        self.wake_some();
    }
}

fn lost_reply(call: &Call) -> Reply {
    match call {
        Call::Resolve { .. } => Reply::Dns(ResolveError::Failed("lost".into())),
        _ => Reply::Acme(AcmeError::Transport("connection reset".into())),
    }
}

/// A node's process restarts: its controller is dropped mid-await and its
/// memory goes with it.
fn restart_node(world: &W, nodes: &mut [Option<NodeFuture>], node: usize) {
    nodes[node] = None;
    {
        let mut w = lock(world);
        if std::mem::take(&mut w.nodes[node].unwritten) {
            w.relax();
        }
        let view = &mut w.nodes[node];
        view.memory.clear();
        view.known_final.clear();
        view.polls.clear();
        view.notified.clear();
        view.last_install = None;
        view.unannounced = None;
        view.wanted = None;
        view.paused_until = i64::MIN;
        view.poll_not_before.clear();
        view.retry_not_before.clear();
        view.observed_epoch = 0;
        view.step_order_start = None;
        view.lease_until = i64::MIN;
        view.attempt_deadline = None;
    }
    nodes[node] = Some(spawn(world, node));
}

/// Polls every running node until each blocks. A node whose store call
/// took time (a slow write) moved the clock: the others look again.
fn poll_nodes(world: &W, nodes: &mut [Option<NodeFuture>]) {
    for _ in 0..10 {
        let before = lock(world).now;
        for (node, future) in nodes.iter_mut().enumerate() {
            let paused = {
                let w = lock(world);
                w.nodes[node].paused_until > w.now
            };
            if let Some(future) = future.as_mut()
                && !paused
            {
                poll_once(future);
            }
        }
        if lock(world).now == before {
            return;
        }
    }
}

fn poll_once(future: &mut NodeFuture) {
    let mut cx = Context::from_waker(Waker::noop());
    let _ = future.as_mut().poll(&mut cx);
}

/// Runs a future whose every await completes at once (the admin's store
/// calls).
fn block_on<T>(future: impl Future<Output = T>) -> T {
    let mut future = std::pin::pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    for _ in 0..1000 {
        if let Poll::Ready(value) = future.as_mut().poll(&mut cx) {
            return value;
        }
    }
    panic!("an admin call did not complete");
}

fn setup(world: &W) {
    let admin = Handle {
        world: world.clone(),
        node: NODES,
        inc: 0,
    };
    let (key_type, names, directory, placeholder) = {
        let mut w = lock(world);
        let key_type = if w.rng.chance(0.08) {
            KeyType::Rsa2048
        } else {
            KeyType::EcdsaP256
        };
        let names: Vec<String> = OPTIONAL
            .iter()
            .filter(|_| w.rng.chance(0.5))
            .map(|n| n.to_string())
            .collect();
        let directory = DIRS[w.rng.below(DIRS.len())].to_string();
        let placeholder = w.rng.chance(0.7);
        (key_type, names, directory, placeholder)
    };
    block_on(admin.put_tls_settings(
        TlsSettingsUpdate {
            source: CertSource::Acme,
            directory_url: Some(directory),
            contact: None,
            eab: EabUpdate::Clear,
            challenge: ChallengeKind::TlsAlpn01,
            key_type,
            names,
            expected_epoch: rp_store::tls::ExpectedEpoch::Any,
            account_credentials: None,
        },
        T0,
    ))
    .unwrap();
    if placeholder {
        let generation = block_on(rp_acme::ensure_placeholder(&admin, HOST, T0)).unwrap();
        assert!(generation.is_some());
        assert_eq!(
            block_on(rp_acme::ensure_placeholder(&admin, HOST, T0)).unwrap(),
            None
        );
    }
    let mut w = lock(world);
    let line = format!(
        "setup: {key_type:?}, placeholder {placeholder}, settings {:?}",
        w.settings
    );
    w.log(line);
}

/// One step of a calm world: the oldest request is answered at once, else
/// the authority works, else the clock moves to the next timer.
fn calm_step(world: &W) {
    let mut w = lock(world);
    let sent = w.pending(|op| matches!(op.stage, Stage::Sent) && !op.dropped);
    if let Some(id) = sent.first().copied() {
        w.act(id);
        let Stage::Acted(reply) = w.ops[&id].stage.clone() else {
            unreachable!()
        };
        w.ops.get_mut(&id).expect("op").stage = Stage::Ready(reply);
        return;
    }
    let work = w.background_work();
    if let Some((dir, url, validate)) = work.first().cloned() {
        if validate {
            w.validate(&dir, &url);
        } else {
            w.issue(&dir, &url);
        }
    } else if let Some(at) = w.earliest_sleep() {
        w.now = at;
    } else {
        w.now += 60;
    }
}

/// Liveness: what the calm world must reach. An ACME certificate valid
/// now, for the Current key and the names in the settings, that the
/// controller's state knows (and has asked the ARI window of, where the
/// directory has ARI).
fn served(w: &World) -> Result<(), String> {
    let settings = w.settings.as_ref().ok_or("no settings")?;
    let cert = w.current_cert().ok_or("no certificate")?;
    if cert.source != CertSource::Acme {
        return Err(format!("a {:?} certificate", cert.source));
    }
    if !(cert.not_before <= w.now && w.now < cert.not_after) {
        return Err("the certificate is not valid now".into());
    }
    if w.current_key().map(|k| k.id) != Some(cert.key_id) {
        return Err("the certificate is not for the Current key".into());
    }
    let mut wanted = vec![HOST.to_string()];
    wanted.extend(settings.names.iter().cloned());
    if limits::name_set(&wanted) != limits::name_set(&cert.names) {
        return Err(format!("the certificate names {:?}", cert.names));
    }
    let state: AcmeState = w
        .state_json
        .as_deref()
        .and_then(|j| serde_json::from_str(j).ok())
        .unwrap_or_default();
    if state.cert_generation != Some(cert.generation)
        || state.cert_directory != settings.directory_url
    {
        return Err(format!(
            "the state does not know the certificate: {:?} {:?}",
            state.cert_generation, state.cert_directory
        ));
    }
    let directory = settings.directory_url.clone().unwrap_or_default();
    if w.auth.get(&directory).is_some_and(|a| a.info.ari) {
        let der = x509::parse_chain(&cert.chain_pem)
            .ok()
            .and_then(|i| i.chain.into_iter().next())
            .unwrap_or_default();
        if !w.ari_earliest.contains_key(&der) {
            return Err("the ARI window of the certificate was never asked".into());
        }
    }
    Ok(())
}

/// After the storm, calm: no problems, losses, outages or pauses, every
/// name in the DNS, the source back to ACME. The nodes must then reach
/// [`served`] within 40 days.
fn calm_tail(world: &W, nodes: &mut [Option<NodeFuture>]) -> Result<(), String> {
    {
        let mut w = lock(world);
        w.calm = true;
        w.outage_until = i64::MIN;
        for node in &mut w.nodes {
            node.paused_until = i64::MIN;
            node.wakes += 1;
        }
        for name in std::iter::once(HOST).chain(OPTIONAL) {
            w.dns.insert(name.to_string(), Dns::Here);
        }
        w.fails_validation.clear();
        w.refused.clear();
        if let Some(settings) = w.settings.as_mut()
            && settings.source != CertSource::Acme
        {
            settings.source = CertSource::Acme;
            settings.epoch += 1;
            w.epoch_bumped();
        }
        w.log("calm from here on");
    }
    // Within 8 days (a week of the certificate counter, plus a day for a
    // left-out name), the configured certificate is served.
    calm_until(world, nodes, 8 * DAY, "a valid certificate", served)?;
    // The authority asks for an early renewal (ARI): it comes within 8
    // days too (the counters may hold it back a week), long before the
    // floor of the certificate.
    let (ari, gen_before) = {
        let mut w = lock(world);
        let directory = w
            .settings
            .as_ref()
            .and_then(|s| s.directory_url.clone())
            .unwrap_or_default();
        let ari = w.auth.get(&directory).is_some_and(|a| a.info.ari);
        let cert = w.current_cert().cloned().expect("served");
        let der = x509::parse_chain(&cert.chain_pem)
            .ok()
            .and_then(|i| i.chain.into_iter().next())
            .unwrap_or_default();
        let now = w.now;
        if ari && let Some(record) = w.auth.values_mut().find_map(|a| a.certs.get_mut(&der)) {
            record.window = (now - 60, now + 3_600);
            w.log("calm: the authority asks for an early renewal");
        }
        (ari, cert.generation)
    };
    if ari {
        calm_until(
            world,
            nodes,
            8 * DAY,
            "a renewal the ARI window asked for",
            |w| {
                if w.current_cert().is_some_and(|c| c.generation > gen_before) {
                    served(w)
                } else {
                    Err("not renewed".into())
                }
            },
        )?;
    }
    Ok(())
}

/// Runs the calm world until `done` holds, or fails after `days`.
fn calm_until(
    world: &W,
    nodes: &mut [Option<NodeFuture>],
    limit: i64,
    what: &str,
    done: impl Fn(&World) -> Result<(), String>,
) -> Result<(), String> {
    let start = lock(world).now;
    loop {
        {
            let mut w = lock(world);
            for n in &mut w.nodes {
                n.steps_this_poll = 0;
                n.store_calls_this_poll = 0;
                n.clock_reads_this_poll = 0;
            }
        }
        poll_nodes(world, nodes);
        let mut w = lock(world);
        w.check_time_limits();
        if !w.violations.is_empty() {
            return Err(report(&w));
        }
        let outcome = done(&w);
        if outcome.is_ok() {
            return Ok(());
        }
        if w.now > start + limit {
            let why = outcome.unwrap_err();
            let state = state_of(&w);
            let served = w.current_cert().map(|c| (c.generation, c.source));
            let now = w.now;
            let line = format!(
                "{}s of calm without {what}: {why} (served {served:?}; state: generation {:?} from {:?}, renew at {:?}, ARI at {:?}, next attempt {:?}, phase {:?})",
                limit,
                state.cert_generation,
                state.cert_directory,
                state.renew_at.map(|t| t - now),
                state.ari_check_at.map(|t| t - now),
                state.next_attempt.map(|t| t - now),
                state.phase
            );
            w.violate("liveness", line);
            return Err(report(&w));
        }
        drop(w);
        calm_step(world);
    }
}

fn report(world: &World) -> String {
    let start = if std::env::var("ACME_MODEL_TRACE").is_ok() {
        0
    } else {
        world.trace.len().saturating_sub(250)
    };
    format!(
        "seed {} failed:\n  {}\n--- trace (last {} lines) ---\n{}",
        world.seed,
        world.violations.join("\n  "),
        world.trace.len() - start,
        world.trace[start..].join("\n")
    )
}

fn run_seed(seed: u64, steps: usize) -> Result<Stats, String> {
    let world: W = Arc::new(Mutex::new(World::new(seed)));
    setup(&world);
    let mut nodes: Vec<Option<NodeFuture>> = (0..NODES).map(|i| Some(spawn(&world, i))).collect();
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        for _ in 0..steps {
            {
                let mut w = lock(&world);
                for n in &mut w.nodes {
                    n.steps_this_poll = 0;
                    n.store_calls_this_poll = 0;
                    n.clock_reads_this_poll = 0;
                }
            }
            let restart = lock(&world).act_randomly();
            if let Some(node) = restart {
                restart_node(&world, &mut nodes, node);
            }
            poll_nodes(&world, &mut nodes);
            let mut w = lock(&world);
            for n in 0..NODES {
                let calls = w.nodes[n].store_calls_this_poll;
                if calls > 5_000 {
                    w.violate(
                        "9",
                        format!("node{n} made {calls} store calls without waiting"),
                    );
                }
            }
            w.check_time_limits();
            if !w.violations.is_empty() {
                return Err(report(&w));
            }
        }
        calm_tail(&world, &mut nodes)
    }));
    drop(nodes);
    let w = lock(&world);
    match outcome {
        Ok(Ok(())) => Ok(w.stats.clone()),
        Ok(Err(report)) => Err(report),
        Err(panic) => {
            let message = panic
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default();
            Err(format!("seed {seed} panicked: {message}\n{}", report(&w)))
        }
    }
}

fn env(name: &str, default: u64) -> u64 {
    std::env::var(name)
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(default)
}

#[test]
fn model() {
    let steps = env("ACME_MODEL_STEPS", 1500) as usize;
    let seeds: Vec<u64> = match std::env::var("ACME_MODEL_SEED") {
        Ok(seed) => vec![seed.parse().expect("ACME_MODEL_SEED")],
        Err(_) => (0..env("ACME_MODEL_SEEDS", 300)).collect(),
    };
    let mut total = Stats::default();
    for seed in &seeds {
        match run_seed(*seed, steps) {
            Ok(stats) => total.add(&stats),
            Err(report) => panic!("{report}"),
        }
    }
    eprintln!("{} seeds x {steps} steps: {total:?}", seeds.len());
    // The model must reach the paths it claims to test.
    if seeds.len() >= 100 {
        assert!(total.installs > seeds.len() as u64 / 2, "{total:?}");
        assert!(
            total.renewals > 0 && total.failures > 0 && total.rate_limited > 0,
            "{total:?}"
        );
        assert!(
            total.ari_windows > 0 && total.stale > 0 && total.bad_issued > 0,
            "{total:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Direct tests: one per case the model or a review found. Each drives a
// calm world (no random problems) through the case step by step, with the
// same rule checks as the model.

struct Sim {
    world: W,
    nodes: Vec<Option<NodeFuture>>,
}

impl Sim {
    /// A calm world, the placeholder served, `active` nodes running.
    fn new(active: &[usize], names: &[&str]) -> Self {
        let mut world = World::new(1);
        world.calm = true;
        for auth in world.auth.values_mut() {
            auth.info.ari = false;
        }
        for name in OPTIONAL {
            world.dns.insert(name.to_string(), Dns::Here);
        }
        let world: W = Arc::new(Mutex::new(world));
        let admin = Handle {
            world: world.clone(),
            node: NODES,
            inc: 0,
        };
        block_on(admin.put_tls_settings(
            TlsSettingsUpdate {
                source: CertSource::Acme,
                directory_url: Some(DIRS[0].to_string()),
                contact: None,
                eab: EabUpdate::Clear,
                challenge: ChallengeKind::TlsAlpn01,
                key_type: KeyType::EcdsaP256,
                names: names.iter().map(|n| n.to_string()).collect(),
                expected_epoch: rp_store::tls::ExpectedEpoch::Any,
                account_credentials: None,
            },
            T0,
        ))
        .unwrap();
        block_on(rp_acme::ensure_placeholder(&admin, HOST, T0)).unwrap();
        let nodes = (0..NODES)
            .map(|i| active.contains(&i).then(|| spawn(&world, i)))
            .collect();
        let mut sim = Self { world, nodes };
        sim.poll();
        sim
    }

    fn w(&self) -> MutexGuard<'_, World> {
        lock(&self.world)
    }

    fn poll(&mut self) {
        for node in &mut self.w().nodes {
            node.steps_this_poll = 0;
            node.store_calls_this_poll = 0;
            node.clock_reads_this_poll = 0;
        }
        poll_nodes(&self.world, &mut self.nodes);
        // Fails at once on a broken rule, so a test loop that waits for
        // time to pass cannot spin forever on a controller that polls
        // without waiting.
        let mut w = self.w();
        w.check_time_limits();
        assert!(w.violations.is_empty(), "{}", report(&w));
    }

    /// The first request in flight that `f` picks.
    fn sent(&self, f: impl Fn(&Call) -> bool) -> Option<u64> {
        let w = self.w();
        w.pending(|op| matches!(op.stage, Stage::Sent) && !op.dropped && f(&op.call))
            .first()
            .copied()
    }

    /// The authority answers request `id` now.
    fn answer(&mut self, id: u64) {
        {
            let mut w = self.w();
            w.act(id);
            let Stage::Acted(reply) = w.ops[&id].stage.clone() else {
                unreachable!()
            };
            w.ops.get_mut(&id).expect("op").stage = Stage::Ready(reply);
        }
        self.poll();
    }

    /// Request `id` gets `reply` without the authority acting.
    fn reply(&mut self, id: u64, reply: Reply) {
        {
            let mut w = self.w();
            w.ops.get_mut(&id).expect("op").stage = Stage::Ready(reply);
        }
        self.poll();
    }

    /// One calm step: the oldest request is answered, else the authority
    /// works, else the clock moves to the next timer.
    fn tick(&mut self) {
        calm_step(&self.world);
        self.poll();
    }

    /// The first request in flight that `f` picks, once one is sent;
    /// bounded like [`Self::run_until`].
    fn wait_sent(&mut self, f: impl Fn(&Call) -> bool) -> u64 {
        for _ in 0..5_000 {
            if let Some(id) = self.sent(&f) {
                return id;
            }
            self.tick();
        }
        panic!("never sent\n{}", report(&self.w()));
    }

    fn run_until(&mut self, what: &str, done: impl Fn(&World) -> bool) {
        for _ in 0..5_000 {
            if done(&self.w()) {
                return;
            }
            self.tick();
        }
        panic!("never reached: {what}\n{}", report(&self.w()));
    }

    fn wake(&mut self, node: usize) {
        self.w().nodes[node].wakes += 1;
        self.poll();
    }

    fn assert_clean(&self) {
        let w = self.w();
        assert!(w.violations.is_empty(), "{}", report(&w));
    }
}

fn is_new_order(call: &Call) -> bool {
    matches!(call, Call::NewOrder { .. })
}

/// "Renew now" pressed while an attempt is under way is answered by the
/// certificate that attempt installs; it starts no second order.
#[test]
fn renew_now_during_an_attempt_is_answered_by_its_certificate() {
    let mut sim = Sim::new(&[0], &[]);
    sim.run_until("the first order", |w| !w.order_sends.is_empty());
    {
        let mut w = sim.w();
        let now = w.now;
        w.press(now);
    }
    sim.run_until("the install", |w| w.stats.installs == 1);
    for _ in 0..300 {
        sim.tick();
    }
    sim.assert_clean();
    let w = sim.w();
    assert_eq!(w.order_sends.len(), 1, "{}", report(&w));
    assert_eq!(w.settings.as_ref().unwrap().renew_requested_at, None);
}

/// A failed attempt does not drop "Renew now": the request stays until a
/// certificate installed after it answers it.
#[test]
fn renew_now_survives_a_failed_attempt() {
    let mut sim = Sim::new(&[0], &[]);
    sim.run_until("the first certificate", |w| w.stats.installs == 1);
    for _ in 0..50 {
        sim.tick();
    }
    {
        let mut w = sim.w();
        let now = w.now;
        w.press(now);
        w.nodes[0].wakes += 1;
    }
    sim.poll();
    sim.run_until("the renewal order", |w| {
        w.ops
            .values()
            .any(|op| is_new_order(&op.call) && matches!(op.stage, Stage::Sent))
    });
    let id = sim.sent(is_new_order).unwrap();
    sim.reply(
        id,
        Reply::Acme(AcmeError::Problem {
            problem: problem("rejectedIdentifier", "no"),
            retry_after: None,
        }),
    );
    assert!(
        sim.w()
            .settings
            .as_ref()
            .unwrap()
            .renew_requested_at
            .is_some()
    );
    sim.run_until("the renewal", |w| w.stats.installs == 2);
    sim.assert_clean();
}

/// Wakes while the controller waits between polls do not make it poll the
/// same URL again at once (rule 7).
#[test]
fn wakes_do_not_shorten_the_poll_spacing() {
    let mut sim = Sim::new(&[0], &[]);
    sim.run_until("the challenge is ready", |w| {
        !w.background_work().is_empty()
    });
    for _ in 0..10 {
        sim.wake(0);
        if let Some(id) = sim.sent(|c| matches!(c, Call::Authz { .. })) {
            sim.answer(id);
        }
    }
    sim.assert_clean();
}

/// A step that ends on a store error and a wake right after it do not
/// make the controller poll the order again at once (rule 7).
#[test]
fn poll_spacing_holds_across_steps() {
    let mut sim = Sim::new(&[0], &[]);
    let valid_poll = |sim: &Sim| {
        let w = sim.w();
        w.pending(|op| {
            matches!(op.stage, Stage::Sent)
                && matches!(&op.call, Call::Order { url, .. }
                    if w.find_order(url).is_some_and(|o| o.status == OrderStatus::Valid))
        })
        .first()
        .copied()
    };
    for _ in 0..5_000 {
        if valid_poll(&sim).is_some() {
            break;
        }
        sim.tick();
    }
    let id = valid_poll(&sim).expect("a poll of a valid order");
    sim.w().fail_next_save = Some(true);
    sim.answer(id);
    sim.wake(0);
    sim.run_until("the install", |w| w.stats.installs == 1);
    sim.assert_clean();
}

/// When the write of a `rateLimited` wait fails, the process still keeps
/// the wait (rule 7): no order URL is left that would show it again.
#[test]
fn backoff_holds_when_the_state_write_fails() {
    let mut sim = Sim::new(&[0], &[]);
    sim.run_until("the first order", |w| {
        w.ops
            .values()
            .any(|op| is_new_order(&op.call) && matches!(op.stage, Stage::Sent))
    });
    let id = sim.sent(is_new_order).unwrap();
    let retry_after = sim.w().now + 3_600;
    sim.w().fail_next_save = Some(false);
    sim.reply(
        id,
        Reply::Acme(AcmeError::Problem {
            problem: problem("rateLimited", "slow down"),
            retry_after: Some(retry_after),
        }),
    );
    sim.run_until("the certificate", |w| w.stats.installs == 1);
    sim.assert_clean();
    assert!(
        sim.w()
            .order_sends
            .last()
            .is_some_and(|t| *t >= retry_after)
    );
}

/// A count of an issuance whose write committed but whose `finalize` was
/// not sent moves to the `finalize` that is sent later (rule 7): the week
/// of the limit starts at the real send.
#[test]
fn issuance_is_counted_at_the_finalize_sent() {
    let mut sim = Sim::new(&[0], &[]);
    let ready_poll = |sim: &Sim| {
        let w = sim.w();
        w.pending(|op| {
            matches!(op.stage, Stage::Sent)
                && matches!(&op.call, Call::Order { url, .. }
                    if w.find_order(url).is_some_and(|o| o.status == OrderStatus::Ready))
        })
        .first()
        .copied()
    };
    for _ in 0..5_000 {
        if ready_poll(&sim).is_some() {
            break;
        }
        sim.tick();
    }
    let id = ready_poll(&sim).expect("a poll of a ready order");
    sim.w().fail_next_save = Some(true);
    sim.answer(id);
    sim.run_until("the certificate", |w| w.stats.installs == 1);
    sim.assert_clean();
    let w = sim.w();
    let sent = w.finalized.values().map(|(t, _)| *t).max().unwrap();
    let state: AcmeState = serde_json::from_str(w.state_json.as_deref().unwrap()).unwrap();
    // Stamped at the latest moment the send could go out.
    assert_eq!(
        state.issued.last().map(|(t, _)| *t),
        Some(sent + WRITE_LIMIT),
        "{}",
        report(&w)
    );
}

fn state_of(w: &World) -> AcmeState {
    w.state_json
        .as_deref()
        .and_then(|j| serde_json::from_str(j).ok())
        .unwrap_or_default()
}

/// Review D1: with "Renew now" pending, an optional name that keeps failing
/// validation is put back once per press, not at every attempt, so the
/// certificate is still renewed (rule 11, docs/acme.md 4).
#[test]
fn renew_now_puts_failed_names_back_once() {
    let name = OPTIONAL[0];
    let mut sim = Sim::new(&[0], &[name]);
    sim.w().fails_validation.insert(name.to_string());
    sim.run_until("the first certificate", |w| w.stats.installs == 1);
    {
        let mut w = sim.w();
        w.now += 600;
        let now = w.now;
        w.press(now);
        w.nodes[0].wakes += 1;
    }
    sim.poll();
    let start = sim.w().now;
    while sim.w().now < start + 5 * DAY && sim.w().stats.installs < 2 {
        sim.tick();
    }
    sim.assert_clean();
    let w = sim.w();
    assert_eq!(w.stats.installs, 2, "{}", report(&w));
}

/// Review D2: a guarded write whose answer takes long proves nothing for
/// the request after it: neither the lease (rule 3) nor the time the
/// counters were stamped with (rule 7).
#[test]
fn a_slow_write_sends_nothing() {
    let mut sim = Sim::new(&[0], &[]);
    let id = sim.sent(|c| matches!(c, Call::Resolve { .. })).unwrap();
    sim.answer(id);
    let id = sim.sent(|c| matches!(c, Call::Open { .. })).unwrap();
    sim.w().slow_save = Some(310);
    sim.answer(id);
    sim.assert_clean();
    sim.run_until("the certificate", |w| w.stats.installs == 1);
    sim.assert_clean();
}

/// Review D3: when the write after an install is lost, the next step takes
/// the certificate in, so a later change of directory still renews it.
#[test]
fn an_install_whose_write_is_lost_is_taken_in() {
    let mut sim = Sim::new(&[0], &[]);
    sim.run_until("the download", |w| {
        w.ops.values().any(|op| {
            matches!(op.call, Call::Certificate { .. }) && matches!(op.stage, Stage::Sent)
        })
    });
    let id = sim.sent(|c| matches!(c, Call::Certificate { .. })).unwrap();
    sim.w().fail_next_save = Some(false);
    sim.answer(id);
    assert_eq!(sim.w().stats.installs, 1);
    for _ in 0..20 {
        sim.tick();
    }
    {
        let mut w = sim.w();
        let settings = w.settings.as_mut().unwrap();
        settings.directory_url = Some(DIRS[1].into());
        settings.epoch += 1;
        w.epoch_bumped();
        w.nodes[0].wakes += 1;
    }
    sim.poll();
    let start = sim.w().now;
    while sim.w().now < start + 2 * DAY && sim.w().auth[DIRS[1]].orders.is_empty() {
        sim.tick();
    }
    sim.assert_clean();
    let w = sim.w();
    assert!(!w.auth[DIRS[1]].orders.is_empty(), "{}", report(&w));
}

/// Review D4: an account the authority refuses backs off like a failed
/// order (rule 7), and the authority's problem is kept for the console.
#[test]
fn a_refused_account_backs_off() {
    let mut sim = Sim::new(&[0], &[]);
    let start = sim.w().now;
    let mut opens = 0;
    while sim.w().now < start + 6 * 3_600 {
        if let Some(id) = sim.sent(|c| matches!(c, Call::Open { .. })) {
            opens += 1;
            sim.reply(
                id,
                Reply::Acme(AcmeError::Problem {
                    problem: problem("invalidContact", "bad contact"),
                    retry_after: None,
                }),
            );
        } else {
            sim.tick();
        }
    }
    sim.assert_clean();
    let state = state_of(&sim.w());
    assert!(opens <= 5, "{opens} account requests in 6 hours");
    let error = state.last_error.expect("an error");
    assert_eq!(
        error.problem.map(|p| p.kind),
        Some(acme_error("invalidContact"))
    );
    assert!(state.next_attempt.is_some());
}

/// Review D5: a wait held only in memory (its write failed) is written by
/// the next write, so a restart keeps it (rule 7).
#[test]
fn a_wait_held_in_memory_is_written() {
    let mut sim = Sim::new(&[0], &[]);
    sim.run_until("the first order", |w| {
        w.ops
            .values()
            .any(|op| is_new_order(&op.call) && matches!(op.stage, Stage::Sent))
    });
    let id = sim.sent(is_new_order).unwrap();
    let failed_at = sim.w().now;
    sim.w().fail_next_save = Some(false);
    sim.reply(
        id,
        Reply::Acme(AcmeError::Problem {
            problem: problem("rejectedIdentifier", "no"),
            retry_after: None,
        }),
    );
    sim.w().now += 61;
    sim.poll();
    while let Some(id) = sim.sent(|c| matches!(c, Call::Resolve { .. })) {
        sim.answer(id);
    }
    restart_node(&sim.world, &mut sim.nodes, 0);
    sim.poll();
    sim.run_until("the second order", |w| w.order_sends.len() >= 2);
    let second = sim.w().order_sends[1];
    assert!(
        second >= failed_at + 300,
        "second order {}s after the failure",
        second - failed_at
    );
}

/// Found by the seeded-bug run: a node that lost the lease (paused past
/// it) must not withdraw from the store the answer the next holder
/// published again for the same order (rule 6).
#[test]
fn a_node_without_the_lease_leaves_the_store_alone() {
    let mut sim = Sim::new(&[0, 1], &[]);
    // Answer requests and move time, but let the authority validate
    // nothing.
    let quiet = |sim: &mut Sim| {
        if let Some(id) = sim.sent(|_| true) {
            sim.answer(id);
        } else {
            {
                let mut w = sim.w();
                let at = w.earliest_sleep().unwrap_or(w.now + 60);
                w.now = at;
            }
            sim.poll();
        }
    };
    for _ in 0..1_000 {
        if !sim.w().background_work().is_empty() {
            break;
        }
        quiet(&mut sim);
    }
    let (holder, token) = {
        let w = sim.w();
        let row = w.rows.values().next().expect("a published answer");
        (row.publisher.0, row.challenge.token.clone())
    };
    let other = 1 - holder;
    // The holder stops; the other node takes the order over.
    {
        let mut w = sim.w();
        w.nodes[holder].paused_until = w.now + 100_000;
        w.now += 400;
    }
    sim.poll();
    for _ in 0..1_000 {
        let taken = sim
            .w()
            .rows
            .values()
            .any(|r| r.challenge.token == token && r.publisher.0 == other);
        if taken {
            break;
        }
        quiet(&mut sim);
    }
    // The holder wakes up, finds the lease gone, and gives up.
    sim.w().nodes[holder].paused_until = i64::MIN;
    sim.poll();
    sim.assert_clean();
    let w = sim.w();
    assert!(
        w.rows
            .values()
            .any(|r| r.challenge.token == token && r.publisher.0 == other),
        "{}",
        report(&w)
    );
}

/// "Renew now" pressed in the second a certificate was installed, after the
/// install: the install does not answer it, so a new order starts. Seen
/// against Pebble (interop/acme.py), where a press followed an install
/// within the same second and was cleared unanswered.
#[test]
fn renew_now_in_the_second_of_an_install_orders_again() {
    let mut sim = Sim::new(&[0], &[]);
    sim.run_until("the first certificate", |w| w.stats.installs == 1);
    {
        let mut w = sim.w();
        let now = w.now;
        let installed = w.current_cert().map(|c| c.installed_at);
        assert_eq!(
            installed,
            Some(now),
            "the press must share the install's second"
        );
        w.press(now);
        w.nodes[0].wakes += 1;
    }
    sim.poll();
    sim.run_until("the answer to the press", |w| w.stats.installs == 2);
    sim.assert_clean();
}

/// Review 2, D1: an order that took `replaces` and was then abandoned (here
/// a new epoch after the certificate was issued) makes the authority refuse
/// `replaces` for that certificate for good (alreadyReplaced, RFC 9773
/// section 5). The renewal still comes.
#[test]
fn an_abandoned_replacing_order_does_not_block_renewal() {
    let mut sim = Sim::new(&[0], &[]);
    for auth in sim.w().auth.values_mut() {
        auth.info.ari = true;
    }
    sim.run_until("the first certificate", |w| w.stats.installs == 1);
    for _ in 0..50 {
        sim.tick();
    }
    {
        let mut w = sim.w();
        let now = w.now;
        w.press(now);
        w.nodes[0].wakes += 1;
    }
    sim.poll();
    // The replacing order is issued; a new epoch comes before the download.
    sim.run_until("the download of the replacing order", |w| {
        w.ops.values().any(|op| {
            matches!(op.call, Call::Certificate { .. }) && matches!(op.stage, Stage::Sent)
        })
    });
    {
        let mut w = sim.w();
        let s = w.settings.as_mut().unwrap();
        s.names = vec![OPTIONAL[0].to_string()];
        s.epoch += 1;
        w.epoch_bumped();
        w.nodes[0].wakes += 1;
    }
    sim.poll();
    let start = sim.w().now;
    while sim.w().now < start + 3 * DAY && sim.w().stats.installs < 2 {
        sim.tick();
    }
    sim.assert_clean();
    let w = sim.w();
    assert_eq!(w.stats.installs, 2, "{}", report(&w));
}

/// Review 2, D2: a rateLimited wait whose write failed before it
/// committed is kept in memory and written with the next state, so a new
/// epoch does not drop it (rule 7).
#[test]
fn a_rate_limited_wait_survives_a_new_epoch() {
    let mut sim = Sim::new(&[0], &[]);
    sim.run_until("the first order", |w| {
        w.ops
            .values()
            .any(|op| is_new_order(&op.call) && matches!(op.stage, Stage::Sent))
    });
    let id = sim.sent(is_new_order).unwrap();
    let retry_after = sim.w().now + 7_200;
    // The write of the wait fails, and so does the write after the store
    // error: the wait is only in memory.
    sim.w().fail_saves = 2;
    sim.reply(
        id,
        Reply::Acme(AcmeError::Problem {
            problem: problem("rateLimited", "slow down"),
            retry_after: Some(retry_after),
        }),
    );
    assert!(state_of(&sim.w()).rate_limited_until.is_none());
    sim.w().now += 400;
    sim.poll();
    {
        let mut w = sim.w();
        let s = w.settings.as_mut().unwrap();
        s.names = vec![OPTIONAL[0].to_string()];
        s.epoch += 1;
        w.epoch_bumped();
        w.nodes[0].wakes += 1;
    }
    sim.poll();
    sim.run_until("the second order", |w| w.order_sends.len() >= 2);
    sim.assert_clean();
    let second = sim.w().order_sends[1];
    assert!(second >= retry_after, "{}s early", retry_after - second);
}

/// Review 2, L2: a rateLimited wait belongs to its authority and lasts at
/// most a week.
#[test]
fn a_rate_limited_wait_is_capped_and_scoped() {
    let mut sim = Sim::new(&[0], &[]);
    sim.run_until("the first order", |w| {
        w.ops
            .values()
            .any(|op| is_new_order(&op.call) && matches!(op.stage, Stage::Sent))
    });
    let id = sim.sent(is_new_order).unwrap();
    let start = sim.w().now;
    sim.reply(
        id,
        Reply::Acme(AcmeError::Problem {
            problem: problem("rateLimited", "slow down"),
            retry_after: Some(start + 400 * DAY),
        }),
    );
    sim.assert_clean();
    let state = state_of(&sim.w());
    assert!(state.rate_limited_until.unwrap() <= start + 7 * DAY + WRITE_LIMIT);
    {
        // The administrator moves to the other authority.
        let mut w = sim.w();
        let s = w.settings.as_mut().unwrap();
        s.directory_url = Some(DIRS[1].to_string());
        s.epoch += 1;
        w.epoch_bumped();
        w.nodes[0].wakes += 1;
    }
    sim.poll();
    sim.run_until("a certificate from the other authority", |w| {
        w.stats.installs == 1
    });
    sim.assert_clean();
    assert!(sim.w().now < start + DAY);
}

/// Review 2, D3: a store that cannot keep new account credentials does
/// not make the controller create an account at every step: it keeps the
/// account in memory and stores it again.
#[test]
fn an_account_the_store_did_not_keep_is_not_made_again() {
    let mut sim = Sim::new(&[0], &[]);
    sim.w().fail_put_account = true;
    let start = sim.w().now;
    while sim.w().now < start + 3 * 3_600 {
        sim.tick();
    }
    sim.assert_clean();
    let w = sim.w();
    let created: usize = w.auth.values().map(|a| a.accounts.len()).sum();
    assert_eq!(created, 1, "{}", report(&w));
    let state = state_of(&w);
    assert_eq!(
        state.last_error.map(|e| e.code),
        Some("store.failed".to_string())
    );
    assert!(state.next_attempt.is_some());
}

/// Review 2, D3: an install that keeps failing backs off like any attempt
/// without a certificate.
#[test]
fn a_failing_install_backs_off() {
    let mut sim = Sim::new(&[0], &[]);
    sim.w().fail_install = true;
    sim.run_until("the download", |w| {
        w.ops
            .values()
            .any(|op| matches!(op.call, Call::Certificate { .. }))
    });
    let start = sim.w().now;
    while sim.w().now < start + 3_600 {
        sim.tick();
    }
    sim.assert_clean();
    let w = sim.w();
    let downloads = w
        .trace
        .iter()
        .filter(|l| l.contains("sends") && l.contains("certificate https"))
        .count();
    assert!(downloads <= 4, "{downloads} downloads in an hour");
}

/// Review 2, D3: a rateLimited answer to opening the account is a wait,
/// like one to an order.
#[test]
fn a_rate_limited_account_waits() {
    let mut sim = Sim::new(&[0], &[]);
    let id = sim.wait_sent(|c| matches!(c, Call::Open { .. }));
    let retry_after = sim.w().now + 5_000;
    sim.reply(
        id,
        Reply::Acme(AcmeError::Problem {
            problem: problem("rateLimited", "too many accounts"),
            retry_after: Some(retry_after),
        }),
    );
    sim.run_until("the certificate", |w| w.stats.installs == 1);
    sim.assert_clean();
    let w = sim.w();
    assert!(w.order_sends[0] >= retry_after, "{}", report(&w));
}

/// Review 2, D4: the deadline leaves room for the guarded write before a
/// request: a slow write does not send it after the deadline (rule 9).
#[test]
fn no_request_after_the_deadline() {
    let mut sim = Sim::new(&[0], &[]);
    // Everything is answered, but nothing is validated.
    let quiet = |sim: &mut Sim| {
        if let Some(id) = sim.sent(|_| true) {
            sim.answer(id);
        } else {
            {
                let mut w = sim.w();
                let at = w.earliest_sleep().unwrap_or(w.now + 60);
                w.now = at;
            }
            sim.poll();
        }
    };
    for _ in 0..1_000 {
        if !sim.w().background_work().is_empty() {
            break;
        }
        quiet(&mut sim);
    }
    let start = sim.w().nodes[0].step_order_start.expect("an attempt");
    let deadline = start + ORDER_DEADLINE;
    // The next authorization poll is due 2 s before the deadline, and its
    // write takes 4 s.
    loop {
        let poll = sim.sent(|c| matches!(c, Call::Authz { .. }));
        let now = sim.w().now;
        if let Some(id) = poll {
            if now + 10 > deadline - 1 && now <= deadline - 2 - POLL_INTERVAL {
                {
                    let mut w = sim.w();
                    w.now = deadline - 2;
                    w.slow_save = Some(WRITE_LIMIT - 1);
                }
                sim.answer(id);
                let mut w = sim.w();
                let at = w.earliest_sleep().unwrap_or(w.now + 60);
                w.now = at;
                drop(w);
                sim.poll();
                break;
            }
            sim.answer(id);
        } else {
            let mut w = sim.w();
            let at = w.earliest_sleep().unwrap_or(w.now + 60);
            w.now = at;
            drop(w);
            sim.poll();
        }
        assert!(sim.w().now < deadline);
    }
    sim.assert_clean();
}

/// Review 2, L3: a stored state this version cannot fully read (a newer
/// version's value, after a rollback) keeps the fields it can read: the
/// counters and the waits (rule 7).
#[test]
fn an_unreadable_field_keeps_the_counters() {
    let mut sim = Sim::new(&[], &[]);
    let now = sim.w().now;
    let epoch = sim.w().epoch();
    let json = format!(
        "{{\"epoch\":{epoch},\"attempts\":[{},{},{}],\"rateLimitedUntil\":{},\"rateLimitedDirectory\":\"{}\",\"nextAttempt\":{},\"phase\":\"revoking\"}}",
        now - 100,
        now - 200,
        now - 300,
        now + 7_200,
        DIRS[0],
        now + 7_200
    );
    assert!(serde_json::from_str::<AcmeState>(&json).is_err());
    let state = rp_acme::plan::parse_state(&json);
    assert_eq!(state.attempts.len(), 3);
    assert_eq!(state.rate_limited_until, Some(now + 7_200));
    sim.w().state_json = Some(json);
    sim.nodes[0] = Some(spawn(&sim.world, 0));
    sim.poll();
    while sim.w().now < now + 3_000 && sim.w().order_sends.is_empty() {
        sim.tick();
    }
    assert!(sim.w().order_sends.is_empty());
    // The console says why it waits.
    let state = state_of(&sim.w());
    assert!(state.next_attempt.is_some());
}

/// Review 2, L3: a wait for the counters records why (acme.limit).
#[test]
fn a_wait_for_the_counters_says_why() {
    let mut sim = Sim::new(&[], &[]);
    let now = sim.w().now;
    let epoch = sim.w().epoch();
    sim.w().state_json = Some(format!(
        "{{\"epoch\":{epoch},\"attempts\":[{},{},{}]}}",
        now - 100,
        now - 200,
        now - 300
    ));
    sim.nodes[0] = Some(spawn(&sim.world, 0));
    sim.poll();
    while let Some(id) = sim.sent(|c| matches!(c, Call::Resolve { .. })) {
        sim.answer(id);
    }
    sim.assert_clean();
    let state = state_of(&sim.w());
    assert_eq!(
        state.last_error.map(|e| e.code),
        Some("acme.limit".to_string())
    );
}

/// Review 2 (surviving mutant): an `orderNotReady` answer to `finalize`
/// (the first one acted, its answer was lost) is not a failure: the
/// controller looks at the order again.
#[test]
fn order_not_ready_after_a_lost_finalize_is_no_failure() {
    let mut sim = Sim::new(&[0], &[]);
    let id = sim.wait_sent(|c| matches!(c, Call::Finalize { .. }));
    {
        // The authority acts, the answer is lost.
        let mut w = sim.w();
        w.act(id);
        w.ops.get_mut(&id).unwrap().stage =
            Stage::Ready(Reply::Acme(AcmeError::Transport("reset".into())));
    }
    sim.poll();
    let finalized = sim.w().now;
    sim.run_until("the certificate", |w| w.stats.installs == 1);
    sim.assert_clean();
    // No failure backoff (5 minutes) in between.
    let w = sim.w();
    assert!(w.now - finalized < limits::BACKOFF[0], "{}", report(&w));
}

/// Review 2, D1: an alreadyReplaced answer (another client, or a state
/// that lost the mark) is followed at once by an order without `replaces`.
#[test]
fn already_replaced_orders_again_without_replaces() {
    let mut sim = Sim::new(&[0], &[]);
    for auth in sim.w().auth.values_mut() {
        auth.info.ari = true;
    }
    sim.run_until("the first certificate", |w| w.stats.installs == 1);
    for _ in 0..50 {
        sim.tick();
    }
    {
        let mut w = sim.w();
        let now = w.now;
        w.press(now);
        w.nodes[0].wakes += 1;
    }
    sim.poll();
    let with_replaces = |c: &Call| {
        matches!(
            c,
            Call::NewOrder {
                replaces: Some(_),
                ..
            }
        )
    };
    let id = sim.wait_sent(with_replaces);
    sim.reply(
        id,
        Reply::Acme(AcmeError::Problem {
            problem: problem("alreadyReplaced", "already replaced"),
            retry_after: None,
        }),
    );
    assert!(
        sim.sent(|c| matches!(c, Call::NewOrder { replaces: None, .. }))
            .is_some(),
        "{}",
        report(&sim.w())
    );
    sim.run_until("the renewal", |w| w.stats.installs == 2);
    sim.assert_clean();
}

/// Found by the model (seed 458 of 40000): a failure before the gate (the
/// preflight, the account, the ARI lookup) keeps a later wait another node
/// already wrote (rule 7).
#[test]
fn a_failure_never_shortens_a_written_wait() {
    let mut sim = Sim::new(&[], &[]);
    let now = sim.w().now;
    let epoch = sim.w().epoch();
    let until = now + 10_000;
    sim.w().state_json = Some(format!("{{\"epoch\":{epoch},\"nextAttempt\":{until}}}"));
    sim.w().dns.insert(HOST.to_string(), Dns::Missing);
    sim.nodes[0] = Some(spawn(&sim.world, 0));
    sim.poll();
    while let Some(id) = sim.sent(|c| matches!(c, Call::Resolve { .. })) {
        sim.answer(id);
    }
    let state = state_of(&sim.w());
    assert_eq!(state.failures, 1, "{}", report(&sim.w()));
    assert!(state.next_attempt.is_some_and(|t| t >= until));
}

/// Found by the model (seed 21541 of 40000): a backoff this process holds
/// only in memory (its writes failed) ends when another node installs a
/// certificate, like the written backoff does (rule 7).
#[test]
fn an_install_ends_a_backoff_held_in_memory() {
    let mut sim = Sim::new(&[], &[]);
    let now = sim.w().now;
    let epoch = sim.w().epoch();
    sim.w().state_json = Some(format!("{{\"epoch\":{epoch},\"failures\":4}}"));
    sim.w().dns.insert(HOST.to_string(), Dns::Missing);
    // Both writes of the failure fail: a 12-hour wait held in memory.
    sim.w().fail_saves = 2;
    sim.nodes[0] = Some(spawn(&sim.world, 0));
    sim.poll();
    while let Some(id) = sim.sent(|c| matches!(c, Call::Resolve { .. })) {
        sim.answer(id);
    }
    assert!(state_of(&sim.w()).next_attempt.is_none());
    {
        // Another node installs a certificate and writes the state.
        let mut w = sim.w();
        let key = w.current_key().cloned().unwrap();
        let generation = w.next_generation;
        w.next_generation += 1;
        let pem = x509::self_signed(&key.pkcs8, &[HOST.to_string()], now, 90).unwrap();
        w.certs.push(StoredCertificate {
            generation,
            source: CertSource::Acme,
            key_id: key.id,
            chain_pem: pem,
            names: vec![HOST.to_string()],
            not_before: now,
            not_after: now + 90 * DAY,
            installed_at: now,
        });
        w.state_json = Some(format!(
            "{{\"epoch\":{epoch},\"certGeneration\":{generation},\"certDirectory\":\"{}\"}}",
            DIRS[0]
        ));
        w.now += 600;
        let at = w.now;
        // "Renew now": the next attempt fails on the DNS again.
        w.press(at);
        w.nodes[0].wakes += 1;
    }
    sim.poll();
    while let Some(id) = sim.sent(|c| matches!(c, Call::Resolve { .. })) {
        sim.answer(id);
    }
    let w = sim.w();
    let state = state_of(&w);
    assert_eq!(state.failures, 1, "{}", report(&w));
    let wait = state.next_attempt.unwrap() - w.now;
    assert!(
        wait <= limits::BACKOFF[0] * 11 / 10,
        "waits {wait}s\n{}",
        report(&w)
    );
}

/// A failure whose writes all fail keeps its backoff in memory: a press
/// of "Renew now" meanwhile does not order early (rule 7).
#[test]
fn a_backoff_whose_writes_failed_still_holds() {
    let mut sim = Sim::new(&[], &[]);
    let epoch = sim.w().epoch();
    sim.w().state_json = Some(format!("{{\"epoch\":{epoch},\"failures\":4}}"));
    sim.w().dns.insert(HOST.to_string(), Dns::Missing);
    sim.w().fail_saves = 2;
    sim.nodes[0] = Some(spawn(&sim.world, 0));
    sim.poll();
    while let Some(id) = sim.sent(|c| matches!(c, Call::Resolve { .. })) {
        sim.answer(id);
    }
    assert!(state_of(&sim.w()).next_attempt.is_none());
    {
        let mut w = sim.w();
        w.dns.insert(HOST.to_string(), Dns::Here);
        w.now += 600;
        let at = w.now;
        w.press(at);
        w.nodes[0].wakes += 1;
    }
    sim.poll();
    let start = sim.w().now;
    while sim.w().now < start + 3_600 {
        sim.tick();
    }
    sim.assert_clean();
    assert!(sim.w().order_sends.is_empty(), "{}", report(&sim.w()));
}

/// Store rule 5: when another node stored its account first, the
/// controller orders with the stored account, not with the one it made.
#[test]
fn orders_use_the_stored_account() {
    let mut sim = Sim::new(&[0], &[]);
    {
        // The other node's account exists at the authority.
        let mut w = sim.w();
        w.auth
            .get_mut(DIRS[0])
            .unwrap()
            .accounts
            .insert("acct-other".into());
        w.account_race = Some("acct-other".into());
    }
    sim.run_until("the certificate", |w| w.stats.installs == 1);
    sim.assert_clean();
}

/// The resend after alreadyReplaced is an order too: when the counters are
/// used up, the attempt waits, and writes the time it waits for (rule 7).
#[test]
fn a_resend_beyond_the_counters_waits() {
    let mut sim = Sim::new(&[0], &[]);
    for auth in sim.w().auth.values_mut() {
        auth.info.ari = true;
    }
    sim.run_until("the first certificate", |w| w.stats.installs == 1);
    for _ in 0..50 {
        sim.tick();
    }
    {
        // Two more orders this hour (the state's counters).
        let mut w = sim.w();
        let now = w.now;
        let mut state = state_of(&w);
        state.attempts.push(now - 10);
        state.attempts.push(now - 20);
        w.state_json = Some(serde_json::to_string(&state).unwrap());
        w.order_sends.push(now - 10);
        w.order_sends.push(now - 20);
        w.press(now);
        w.nodes[0].wakes += 1;
    }
    sim.poll();
    let id = sim.wait_sent(|c| {
        matches!(
            c,
            Call::NewOrder {
                replaces: Some(_),
                ..
            }
        )
    });
    sim.reply(
        id,
        Reply::Acme(AcmeError::Problem {
            problem: problem("alreadyReplaced", "already replaced"),
            retry_after: None,
        }),
    );
    let w = sim.w();
    let state = state_of(&w);
    assert!(
        state.next_attempt.is_some_and(|t| t > w.now),
        "{}",
        report(&w)
    );
    assert_eq!(
        state.last_error.map(|e| e.code),
        Some("acme.limit".to_string())
    );
}

/// An order attempt is stamped no earlier than its `newOrder` goes out,
/// also when the guarded write before it takes a few seconds (rule 7).
#[test]
fn an_attempt_is_stamped_no_earlier_than_its_send() {
    let mut sim = Sim::new(&[0], &[]);
    let id = sim.wait_sent(|c| matches!(c, Call::Open { .. }));
    // The write before newOrder takes 3 s (under WRITE_LIMIT).
    sim.w().slow_save = Some(3);
    sim.answer(id);
    let w = sim.w();
    let sent = *w.order_sends.last().expect("newOrder sent");
    let state = state_of(&w);
    let stamp = *state.attempts.last().unwrap();
    assert!(stamp >= sent, "stamped {}s before the send", sent - stamp);
}

/// A rateLimited wait holds for opening the account on the ARI path too: a
/// new process (no account in memory) does not open one during the wait.
#[test]
fn no_account_opened_for_ari_during_a_rate_limited_wait() {
    let mut sim = Sim::new(&[0], &[]);
    for auth in sim.w().auth.values_mut() {
        auth.info.ari = true;
    }
    sim.run_until("the first certificate", |w| w.stats.installs == 1);
    for _ in 0..50 {
        sim.tick();
    }
    let until = {
        let mut w = sim.w();
        let now = w.now;
        let mut state = state_of(&w);
        state.rate_limited_until = Some(now + 5_000);
        state.rate_limited_directory = Some(DIRS[0].to_string());
        state.ari_check_at = Some(now);
        w.state_json = Some(serde_json::to_string(&state).unwrap());
        now + 5_000
    };
    restart_node(&sim.world, &mut sim.nodes, 0);
    sim.poll();
    while sim.w().now < until - 1 {
        assert!(
            sim.sent(|c| matches!(c, Call::Open { .. })).is_none(),
            "opened the account during the wait\n{}",
            report(&sim.w())
        );
        sim.tick();
    }
}

/// Review 3, finding 1: an order refused for an optional name (a
/// subproblem of rejectedIdentifier, caa, ...) leaves that name out, so
/// the hostname alone is still issued.
#[test]
fn a_refused_optional_name_is_left_out() {
    let mut sim = Sim::new(&[0], &[OPTIONAL[0]]);
    sim.w().refused.insert(OPTIONAL[0].to_string());
    sim.run_until("a certificate", |w| w.stats.installs == 1);
    sim.assert_clean();
    let w = sim.w();
    let state = state_of(&w);
    assert_eq!(
        state.left_out.get(OPTIONAL[0]).map(|l| l.reason.as_str()),
        Some(rp_acme::plan::IDENTIFIER_REFUSED)
    );
    assert_eq!(w.current_cert().unwrap().names, vec![HOST.to_string()]);
}

/// Review 3, finding 1: a refused hostname is a failure of the order, as
/// before: nothing is left out.
#[test]
fn a_refused_hostname_is_a_failure() {
    let mut sim = Sim::new(&[0], &[]);
    sim.w().refused.insert(HOST.to_string());
    sim.run_until("the refusal", |w| w.ever_refused.contains(HOST));
    sim.run_until("its backoff", |w| state_of(w).failures == 1);
    sim.assert_clean();
    let state = state_of(&sim.w());
    assert!(state.left_out.is_empty());
    assert!(state.next_attempt.is_some());
}

/// Review 3, finding 4: a rateLimited wait of directory A survives a
/// switch to B and back to A, and a restart meanwhile.
#[test]
fn a_rate_limited_wait_survives_switching_back() {
    let mut sim = Sim::new(&[0], &[]);
    sim.run_until("the first order", |w| {
        w.ops
            .values()
            .any(|op| is_new_order(&op.call) && matches!(op.stage, Stage::Sent))
    });
    let id = sim.sent(is_new_order).unwrap();
    let until = sim.w().now + 2 * DAY;
    sim.reply(
        id,
        Reply::Acme(AcmeError::Problem {
            problem: problem("rateLimited", "slow down"),
            retry_after: Some(until),
        }),
    );
    let switch = |sim: &mut Sim, dir: &str| {
        let mut w = sim.w();
        w.now += 3_600;
        let s = w.settings.as_mut().unwrap();
        s.directory_url = Some(dir.to_string());
        s.epoch += 1;
        w.epoch_bumped();
        w.nodes[0].wakes += 1;
    };
    switch(&mut sim, DIRS[1]);
    sim.poll();
    sim.run_until("a certificate from B", |w| w.stats.installs == 1);
    restart_node(&sim.world, &mut sim.nodes, 0);
    switch(&mut sim, DIRS[0]);
    sim.poll();
    let n = sim.w().order_sends.len();
    sim.run_until("an order to A again", |w| w.order_sends.len() > n);
    sim.assert_clean();
    let sent = *sim.w().order_sends.last().unwrap();
    assert!(sent >= until, "{}s early", until - sent);
}

/// Review 3, finding 3: the console's phase follows the controller: no
/// Backoff once nothing waits.
#[test]
fn the_phase_is_idle_once_nothing_waits() {
    let name = OPTIONAL[0];
    let mut sim = Sim::new(&[0], &[]);
    sim.run_until("the first certificate", |w| w.stats.installs == 1);
    {
        let mut w = sim.w();
        w.fails_validation.insert(name.to_string());
        let s = w.settings.as_mut().unwrap();
        s.names = vec![name.to_string()];
        s.epoch += 1;
        w.epoch_bumped();
        w.nodes[0].wakes += 1;
    }
    sim.poll();
    sim.run_until("the failed validation", |w| {
        state_of(w).left_out.contains_key(name)
    });
    let start = sim.w().now;
    while sim.w().now < start + 6 * 3_600 {
        sim.tick();
    }
    sim.assert_clean();
    let w = sim.w();
    let state = state_of(&w);
    let waiting = state.next_attempt.is_some_and(|t| t > w.now)
        || state.rate_limited_until.is_some_and(|t| t > w.now);
    assert!(
        state.phase != rp_acme::Phase::Backoff || waiting,
        "{:?}",
        state.phase
    );
}

/// Review 3, finding 2: an order already finalized (its issuance counted)
/// whose download ran out of time is resumed without waiting for the
/// weekly count: resuming it costs no issuance.
#[test]
fn a_finalized_order_does_not_wait_for_the_weekly_count() {
    let mut sim = Sim::new(&[0], &[]);
    sim.run_until("the first certificate", |w| w.stats.installs == 1);
    let press = |sim: &mut Sim| {
        let mut w = sim.w();
        w.now += 7_200;
        let now = w.now;
        w.press(now);
        w.nodes[0].wakes += 1;
    };
    for k in 2..=3 {
        press(&mut sim);
        sim.poll();
        sim.run_until("the next certificate", |w| w.stats.installs == k);
    }
    press(&mut sim);
    sim.poll();
    let start = sim.w().now;
    // The fourth is issued, but its download fails until the deadline.
    while sim.w().now < start + 2 * DAY && sim.w().stats.installs < 4 {
        let early = sim.w().now < start + ORDER_DEADLINE + 120;
        if early && let Some(id) = sim.sent(|c| matches!(c, Call::Certificate { .. })) {
            sim.reply(id, Reply::Acme(AcmeError::Transport("reset".into())));
            continue;
        }
        sim.tick();
    }
    sim.assert_clean();
    let w = sim.w();
    assert_eq!(w.stats.installs, 4, "{}", report(&w));
}

/// Rule 7: a fifth certificate for the same names inside a week waits for
/// the week (only caught at many seeds in the random model).
#[test]
fn a_fifth_certificate_in_a_week_waits() {
    let mut sim = Sim::new(&[0], &[]);
    sim.run_until("the first certificate", |w| w.stats.installs == 1);
    let first = sim.w().finalized.values().map(|(t, _)| *t).min().unwrap();
    for k in 2..=5 {
        {
            let mut w = sim.w();
            w.now += 7_200;
            let now = w.now;
            w.press(now);
            w.nodes[0].wakes += 1;
        }
        sim.poll();
        sim.run_until("the next certificate", |w| w.stats.installs == k);
    }
    sim.assert_clean();
    let w = sim.w();
    let fifth = w.finalized.values().map(|(t, _)| *t).max().unwrap();
    assert!(
        fifth > first + 7 * DAY - 60,
        "the fifth after {}s",
        fifth - first
    );
}

/// Review 3: a problem without a type (a 5xx with a JSON body) is a hint,
/// not an answer: the order is not dropped (rule 8).
#[test]
fn a_problem_without_a_type_keeps_the_order() {
    let mut sim = Sim::new(&[0], &[]);
    sim.run_until("the order", |w| {
        !w.order_sends.is_empty() && state_of(w).order_url.is_some()
    });
    // A new process resumes the stored order; its first look at it gets a
    // problem without a type.
    restart_node(&sim.world, &mut sim.nodes, 0);
    sim.poll();
    let id = sim.wait_sent(|c| matches!(c, Call::Order { .. }));
    sim.reply(
        id,
        Reply::Acme(AcmeError::Problem {
            problem: Problem {
                kind: "about:blank".into(),
                detail: Some("Service Unavailable".into()),
                subproblems: Vec::new(),
            },
            retry_after: None,
        }),
    );
    sim.run_until("the certificate", |w| w.stats.installs == 1);
    sim.assert_clean();
    let w = sim.w();
    assert_eq!(w.order_sends.len(), 1, "{}", report(&w));
}

/// Review 3: "Renew now" puts back a name left out for its DNS too (the
/// administrator may just have fixed it).
#[test]
fn renew_now_puts_back_a_name_left_out_for_its_dns() {
    let name = OPTIONAL[0];
    let mut sim = Sim::new(&[0], &[name]);
    sim.w().dns.insert(name.to_string(), Dns::Elsewhere);
    sim.run_until("the first certificate", |w| w.stats.installs == 1);
    assert!(state_of(&sim.w()).left_out.contains_key(name));
    {
        let mut w = sim.w();
        w.dns.insert(name.to_string(), Dns::Here);
        w.now += 600;
        let now = w.now;
        w.press(now);
        w.nodes[0].wakes += 1;
    }
    sim.poll();
    let start = sim.w().now;
    sim.run_until("a certificate with the name", |w| {
        w.current_cert()
            .is_some_and(|c| c.names.iter().any(|n| n == name))
    });
    sim.assert_clean();
    assert!(sim.w().now < start + 3_600);
}

/// Found by the model (seed 17130 of 40000): while the settings name
/// another directory, the ARI lookup of a certificate is not asked of that
/// directory (it knows nothing of the certificate), and the lookup time
/// survives for when the settings name the issuer again.
#[test]
fn ari_is_asked_of_the_issuer_only() {
    let mut sim = Sim::new(&[0], &[]);
    sim.w().auth.get_mut(DIRS[0]).unwrap().info.ari = true;
    sim.run_until("the first certificate", |w| w.stats.installs == 1);
    for _ in 0..20 {
        sim.tick();
    }
    let switch = |sim: &mut Sim, dir: &str| {
        let mut w = sim.w();
        let s = w.settings.as_mut().unwrap();
        s.directory_url = Some(dir.to_string());
        s.epoch += 1;
        w.epoch_bumped();
        w.nodes[0].wakes += 1;
    };
    switch(&mut sim, DIRS[1]);
    sim.poll();
    // B cannot issue for two days.
    let start = sim.w().now;
    while sim.w().now < start + DAY {
        if let Some(id) = sim.sent(is_new_order) {
            let until = sim.w().now + 2 * DAY;
            sim.reply(
                id,
                Reply::Acme(AcmeError::Problem {
                    problem: problem("rateLimited", "slow down"),
                    retry_after: Some(until),
                }),
            );
            continue;
        }
        sim.tick();
    }
    sim.assert_clean();
    switch(&mut sim, DIRS[0]);
    sim.poll();
    let state = state_of(&sim.w());
    assert!(
        state.ari_check_at.is_some(),
        "the issuer's ARI is asked again after switching back"
    );
}

/// An account opened for the ARI lookup and answered rateLimited is a
/// wait too: the next opening waits for it (rule 7).
#[test]
fn a_rate_limited_account_on_the_ari_path_waits() {
    let mut sim = Sim::new(&[0], &[]);
    sim.w().auth.get_mut(DIRS[0]).unwrap().info.ari = true;
    sim.run_until("the first certificate", |w| w.stats.installs == 1);
    for _ in 0..20 {
        sim.tick();
    }
    {
        // A new process (no account in memory) with the lookup due.
        let mut w = sim.w();
        let mut state = state_of(&w);
        state.ari_check_at = Some(w.now);
        w.state_json = Some(serde_json::to_string(&state).unwrap());
    }
    restart_node(&sim.world, &mut sim.nodes, 0);
    sim.poll();
    let id = sim.wait_sent(|c| matches!(c, Call::Open { .. }));
    let until = sim.w().now + 5_000;
    sim.reply(
        id,
        Reply::Acme(AcmeError::Problem {
            problem: problem("rateLimited", "too many accounts"),
            retry_after: Some(until),
        }),
    );
    while sim.w().now < until - 1 {
        assert!(
            sim.sent(|c| matches!(c, Call::Open { .. })).is_none(),
            "opened again during the wait"
        );
        sim.tick();
    }
    sim.assert_clean();
}

/// A store error after this step's own install is no failure: the state
/// records the install, without a backoff (rule 7).
#[test]
fn a_store_error_after_an_install_is_no_failure() {
    let mut sim = Sim::new(&[0], &[]);
    let id = sim.wait_sent(|c| matches!(c, Call::Certificate { .. }));
    // The write after the install fails; the one after the store error
    // goes through.
    sim.w().fail_saves = 1;
    sim.answer(id);
    assert_eq!(sim.w().stats.installs, 1);
    let state = state_of(&sim.w());
    assert_eq!(state.failures, 0);
    assert!(state.last_error.is_none(), "{:?}", state.last_error);
}

/// An install whose writes were all lost ends the failure backoff when
/// the next step takes it in (plan::adopt), like a written install does.
#[test]
fn taking_an_install_in_ends_the_backoff() {
    let mut sim = Sim::new(&[], &[]);
    let epoch = sim.w().epoch();
    sim.w().state_json = Some(format!("{{\"epoch\":{epoch},\"failures\":2}}"));
    sim.nodes[0] = Some(spawn(&sim.world, 0));
    sim.poll();
    let id = sim.wait_sent(|c| matches!(c, Call::Certificate { .. }));
    // Both writes after the install fail.
    sim.w().fail_saves = 2;
    sim.answer(id);
    assert_eq!(sim.w().stats.installs, 1);
    assert_eq!(state_of(&sim.w()).failures, 2);
    sim.run_until("the install taken in", |w| {
        state_of(w).cert_generation.is_some()
    });
    let state = state_of(&sim.w());
    assert_eq!(state.failures, 0);
    assert!(state.next_attempt.is_none() && state.last_error.is_none());
}

/// CodeRabbit 4897628052: the placeholder goes in only if no certificate
/// exists when the store installs it, so an upload that commits between
/// the check and the install stays the served certificate.
#[test]
fn the_placeholder_never_covers_an_upload() {
    let world: W = Arc::new(Mutex::new(World::new(1)));
    let admin = Handle {
        world: world.clone(),
        node: NODES,
        inc: 0,
    };
    block_on(admin.put_tls_settings(
        TlsSettingsUpdate {
            source: CertSource::Acme,
            directory_url: Some(DIRS[0].to_string()),
            contact: None,
            eab: EabUpdate::Clear,
            challenge: ChallengeKind::TlsAlpn01,
            key_type: KeyType::EcdsaP256,
            names: Vec::new(),
            expected_epoch: rp_store::tls::ExpectedEpoch::Any,
            account_credentials: None,
        },
        T0,
    ))
    .unwrap();
    lock(&world).upload_before_placeholder = Some(StoredCertificate {
        generation: 0,
        source: CertSource::Uploaded,
        key_id: 0,
        chain_pem: String::new(),
        names: vec![HOST.to_string()],
        not_before: T0,
        not_after: T0 + 90 * DAY,
        installed_at: T0,
    });
    let installed = block_on(rp_acme::ensure_placeholder(&admin, HOST, T0)).unwrap();
    assert_eq!(installed, None);
    let w = lock(&world);
    assert_eq!(w.certs.len(), 1);
    assert_eq!(w.current_cert().unwrap().source, CertSource::Uploaded);
}

/// CodeRabbit 4897628054: a node whose lease passed to another node (which
/// published the same token again) between its own check and the delete
/// does not remove the new holder's answer: the store checks the lease in
/// the delete's transaction.
#[test]
fn a_late_withdrawal_leaves_the_new_holders_answer() {
    let mut sim = Sim::new(&[0], &[]);
    sim.run_until("the challenge is ready", |w| {
        !w.background_work().is_empty()
    });
    let token = {
        let w = sim.w();
        let row = w.rows.values().next().expect("a stored answer");
        row.challenge.token.clone()
    };
    sim.w().steal_before_withdraw = true;
    // The authority validates; the node sees it and withdraws.
    sim.run_until("the withdrawal", |w| !w.steal_before_withdraw);
    sim.assert_clean();
    let w = sim.w();
    assert!(
        w.rows.values().any(|r| r.challenge.token == token),
        "the new holder's answer was removed"
    );
}

/// CodeRabbit 4894302435: a stored order the authority reports valid (its
/// certificate issued, the download lost with the process) is resumed
/// and its certificate downloaded, not ordered again.
#[test]
fn a_stored_valid_order_is_downloaded_not_reordered() {
    let mut sim = Sim::new(&[0], &[]);
    sim.run_until("the download", |w| {
        w.ops.values().any(|op| {
            matches!(op.call, Call::Certificate { .. }) && matches!(op.stage, Stage::Sent)
        })
    });
    // The process ends with the download in flight.
    restart_node(&sim.world, &mut sim.nodes, 0);
    sim.poll();
    sim.run_until("the certificate", |w| w.stats.installs == 1);
    sim.assert_clean();
    assert_eq!(sim.w().order_sends.len(), 1);
}

/// CodeRabbit 4894302435: a stored order the authority reports processing
/// is resumed and polled until valid, not ordered again.
#[test]
fn a_stored_processing_order_is_polled_not_reordered() {
    let mut sim = Sim::new(&[0], &[]);
    let id = sim.wait_sent(|c| matches!(c, Call::Finalize { .. }));
    // The authority takes the CSR (processing); the answer is lost with
    // the process.
    sim.w().act(id);
    restart_node(&sim.world, &mut sim.nodes, 0);
    sim.poll();
    sim.run_until("the certificate", |w| w.stats.installs == 1);
    sim.assert_clean();
    assert_eq!(sim.w().order_sends.len(), 1);
}

/// Found by the model (seed 28418 of 40000): near expiry, a backoff set
/// earlier, when there was time (12 hours), is cut to the 1-hour cap
/// (rule 7, docs/acme.md 7), so the certificate does not run out behind
/// it.
#[test]
fn an_earlier_backoff_is_cut_near_expiry() {
    let mut sim = Sim::new(&[0], &[]);
    sim.run_until("the first certificate", |w| w.stats.installs == 1);
    for _ in 0..20 {
        sim.tick();
    }
    let start = {
        let mut w = sim.w();
        let not_after = w.current_cert().unwrap().not_after;
        w.now = not_after - 2 * DAY;
        let now = w.now;
        let mut state = state_of(&w);
        state.failures = 5;
        state.next_attempt = Some(now + 12 * 3_600);
        w.state_json = Some(serde_json::to_string(&state).unwrap());
        w.nodes[0].wakes += 1;
        now
    };
    sim.poll();
    let orders = sim.w().order_sends.len();
    sim.run_until("a renewal order", |w| w.order_sends.len() > orders);
    let sent = *sim.w().order_sends.last().unwrap();
    assert!(
        sent - start <= limits::URGENT_BACKOFF + limits::URGENT_BACKOFF / 10,
        "ordered after {}s",
        sent - start
    );
}

/// Near expiry, a failure before the gate (here the hostname's DNS) does
/// not keep a longer wait written earlier: the step would sleep through
/// it (rule 7, docs/acme.md 7).
#[test]
fn a_failure_near_expiry_cuts_a_longer_written_wait() {
    let mut sim = Sim::new(&[0], &[]);
    sim.run_until("the first certificate", |w| w.stats.installs == 1);
    for _ in 0..20 {
        sim.tick();
    }
    {
        let mut w = sim.w();
        let not_after = w.current_cert().unwrap().not_after;
        w.now = not_after - 2 * DAY;
        let now = w.now;
        let mut state = state_of(&w);
        state.next_attempt = Some(now + 12 * 3_600);
        w.state_json = Some(serde_json::to_string(&state).unwrap());
        w.dns.insert(HOST.to_string(), Dns::Missing);
        w.nodes[0].wakes += 1;
    }
    sim.poll();
    while let Some(id) = sim.sent(|c| matches!(c, Call::Resolve { .. })) {
        sim.answer(id);
    }
    let w = sim.w();
    let state = state_of(&w);
    assert_eq!(
        state.last_error.map(|e| e.code),
        Some("dns.hostname".to_string())
    );
    let wait = state.next_attempt.unwrap() - w.now;
    assert!(wait <= limits::URGENT_BACKOFF + limits::URGENT_BACKOFF / 10);
}

/// Near expiry, a backoff held only in memory (its writes failed), set
/// when there was time, is cut to the cap too, not only the written one
/// (rule 7, docs/acme.md 7).
#[test]
fn a_backoff_held_in_memory_is_cut_near_expiry() {
    let mut sim = Sim::new(&[0], &[]);
    sim.run_until("the first certificate", |w| w.stats.installs == 1);
    for _ in 0..20 {
        sim.tick();
    }
    {
        // Three days and an hour left: not near expiry yet.
        let mut w = sim.w();
        let not_after = w.current_cert().unwrap().not_after;
        w.now = not_after - limits::URGENT_WITHIN - 3_600;
        let mut state = state_of(&w);
        state.failures = 4;
        w.state_json = Some(serde_json::to_string(&state).unwrap());
        w.dns.insert(HOST.to_string(), Dns::Missing);
        // Both writes of the failure fail: a 12-hour wait held in memory.
        w.fail_saves = 2;
        w.nodes[0].wakes += 1;
    }
    sim.poll();
    while let Some(id) = sim.sent(|c| matches!(c, Call::Resolve { .. })) {
        sim.answer(id);
    }
    assert_eq!(
        state_of(&sim.w()).failures,
        4,
        "the failure was not written"
    );
    let urgent = {
        // Two hours later: near expiry, the DNS fixed.
        let mut w = sim.w();
        w.dns.insert(HOST.to_string(), Dns::Here);
        w.now += 2 * 3_600;
        w.nodes[0].wakes += 1;
        w.now
    };
    sim.poll();
    let orders = sim.w().order_sends.len();
    sim.run_until("a renewal order", |w| w.order_sends.len() > orders);
    let sent = *sim.w().order_sends.last().unwrap();
    assert!(
        sent - urgent <= limits::URGENT_BACKOFF + limits::URGENT_BACKOFF / 10,
        "ordered after {}s",
        sent - urgent
    );
}

/// CodeRabbit 4934783048: a backoff set just before the certificate comes
/// near its end (12 hours) is cut to the cap at the first urgent second,
/// without a wake: the step sleeps no further than that second.
#[test]
fn a_backoff_into_the_urgent_window_is_cut_without_a_wake() {
    let mut sim = Sim::new(&[0], &[]);
    sim.run_until("the first certificate", |w| w.stats.installs == 1);
    for _ in 0..20 {
        sim.tick();
    }
    let urgent = {
        // An hour before the urgent window; the next failure waits 12
        // hours.
        let mut w = sim.w();
        let not_after = w.current_cert().unwrap().not_after;
        w.now = not_after - limits::URGENT_WITHIN - 3_600;
        let mut state = state_of(&w);
        state.failures = 4;
        w.state_json = Some(serde_json::to_string(&state).unwrap());
        w.dns.insert(HOST.to_string(), Dns::Missing);
        w.nodes[0].wakes += 1;
        not_after - limits::URGENT_WITHIN
    };
    sim.poll();
    while let Some(id) = sim.sent(|c| matches!(c, Call::Resolve { .. })) {
        sim.answer(id);
    }
    {
        let mut w = sim.w();
        let state = state_of(&w);
        assert_eq!(state.failures, 5);
        assert!(state.next_attempt.unwrap() > urgent + 6 * 3_600);
        w.dns.insert(HOST.to_string(), Dns::Here);
    }
    let orders = sim.w().order_sends.len();
    sim.run_until("a renewal order", |w| w.order_sends.len() > orders);
    let sent = *sim.w().order_sends.last().unwrap();
    assert!(
        sent - urgent <= 1 + limits::URGENT_BACKOFF + limits::URGENT_BACKOFF / 10,
        "the renewal is ordered within one capped wait of the urgent window"
    );
}

/// CodeRabbit 4934783082: near expiry, a failure caps the backoff this
/// process holds in memory too, not only the written one: the next look
/// does not find the longer wait again.
#[test]
fn a_failure_near_expiry_cuts_the_backoff_held_in_memory() {
    let mut sim = Sim::new(&[0], &[]);
    sim.run_until("the first certificate", |w| w.stats.installs == 1);
    for _ in 0..20 {
        sim.tick();
    }
    {
        // Not near expiry yet: a 12-hour wait, held only in memory.
        let mut w = sim.w();
        let not_after = w.current_cert().unwrap().not_after;
        w.now = not_after - limits::URGENT_WITHIN - 3_600;
        let mut state = state_of(&w);
        state.failures = 4;
        w.state_json = Some(serde_json::to_string(&state).unwrap());
        w.dns.insert(HOST.to_string(), Dns::Missing);
        w.fail_saves = 2;
        w.nodes[0].wakes += 1;
    }
    sim.poll();
    while let Some(id) = sim.sent(|c| matches!(c, Call::Resolve { .. })) {
        sim.answer(id);
    }
    assert_eq!(state_of(&sim.w()).failures, 4, "the wait is in memory");
    let urgent = {
        // Near expiry: the DNS still fails, and this failure is written.
        let mut w = sim.w();
        w.now += 2 * 3_600;
        w.nodes[0].wakes += 1;
        w.now
    };
    sim.poll();
    while let Some(id) = sim.sent(|c| matches!(c, Call::Resolve { .. })) {
        sim.answer(id);
    }
    {
        let mut w = sim.w();
        assert_eq!(state_of(&w).failures, 5);
        w.dns.insert(HOST.to_string(), Dns::Here);
    }
    let orders = sim.w().order_sends.len();
    sim.run_until("a renewal order", |w| w.order_sends.len() > orders);
    let sent = *sim.w().order_sends.last().unwrap();
    assert!(
        sent - urgent <= limits::URGENT_BACKOFF + limits::URGENT_BACKOFF / 10,
        "ordered after {}s",
        sent - urgent
    );
}

/// CodeRabbit 4934783057: each withdrawal carries a guard of its own
/// time: a slow first one does not leave the next with a stale one.
#[test]
fn each_withdrawal_has_a_guard_of_its_time() {
    let mut sim = Sim::new(&[0], &[OPTIONAL[0]]);
    sim.run_until("two stored answers", |w| w.rows.len() >= 2);
    {
        // The settings change: the attempt ends, withdrawing both, and the
        // first withdrawal's answer is slow.
        let mut w = sim.w();
        w.slow_withdraw = Some(10);
        let settings = w.settings.as_mut().unwrap();
        settings.epoch += 1;
        w.epoch_bumped();
        w.nodes[0].wakes += 1;
    }
    sim.poll();
    sim.run_until("the withdrawals", |w| {
        w.slow_withdraw.is_none() && w.rows.is_empty()
    });
    sim.assert_clean();
}

/// CodeRabbit 4934783067 and 4936213970: a withdrawal that gets no answer
/// (a lock wait on the lease row) holds the controller until its lease
/// ends, when that comes before the attempt's deadline, and not a second
/// longer.
#[test]
fn a_hanging_withdrawal_holds_the_controller_until_its_lease_ends() {
    let mut sim = Sim::new(&[0], &[]);
    sim.run_until("a stored answer", |w| !w.rows.is_empty());
    let steps = {
        let mut w = sim.w();
        w.hang_withdraws = true;
        w.nodes[0].steps_ended
    };
    sim.run_until("the step ends", |w| w.nodes[0].steps_ended > steps);
    {
        let w = sim.w();
        let (lease, deadline) = w.hung.expect("a withdrawal hung");
        assert!(
            lease < deadline.expect("an attempt"),
            "the lease ends first"
        );
        assert_eq!(w.nodes[0].last_step_end, lease);
    }
    sim.w().hang_withdraws = false;
    sim.run_until("the certificate", |w| w.stats.installs == 1);
    sim.assert_clean();
}

/// CodeRabbit 4936213970: the same when the attempt's deadline comes
/// first: the controller is held until the deadline, and sends no other
/// withdrawal after it.
#[test]
fn a_hanging_withdrawal_holds_the_controller_until_the_deadline() {
    let mut sim = Sim::new(&[0], &[]);
    // Everything is answered, nothing validated, until 100 s before the
    // attempt's deadline (the lease, renewed with 150 s left, outlives it).
    let quiet = |sim: &mut Sim| {
        if let Some(id) = sim.sent(|_| true) {
            sim.answer(id);
        } else {
            {
                let mut w = sim.w();
                let at = w.earliest_sleep().unwrap_or(w.now + 60);
                w.now = at;
            }
            sim.poll();
        }
    };
    for _ in 0..10_000 {
        let w = sim.w();
        if w.nodes[0]
            .attempt_deadline
            .is_some_and(|d| w.now >= d - 100)
        {
            break;
        }
        drop(w);
        quiet(&mut sim);
    }
    let steps = {
        let mut w = sim.w();
        let (d, now) = (w.nodes[0].attempt_deadline, w.now);
        assert!(d.is_some_and(|d| now >= d - 100), "{d:?} {now}");
        w.hang_withdraws = true;
        w.nodes[0].steps_ended
    };
    // The authority validates; the node sees it and withdraws.
    sim.run_until("the step ends", |w| w.nodes[0].steps_ended > steps);
    {
        let w = sim.w();
        let (lease, deadline) = w.hung.expect("a withdrawal hung");
        let deadline = deadline.expect("an attempt");
        assert!(deadline < lease, "the deadline comes first");
        assert_eq!(w.nodes[0].last_step_end, deadline);
    }
    sim.assert_clean();
}

/// CodeRabbit 4936213946: a 12-hour backoff decided one second before the
/// urgent window, whose write takes 3 s (the window opens meanwhile), is
/// still cut: the step looks again at once, not 12 hours later.
#[test]
fn a_slow_write_into_the_urgent_window_still_looks_again() {
    let mut sim = Sim::new(&[0], &[]);
    sim.run_until("the first certificate", |w| w.stats.installs == 1);
    for _ in 0..20 {
        sim.tick();
    }
    let urgent = {
        let mut w = sim.w();
        let not_after = w.current_cert().unwrap().not_after;
        // Exactly 3 days left: not near expiry yet, by one second.
        w.now = not_after - limits::URGENT_WITHIN;
        let mut state = state_of(&w);
        state.failures = 4;
        w.state_json = Some(serde_json::to_string(&state).unwrap());
        w.dns.insert(HOST.to_string(), Dns::Missing);
        w.slow_save = Some(3);
        w.nodes[0].wakes += 1;
        w.now
    };
    sim.poll();
    while let Some(id) = sim.sent(|c| matches!(c, Call::Resolve { .. })) {
        sim.answer(id);
    }
    {
        let mut w = sim.w();
        // The first failure (a 12-hour wait), and the look again at once
        // (the DNS still failing: a capped one).
        assert!(state_of(&w).failures >= 5);
        assert!(w.now > urgent + 1, "the write ran into the window");
        w.dns.insert(HOST.to_string(), Dns::Here);
    }
    let orders = sim.w().order_sends.len();
    sim.run_until("a renewal order", |w| w.order_sends.len() > orders);
    let sent = *sim.w().order_sends.last().unwrap();
    assert!(
        sent - urgent <= 3 + limits::URGENT_BACKOFF + limits::URGENT_BACKOFF / 10,
        "ordered {}s after the failure",
        sent - urgent
    );
}
