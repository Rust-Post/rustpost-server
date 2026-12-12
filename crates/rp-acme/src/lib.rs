//! Built-in certificates: the ACME controller (docs/acme.md).
//!
//! The controller keeps the rules of docs/acme.md section 2. It holds the
//! state and makes every decision, and does no real I/O: the authority,
//! the store, the lease, the clock, the resolver, the challenge responder
//! and the nodes that serve the certificate are traits, so the model test
//! (`tests/model.rs`) can drive it with fakes in any order.
//!
//! The rules, numbered as in the design:
//!
//! 1. Something valid is always served.
//! 2. Older is never newer (generations).
//! 3. One issuer (the `acme` job lease).
//! 4. Stale work is dropped (the settings epoch, checked after every
//!    `await`).
//! 5. The challenge certificate only answers the challenge.
//! 6. Challenges do not outlive their order.
//! 7. The authority is not hammered (persisted backoff and counters).
//! 8. An answer is not a hint.
//! 9. Every request ends (time limits, an order deadline).
//! 10. The key changes only when asked.
//! 11. Renewal starts in time.

#[cfg(feature = "client")]
pub mod client;
pub mod controller;
pub mod limits;
pub mod plan;
pub mod preflight;
pub mod x509;

pub use controller::{Controller, ControllerError, Step, Why, ensure_placeholder};

use async_trait::async_trait;
use rp_store::tls::{ChallengeKind, Eab};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

// ---------------------------------------------------------------------------
// The authority (RFC 8555), addressed by URL so a restarted node can resume.

/// What the directory offers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectoryInfo {
    /// `renewalInfo` is present (RFC 9773).
    pub ari: bool,
    pub terms_of_service: Option<String>,
    /// `externalAccountRequired`.
    pub eab_required: bool,
}

/// An RFC 7807 problem document from the authority: an answer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Problem {
    /// Such as `urn:ietf:params:acme:error:rateLimited`.
    pub kind: String,
    pub detail: Option<String>,
    /// Problems per identifier, if any.
    pub subproblems: Vec<(Option<String>, String)>,
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AcmeError {
    /// The authority answered with a problem document about this request.
    #[error("authority: {problem:?}")]
    Problem {
        problem: Problem,
        /// `Retry-After`, Unix seconds.
        retry_after: Option<i64>,
    },
    /// No answer: connection failure, a reset, an unreadable reply. A hint,
    /// never a verdict (rule 8).
    #[error("transport: {0}")]
    Transport(String),
    /// The request ran out of time (rule 9). A hint.
    #[error("timed out")]
    Timeout,
    /// The directory lacks something the request needs (ARI, EAB).
    #[error("unsupported: {0}")]
    Unsupported(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum OrderStatus {
    Pending,
    Ready,
    Processing,
    Valid,
    Invalid,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuthzStatus {
    Pending,
    Valid,
    Invalid,
    Deactivated,
    Expired,
    Revoked,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChallengeStatus {
    Pending,
    Processing,
    Valid,
    Invalid,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OrderSnapshot {
    pub url: String,
    pub status: OrderStatus,
    pub names: Vec<String>,
    pub authorizations: Vec<String>,
    pub error: Option<Problem>,
    /// Unix seconds.
    pub expires: Option<i64>,
    /// `Retry-After` of this answer, Unix seconds.
    pub retry_after: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ChallengeSnapshot {
    pub kind: Option<ChallengeKind>,
    pub url: String,
    pub token: String,
    pub status: ChallengeStatus,
    pub error: Option<Problem>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthzSnapshot {
    pub url: String,
    pub name: String,
    pub status: AuthzStatus,
    pub challenges: Vec<ChallengeSnapshot>,
    pub expires: Option<i64>,
    /// `Retry-After` of this answer, Unix seconds.
    pub retry_after: Option<i64>,
}

/// The ARI window (RFC 9773, section 4.2), Unix seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RenewalWindow {
    pub start: i64,
    pub end: i64,
    /// When to ask again.
    pub retry_after: Option<i64>,
}

/// One account at one directory. Every call is one request with its own
/// time limit (rule 9); the implementation maps a timeout to
/// [`AcmeError::Timeout`].
#[async_trait]
pub trait Authority: Send + Sync {
    fn directory(&self) -> &DirectoryInfo;
    /// `token.thumbprint` for a challenge token.
    fn key_authorization(&self, token: &str) -> String;
    /// `replaces` is the DER of the served certificate, which the order
    /// replaces (RFC 9773, section 5); pass it only when the directory has
    /// ARI.
    async fn new_order(
        &self,
        names: &[String],
        replaces: Option<&[u8]>,
    ) -> Result<OrderSnapshot, AcmeError>;
    async fn order(&self, url: &str) -> Result<OrderSnapshot, AcmeError>;
    async fn authorization(&self, url: &str) -> Result<AuthzSnapshot, AcmeError>;
    /// Tells the authority to validate the challenge at `url`.
    async fn challenge_ready(&self, url: &str) -> Result<(), AcmeError>;
    async fn finalize(&self, order_url: &str, csr_der: &[u8]) -> Result<OrderSnapshot, AcmeError>;
    /// The chain, PEM, once the order is valid.
    async fn certificate(&self, order_url: &str) -> Result<String, AcmeError>;
    /// The ARI window of a certificate (DER of the server certificate).
    async fn renewal_info(&self, certificate_der: &[u8]) -> Result<RenewalWindow, AcmeError>;
}

/// What it takes to reach an account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountRequest {
    pub directory_url: String,
    pub contact: Option<String>,
    pub eab: Option<Eab>,
    /// Stored credentials, if an account exists already.
    pub credentials: Option<String>,
}

pub struct OpenedAccount {
    pub authority: Arc<dyn Authority>,
    /// Credentials of a newly created account, to store; `None` when the
    /// request's credentials were used.
    pub new_credentials: Option<String>,
}

/// Opens (and when needed creates) the account.
#[async_trait]
pub trait Authorities: Send + Sync {
    async fn open(&self, request: &AccountRequest) -> Result<OpenedAccount, AcmeError>;
}

// ---------------------------------------------------------------------------
// The rest of the outside world.

#[async_trait]
pub trait Clock: Send + Sync {
    /// Unix seconds.
    fn now(&self) -> i64;
    /// Returns at `at` or later, or as soon as [`Clock::wake`] is called.
    async fn sleep_until(&self, at: i64);
    /// Ends a pending `sleep_until` early (settings changed, "Renew now").
    fn wake(&self);
}

/// The `job_lease` table (`rp_store::Store::claim_job`).
#[async_trait]
pub trait Leases: Send + Sync {
    /// Claims or extends `name` for `owner` until `until`, if it is free,
    /// expired at `now`, or already `owner`'s.
    async fn claim(&self, name: &str, owner: &str, now: i64, until: i64) -> rp_store::Result<bool>;
}

#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ResolveError {
    /// NXDOMAIN or no address records: an answer.
    #[error("no such name")]
    NotFound,
    /// The lookup failed: a hint.
    #[error("lookup failed: {0}")]
    Failed(String),
}

/// DNS for the preflight (docs/acme.md 4).
#[async_trait]
pub trait Resolver: Send + Sync {
    /// The A and AAAA addresses of `name`, CNAMEs followed.
    async fn addresses(&self, name: &str) -> Result<Vec<IpAddr>, ResolveError>;
}

/// This node's in-memory challenge answers. The store holds them too, for
/// other nodes; this is what this node serves at once.
pub trait Responder: Send + Sync {
    fn publish(&self, kind: ChallengeKind, name: &str, token: &str, key_authorization: &str);
    fn withdraw(&self, kind: ChallengeKind, name: &str, token: &str);
}

/// The nodes that serve the certificate: told after an install.
pub trait Installed: Send + Sync {
    fn installed(&self, generation: i64);
}

// ---------------------------------------------------------------------------
// Persisted state (`acme_state`, JSON). The admin API reads it for status.

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct AcmeState {
    /// The epoch this state belongs to.
    pub epoch: i64,
    /// The order being worked on, resumed while its epoch holds.
    pub order_url: Option<String>,
    pub order_epoch: Option<i64>,
    /// No order before this (backoff, ARI, rate limits), Unix seconds.
    pub next_attempt: Option<i64>,
    /// Consecutive failed orders.
    pub failures: u32,
    /// Start times of recent orders (docs/acme.md 7).
    pub attempts: Vec<i64>,
    /// Recent issuances: time and the sorted set of names.
    pub issued: Vec<(i64, Vec<String>)>,
    /// When the next renewal is due (ARI or a third of the lifetime).
    pub renew_at: Option<i64>,
    /// When to ask for the ARI window again.
    pub ari_check_at: Option<i64>,
    pub last_error: Option<LastError>,
    /// Optional names left out, and why (`dns.elsewhere`, `dns.missing`,
    /// `validation.failed`).
    pub left_out: BTreeMap<String, LeftOut>,
    /// What the controller is doing, for the console.
    pub phase: Phase,
    /// No order before this: the authority answered `rateLimited`. Kept
    /// across a new epoch, unlike the failure backoff.
    pub rate_limited_until: Option<i64>,
    /// The names of `order_url`, so a resumed order is one for the names
    /// wanted now.
    pub order_names: Vec<String>,
    /// A CSR was sent for `order_url`, and counted in `issued`.
    pub order_finalized: bool,
    /// The key the CSR of `order_url` was made with.
    pub order_key_id: Option<i64>,
    /// The certificate generation `renew_at` and `ari_check_at` belong to.
    pub renew_for_generation: Option<i64>,
    /// The generation and the directory of the last certificate the
    /// controller installed (a new directory makes a renewal due).
    pub cert_generation: Option<i64>,
    pub cert_directory: Option<String>,
    /// The directory of the certificate about to be installed, written
    /// before the install.
    pub install_directory: Option<String>,
    /// The "Renew now" press whose names failing validation were already
    /// put back.
    pub renew_request_seen: Option<i64>,
    /// The directory `rate_limited_until` belongs to: the wait of one
    /// authority does not hold at another.
    pub rate_limited_directory: Option<String>,
    /// The `rateLimited` waits of the other directories, kept for when the
    /// settings name them again (a few, pruned when they end).
    pub rate_limited_elsewhere: BTreeMap<String, i64>,
    /// The generation a `newOrder` with `replaces` was sent for: an
    /// authority takes `replaces` for a certificate once (RFC 9773,
    /// section 5), even when that order was abandoned.
    pub replaces_sent_for: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LastError {
    pub at: i64,
    /// A stable code (`acme.rate_limited`, `acme.validation`,
    /// `acme.unreachable`, `dns.hostname`, ...).
    pub code: String,
    pub problem: Option<Problem>,
    #[serde(default)]
    pub names: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LeftOut {
    pub reason: String,
    pub detail: Option<String>,
    #[serde(default)]
    pub since: i64,
    /// When it is tried again by itself (a day after a failed validation).
    pub until: Option<i64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Phase {
    #[default]
    Idle,
    Ordering,
    Authorizing,
    Finalizing,
    Downloading,
    Installing,
    Backoff,
}

/// The parts the controller is built from.
pub struct Parts {
    /// The hostname, always on the certificate.
    pub hostname: String,
    /// This node's lease owner name.
    pub node: String,
    pub store: Arc<dyn rp_store::TlsStore>,
    pub leases: Arc<dyn Leases>,
    pub authorities: Arc<dyn Authorities>,
    pub clock: Arc<dyn Clock>,
    pub resolver: Arc<dyn Resolver>,
    pub responder: Arc<dyn Responder>,
    pub installed: Arc<dyn Installed>,
}
