//! The server's certificate (docs/acme.md 11): what is served, the ACME
//! settings and status, the DNS preflight, uploads and the staged key
//! change. Server administrators only.
//!
//! The rules these routes keep:
//!
//! 1. When `[tls]` names files, nothing here changes anything: every
//!    change answers `tls.managed_by_file`.
//! 2. Every change goes through the store, which bumps the epoch where
//!    docs/acme.md says so; then the controller is woken (`on_tls_change`).
//!    These routes never install an ACME certificate and never run an
//!    order themselves.
//! 3. ACME settings are stored only after the directory answered: an
//!    account is opened (made when there is none, and its credentials
//!    stored first-wins, `rp_store::tls` rule 5) before the settings
//!    change. A directory that cannot be read is `acme.unreachable` and
//!    changes nothing.
//! 4. An upload replaces the served certificate only with a chain that
//!    parses, whose key matches, that names the hostname and that is valid
//!    now; and, when secure TLSA records are published and none names its
//!    key (or that cannot be told), only when the administrator confirmed
//!    it. The published records decide, not the certificate stored before.
//! 5. The staged key becomes current only once its TLSA record has been
//!    seen in DNS for its TTL and for at least [`MIN_TLSA_WAIT`], or when
//!    the hostname publishes no secure TLSA record at all (docs/acme.md 6).
//!    A DNS lookup that fails is not a sighting.
//! 6. Every decision that depends on stored state is made inside the
//!    store transaction that writes (`rp_store::tls` rules 7 and 8): staging
//!    and switching a key need ACME as the source then, a `null` binding
//!    keeps the one stored then, an `expectedEpoch` is compared then
//!    (compare and set), and only a write that changes something starts an
//!    epoch and wakes the controller. A change commits only
//!    against the state it was checked on: a key switch
//!    or drop names the staged key by the TLSA record the administrator
//!    saw, and an upload the generation its checks (the DANE one
//!    included) were made against. Another change in between makes it
//!    answer `tls.key_changed`, or, for an upload, check again against the
//!    new certificate (at most [`UPLOAD_ATTEMPTS`] times).
//! 7. The certificate shown as served is the one this node's listener
//!    serves (one `CertStore` snapshot); a newer one the database holds is
//!    `pendingGeneration`.

use crate::Admin;
use crate::auth::Authz;
use crate::error::{ApiError, FieldError, Problem};
use crate::extract::{JsonBody, OptionalJsonBody};
use crate::model::timestamp;
use crate::resolve::{DnsError, RecordKind, Status};
use axum::Json;
use axum::extract::State;
use rp_acme::{AccountRequest, AcmeError, AcmeState, Authorities};
use rp_mail::admin::ListQuery;
use rp_store::StoreError;
use rp_store::tls::{
    CertSource, ChallengeKind, Eab, EabUpdate, ExpectedEpoch, KeyState, KeyType, NewCertificate,
    TlsKey, TlsSettings, TlsSettingsUpdate, TlsStore, UploadKey,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use utoipa::ToSchema;

type Result<T> = std::result::Result<T, ApiError>;

const CSRF_DESCRIPTION: &str = "Must be `1` on every request that changes state.";
/// The optional names offered per hosted domain (docs/acme.md 4).
/// The most `PUT /tls/acme` waits for the authority (the directory, then
/// the account), so its answer arrives before the console's own 45 s
/// limit. An account made after this gave up is made again next time.
pub const OPEN_LIMIT: Duration = Duration::from_secs(25);

const CANDIDATE_LABELS: [&str; 4] = ["autoconfig", "autodiscover", "mta-sts", "openpgpkey"];
/// Let's Encrypt allows 100 names per certificate; one is the hostname.
const MAX_NAMES: usize = 99;
/// How long a TLSA record is assumed to be cached when the resolver does
/// not tell its TTL.
const DEFAULT_TLSA_TTL: i64 = 3600;
/// The least a staged key's record must have been in DNS before the
/// switch: a cache may still hold the RRset from before the record was
/// added, under the TTL it had then, which a lowered TTL now does not show.
pub const MIN_TLSA_WAIT: i64 = 86_400;
/// How often an upload checks again when the served certificate changed
/// under it.
const UPLOAD_ATTEMPTS: usize = 3;
/// Orders per hour and per day, whatever the reason (docs/acme.md 7).
const ORDERS_PER_HOUR: usize = 3;
const ORDERS_PER_DAY: usize = 10;
const LOOKUP_TIMEOUT: Duration = crate::check::LOOKUP_TIMEOUT;

/// Where the served certificate comes from (docs/acme.md 1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TlsMode {
    /// `[tls]` names a certificate and a key file: shown, never changed.
    #[default]
    Files,
    /// `[tls] managed = true`: the database holds it.
    Managed,
}

/// What the certificate routes are built with; see the `with_tls_*`
/// methods of [`Admin`].
#[derive(Clone)]
pub(crate) struct TlsConfig {
    pub mode: TlsMode,
    pub store: Option<Arc<dyn TlsStore>>,
    pub authorities: Option<Arc<dyn Authorities>>,
    pub on_change: Arc<dyn Fn() + Send + Sync>,
    pub http_challenge: bool,
    pub clock: Arc<dyn Fn() -> i64 + Send + Sync>,
    /// [`OPEN_LIMIT`]; shorter in tests.
    pub open_limit: Duration,
}

impl Default for TlsConfig {
    fn default() -> Self {
        Self {
            mode: TlsMode::Files,
            store: None,
            authorities: None,
            on_change: Arc::new(|| {}),
            http_challenge: false,
            clock: Arc::new(unix_now),
            open_limit: OPEN_LIMIT,
        }
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

// ---------------------------------------------------------------------------
// The answers.

/// The certificate the server serves.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct ServedCertificate {
    /// `null` for a certificate from files.
    pub generation: Option<i64>,
    pub names: Vec<String>,
    pub issuer: String,
    pub not_before: String,
    pub not_after: String,
    /// `ecdsa-p256`, `ecdsa-p384`, `rsa-2048`, `rsa-3072`, `rsa-4096`, or
    /// `null` for another key.
    pub key_type: Option<String>,
    /// The `3 1 1` TLSA value of its key.
    pub tlsa: String,
    pub self_signed: bool,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AcmeLastError {
    pub at: String,
    pub code: String,
    pub detail: Option<String>,
    pub names: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct LeftOutName {
    pub name: String,
    /// `dns.elsewhere`, `dns.missing` or `validation.failed`.
    pub reason: String,
    pub detail: Option<String>,
    /// When it is tried again by itself.
    pub until: Option<String>,
}

/// The ACME settings and what the controller is doing.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct AcmeStatus {
    pub directory: Option<String>,
    pub contact: Option<String>,
    /// `tls-alpn-01` or `http-01`.
    pub challenge: String,
    pub key_type: String,
    /// The optional names ticked.
    pub names: Vec<String>,
    /// An EAB key is stored; it is never returned.
    pub eab: bool,
    /// `idle`, `ordering`, `authorizing`, `finalizing`, `downloading`,
    /// `installing` or `backoff`.
    pub phase: String,
    pub renew_at: Option<String>,
    /// The earliest next order (backoff, limits).
    pub next_attempt: Option<String>,
    pub renew_requested: bool,
    pub last_error: Option<AcmeLastError>,
    pub left_out: Vec<LeftOutName>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct CurrentKey {
    pub key_type: String,
    /// `null` when the key cannot be read.
    pub tlsa: Option<String>,
    pub created_at: String,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct NextKey {
    pub key_type: String,
    pub tlsa: Option<String>,
    pub created_at: String,
    /// When a secure lookup first found its TLSA record.
    pub first_seen_in_dns: Option<String>,
    /// `null` until it can be switched; now or past when allowed.
    pub switch_allowed_at: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct TlsKeys {
    pub current: Option<CurrentKey>,
    pub next: Option<NextKey>,
}

/// Optional names the console offers for one hosted domain.
#[derive(Debug, Serialize, ToSchema)]
pub struct NameCandidates {
    pub domain: String,
    pub names: Vec<String>,
}

/// `GET /api/admin/tls`, and what every change answers.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct TlsStatus {
    pub hostname: String,
    /// `acme`, `uploaded`, `files`, `selfSigned` or `none`.
    pub source: String,
    /// False when `[tls]` names files.
    pub editable: bool,
    /// `[http] acme_listen` is set.
    pub http_challenge_available: bool,
    /// What this node's listener serves now.
    pub certificate: Option<ServedCertificate>,
    /// A newer generation the database holds that the listener does not
    /// serve yet (it loads it within a minute, or refused it); `null`
    /// otherwise.
    pub pending_generation: Option<i64>,
    /// The epoch of the stored settings, `null` without any: what `PUT
    /// /api/admin/tls/acme` takes back as `expectedEpoch`.
    pub settings_epoch: Option<i64>,
    /// `null` unless the source is `acme`.
    pub acme: Option<AcmeStatus>,
    pub keys: TlsKeys,
    pub candidates: Vec<NameCandidates>,
}

// ---------------------------------------------------------------------------
// The requests.

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EabInput {
    pub key_id: String,
    /// base64url, as the authority hands it out.
    pub hmac_key: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PutAcme {
    /// The directory URL, `https`.
    pub directory: String,
    /// An email address (or a `mailto:` URL), or `null`.
    #[serde(default)]
    pub contact: Option<String>,
    /// `tls-alpn-01` (the default) or `http-01`.
    #[serde(default)]
    pub challenge: Option<String>,
    /// `ecdsa-p256` (the default) or `rsa-2048`.
    #[serde(default)]
    pub key_type: Option<String>,
    /// Optional names besides the hostname.
    #[serde(default)]
    pub names: Vec<String>,
    /// Must be `true`.
    #[serde(default)]
    pub agree_terms: bool,
    #[serde(default)]
    pub eab: Option<EabInput>,
    /// Compare and set: the `settingsEpoch` the console read, or `null`
    /// when it read no settings. Given, the change is written only if the
    /// settings are still those (`tls.settings_changed` otherwise).
    /// Absent, whatever is stored is replaced.
    #[serde(default, deserialize_with = "present")]
    #[schema(value_type = Option<i64>)]
    pub expected_epoch: Option<Option<i64>>,
}

/// A field that may be `null`: present (`Some`, `null` included) or
/// absent (`None`, through `#[serde(default)]`).
fn present<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Option<i64>>, D::Error> {
    Option::<i64>::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PreflightRequest {
    pub names: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct PreflightResult {
    pub name: String,
    /// `ok`, `dns.elsewhere`, `dns.missing` or `dns.failed`.
    pub status: &'static str,
    pub addresses: Vec<String>,
}

#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Preflight {
    pub results: Vec<PreflightResult>,
    pub hostname_addresses: Vec<String>,
}

/// The staged key a switch or a drop is meant for.
#[derive(Debug, Default, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct StagedKeyChoice {
    /// The staged key's record as `GET /api/admin/tls` shows it
    /// (`keys.next.tlsa`, `3 1 1 <hex>`). Required.
    #[serde(default)]
    pub tlsa: Option<String>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UploadCertificate {
    /// The chain, PEM, server certificate first.
    pub cert: String,
    /// Its private key, PEM.
    pub key: String,
    /// Replace the key although a secure TLSA record names the old one.
    #[serde(default)]
    pub confirm_key_change: bool,
}

// ---------------------------------------------------------------------------
// Shared steps.

impl Admin {
    pub(crate) fn now(&self) -> i64 {
        (self.tls.clock)()
    }

    /// The store, for a change: refused in files mode (rule 1).
    fn tls_store_for_change(&self) -> Result<&Arc<dyn TlsStore>> {
        if self.tls.mode == TlsMode::Files {
            return Err(ApiError::tls("tls.managed_by_file"));
        }
        self.tls.store.as_ref().ok_or_else(ApiError::not_found)
    }

    fn tls_changed(&self) {
        (self.tls.on_change)();
    }

    fn host(&self) -> String {
        self.hostname.trim_end_matches('.').to_ascii_lowercase()
    }
}

fn store_error(error: StoreError) -> ApiError {
    ApiError::server(error)
}

fn tlsa_value(spki_sha256: &str) -> String {
    format!("3 1 1 {}", spki_sha256.to_ascii_lowercase())
}

/// The `3 1 1` value of a key, through a throwaway certificate: the x509
/// helpers read SubjectPublicKeyInfo from certificates only.
fn key_tlsa(hostname: &str, pkcs8: &[u8], now: i64) -> Option<String> {
    let pem = rp_acme::x509::self_signed(pkcs8, &[hostname.to_owned()], now, 1).ok()?;
    let info = rp_acme::x509::parse_chain(&pem).ok()?;
    Some(tlsa_value(&info.spki_sha256))
}

/// An EAB HMAC key as authorities hand it out: base64url, padded or not.
fn is_base64url(key: &str) -> bool {
    use base64::Engine;
    use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
    URL_SAFE_NO_PAD.decode(key.trim_end_matches('=')).is_ok() || URL_SAFE.decode(key).is_ok()
}

/// Staged keys are for ACME: an uploaded certificate brings its own key,
/// and a key made current under it would not be the served one.
async fn require_acme(store: &dyn TlsStore) -> Result<()> {
    let settings = store.tls_settings().await.map_err(store_error)?;
    if settings.is_some_and(|s| s.source == CertSource::Acme) {
        Ok(())
    } else {
        Err(ApiError::tls("tls.not_acme"))
    }
}

fn der_to_pem(chain: &[Vec<u8>]) -> String {
    use base64::Engine;
    let mut pem = String::new();
    for der in chain {
        pem.push_str("-----BEGIN CERTIFICATE-----\n");
        let text = base64::engine::general_purpose::STANDARD.encode(der);
        for line in text.as_bytes().chunks(64) {
            pem.push_str(&String::from_utf8_lossy(line));
            pem.push('\n');
        }
        pem.push_str("-----END CERTIFICATE-----\n");
    }
    pem
}

/// What a listener serves, as the status shows it. The generation is
/// `null` for a certificate that is not from the database.
fn describe_served(served: &rp_net::Served) -> Option<ServedCertificate> {
    if served.chain.is_empty() {
        return None;
    }
    let generation = (served.generation > 0).then_some(served.generation);
    match rp_acme::x509::parse_chain(&der_to_pem(&served.chain)) {
        Ok(info) => Some(ServedCertificate {
            generation,
            names: info.names,
            issuer: info.issuer,
            not_before: timestamp(info.not_before),
            not_after: timestamp(info.not_after),
            key_type: info.key_type.map(|k| k.as_str().to_owned()),
            tlsa: tlsa_value(&info.spki_sha256),
            self_signed: info.self_signed,
        }),
        // Served, but not readable here: what the listener read of it.
        Err(error) => {
            tracing::warn!(%error, generation = served.generation, "cannot read the served certificate");
            Some(ServedCertificate {
                generation,
                names: served.names.clone(),
                issuer: String::new(),
                not_before: timestamp(served.not_before),
                not_after: timestamp(served.not_after),
                key_type: None,
                tlsa: String::new(),
                self_signed: false,
            })
        }
    }
}

/// What a secure lookup of the hostname's TLSA records says.
enum Tlsa {
    /// No secure TLSA record: DANE senders do not check the key.
    Unpublished,
    /// Records that senders check, and how long they may be cached.
    Published { values: Vec<String>, ttl: i64 },
    /// No answer; nothing can be concluded.
    Unknown,
}

async fn tlsa_records(admin: &Admin) -> Tlsa {
    let name = format!("_25._tcp.{}.", admin.host());
    let lookup = tokio::time::timeout(
        LOOKUP_TIMEOUT,
        admin.resolver.lookup_validated_ttl(&name, RecordKind::Tlsa),
    )
    .await
    .unwrap_or(Err(DnsError::Timeout));
    let normalize = |values: Vec<String>| -> Vec<String> {
        values
            .iter()
            .map(|v| {
                v.split_whitespace()
                    .collect::<Vec<_>>()
                    .join(" ")
                    .to_ascii_lowercase()
            })
            .collect()
    };
    match lookup {
        Ok((values, Status::Secure, ttl)) if !values.is_empty() => Tlsa::Published {
            values: normalize(values),
            ttl: ttl.map_or(DEFAULT_TLSA_TTL, i64::from),
        },
        Ok(_) => Tlsa::Unpublished,
        // This resolver cannot validate: records that are there may be
        // secure, so they count.
        Err(DnsError::Unvalidated) => {
            match tokio::time::timeout(
                LOOKUP_TIMEOUT,
                admin.resolver.lookup(&name, RecordKind::Tlsa),
            )
            .await
            {
                Ok(Ok(values)) if values.is_empty() => Tlsa::Unpublished,
                Ok(Ok(values)) => Tlsa::Published {
                    values: normalize(values),
                    ttl: DEFAULT_TLSA_TTL,
                },
                _ => Tlsa::Unknown,
            }
        }
        Err(_) => Tlsa::Unknown,
    }
}

/// When the staged key may become current (rule 5), recording the first
/// sighting of its record. `(first seen, allowed at)`.
async fn switch_window(
    admin: &Admin,
    store: &dyn TlsStore,
    key: &TlsKey,
    now: i64,
) -> Result<(Option<i64>, Option<i64>)> {
    let seen = key.first_seen_in_dns;
    // A record that is gone again is no sighting any more: when it comes
    // back, the wait starts again. The store clears what was seen at or
    // before this observation, never a sighting made after it (rule 8).
    let records = tlsa_records(admin).await;
    // Observations are dated when the lookup answered, so that one made
    // after another request's is the later one (rule 8).
    let observed = admin.now();
    let forget = || async move {
        store
            .forget_tls_key_seen(key.id, observed)
            .await
            .map_err(store_error)
    };
    match records {
        Tlsa::Unpublished => {
            forget().await?;
            Ok((None, Some(now)))
        }
        Tlsa::Unknown => Ok((seen, None)),
        Tlsa::Published { values, ttl } => {
            let covered = key_chain(&admin.host(), &key.pkcs8, now)
                .is_some_and(|chain| records_cover(&values, &chain));
            if !covered {
                forget().await?;
                return Ok((None, None));
            }
            // The sighting stored now: ours, or one another request made
            // first (rule 8).
            let Some(first) = store
                .mark_tls_key_seen(key.id, observed)
                .await
                .map_err(store_error)?
            else {
                return Ok((None, None));
            };
            // docs/acme.md 6: the TTL now, the RRset's TTL when the key was
            // staged (caches may hold the RRset from before the record that
            // long), and a day at least. Null until allowed (docs 11).
            let wait = ttl
                .max(key.rrset_ttl_at_staging.unwrap_or(0))
                .max(MIN_TLSA_WAIT);
            let allowed = first.saturating_add(wait);
            Ok((Some(first), (allowed <= now).then_some(allowed)))
        }
    }
}

/// A throwaway certificate chain carrying `pkcs8`, for matching TLSA
/// records that name a key (`3 1 x`).
fn key_chain(hostname: &str, pkcs8: &[u8], now: i64) -> Option<Vec<Vec<u8>>> {
    let pem = rp_acme::x509::self_signed(pkcs8, &[hostname.to_owned()], now, 1).ok()?;
    rp_crypto::x509::pem_chain(pem.as_bytes())
        .ok()
        .filter(|chain| !chain.is_empty())
}

/// Whether a usable one of the published `values` matches `chain`, as a
/// DANE sender judges it (any usage, selector and matching type
/// rp_dane supports, not only the `3 1 1` this server recommends).
fn records_cover(values: &[String], chain: &[Vec<u8>]) -> bool {
    values
        .iter()
        .filter_map(|value| rp_dane::Tlsa::parse(value).ok())
        .any(|tlsa| tlsa.usable() && tlsa.matches_chain(chain))
}

/// The earliest time the next order may start (docs/acme.md 7): the
/// stored backoff, three orders an hour and ten a day. `None` is now.
fn next_allowed(state: &AcmeState, now: i64) -> Option<i64> {
    let mut at = state.next_attempt.filter(|t| *t > now);
    if let Some(wait) = state.rate_limited_until.filter(|t| *t > now) {
        at = Some(at.map_or(wait, |a| a.max(wait)));
    }
    let mut recent: Vec<i64> = state.attempts.clone();
    recent.sort_unstable();
    for (window, limit) in [(3600, ORDERS_PER_HOUR), (86_400, ORDERS_PER_DAY)] {
        let inside: Vec<i64> = recent
            .iter()
            .copied()
            .filter(|t| *t > now - window)
            .collect();
        if inside.len() >= limit {
            let free = inside[inside.len() - limit] + window;
            at = Some(at.map_or(free, |a| a.max(free)));
        }
    }
    at
}

/// The stored state as the controller reads it for `settings`: a state of
/// an older epoch has its failure backoff, error and left-out names reset
/// (docs/acme.md 7), as the controller's next step will do.
fn acme_state(raw: Option<String>, settings: &TlsSettings, now: i64) -> AcmeState {
    // Read as the controller reads it: a field it cannot read keeps the
    // others, the counters among them.
    let mut state = raw
        .as_deref()
        .map(rp_acme::plan::parse_state)
        .unwrap_or_default();
    if state.epoch != settings.epoch {
        // Its order is dropped too.
        state.phase = rp_acme::Phase::Idle;
    }
    rp_acme::plan::normalize(
        &mut state,
        settings.epoch,
        settings.directory_url.as_deref(),
        now,
    );
    state
}

fn acme_status(settings: &TlsSettings, state: &AcmeState, now: i64) -> AcmeStatus {
    let phase = state.phase;
    AcmeStatus {
        directory: settings.directory_url.clone(),
        contact: settings.contact.clone(),
        challenge: settings.challenge.as_str().into(),
        key_type: settings.key_type.as_str().into(),
        names: settings.names.clone(),
        eab: settings.eab.is_some(),
        phase: serde_json::to_value(phase)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| "idle".into()),
        renew_at: state.renew_at.map(timestamp),
        next_attempt: next_allowed(state, now).map(timestamp),
        renew_requested: settings.renew_requested_at.is_some(),
        last_error: state.last_error.as_ref().map(|e| AcmeLastError {
            at: timestamp(e.at),
            code: e.code.clone(),
            detail: e.problem.as_ref().and_then(|p| p.detail.clone()),
            names: e.names.clone(),
        }),
        left_out: state
            .left_out
            .iter()
            .map(|(name, why)| LeftOutName {
                name: name.clone(),
                reason: why.reason.clone(),
                detail: why.detail.clone(),
                until: why.until.map(timestamp),
            })
            .collect(),
    }
}

/// Every hosted domain with its optional names.
async fn candidates(admin: &Admin) -> Result<Vec<NameCandidates>> {
    let mut out = Vec::new();
    let mut after = None;
    loop {
        let page = admin
            .mail
            .domains(ListQuery {
                domains: None,
                q: None,
                after,
                limit: 500,
                hidden: None,
            })
            .await?;
        for domain in page.items {
            let names = CANDIDATE_LABELS
                .iter()
                .map(|label| format!("{label}.{}", domain.name))
                .collect();
            out.push(NameCandidates {
                domain: domain.name,
                names,
            });
        }
        match page.next {
            Some(next) => after = Some(next),
            None => return Ok(out),
        }
    }
}

/// The optional names as given, checked against the hosted domains:
/// lowercase, without the hostname, sorted, each once.
fn checked_names(
    names: &[String],
    candidates: &[NameCandidates],
    hostname: &str,
    errors: &mut Vec<FieldError>,
) -> Vec<String> {
    let mut out = BTreeSet::new();
    for (i, name) in names.iter().enumerate() {
        let field = format!("names[{i}]");
        let Some(name) = rp_mail::admin::normalize_domain(name.trim_end_matches('.')) else {
            errors.push(FieldError::new(field, "name.invalid"));
            continue;
        };
        if name == hostname {
            continue;
        }
        let hosted = candidates
            .iter()
            .any(|c| c.names.contains(&name) || name.ends_with(&format!(".{}", c.domain)));
        if !hosted {
            errors.push(FieldError::new(field, "name.unknown"));
            continue;
        }
        out.insert(name);
    }
    if out.len() > MAX_NAMES {
        errors.push(FieldError::new("names", "names.too_many"));
    }
    out.into_iter().collect()
}

pub(crate) async fn status(admin: &Admin) -> Result<TlsStatus> {
    let now = admin.now();
    let hostname = admin.host();
    let candidates = candidates(admin).await?;
    let mut status = TlsStatus {
        hostname: hostname.clone(),
        source: "none".into(),
        editable: admin.tls.mode == TlsMode::Managed,
        http_challenge_available: admin.tls.http_challenge,
        certificate: None,
        pending_generation: None,
        settings_epoch: None,
        acme: None,
        keys: TlsKeys {
            current: None,
            next: None,
        },
        candidates,
    };
    // Rule 7: one snapshot of what the listener serves.
    let served = admin
        .certificates
        .as_ref()
        .map(|certificates| certificates.current());
    status.certificate = served.as_deref().and_then(describe_served);
    if admin.tls.mode == TlsMode::Files {
        if status.certificate.is_some() {
            status.source = "files".into();
        }
        return Ok(status);
    }
    let store = admin.tls.store.as_ref().ok_or_else(ApiError::not_found)?;
    let settings = store.tls_settings().await.map_err(store_error)?;
    status.settings_epoch = settings.as_ref().map(|s| s.epoch);
    let certificate = store.current_certificate().await.map_err(store_error)?;
    let keys = store.tls_keys().await.map_err(store_error)?;
    let source = settings
        .as_ref()
        .map(|s| s.source)
        .or(certificate.as_ref().map(|c| c.source));
    status.source = source.map_or("none", CertSource::as_str).into();
    let serving = served.as_ref().map_or(0, |served| served.generation);
    status.pending_generation = certificate
        .as_ref()
        .map(|c| c.generation)
        .filter(|generation| *generation > serving);
    if let Some(settings) = settings.as_ref().filter(|s| s.source == CertSource::Acme) {
        let state = acme_state(
            store.acme_state().await.map_err(store_error)?,
            settings,
            now,
        );
        status.acme = Some(acme_status(settings, &state, now));
    }
    if let Some(key) = keys.iter().find(|k| k.state == KeyState::Current) {
        status.keys.current = Some(CurrentKey {
            key_type: key.key_type.as_str().into(),
            tlsa: key_tlsa(&hostname, &key.pkcs8, now),
            created_at: timestamp(key.created_at),
        });
    }
    if let Some(key) = keys.iter().find(|k| k.state == KeyState::Next) {
        let tlsa = key_tlsa(&hostname, &key.pkcs8, now);
        let (seen, allowed) = switch_window(admin, &**store, key, now).await?;
        status.keys.next = Some(NextKey {
            key_type: key.key_type.as_str().into(),
            tlsa,
            created_at: timestamp(key.created_at),
            first_seen_in_dns: seen.map(timestamp),
            switch_allowed_at: allowed.map(timestamp),
        });
    }
    Ok(status)
}

fn acme_problem(error: AcmeError, eab_given: bool) -> ApiError {
    match error {
        AcmeError::Transport(detail) => ApiError::tls("acme.unreachable").with_detail(detail),
        AcmeError::Timeout => {
            ApiError::tls("acme.unreachable").with_detail("the directory did not answer in time")
        }
        AcmeError::Unsupported(_) if !eab_given => ApiError::field("eab", "value.required"),
        AcmeError::Unsupported(detail) => ApiError::tls("acme.unreachable").with_detail(detail),
        AcmeError::Problem {
            problem,
            retry_after,
        } => {
            let kind = problem.kind.rsplit(':').next().unwrap_or_default();
            match kind {
                "rateLimited" => {
                    let wait = retry_after.map_or(3600, |at| at - unix_now());
                    ApiError::rate_limited(u64::try_from(wait).unwrap_or(1))
                }
                "externalAccountRequired" => ApiError::field("eab", "value.required"),
                "unauthorized" | "malformed" if eab_given => {
                    ApiError::field("eab", "value.invalid")
                }
                "invalidContact" | "unsupportedContact" => {
                    ApiError::field("contact", "address.invalid")
                }
                "userActionRequired" => ApiError::tls("acme.terms"),
                _ => ApiError::tls("tls.invalid").with_detail(format!(
                    "the authority refused: {}",
                    problem.detail.unwrap_or(problem.kind)
                )),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// The routes.

/// The served certificate, its source, the ACME status and the keys
/// (server_admin).
#[utoipa::path(
    get, path = "/api/admin/tls", tag = "tls",
    responses(
        (status = 200, body = TlsStatus),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn get_tls(State(admin): State<Admin>, authz: Authz) -> Result<Json<TlsStatus>> {
    authz.require_server_admin()?;
    Ok(Json(status(&admin).await?))
}

/// Switches to ACME or changes its settings (server_admin). Opens the
/// account at the directory first; the change starts a new epoch.
#[utoipa::path(
    put, path = "/api/admin/tls/acme", tag = "tls",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = PutAcme,
    responses(
        (status = 200, body = TlsStatus),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`tls.managed_by_file`; `tls.settings_changed`: `expectedEpoch` \
                                      is not the stored settings' epoch", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`acme.terms`; `tls.invalid` (the authority refused, \
                                      `detail` says why); `request.invalid` with \
                                      `url.invalid` on `directory`, `address.invalid` on \
                                      `contact`, `value.invalid` or `challenge.unavailable` \
                                      on `challenge`, `value.invalid` on `keyType`, \
                                      `name.invalid`, `name.unknown` on `names[i]`, \
                                      `names.too_many`, `value.required` or `value.invalid` \
                                      on `eab`",
         body = Problem, content_type = "application/problem+json"),
        (status = 429, description = "`acme.rate_limited`, with `Retry-After`", body = Problem,
         content_type = "application/problem+json"),
        (status = 502, description = "`acme.unreachable`: the directory could not be read",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn put_acme(
    State(admin): State<Admin>,
    authz: Authz,
    JsonBody(body): JsonBody<PutAcme>,
) -> Result<Json<TlsStatus>> {
    authz.require_server_admin()?;
    let store = admin.tls_store_for_change()?.clone();
    let hostname = admin.host();
    let mut errors = Vec::new();

    let directory = body.directory.trim().to_owned();
    let valid_url = directory
        .strip_prefix("https://")
        .and_then(|rest| rest.split(['/', '?', '#']).next())
        .is_some_and(|host| !host.is_empty() && !host.contains(char::is_whitespace));
    if !valid_url {
        errors.push(FieldError::new("directory", "url.invalid"));
    }
    let contact = match body
        .contact
        .as_deref()
        .map(str::trim)
        .filter(|c| !c.is_empty())
    {
        None => None,
        Some(contact) => {
            let address = contact.strip_prefix("mailto:").unwrap_or(contact);
            match rp_mail::admin::normalize_mail_address(address) {
                Some(address) => Some(format!("mailto:{address}")),
                None => {
                    errors.push(FieldError::new("contact", "address.invalid"));
                    None
                }
            }
        }
    };
    let challenge = match body.challenge.as_deref() {
        None => Some(ChallengeKind::TlsAlpn01),
        Some(value) => match ChallengeKind::parse(value) {
            Some(ChallengeKind::Http01) if !admin.tls.http_challenge => {
                errors.push(FieldError::new("challenge", "challenge.unavailable"));
                None
            }
            Some(kind) => Some(kind),
            None => {
                errors.push(FieldError::new("challenge", "value.invalid"));
                None
            }
        },
    };
    let key_type = match body.key_type.as_deref() {
        None => Some(KeyType::EcdsaP256),
        // The server makes only these for ACME; uploads may bring others.
        Some(value) => KeyType::parse(value)
            .filter(|k| KeyType::ACME.contains(k))
            .or_else(|| {
                errors.push(FieldError::new("keyType", "value.invalid"));
                None
            }),
    };
    let candidates = candidates(&admin).await?;
    let names = checked_names(&body.names, &candidates, &hostname, &mut errors);
    // `null` keeps the binding stored for the same directory (the console
    // never reads it back); another directory starts without one. The store
    // decides which one that is when it writes (rule 6); this read only
    // gives the account to open the binding it has now.
    let given = body.eab.is_some();
    let eab = match body.eab {
        None => store
            .tls_settings()
            .await
            .map_err(store_error)?
            .filter(|s| s.directory_url.as_deref() == Some(directory.as_str()))
            .and_then(|s| s.eab),
        Some(eab) => {
            let (key_id, hmac_key) = (eab.key_id.trim(), eab.hmac_key.trim());
            if key_id.is_empty() {
                errors.push(FieldError::new("eab.keyId", "value.required"));
            }
            if hmac_key.is_empty() {
                errors.push(FieldError::new("eab.hmacKey", "value.required"));
            } else if !is_base64url(hmac_key) {
                // As the ACME client reads it (rp_acme::client).
                errors.push(FieldError::new("eab.hmacKey", "value.invalid"));
            }
            Some(Eab {
                key_id: key_id.to_owned(),
                hmac_key: hmac_key.to_owned(),
            })
        }
    };
    if !errors.is_empty() {
        return Err(ApiError::invalid(errors));
    }
    if !body.agree_terms {
        return Err(ApiError::tls("acme.terms"));
    }
    let (Some(challenge), Some(key_type)) = (challenge, key_type) else {
        return Err(ApiError::invalid(Vec::new()));
    };

    // Compare and set (rule 6). Checked here too, so that a stale form
    // opens no account; the store's check when it writes is the one that
    // counts.
    let expected_epoch = match body.expected_epoch {
        None => ExpectedEpoch::Any,
        Some(None) => ExpectedEpoch::NoSettings,
        Some(Some(epoch)) => ExpectedEpoch::Epoch(epoch),
    };
    if expected_epoch != ExpectedEpoch::Any {
        let read = store.tls_settings().await.map_err(store_error)?;
        if read.map(|s| s.epoch) != body.expected_epoch.flatten() {
            return Err(ApiError::tls("tls.settings_changed"));
        }
    }

    // Rule 3: the directory answers before anything is stored.
    let now = admin.now();
    let mut account_credentials = None;
    if let Some(authorities) = &admin.tls.authorities {
        let credentials = store.acme_account(&directory).await.map_err(store_error)?;
        let request = AccountRequest {
            directory_url: directory.clone(),
            contact: contact.clone(),
            eab: eab.clone(),
            credentials,
        };
        let opened = tokio::time::timeout(admin.tls.open_limit, authorities.open(&request))
            .await
            .unwrap_or(Err(AcmeError::Timeout))
            .map_err(|error| acme_problem(error, eab.is_some()))?;
        // Stored with the settings below, after their compare and set: a
        // refused save leaves no account here (rule 6).
        account_credentials = opened.new_credentials;
    }

    let update = TlsSettingsUpdate {
        source: CertSource::Acme,
        directory_url: Some(directory),
        contact,
        eab: match eab {
            Some(eab) if given => EabUpdate::Set(eab),
            _ => EabUpdate::Keep,
        },
        challenge,
        key_type,
        names,
        expected_epoch,
        account_credentials,
    };
    // Saving the same settings again drops no running order, and an
    // expected epoch is compared: the store decides both against what it
    // holds when it writes (rule 6).
    let written = store
        .put_tls_settings(update, now)
        .await
        .map_err(|error| match error {
            StoreError::Conflict("tls_settings") => ApiError::tls("tls.settings_changed"),
            other => store_error(other),
        })?;
    if written.changed {
        admin.tls_changed();
    }
    Ok(Json(status(&admin).await?))
}

/// Starts an order now, within the limits of docs/acme.md 7 (server_admin).
#[utoipa::path(
    post, path = "/api/admin/tls/acme/renew", tag = "tls",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    responses(
        (status = 200, body = TlsStatus),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`tls.managed_by_file`; `tls.not_acme`: the source is \
                                      not ACME", body = Problem,
         content_type = "application/problem+json"),
        (status = 429, description = "`acme.rate_limited`, with `Retry-After`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn renew(State(admin): State<Admin>, authz: Authz) -> Result<Json<TlsStatus>> {
    authz.require_server_admin()?;
    let store = admin.tls_store_for_change()?.clone();
    let settings = store.tls_settings().await.map_err(store_error)?;
    let Some(settings) = settings.filter(|s| s.source == CertSource::Acme) else {
        return Err(ApiError::tls("tls.not_acme"));
    };
    let now = admin.now();
    let state = acme_state(
        store.acme_state().await.map_err(store_error)?,
        &settings,
        now,
    );
    if let Some(at) = next_allowed(&state, now) {
        return Err(ApiError::rate_limited(u64::try_from(at - now).unwrap_or(1)));
    }
    match store.request_renewal(now).await {
        Ok(()) => {}
        Err(StoreError::NotFound(_)) => return Err(ApiError::tls("tls.not_acme")),
        Err(error) => return Err(store_error(error)),
    }
    admin.tls_changed();
    Ok(Json(status(&admin).await?))
}

async fn addresses(admin: &Admin, name: &str) -> std::result::Result<Vec<IpAddr>, DnsError> {
    let name = format!("{}.", name.trim_end_matches('.'));
    let mut found = Vec::new();
    for kind in [RecordKind::A, RecordKind::Aaaa] {
        let answer = tokio::time::timeout(LOOKUP_TIMEOUT, admin.resolver.lookup(&name, kind))
            .await
            .unwrap_or(Err(DnsError::Timeout))?;
        found.extend(answer.iter().filter_map(|a| a.parse::<IpAddr>().ok()));
    }
    found.sort_unstable();
    found.dedup();
    Ok(found)
}

/// The DNS check of docs/acme.md 4, without ordering (server_admin).
#[utoipa::path(
    post, path = "/api/admin/tls/preflight", tag = "tls",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = PreflightRequest,
    responses(
        (status = 200, body = Preflight),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `name.invalid`, `name.unknown` \
                                      on `names[i]` or `names.too_many`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn preflight(
    State(admin): State<Admin>,
    authz: Authz,
    JsonBody(body): JsonBody<PreflightRequest>,
) -> Result<Json<Preflight>> {
    authz.require_server_admin()?;
    let hostname = admin.host();
    let candidates = candidates(&admin).await?;
    let mut errors = Vec::new();
    let names = checked_names(&body.names, &candidates, &hostname, &mut errors);
    if !errors.is_empty() {
        return Err(ApiError::invalid(errors));
    }
    let host = addresses(&admin, &hostname).await;
    let mut lookups = Vec::new();
    for name in names {
        let admin = admin.clone();
        lookups.push(tokio::spawn(async move {
            let found = addresses(&admin, &name).await;
            (name, found)
        }));
    }
    let mut results = Vec::new();
    for lookup in lookups {
        let (name, found) = lookup
            .await
            .map_err(|error| ApiError::server(error.to_string()))?;
        let (status, addresses) = match (&found, &host) {
            (Err(_), _) => ("dns.failed", Vec::new()),
            (Ok(found), _) if found.is_empty() => ("dns.missing", Vec::new()),
            (Ok(found), Err(_)) => ("dns.failed", found.clone()),
            (Ok(found), Ok(host)) if found.iter().all(|a| host.contains(a)) => {
                ("ok", found.clone())
            }
            (Ok(found), Ok(_)) => ("dns.elsewhere", found.clone()),
        };
        results.push(PreflightResult {
            name,
            status,
            addresses: addresses.iter().map(IpAddr::to_string).collect(),
        });
    }
    Ok(Json(Preflight {
        results,
        hostname_addresses: host
            .unwrap_or_default()
            .iter()
            .map(IpAddr::to_string)
            .collect(),
    }))
}

/// Replaces the served certificate with an uploaded one (server_admin).
#[utoipa::path(
    put, path = "/api/admin/tls/upload", tag = "tls",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = UploadCertificate,
    responses(
        (status = 200, body = TlsStatus),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`tls.managed_by_file`; `tls.dane_key_change`: the key \
                                      differs from the served one, a secure TLSA record is \
                                      published, and `confirmKeyChange` is not true; \
                                      `tls.changed`: other certificates kept coming in \
                                      while it was checked",
         body = Problem, content_type = "application/problem+json"),
        (status = 422, description = "`tls.invalid`, `detail` says why", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn upload(
    State(admin): State<Admin>,
    authz: Authz,
    JsonBody(body): JsonBody<UploadCertificate>,
) -> Result<Json<TlsStatus>> {
    authz.require_server_admin()?;
    let store = admin.tls_store_for_change()?.clone();
    let (info, key_type, pkcs8) = check_upload(&admin, &body.cert, &body.key)?;
    upload_checked(
        &admin,
        &*store,
        &info,
        key_type,
        &pkcs8,
        body.confirm_key_change,
    )
    .await?;
    admin.tls_changed();
    Ok(Json(status(&admin).await?))
}

/// [`Admin::import_certificate`]: an upload from the command line.
pub(crate) async fn import(
    admin: &Admin,
    cert: &str,
    key: &str,
    confirm_key_change: bool,
) -> Result<i64> {
    let store = admin.tls.store.as_ref().ok_or_else(ApiError::not_found)?;
    let (info, key_type, pkcs8) = check_upload(admin, cert, key)?;
    let generation =
        upload_checked(admin, &**store, &info, key_type, &pkcs8, confirm_key_change).await?;
    admin.tls_changed();
    Ok(generation)
}

/// Rule 4, without the DANE check: the chain, the key, the names and the
/// dates, as the listener will check them.
fn check_upload(
    admin: &Admin,
    cert: &str,
    key: &str,
) -> Result<(rp_acme::x509::ChainInfo, KeyType, Vec<u8>)> {
    let now = admin.now();
    let hostname = admin.host();
    let invalid = |detail: &str| ApiError::tls("tls.invalid").with_detail(detail);

    // Rule 4.
    let info = rp_acme::x509::parse_chain(cert).map_err(|e| invalid(&format!("the chain: {e}")))?;
    // Every certificate goes to the clients, so every one must read as the
    // listener reads it (rp_net::CertStore): an intermediate it refuses
    // would leave the upload stored and never served.
    for (index, der) in info.chain.iter().enumerate() {
        rp_acme::x509::certificate_facts(der).map_err(|error| {
            invalid(&format!("certificate {} of the chain: {error}", index + 1))
        })?;
    }
    let pkcs8 = rp_acme::x509::key_from_pem(key).map_err(|e| invalid(&format!("the key: {e}")))?;
    if !rp_acme::x509::key_matches(&info, &pkcs8) {
        return Err(invalid("the key is not the certificate's"));
    }
    if !rp_crypto::x509::names_cover(&info.names, &hostname) {
        return Err(invalid(&format!(
            "the certificate does not name {hostname}"
        )));
    }
    if now < info.not_before || now >= info.not_after {
        return Err(invalid("the certificate is not valid now"));
    }
    let Some(key_type) = info.key_type else {
        return Err(invalid(
            "the key is none of ECDSA P-256 or P-384, RSA 2048, 3072 or 4096",
        ));
    };
    Ok((info, key_type, pkcs8))
}

/// Stores a checked upload against the certificate it replaces (rule 6):
/// the DANE check and the key choice are made against the newest
/// generation, and the store commits only if that is still the newest.
/// When another certificate came in meanwhile, everything is checked
/// again against it.
async fn upload_checked(
    admin: &Admin,
    store: &dyn TlsStore,
    info: &rp_acme::x509::ChainInfo,
    key_type: KeyType,
    pkcs8: &[u8],
    confirm_key_change: bool,
) -> Result<i64> {
    let certificate = NewCertificate {
        source: CertSource::Uploaded,
        key_id: 0,
        chain_pem: der_to_pem(&info.chain),
        names: info.names.clone(),
        not_before: info.not_before,
        not_after: info.not_after,
    };
    let uploaded_key = info.spki_sha256.to_ascii_lowercase();
    for _ in 0..UPLOAD_ATTEMPTS {
        let baseline = store.current_certificate().await.map_err(store_error)?;
        // The key of the certificate this upload replaces, pinned by the
        // generation check of the write: the same key again (certbot
        // --reuse-key) changes nothing DANE sees, so it is never asked,
        // even when DNS does not answer. The `Current` key row is not that:
        // after a switch it is the next order's key.
        let same_key = baseline
            .as_ref()
            .and_then(|c| rp_acme::x509::parse_chain(&c.chain_pem).ok())
            .is_some_and(|replaced| replaced.spki_sha256.to_ascii_lowercase() == uploaded_key);
        // Otherwise DANE senders check the new chain against what is
        // published: asked when secure records are published and none
        // matches it (any usable association), or when that cannot be told.
        if !confirm_key_change && !same_key {
            let covered = match tlsa_records(admin).await {
                Tlsa::Unpublished => true,
                Tlsa::Published { values, .. } => records_cover(&values, &info.chain),
                Tlsa::Unknown => false,
            };
            if !covered {
                return Err(ApiError::tls("tls.dane_key_change"));
            }
        }
        // The uploaded key becomes the current one, unless it is already;
        // the key, the source and the certificate change in one
        // transaction (TlsStore rule 6), which also checks that the
        // current key is still the one read here.
        let keys = store.tls_keys().await.map_err(store_error)?;
        let key = match keys
            .iter()
            .find(|k| k.state == KeyState::Current && rp_acme::x509::key_matches(info, &k.pkcs8))
        {
            Some(current) => UploadKey::Current(current.id),
            None => UploadKey::New {
                key_type,
                pkcs8: pkcs8.to_vec(),
            },
        };
        let expected = baseline.as_ref().map(|c| c.generation);
        // The time of the write, not of the request: the store checks the
        // certificate is still valid then, under its locks (rule 6).
        match store
            .upload_certificate(key, certificate.clone(), expected, admin.now())
            .await
        {
            Ok(generation) => return Ok(generation),
            Err(StoreError::Conflict("tls_validity")) => {
                return Err(
                    ApiError::tls("tls.invalid").with_detail("the certificate is not valid now")
                );
            }
            // Another certificate or key came in: check again against it.
            Err(StoreError::Conflict(_)) => continue,
            Err(error) => return Err(store_error(error)),
        }
    }
    Err(ApiError::tls("tls.changed"))
}

/// Stages the next key (docs/acme.md 6); a key already staged stays
/// (server_admin).
#[utoipa::path(
    post, path = "/api/admin/tls/key/next", tag = "tls",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    responses(
        (status = 200, body = TlsStatus),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`tls.managed_by_file`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn stage_key(State(admin): State<Admin>, authz: Authz) -> Result<Json<TlsStatus>> {
    authz.require_server_admin()?;
    let store = admin.tls_store_for_change()?.clone();
    // A cheap early answer before a key is made; whether the source is
    // ACME is still the store's to decide, when it adds the key (rule 6).
    require_acme(&*store).await?;
    let keys = store.tls_keys().await.map_err(store_error)?;
    if !keys.iter().any(|k| k.state == KeyState::Next) {
        let settings = store.tls_settings().await.map_err(store_error)?;
        let key_type = settings
            .map(|s| s.key_type)
            .or(keys
                .iter()
                .find(|k| k.state == KeyState::Current)
                .map(|k| k.key_type))
            .unwrap_or(KeyType::EcdsaP256);
        // RSA key generation takes a while: off the async threads.
        let pkcs8 = tokio::task::spawn_blocking(move || rp_acme::x509::generate_key(key_type))
            .await
            .map_err(ApiError::server)?
            .map_err(ApiError::server)?;
        match store
            .add_tls_key(key_type, &pkcs8, KeyState::Next, admin.now())
            .await
        {
            // The store found the source is no longer ACME (rule 6).
            Err(StoreError::Conflict("tls_source")) => return Err(ApiError::tls("tls.not_acme")),
            Ok(key) => {
                // The TTL of the TLSA RRset as it is now, before the new
                // record is added: caches may hold this RRset, without the
                // new record, that long (docs/acme.md 6, step 2).
                if let Tlsa::Published { ttl, .. } = tlsa_records(&admin).await {
                    store
                        .note_tls_key_rrset_ttl(key.id, ttl)
                        .await
                        .map_err(store_error)?;
                }
            }
            // Another request staged one at the same time: that one stays.
            Err(StoreError::Conflict(_)) => {}
            Err(error) => return Err(store_error(error)),
        }
        admin.tls_changed();
    }
    Ok(Json(status(&admin).await?))
}

/// The staged key the request names by its TLSA record (rule 6): 422
/// without one, `tls.key_changed` when no key is staged or another one is.
fn named_staged_key<'a>(
    admin: &Admin,
    keys: &'a [TlsKey],
    choice: &StagedKeyChoice,
    now: i64,
) -> Result<(&'a TlsKey, String)> {
    let normalize = |value: &str| {
        value
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
            .to_ascii_lowercase()
    };
    let wanted = choice
        .tlsa
        .as_deref()
        .map(normalize)
        .filter(|tlsa| !tlsa.is_empty())
        .ok_or_else(|| ApiError::field("tlsa", "value.required"))?;
    let next = keys
        .iter()
        .find(|k| k.state == KeyState::Next)
        .ok_or_else(|| ApiError::tls("tls.key_changed"))?;
    let tlsa = key_tlsa(&admin.host(), &next.pkcs8, now)
        .ok_or_else(|| ApiError::server("the staged key cannot be read"))?;
    if tlsa != wanted {
        return Err(ApiError::tls("tls.key_changed"));
    }
    Ok((next, tlsa))
}

/// What the store says when the key changed between the check and the
/// write (`rp_store::tls` rule 7).
fn key_change_error(error: StoreError) -> ApiError {
    match error {
        // Rule 6: the store found the source is no longer ACME, or the
        // sighting the wait was decided on was forgotten and made again.
        StoreError::Conflict("tls_source") => ApiError::tls("tls.not_acme"),
        StoreError::Conflict("tls_key_seen") => ApiError::tls("tls.key_switch_early"),
        StoreError::NotFound(_) | StoreError::Conflict(_) => ApiError::tls("tls.key_changed"),
        other => store_error(other),
    }
}

/// Makes the staged key current once allowed (docs/acme.md 6); with ACME
/// a renewal starts at once (server_admin). The body names the staged key
/// by the TLSA record the administrator saw.
#[utoipa::path(
    post, path = "/api/admin/tls/key/switch", tag = "tls",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = StagedKeyChoice,
    responses(
        (status = 200, body = TlsStatus),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`tls.managed_by_file`; `tls.not_acme`; \
                                      `tls.key_changed`: no key is staged, or not the one \
                                      `tlsa` names; `tls.key_switch_early`: the staged key's \
                                      TLSA record has not been in DNS for its TTL and 24 \
                                      hours yet", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `value.required` on `tlsa`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn switch_key(
    State(admin): State<Admin>,
    authz: Authz,
    OptionalJsonBody(choice): OptionalJsonBody<StagedKeyChoice>,
) -> Result<Json<TlsStatus>> {
    authz.require_server_admin()?;
    let store = admin.tls_store_for_change()?.clone();
    require_acme(&*store).await?;
    let now = admin.now();
    let keys = store.tls_keys().await.map_err(store_error)?;
    let (next, _) = named_staged_key(&admin, &keys, &choice, now)?;
    let (seen, allowed) = switch_window(&admin, &*store, next, now).await?;
    if !allowed.is_some_and(|at| at <= now) {
        return Err(ApiError::tls("tls.key_switch_early"));
    }
    // The store switches only the key checked above, with the sighting
    // the wait was decided on, and asks for the renewal in the same
    // transaction (rule 6).
    store
        .switch_tls_key(next.id, seen, now)
        .await
        .map_err(key_change_error)?;
    admin.tls_changed();
    Ok(Json(status(&admin).await?))
}

/// Drops the staged key the body names (server_admin).
#[utoipa::path(
    delete, path = "/api/admin/tls/key/next", tag = "tls",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = StagedKeyChoice,
    responses(
        (status = 200, body = TlsStatus),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`tls.managed_by_file`; `tls.key_changed`: no key is \
                                      staged, or not the one `tlsa` names", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `value.required` on `tlsa`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn drop_key(
    State(admin): State<Admin>,
    authz: Authz,
    OptionalJsonBody(choice): OptionalJsonBody<StagedKeyChoice>,
) -> Result<Json<TlsStatus>> {
    authz.require_server_admin()?;
    let store = admin.tls_store_for_change()?.clone();
    let keys = store.tls_keys().await.map_err(store_error)?;
    let (next, _) = named_staged_key(&admin, &keys, &choice, admin.now())?;
    store
        .drop_next_tls_key(next.id)
        .await
        .map_err(key_change_error)?;
    admin.tls_changed();
    Ok(Json(status(&admin).await?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(next_attempt: Option<i64>, attempts: &[i64]) -> AcmeState {
        AcmeState {
            next_attempt,
            attempts: attempts.to_vec(),
            ..AcmeState::default()
        }
    }

    #[test]
    fn orders_are_limited_per_hour_and_per_day() {
        let now = 100_000;
        assert_eq!(next_allowed(&state(None, &[]), now), None);
        assert_eq!(next_allowed(&state(Some(now - 1), &[]), now), None);
        assert_eq!(
            next_allowed(&state(Some(now + 60), &[]), now),
            Some(now + 60)
        );
        // Three in the last hour: the oldest of them leaves the window.
        let hour = [now - 3000, now - 100, now - 50];
        assert_eq!(
            next_allowed(&state(None, &hour), now),
            Some(now - 3000 + 3600)
        );
        // Ten in the last day.
        let day: Vec<i64> = (1..=10).map(|i| now - 80_000 + i * 4000).collect();
        assert_eq!(next_allowed(&state(None, &day), now), Some(day[0] + 86_400));
        // The later of the backoff and the limits.
        assert_eq!(
            next_allowed(&state(Some(now + 9000), &hour), now),
            Some(now + 9000)
        );
    }

    #[test]
    fn names_must_be_hosted() {
        let candidates = vec![NameCandidates {
            domain: "example.org".into(),
            names: CANDIDATE_LABELS
                .iter()
                .map(|l| format!("{l}.example.org"))
                .collect(),
        }];
        let mut errors = Vec::new();
        let names = checked_names(
            &[
                "Autoconfig.Example.org".into(),
                "www.example.org.".into(),
                "mail.example.net".into(),
                "example.com".into(),
                "not a name".into(),
                "autoconfig.example.org".into(),
            ],
            &candidates,
            "mail.example.net",
            &mut errors,
        );
        assert_eq!(names, ["autoconfig.example.org", "www.example.org"]);
        assert_eq!(
            errors,
            [
                FieldError::new("names[3]", "name.unknown"),
                FieldError::new("names[4]", "name.invalid"),
            ]
        );
    }

    #[test]
    fn pem_round_trips_der() {
        let fixture = include_bytes!("../../../interop/fixtures/crypto/tls-server.pem");
        let chain = rp_crypto::x509::pem_chain(fixture).unwrap();
        assert!(!chain.is_empty());
        let pem = der_to_pem(&chain);
        assert!(pem.lines().all(|line| line.len() <= 64));
        assert_eq!(rp_crypto::x509::pem_chain(pem.as_bytes()).unwrap(), chain);
    }
}
