//! The real authority: RFC 8555 over HTTPS, through `instant-acme`. Only
//! this module may use that crate (deny.toml).
//!
//! The controller addresses orders, authorizations and challenges by URL,
//! so that a restarted node can resume; `instant-acme` is order-centred.
//! This adapter bridges the two:
//!
//! 1. Kept between calls: the account, which order an authorization
//!    belongs to (and which authorization a challenge), and a handle per
//!    order being worked on (at most 16, for at most two hours, dropped
//!    once the order is final), so a look at one authorization does not
//!    fetch every authorization before it again, also after a call that
//!    was cancelled halfway. What a call returns is read afresh: the
//!    order, the authorization, the challenge.
//! 2. Every request has a time limit ([`AcmeClient::with_timeout`]); one
//!    that runs out is [`AcmeError::Timeout`].
//! 3. A problem document from the authority is [`AcmeError::Problem`], with
//!    the answer's `Retry-After`. Everything else that goes wrong on the
//!    way (no connection, a reset, an unreadable answer) is
//!    [`AcmeError::Transport`]: a hint, never a verdict (rule 8).
//! 4. What `instant-acme` does not expose (an order's names and expiry, an
//!    answer's `Retry-After`) is read from the answer itself: the HTTP
//!    client below keeps the last answer of the call that is running.

use crate::{
    AccountRequest, AcmeError, Authorities, Authority, AuthzSnapshot, AuthzStatus,
    ChallengeSnapshot, ChallengeStatus, DirectoryInfo, OpenedAccount, OrderSnapshot, OrderStatus,
    Problem, RenewalWindow,
};
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD};
use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use hyper_util::client::legacy::Client as HyperClient;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use instant_acme::{
    Account, AccountCredentials, BodyWrapper, BytesResponse, CertificateIdentifier,
    ExternalAccountKey, HttpClient, Identifier, NewAccount, NewOrder,
};
use rp_store::tls::ChallengeKind;
use serde::Deserialize;
use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
// tokio's clock, so the tests can move it (order handles expire).
use tokio::time::Instant;

/// The default time limit of one request.
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Directories, orders, authorizations and chains are small.
const MAX_ANSWER: usize = 1024 * 1024;
const USER_AGENT: &str = concat!("RustPost/", env!("CARGO_PKG_VERSION"), " (ACME)");
/// Parent links remembered before the map is cleared.
const MAX_PARENTS: usize = 10_000;

/// Opens accounts at any ACME directory over HTTPS.
#[derive(Clone)]
pub struct AcmeClient {
    http: Http,
    timeout: Duration,
}

impl AcmeClient {
    /// Trusts the public web PKI (`webpki-roots`), like the rest of the
    /// server's outbound TLS.
    pub fn new() -> Result<Self, AcmeError> {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        Self::with_roots(roots)
    }

    /// Trusts only the certificates in `pem`: for a directory served by a
    /// private CA, such as Pebble in tests.
    pub fn with_roots_pem(pem: &[u8]) -> Result<Self, AcmeError> {
        use rustls_pki_types::CertificateDer;
        use rustls_pki_types::pem::PemObject;
        let mut roots = rustls::RootCertStore::empty();
        for cert in CertificateDer::pem_slice_iter(pem) {
            let cert = cert.map_err(|e| AcmeError::Transport(format!("roots: {e}")))?;
            roots
                .add(cert)
                .map_err(|e| AcmeError::Transport(format!("roots: {e}")))?;
        }
        Self::with_roots(roots)
    }

    fn with_roots(roots: rustls::RootCertStore) -> Result<Self, AcmeError> {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| AcmeError::Transport(e.to_string()))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let connector = hyper_rustls::HttpsConnectorBuilder::new()
            .with_tls_config(config)
            .https_only()
            .enable_http1()
            .enable_http2()
            .build();
        let client = HyperClient::builder(TokioExecutor::new()).build(connector);
        Ok(Self::with_http(Arc::new(Hyper(client))))
    }

    /// Sends the requests through `http` (tests).
    fn with_http(http: Arc<dyn HttpClient>) -> Self {
        Self {
            http: Http(http),
            timeout: REQUEST_TIMEOUT,
        }
    }

    /// The time limit of each request (rule 9).
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Reads the directory: what it offers.
    pub async fn directory(&self, url: &str) -> Result<DirectoryInfo, AcmeError> {
        let request = hyper::Request::get(url)
            .header(hyper::header::USER_AGENT, USER_AGENT)
            .body(BodyWrapper::<Bytes>::default())
            .map_err(|e| AcmeError::Transport(e.to_string()))?;
        let http = self.http.clone();
        let (status, body) = timed(self.timeout, async move {
            let response = http.request(request).await?;
            Ok(response.parts.status)
        })
        .await
        .map(|(status, last)| (status, last.body.unwrap_or_default()))?;
        if !status.is_success() {
            return Err(AcmeError::Transport(format!(
                "the directory answered {status}"
            )));
        }
        parse_directory(&body)
    }
}

/// What the directory says about itself (RFC 8555 7.1.1, RFC 9773 3).
fn parse_directory(body: &[u8]) -> Result<DirectoryInfo, AcmeError> {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Directory {
        new_order: String,
        renewal_info: Option<String>,
        #[serde(default)]
        meta: Meta,
    }
    #[derive(Default, Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Meta {
        terms_of_service: Option<String>,
        #[serde(default)]
        external_account_required: bool,
    }
    let directory: Directory = serde_json::from_slice(body)
        .map_err(|e| AcmeError::Transport(format!("not an ACME directory: {e}")))?;
    let _ = directory.new_order;
    Ok(DirectoryInfo {
        ari: directory.renewal_info.is_some(),
        terms_of_service: directory.meta.terms_of_service,
        eab_required: directory.meta.external_account_required,
    })
}

#[async_trait]
impl Authorities for AcmeClient {
    async fn open(&self, request: &AccountRequest) -> Result<OpenedAccount, AcmeError> {
        let directory = self.directory(&request.directory_url).await?;
        let builder = || Account::builder_with_http(Box::new(self.http.clone()));
        let (account, new_credentials) = match &request.credentials {
            Some(stored) => {
                let credentials: AccountCredentials = serde_json::from_str(stored)
                    .map_err(|e| AcmeError::Transport(format!("stored credentials: {e}")))?;
                let (account, _) =
                    timed(self.timeout, builder().from_credentials(credentials)).await?;
                (account, None)
            }
            None => {
                if directory.eab_required && request.eab.is_none() {
                    return Err(AcmeError::Unsupported(
                        "the directory requires external account binding".into(),
                    ));
                }
                let eab = match &request.eab {
                    Some(eab) => Some(ExternalAccountKey::new(
                        eab.key_id.clone(),
                        &decode_hmac(&eab.hmac_key)?,
                    )),
                    None => None,
                };
                let contact: Vec<&str> = request.contact.iter().map(String::as_str).collect();
                let new = NewAccount {
                    contact: &contact,
                    // The administrator agreed to them (docs/acme.md 11).
                    terms_of_service_agreed: true,
                    only_return_existing: false,
                };
                let ((account, credentials), _) = timed(
                    self.timeout,
                    builder().create(&new, request.directory_url.clone(), eab.as_ref()),
                )
                .await?;
                let credentials = serde_json::to_string(&credentials)
                    .map_err(|e| AcmeError::Transport(e.to_string()))?;
                (account, Some(credentials))
            }
        };
        let thumbprint = account.key_thumbprint().to_owned();
        Ok(OpenedAccount {
            authority: Arc::new(Remote {
                account,
                directory,
                thumbprint,
                timeout: self.timeout,
                parents: Mutex::new(Parents::default()),
                orders: Mutex::new(HashMap::new()),
            }),
            new_credentials,
        })
    }
}

/// The HMAC key as the authority hands it out: base64url, padded or not.
fn decode_hmac(key: &str) -> Result<Vec<u8>, AcmeError> {
    let key = key.trim();
    URL_SAFE_NO_PAD
        .decode(key.trim_end_matches('='))
        .or_else(|_| URL_SAFE.decode(key))
        .map_err(|_| AcmeError::Unsupported("the EAB HMAC key is not base64url".into()))
}

/// Which order an authorization belongs to, and which authorization a
/// challenge: learned from the answers, for addressing by URL.
#[derive(Default)]
struct Parents {
    authz_order: HashMap<String, String>,
    challenge_authz: HashMap<String, String>,
}

impl Parents {
    fn learn_order(&mut self, order: &OrderSnapshot) {
        if self.authz_order.len() > MAX_PARENTS {
            self.authz_order.clear();
        }
        for authz in &order.authorizations {
            self.authz_order.insert(authz.clone(), order.url.clone());
        }
    }

    fn learn_authz(&mut self, authz: &AuthzSnapshot) {
        if self.challenge_authz.len() > MAX_PARENTS {
            self.challenge_authz.clear();
        }
        for challenge in &authz.challenges {
            self.challenge_authz
                .insert(challenge.url.clone(), authz.url.clone());
        }
    }
}

struct Remote {
    account: Account,
    directory: DirectoryInfo,
    thumbprint: String,
    timeout: Duration,
    parents: Mutex<Parents>,
    /// Order handles by URL, with when they were fetched: walking a kept
    /// handle's authorizations fetches each one once, not once per call
    /// (with 100 names, a fresh handle per call fetched 5050 to look at
    /// each once).
    orders: Mutex<HashMap<String, (instant_acme::Order, Instant)>>,
}

/// Order handles kept, and for how long (longer than an attempt's
/// deadline).
const MAX_ORDERS: usize = 16;
const ORDER_KEPT: Duration = Duration::from_secs(2 * 3_600);

impl Remote {
    fn learn_order(&self, order: &OrderSnapshot) {
        if let Ok(mut parents) = self.parents.lock() {
            parents.learn_order(order);
        }
    }

    fn order_of(&self, authz_url: &str) -> Result<String, AcmeError> {
        self.parents
            .lock()
            .ok()
            .and_then(|p| p.authz_order.get(authz_url).cloned())
            .ok_or_else(|| {
                AcmeError::Unsupported(format!(
                    "authorization {authz_url} of no order seen yet: read its order first"
                ))
            })
    }

    async fn fetch_order(&self, url: &str) -> Result<instant_acme::Order, AcmeError> {
        Ok(timed(self.timeout, self.account.order(url.to_owned()))
            .await?
            .0)
    }

    /// The kept handle of the order at `url`, or a fresh one: taken out
    /// while in use, and put back when the [`Taken`] is dropped.
    async fn take_order(&self, url: &str) -> Result<Taken<'_>, AcmeError> {
        let kept = self.orders.lock().ok().and_then(|mut orders| {
            orders.retain(|_, (_, at)| at.elapsed() < ORDER_KEPT);
            orders.remove(url)
        });
        let order = match kept {
            Some((order, _)) => order,
            None => self.fetch_order(url).await?,
        };
        Ok(Taken {
            remote: self,
            url: url.to_owned(),
            order: Some(order),
        })
    }

    fn keep_order(&self, url: &str, order: instant_acme::Order) {
        if let Ok(mut orders) = self.orders.lock() {
            if orders.len() >= MAX_ORDERS {
                let oldest = orders
                    .iter()
                    .min_by_key(|(_, (_, at))| *at)
                    .map(|(url, _)| url.clone());
                if let Some(oldest) = oldest {
                    orders.remove(&oldest);
                }
            }
            orders.insert(url.to_owned(), (order, Instant::now()));
        }
    }

    /// An order that is final needs no handle any more.
    fn forget_order(&self, snapshot: &OrderSnapshot) {
        if matches!(snapshot.status, OrderStatus::Valid | OrderStatus::Invalid)
            && let Ok(mut orders) = self.orders.lock()
        {
            orders.remove(&snapshot.url);
        }
    }

    /// Reads `authz_url` through its order's kept handle: the
    /// authorizations before it come from the handle (each fetched once),
    /// and the target is fetched now. The answer's body and `Retry-After`
    /// come back with it.
    async fn fetch_authz(
        &self,
        authz_url: &str,
    ) -> Result<(AuthzSnapshot, Option<i64>), AcmeError> {
        let order_url = self.order_of(authz_url)?;
        let mut taken = self.take_order(&order_url).await?;
        let cached = taken
            .order()
            .state()
            .authorizations
            .iter()
            .any(|a| a.url == authz_url && a.state.is_some());
        let result = timed(self.timeout, async {
            let mut authorizations = taken.order().authorizations();
            while let Some(handle) = authorizations.next().await {
                let mut handle = handle?;
                if handle.url() == authz_url {
                    if cached {
                        // Kept from an earlier call: ask afresh.
                        handle.refresh().await?;
                    }
                    return Ok(true);
                }
            }
            Ok(false)
        })
        .await;
        drop(taken);
        let (found, last) = result?;
        if !found {
            return Err(AcmeError::Unsupported(format!(
                "authorization {authz_url} is not in its order any more"
            )));
        }
        let authz = parse_authz(authz_url, &last.body.unwrap_or_default())?;
        if let Ok(mut parents) = self.parents.lock() {
            parents.learn_authz(&authz);
        }
        Ok((authz, last.retry_after))
    }
}

/// An order handle in use. Dropping it puts the handle back, also when
/// the call is cancelled halfway (the controller's time limit): the
/// authorizations it read stay read, and a retry does not fetch them
/// again.
struct Taken<'a> {
    remote: &'a Remote,
    url: String,
    order: Option<instant_acme::Order>,
}

impl Taken<'_> {
    fn order(&mut self) -> &mut instant_acme::Order {
        self.order.as_mut().expect("held until dropped")
    }
}

impl Drop for Taken<'_> {
    fn drop(&mut self) {
        if let Some(order) = self.order.take() {
            self.remote.keep_order(&self.url, order);
        }
    }
}

#[async_trait]
impl Authority for Remote {
    fn directory(&self) -> &DirectoryInfo {
        &self.directory
    }

    fn key_authorization(&self, token: &str) -> String {
        format!("{token}.{}", self.thumbprint)
    }

    async fn new_order(
        &self,
        names: &[String],
        replaces: Option<&[u8]>,
    ) -> Result<OrderSnapshot, AcmeError> {
        let identifiers: Vec<Identifier> = names.iter().cloned().map(Identifier::Dns).collect();
        let mut new = NewOrder::new(&identifiers);
        if let Some(der) = replaces.filter(|_| self.directory.ari) {
            match certificate_identifier(der) {
                Ok(id) => new = new.replaces(id),
                Err(error) => tracing::debug!(%error, "the replaced certificate has no ARI id"),
            }
        }
        let (order, last) = timed(self.timeout, self.account.new_order(&new)).await?;
        let snapshot = order_snapshot(order.url(), last)?;
        self.learn_order(&snapshot);
        Ok(snapshot)
    }

    async fn order(&self, url: &str) -> Result<OrderSnapshot, AcmeError> {
        let (_, last) = timed(self.timeout, self.account.order(url.to_owned())).await?;
        let snapshot = order_snapshot(url, last)?;
        self.learn_order(&snapshot);
        self.forget_order(&snapshot);
        Ok(snapshot)
    }

    async fn authorization(&self, url: &str) -> Result<AuthzSnapshot, AcmeError> {
        let (mut authz, retry_after) = self.fetch_authz(url).await?;
        authz.retry_after = retry_after;
        Ok(authz)
    }

    async fn challenge_ready(&self, url: &str) -> Result<(), AcmeError> {
        let authz_url = self
            .parents
            .lock()
            .ok()
            .and_then(|p| p.challenge_authz.get(url).cloned())
            .ok_or_else(|| {
                AcmeError::Unsupported(format!(
                    "challenge {url} of no authorization seen yet: read it first"
                ))
            })?;
        let order_url = self.order_of(&authz_url)?;
        let mut taken = self.take_order(&order_url).await?;
        let result = timed(self.timeout, async {
            let mut authorizations = taken.order().authorizations();
            while let Some(handle) = authorizations.next().await {
                let mut handle = handle?;
                if handle.url() != authz_url {
                    continue;
                }
                let kind = handle
                    .challenges
                    .iter()
                    .find(|c| c.url == url)
                    .map(|c| c.r#type.clone());
                return match kind.and_then(|kind| handle.challenge(kind)) {
                    Some(mut challenge) => challenge.set_ready().await.map(|()| true),
                    None => Ok(false),
                };
            }
            Ok(false)
        })
        .await;
        drop(taken);
        if result?.0 {
            Ok(())
        } else {
            Err(AcmeError::Unsupported(format!(
                "challenge {url} is not in its authorization any more"
            )))
        }
    }

    async fn finalize(&self, order_url: &str, csr_der: &[u8]) -> Result<OrderSnapshot, AcmeError> {
        let mut order = self.fetch_order(order_url).await?;
        let (_, last) = timed(self.timeout, order.finalize_csr(csr_der)).await?;
        let snapshot = order_snapshot(order_url, last)?;
        self.learn_order(&snapshot);
        Ok(snapshot)
    }

    async fn certificate(&self, order_url: &str) -> Result<String, AcmeError> {
        let mut order = self.fetch_order(order_url).await?;
        match timed(self.timeout, order.certificate()).await?.0 {
            Some(chain) => Ok(chain),
            None => Err(AcmeError::Transport("the order is still processing".into())),
        }
    }

    async fn renewal_info(&self, certificate_der: &[u8]) -> Result<RenewalWindow, AcmeError> {
        let id = certificate_identifier(certificate_der).map_err(AcmeError::Unsupported)?;
        let ((info, again), _) = timed(self.timeout, self.account.renewal_info(&id)).await?;
        let window = info.suggested_window;
        Ok(RenewalWindow {
            start: window.start.unix_timestamp(),
            end: window.end.unix_timestamp(),
            retry_after: Some(now().saturating_add(i64::try_from(again.as_secs()).unwrap_or(0))),
        })
    }
}

/// RFC 9773 4.1: the authority key identifier and the serial.
fn certificate_identifier(der: &[u8]) -> Result<CertificateIdentifier<'static>, String> {
    let cert = rustls_pki_types::CertificateDer::from(der);
    CertificateIdentifier::try_from(&cert).map(CertificateIdentifier::into_owned)
}

fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
}

fn rfc3339(value: &str) -> Option<i64> {
    time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339)
        .ok()
        .map(time::OffsetDateTime::unix_timestamp)
}

/// RFC 7807 as RFC 8555 6.7 uses it.
#[derive(Deserialize)]
struct RawProblem {
    #[serde(rename = "type")]
    kind: Option<String>,
    detail: Option<String>,
    #[serde(default)]
    subproblems: Vec<RawSubproblem>,
}

#[derive(Deserialize)]
struct RawSubproblem {
    #[serde(rename = "type")]
    kind: Option<String>,
    identifier: Option<RawIdentifier>,
}

#[derive(Deserialize)]
struct RawIdentifier {
    value: String,
}

impl From<RawProblem> for Problem {
    fn from(raw: RawProblem) -> Self {
        Self {
            kind: raw.kind.unwrap_or_else(|| "about:blank".into()),
            detail: raw.detail,
            subproblems: raw
                .subproblems
                .into_iter()
                .map(|s| (s.identifier.map(|i| i.value), s.kind.unwrap_or_default()))
                .collect(),
        }
    }
}

fn problem_of(problem: instant_acme::Problem) -> Problem {
    Problem {
        kind: problem.r#type.unwrap_or_else(|| "about:blank".into()),
        detail: problem.detail,
        subproblems: problem
            .subproblems
            .into_iter()
            .map(|s| {
                let name = s.identifier.and_then(|i| match i {
                    Identifier::Dns(name) => Some(name),
                    _ => None,
                });
                (name, s.r#type.unwrap_or_default())
            })
            .collect(),
    }
}

/// An order object (RFC 8555 7.1.3) as the authority sent it.
fn order_snapshot(url: &str, last: Last) -> Result<OrderSnapshot, AcmeError> {
    let Last { retry_after, body } = last;
    let body = body.unwrap_or_default();
    #[derive(Deserialize)]
    struct RawOrder {
        status: String,
        expires: Option<String>,
        #[serde(default)]
        identifiers: Vec<RawIdentifier>,
        #[serde(default)]
        authorizations: Vec<String>,
        error: Option<RawProblem>,
    }
    let raw: RawOrder = serde_json::from_slice(&body)
        .map_err(|e| AcmeError::Transport(format!("not an order: {e}")))?;
    let status = match raw.status.as_str() {
        "pending" => OrderStatus::Pending,
        "ready" => OrderStatus::Ready,
        "processing" => OrderStatus::Processing,
        "valid" => OrderStatus::Valid,
        "invalid" => OrderStatus::Invalid,
        other => return Err(AcmeError::Transport(format!("order status {other:?}"))),
    };
    Ok(OrderSnapshot {
        url: url.to_owned(),
        status,
        names: raw.identifiers.into_iter().map(|i| i.value).collect(),
        authorizations: raw.authorizations,
        error: raw.error.map(Problem::from),
        expires: raw.expires.as_deref().and_then(rfc3339),
        retry_after,
    })
}

/// An authorization object (RFC 8555 7.1.4) as the authority sent it.
fn parse_authz(url: &str, body: &[u8]) -> Result<AuthzSnapshot, AcmeError> {
    #[derive(Deserialize)]
    struct RawAuthz {
        status: String,
        expires: Option<String>,
        identifier: RawIdentifier,
        #[serde(default)]
        challenges: Vec<RawChallenge>,
    }
    #[derive(Deserialize)]
    struct RawChallenge {
        #[serde(rename = "type")]
        kind: String,
        url: String,
        #[serde(default)]
        token: String,
        status: String,
        error: Option<RawProblem>,
    }
    let raw: RawAuthz = serde_json::from_slice(body)
        .map_err(|e| AcmeError::Transport(format!("not an authorization: {e}")))?;
    let status = match raw.status.as_str() {
        "pending" => AuthzStatus::Pending,
        "valid" => AuthzStatus::Valid,
        "invalid" => AuthzStatus::Invalid,
        "deactivated" => AuthzStatus::Deactivated,
        "expired" => AuthzStatus::Expired,
        "revoked" => AuthzStatus::Revoked,
        other => {
            return Err(AcmeError::Transport(format!(
                "authorization status {other:?}"
            )));
        }
    };
    let mut challenges = Vec::new();
    for c in raw.challenges {
        let status = match c.status.as_str() {
            "pending" => ChallengeStatus::Pending,
            "processing" => ChallengeStatus::Processing,
            "valid" => ChallengeStatus::Valid,
            "invalid" => ChallengeStatus::Invalid,
            other => return Err(AcmeError::Transport(format!("challenge status {other:?}"))),
        };
        challenges.push(ChallengeSnapshot {
            kind: ChallengeKind::parse(&c.kind),
            url: c.url,
            token: c.token,
            status,
            error: c.error.map(Problem::from),
        });
    }
    Ok(AuthzSnapshot {
        url: url.to_owned(),
        name: raw.identifier.value.to_ascii_lowercase(),
        status,
        challenges,
        expires: raw.expires.as_deref().and_then(rfc3339),
        retry_after: None,
    })
}

/// What `instant-acme` reports, in the controller's terms (rule 8).
fn acme_error(error: instant_acme::Error, retry_after: Option<i64>) -> AcmeError {
    use instant_acme::Error;
    match error {
        // A problem without a type (a 5xx with a JSON body) is not an
        // answer about the request: a hint (rule 8).
        Error::Api(problem) if problem.r#type.is_none() => AcmeError::Transport(
            problem
                .detail
                .unwrap_or_else(|| "a problem without a type".into()),
        ),
        Error::Api(problem) => AcmeError::Problem {
            problem: problem_of(problem),
            retry_after,
        },
        Error::Timeout(_) => AcmeError::Timeout,
        Error::Unsupported(what) => AcmeError::Unsupported(what.into()),
        other => AcmeError::Transport(other.to_string()),
    }
}

// ---------------------------------------------------------------------------
// The HTTP client, which keeps the last answer of the running call.

/// The last answer a step received.
#[derive(Default)]
struct Last {
    retry_after: Option<i64>,
    body: Option<Bytes>,
}

tokio::task_local! {
    static LAST: RefCell<Last>;
}

/// Runs one step of a call with the time limit, and returns its value
/// with the last answer the step received.
async fn timed<T>(
    limit: Duration,
    step: impl Future<Output = Result<T, instant_acme::Error>>,
) -> Result<(T, Last), AcmeError> {
    LAST.scope(RefCell::new(Last::default()), async {
        let result = tokio::time::timeout(limit, step).await;
        let last = LAST.with(|last| std::mem::take(&mut *last.borrow_mut()));
        match result {
            Err(_) => Err(AcmeError::Timeout),
            Ok(Err(error)) => Err(acme_error(error, last.retry_after)),
            Ok(Ok(value)) => Ok((value, last)),
        }
    })
    .await
}

type Connector = hyper_rustls::HttpsConnector<HttpConnector>;

/// The HTTP client of the account: records each answer for the call that
/// runs (`LAST`), whatever sends the requests.
#[derive(Clone)]
struct Http(Arc<dyn HttpClient>);

/// HTTPS over hyper and rustls.
struct Hyper(HyperClient<Connector, BodyWrapper<Bytes>>);

impl HttpClient for Hyper {
    fn request(
        &self,
        request: hyper::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let response = self.0.request(request);
        Box::pin(async move {
            let response = response
                .await
                .map_err(|e| instant_acme::Error::Other(Box::new(e)))?;
            let (parts, body) = response.into_parts();
            let body = Limited::new(body, MAX_ANSWER)
                .collect()
                .await
                .map_err(instant_acme::Error::Other)?
                .to_bytes();
            Ok(BytesResponse {
                parts,
                body: Box::new(body),
            })
        })
    }
}

/// `Retry-After` (RFC 9110 10.2.3): seconds, or an HTTP date.
fn retry_after_of(headers: &hyper::HeaderMap) -> Option<i64> {
    let value = headers
        .get(hyper::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    if let Ok(seconds) = value.parse::<i64>() {
        return Some(now().saturating_add(seconds.max(0)));
    }
    let format = time::macros::format_description!(
        "[weekday repr:short], [day] [month repr:short] [year] [hour]:[minute]:[second] GMT"
    );
    time::PrimitiveDateTime::parse(value, &format)
        .ok()
        .map(|t| t.assume_utc().unix_timestamp())
}

impl HttpClient for Http {
    fn request(
        &self,
        request: hyper::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let response = self.0.request(request);
        Box::pin(async move {
            let BytesResponse { parts, mut body } = response.await?;
            let body = body
                .into_bytes()
                .await
                .map_err(instant_acme::Error::Other)?;
            let retry_after = retry_after_of(&parts.headers);
            let _ = LAST.try_with(|last| {
                *last.borrow_mut() = Last {
                    retry_after,
                    body: Some(body.clone()),
                }
            });
            Ok(BytesResponse {
                parts,
                body: Box::new(body),
            })
        })
    }
}

#[cfg(test)]
mod tests;
