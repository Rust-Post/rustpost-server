//! Rspamd (docs/spam-engine.md 7, docs/rspamd.md): the HTTP client, the
//! analyzer and the learning listener.
//!
//! Rspamd is optional and off by default: nothing here runs in `native`
//! mode. When it runs, Rspamd sees the whole message, so it must be a host
//! the administrator trusts.
//!
//! The client:
//!
//! - asks the normal worker `POST {url}/checkv2` with the raw message and
//!   the envelope in the protocol's headers (`IP`, `Helo`, `From`, one
//!   `Rcpt` per recipient, `Queue-Id`, `MTA-Name`, `Pass: all`, and
//!   `Password` when one is set). `Hostname` is the client's resolved name
//!   in Rspamd's protocol, not ours; it is left out so Rspamd resolves it
//!   itself;
//! - learns through the controller, `POST {controllerUrl}/learnspam` or
//!   `/learnham`;
//! - checks health with `GET {url}/ping` and, when it will be used,
//!   `GET {controllerUrl}/stat`;
//! - reads at most [`MAX_RESPONSE_BYTES`] of any answer and parses it
//!   strictly; keeps at most [`MAX_SYMBOLS`] symbols, the strongest;
//! - never follows redirects and never uses a proxy (the message must not
//!   go anywhere else); every request has `timeoutMs`;
//! - names only the host in its errors: never the message, never the
//!   password.

pub mod analyzer;
#[cfg(test)]
mod deadline_tests;
#[cfg(any(test, feature = "test-support"))]
pub mod fake;
pub mod learn;
#[cfg(test)]
mod tests;

pub use analyzer::RspamdAnalyzer;
pub use learn::RspamdLearner;

use crate::engine::Envelope;
use crate::feedback::Label;
use crate::settings;
use reqwest::header::HeaderValue;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// The most of an answer that is read.
pub const MAX_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
/// The most symbols kept from one answer.
pub const MAX_SYMBOLS: usize = 1_000;
/// Learning reads and writes statistics: it may take longer than a check.
const MIN_LEARN_TIMEOUT: Duration = Duration::from_secs(10);

/// Why a request to Rspamd gave no answer. Shows the host only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Error {
    /// The URL in the settings cannot be used.
    Url(String),
    Timeout {
        host: String,
    },
    Connect {
        host: String,
    },
    /// An HTTP status other than success, with Rspamd's `error` text.
    Status {
        host: String,
        status: u16,
        error: Option<String>,
    },
    TooLarge {
        host: String,
    },
    Malformed {
        host: String,
        why: String,
    },
    /// Anything else on the way (TLS, a reset connection).
    Request {
        host: String,
    },
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::Url(why) => write!(f, "the Rspamd URL cannot be used: {why}"),
            Error::Timeout { host } => write!(f, "Rspamd at {host} did not answer in time"),
            Error::Connect { host } => write!(f, "cannot connect to Rspamd at {host}"),
            Error::Status {
                host,
                status,
                error,
            } => {
                write!(f, "Rspamd at {host} answered HTTP {status}")?;
                if let Some(error) = error {
                    write!(f, ": {error}")?;
                }
                Ok(())
            }
            Error::TooLarge { host } => write!(f, "Rspamd at {host} sent too large an answer"),
            Error::Malformed { host, why } => {
                write!(
                    f,
                    "Rspamd at {host} sent an answer that cannot be read: {why}"
                )
            }
            Error::Request { host } => write!(f, "the request to Rspamd at {host} failed"),
        }
    }
}

impl std::error::Error for Error {}

/// One symbol of an answer.
#[derive(Clone, Debug, PartialEq)]
pub struct Symbol {
    pub name: String,
    pub score: f64,
    pub description: Option<String>,
    /// Rspamd's details. They may quote the message (addresses, URLs):
    /// never logged, never traced.
    pub options: Vec<String>,
}

/// Rspamd's answer about one message.
#[derive(Clone, Debug, PartialEq)]
pub struct Reply {
    pub score: f64,
    pub required_score: Option<f64>,
    pub action: String,
    /// Rspamd stopped early: a pre-result (GTUBE, a settings rule) or a
    /// message it does not scan. The score and action still stand.
    pub skipped: bool,
    /// The module whose pre-result decided, when one did. Its symbols then
    /// do not add up to the score.
    pub passthrough: Option<String>,
    /// Strongest first.
    pub symbols: Vec<Symbol>,
    /// Text messages (`smtp_message`), strings only.
    pub messages: BTreeMap<String, String>,
    pub latency: Duration,
}

/// What `learnspam`/`learnham` did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Learned {
    Done,
    /// Rspamd had already learned this message with this label.
    Already,
}

/// The health check of [`Client::ping`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Ping {
    pub ok: bool,
    pub latency: Duration,
    /// From the `Server` field (`rspamd/3.13.2`) or the controller.
    pub version: Option<String>,
    pub error: Option<String>,
    /// Checked when the controller will be used: learning is on or a
    /// password is set.
    pub controller: Option<ControllerPing>,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct ControllerPing {
    pub ok: bool,
    pub error: Option<String>,
}

#[derive(Deserialize)]
struct WireReply {
    #[serde(default)]
    error: Option<String>,
    #[serde(default)]
    score: Option<f64>,
    #[serde(default)]
    required_score: Option<f64>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    is_skipped: bool,
    #[serde(default)]
    passthrough_module: Option<String>,
    #[serde(default)]
    symbols: BTreeMap<String, WireSymbol>,
    #[serde(default)]
    messages: BTreeMap<String, serde_json::Value>,
}

#[derive(Deserialize)]
struct WireSymbol {
    score: f64,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    options: Vec<String>,
}

#[derive(Deserialize)]
struct WireError {
    error: String,
}

/// A symbol name as Rspamd writes them, in the characters a suppress
/// pattern and a rule override can name; anything else is dropped, so a
/// name can go into a rule id and a header field.
fn valid_symbol(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Parses a `checkv2` answer (a JSON object).
pub fn parse_reply(body: &[u8], host: &str, latency: Duration) -> Result<Reply, Error> {
    let malformed = |why: String| Error::Malformed {
        host: host.to_owned(),
        why,
    };
    let wire: WireReply =
        serde_json::from_slice(body).map_err(|e| malformed(json_error(&e).into()))?;
    if let Some(error) = wire.error {
        return Err(Error::Status {
            host: host.to_owned(),
            status: 200,
            error: Some(short(&error)),
        });
    }
    let (Some(score), Some(action)) = (wire.score, wire.action) else {
        return Err(malformed("no score or no action".into()));
    };
    let mut symbols: Vec<Symbol> = wire
        .symbols
        .into_iter()
        .filter(|(name, _)| valid_symbol(name))
        .map(|(name, symbol)| Symbol {
            name,
            score: symbol.score,
            description: symbol.description.map(|d| short(&d)),
            options: symbol.options,
        })
        .collect();
    symbols.sort_by(|a, b| {
        b.score
            .abs()
            .partial_cmp(&a.score.abs())
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.name.cmp(&b.name))
    });
    symbols.truncate(MAX_SYMBOLS);
    Ok(Reply {
        score,
        required_score: wire.required_score,
        action: short(&action),
        skipped: wire.is_skipped,
        passthrough: wire.passthrough_module.map(|m| short(&m)),
        symbols,
        messages: wire
            .messages
            .into_iter()
            .filter_map(|(k, v)| v.as_str().map(|v| (k, short(v))))
            .collect(),
        latency,
    })
}

/// What kind of JSON error: serde's message may quote the input.
fn json_error(error: &serde_json::Error) -> &'static str {
    match error.classify() {
        serde_json::error::Category::Io => "read error",
        serde_json::error::Category::Syntax => "not JSON",
        serde_json::error::Category::Data => "not the expected JSON",
        serde_json::error::Category::Eof => "truncated JSON",
    }
}

fn short(text: &str) -> String {
    crate::url::cut(text, 200)
        .chars()
        .filter(|c| !c.is_control())
        .collect()
}

/// `{base}/{path}`, keeping a path the base has (a proxy prefix).
pub fn endpoint(base: &str, path: &str) -> Result<url::Url, Error> {
    let mut url = url::Url::parse(base.trim()).map_err(|e| Error::Url(e.to_string()))?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
        return Err(Error::Url("not an http or https URL".into()));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(Error::Url(
            "credentials belong in the password field".into(),
        ));
    }
    if !url.path().ends_with('/') {
        let with_slash = format!("{}/", url.path());
        url.set_path(&with_slash);
    }
    // Joining a path drops the base's query and fragment.
    url.join(path).map_err(|e| Error::Url(e.to_string()))
}

/// `host:port` of a URL, for errors and logs.
pub fn host_of(url: &url::Url) -> String {
    match (url.host_str(), url.port_or_known_default()) {
        (Some(host), Some(port)) => format!("{host}:{port}"),
        (Some(host), None) => host.to_owned(),
        _ => String::from("?"),
    }
}

/// The protocol's header fields for one message. Values that cannot be
/// sent in a header field are left out.
pub fn check_headers(
    rspamd: &settings::Rspamd,
    envelope: &Envelope,
) -> Vec<(&'static str, HeaderValue)> {
    let mut headers = Vec::new();
    let mut add = |name: &'static str, value: &str| {
        if let Ok(value) = HeaderValue::from_bytes(value.as_bytes()) {
            headers.push((name, value));
        }
    };
    if let Some(ip) = envelope.client_ip {
        add("IP", &ip.to_string());
    }
    if !envelope.helo.is_empty() {
        add("Helo", &envelope.helo);
    }
    add(
        "From",
        if envelope.mail_from.is_empty() {
            "<>"
        } else {
            &envelope.mail_from
        },
    );
    for recipient in &envelope.recipients {
        add("Rcpt", &recipient.address);
    }
    if !envelope.queue_id.is_empty() {
        add("Queue-Id", &envelope.queue_id);
    }
    if !envelope.hostname.is_empty() {
        add("MTA-Name", &envelope.hostname);
    }
    add("Pass", "all");
    if !rspamd.password.is_empty() {
        add("Password", &rspamd.password);
    }
    headers
}

/// The message body without copying it.
struct Shared(Arc<Vec<u8>>);

impl AsRef<[u8]> for Shared {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

/// One pooled HTTP client for every request to Rspamd. It is built from
/// the TLS policy and built again when that changes; URLs and time limits
/// are per request, so other changes keep the pool.
#[derive(Default)]
pub struct Client {
    http: Mutex<Option<(bool, reqwest::Client)>>,
}

impl Client {
    pub fn new() -> Self {
        Self::default()
    }

    fn http(&self, rspamd: &settings::Rspamd, host: &str) -> Result<reqwest::Client, Error> {
        let mut cached = match self.http.lock() {
            Ok(cached) => cached,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some((insecure, client)) = cached.as_ref()
            && *insecure == rspamd.insecure_tls
        {
            return Ok(client.clone());
        }
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .pool_idle_timeout(Duration::from_secs(60))
            .user_agent(concat!("RustPost/", env!("CARGO_PKG_VERSION")))
            .tls_danger_accept_invalid_certs(rspamd.insecure_tls)
            .build()
            .map_err(|_| Error::Request {
                host: host.to_owned(),
            })?;
        *cached = Some((rspamd.insecure_tls, client.clone()));
        Ok(client)
    }

    /// Asks Rspamd about one message, within `timeout`
    /// ([`analyzer::request_timeout`]).
    pub async fn check(
        &self,
        rspamd: &settings::Rspamd,
        timeout: Duration,
        raw: Arc<Vec<u8>>,
        envelope: &Envelope,
    ) -> Result<Reply, Error> {
        let url = endpoint(&rspamd.url, "checkv2")?;
        let host = host_of(&url);
        let started = Instant::now();
        let mut request = self
            .http(rspamd, &host)?
            .post(url)
            .timeout(timeout)
            .body(reqwest::Body::from(bytes::Bytes::from_owner(Shared(raw))));
        for (name, value) in check_headers(rspamd, envelope) {
            request = request.header(name, value);
        }
        let response = request.send().await.map_err(|e| classify(&e, &host))?;
        let status = response.status();
        let body = read_body(response, &host).await?;
        if !status.is_success() {
            return Err(status_error(status.as_u16(), &body, &host));
        }
        parse_reply(&body, &host, started.elapsed())
    }

    /// Teaches Rspamd's classifier one message through the controller.
    pub async fn learn(
        &self,
        rspamd: &settings::Rspamd,
        raw: &[u8],
        label: Label,
    ) -> Result<Learned, Error> {
        if rspamd.controller_url.is_empty() {
            return Err(Error::Url("rspamd.controllerUrl is not set".into()));
        }
        let path = match label {
            Label::Spam => "learnspam",
            Label::Ham => "learnham",
        };
        let url = endpoint(&rspamd.controller_url, path)?;
        let host = host_of(&url);
        let mut request = self
            .http(rspamd, &host)?
            .post(url)
            .timeout(Duration::from_millis(rspamd.timeout_ms).max(MIN_LEARN_TIMEOUT))
            .body(reqwest::Body::from(bytes::Bytes::copy_from_slice(raw)));
        if let Ok(password) = HeaderValue::from_str(&rspamd.password)
            && !rspamd.password.is_empty()
        {
            request = request.header("Password", password);
        }
        let response = request.send().await.map_err(|e| classify(&e, &host))?;
        let status = response.status().as_u16();
        let body = read_body(response, &host).await?;
        if status == 208 {
            return Ok(Learned::Already);
        }
        if !(200..300).contains(&status) {
            let error = status_error(status, &body, &host);
            // Rspamd 3 answers 404 "<id> has been already learned as spam,
            // ignore it"; that is a success for an idempotent caller.
            if let Error::Status {
                error: Some(text), ..
            } = &error
                && text.contains("already learned")
            {
                return Ok(Learned::Already);
            }
            return Err(error);
        }
        #[derive(Deserialize)]
        struct Success {
            success: bool,
        }
        match serde_json::from_slice::<Success>(&body) {
            Ok(Success { success: true }) => Ok(Learned::Done),
            Ok(Success { success: false }) => Err(Error::Status {
                host,
                status,
                error: Some("learning did not succeed".into()),
            }),
            Err(e) => Err(Error::Malformed {
                host,
                why: json_error(&e).into(),
            }),
        }
    }

    /// Whether Rspamd answers, how fast, and which version it is. The
    /// worker and the controller are asked at once, so the whole check
    /// takes at most `timeoutMs`.
    pub async fn ping(&self, rspamd: &settings::Rspamd) -> Ping {
        let check_controller =
            !rspamd.controller_url.is_empty() && (rspamd.learn || !rspamd.password.is_empty());
        let worker = async {
            let started = Instant::now();
            let result = self.ping_worker(rspamd).await;
            (result, started.elapsed())
        };
        let controller = async {
            if check_controller {
                Some(self.ping_controller(rspamd).await)
            } else {
                None
            }
        };
        let ((worker, latency), controller) = tokio::join!(worker, controller);
        let mut ping = match worker {
            Ok(version) => Ping {
                ok: true,
                version,
                ..Ping::default()
            },
            Err(error) => Ping {
                error: Some(error.to_string()),
                ..Ping::default()
            },
        };
        ping.latency = latency;
        ping.controller = controller.map(|result| match result {
            Ok(version) => {
                if ping.version.is_none() {
                    ping.version = version;
                }
                ControllerPing {
                    ok: true,
                    error: None,
                }
            }
            Err(error) => ControllerPing {
                ok: false,
                error: Some(error.to_string()),
            },
        });
        ping
    }

    async fn ping_worker(&self, rspamd: &settings::Rspamd) -> Result<Option<String>, Error> {
        let url = endpoint(&rspamd.url, "ping")?;
        let host = host_of(&url);
        let response = self
            .http(rspamd, &host)?
            .get(url)
            .timeout(Duration::from_millis(rspamd.timeout_ms))
            .send()
            .await
            .map_err(|e| classify(&e, &host))?;
        let status = response.status().as_u16();
        let version = response
            .headers()
            .get("server")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("rspamd/"))
            .map(short);
        let body = read_body(response, &host).await?;
        if status != 200 {
            return Err(status_error(status, &body, &host));
        }
        if !body.trim_ascii().eq_ignore_ascii_case(b"pong") {
            return Err(Error::Malformed {
                host,
                why: "the answer to /ping is not \"pong\"".into(),
            });
        }
        Ok(version)
    }

    async fn ping_controller(&self, rspamd: &settings::Rspamd) -> Result<Option<String>, Error> {
        let url = endpoint(&rspamd.controller_url, "stat")?;
        let host = host_of(&url);
        let mut request = self
            .http(rspamd, &host)?
            .get(url)
            .timeout(Duration::from_millis(rspamd.timeout_ms));
        if let Ok(password) = HeaderValue::from_str(&rspamd.password)
            && !rspamd.password.is_empty()
        {
            request = request.header("Password", password);
        }
        let response = request.send().await.map_err(|e| classify(&e, &host))?;
        let status = response.status().as_u16();
        let body = read_body(response, &host).await?;
        if status != 200 {
            return Err(status_error(status, &body, &host));
        }
        #[derive(Deserialize)]
        struct Stat {
            #[serde(default)]
            version: Option<String>,
        }
        serde_json::from_slice::<Stat>(&body)
            .map(|stat| stat.version.map(|v| short(&v)))
            .map_err(|e| Error::Malformed {
                host,
                why: json_error(&e).into(),
            })
    }
}

fn classify(error: &reqwest::Error, host: &str) -> Error {
    let host = host.to_owned();
    if error.is_timeout() {
        Error::Timeout { host }
    } else if error.is_connect() {
        Error::Connect { host }
    } else {
        Error::Request { host }
    }
}

fn status_error(status: u16, body: &[u8], host: &str) -> Error {
    Error::Status {
        host: host.to_owned(),
        status,
        error: serde_json::from_slice::<WireError>(body)
            .ok()
            .map(|e| short(&e.error)),
    }
}

/// Reads at most [`MAX_RESPONSE_BYTES`].
async fn read_body(mut response: reqwest::Response, host: &str) -> Result<Vec<u8>, Error> {
    let too_large = || Error::TooLarge {
        host: host.to_owned(),
    };
    if response
        .content_length()
        .is_some_and(|n| n > MAX_RESPONSE_BYTES as u64)
    {
        return Err(too_large());
    }
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|e| classify(&e, host))? {
        if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(too_large());
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}
