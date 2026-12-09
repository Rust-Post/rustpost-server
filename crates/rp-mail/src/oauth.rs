//! The OAuth 2.1 authorization server behind the MCP endpoint
//! (docs/mcp.md 4): clients, authorization requests, grants, codes and
//! tokens. `rp-http` owns the endpoints and their wire formats; everything
//! that decides who may do what is here, so that it is decided once.
//!
//! The rules that are plain functions of their input (redirect URIs, client
//! id URLs, scopes, PKCE, client documents) are free functions, tested
//! without a database. What must hold under concurrency is the store's
//! (`rp_store::OauthStore`).
//!
//! No credential passes through this module. A grant is made for the
//! account of a web session, and only while that session exists.

use crate::{Account, Mail, MailError, token_hash};
use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rp_store::{
    NewOauthGrant, NewOauthToken, OAUTH_CLIENT_METADATA, OAUTH_CLIENT_REGISTERED,
    OAUTH_TOKEN_ACCESS, OAUTH_TOKEN_REFRESH, OauthClock, OauthGranted, OauthRedeemed, OauthRotated,
    RedeemOauthCode, RotateOauthToken, StoreError,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;

pub use rp_store::{OauthClient, OauthGrant};

/// Lifetimes, in seconds (docs/mcp.md 4.4 and 4.5).
pub const ACCESS_TOKEN_TTL: i64 = 3_600;
pub const REFRESH_TOKEN_TTL: i64 = 30 * 86_400;
pub const CODE_TTL: i64 = 60;
/// A refresh token used again this soon after its rotation is a retry.
pub const REFRESH_GRACE: i64 = 60;
/// How often the refresh tokens of one grant rotate before the app has to
/// be connected again (docs/mcp.md 4.5). Every rotated token is remembered
/// for as long as its grant lives, so that presenting it again ends the
/// grant whenever that happens; this is the most a grant can make the
/// server remember. An app that refreshes when its access token ends, once
/// an hour, day and night, gets there after eleven years.
pub const MAX_ROTATIONS: i64 = 100_000;
/// How long a fetched client document is reused.
pub const CLIENT_DOCUMENT_TTL: i64 = 3_600;
/// A client without grants goes this long after it was created, if it never
/// had one, or this long after its last use.
pub const UNUSED_CLIENT_TTL: i64 = 3_600;
pub const IDLE_CLIENT_TTL: i64 = 30 * 86_400;
/// A grant's use is written at most this often.
const TOUCH_SECS: i64 = 60;

/// Limits of 4.2 and 4.3.
pub const MAX_CLIENT_DOCUMENT: usize = 64 * 1024;
pub const MAX_REDIRECT_URIS: usize = 10;
pub const MAX_URI: usize = 2_000;
pub const MAX_NAME: usize = 200;
pub const MAX_STATE: usize = 2_000;

/// What the fetch of a client document calls itself.
pub const CLIENT_DOCUMENT_USER_AGENT: &str = "RustPost-OAuth/1";

/// Prefixes that make a leaked token recognisable.
pub const ACCESS_TOKEN_PREFIX: &str = "rpat_";
pub const REFRESH_TOKEN_PREFIX: &str = "rprt_";

pub const AUTH_NONE: &str = "none";
pub const AUTH_SECRET_POST: &str = "client_secret_post";
pub const AUTH_SECRET_BASIC: &str = "client_secret_basic";

/// Length of 32 random bytes in base64url: codes, secrets and the random
/// part of tokens.
const SECRET_LEN: usize = 43;

/// The authorization server's identity: what it is called, what it
/// protects and which scopes exist. `rp-http` builds it from `[mcp]` and
/// from the scope catalogue of `rp-mcp`.
#[derive(Clone)]
pub struct AuthServer {
    /// The issuer: the public origin, without a trailing slash.
    pub issuer: String,
    /// The one resource tokens are for.
    pub resource: String,
    pub scopes: Vec<String>,
    /// What a request without `scope` asks for.
    pub default_scope: String,
    /// How long a web session may sit unused, in seconds: an approval is
    /// made only by a session still live by this measure.
    pub session_idle: i64,
    /// How often the refresh tokens of one grant rotate: [`MAX_ROTATIONS`]
    /// unless a test set fewer.
    pub max_rotations: i64,
    clock: Option<Arc<dyn Fn() -> i64 + Send + Sync>>,
}

/// The web session idle timeout an [`AuthServer`] assumes until it is told
/// the configured one: `rp-http`'s default.
pub const DEFAULT_SESSION_IDLE: i64 = 12 * 3_600;

impl AuthServer {
    /// For the origin `issuer`, protecting `<issuer>/mcp`.
    pub fn new(issuer: &str, scopes: &[&str], default_scope: &str) -> Self {
        Self {
            issuer: issuer.to_owned(),
            resource: format!("{issuer}/mcp"),
            scopes: scopes.iter().map(|scope| (*scope).to_owned()).collect(),
            default_scope: default_scope.to_owned(),
            session_idle: DEFAULT_SESSION_IDLE,
            max_rotations: MAX_ROTATIONS,
            clock: None,
        }
    }

    /// Tests only: how often the refresh tokens of one grant rotate.
    pub fn with_max_rotations(mut self, rotations: i64) -> Self {
        self.max_rotations = rotations;
        self
    }

    /// The web sessions' idle timeout, as configured.
    pub fn with_session_idle(mut self, idle: std::time::Duration) -> Self {
        self.session_idle = crate::secs(idle);
        self
    }

    /// Tests only: the time, in Unix seconds, instead of the system's.
    pub fn with_clock(mut self, clock: Arc<dyn Fn() -> i64 + Send + Sync>) -> Self {
        self.clock = Some(clock);
        self
    }

    /// The time, in Unix seconds: the system's unless a test set a clock.
    pub fn now(&self) -> i64 {
        self.clock
            .as_ref()
            .map_or_else(crate::unix_now, |clock| clock())
    }

    /// The same time, for the store to read once it holds its locks.
    fn store_clock(&self) -> OauthClock {
        match &self.clock {
            Some(clock) => OauthClock::from_arc(clock.clone()),
            None => OauthClock::new(crate::unix_now),
        }
    }
}

/// Fetches Client ID Metadata Documents. `rp-http` implements it with the
/// SSRF-safe fetcher; tests answer from memory.
#[async_trait]
pub trait ClientDocuments: Send + Sync + 'static {
    /// The body of the document at `url`, at most [`MAX_CLIENT_DOCUMENT`]
    /// bytes, or why there is none.
    async fn fetch(&self, url: &str) -> std::result::Result<Vec<u8>, DocumentError>;
}

/// Why a client document was not fetched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DocumentError {
    /// The account made the server fetch too often; nothing was sent.
    RateLimited,
    /// The fetcher's own allowance for that host, shared by every account,
    /// is used up; nothing was sent.
    Busy,
    Failed(String),
}

/// The parameters of an authorization request, as the consent page got
/// them in its URL.
pub type Params = BTreeMap<String, String>;

/// A valid authorization request, for the consent page to show.
#[derive(Clone, Debug)]
pub struct Consent {
    pub client: OauthClient,
    /// As the request gave it: where the answer goes.
    pub redirect_uri: String,
    /// The requested scopes, each once, in the order asked.
    pub scopes: Vec<String>,
    pub resource: String,
    state: Option<String>,
    code_challenge: String,
}

#[derive(Clone, Debug)]
pub enum Checked {
    Consent(Box<Consent>),
    /// The request is invalid in a way its client must hear about: the
    /// error redirect to its verified redirect URI.
    Redirect(String),
}

#[derive(Debug)]
pub enum AuthorizeError {
    /// `client_id` is missing or names no client.
    InvalidClient,
    /// `redirect_uri` is missing or not one of the client's.
    InvalidRedirectUri,
    /// No usable copy of the client could be had: its metadata document
    /// could not be fetched, or the stored copy changed or was deleted in
    /// every round of a decision (docs/mcp.md 4.4) or of a fetch. Each
    /// cause is logged with its own message, since only the first means
    /// a host failed to answer.
    ClientUnreachable,
    /// The account made the server fetch client documents too often.
    RateLimited,
    /// The approved scopes are empty or were not requested.
    InvalidScopes,
    /// The approving session ended, or its account was disabled.
    SignedOut,
    Failed(MailError),
}

impl From<MailError> for AuthorizeError {
    fn from(error: MailError) -> Self {
        Self::Failed(error)
    }
}

impl From<StoreError> for AuthorizeError {
    fn from(error: StoreError) -> Self {
        Self::Failed(error.into())
    }
}

/// What the user decided on the consent page.
#[derive(Clone, Debug)]
pub enum Decision {
    Deny,
    /// With the scopes left ticked.
    Approve(Vec<String>),
}

/// How a token request authenticated its client.
#[derive(Clone, Copy)]
pub enum ClientAuth<'a> {
    /// Only `client_id`.
    None,
    /// `client_secret` in the form.
    Post(&'a str),
    /// `Authorization: Basic`.
    Basic(&'a str),
}

/// A token response. No `Debug`: it holds live tokens.
pub struct Tokens {
    pub access_token: String,
    pub refresh_token: String,
    pub expires_in: i64,
    /// The access token's scope.
    pub scope: String,
}

#[derive(Debug)]
pub enum TokenError {
    InvalidGrant,
    InvalidScope,
    InvalidTarget,
    Failed(MailError),
}

impl From<MailError> for TokenError {
    fn from(error: MailError) -> Self {
        Self::Failed(error)
    }
}

impl From<StoreError> for TokenError {
    fn from(error: StoreError) -> Self {
        Self::Failed(error.into())
    }
}

/// Whom an access token stands for.
#[derive(Clone, Debug)]
pub struct Access {
    pub account: Account,
    pub client_id: String,
    pub client_name: String,
    pub grant_id: String,
    /// The access token's scopes.
    pub scopes: Vec<String>,
}

/// A client registered through RFC 7591.
pub struct Registered {
    pub client: OauthClient,
    /// Shown once; only its hash is stored.
    pub secret: Option<String>,
    /// The `scope` the registration named, validated and not stored.
    pub scope: Option<String>,
}

#[derive(Debug)]
pub enum RegisterError {
    /// RFC 7591 `invalid_redirect_uri`.
    InvalidRedirectUri(&'static str),
    /// RFC 7591 `invalid_client_metadata`.
    InvalidMetadata(&'static str),
    Failed(MailError),
}

// ---------------------------------------------------------------------
// Pure rules.

/// Printable ASCII without the characters that are never literal in a URI.
/// Everything this module stores or redirects to passes this, so nothing
/// here can carry a control character, a space or a quote into a header,
/// a log line or a page.
fn uri_chars(uri: &str) -> bool {
    !uri.is_empty()
        && uri.len() <= MAX_URI
        && uri
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && !b"\"<>\\^`{|}".contains(&b))
}

/// `scheme`, then the authority if the URI has `//`, then the rest.
fn split_uri(uri: &str) -> Option<(&str, Option<&str>, &str)> {
    let (scheme, rest) = uri.split_once(':')?;
    let mut chars = scheme.bytes();
    let lower_alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
    if !chars.next().is_some_and(|b| b.is_ascii_lowercase())
        || !chars.all(|b| lower_alnum(b) || b"+-.".contains(&b))
    {
        return None;
    }
    match rest.strip_prefix("//") {
        Some(rest) => {
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            Some((scheme, Some(&rest[..end]), &rest[end..]))
        }
        None => Some((scheme, None, rest)),
    }
}

/// The host of an authority without user info, if host and port are well
/// formed: a name or IPv4 address, or a bracketed IPv6 address.
fn authority_host(authority: &str) -> Option<&str> {
    let (host, port) = match authority.strip_prefix('[') {
        Some(rest) => {
            let (inner, after) = rest.split_once(']')?;
            if inner.is_empty() || !inner.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
                return None;
            }
            (&authority[..inner.len() + 2], after)
        }
        None => {
            let end = authority.find(':').unwrap_or(authority.len());
            let host = &authority[..end];
            if host.is_empty()
                || !host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-.".contains(&b))
            {
                return None;
            }
            (host, &authority[end..])
        }
    };
    let port_ok = match port.strip_prefix(':') {
        None => port.is_empty(),
        Some(digits) => {
            !digits.is_empty() && digits.len() <= 5 && digits.bytes().all(|b| b.is_ascii_digit())
        }
    };
    port_ok.then_some(host)
}

/// The kinds of redirect URI a client may have (docs/mcp.md 4.2).
#[derive(Debug, PartialEq, Eq)]
enum Redirect<'a> {
    /// `https`, any host.
    Https { authority: &'a str },
    /// `http` on this computer; `rest` is everything after the port.
    Loopback {
        host: &'a str,
        authority: &'a str,
        rest: &'a str,
    },
    /// A private-use scheme (RFC 8252 7.1): an app on this computer.
    Private { scheme: &'a str },
}

fn redirect(uri: &str) -> Option<Redirect<'_>> {
    if !uri_chars(uri) || uri.contains('#') {
        return None;
    }
    let (scheme, authority, rest) = split_uri(uri)?;
    match scheme {
        "https" => {
            let authority = authority?;
            authority_host(authority).map(|_| Redirect::Https { authority })
        }
        "http" => {
            let authority = authority?;
            let host = authority_host(authority)?;
            ["localhost", "127.0.0.1", "[::1]"]
                .contains(&host)
                .then_some(Redirect::Loopback {
                    host,
                    authority,
                    rest,
                })
        }
        // The dot keeps every scheme a browser acts on (javascript, data,
        // file, ...) out.
        _ if scheme.contains('.') => Some(Redirect::Private { scheme }),
        _ => None,
    }
}

/// Whether a client may register `uri` as a redirect URI.
pub fn valid_redirect_uri(uri: &str) -> bool {
    redirect(uri).is_some()
}

/// Whether the `redirect_uri` of a request is the registered one: the same
/// string, or for `http` on loopback the same but for the port (RFC 8252
/// 7.3: a native app listens on whatever port it got).
pub fn redirect_matches(registered: &str, presented: &str) -> bool {
    if registered == presented {
        return true;
    }
    match (redirect(registered), redirect(presented)) {
        (
            Some(Redirect::Loopback {
                host: a, rest: x, ..
            }),
            Some(Redirect::Loopback {
                host: b, rest: y, ..
            }),
        ) => a == b && x == y,
        _ => false,
    }
}

/// What the consent page shows of a redirect URI: where the answer goes
/// (the host, with its port unless that is the scheme's own, or a
/// private-use scheme with its colon), and whether that is a program on
/// the user's own computer, which could be any program.
pub fn redirect_target(uri: &str) -> (String, bool) {
    let without =
        |authority: &str, port: &str| authority.strip_suffix(port).unwrap_or(authority).to_owned();
    match redirect(uri) {
        Some(Redirect::Https { authority }) => (without(authority, ":443"), false),
        Some(Redirect::Loopback { authority, .. }) => (without(authority, ":80"), true),
        Some(Redirect::Private { scheme }) => (format!("{scheme}:"), true),
        None => (String::new(), false),
    }
}

/// Whether `id` may be the URL of a Client ID Metadata Document: `https`,
/// a path, and no user info, query, fragment or dot segments.
pub fn valid_client_id_url(id: &str) -> bool {
    if !uri_chars(id) {
        return false;
    }
    let Some(("https", Some(authority), path)) = split_uri(id) else {
        return false;
    };
    if authority_host(authority).is_none() || path.len() < 2 || path.contains(['?', '#']) {
        return false;
    }
    let dots = path.to_ascii_lowercase().replace("%2e", ".");
    !dots.split('/').any(|segment| matches!(segment, "." | ".."))
}

/// The host, in lowercase and without the port, of an absolute `https` URL
/// without user info.
fn https_host(url: &str) -> Option<String> {
    if !uri_chars(url) {
        return None;
    }
    match split_uri(url) {
        Some(("https", Some(authority), _)) => {
            authority_host(authority).map(str::to_ascii_lowercase)
        }
        _ => None,
    }
}

/// The `client_uri` to keep: the consent page shows it as the app's
/// website, so it is kept only if it is an `https` link to one of `hosts`,
/// the hosts the client is known to answer from. Anything else is dropped,
/// not refused.
fn vouched_uri(uri: Option<String>, hosts: &[String]) -> Option<String> {
    uri.filter(|uri| https_host(uri).is_some_and(|host| hosts.contains(&host)))
}

/// The scopes a request names: each a known scope, each once, in the order
/// given. Absent means the default scope. `None` if any is unknown or the
/// list is empty.
pub fn parse_scopes(server: &AuthServer, scope: Option<&str>) -> Option<Vec<String>> {
    let Some(scope) = scope else {
        return Some(vec![server.default_scope.clone()]);
    };
    let mut scopes: Vec<String> = Vec::new();
    for name in scope.split(' ') {
        if !server.scopes.iter().any(|known| known == name) {
            return None;
        }
        if !scopes.iter().any(|seen| seen == name) {
            scopes.push(name.to_owned());
        }
    }
    Some(scopes)
}

/// The shape of a PKCE verifier or challenge (RFC 7636 4.1 and 4.2).
pub fn valid_pkce_value(value: &str) -> bool {
    (43..=128).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}

/// The `S256` challenge of a verifier; `None` for a malformed verifier,
/// which therefore matches no challenge.
pub fn pkce_challenge(verifier: &str) -> Option<String> {
    valid_pkce_value(verifier).then(|| URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())))
}

/// Compares without telling, by timing, where two strings differ. Used on
/// hashes of secrets, so the lengths are equal and public.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |diff, (x, y)| diff | (x ^ y))
            == 0
}

/// Whether the request authenticated as `client` with the method the
/// client registered. A public client sends no secret, and one that does
/// is refused: whoever sends it is confused about which client it is.
pub fn client_authenticates(client: &OauthClient, auth: ClientAuth<'_>) -> bool {
    let secret = match (client.auth_method.as_str(), auth) {
        (AUTH_NONE, ClientAuth::None) => return client.secret_hash.is_none(),
        (AUTH_SECRET_POST, ClientAuth::Post(secret)) => secret,
        (AUTH_SECRET_BASIC, ClientAuth::Basic(secret)) => secret,
        _ => return false,
    };
    client
        .secret_hash
        .as_deref()
        .is_some_and(|stored| same(stored, &token_hash(secret)))
}

/// `%XX` for everything but unreserved characters.
fn encode_component(value: &str, out: &mut String) {
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
}

/// `uri` with the pairs added to its query, as parameters of their own.
/// The query is what follows the first `?`: a later one is part of a value
/// (`?next=?`), and ends nothing. A pair needs no separator only after a
/// query that is empty or ends in `&`; a `&` before any `?` is part of the
/// path (`https://app.example/cb&`), so the query still needs its `?`.
fn with_query(uri: &str, pairs: &[(&str, &str)]) -> String {
    let mut out = uri.to_owned();
    for (name, value) in pairs {
        let separator = match out.split_once('?') {
            None => "?",
            Some((_, query)) if query.is_empty() || query.ends_with('&') => "",
            Some(_) => "&",
        };
        out.push_str(separator);
        out.push_str(name);
        out.push('=');
        encode_component(value, &mut out);
    }
    out
}

/// The redirect that tells a client its request failed (RFC 6749 4.1.2.1),
/// with `iss` (RFC 9207).
fn error_redirect(
    server: &AuthServer,
    redirect_uri: &str,
    state: Option<&str>,
    error: &str,
    description: &str,
) -> String {
    let mut pairs = vec![("error", error), ("error_description", description)];
    if let Some(state) = state {
        pairs.push(("state", state));
    }
    pairs.push(("iss", &server.issuer));
    with_query(redirect_uri, &pairs)
}

/// Step 2 of 4.3: everything about the request but its client and
/// redirect URI, which the caller has verified. A failure is the redirect
/// that reports it.
fn validate_request(
    server: &AuthServer,
    client: OauthClient,
    redirect_uri: &str,
    params: &Params,
) -> Checked {
    let param = |name: &str| params.get(name).map(String::as_str);
    // A state too long to carry is not echoed.
    let state = param("state").filter(|state| state.len() <= MAX_STATE);
    let fail = |error: &str, description: &str| {
        Checked::Redirect(error_redirect(
            server,
            redirect_uri,
            state,
            error,
            description,
        ))
    };
    if param("state").is_some() && state.is_none() {
        return fail("invalid_request", "state is too long");
    }
    if param("response_type") != Some("code") {
        return fail("unsupported_response_type", "response_type must be code");
    }
    let Some(challenge) = param("code_challenge").filter(|c| valid_pkce_value(c)) else {
        return fail("invalid_request", "code_challenge is required (PKCE)");
    };
    if param("code_challenge_method") != Some("S256") {
        return fail("invalid_request", "code_challenge_method must be S256");
    }
    if param("resource").is_some_and(|resource| resource != server.resource) {
        return fail(
            "invalid_target",
            "resource is not this server's MCP endpoint",
        );
    }
    let Some(scopes) = parse_scopes(server, param("scope")) else {
        return fail("invalid_scope", "scope names an unknown scope");
    };
    Checked::Consent(Box::new(Consent {
        client,
        redirect_uri: redirect_uri.to_owned(),
        scopes,
        resource: server.resource.clone(),
        state: state.map(str::to_owned),
        code_challenge: challenge.to_owned(),
    }))
}

/// Characters that change how a name reads without showing: zero-width
/// ones and the bidirectional controls. A client's name is shown to the
/// user who decides, so it may not hide or reorder anything.
fn is_invisible(c: char) -> bool {
    matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2069}' | '\u{FEFF}')
}

/// What a client says about itself, in a registration or in its metadata
/// document.
#[derive(Debug, PartialEq, Eq)]
struct ClientFields {
    name: Option<String>,
    uri: Option<String>,
    redirect_uris: Vec<String>,
    auth_method: String,
    scope: Option<String>,
}

fn text<'a>(
    object: &'a serde_json::Map<String, Value>,
    field: &str,
    problem: &'static str,
) -> std::result::Result<Option<&'a str>, RegisterError> {
    match object.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        Some(_) => Err(RegisterError::InvalidMetadata(problem)),
    }
}

/// Whether the list `field`, if present, has `needed` among its strings.
fn lists(object: &serde_json::Map<String, Value>, field: &str, needed: &str) -> bool {
    match object.get(field) {
        None | Some(Value::Null) => true,
        Some(Value::Array(items)) => items.iter().any(|item| item.as_str() == Some(needed)),
        Some(_) => false,
    }
}

fn client_fields(
    server: &AuthServer,
    metadata: &Value,
) -> std::result::Result<ClientFields, RegisterError> {
    use RegisterError::{InvalidMetadata, InvalidRedirectUri};
    let object = metadata
        .as_object()
        .ok_or(InvalidMetadata("the client metadata must be a JSON object"))?;
    let Some(Value::Array(uris)) = object.get("redirect_uris") else {
        return Err(InvalidRedirectUri("redirect_uris is required"));
    };
    if uris.is_empty() || uris.len() > MAX_REDIRECT_URIS {
        return Err(InvalidRedirectUri("between 1 and 10 redirect URIs"));
    }
    let mut redirect_uris = Vec::new();
    for uri in uris {
        let uri = uri
            .as_str()
            .filter(|uri| valid_redirect_uri(uri))
            .ok_or(InvalidRedirectUri(
                "a redirect URI must be https, http on loopback, or a private-use scheme \
                 with a dot, without a fragment",
            ))?;
        redirect_uris.push(uri.to_owned());
    }
    let name = text(object, "client_name", "client_name must be a string")?;
    if name.is_some_and(|name| {
        name.trim().is_empty()
            || name.chars().count() > MAX_NAME
            || name.chars().any(|c| c.is_control() || is_invisible(c))
    }) {
        return Err(InvalidMetadata("client_name must be 1 to 200 characters"));
    }
    // Whether it is kept depends on who the client is: `vouched_uri`.
    let uri = object.get("client_uri").and_then(Value::as_str);
    let auth_method = text(
        object,
        "token_endpoint_auth_method",
        "token_endpoint_auth_method must be a string",
    )?
    .unwrap_or(AUTH_NONE);
    if ![AUTH_NONE, AUTH_SECRET_POST, AUTH_SECRET_BASIC].contains(&auth_method) {
        return Err(InvalidMetadata(
            "token_endpoint_auth_method must be none, client_secret_post or client_secret_basic",
        ));
    }
    if !lists(object, "grant_types", "authorization_code") {
        return Err(InvalidMetadata(
            "grant_types must include authorization_code",
        ));
    }
    if !lists(object, "response_types", "code") {
        return Err(InvalidMetadata("response_types must include code"));
    }
    let scope = text(object, "scope", "scope must be a string")?;
    if scope.is_some_and(|scope| parse_scopes(server, Some(scope)).is_none()) {
        return Err(InvalidMetadata("scope names an unknown scope"));
    }
    Ok(ClientFields {
        name: name.map(|name| name.trim().to_owned()),
        uri: uri.map(str::to_owned),
        redirect_uris,
        auth_method: auth_method.to_owned(),
        scope: scope.map(str::to_owned),
    })
}

/// The client a metadata document at `url` describes (docs/mcp.md 4.2), or
/// what is wrong with the document.
fn document_client(
    server: &AuthServer,
    url: &str,
    body: &[u8],
    now: i64,
) -> std::result::Result<OauthClient, &'static str> {
    let document: Value = serde_json::from_slice(body).map_err(|_| "the document is not JSON")?;
    if document.get("client_id").and_then(Value::as_str) != Some(url) {
        return Err("client_id is not the document's URL");
    }
    let fields = client_fields(server, &document).map_err(|error| match error {
        RegisterError::InvalidRedirectUri(why) | RegisterError::InvalidMetadata(why) => why,
        RegisterError::Failed(_) => "the document could not be read",
    })?;
    if fields.auth_method != AUTH_NONE {
        return Err("a metadata-document client is a public client");
    }
    Ok(OauthClient {
        id: url.to_owned(),
        kind: OAUTH_CLIENT_METADATA.into(),
        name: fields.name.ok_or("client_name is required")?,
        // The document's host is the one thing proven about this client.
        uri: vouched_uri(fields.uri, &https_host(url).into_iter().collect::<Vec<_>>()),
        redirect_uris: fields.redirect_uris,
        auth_method: AUTH_NONE.into(),
        secret_hash: None,
        created_at: now,
        fetched_at: Some(now),
        last_used_at: None,
        version: 0,
    })
}

/// A token, code or secret of ours has this shape; anything else is not
/// worth a database lookup.
fn well_formed(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|random| {
        random.len() == SECRET_LEN
            && random
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
    })
}

fn random(bytes: usize) -> crate::Result<String> {
    let mut buffer = [0u8; 32];
    let buffer = &mut buffer[..bytes.min(32)];
    getrandom::fill(buffer).map_err(|e| MailError::Random(e.to_string()))?;
    Ok(URL_SAFE_NO_PAD.encode(buffer))
}

/// A new token pair and the rows that stand for it.
struct Minted {
    access: String,
    refresh: String,
    access_row: NewOauthToken,
    refresh_row: NewOauthToken,
}

/// The tokens carry how long they live, not when they end: the store
/// counts from the time it writes them, after any wait for the grant, so
/// `expires_in` is what the client really gets.
fn mint() -> crate::Result<Minted> {
    let access = format!("{ACCESS_TOKEN_PREFIX}{}", random(32)?);
    let refresh = format!("{REFRESH_TOKEN_PREFIX}{}", random(32)?);
    Ok(Minted {
        access_row: NewOauthToken {
            token_hash: token_hash(&access),
            ttl: ACCESS_TOKEN_TTL,
        },
        refresh_row: NewOauthToken {
            token_hash: token_hash(&refresh),
            ttl: REFRESH_TOKEN_TTL,
        },
        access,
        refresh,
    })
}

impl Minted {
    fn tokens(self, scope: String) -> Tokens {
        Tokens {
            access_token: self.access,
            refresh_token: self.refresh,
            expires_in: ACCESS_TOKEN_TTL,
            scope,
        }
    }
}

fn scope_list(scope: &str) -> Vec<String> {
    scope
        .split(' ')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// One line per grant, revocation and replay (docs/mcp.md 4.7). Never a
/// token, a code or a secret.
fn log_grant(grant: &OauthGrant, event: &'static str) {
    tracing::info!(
        account = %grant.account_id,
        client_id = %grant.client_id,
        client_name = ?grant.client_name,
        scopes = %grant.scope,
        "oauth: {event}"
    );
}

// ---------------------------------------------------------------------
// The domain.

impl Mail {
    /// Registers a client (RFC 7591). Open to anyone: the caller limits how
    /// often.
    pub async fn oauth_register(
        &self,
        server: &AuthServer,
        metadata: &Value,
    ) -> std::result::Result<Registered, RegisterError> {
        let fields = client_fields(server, metadata)?;
        let failed = |error: MailError| RegisterError::Failed(error);
        let secret = match fields.auth_method.as_str() {
            AUTH_NONE => None,
            _ => Some(random(32).map_err(failed)?),
        };
        let redirect_hosts: Vec<String> = fields
            .redirect_uris
            .iter()
            .filter_map(|uri| match redirect(uri) {
                Some(Redirect::Https { .. }) => https_host(uri),
                _ => None,
            })
            .collect();
        // A client that names nothing is called by where its answer goes,
        // which is the one thing about it that is known to be true.
        let name = match fields.name {
            Some(name) => name,
            None => redirect_target(&fields.redirect_uris[0]).0,
        };
        let client = OauthClient {
            id: random(16).map_err(failed)?,
            kind: OAUTH_CLIENT_REGISTERED.into(),
            name,
            // A website is believed only where the client's answers go:
            // never for a client with loopback or private-scheme
            // redirects alone.
            uri: vouched_uri(fields.uri, &redirect_hosts),
            redirect_uris: fields.redirect_uris,
            auth_method: fields.auth_method,
            secret_hash: secret.as_deref().map(token_hash),
            created_at: server.now(),
            fetched_at: None,
            last_used_at: None,
            version: 0,
        };
        self.store
            .oauth()
            .create_oauth_client(client.clone())
            .await
            .map_err(|error| failed(error.into()))?;
        tracing::info!(client_id = %client.id, client_name = ?client.name, "oauth: client registered");
        Ok(Registered {
            client,
            secret,
            scope: fields.scope,
        })
    }

    /// The stored client with this id. Never fetches: the token endpoint
    /// is public, and only a signed-in user makes the server fetch.
    pub async fn oauth_client(&self, id: &str) -> crate::Result<Option<OauthClient>> {
        if id.is_empty() || id.len() > MAX_URI {
            return Ok(None);
        }
        Ok(self.store.oauth().oauth_client(id).await?)
    }

    /// The client an authorization request names: a registered one, or the
    /// one its metadata document describes, fetched unless a fetch of the
    /// last hour is stored.
    async fn oauth_resolve_client(
        &self,
        server: &AuthServer,
        documents: &dyn ClientDocuments,
        id: &str,
    ) -> std::result::Result<OauthClient, AuthorizeError> {
        if !id.starts_with("https://") {
            return match self.oauth_client(id).await? {
                Some(client) if client.kind == OAUTH_CLIENT_REGISTERED => Ok(client),
                _ => Err(AuthorizeError::InvalidClient),
            };
        }
        // A document on this server's own host would be this server
        // vouching for a client: nobody publishes one there.
        if !valid_client_id_url(id) || https_host(id) == https_host(&server.issuer) {
            return Err(AuthorizeError::InvalidClient);
        }
        // A round comes back empty only when the copy its fetch began from
        // was deleted meanwhile; the next one begins from what is stored
        // then, and a fetch that began from no copy always saves. The
        // bound only keeps a store that misbehaves from looping.
        for _ in 0..3 {
            if let Some(client) = self.oauth_document_client(server, documents, id).await? {
                return Ok(client);
            }
        }
        tracing::warn!(client_id = %id, "oauth: stored client copy kept disappearing while it was fetched");
        Err(AuthorizeError::ClientUnreachable)
    }

    /// One round of [`Mail::oauth_resolve_client`] for a metadata-document
    /// client: the stored copy if it is fresh, else the fetched document as
    /// saved. `None` if the copy the fetch began from was deleted while it
    /// ran: nothing was saved and the caller starts over.
    async fn oauth_document_client(
        &self,
        server: &AuthServer,
        documents: &dyn ClientDocuments,
        id: &str,
    ) -> std::result::Result<Option<OauthClient>, AuthorizeError> {
        let stored = self.store.oauth().oauth_client(id).await?;
        // Read once the copy is here: its age is judged at this moment,
        // not at one before the wait for it. It is also the fetch time
        // recorded below, the moment before the fetch is sent: what the
        // document said is known to hold from then on, however long the
        // answer takes.
        let now = server.now();
        if let Some(client) = &stored {
            if client.kind != OAUTH_CLIENT_METADATA {
                return Err(AuthorizeError::InvalidClient);
            }
            let age = client.fetched_at.map(|at| now.saturating_sub(at));
            if age.is_some_and(|age| (0..CLIENT_DOCUMENT_TTL).contains(&age)) {
                return Ok(Some(client.clone()));
            }
        }
        // A stale copy is not used when the host fails to answer: it may
        // have withdrawn the client. It is used when the fetch was never
        // sent because the fetcher's allowance for that host, which all
        // accounts share, ran out: otherwise a few accounts could block a
        // popular client for everyone.
        let body = match documents.fetch(id).await {
            Ok(body) => body,
            Err(DocumentError::Busy) => {
                return stored.map(Some).ok_or(AuthorizeError::RateLimited);
            }
            Err(DocumentError::RateLimited) => return Err(AuthorizeError::RateLimited),
            Err(DocumentError::Failed(error)) => {
                tracing::info!(client_id = %id, %error, "oauth: client document not fetched");
                return Err(AuthorizeError::ClientUnreachable);
            }
        };
        let client = document_client(server, id, &body, now).map_err(|error| {
            tracing::info!(client_id = %id, error, "oauth: client document refused");
            AuthorizeError::InvalidClient
        })?;
        // Saved only over the copy this fetch began with; if another fetch
        // saved since, its copy is used instead, and if that copy is gone
        // nothing is saved. So a slow fetch never puts back a redirect URI
        // that a later one saw withdrawn.
        let seen = stored.map(|stored| stored.version);
        Ok(self
            .store
            .oauth()
            .save_oauth_metadata_client(client, seen)
            .await?)
    }

    /// Validates an authorization request (docs/mcp.md 4.3). An error means
    /// the request names no verified place to answer to, so the page shows
    /// it; everything else is `Checked`.
    pub async fn oauth_check(
        &self,
        server: &AuthServer,
        documents: &dyn ClientDocuments,
        params: &Params,
    ) -> std::result::Result<Checked, AuthorizeError> {
        let id = params
            .get("client_id")
            .ok_or(AuthorizeError::InvalidClient)?;
        let client = self.oauth_resolve_client(server, documents, id).await?;
        let redirect_uri = params
            .get("redirect_uri")
            .filter(|presented| {
                client
                    .redirect_uris
                    .iter()
                    .any(|registered| redirect_matches(registered, presented))
            })
            .ok_or(AuthorizeError::InvalidRedirectUri)?;
        Ok(validate_request(server, client, redirect_uri, params))
    }

    /// Records the user's decision and returns where the browser goes next
    /// (docs/mcp.md 4.4). The whole request is validated again: what the
    /// page showed is not trusted. `session_token` is the web session that
    /// decides; the grant is made for `account` only while it exists.
    pub async fn oauth_decide(
        &self,
        server: &AuthServer,
        documents: &dyn ClientDocuments,
        account: &Account,
        session_token: &str,
        params: &Params,
        decision: Decision,
    ) -> std::result::Result<String, AuthorizeError> {
        // A grant is made only for the copy of the client the request was
        // validated against. If a newer copy was saved in between, or the
        // cleanup deleted the row, the request is validated again against
        // what is stored then: a newer copy may no longer allow its
        // redirect URI, a deleted registered client is unknown, and a
        // deleted document is fetched again. Each round that finds a newer
        // copy needs a save that happened within it, while copies are
        // reused for an hour, so a second round is already rare; the bound
        // keeps a document that changes on every fetch from holding the
        // request.
        for _ in 0..3 {
            let decided = self
                .oauth_decide_once(server, documents, account, session_token, params, &decision)
                .await?;
            if let Some(redirect) = decided {
                return Ok(redirect);
            }
        }
        let client = params.get("client_id").map_or("", String::as_str);
        tracing::info!(client_id = %client, "oauth: client document kept changing during a decision");
        Err(AuthorizeError::ClientUnreachable)
    }

    /// One round of [`Mail::oauth_decide`]. `None` if the stored client
    /// changed or was deleted after the request was validated: nothing was
    /// recorded.
    async fn oauth_decide_once(
        &self,
        server: &AuthServer,
        documents: &dyn ClientDocuments,
        account: &Account,
        session_token: &str,
        params: &Params,
        decision: &Decision,
    ) -> std::result::Result<Option<String>, AuthorizeError> {
        let consent = match self.oauth_check(server, documents, params).await? {
            Checked::Redirect(redirect) => return Ok(Some(redirect)),
            Checked::Consent(consent) => consent,
        };
        let state = consent.state.as_deref();
        let approved = match decision {
            Decision::Deny => {
                return Ok(Some(error_redirect(
                    server,
                    &consent.redirect_uri,
                    state,
                    "access_denied",
                    "The user denied the request",
                )));
            }
            Decision::Approve(approved) => approved,
        };
        // In the order asked, each once; nothing that was not asked.
        if approved.is_empty() || approved.iter().any(|s| !consent.scopes.contains(s)) {
            return Err(AuthorizeError::InvalidScopes);
        }
        let scopes: Vec<&str> = consent
            .scopes
            .iter()
            .filter(|scope| approved.contains(scope))
            .map(String::as_str)
            .collect();
        let code = random(32)?;
        let grant = NewOauthGrant {
            id: random(16)?,
            account_id: account.id,
            client_id: consent.client.id.clone(),
            client_version: consent.client.version,
            scope: scopes.join(" "),
            resource: consent.resource.clone(),
            // No time is read here: the store reads it once it holds its
            // locks, which it may wait for. The grant is recorded, and the
            // code's minute begins, then.
            clock: server.store_clock(),
            session_hash: token_hash(session_token),
            // The session may have expired while the client document was
            // fetched, or while the grant waited for a lock: it must still
            // be live when the grant is made, so the store reads the time
            // then. Session times are the system's, as in
            // `Mail::web_session`.
            session_clock: OauthClock::new(crate::unix_now),
            session_idle: server.session_idle,
            code_hash: token_hash(&code),
            redirect_uri: consent.redirect_uri.clone(),
            code_challenge: consent.code_challenge.clone(),
            code_ttl: CODE_TTL,
        };
        let scope = grant.scope.clone();
        match self.store.oauth().create_oauth_grant(grant).await? {
            OauthGranted::Created => {}
            OauthGranted::SignedOut => return Err(AuthorizeError::SignedOut),
            OauthGranted::ClientChanged => return Ok(None),
        }
        tracing::info!(
            account = %account.id,
            client_id = %consent.client.id,
            client_name = ?consent.client.name,
            scopes = %scope,
            "oauth: access granted"
        );
        let mut pairs = vec![("code", code.as_str())];
        if let Some(state) = state {
            pairs.push(("state", state));
        }
        pairs.push(("iss", &server.issuer));
        Ok(Some(with_query(&consent.redirect_uri, &pairs)))
    }

    /// The client a token request comes from, if it authenticated as the
    /// client registered (docs/mcp.md 4.5).
    pub async fn oauth_authenticate(
        &self,
        client_id: &str,
        auth: ClientAuth<'_>,
    ) -> crate::Result<Option<OauthClient>> {
        Ok(self
            .oauth_client(client_id)
            .await?
            .filter(|client| client_authenticates(client, auth)))
    }

    /// `grant_type=authorization_code` for an authenticated client. The
    /// code is used up whatever happens; presented a second time, it takes
    /// its grant with it.
    pub async fn oauth_redeem(
        &self,
        server: &AuthServer,
        client: &OauthClient,
        code: &str,
        verifier: &str,
        redirect_uri: &str,
        resource: Option<&str>,
    ) -> std::result::Result<Tokens, TokenError> {
        if !well_formed(code, "") {
            return Err(TokenError::InvalidGrant);
        }
        let minted = mint()?;
        let request = RedeemOauthCode {
            code_hash: token_hash(code),
            client_id: client.id.clone(),
            redirect_uri: redirect_uri.to_owned(),
            code_challenge: pkce_challenge(verifier),
            // A grant made for another resource (the public URL changed)
            // is not redeemed either, even by a request that names it.
            resource: server.resource.clone(),
            requested_resource: resource.map(str::to_owned),
            // Read once the code's grant is locked: the code's expiry is
            // checked, and the tokens' lives begin, then.
            clock: server.store_clock(),
            access: minted.access_row.clone(),
            refresh: minted.refresh_row.clone(),
        };
        match self.store.oauth().redeem_oauth_code(request).await? {
            OauthRedeemed::Issued(grant) => Ok(minted.tokens(grant.scope)),
            OauthRedeemed::Invalid => Err(TokenError::InvalidGrant),
            OauthRedeemed::Replayed(grant) => {
                log_grant(&grant, "authorization code replayed, grant revoked");
                Err(TokenError::InvalidGrant)
            }
        }
    }

    /// `grant_type=refresh_token` for an authenticated client: rotation,
    /// with the grace period and the replay rule of 4.5.
    ///
    /// The order of the questions, each answered only if the one before
    /// did not end the request:
    ///
    /// 1. Is it a refresh token of this client, for this server's
    ///    resource? Otherwise the client presented nothing the server
    ///    knows as its own, and nothing changes.
    /// 2. Was it rotated before? Then it is a retry (within the grace
    ///    period) or a replay that ends the grant, whatever else the
    ///    request says and whether or not the token has expired.
    /// 3. Does the request ask for a scope or a resource the grant does
    ///    not have? Refused, and the token is not used up.
    /// 4. Has it expired? Refused, and nothing changes.
    /// 5. Has the grant had all its rotations? Then it ends.
    ///
    /// Questions 2, 4 and 5 are the store's, under the lock on the grant.
    /// Question 3 is answered here, from what the lookup found; a token
    /// that the lookup found used skips it, so that a wrong `scope` never
    /// stands between a replayed token and the end of its grant.
    pub async fn oauth_refresh(
        &self,
        server: &AuthServer,
        client: &OauthClient,
        refresh_token: &str,
        scope: Option<&str>,
        resource: Option<&str>,
    ) -> std::result::Result<Tokens, TokenError> {
        if !well_formed(refresh_token, REFRESH_TOKEN_PREFIX) {
            return Err(TokenError::InvalidGrant);
        }
        let hash = token_hash(refresh_token);
        // What the token's grant allows never changes, so it can be read
        // before the rotation takes its lock. Whether the token was used
        // can only change from no to yes.
        let token = self
            .store
            .oauth()
            .oauth_token(&hash)
            .await?
            .filter(|token| token.kind == OAUTH_TOKEN_REFRESH)
            .filter(|token| token.grant.client_id == client.id)
            .filter(|token| token.grant.resource == server.resource)
            .ok_or(TokenError::InvalidGrant)?;
        let access_scope = if token.used_at.is_some() {
            // Rotated before: the store says whether this is a retry or a
            // replay. No token comes of it, so what the request asked for
            // is not looked at, and cannot be why it is refused.
            token.grant.scope.clone()
        } else {
            if resource.is_some_and(|resource| resource != token.grant.resource) {
                return Err(TokenError::InvalidTarget);
            }
            let granted = scope_list(&token.grant.scope);
            match scope {
                None => token.grant.scope.clone(),
                Some(scope) => parse_scopes(server, Some(scope))
                    .filter(|asked| asked.iter().all(|s| granted.contains(s)))
                    .ok_or(TokenError::InvalidScope)?
                    .join(" "),
            }
        };
        let minted = mint()?;
        let request = RotateOauthToken {
            token_hash: hash,
            // Read once the grant is locked: expiry and grace period are
            // checked, and the new tokens' lives begin, then.
            clock: server.store_clock(),
            grace: REFRESH_GRACE,
            max_rotations: server.max_rotations,
            access_scope: access_scope.clone(),
            access: minted.access_row.clone(),
            refresh: minted.refresh_row.clone(),
        };
        match self.store.oauth().rotate_oauth_token(request).await? {
            OauthRotated::Rotated(_) => Ok(minted.tokens(access_scope)),
            OauthRotated::Invalid => Err(TokenError::InvalidGrant),
            OauthRotated::Retried => {
                log_grant(
                    &token.grant,
                    "refresh token used again within the grace period",
                );
                Err(TokenError::InvalidGrant)
            }
            OauthRotated::Replayed(grant) => {
                log_grant(&grant, "refresh token replayed, grant revoked");
                Err(TokenError::InvalidGrant)
            }
            OauthRotated::Exhausted(grant) => {
                log_grant(
                    &grant,
                    "refresh tokens rotated as often as allowed, grant ended",
                );
                Err(TokenError::InvalidGrant)
            }
        }
    }

    /// Whom the bearer token of a request to the resource stands for:
    /// `None` unless it is a live access token for this resource whose
    /// account is enabled.
    pub async fn oauth_access(
        &self,
        server: &AuthServer,
        token: &str,
    ) -> crate::Result<Option<Access>> {
        if !well_formed(token, ACCESS_TOKEN_PREFIX) {
            return Ok(None);
        }
        // The lookup's answer is the instant the caller is authorized
        // (docs/mcp.md 4.7): whatever it does with this answer, it does
        // for a token that was live then. The MCP endpoint asks twice for
        // one request and acts on the second answer, when the body is in:
        // that is the instant the request is authorized, and from it the
        // request runs to its end, as one with a live web session does.
        // The time is read once the answer is here, not before: the
        // lookup may wait for a database connection, and a token that
        // expired meanwhile has expired. Recording the use below may wait
        // for a lock, and checking the expiry again after it would only
        // move that instant, not remove it, so it is not checked again.
        let found = self.store.oauth().oauth_token(&token_hash(token)).await?;
        let now = server.now();
        let found = found
            .filter(|token| token.kind == OAUTH_TOKEN_ACCESS)
            .filter(|token| token.expires_at > now)
            .filter(|token| token.grant.resource == server.resource);
        let Some(token) = found else {
            return Ok(None);
        };
        let last = token.grant.last_used_at;
        if last.is_none_or(|last| now.saturating_sub(last) >= TOUCH_SECS) {
            self.store
                .oauth()
                .touch_oauth_grant(&token.grant.id, now)
                .await?;
        }
        Ok(Some(Access {
            account: token.account,
            client_id: token.grant.client_id,
            client_name: token.grant.client_name,
            grant_id: token.grant.id,
            scopes: scope_list(&token.scope),
        }))
    }

    /// RFC 7009: ends the grant of a token of either kind, if the token is
    /// this client's. Says nothing about whether it was. Any token the
    /// grant ever had does, expired or rotated, for as long as the grant
    /// exists; only an access token that a refresh replaced is unknown.
    /// What the cleanup has done by then makes no difference: it deletes
    /// nothing of a grant that stays.
    pub async fn oauth_revoke(&self, client: &OauthClient, token: &str) -> crate::Result<()> {
        if !well_formed(token, ACCESS_TOKEN_PREFIX) && !well_formed(token, REFRESH_TOKEN_PREFIX) {
            return Ok(());
        }
        let found = self.store.oauth().oauth_token(&token_hash(token)).await?;
        let Some(found) = found.filter(|found| found.grant.client_id == client.id) else {
            return Ok(());
        };
        let deleted = self
            .store
            .oauth()
            .delete_oauth_grant(&found.grant.id, None)
            .await?;
        if let Some(grant) = deleted {
            log_grant(&grant, "grant revoked by its client");
        }
        Ok(())
    }

    /// The account's connected apps, newest first.
    pub async fn oauth_grants(&self, account: &Account) -> crate::Result<Vec<OauthGrant>> {
        Ok(self.store.oauth().oauth_grants(account.id).await?)
    }

    /// Ends one of the account's own grants, with its tokens. A grant that
    /// is gone, or someone else's, changes nothing.
    pub async fn oauth_delete_grant(&self, account: &Account, grant: &str) -> crate::Result<()> {
        let deleted = self
            .store
            .oauth()
            .delete_oauth_grant(grant, Some(account.id))
            .await?;
        if let Some(grant) = deleted {
            log_grant(&grant, "grant revoked by its user");
        }
        Ok(())
    }

    /// Deletes the grants that have ended (an unredeemed code that
    /// expired, or tokens that all have), each with its codes and tokens,
    /// and abandoned clients, and returns how many grants and clients
    /// went. Any node may run it.
    pub async fn oauth_purge(&self, server: &AuthServer) -> crate::Result<u64> {
        let now = server.now();
        Ok(self
            .store
            .oauth()
            .purge_oauth(
                now,
                now.saturating_sub(UNUSED_CLIENT_TTL),
                now.saturating_sub(IDLE_CLIENT_TTL),
            )
            .await?)
    }
}

#[cfg(test)]
#[path = "oauth_tests.rs"]
mod tests;
