//! Mail client autoconfiguration (docs/autoconfig.md): Microsoft
//! Autodiscover v1 (POX XML) and v2 (JSON), Mozilla autoconfig, and the
//! Apple configuration profile.
//!
//! The paths are matched without regard to case, so they are found by a
//! middleware in front of the router rather than by routes. Nothing here
//! needs a session; requests are limited per client network like WKD. The
//! only request values ever echoed are an email address that passed
//! [`valid_address`] and, in the Apple profile, the name to send mail as,
//! cleaned by [`profile_name`]; both are escaped anyway.

use crate::{App, Peer, wkd};
use axum::body::{Body, to_bytes};
use axum::extract::{Query, Request, State};
use axum::http::{HeaderValue, Method, StatusCode, Uri, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use percent_encoding::{NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use rp_dav::xml;
use rp_mail::RateLimiter;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::time::{SystemTime, UNIX_EPOCH};

/// Largest POX request body read. Real ones are a few hundred bytes.
pub(crate) const MAX_BODY: usize = 16 * 1024;

const RESPONSE_NS: &str = "http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006";
const OUTLOOK_RESPONSE_NS: &str =
    "http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a";
const MOBILESYNC_RESPONSE_NS: &str =
    "http://schemas.microsoft.com/exchange/autodiscover/mobilesync/responseschema/2006";
/// Schema URIs compared without their scheme: Microsoft's Learn pages
/// spell them `https://`, the specifications and clients `http://`.
const OUTLOOK_REQUEST: &str =
    "schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006";
const MOBILESYNC_REQUEST: &str =
    "schemas.microsoft.com/exchange/autodiscover/mobilesync/requestschema/2006";
const OUTLOOK_RESPONSE: &str =
    "schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a";
const MOBILESYNC_RESPONSE: &str =
    "schemas.microsoft.com/exchange/autodiscover/mobilesync/responseschema/2006";

/// The Apple profile without a session, for a phone that scanned the
/// webmail's QR code (docs/autoconfig.md 5).
const APPLE_PATH: &str = "/mail/apple.mobileconfig";
/// Longest name taken into the profile and its link, in characters: the
/// link has to fit a QR code that a phone reads easily.
const MAX_PROFILE_NAME: usize = 64;

const V2_PREFIX: &str = "/autodiscover/autodiscover.json/v1.0/";

/// How a client reaches a port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Security {
    /// TLS from the first byte (993, 465).
    Tls,
    /// Plain, then a mandatory STARTTLS (143, 587).
    StartTls,
}

/// One announced port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Endpoint {
    pub port: u16,
    pub security: Security,
}

/// What the autoconfiguration endpoints announce (docs/autoconfig.md 1).
/// The hostname is [`crate::Config::hostname`]; CalDAV and CardDAV are
/// announced when calendars and contacts are on.
#[derive(Clone, Debug)]
pub struct Autoconfig {
    /// IMAP, in order of preference.
    pub imap: Vec<Endpoint>,
    /// SMTP submission, in order of preference.
    pub smtp: Vec<Endpoint>,
    /// The public HTTPS port, for DAV and Autodiscover URLs.
    pub https_port: u16,
    /// The host in Autodiscover v2's `Url`. `None`: `autodiscover.<domain>`
    /// when the certificate names it, else the hostname.
    pub autodiscover_host: Option<String>,
}

impl Autoconfig {
    pub fn new() -> Self {
        Self {
            imap: Vec::new(),
            smtp: Vec::new(),
            https_port: 443,
            autodiscover_host: None,
        }
    }
}

impl Default for Autoconfig {
    fn default() -> Self {
        Self::new()
    }
}

/// [`Autoconfig`] with everything else an answer needs.
pub(crate) struct Settings {
    pub hostname: String,
    pub imap: Vec<Endpoint>,
    pub smtp: Vec<Endpoint>,
    pub https_port: u16,
    pub autodiscover_host: Option<String>,
    /// The served certificate, whose names are read at each request.
    pub certificates: Option<std::sync::Arc<rp_net::CertStore>>,
    pub calendars: bool,
    pub contacts: bool,
}

impl Settings {
    fn https_authority(&self, host: &str) -> String {
        if self.https_port == 443 {
            host.to_owned()
        } else {
            format!("{host}:{}", self.https_port)
        }
    }

    fn dav_url(&self) -> String {
        format!("https://{}/dav/", self.https_authority(&self.hostname))
    }

    /// Whether the Apple profile is signed now (docs/autoconfig.md 5).
    pub fn signs_profiles(&self) -> bool {
        self.certificates
            .as_ref()
            .is_some_and(|certificates| certificates.can_sign_cms())
    }

    /// The profile signed with the served certificate, or as it is when
    /// that certificate cannot sign it.
    fn signed_profile(&self, profile: String) -> Vec<u8> {
        let signed = self
            .certificates
            .as_ref()
            .map_or(Ok(None), |store| store.sign_cms(profile.as_bytes()));
        signed_or_plain(signed, profile)
    }

    /// What `Me` says of the profile: its link, and whether it is signed.
    pub fn announced_profile(&self, login: &str, name: &str) -> Option<(String, bool)> {
        Some((self.apple_url(login, name)?, self.signs_profiles()))
    }

    /// The address of the Apple profile for a login, which works without a
    /// session. `None` when the login is not an email address.
    pub fn apple_url(&self, login: &str, name: &str) -> Option<String> {
        let address = valid_address(login)?;
        let mut url = format!(
            "https://{}{APPLE_PATH}?emailaddress={}",
            self.https_authority(&self.hostname),
            utf8_percent_encode(&address, NON_ALPHANUMERIC)
        );
        let name = profile_name(name);
        if !name.is_empty() {
            url.push_str("&name=");
            url.extend(utf8_percent_encode(&name, NON_ALPHANUMERIC));
        }
        Some(url)
    }

    /// Autodiscover v2's `Url` for a domain (docs/autoconfig.md 3).
    pub fn v1_url(&self, domain: &str) -> String {
        let names = self
            .certificates
            .as_ref()
            .map(|certificates| certificates.names())
            .unwrap_or_default();
        self.v1_url_with(domain, &names)
    }

    /// [`Settings::v1_url`] with the certificate's names, lowercase.
    fn v1_url_with(&self, domain: &str, tls_names: &[String]) -> String {
        let host = match &self.autodiscover_host {
            Some(host) => host.clone(),
            None => {
                let wanted = format!("autodiscover.{domain}");
                if tls_names.iter().any(|name| name_covers(name, &wanted)) {
                    wanted
                } else {
                    self.hostname.clone()
                }
            }
        };
        format!(
            "https://{}/autodiscover/autodiscover.xml",
            self.https_authority(&host)
        )
    }
}

/// An unsigned profile installs too, so a signature that fails does not
/// stop the download.
fn signed_or_plain(signed: Result<Option<Vec<u8>>, rp_net::CertError>, profile: String) -> Vec<u8> {
    signed
        .unwrap_or_else(|error| {
            tracing::warn!(%error, "signing an Apple profile failed; it is sent unsigned");
            None
        })
        .unwrap_or_else(|| profile.into_bytes())
}

/// Whether a certificate name (exact or `*.` wildcard of one label)
/// covers `host`.
fn name_covers(name: &str, host: &str) -> bool {
    let name = name.trim_end_matches('.').to_ascii_lowercase();
    if name == host {
        return true;
    }
    name.strip_prefix("*.").is_some_and(|base| {
        host.split_once('.')
            .is_some_and(|(label, rest)| !label.is_empty() && rest == base)
    })
}

// --- addresses -------------------------------------------------------------

/// A hostname of letters, digits and hyphens, lowercase, without the
/// trailing dot. Internationalized names arrive as A-labels.
pub(crate) fn valid_domain(raw: &str) -> Option<String> {
    let domain = raw.trim_end_matches('.').to_ascii_lowercase();
    if domain.is_empty() || domain.len() > 253 || !domain.contains('.') {
        return None;
    }
    let label_ok = |label: &str| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    domain.split('.').all(label_ok).then_some(domain)
}

/// `local@domain` with an RFC 5322 dot-atom local part, lowercase. The
/// only form of request input any answer repeats.
pub(crate) fn valid_address(raw: &str) -> Option<String> {
    let raw = raw.trim();
    if raw.len() > 254 {
        return None;
    }
    let (local, domain) = raw.rsplit_once('@')?;
    let atext = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~.".contains(&b);
    if local.is_empty()
        || local.len() > 64
        || !local.bytes().all(atext)
        || local.starts_with('.')
        || local.ends_with('.')
        || local.contains("..")
    {
        return None;
    }
    let domain = valid_domain(domain)?;
    Some(format!("{}@{domain}", local.to_ascii_lowercase()))
}

/// A display name fit for the profile: one line, no characters XML 1.0
/// forbids, at most [`MAX_PROFILE_NAME`] characters.
fn profile_name(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '\u{fffe}' | '\u{ffff}'))
        .take(MAX_PROFILE_NAME)
        .collect();
    cleaned.trim().to_owned()
}

fn domain_part(address: &str) -> &str {
    address.rsplit_once('@').map_or("", |(_, domain)| domain)
}

// --- Autodiscover v1 (POX) -------------------------------------------------

/// The response schema a POX request asks for.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Schema {
    Outlook,
    MobileSync,
    Other,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PoxRequest {
    pub schema: Schema,
    /// `EMailAddress` as sent, trimmed.
    pub email: Option<String>,
    pub legacy_dn: bool,
}

fn schema_key(uri: &str) -> String {
    let compact: String = uri.chars().filter(|c| !c.is_whitespace()).collect();
    let lower = compact.to_ascii_lowercase();
    let stripped = lower
        .strip_prefix("http://")
        .or_else(|| lower.strip_prefix("https://"))
        .unwrap_or(&lower);
    stripped.trim_end_matches('/').to_owned()
}

/// Parses a POX request ([MS-OXDSCLI] 2.2.3, [MS-ASCMD] 4.2.1). `None`:
/// not a request at all (error 600).
pub(crate) fn parse_pox(body: &[u8]) -> Option<PoxRequest> {
    let text = std::str::from_utf8(body).ok()?;
    let root = xml::parse(text).ok()?;
    let request_ns = schema_key(&root.ns);
    let mobilesync_request = match request_ns.as_str() {
        OUTLOOK_REQUEST => false,
        MOBILESYNC_REQUEST => true,
        _ => return None,
    };
    if root.name != "Autodiscover" {
        return None;
    }
    let request = root.children.iter().find(|c| c.name == "Request")?;
    let field = |name: &str| {
        request
            .children
            .iter()
            .find(|c| c.name == name)
            .map(|c| c.text().to_owned())
    };
    let schema = match field("AcceptableResponseSchema").map(|uri| schema_key(&uri)) {
        Some(uri) if uri == OUTLOOK_RESPONSE => Schema::Outlook,
        Some(uri) if uri == MOBILESYNC_RESPONSE => Schema::MobileSync,
        Some(_) => Schema::Other,
        // Required by both specifications; without it, the request's own
        // namespace says which family the client speaks.
        None if mobilesync_request => Schema::MobileSync,
        None => Schema::Outlook,
    };
    Some(PoxRequest {
        schema,
        email: field("EMailAddress").filter(|e| !e.is_empty()),
        legacy_dn: field("LegacyDN").is_some_and(|dn| !dn.is_empty()),
    })
}

/// `Time` of an error: the UTC time of day as `xs:time`, 100 ns digits as
/// Exchange writes them.
pub(crate) fn error_time(now: SystemTime) -> String {
    let since = now.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = since.as_secs() % 86_400;
    format!(
        "{:02}:{:02}:{:02}.{:07}",
        secs / 3600,
        secs / 60 % 60,
        secs % 60,
        since.subsec_nanos() / 100
    )
}

/// `Id` of an error: "a hash value of the name of the mail server".
pub(crate) fn error_id(hostname: &str) -> u32 {
    let digest = Sha256::digest(hostname.as_bytes());
    u32::from_be_bytes([digest[0], digest[1], digest[2], digest[3]])
}

/// An error in the generic schema ([MS-OXDSCLI] 4.5 and 6.3), or in the
/// mobilesync response namespace ([MS-ASCMD] 4.2.5).
pub(crate) fn render_error(code: u16, message: &str, time: &str, id: u32, mobile: bool) -> String {
    let response = if mobile {
        format!("<Response xmlns=\"{MOBILESYNC_RESPONSE_NS}\">")
    } else {
        "<Response>".to_owned()
    };
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <Autodiscover xmlns=\"{RESPONSE_NS}\">\n  \
         {response}\n    \
         <Error Time=\"{time}\" Id=\"{id}\">\n      \
         <ErrorCode>{code}</ErrorCode>\n      \
         <Message>{}</Message>\n      \
         <DebugData />\n    \
         </Error>\n  \
         </Response>\n\
         </Autodiscover>\n",
        xml::escape(message)
    )
}

fn protocol_block(out: &mut String, kind: &str, host: &str, endpoint: Endpoint, login: &str) {
    let encryption = match endpoint.security {
        Security::Tls => "SSL",
        Security::StartTls => "TLS",
    };
    out.push_str(&format!(
        "      <Protocol>\n        \
         <Type>{kind}</Type>\n        \
         <Server>{}</Server>\n        \
         <Port>{}</Port>\n        \
         <DomainRequired>off</DomainRequired>\n        \
         <LoginName>{}</LoginName>\n        \
         <SPA>off</SPA>\n        \
         <SSL>on</SSL>\n        \
         <Encryption>{encryption}</Encryption>\n        \
         <AuthRequired>on</AuthRequired>\n      \
         </Protocol>\n",
        xml::escape(host),
        endpoint.port,
        xml::escape(login),
    ));
}

/// The settings answer ([MS-OXDSCLI] 2.2.4): the preferred IMAP and SMTP
/// endpoint each, the full address as the login.
pub(crate) fn render_settings(settings: &Settings, address: &str) -> String {
    let address_text = xml::escape(address);
    let mut out = format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <Autodiscover xmlns=\"{RESPONSE_NS}\">\n  \
         <Response xmlns=\"{OUTLOOK_RESPONSE_NS}\">\n    \
         <User>\n      \
         <DisplayName>{address_text}</DisplayName>\n      \
         <AutoDiscoverSMTPAddress>{address_text}</AutoDiscoverSMTPAddress>\n    \
         </User>\n    \
         <Account>\n      \
         <AccountType>email</AccountType>\n      \
         <Action>settings</Action>\n      \
         <MicrosoftOnline>False</MicrosoftOnline>\n      \
         <ConsumerMailbox>False</ConsumerMailbox>\n"
    );
    if let Some(imap) = settings.imap.first() {
        protocol_block(&mut out, "IMAP", &settings.hostname, *imap, address);
    }
    if let Some(smtp) = settings.smtp.first() {
        protocol_block(&mut out, "SMTP", &settings.hostname, *smtp, address);
    }
    out.push_str("    </Account>\n  </Response>\n</Autodiscover>\n");
    out
}

// --- Mozilla autoconfig ----------------------------------------------------

fn mozilla_server(out: &mut String, element: &str, kind: &str, host: &str, endpoint: Endpoint) {
    let socket = match endpoint.security {
        Security::Tls => "SSL",
        Security::StartTls => "STARTTLS",
    };
    out.push_str(&format!(
        "    <{element} type=\"{kind}\">\n      \
         <hostname>{}</hostname>\n      \
         <port>{}</port>\n      \
         <socketType>{socket}</socketType>\n      \
         <username>%EMAILADDRESS%</username>\n      \
         <authentication>password-cleartext</authentication>\n    \
         </{element}>\n",
        xml::escape(host),
        endpoint.port
    ));
}

fn mozilla_dav(out: &mut String, element: &str, kind: &str, url: &str) {
    out.push_str(&format!(
        "  <{element} type=\"{kind}\">\n    \
         <username>%EMAILADDRESS%</username>\n    \
         <authentication>http-basic</authentication>\n    \
         <serverURL>{}</serverURL>\n  \
         </{element}>\n",
        xml::escape(url)
    ));
}

/// The configuration file, format 1.1 (Mozilla wiki,
/// Thunderbird:Autoconfiguration:ConfigFileFormat).
pub(crate) fn render_mozilla(settings: &Settings, domain: &str) -> String {
    let text = xml::escape(domain);
    let mut out = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <clientConfig version=\"1.1\">\n  \
         <emailProvider id=\"{}\">\n    \
         <domain>{text}</domain>\n    \
         <displayName>{text}</displayName>\n    \
         <displayShortName>{text}</displayShortName>\n",
        xml::escape_attr(domain)
    );
    for endpoint in &settings.imap {
        mozilla_server(
            &mut out,
            "incomingServer",
            "imap",
            &settings.hostname,
            *endpoint,
        );
    }
    for endpoint in &settings.smtp {
        mozilla_server(
            &mut out,
            "outgoingServer",
            "smtp",
            &settings.hostname,
            *endpoint,
        );
    }
    out.push_str("  </emailProvider>\n");
    if settings.contacts {
        mozilla_dav(&mut out, "addressBook", "carddav", &settings.dav_url());
    }
    if settings.calendars {
        mozilla_dav(&mut out, "calendar", "caldav", &settings.dav_url());
    }
    out.push_str("</clientConfig>\n");
    out
}

// --- Apple configuration profile ------------------------------------------

/// A UUID derived from the server, the account and the payload, so a
/// profile downloaded again replaces the installed one instead of adding a
/// second account. Version 8 (RFC 9562, custom) with the RFC variant bits.
fn profile_uuid(hostname: &str, account: &str, payload: &str) -> String {
    let mut hasher = Sha256::new();
    for part in [hostname, account, payload] {
        hasher.update(part.as_bytes());
        hasher.update([0]);
    }
    let mut bytes: [u8; 16] = hasher.finalize()[..16].try_into().unwrap_or([0; 16]);
    bytes[6] = (bytes[6] & 0x0f) | 0x80;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|b| format!("{b:02X}")).collect();
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

/// The reverse-DNS prefix of payload identifiers, from the hostname.
fn reverse_host(hostname: &str) -> String {
    hostname.rsplit('.').collect::<Vec<_>>().join(".")
}

/// One plist `<dict>` of string, integer and boolean values.
enum Plist<'a> {
    Str(&'a str),
    Int(u16),
    Bool(bool),
}

fn plist_dict(out: &mut String, indent: &str, entries: &[(&str, Plist<'_>)]) {
    out.push_str(&format!("{indent}<dict>\n"));
    for (key, value) in entries {
        out.push_str(&format!("{indent}  <key>{key}</key>\n{indent}  "));
        match value {
            Plist::Str(text) => out.push_str(&format!("<string>{}</string>\n", xml::escape(text))),
            Plist::Int(n) => out.push_str(&format!("<integer>{n}</integer>\n")),
            Plist::Bool(true) => out.push_str("<true/>\n"),
            Plist::Bool(false) => out.push_str("<false/>\n"),
        }
    }
    out.push_str(&format!("{indent}</dict>\n"));
}

/// A configuration profile, not signed yet (Apple's Device Management
/// reference: TopLevel, Mail, CalDAV, CardDAV) with the account's IMAP,
/// SMTP, CalDAV and CardDAV settings. It holds no password: the device asks
/// for it while installing.
pub(crate) fn render_mobileconfig(settings: &Settings, address: &str, name: &str) -> String {
    let host = settings.hostname.as_str();
    let account_key = address.to_ascii_lowercase();
    let top_uuid = profile_uuid(host, &account_key, "profile");
    // One identifier per account: a device replaces the installed profile
    // that has the same one, which must not be another mailbox's.
    let prefix = format!(
        "{}.autoconfig.{}",
        reverse_host(host),
        top_uuid.to_ascii_lowercase()
    );
    let dav_path = settings.dav_url();
    let mut payloads = String::new();
    let mut mail_entries = None;
    if let (Some(imap), Some(smtp)) = (settings.imap.first(), settings.smtp.first()) {
        mail_entries = Some((*imap, *smtp));
    }
    let uuid = |kind: &str| profile_uuid(host, &account_key, kind);
    if let Some((imap, smtp)) = mail_entries {
        let id = format!("{prefix}.mail");
        let uuid = uuid("mail");
        plist_dict(
            &mut payloads,
            "    ",
            &[
                ("PayloadType", Plist::Str("com.apple.mail.managed")),
                ("PayloadIdentifier", Plist::Str(&id)),
                ("PayloadUUID", Plist::Str(&uuid)),
                ("PayloadVersion", Plist::Int(1)),
                ("PayloadDisplayName", Plist::Str("Mail")),
                ("EmailAccountType", Plist::Str("EmailTypeIMAP")),
                ("EmailAccountDescription", Plist::Str(address)),
                ("EmailAccountName", Plist::Str(name)),
                ("EmailAddress", Plist::Str(address)),
                ("IncomingMailServerHostName", Plist::Str(host)),
                ("IncomingMailServerPortNumber", Plist::Int(imap.port)),
                ("IncomingMailServerUseSSL", Plist::Bool(true)),
                ("IncomingMailServerUsername", Plist::Str(address)),
                (
                    "IncomingMailServerAuthentication",
                    Plist::Str("EmailAuthPassword"),
                ),
                ("OutgoingMailServerHostName", Plist::Str(host)),
                ("OutgoingMailServerPortNumber", Plist::Int(smtp.port)),
                ("OutgoingMailServerUseSSL", Plist::Bool(true)),
                ("OutgoingMailServerUsername", Plist::Str(address)),
                (
                    "OutgoingMailServerAuthentication",
                    Plist::Str("EmailAuthPassword"),
                ),
                ("OutgoingPasswordSameAsIncomingPassword", Plist::Bool(true)),
            ],
        );
    }
    for (enabled, kind, payload_type, label) in [
        (
            settings.calendars,
            "CalDAV",
            "com.apple.caldav.account",
            "Calendars",
        ),
        (
            settings.contacts,
            "CardDAV",
            "com.apple.carddav.account",
            "Contacts",
        ),
    ] {
        if !enabled {
            continue;
        }
        let id = format!("{prefix}.{}", kind.to_ascii_lowercase());
        let uuid = uuid(kind);
        let description = format!("{label} ({address})");
        let keys = [
            format!("{kind}AccountDescription"),
            format!("{kind}HostName"),
            format!("{kind}Port"),
            format!("{kind}UseSSL"),
            format!("{kind}Username"),
            format!("{kind}PrincipalURL"),
        ];
        plist_dict(
            &mut payloads,
            "    ",
            &[
                ("PayloadType", Plist::Str(payload_type)),
                ("PayloadIdentifier", Plist::Str(&id)),
                ("PayloadUUID", Plist::Str(&uuid)),
                ("PayloadVersion", Plist::Int(1)),
                ("PayloadDisplayName", Plist::Str(label)),
                (&keys[0], Plist::Str(&description)),
                (&keys[1], Plist::Str(host)),
                (&keys[2], Plist::Int(settings.https_port)),
                (&keys[3], Plist::Bool(true)),
                (&keys[4], Plist::Str(address)),
                (&keys[5], Plist::Str(&dav_path)),
            ],
        );
    }
    let domain = domain_part(address);
    let display = format!("{domain} mail, calendars and contacts");
    let description = format!(
        "Settings for {address} on {host}. Your password is asked for during installation."
    );
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \
         \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
         <plist version=\"1.0\">\n<dict>\n  <key>PayloadContent</key>\n  <array>\n",
    );
    out.push_str(&payloads);
    out.push_str("  </array>\n");
    let mut top = String::new();
    plist_dict(
        &mut top,
        "",
        &[
            ("PayloadDisplayName", Plist::Str(&display)),
            ("PayloadDescription", Plist::Str(&description)),
            ("PayloadOrganization", Plist::Str(domain)),
            ("PayloadIdentifier", Plist::Str(&prefix)),
            ("PayloadType", Plist::Str("Configuration")),
            ("PayloadUUID", Plist::Str(&top_uuid)),
            ("PayloadVersion", Plist::Int(1)),
        ],
    );
    // The top-level keys continue the dict opened above.
    let inner = top
        .strip_prefix("<dict>\n")
        .and_then(|rest| rest.strip_suffix("</dict>\n"))
        .unwrap_or_default();
    out.push_str(inner);
    out.push_str("</dict>\n</plist>\n");
    out
}

/// `GET /api/autoconfig/apple.mobileconfig`: the signed-in user's profile.
pub(crate) async fn apple_profile(app: &App, account: &rp_mail::Account, head: bool) -> Response {
    let Some(settings) = app.inner.autoconfig.as_ref() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(address) = valid_address(&account.login) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    profile_answer(settings, &address, &account.display_name, head)
}

/// `GET /mail/apple.mobileconfig?emailaddress=<address>&name=<name>`: the
/// same profile without a session. Like the other answers here it depends
/// only on the request and the hosted domains, so it neither tells whether
/// the account exists nor holds anything the server knows about it.
async fn apple_public(app: &App, settings: &Settings, request: Request) -> Response {
    let head = request.method() == Method::HEAD;
    if request.method() != Method::GET && !head {
        return method_not_allowed("GET, HEAD");
    }
    let uri = request.uri();
    let Some(address) = query_param(uri, "emailaddress")
        .as_deref()
        .and_then(valid_address)
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match hosted(app, domain_part(&address)).await {
        Ok(true) => {}
        Ok(false) => return StatusCode::NOT_FOUND.into_response(),
        Err(()) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
    let name = query_param(uri, "name").unwrap_or_default();
    profile_answer(settings, &address, &name, head)
}

fn profile_answer(settings: &Settings, address: &str, name: &str, head: bool) -> Response {
    // HEAD signs nothing and has no Content-Length: an ECDSA signature's
    // size varies from one answer to the next. As a stream the empty body
    // has no known size, or axum would announce 0.
    let body = if head {
        Body::from_stream(Body::empty().into_data_stream())
    } else {
        Body::from(settings.signed_profile(render_mobileconfig(
            settings,
            address,
            &profile_name(name),
        )))
    };
    let file = format!("{}.mobileconfig", domain_part(address));
    let disposition = crate::routes::disposition(&file);
    let mut response = (StatusCode::OK, body).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/x-apple-aspen-config"),
    );
    if let Ok(value) = HeaderValue::from_str(&disposition) {
        headers.insert(header::CONTENT_DISPOSITION, value);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

// --- routing ---------------------------------------------------------------

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Route {
    Pox,
    /// Autodiscover v2; the address when it came in the path.
    Json(Option<String>),
    Mozilla,
    Apple,
}

/// Which endpoint a path names, if any, without regard to case.
pub(crate) fn classify(path: &str) -> Option<Route> {
    if path.len() > 1024 {
        return None;
    }
    let lower = path.to_ascii_lowercase();
    match lower.as_str() {
        "/autodiscover/autodiscover.xml" => Some(Route::Pox),
        "/autodiscover/autodiscover.json"
        | "/autodiscover/autodiscover.json/"
        | "/autodiscover/autodiscover.json/v1.0"
        | "/autodiscover/autodiscover.json/v1.0/" => Some(Route::Json(None)),
        "/mail/config-v1.1.xml"
        | "/.well-known/autoconfig/mail/config-v1.1.xml"
        | "/.well-known/client-autoconfig.xml" => Some(Route::Mozilla),
        APPLE_PATH => Some(Route::Apple),
        _ => {
            // ASCII lowercasing keeps byte offsets, so the original case
            // of the address is sliced from `path`.
            lower.strip_prefix(V2_PREFIX)?;
            let rest = &path[V2_PREFIX.len()..];
            if rest.contains('/') {
                return None;
            }
            let email = percent_decode_str(rest)
                .decode_utf8()
                .map(|e| e.into_owned())
                .unwrap_or_default();
            Some(Route::Json(Some(email)))
        }
    }
}

/// The first query parameter with this name, compared without case.
fn query_param(uri: &Uri, name: &str) -> Option<String> {
    let Query(pairs) = Query::<Vec<(String, String)>>::try_from_uri(uri).ok()?;
    pairs
        .into_iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value)
}

/// Answers the autoconfiguration paths; everything else goes on to the
/// router.
pub(crate) async fn dispatch(State(app): State<App>, request: Request, next: Next) -> Response {
    let (Some(settings), Some(route)) = (
        app.inner.autoconfig.as_ref(),
        classify(request.uri().path()),
    ) else {
        return next.run(request).await;
    };
    if let Some(Peer(peer)) = request.extensions().get::<Peer>().copied() {
        let key = rp_net::access::network_of(peer.ip()).to_string();
        if !app.inner.autoconfig_limiter.try_acquire(&key, 1) {
            return (StatusCode::TOO_MANY_REQUESTS, [(header::RETRY_AFTER, "60")]).into_response();
        }
    }
    match route {
        Route::Pox => pox(&app, settings, request).await,
        Route::Json(email) => json_v2(&app, settings, request, email).await,
        Route::Mozilla => mozilla(&app, settings, request).await,
        Route::Apple => apple_public(&app, settings, request).await,
    }
}

fn method_not_allowed(allow: &'static str) -> Response {
    (
        StatusCode::METHOD_NOT_ALLOWED,
        [(header::ALLOW, HeaderValue::from_static(allow))],
    )
        .into_response()
}

fn xml_answer(status: StatusCode, body: String, personal: bool, head: bool) -> Response {
    let length = body.len();
    let body = if head { String::new() } else { body };
    let mut response = (status, body).into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/xml; charset=utf-8"),
    );
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(length));
    if personal {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    response
}

/// Whether the server hosts the domain. `Err`: the store failed.
async fn hosted(app: &App, domain: &str) -> Result<bool, ()> {
    match app.mail.org_of_domain(domain).await {
        Ok(org) => Ok(org.is_some()),
        Err(error) => {
            tracing::warn!(%error, "autoconfig domain lookup failed");
            Err(())
        }
    }
}

/// The body, or `None` when it is larger than [`MAX_BODY`].
async fn read_body(body: Body, declared: Option<u64>) -> Option<Vec<u8>> {
    if declared.is_some_and(|n| n > MAX_BODY as u64) {
        return None;
    }
    to_bytes(body, MAX_BODY)
        .await
        .ok()
        .map(|bytes| bytes.to_vec())
}

async fn pox(app: &App, settings: &Settings, request: Request) -> Response {
    let method = request.method().clone();
    if method != Method::POST && method != Method::GET {
        return method_not_allowed("POST, GET");
    }
    let time = error_time(SystemTime::now());
    let id = error_id(&settings.hostname);
    let error = |code, message: &str, mobile| {
        xml_answer(
            StatusCode::OK,
            render_error(code, message, &time, id, mobile),
            true,
            false,
        )
    };
    if method == Method::GET {
        return error(600, "Invalid Request", false);
    }
    let declared = request
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    let Some(body) = read_body(request.into_body(), declared).await else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let Some(ask) = parse_pox(&body) else {
        return error(600, "Invalid Request", false);
    };
    match ask.schema {
        Schema::MobileSync => {
            return error(601, "The requested response schema is not supported", true);
        }
        Schema::Other => {
            return error(601, "The requested response schema is not supported", false);
        }
        Schema::Outlook => {}
    }
    let address = match ask.email.as_deref().map(valid_address) {
        Some(Some(address)) => address,
        Some(None) => return error(600, "Invalid Request", false),
        None if ask.legacy_dn => return error(500, "The email address cannot be found.", false),
        None => return error(600, "Invalid Request", false),
    };
    match hosted(app, domain_part(&address)).await {
        Ok(true) => xml_answer(
            StatusCode::OK,
            render_settings(settings, &address),
            true,
            false,
        ),
        Ok(false) => error(500, "The email address cannot be found.", false),
        Err(()) => error(
            603,
            "The Autodiscover server threw an internal error.",
            false,
        ),
    }
}

fn json_error(status: StatusCode, code: &str, message: &str) -> Response {
    let mut response = (
        status,
        json!({ "ErrorCode": code, "ErrorMessage": message }).to_string(),
    )
        .into_response();
    json_headers(&mut response);
    response
}

fn json_headers(response: &mut Response) {
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
}

async fn json_v2(
    app: &App,
    settings: &Settings,
    request: Request,
    path_email: Option<String>,
) -> Response {
    if request.method() != Method::GET && request.method() != Method::HEAD {
        return method_not_allowed("GET, HEAD");
    }
    let uri = request.uri();
    let email = path_email.or_else(|| query_param(uri, "Email"));
    let Some(address) = email.as_deref().and_then(valid_address) else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "InvalidUser",
            "The email address is missing or malformed.",
        );
    };
    let Some(protocol) = query_param(uri, "Protocol").filter(|p| !p.trim().is_empty()) else {
        return json_error(
            StatusCode::BAD_REQUEST,
            "InvalidProtocol",
            "The Protocol parameter is missing.",
        );
    };
    let domain = domain_part(&address);
    match hosted(app, domain).await {
        Ok(true) => {}
        Ok(false) => {
            return json_error(
                StatusCode::NOT_FOUND,
                "UserNotFound",
                "The email address cannot be found.",
            );
        }
        Err(()) => {
            return json_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "InternalServerError",
                "InternalServerError",
            );
        }
    }
    if !protocol.trim().eq_ignore_ascii_case("AutodiscoverV1") {
        return json_error(
            StatusCode::NOT_FOUND,
            "ProtocolNotSupported",
            "This server offers only the AutodiscoverV1 protocol.",
        );
    }
    let body = json!({ "Protocol": "AutodiscoverV1", "Url": settings.v1_url(domain) });
    let mut response = (StatusCode::OK, body.to_string()).into_response();
    json_headers(&mut response);
    response
}

async fn mozilla(app: &App, settings: &Settings, request: Request) -> Response {
    let head = request.method() == Method::HEAD;
    if request.method() != Method::GET && !head {
        return method_not_allowed("GET, HEAD");
    }
    let not_found = || StatusCode::NOT_FOUND.into_response();
    let domain = match query_param(request.uri(), "emailaddress").filter(|e| !e.is_empty()) {
        Some(email) => {
            let Some(address) = valid_address(&email) else {
                return StatusCode::BAD_REQUEST.into_response();
            };
            let domain = domain_part(&address).to_owned();
            match hosted(app, &domain).await {
                Ok(true) => domain,
                Ok(false) => return not_found(),
                Err(()) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
            }
        }
        None => {
            let Some(host) = wkd::host_domain(request.headers(), &request) else {
                return not_found();
            };
            let mut found = None;
            for candidate in host_candidates(&host) {
                match hosted(app, &candidate).await {
                    Ok(true) => {
                        found = Some(candidate);
                        break;
                    }
                    Ok(false) => {}
                    Err(()) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
                }
            }
            match found {
                Some(domain) => domain,
                None => return not_found(),
            }
        }
    };
    xml_answer(
        StatusCode::OK,
        render_mozilla(settings, &domain),
        false,
        head,
    )
}

/// The domains a `Host` may stand for: itself, or without the
/// `autoconfig.` or `autodiscover.` label the DNS check asks for.
pub(crate) fn host_candidates(host: &str) -> Vec<String> {
    let mut candidates: Vec<String> = valid_domain(host).into_iter().collect();
    for label in ["autoconfig.", "autodiscover."] {
        if let Some(domain) = host.strip_prefix(label).and_then(valid_domain) {
            candidates.push(domain);
        }
    }
    candidates
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn settings() -> Settings {
        Settings {
            hostname: "mail.rustpost.org".into(),
            imap: vec![
                Endpoint {
                    port: 993,
                    security: Security::Tls,
                },
                Endpoint {
                    port: 143,
                    security: Security::StartTls,
                },
            ],
            smtp: vec![
                Endpoint {
                    port: 465,
                    security: Security::Tls,
                },
                Endpoint {
                    port: 587,
                    security: Security::StartTls,
                },
            ],
            https_port: 443,
            autodiscover_host: None,
            certificates: None,
            calendars: true,
            contacts: true,
        }
    }

    const OUTLOOK_ASK: &str = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
        <Autodiscover xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006\">\
        <Request><EMailAddress>Jorge@RustPost.org</EMailAddress>\
        <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a</AcceptableResponseSchema>\
        </Request></Autodiscover>";

    #[test]
    fn addresses_are_validated_and_lowercased() {
        assert_eq!(
            valid_address(" Jorge@RustPost.ORG. ").as_deref(),
            Some("jorge@rustpost.org")
        );
        assert_eq!(
            valid_address("o'neil+tag@a-b.example").as_deref(),
            Some("o'neil+tag@a-b.example")
        );
        for bad in [
            "",
            "jorge",
            "@rustpost.org",
            "jorge@",
            "jorge@localhost",
            "a b@rustpost.org",
            "a<b>@rustpost.org",
            "a\"b@rustpost.org",
            ".a@rustpost.org",
            "a..b@rustpost.org",
            "a@-x.org",
            "a@x_y.org",
            "a@exa mple.org",
            "jörge@rustpost.org",
            "a@b@rustpost.org",
        ] {
            assert_eq!(valid_address(bad), None, "{bad:?}");
        }
        let long = format!("{}@rustpost.org", "a".repeat(65));
        assert_eq!(valid_address(&long), None);
    }

    #[test]
    fn pox_requests_parse() {
        assert_eq!(
            parse_pox(OUTLOOK_ASK.as_bytes()),
            Some(PoxRequest {
                schema: Schema::Outlook,
                email: Some("Jorge@RustPost.org".into()),
                legacy_dn: false,
            })
        );
        // Learn's https:// spelling, a prefix, and line breaks in the URI
        // as [MS-ASCMD] prints it.
        let https = "<a:Autodiscover xmlns:a=\"https://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006\">\
            <a:Request><a:EMailAddress> ana@example.org </a:EMailAddress>\
            <a:AcceptableResponseSchema>https://schemas.microsoft.com/exchange/autodiscover/outlook/\n  responseschema/2006a</a:AcceptableResponseSchema>\
            </a:Request></a:Autodiscover>";
        let parsed = parse_pox(https.as_bytes()).unwrap();
        assert_eq!(parsed.schema, Schema::Outlook);
        assert_eq!(parsed.email.as_deref(), Some("ana@example.org"));

        let mobile = "<?xml version=\"1.0\"?><Autodiscover xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/mobilesync/requestschema/2006\">\
            <Request><EMailAddress>chris@example.org</EMailAddress>\
            <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/mobilesync/responseschema/2006</AcceptableResponseSchema>\
            </Request></Autodiscover>";
        assert_eq!(
            parse_pox(mobile.as_bytes()).unwrap().schema,
            Schema::MobileSync
        );

        let other = OUTLOOK_ASK.replace(
            "outlook/responseschema/2006a",
            "outlook/responseschema/2099",
        );
        assert_eq!(parse_pox(other.as_bytes()).unwrap().schema, Schema::Other);

        let legacy = "<Autodiscover xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006\">\
            <Request><LegacyDN>/o=x/cn=y</LegacyDN></Request></Autodiscover>";
        let parsed = parse_pox(legacy.as_bytes()).unwrap();
        assert_eq!((parsed.email, parsed.legacy_dn), (None, true));
        assert_eq!(parsed.schema, Schema::Outlook);
    }

    #[test]
    fn hostile_or_foreign_bodies_are_refused() {
        let entity = "<?xml version=\"1.0\"?><!DOCTYPE a [<!ENTITY x \"boom\">]>\
            <Autodiscover xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006\">\
            <Request><EMailAddress>&x;</EMailAddress></Request></Autodiscover>";
        for bad in [
            entity.as_bytes(),
            b"",
            b"not xml",
            b"\xff\xfe<a/>",
            b"<Autodiscover xmlns=\"urn:other\"><Request/></Autodiscover>",
            b"<Other xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006\"/>",
            b"<Autodiscover xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006\"/>",
        ] {
            assert_eq!(parse_pox(bad), None, "{:?}", String::from_utf8_lossy(bad));
        }
        let deep = format!(
            "<Autodiscover xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/outlook/requestschema/2006\">{}{}</Autodiscover>",
            "<a>".repeat(100),
            "</a>".repeat(100)
        );
        assert_eq!(parse_pox(deep.as_bytes()), None);
    }

    #[test]
    fn settings_golden() {
        let expected = "<?xml version=\"1.0\" encoding=\"utf-8\"?>
<Autodiscover xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006\">
  <Response xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a\">
    <User>
      <DisplayName>jorge@rustpost.org</DisplayName>
      <AutoDiscoverSMTPAddress>jorge@rustpost.org</AutoDiscoverSMTPAddress>
    </User>
    <Account>
      <AccountType>email</AccountType>
      <Action>settings</Action>
      <MicrosoftOnline>False</MicrosoftOnline>
      <ConsumerMailbox>False</ConsumerMailbox>
      <Protocol>
        <Type>IMAP</Type>
        <Server>mail.rustpost.org</Server>
        <Port>993</Port>
        <DomainRequired>off</DomainRequired>
        <LoginName>jorge@rustpost.org</LoginName>
        <SPA>off</SPA>
        <SSL>on</SSL>
        <Encryption>SSL</Encryption>
        <AuthRequired>on</AuthRequired>
      </Protocol>
      <Protocol>
        <Type>SMTP</Type>
        <Server>mail.rustpost.org</Server>
        <Port>465</Port>
        <DomainRequired>off</DomainRequired>
        <LoginName>jorge@rustpost.org</LoginName>
        <SPA>off</SPA>
        <SSL>on</SSL>
        <Encryption>SSL</Encryption>
        <AuthRequired>on</AuthRequired>
      </Protocol>
    </Account>
  </Response>
</Autodiscover>
";
        let rendered = render_settings(&settings(), "jorge@rustpost.org");
        assert_eq!(rendered, expected);
        assert!(xml::parse(&rendered).is_ok());
    }

    #[test]
    fn starttls_only_and_escaping() {
        let mut s = settings();
        s.imap.remove(0);
        s.smtp.remove(0);
        let rendered = render_settings(&s, "o'neil&co@rustpost.org");
        assert!(rendered.contains("<Port>143</Port>"));
        assert!(rendered.contains("<Port>587</Port>"));
        assert_eq!(rendered.matches("<Encryption>TLS</Encryption>").count(), 2);
        assert!(rendered.contains("<LoginName>o'neil&amp;co@rustpost.org</LoginName>"));
        let parsed = xml::parse(&rendered).unwrap();
        let user = parsed.children[0]
            .child(OUTLOOK_RESPONSE_NS, "User")
            .unwrap();
        assert_eq!(
            user.child(OUTLOOK_RESPONSE_NS, "DisplayName")
                .unwrap()
                .text(),
            "o'neil&co@rustpost.org"
        );
    }

    #[test]
    fn error_golden() {
        let at = UNIX_EPOCH + Duration::new(20 * 86_400 + 17 * 3600 + 40 * 60 + 40, 615_734_300);
        let time = error_time(at);
        assert_eq!(time, "17:40:40.6157343");
        let expected = "<?xml version=\"1.0\" encoding=\"utf-8\"?>
<Autodiscover xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006\">
  <Response>
    <Error Time=\"17:40:40.6157343\" Id=\"7\">
      <ErrorCode>500</ErrorCode>
      <Message>The email address cannot be found.</Message>
      <DebugData />
    </Error>
  </Response>
</Autodiscover>
";
        assert_eq!(
            render_error(500, "The email address cannot be found.", &time, 7, false),
            expected
        );
        let mobile = render_error(601, "x < y", &time, 7, true);
        assert!(mobile.contains(
            "<Response xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/mobilesync/responseschema/2006\">"
        ));
        assert!(mobile.contains("<Message>x &lt; y</Message>"));
        assert!(xml::parse(&mobile).is_ok());
        assert_eq!(error_id("mail.rustpost.org"), error_id("mail.rustpost.org"));
        assert_ne!(error_id("mail.rustpost.org"), error_id("mail.example.org"));
    }

    #[test]
    fn mozilla_golden() {
        let expected = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<clientConfig version=\"1.1\">
  <emailProvider id=\"rustpost.org\">
    <domain>rustpost.org</domain>
    <displayName>rustpost.org</displayName>
    <displayShortName>rustpost.org</displayShortName>
    <incomingServer type=\"imap\">
      <hostname>mail.rustpost.org</hostname>
      <port>993</port>
      <socketType>SSL</socketType>
      <username>%EMAILADDRESS%</username>
      <authentication>password-cleartext</authentication>
    </incomingServer>
    <incomingServer type=\"imap\">
      <hostname>mail.rustpost.org</hostname>
      <port>143</port>
      <socketType>STARTTLS</socketType>
      <username>%EMAILADDRESS%</username>
      <authentication>password-cleartext</authentication>
    </incomingServer>
    <outgoingServer type=\"smtp\">
      <hostname>mail.rustpost.org</hostname>
      <port>465</port>
      <socketType>SSL</socketType>
      <username>%EMAILADDRESS%</username>
      <authentication>password-cleartext</authentication>
    </outgoingServer>
    <outgoingServer type=\"smtp\">
      <hostname>mail.rustpost.org</hostname>
      <port>587</port>
      <socketType>STARTTLS</socketType>
      <username>%EMAILADDRESS%</username>
      <authentication>password-cleartext</authentication>
    </outgoingServer>
  </emailProvider>
  <addressBook type=\"carddav\">
    <username>%EMAILADDRESS%</username>
    <authentication>http-basic</authentication>
    <serverURL>https://mail.rustpost.org/dav/</serverURL>
  </addressBook>
  <calendar type=\"caldav\">
    <username>%EMAILADDRESS%</username>
    <authentication>http-basic</authentication>
    <serverURL>https://mail.rustpost.org/dav/</serverURL>
  </calendar>
</clientConfig>
";
        let rendered = render_mozilla(&settings(), "rustpost.org");
        assert_eq!(rendered, expected);
        assert!(xml::parse(&rendered).is_ok());

        let mut s = settings();
        s.calendars = false;
        s.contacts = false;
        s.https_port = 8443;
        let rendered = render_mozilla(&s, "rustpost.org");
        assert!(!rendered.contains("addressBook") && !rendered.contains("<calendar"));
        s.contacts = true;
        assert!(render_mozilla(&s, "rustpost.org").contains("https://mail.rustpost.org:8443/dav/"));
    }

    #[test]
    fn v2_url_host() {
        let mut s = settings();
        let mut names = vec!["mail.rustpost.org".to_owned()];
        assert_eq!(
            s.v1_url_with("rustpost.org", &names),
            "https://mail.rustpost.org/autodiscover/autodiscover.xml"
        );
        names.push("autodiscover.rustpost.org".into());
        assert_eq!(
            s.v1_url_with("rustpost.org", &names),
            "https://autodiscover.rustpost.org/autodiscover/autodiscover.xml"
        );
        assert_eq!(
            s.v1_url_with("other.org", &names),
            "https://mail.rustpost.org/autodiscover/autodiscover.xml"
        );
        let names = vec!["*.other.org".to_owned()];
        assert_eq!(
            s.v1_url_with("other.org", &names),
            "https://autodiscover.other.org/autodiscover/autodiscover.xml"
        );
        assert!(!name_covers("*.org", "autodiscover.other.org"));
        s.autodiscover_host = Some("ad.example.net".into());
        s.https_port = 8443;
        assert_eq!(
            s.v1_url_with("other.org", &names),
            "https://ad.example.net:8443/autodiscover/autodiscover.xml"
        );
    }

    /// The names come from the served certificate at each request, so a
    /// new certificate changes the answer without a restart.
    #[test]
    fn v2_url_follows_the_served_certificate() {
        use rustls_pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        let key = rcgen::KeyPair::generate().unwrap();
        let issue = |names: Vec<String>| {
            let cert = rcgen::CertificateParams::new(names)
                .unwrap()
                .self_signed(&key)
                .unwrap();
            vec![cert.der().clone()]
        };
        let pkcs8 = || PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
        let store = std::sync::Arc::new(
            rp_net::CertStore::new(1, issue(vec!["mail.rustpost.org".into()]), pkcs8()).unwrap(),
        );
        let mut s = settings();
        s.certificates = Some(store.clone());
        assert_eq!(
            s.v1_url("rustpost.org"),
            "https://mail.rustpost.org/autodiscover/autodiscover.xml"
        );
        let names = vec![
            "mail.rustpost.org".into(),
            "autodiscover.rustpost.org".into(),
        ];
        store.install(2, issue(names), pkcs8()).unwrap();
        assert_eq!(
            s.v1_url("rustpost.org"),
            "https://autodiscover.rustpost.org/autodiscover/autodiscover.xml"
        );
    }

    #[test]
    fn paths_are_classified_without_case() {
        for path in [
            "/autodiscover/autodiscover.xml",
            "/Autodiscover/Autodiscover.xml",
            "/AUTODISCOVER/AUTODISCOVER.XML",
        ] {
            assert_eq!(classify(path), Some(Route::Pox), "{path}");
        }
        assert_eq!(
            classify("/autodiscover/autodiscover.json"),
            Some(Route::Json(None))
        );
        assert_eq!(
            classify("/AutoDiscover/AutoDiscover.json/v1.0/Jorge%40RustPost.org"),
            Some(Route::Json(Some("Jorge@RustPost.org".into())))
        );
        assert_eq!(
            classify("/autodiscover/autodiscover.json/v1.0/jorge@rustpost.org"),
            Some(Route::Json(Some("jorge@rustpost.org".into())))
        );
        assert_eq!(
            classify("/autodiscover/autodiscover.json/v1.0/%FF"),
            Some(Route::Json(Some(String::new())))
        );
        for path in [
            "/mail/config-v1.1.xml",
            "/Mail/Config-v1.1.xml",
            "/.well-known/autoconfig/mail/config-v1.1.xml",
            "/.well-known/client-autoconfig.xml",
        ] {
            assert_eq!(classify(path), Some(Route::Mozilla), "{path}");
        }
        for path in [
            "/",
            "/autodiscover/autodiscover.svc",
            "/autodiscover/autodiscover.json/v1.0/a/b",
            "/autodiscover/autodiscover.xml/x",
            "/mail/config-v1.0.xml",
            "/.well-known/caldav",
        ] {
            assert_eq!(classify(path), None, "{path}");
        }
    }

    #[test]
    fn a_failed_signature_leaves_the_profile_plain() {
        let plain = || "profile".to_owned();
        assert_eq!(signed_or_plain(Ok(Some(vec![1])), plain()), [1]);
        assert_eq!(signed_or_plain(Ok(None), plain()), b"profile");
        let failed = Err(rp_net::CertError("no".into()));
        assert_eq!(signed_or_plain(failed, plain()), b"profile");
    }

    #[test]
    fn mobileconfig_payloads() {
        let profile = render_mobileconfig(&settings(), "jorge@rustpost.org", "Jorge <J&J>");
        let root = xml::parse(&profile.replace(
            "<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n",
            "",
        ))
        .unwrap();
        assert_eq!(root.name, "plist");
        let top = &root.children[0];
        let value = |dict: &xml::Element, key: &str| -> Option<String> {
            let at = dict
                .children
                .iter()
                .position(|c| c.name == "key" && c.text() == key)?;
            let next = &dict.children[at + 1];
            Some(match next.name.as_str() {
                "true" | "false" => next.name.clone(),
                _ => next.text().to_owned(),
            })
        };
        assert_eq!(value(top, "PayloadType").as_deref(), Some("Configuration"));
        // The identifiers name the account, so that a second mailbox on the
        // device does not replace the first; downloading again gives the same.
        let identifiers = |profile: &str| -> Vec<String> {
            profile
                .split("<key>PayloadIdentifier</key>")
                .skip(1)
                .map(|rest| rest.split(['<', '>']).nth(2).unwrap().to_owned())
                .collect()
        };
        let own = identifiers(&profile);
        assert_eq!(own.len(), 4);
        let id = value(top, "PayloadIdentifier").unwrap();
        assert!(id.starts_with("org.rustpost.mail.autoconfig."), "{id}");
        assert!(own.iter().all(|other| other.starts_with(&id)));
        let of = |address| identifiers(&render_mobileconfig(&settings(), address, "Jorge"));
        assert_eq!(of("Jorge@rustpost.org"), own);
        assert!(
            of("ana@rustpost.org")
                .iter()
                .all(|other| !own.contains(other))
        );
        let array = top.children.iter().find(|c| c.name == "array").unwrap();
        let payloads: Vec<_> = array.children.iter().collect();
        assert_eq!(payloads.len(), 3);
        let mail = payloads[0];
        for (key, expected) in [
            ("PayloadType", "com.apple.mail.managed"),
            ("EmailAccountType", "EmailTypeIMAP"),
            ("EmailAccountName", "Jorge <J&J>"),
            ("IncomingMailServerHostName", "mail.rustpost.org"),
            ("IncomingMailServerPortNumber", "993"),
            ("IncomingMailServerUseSSL", "true"),
            ("IncomingMailServerUsername", "jorge@rustpost.org"),
            ("OutgoingMailServerPortNumber", "465"),
            ("OutgoingPasswordSameAsIncomingPassword", "true"),
        ] {
            assert_eq!(value(mail, key).as_deref(), Some(expected), "{key}");
        }
        assert_eq!(value(mail, "IncomingPassword"), None);
        assert_eq!(
            value(payloads[1], "PayloadType").as_deref(),
            Some("com.apple.caldav.account")
        );
        assert_eq!(
            value(payloads[1], "CalDAVPrincipalURL").as_deref(),
            Some("https://mail.rustpost.org/dav/")
        );
        assert_eq!(value(payloads[2], "CardDAVPort").as_deref(), Some("443"));
        assert!(profile.contains("<string>Jorge &lt;J&amp;J&gt;</string>"));
        // Stable per account, different per payload and per account.
        let again = render_mobileconfig(&settings(), "jorge@rustpost.org", "Jorge");
        assert_eq!(value(mail, "PayloadUUID"), {
            let root = xml::parse(again.split_once("dtd\">\n").unwrap().1).unwrap();
            let array = root.children[0]
                .children
                .iter()
                .find(|c| c.name == "array")
                .unwrap();
            value(&array.children[0], "PayloadUUID")
        });
        let uuid = profile_uuid("mail.rustpost.org", "jorge@rustpost.org", "mail");
        assert_eq!(uuid.len(), 36);
        assert_eq!(&uuid[14..15], "8");
        assert_ne!(
            uuid,
            profile_uuid("mail.rustpost.org", "ana@rustpost.org", "mail")
        );
        assert_ne!(
            uuid,
            profile_uuid("mail.rustpost.org", "jorge@rustpost.org", "CalDAV")
        );

        let mut s = settings();
        s.calendars = false;
        s.contacts = false;
        let mail_only = render_mobileconfig(&s, "jorge@rustpost.org", "Jorge");
        assert!(!mail_only.contains("caldav") && !mail_only.contains("carddav"));
    }

    #[test]
    fn host_candidates_strip_the_service_label() {
        assert_eq!(host_candidates("rustpost.org"), vec!["rustpost.org"]);
        assert_eq!(
            host_candidates("autoconfig.rustpost.org"),
            vec!["autoconfig.rustpost.org", "rustpost.org"]
        );
        assert_eq!(
            host_candidates("autodiscover.rustpost.org"),
            vec!["autodiscover.rustpost.org", "rustpost.org"]
        );
        assert!(host_candidates("localhost").is_empty());
        assert!(host_candidates("autoconfig.org").contains(&"autoconfig.org".to_owned()));
    }
}
