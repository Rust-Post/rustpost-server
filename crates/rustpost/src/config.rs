//! Bootstrap configuration. Only what a node needs before it can reach the
//! database belongs here; everything else moves to the store.

use anyhow::{Context, bail};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub hostname: String,
    pub store: StoreConfig,
    /// Where message bodies go: `fs` or `s3` (docs/storage.md).
    pub blobs: rp_blob::BlobsConfig,
    /// `[tls]` with a certificate and a key file. `None` without `[tls]`,
    /// and with `[tls] managed = true` (see [`Config::tls_managed`]).
    #[serde(default, deserialize_with = "tls_files")]
    pub tls: Option<TlsConfig>,
    /// `[tls] managed = true`: the database holds the certificate and the
    /// server gets it itself (docs/acme.md 1). Set by [`Config::parse`].
    #[serde(skip)]
    pub tls_managed: bool,
    /// `[tls] acme_roots`: a PEM file of the roots trusted for the ACME
    /// directory's HTTPS, in place of the web PKI (a private authority, or
    /// Pebble in tests). Managed mode only. Set by [`Config::parse`].
    #[serde(skip)]
    pub tls_acme_roots: Option<PathBuf>,
    pub smtp: SmtpConfig,
    /// Authenticated submission for mail clients. Absent: no listeners.
    #[serde(default)]
    pub submission: SubmissionConfig,
    #[serde(default)]
    pub outbound: OutboundConfig,
    #[serde(default)]
    pub imap: ImapConfig,
    /// The webmail and its API. Absent means no web server.
    pub http: Option<HttpConfig>,
    /// Sender verification and spam filtering of inbound mail. Absent
    /// means on, with the defaults.
    #[serde(default)]
    pub antispam: AntispamConfig,
    /// Where the content filter's local models live (docs/classify.md 1).
    /// Absent: this node holds the models itself, as a single server does.
    #[serde(default)]
    pub classify: ClassifyConfig,
    /// The message trace behind the admin console's tracking center.
    /// Absent means on, with the defaults.
    #[serde(default)]
    pub tracking: TrackingConfig,
    /// Calendars (CalDAV and the webmail's). Absent means on.
    #[serde(default)]
    pub calendar: CalendarConfig,
    /// Contacts (CardDAV, the webmail's People, the directory). Absent
    /// means on.
    #[serde(default)]
    pub contacts: ContactsConfig,
    /// ManageSieve (docs/sieve.md section 4.1). Absent: no listener.
    #[serde(default)]
    pub managesieve: ManageSieveConfig,
    /// OpenPGP and S/MIME (docs/crypto.md). Absent means on.
    #[serde(default)]
    pub crypto: CryptoConfig,
    /// Autodiscover and Mozilla autoconfig (docs/autoconfig.md). Absent
    /// means on.
    #[serde(default)]
    pub autoconfig: AutoconfigConfig,
    /// The MCP endpoint and its OAuth sign-in (docs/mcp.md). Absent means
    /// off.
    #[serde(default)]
    pub mcp: McpConfig,
    /// `done = false` sends `rustpost serve` to the setup wizard
    /// (docs/setup.md); a file that loads has it true or absent.
    #[serde(default)]
    pub setup: SetupConfig,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetupConfig {
    #[serde(default = "enabled")]
    pub done: bool,
}

impl Default for SetupConfig {
    fn default() -> Self {
        Self { done: true }
    }
}

/// What mail clients are told (docs/autoconfig.md 1). The ports are the
/// public ones, which differ from the bound ones behind a NAT or Docker.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AutoconfigConfig {
    #[serde(default = "enabled")]
    pub enabled: bool,
    #[serde(default = "default_imaps_port")]
    pub imaps_port: u16,
    #[serde(default = "default_imap_port")]
    pub imap_port: u16,
    #[serde(default = "default_submissions_port")]
    pub submissions_port: u16,
    #[serde(default = "default_submission_port")]
    pub submission_port: u16,
    #[serde(default = "default_https_port")]
    pub https_port: u16,
    /// The host in Autodiscover v2's answer. Absent: `autodiscover.<domain>`
    /// when the certificate names it, else `hostname`.
    pub autodiscover_host: Option<String>,
}

fn default_imaps_port() -> u16 {
    993
}

fn default_imap_port() -> u16 {
    143
}

fn default_submissions_port() -> u16 {
    465
}

fn default_submission_port() -> u16 {
    587
}

fn default_https_port() -> u16 {
    443
}

impl Default for AutoconfigConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            imaps_port: default_imaps_port(),
            imap_port: default_imap_port(),
            submissions_port: default_submissions_port(),
            submission_port: default_submission_port(),
            https_port: default_https_port(),
            autodiscover_host: None,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpConfig {
    #[serde(default)]
    pub enabled: bool,
    /// The origin users and assistants reach the server at. Absent:
    /// `https://<hostname>`, with the port of the `[http]` listener when
    /// that is not the scheme's own.
    pub public_url: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CryptoConfig {
    #[serde(default = "enabled")]
    pub enabled: bool,
    /// Key lookups may reach loopback and private addresses, and any port
    /// given by `fetch_port`. Tests only: it opens the server to SSRF.
    #[serde(default)]
    pub allow_private_fetch: bool,
    /// PEM files with extra roots for key lookups (closed networks, tests),
    /// besides the built-in web roots.
    #[serde(default)]
    pub fetch_roots: Vec<PathBuf>,
    /// Name servers for key lookups (`ip:port`), instead of the system's.
    #[serde(default)]
    pub nameservers: Vec<String>,
    /// Tests only: key lookups connect to this port instead of 443 and 80.
    pub fetch_port: Option<u16>,
    /// The key server; tests point it at a fake.
    pub keyserver: Option<String>,
}

impl CryptoConfig {
    /// The settings of the crypto domain, as far as the file and the PEM
    /// files it names tell them; nothing is looked up.
    pub fn settings(&self, hostname: &str) -> anyhow::Result<rp_crypto::Config> {
        let mut crypto = rp_crypto::Config::new(hostname);
        crypto.allow_private_fetch = self.allow_private_fetch;
        crypto.fetch_port = self.fetch_port;
        if let Some(keyserver) = &self.keyserver {
            crypto.keyserver = keyserver.clone();
        }
        for path in &self.fetch_roots {
            let pem = std::fs::read(path)
                .with_context(|| format!("[crypto] fetch_roots: reading {}", path.display()))?;
            let roots = rp_crypto::x509::pem_chain(&pem).map_err(|error| {
                anyhow::anyhow!("[crypto] fetch_roots {}: {error}", path.display())
            })?;
            for root in roots {
                let root = rustls_pki_types::CertificateDer::from(root);
                rustls::RootCertStore::empty()
                    .add(root.clone())
                    .with_context(|| format!("[crypto] fetch_roots {}", path.display()))?;
                crypto.fetch_roots.push(root);
            }
        }
        if !self.nameservers.is_empty() {
            let servers = self
                .nameservers
                .iter()
                .map(|server| {
                    server
                        .parse::<std::net::SocketAddr>()
                        .with_context(|| format!("[crypto] nameservers: {server} is not ip:port"))
                })
                .collect::<anyhow::Result<Vec<_>>>()?;
            crypto.nameservers = Some(servers);
        }
        Ok(crypto)
    }
}

impl Default for CryptoConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            allow_private_fetch: false,
            fetch_roots: Vec::new(),
            nameservers: Vec::new(),
            fetch_port: None,
            keyserver: None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContactsConfig {
    #[serde(default = "enabled")]
    pub enabled: bool,
    /// Whether CardDAV homes list the directory (docs/contacts.md 4.1).
    #[serde(default = "enabled")]
    pub dav_directory: bool,
}

impl Default for ContactsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            dav_directory: true,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManageSieveConfig {
    /// Usually port 4190; STARTTLS on the same port with the [tls] section.
    pub listen: Option<String>,
    /// PLAIN before STARTTLS. For tests on a closed network only.
    #[serde(default)]
    pub allow_plaintext_auth: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CalendarConfig {
    #[serde(default = "enabled")]
    pub enabled: bool,
    /// Where floating and all-day times are placed when a calendar has no
    /// zone of its own: an IANA name.
    #[serde(default = "default_time_zone")]
    pub default_time_zone: String,
}

fn default_time_zone() -> String {
    "Etc/UTC".into()
}

impl Default for CalendarConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            default_time_zone: default_time_zone(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrackingConfig {
    /// Record what happens to each message.
    #[serde(default = "enabled")]
    pub enabled: bool,
    /// Days a trace is kept before it is deleted.
    #[serde(default = "default_retention_days")]
    pub retention_days: u32,
}

fn default_retention_days() -> u32 {
    30
}

impl Default for TrackingConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            retention_days: default_retention_days(),
        }
    }
}

impl TrackingConfig {
    /// How long traces are kept.
    pub fn retention(&self) -> anyhow::Result<std::time::Duration> {
        if self.retention_days == 0 {
            bail!("[tracking] retention_days must be at least 1 (enabled = false turns it off)");
        }
        Ok(std::time::Duration::from_secs(
            u64::from(self.retention_days) * 24 * 3600,
        ))
    }
}

/// The metadata database. PostgreSQL is the only one.
#[derive(Debug, Deserialize)]
#[serde(try_from = "StoreSection")]
pub struct StoreConfig {
    /// A PostgreSQL URL. Without a password in it, the server reads one
    /// from `PGPASSWORD`, which keeps it out of the file.
    pub url: String,
}

/// `[store]` as written, so that a file from before PostgreSQL became the
/// only database gets an answer instead of a parse error.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoreSection {
    kind: Option<String>,
    url: Option<String>,
    path: Option<PathBuf>,
}

const REMOVED_KIND: &str = "sqlite";
const REMOVED: &str = "SQLite support was removed: RustPost keeps its metadata in PostgreSQL \
     only. Replace kind and path in [store] with url = \"postgres://user@host/database\" \
     (deploy/compose.yaml runs a PostgreSQL next to the server). This version cannot read \
     an existing SQLite database.";

impl TryFrom<StoreSection> for StoreConfig {
    type Error = String;

    fn try_from(section: StoreSection) -> Result<Self, String> {
        match section.kind.as_deref() {
            Some(REMOVED_KIND) => return Err(REMOVED.into()),
            None | Some("postgres") => {}
            Some(other) => return Err(format!("unknown [store] kind {other:?}")),
        }
        if section.path.is_some() {
            return Err(REMOVED.into());
        }
        let url = section
            .url
            .ok_or("[store] needs url, a PostgreSQL URL such as postgres://rustpost@db/rustpost")?;
        Ok(Self { url })
    }
}

/// `[tls]` naming files: the certificate is managed outside RustPost.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    pub cert: PathBuf,
    pub key: PathBuf,
}

/// `[tls]` as written: either `cert` and `key`, or `managed = true`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TlsSection {
    cert: Option<PathBuf>,
    key: Option<PathBuf>,
    #[serde(default)]
    managed: bool,
    acme_roots: Option<PathBuf>,
}

impl TlsSection {
    /// The files, or `None` when managed.
    fn files(self) -> Result<Option<TlsConfig>, &'static str> {
        if self.acme_roots.is_some() && !self.managed {
            return Err("[tls] acme_roots needs managed = true");
        }
        match (self.managed, self.cert, self.key) {
            (true, None, None) => Ok(None),
            (true, _, _) => Err("[tls] takes either managed = true or cert and key, not both"),
            (false, Some(cert), Some(key)) => Ok(Some(TlsConfig { cert, key })),
            (false, _, _) => Err("[tls] needs cert and key, or managed = true"),
        }
    }
}

fn tls_files<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<TlsConfig>, D::Error> {
    let section = Option::<TlsSection>::deserialize(deserializer)?;
    match section {
        None => Ok(None),
        Some(section) => section.files().map_err(serde::de::Error::custom),
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpConfig {
    pub listen: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubmissionConfig {
    /// STARTTLS submission, usually port 587.
    pub listen: Option<String>,
    /// Implicit TLS submission, usually port 465.
    pub tls_listen: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboundConfig {
    /// Our name in EHLO and in DSNs; defaults to the top-level hostname.
    /// It should match the PTR record of the sending address.
    pub hostname: Option<String>,
    /// Run the delivery worker on this node. Some node must, or queued mail
    /// is never sent.
    #[serde(default = "enabled")]
    pub queue_worker: bool,
    /// Recipients each account may send to per hour, counted per node.
    #[serde(default = "default_recipients_per_hour")]
    pub max_recipients_per_hour: u32,
    /// Sign with Ed25519 next to RSA. Publish both DKIM records first.
    #[serde(default)]
    pub dkim_ed25519: bool,
    /// Relays for hosts that cannot send on port 25.
    #[serde(default, rename = "smarthost")]
    pub smarthosts: Vec<SmarthostConfig>,
    /// Name servers for delivery lookups (`ip:port`), instead of the
    /// system's. For closed networks and tests.
    #[serde(default)]
    pub nameservers: Vec<String>,
    /// The port MX hosts are contacted on. Only tests change it.
    #[serde(default = "default_smtp_port")]
    pub smtp_port: u16,
    /// Deliver to MX hosts on loopback addresses. Only for tests: it lets
    /// a wrong MX record loop mail back to this server.
    #[serde(default)]
    pub allow_loopback: bool,
    /// DANE for SMTP (RFC 7672, docs/dane.md): MX hosts with
    /// DNSSEC-signed TLSA records get TLS that the records authenticate,
    /// or no mail.
    #[serde(default = "enabled")]
    pub dane: bool,
    /// How DNS answers are validated: `auto` (when the resolver passes
    /// DNSSEC records along), `validate` (always; with a resolver that
    /// strips them, nothing is delivered), `off` (never; DANE then never
    /// applies).
    #[serde(default)]
    pub dnssec: DnssecMode,
    /// DNSKEY records (zone-file syntax) to trust instead of the root
    /// zone's built-in keys. Only for closed networks and tests.
    pub dnssec_trust_anchor: Option<PathBuf>,
    /// MTA-STS (RFC 8461, docs/mta-sts.md): a destination domain that
    /// publishes a policy in `enforce` mode only gets mail on the MX
    /// hosts the policy names, over TLS with a valid certificate. Policies
    /// are fetched over HTTPS from `mta-sts.<domain>`.
    #[serde(default = "enabled")]
    pub mta_sts: bool,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DnssecMode {
    #[default]
    Auto,
    Validate,
    Off,
}

impl OutboundConfig {
    /// The DNS settings of the queue.
    pub fn dns_settings(&self) -> anyhow::Result<rp_dane::Settings> {
        let nameservers = self
            .nameservers
            .iter()
            .map(|server| {
                server
                    .parse::<std::net::SocketAddr>()
                    .with_context(|| format!("[outbound] nameservers: {server} is not ip:port"))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let trust_anchor = self
            .dnssec_trust_anchor
            .as_ref()
            .map(|path| {
                std::fs::read_to_string(path).with_context(|| {
                    format!("[outbound] dnssec_trust_anchor: reading {}", path.display())
                })
            })
            .transpose()?;
        let mode = match (self.dane, self.dnssec) {
            // Validation only serves DANE so far.
            (false, _) | (_, DnssecMode::Off) => rp_dane::Mode::Off,
            (true, DnssecMode::Auto) => rp_dane::Mode::Auto,
            (true, DnssecMode::Validate) => rp_dane::Mode::Validate,
        };
        Ok(rp_dane::Settings {
            nameservers,
            mode,
            trust_anchor,
            cache: true,
            timeout: None,
            attempts: None,
        })
    }
}

fn default_smtp_port() -> u16 {
    25
}

fn enabled() -> bool {
    true
}

fn default_recipients_per_hour() -> u32 {
    1000
}

impl Default for OutboundConfig {
    fn default() -> Self {
        Self {
            hostname: None,
            queue_worker: true,
            max_recipients_per_hour: default_recipients_per_hour(),
            dkim_ed25519: false,
            smarthosts: Vec::new(),
            nameservers: Vec::new(),
            smtp_port: default_smtp_port(),
            allow_loopback: false,
            dane: true,
            dnssec: DnssecMode::Auto,
            dnssec_trust_anchor: None,
            mta_sts: true,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum SmarthostTls {
    Implicit,
    Starttls,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmarthostConfig {
    pub host: String,
    pub port: u16,
    pub tls: SmarthostTls,
    pub username: Option<String>,
    pub password: Option<String>,
    /// Sender domains that use this relay. Empty: every domain no other
    /// relay lists.
    #[serde(default)]
    pub sender_domains: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapConfig {
    pub listen: Option<String>,
    pub tls_listen: Option<String>,
    /// For tests on loopback only.
    #[serde(default)]
    pub allow_plaintext_auth: bool,
    /// Announces IMAP4rev2 (RFC 9051) beside IMAP4rev1 and lets clients
    /// `ENABLE IMAP4rev2`. On by default; `false` is an off switch that
    /// leaves every client on IMAP4rev1 with the extensions it has.
    #[serde(default = "enabled")]
    pub imap4rev2: bool,
}

impl ImapConfig {
    /// The IMAP server's settings from this section; `tls` is the [tls]
    /// section's acceptor, if there is one.
    pub fn server_config(&self, tls: Option<tokio_rustls::TlsAcceptor>) -> rp_imap::Config {
        let mut imap = rp_imap::Config::new();
        imap.tls = tls;
        imap.allow_plaintext_auth = self.allow_plaintext_auth;
        imap.imap4rev2 = self.imap4rev2;
        imap
    }
}

impl Default for ImapConfig {
    fn default() -> Self {
        Self {
            listen: None,
            tls_listen: None,
            allow_plaintext_auth: false,
            imap4rev2: true,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpConfig {
    pub listen: String,
    /// The webmail build (the directory with `index.html`).
    pub web_root: Option<PathBuf>,
    /// The admin console build, served under `/admin/`.
    pub admin_root: Option<PathBuf>,
    /// Serves plain HTTP when there is no [tls]. For local development
    /// only: passwords and session cookies would cross the network in clear.
    #[serde(default)]
    pub allow_insecure_http: bool,
    /// A plain HTTP listener for ACME HTTP-01 challenges (docs/acme.md
    /// 3.2), usually what port 80 reaches. It serves only
    /// `/.well-known/acme-challenge/` and redirects the rest to HTTPS. Off
    /// when absent.
    pub acme_listen: Option<String>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DnsblAction {
    #[default]
    Reject,
    Junk,
}

/// Checks on mail arriving on port 25. Submission is never filtered.
///
/// Everything here but `nameservers` is a starting value: once an
/// administrator saves antispam settings from the console they live in the
/// database, for every node, and this section no longer applies.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AntispamConfig {
    /// Verify SPF, DKIM and DMARC, score messages and act on the result.
    #[serde(default = "enabled")]
    pub enabled: bool,
    /// Score at which a message is delivered to Junk.
    #[serde(default = "default_junk_threshold")]
    pub junk_threshold: f64,
    /// Score at which a message is refused.
    #[serde(default = "default_reject_threshold")]
    pub reject_threshold: f64,
    /// Weights that differ from the built-in ones, by signal name.
    #[serde(default)]
    pub weights: BTreeMap<String, f64>,
    /// DNS blocklist zones to look client addresses up in. Empty: none.
    #[serde(default)]
    pub dnsbl: Vec<String>,
    /// What happens to a listed client: `reject` or `junk`.
    #[serde(default)]
    pub dnsbl_action: DnsblAction,
    /// Name servers for these checks, as `ip` or `ip:port`, instead of the
    /// system resolver.
    #[serde(default)]
    pub nameservers: Vec<String>,
    /// Run the content filter (docs/spam-engine.md) after these checks.
    /// Its settings live in the database and are changed from the admin
    /// console; this only switches it off on this node.
    #[serde(default = "enabled")]
    pub content_filter: bool,
    /// The bearer token Prometheus sends to `GET /metrics` for the content
    /// filter's metrics. Absent or empty: there is no `/metrics`.
    #[serde(default)]
    pub metrics_token: Option<String>,
}

/// This node's part in the local models (docs/classify.md 1). The models'
/// settings (`classify.*`, `analyzers.llm`) are the cluster's, in the
/// database; this only says where the models live.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClassifyConfig {
    /// Whether this node is an AI node: it loads the models the settings
    /// want, scores its own mail and the requests of nodes without models,
    /// and files delivered mail into categories. Unset: it is one unless it
    /// lists `ai_nodes`, so a single server, and an installation upgraded
    /// from before AI nodes, keeps its models ([`ClassifyConfig::holds_models`]).
    #[serde(default)]
    pub models: Option<bool>,
    /// AI nodes only: where the internal endpoint listens, `ip:port`. Bind
    /// it to an address only the cluster's nodes reach; it is never served
    /// on the public listeners. HTTPS with the node's certificate when
    /// there is a `[tls]` section. Absent: no node can ask this one.
    pub listen: Option<String>,
    /// Nodes without models: the AI nodes to ask, as
    /// `https://name:port`, the name one the AI node's certificate covers
    /// (or `http://` on a private network). Given, `models` defaults to
    /// false.
    #[serde(default)]
    pub ai_nodes: Vec<String>,
}

/// AI nodes one node may list.
const MAX_AI_NODES: usize = 16;

impl ClassifyConfig {
    /// Whether this node holds the models: `models` as written, or, unset,
    /// unless it lists AI nodes to ask.
    pub fn holds_models(&self) -> bool {
        self.models.unwrap_or(self.ai_nodes.is_empty())
    }

    /// What is wrong with the section.
    pub fn check(&self) -> anyhow::Result<()> {
        if self.models == Some(true) && !self.ai_nodes.is_empty() {
            bail!(
                "[classify] ai_nodes is for nodes without models; this node has models = true \
                 and runs them itself"
            );
        }
        if let Some(listen) = &self.listen {
            if !self.holds_models() {
                bail!(
                    "[classify] listen needs a node with models (models = true, or no \
                     ai_nodes): only an AI node answers requests"
                );
            }
            listen
                .parse::<SocketAddr>()
                .with_context(|| format!("[classify] listen {listen:?} is not ip:port"))?;
        }
        if self.ai_nodes.len() > MAX_AI_NODES {
            bail!("[classify] ai_nodes lists more than {MAX_AI_NODES} nodes");
        }
        let mut seen = std::collections::HashSet::new();
        for node in &self.ai_nodes {
            rp_spam::remote::http::endpoint(node)
                .map_err(|why| anyhow::anyhow!("[classify] ai_nodes {node:?}: {why}"))?;
            if !seen.insert(node.trim().trim_end_matches('/').to_ascii_lowercase()) {
                bail!("[classify] ai_nodes lists {node:?} twice");
            }
        }
        Ok(())
    }

    /// The AI nodes asked over plain HTTP, other than on loopback: message
    /// text crosses the network in clear to them.
    pub fn plaintext_nodes(&self) -> Vec<&str> {
        self.ai_nodes
            .iter()
            .filter(|node| {
                rp_spam::remote::http::endpoint(node).is_ok_and(|url| {
                    url.scheme() == "http"
                        && !matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"))
                })
            })
            .map(String::as_str)
            .collect()
    }
}

fn default_junk_threshold() -> f64 {
    rp_antispam::DEFAULT_JUNK_THRESHOLD
}

fn default_reject_threshold() -> f64 {
    rp_antispam::DEFAULT_REJECT_THRESHOLD
}

impl Default for AntispamConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            junk_threshold: default_junk_threshold(),
            reject_threshold: default_reject_threshold(),
            weights: BTreeMap::new(),
            dnsbl: Vec::new(),
            dnsbl_action: DnsblAction::default(),
            nameservers: Vec::new(),
            content_filter: true,
            metrics_token: None,
        }
    }
}

impl AntispamConfig {
    /// The filter settings, or what is wrong with the section.
    pub fn filter(&self, hostname: &str) -> anyhow::Result<rp_antispam::Config> {
        let mut filter = rp_antispam::Config::new(hostname);
        let (junk, reject) = (self.junk_threshold, self.reject_threshold);
        if !(junk.is_finite() && reject.is_finite() && junk > 0.0 && junk <= reject) {
            bail!(
                "[antispam] needs 0 < junk_threshold <= reject_threshold, \
                 not {junk} and {reject}"
            );
        }
        filter.scoring.junk_threshold = junk;
        filter.scoring.reject_threshold = reject;
        for (name, weight) in &self.weights {
            let Some(signal) = rp_antispam::Signal::parse(name) else {
                let known: Vec<&str> = rp_antispam::Signal::ALL.iter().map(|s| s.name()).collect();
                bail!(
                    "[antispam.weights] has no signal {name}; the signals are {}",
                    known.join(", ")
                );
            };
            if !weight.is_finite() || *weight < 0.0 {
                bail!("[antispam.weights] {name} must not be negative");
            }
            filter.scoring.weights.set(signal, *weight);
        }
        for zone in &self.dnsbl {
            let zone = zone.trim().trim_end_matches('.').to_ascii_lowercase();
            if !rp_antispam::dnsbl::valid_zone(&zone) {
                bail!("[antispam] dnsbl entry {zone:?} is not a DNS zone name");
            }
            filter.dnsbl.push(zone);
        }
        filter.dnsbl_action = match self.dnsbl_action {
            DnsblAction::Reject => rp_antispam::DnsblAction::Reject,
            DnsblAction::Junk => rp_antispam::DnsblAction::Junk,
        };
        Ok(filter)
    }

    /// What this section says, as the values the filter starts with until
    /// an administrator saves settings in the database.
    pub fn defaults(&self, hostname: &str) -> anyhow::Result<rp_mail::antispam::Defaults> {
        let filter = self.filter(hostname)?;
        let policy = filter.policy();
        Ok(rp_mail::antispam::Defaults {
            enabled: self.enabled,
            scoring: policy.scoring,
            blocklists: policy
                .blocklists
                .into_iter()
                .map(|list| (list.zone, list.action))
                .collect(),
        })
    }

    /// The configured name servers; port 53 unless one is given.
    pub fn nameservers(&self) -> anyhow::Result<Vec<SocketAddr>> {
        self.nameservers
            .iter()
            .map(|server| {
                let ip = server.parse::<IpAddr>().map(|ip| SocketAddr::new(ip, 53));
                ip.or_else(|_| server.parse::<SocketAddr>())
                    .with_context(|| format!("[antispam] nameservers entry {server:?}"))
            })
            .collect()
    }
}

impl Config {
    /// Whether the server serves TLS: `[tls]` names files, or the database
    /// manages the certificate (`managed = true`). Ask this, not whether
    /// `tls` is set, about anything but the files themselves.
    pub fn tls_served(&self) -> bool {
        self.tls.is_some() || self.tls_managed
    }

    /// What autoconfiguration announces: each configured client listener,
    /// implicit TLS first. `None` when it is off or there is no [tls], since
    /// no login works without it.
    pub fn autoconfig(&self) -> Option<rp_http::Autoconfig> {
        use rp_http::{Endpoint, Security};
        let section = &self.autoconfig;
        if !section.enabled || !self.tls_served() {
            return None;
        }
        let endpoints = |pairs: [(bool, u16, Security); 2]| {
            pairs
                .into_iter()
                .filter(|(on, _, _)| *on)
                .map(|(_, port, security)| Endpoint { port, security })
                .collect()
        };
        let mut announced = rp_http::Autoconfig::new();
        announced.imap = endpoints([
            (
                self.imap.tls_listen.is_some(),
                section.imaps_port,
                Security::Tls,
            ),
            (
                self.imap.listen.is_some(),
                section.imap_port,
                Security::StartTls,
            ),
        ]);
        announced.smtp = endpoints([
            (
                self.submission.tls_listen.is_some(),
                section.submissions_port,
                Security::Tls,
            ),
            (
                self.submission.listen.is_some(),
                section.submission_port,
                Security::StartTls,
            ),
        ]);
        announced.https_port = section.https_port;
        announced.autodiscover_host = section
            .autodiscover_host
            .as_ref()
            .map(|host| host.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|host| !host.is_empty());
        Some(announced)
    }

    /// What `[mcp]` asks of the web server, checked: `None` when off, an
    /// error when it is on without the webmail that shows its consent page
    /// or with a `public_url` that is not an origin (docs/mcp.md 3).
    pub fn mcp(&self) -> anyhow::Result<Option<rp_http::Mcp>> {
        if !self.mcp.enabled {
            return Ok(None);
        }
        let Some(http) = &self.http else {
            bail!("[mcp] enabled needs the [http] section: MCP is served by the web server");
        };
        if http.web_root.is_none() {
            bail!("[mcp] enabled needs web_root in [http]: the approval page is the webmail's");
        }
        let public_url = match &self.mcp.public_url {
            Some(url) => url.clone(),
            None => {
                // Without [tls] the server only starts with
                // allow_insecure_http, and then it speaks plain HTTP.
                let (scheme, default_port) = if self.tls_served() {
                    ("https", 443)
                } else {
                    ("http", 80)
                };
                let port = http
                    .listen
                    .rsplit_once(':')
                    .and_then(|(_, port)| port.parse::<u16>().ok())
                    .with_context(|| format!("[http] listen {:?} has no port", http.listen))?;
                let host = self.hostname.trim().trim_end_matches('.');
                match port == default_port {
                    true => format!("{scheme}://{host}"),
                    false => format!("{scheme}://{host}:{port}"),
                }
            }
        };
        let public_url = rp_http::parse_public_url(&public_url, http.allow_insecure_http)
            .map_err(|why| anyhow::anyhow!("[mcp] public_url {public_url:?}: {why}"))?;
        Ok(Some(rp_http::Mcp::new(&public_url)))
    }

    /// The configuration in `text`, with what one key decides for two
    /// fields filled in ([`Config::tls_managed`]).
    pub fn parse(text: &str) -> anyhow::Result<Self> {
        let mut config: Self = toml::from_str(text)?;
        let table: toml::Table = toml::from_str(text)?;
        config.tls_managed = table
            .get("tls")
            .and_then(|tls| tls.get("managed"))
            .and_then(toml::Value::as_bool)
            .unwrap_or(false);
        config.tls_acme_roots = table
            .get("tls")
            .and_then(|tls| tls.get("acme_roots"))
            .and_then(toml::Value::as_str)
            .map(PathBuf::from);
        Ok(config)
    }

    /// What `serve` requires of a configuration beyond what parsing does.
    /// `serve` calls this before it opens anything, and `rustpost doctor`
    /// reports it: a new requirement belongs here. Whatever `serve` makes
    /// of the file and the files it names is made here too, and dropped:
    /// reading a file does not tell whether its content can be used.
    pub fn check_serve(&self) -> anyhow::Result<()> {
        let tls = self.tls_served();
        self.mcp()?;
        self.tracking.retention()?;
        self.antispam.defaults(&self.hostname)?;
        self.antispam.filter(&self.hostname)?;
        self.antispam.nameservers()?;
        let zone = &self.calendar.default_time_zone;
        if self.calendar.enabled && rp_ical::tz::iana(zone).is_none() {
            bail!("[calendar] default_time_zone: {zone} is not a time zone this server knows");
        }
        if (self.submission.listen.is_some() || self.submission.tls_listen.is_some()) && !tls {
            bail!("[submission] needs a [tls] section: logins only happen over TLS");
        }
        if self.imap.tls_listen.is_some() && !tls {
            bail!("imap.tls_listen needs a [tls] section");
        }
        if let Some(http) = &self.http
            && !tls
            && !http.allow_insecure_http
        {
            bail!("[http] needs a [tls] section (or allow_insecure_http for development)");
        }
        if self.classify.listen.is_some() && !self.antispam.content_filter {
            bail!("[classify] listen needs the content filter on this node");
        }
        if self.crypto.enabled {
            self.crypto.settings(&self.hostname)?;
        }
        // Deliveries and the ACME controller look names up with them.
        if self.outbound.queue_worker || self.tls_managed {
            self.outbound.dns_settings()?;
        }
        if self.tls_managed {
            crate::acme::authorities(self.tls_acme_roots.as_deref())?;
        }
        if self.outbound.queue_worker {
            rp_queue::HickoryResolver::new(&self.outbound.dns_settings()?)
                .context("[outbound] DNS settings")?;
            for relay in &self.outbound.smarthosts {
                if relay.username.is_some() != relay.password.is_some() {
                    bail!("smarthost {} needs both username and password", relay.host);
                }
            }
        }
        Ok(())
    }

    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text = match std::fs::read_to_string(path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => bail!(
                "there is no configuration at {}: run `rustpost serve` to set the server up \
                 in a browser, or `rustpost setup --non-interactive` (docs/setup.md)",
                path.display()
            ),
            Err(error) => {
                return Err(error).with_context(|| format!("reading {}", path.display()));
            }
        };
        let config = Self::parse(&text).with_context(|| format!("parsing {}", path.display()))?;
        config
            .classify
            .check()
            .with_context(|| format!("checking {}", path.display()))?;
        if !config.setup.done {
            bail!(
                "{} says [setup] done = false: finish setup first (`rustpost serve`)",
                path.display()
            );
        }
        Ok(config)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_is_files_or_managed() {
        let base = SAMPLE.split("\n[tls]\n").next().unwrap();
        let rest = SAMPLE.split_once("\n[smtp]\n").unwrap().1;
        let with = |tls: &str| format!("{base}\n[tls]\n{tls}\n[smtp]\n{rest}");

        let files = Config::parse(&with("cert = \"/c.pem\"\nkey = \"/k.pem\"\n")).unwrap();
        assert!(!files.tls_managed);
        assert_eq!(files.tls.unwrap().cert, Path::new("/c.pem"));

        let managed = Config::parse(&with("managed = true\n")).unwrap();
        assert!(managed.tls_managed);
        assert!(managed.tls.is_none());

        let both = Config::parse(&with(
            "managed = true\ncert = \"/c.pem\"\nkey = \"/k.pem\"\n",
        ));
        assert!(format!("{:#}", both.unwrap_err()).contains("not both"));
        let half = Config::parse(&with("cert = \"/c.pem\"\n"));
        assert!(format!("{:#}", half.unwrap_err()).contains("needs cert and key"));
        let neither = Config::parse(&with("managed = false\n"));
        assert!(neither.is_err());
        assert!(Config::parse(&with("managed = true\nkind = 1\n")).is_err());
    }

    /// Managed mode serves TLS as files do: autoconfiguration stays on and
    /// MCP's default URL is https.
    #[test]
    fn managed_tls_counts_as_tls() {
        let base = SAMPLE.split("\n[tls]\n").next().unwrap();
        let rest = SAMPLE.split_once("\n[smtp]\n").unwrap().1;
        let text = format!("{base}\n[tls]\nmanaged = true\n[smtp]\n{rest}")
            .replace("[mcp]\nenabled = false", "[mcp]\nenabled = true");
        let config = Config::parse(&text).unwrap();
        assert!(config.tls_served());
        assert!(config.autoconfig().is_some());
        let mcp = config.mcp().unwrap().unwrap();
        assert!(mcp.public_url.starts_with("https://"), "{}", mcp.public_url);
    }

    #[test]
    fn the_classify_section_says_where_the_models_live() {
        let with = |section: &str| {
            let text = format!("{SAMPLE}\n[classify]\n{section}\n");
            Config::parse(&text).map(|c| c.classify)
        };
        // Absent, or `models` unset without AI nodes: the node holds the
        // models, as before AI nodes existed.
        let none = Config::parse(SAMPLE).unwrap().classify;
        assert!(none.models.is_none() && none.listen.is_none() && none.ai_nodes.is_empty());
        assert!(none.holds_models());
        none.check().unwrap();
        let unset = with("listen = \"10.0.0.5:8091\"").unwrap();
        assert!(unset.holds_models());
        unset.check().unwrap();

        // Explicit, as written.
        let ai = with("models = true\nlisten = \"10.0.0.5:8091\"").unwrap();
        assert!(ai.holds_models());
        ai.check().unwrap();
        let off = with("models = false").unwrap();
        assert!(!off.holds_models());
        off.check().unwrap();

        let client = with(
            "ai_nodes = [\"https://ai1.example.org:8091\", \"http://10.0.0.6:8091\", \"http://127.0.0.1:8091\"]",
        )
        .unwrap();
        // `models` unset with AI nodes: none here.
        assert!(client.models.is_none() && !client.holds_models());
        client.check().unwrap();
        assert_eq!(client.plaintext_nodes(), vec!["http://10.0.0.6:8091"]);
        let explicit = with("models = false\nai_nodes = [\"https://ai1.example.org\"]").unwrap();
        assert!(!explicit.holds_models());
        explicit.check().unwrap();

        let error = |section: &str| format!("{:#}", with(section).unwrap().check().unwrap_err());
        assert!(
            error("models = false\nlisten = \"10.0.0.5:8091\"")
                .contains("needs a node with models")
        );
        assert!(
            error("listen = \"10.0.0.5:8091\"\nai_nodes = [\"https://a.example\"]")
                .contains("needs a node with models")
        );
        assert!(
            error("models = true\nai_nodes = [\"https://a.example\"]").contains("without models")
        );
        assert!(error("models = true\nlisten = \"ai:8091\"").contains("not ip:port"));
        assert!(error("ai_nodes = [\"ftp://a.example\"]").contains("ai_nodes"));
        assert!(
            error("ai_nodes = [\"https://a.example\", \"https://A.example/\"]").contains("twice")
        );
        assert!(with("model = true").is_err(), "unknown keys are refused");
    }

    const SAMPLE: &str = include_str!("../../../deploy/rustpost.example.toml");
    const DOCKER: &str = include_str!("../../../deploy/rustpost.docker.toml");

    #[test]
    fn example_config_parses() {
        let config: Config = toml::from_str(SAMPLE).unwrap();
        assert_eq!(config.hostname, "mail.example.org");
        assert!(!config.imap.allow_plaintext_auth);
        assert!(config.imap.imap4rev2);
        let http = config.http.unwrap();
        assert_eq!(http.listen, "0.0.0.0:443");
        assert!(!http.allow_insecure_http);
        assert_eq!(
            http.admin_root.unwrap(),
            Path::new("/usr/share/rustpost/admin")
        );
    }

    #[test]
    fn autoconfig_section() {
        use rp_http::{Endpoint, Security};
        let endpoint = |port, security| Endpoint { port, security };
        for text in [SAMPLE, DOCKER] {
            let config: Config = toml::from_str(text).unwrap();
            let announced = config.autoconfig().unwrap();
            // Docker binds high ports; the public ones are the standard ones.
            assert_eq!(
                announced.imap,
                [
                    endpoint(993, Security::Tls),
                    endpoint(143, Security::StartTls)
                ]
            );
            assert_eq!(
                announced.smtp,
                [
                    endpoint(465, Security::Tls),
                    endpoint(587, Security::StartTls)
                ]
            );
            assert_eq!(announced.https_port, 443);
            assert_eq!(announced.autodiscover_host, None);
        }
        let without = SAMPLE.split("[autoconfig]").next().unwrap();
        assert_ne!(without, SAMPLE, "the example shows the section");
        let config: Config = toml::from_str(without).unwrap();
        assert!(config.autoconfig().is_some(), "on when absent");

        let text = format!(
            "{without}\n[autoconfig]\nimaps_port = 10993\nsubmissions_port = 10465\n\
             https_port = 8443\nautodiscover_host = \"AD.Example.org.\"\n"
        );
        let config: Config = toml::from_str(&text).unwrap();
        let announced = config.autoconfig().unwrap();
        assert_eq!(announced.imap[0], endpoint(10993, Security::Tls));
        assert_eq!(announced.smtp[0], endpoint(10465, Security::Tls));
        assert_eq!(announced.https_port, 8443);
        assert_eq!(
            announced.autodiscover_host.as_deref(),
            Some("ad.example.org")
        );

        // Only what listens is announced; nothing without TLS or when off.
        let only_implicit = without
            .replace("listen = \"0.0.0.0:587\"\n", "")
            .replace("listen = \"0.0.0.0:143\"\n", "");
        let config: Config = toml::from_str(&only_implicit).unwrap();
        let announced = config.autoconfig().unwrap();
        assert_eq!(announced.imap, [endpoint(993, Security::Tls)]);
        assert_eq!(announced.smtp, [endpoint(465, Security::Tls)]);
        let mut config: Config = toml::from_str(without).unwrap();
        config.tls = None;
        assert!(config.autoconfig().is_none());
        let off = format!("{without}\n[autoconfig]\nenabled = false\n");
        let config: Config = toml::from_str(&off).unwrap();
        assert!(config.autoconfig().is_none());
        let typo = format!("{without}\n[autoconfig]\nimap_ports = 1\n");
        assert!(toml::from_str::<Config>(&typo).is_err());
    }

    #[test]
    fn dane_and_dnssec_settings() {
        for text in [SAMPLE, DOCKER] {
            let config: Config = toml::from_str(text).unwrap();
            assert!(config.outbound.dane);
            assert_eq!(config.outbound.dnssec, DnssecMode::Auto);
            let settings = config.outbound.dns_settings().unwrap();
            assert_eq!(settings.mode, rp_dane::Mode::Auto);
            assert!(settings.trust_anchor.is_none() && settings.nameservers.is_empty());
        }
        let without = SAMPLE.split("[outbound]").next().unwrap();
        let config: Config = toml::from_str(without).unwrap();
        assert!(config.outbound.dane, "on when absent");
        assert!(config.outbound.mta_sts, "on when absent");
        let no_sts = format!("{without}\n[outbound]\nmta_sts = false\n");
        let config: Config = toml::from_str(&no_sts).unwrap();
        assert!(!config.outbound.mta_sts);
        let off = format!("{without}\n[outbound]\ndane = false\ndnssec = \"validate\"\n");
        let config: Config = toml::from_str(&off).unwrap();
        assert_eq!(
            config.outbound.dns_settings().unwrap().mode,
            rp_dane::Mode::Off
        );
        let strict = format!("{without}\n[outbound]\ndnssec = \"validate\"\n");
        let config: Config = toml::from_str(&strict).unwrap();
        assert_eq!(
            config.outbound.dns_settings().unwrap().mode,
            rp_dane::Mode::Validate
        );
        let typo = format!("{without}\n[outbound]\ndnssec = \"yes\"\n");
        assert!(toml::from_str::<Config>(&typo).is_err());
    }

    #[test]
    fn managesieve_section() {
        let config: Config = toml::from_str(SAMPLE).unwrap();
        assert_eq!(config.managesieve.listen.as_deref(), Some("0.0.0.0:4190"));
        assert!(!config.managesieve.allow_plaintext_auth);
        let without = SAMPLE.split("[managesieve]").next().unwrap();
        assert_ne!(without, SAMPLE, "the example shows the section");
        let config: Config = toml::from_str(without).unwrap();
        assert!(config.managesieve.listen.is_none(), "off when absent");
        let text = format!("{without}\n[managesieve]\nport = 4190\n");
        assert!(toml::from_str::<Config>(&text).is_err());
    }

    /// IMAP4rev2 is on unless the [imap] section turns it off, also with
    /// no [imap] section at all.
    #[test]
    fn imap4rev2_is_on_unless_turned_off() {
        let without = SAMPLE.split("[imap]").next().unwrap();
        assert_ne!(without, SAMPLE, "the example shows the section");
        assert!(toml::from_str::<Config>(without).unwrap().imap.imap4rev2);
        let off = SAMPLE.replace("# imap4rev2 = true", "imap4rev2 = false");
        assert_ne!(off, SAMPLE, "the example shows the switch");
        let off = toml::from_str::<Config>(&off).unwrap();
        assert!(!off.imap.imap4rev2);
        // The setting reaches the server.
        assert!(!off.imap.server_config(None).imap4rev2);
        let example = toml::from_str::<Config>(SAMPLE).unwrap();
        let server = example.imap.server_config(None);
        assert!(server.imap4rev2 && !server.allow_plaintext_auth);
        let on = SAMPLE.replace("# imap4rev2 = true", "imap4rev2 = true");
        assert!(toml::from_str::<Config>(&on).unwrap().imap.imap4rev2);
    }

    #[test]
    fn tracking_section() {
        for text in [SAMPLE, DOCKER] {
            let config: Config = toml::from_str(text).unwrap();
            assert!(config.tracking.enabled);
            let retention = config.tracking.retention().unwrap();
            assert_eq!(retention.as_secs(), 30 * 24 * 3600);
        }
        let without = SAMPLE.split("[tracking]").next().unwrap();
        assert_ne!(without, SAMPLE, "the example shows the section");
        let config: Config = toml::from_str(without).unwrap();
        assert!(config.tracking.enabled, "on when the section is absent");
        assert_eq!(config.tracking.retention_days, 30);

        let text = format!("{without}\n[tracking]\nenabled = false\nretention_days = 7\n");
        let config: Config = toml::from_str(&text).unwrap();
        assert!(!config.tracking.enabled);
        assert_eq!(
            config.tracking.retention().unwrap().as_secs(),
            7 * 24 * 3600
        );
        let text = format!("{without}\n[tracking]\nretention_days = 0\n");
        let config: Config = toml::from_str(&text).unwrap();
        assert!(config.tracking.retention().is_err());
        let text = format!("{without}\n[tracking]\ndays = 7\n");
        assert!(toml::from_str::<Config>(&text).is_err());
    }

    #[test]
    fn outbound_sections() {
        let config: Config = toml::from_str(SAMPLE).unwrap();
        assert_eq!(config.submission.listen.as_deref(), Some("0.0.0.0:587"));
        assert_eq!(config.submission.tls_listen.as_deref(), Some("0.0.0.0:465"));
        assert!(config.outbound.queue_worker);
        assert!(config.outbound.smarthosts.is_empty());

        let docker: Config = toml::from_str(DOCKER).unwrap();
        assert_eq!(docker.submission.listen.as_deref(), Some("[::]:1587"));
        assert_eq!(docker.submission.tls_listen.as_deref(), Some("[::]:1465"));

        let relay = format!(
            "{SAMPLE}\n[[outbound.smarthost]]\nhost = \"smtp.relay.test\"\nport = 465\n\
             tls = \"implicit\"\nusername = \"u\"\npassword = \"p\"\n\
             sender_domains = [\"example.org\"]\n"
        );
        let config: Config = toml::from_str(&relay).unwrap();
        let relay = &config.outbound.smarthosts[0];
        assert_eq!((relay.port, relay.tls), (465, SmarthostTls::Implicit));
        assert_eq!(relay.sender_domains, ["example.org"]);

        let minimal = SAMPLE.split("[submission]").next().unwrap();
        let config: Config = toml::from_str(minimal).unwrap();
        assert!(config.submission.listen.is_none());
        assert_eq!(config.outbound.max_recipients_per_hour, 1000);
    }

    #[test]
    fn docker_config_parses() {
        let config: Config = toml::from_str(DOCKER).unwrap();
        let http = config.http.unwrap();
        assert_eq!(http.listen, "[::]:1443");
        assert_eq!(http.web_root.unwrap(), Path::new("/srv/webmail"));
        assert_eq!(http.admin_root.unwrap(), Path::new("/srv/admin"));
    }

    #[test]
    fn antispam_is_on_by_default() {
        for text in [SAMPLE, DOCKER] {
            let config: Config = toml::from_str(text).unwrap();
            let antispam = &config.antispam;
            assert!(antispam.enabled);
            assert_eq!(antispam.junk_threshold, 5.0);
            assert_eq!(antispam.reject_threshold, 12.0);
            assert!(antispam.dnsbl.is_empty());
            assert_eq!(antispam.dnsbl_action, DnsblAction::Reject);
            assert!(antispam.weights.is_empty());
            assert!(antispam.nameservers().unwrap().is_empty());
            assert!(antispam.filter(&config.hostname).is_ok());
        }
        // A file that never mentions the section gets the same.
        let without = SAMPLE.split("[antispam]").next().unwrap();
        assert_ne!(without, SAMPLE);
        let config: Config = toml::from_str(without).unwrap();
        assert!(config.antispam.enabled);
        assert_eq!(config.antispam.junk_threshold, 5.0);
        assert!(config.antispam.dnsbl.is_empty());
    }

    fn antispam(section: &str) -> AntispamConfig {
        let without = SAMPLE.split("[antispam]").next().unwrap();
        let config: Config = toml::from_str(&format!("{without}\n[antispam]\n{section}")).unwrap();
        config.antispam
    }

    #[test]
    fn antispam_settings_reach_the_filter() {
        let section = antispam(
            "junk_threshold = 4\nreject_threshold = 8.5\n\
             dnsbl = [\"Zen.Example.org.\"]\ndnsbl_action = \"junk\"\n\
             nameservers = [\"127.0.0.1\", \"[::1]:5353\"]\n\
             [antispam.weights]\nNO_DKIM = 0\nHELO_IP = 3.5\n",
        );
        let filter = section.filter("mail.example.org").unwrap();
        assert_eq!(filter.hostname, "mail.example.org");
        assert_eq!(filter.scoring.junk_threshold, 4.0);
        assert_eq!(filter.scoring.reject_threshold, 8.5);
        assert_eq!(filter.dnsbl, ["zen.example.org"]);
        assert_eq!(filter.dnsbl_action, rp_antispam::DnsblAction::Junk);
        let weights = &filter.scoring.weights;
        assert_eq!(weights.get(rp_antispam::Signal::NoDkim), 0.0);
        assert_eq!(weights.get(rp_antispam::Signal::HeloIp), 3.5);
        assert_eq!(weights.get(rp_antispam::Signal::SpfFail), 3.0);
        let servers = section.nameservers().unwrap();
        assert_eq!(servers[0], "127.0.0.1:53".parse().unwrap());
        assert_eq!(servers[1], "[::1]:5353".parse().unwrap());

        assert!(!antispam("enabled = false\n").enabled);

        let defaults = section.defaults("mail.example.org").unwrap();
        assert!(defaults.enabled);
        assert_eq!(defaults.scoring, filter.scoring);
        assert_eq!(
            defaults.blocklists,
            [("zen.example.org".to_owned(), rp_antispam::ListAction::Junk)]
        );
        let off = antispam("enabled = false\n").defaults("h").unwrap();
        assert!(!off.enabled && off.blocklists.is_empty());
    }

    #[test]
    fn antispam_mistakes_are_refused() {
        for section in [
            "junk_threshold = 9\nreject_threshold = 8\n",
            "junk_threshold = 0\n",
            "dnsbl = [\"not a zone\"]\n",
            "[antispam.weights]\nBAYES = 1\n",
            "[antispam.weights]\nNO_DKIM = -1\n",
        ] {
            assert!(antispam(section).filter("h").is_err(), "{section}");
        }
        assert!(
            antispam("nameservers = [\"dns.example\"]\n")
                .nameservers()
                .is_err()
        );
        let without = SAMPLE.split("[antispam]").next().unwrap();
        for section in ["dnsbl_action = \"drop\"\n", "threshold = 5\n"] {
            let text = format!("{without}\n[antispam]\n{section}");
            assert!(toml::from_str::<Config>(&text).is_err(), "{section}");
        }
    }

    #[test]
    fn store_section() {
        let config: Config = toml::from_str(SAMPLE).unwrap();
        assert_eq!(config.store.url, "postgres://rustpost@localhost/rustpost");
        let docker: Config = toml::from_str(DOCKER).unwrap();
        assert_eq!(
            docker.store.url,
            "postgres://rustpost@postgres:5432/rustpost"
        );

        let (head, tail) = SAMPLE.split_once("[store]").unwrap();
        let tail = tail.split_once("[blobs]").unwrap().1;
        let with = |store: &str| format!("{head}[store]\n{store}\n[blobs]{tail}");
        let old = with("kind = \"postgres\"\nurl = \"postgres://db/x\"");
        assert_eq!(
            toml::from_str::<Config>(&old).unwrap().store.url,
            "postgres://db/x"
        );

        let removed = with(&format!(
            "kind = \"{REMOVED_KIND}\"\npath = \"/var/lib/x.db\""
        ));
        let error = toml::from_str::<Config>(&removed).unwrap_err().to_string();
        assert!(error.contains(REMOVED), "{error}");
        let error = toml::from_str::<Config>(&with("path = \"/x.db\"")).unwrap_err();
        assert!(error.to_string().contains(REMOVED), "{error}");
        for bad in [
            "",
            "kind = \"mysql\"\nurl = \"x\"",
            "url = \"x\"\nuser = \"y\"",
        ] {
            assert!(toml::from_str::<Config>(&with(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn blobs_section() {
        let fs = rp_blob::Backend::Fs(rp_blob::FsConfig {
            path: "/var/lib/rustpost/blobs".into(),
        });
        for text in [SAMPLE, DOCKER] {
            let config: Config = toml::from_str(text).unwrap();
            assert_eq!(config.blobs.selected().unwrap(), fs);
        }
        let (head, tail) = SAMPLE.split_once("\n[blobs]\n").unwrap();
        let tail = tail.split_once("\n[tls]\n").unwrap().1;
        let with = |blobs: &str| format!("{head}\n{blobs}\n[tls]\n{tail}");
        // Files from before the choice existed, the live servers' among
        // them, say only `path`.
        let old = with("[blobs]\npath = \"/var/lib/rustpost/blobs\"\n");
        let config: Config = toml::from_str(&old).unwrap();
        assert_eq!(config.blobs.selected().unwrap(), fs);
        let s3 = with(
            "[blobs]\nbackend = \"s3\"\n[blobs.s3]\nbucket = \"mail\"\n\
             endpoint = \"https://s3.example.net\"\naccess_key_id = \"AK\"\n\
             secret_access_key_file = \"/etc/rustpost/s3-secret\"\n",
        );
        let config: Config = toml::from_str(&s3).unwrap();
        assert_eq!(config.blobs.backend_name(), "s3");
        let error = toml::from_str::<Config>(&with("[blobs]\nbackend = \"s3\"\n")).unwrap_err();
        assert!(error.to_string().contains("[blobs.s3]"), "{error}");
        // The rendered section is what the file would say.
        let rendered = with(&config.blobs.render());
        let again: Config = toml::from_str(&rendered).unwrap();
        assert_eq!(again.blobs, config.blobs);
    }

    #[test]
    fn calendar_section() {
        for text in [SAMPLE, DOCKER] {
            let config: Config = toml::from_str(text).unwrap();
            assert!(config.calendar.enabled);
            assert_eq!(config.calendar.default_time_zone, "Etc/UTC");
        }
        let without = SAMPLE.split("[calendar]").next().unwrap();
        assert_ne!(without, SAMPLE, "the example shows the section");
        let config: Config = toml::from_str(without).unwrap();
        assert!(config.calendar.enabled, "on when the section is absent");
        let text = format!(
            "{without}[calendar]\nenabled = false\ndefault_time_zone = \"Europe/Madrid\"\n"
        );
        let config: Config = toml::from_str(&text).unwrap();
        assert!(!config.calendar.enabled);
        assert_eq!(config.calendar.default_time_zone, "Europe/Madrid");
        let text = format!("{without}[calendar]\nzone = \"x\"\n");
        assert!(toml::from_str::<Config>(&text).is_err());
    }

    #[test]
    fn crypto_section() {
        for text in [SAMPLE, DOCKER] {
            let config: Config = toml::from_str(text).unwrap();
            assert!(config.crypto.enabled);
            assert!(!config.crypto.allow_private_fetch);
        }
        let without = SAMPLE.split("[crypto]").next().unwrap();
        assert_ne!(without, SAMPLE, "the example shows the section");
        let config: Config = toml::from_str(without).unwrap();
        assert!(config.crypto.enabled, "on when the section is absent");
        let text = format!(
            "{without}[crypto]\nenabled = false\nallow_private_fetch = true\n\
             nameservers = [\"127.0.0.1:53\"]\nfetch_port = 8443\n"
        );
        let config: Config = toml::from_str(&text).unwrap();
        assert!(!config.crypto.enabled && config.crypto.allow_private_fetch);
        assert_eq!(config.crypto.fetch_port, Some(8443));
        let text = format!("{without}[crypto]\nwkd = true\n");
        assert!(toml::from_str::<Config>(&text).is_err());
    }

    #[test]
    fn mcp_section() {
        for text in [SAMPLE, DOCKER] {
            let config: Config = toml::from_str(text).unwrap();
            assert!(!config.mcp.enabled, "off in the examples");
            assert!(config.mcp().unwrap().is_none());
        }
        let without = SAMPLE.split("[mcp]").next().unwrap();
        assert_ne!(without, SAMPLE, "the example shows the section");
        let config: Config = toml::from_str(without).unwrap();
        assert!(!config.mcp.enabled, "off when the section is absent");
        let url = |text: &str| -> anyhow::Result<String> {
            let config: Config = toml::from_str(text).unwrap();
            Ok(config.mcp()?.expect("enabled").public_url)
        };

        // The default follows the hostname and the HTTPS listener.
        let on = format!("{without}[mcp]\nenabled = true\n");
        assert_eq!(url(&on).unwrap(), "https://mail.example.org");
        let other_port = on.replace("listen = \"0.0.0.0:443\"", "listen = \"[::]:8443\"");
        assert_ne!(other_port, on);
        assert_eq!(url(&other_port).unwrap(), "https://mail.example.org:8443");
        // Given, it is used as it is, in lowercase.
        let given = format!("{on}public_url = \"https://Mail.Example.net:444\"\n");
        assert_eq!(url(&given).unwrap(), "https://mail.example.net:444");

        // Not an origin, or plain HTTP on a server that is not.
        for bad in [
            "https://mail.example.org/",
            "https://mail.example.org/mcp",
            "mail.example.org",
            "http://mail.example.org",
        ] {
            let text = format!("{on}public_url = \"{bad}\"\n");
            let error = url(&text).unwrap_err().to_string();
            assert!(error.contains("public_url"), "{bad}: {error}");
        }
        // The consent page is the webmail's.
        let no_webmail = on.replace("web_root = \"/usr/share/rustpost/webmail\"\n", "");
        assert_ne!(no_webmail, on);
        let error = url(&no_webmail).unwrap_err().to_string();
        assert!(error.contains("web_root"), "{error}");
        let no_http = format!(
            "{}[mcp]\nenabled = true\n",
            SAMPLE.split("[http]").next().unwrap()
        );
        let error = url(&no_http).unwrap_err().to_string();
        assert!(error.contains("[http]"), "{error}");

        // Development: plain HTTP on another port, when the server is.
        let dev = on
            .replace("[http]\n", "[http]\nallow_insecure_http = true\n")
            .replace("listen = \"0.0.0.0:443\"", "listen = \"127.0.0.1:8080\"");
        let tls = dev.find("[tls]").unwrap();
        let after = dev[tls..].find("\n[").unwrap();
        let dev = format!("{}{}", &dev[..tls], &dev[tls + after..]);
        let config: Config = toml::from_str(&dev).unwrap();
        assert!(config.tls.is_none());
        assert_eq!(url(&dev).unwrap(), "http://mail.example.org:8080");
        let given = format!("{dev}public_url = \"http://localhost:8080\"\n");
        assert_eq!(url(&given).unwrap(), "http://localhost:8080");

        let typo = format!("{without}[mcp]\nenabled = true\npublic = \"x\"\n");
        assert!(toml::from_str::<Config>(&typo).is_err());
    }

    #[test]
    fn contacts_section() {
        for text in [SAMPLE, DOCKER] {
            let config: Config = toml::from_str(text).unwrap();
            assert!(config.contacts.enabled && config.contacts.dav_directory);
        }
        let without = SAMPLE.replace("[contacts]\nenabled = true\ndav_directory = true\n", "");
        assert_ne!(without, SAMPLE, "the example shows the section");
        let config: Config = toml::from_str(&without).unwrap();
        assert!(config.contacts.enabled, "on when the section is absent");
        let text = format!("{without}\n[contacts]\nenabled = false\ndav_directory = false\n");
        let config: Config = toml::from_str(&text).unwrap();
        assert!(!config.contacts.enabled && !config.contacts.dav_directory);
        let text = format!("{without}\n[contacts]\ngal = true\n");
        assert!(toml::from_str::<Config>(&text).is_err());
    }

    #[test]
    fn http_section_is_optional() {
        let without = SAMPLE.split("[http]").next().unwrap();
        assert!(toml::from_str::<Config>(without).unwrap().http.is_none());
    }

    #[test]
    fn unknown_keys_are_refused() {
        let text = format!("{SAMPLE}\nnot_a_setting = true\n");
        let error = toml::from_str::<Config>(&text.replace("not_a_setting = true\n", ""));
        assert!(error.is_ok());
        let bad = format!("typo = 1\n{SAMPLE}");
        assert!(toml::from_str::<Config>(&bad).is_err());
    }
}
