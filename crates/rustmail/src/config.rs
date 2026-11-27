//! Bootstrap configuration. Only what a node needs before it can reach the
//! database belongs here; everything else moves to the store.

use anyhow::Context;
use serde::Deserialize;
use std::path::{Path, PathBuf};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub hostname: String,
    pub store: StoreConfig,
    pub blobs: BlobConfig,
    pub tls: Option<TlsConfig>,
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
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase", deny_unknown_fields)]
pub enum StoreConfig {
    Sqlite { path: PathBuf },
    Postgres { url: String },
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlobConfig {
    pub path: PathBuf,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TlsConfig {
    pub cert: PathBuf,
    pub key: PathBuf,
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

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImapConfig {
    pub listen: Option<String>,
    pub tls_listen: Option<String>,
    /// For tests on loopback only.
    #[serde(default)]
    pub allow_plaintext_auth: bool,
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
}

impl Config {
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let text =
            std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = include_str!("../../../deploy/rustmail.example.toml");
    const DOCKER: &str = include_str!("../../../deploy/rustmail.docker.toml");

    #[test]
    fn example_config_parses() {
        let config: Config = toml::from_str(SAMPLE).unwrap();
        assert_eq!(config.hostname, "mail.example.org");
        assert!(!config.imap.allow_plaintext_auth);
        let http = config.http.unwrap();
        assert_eq!(http.listen, "0.0.0.0:443");
        assert!(!http.allow_insecure_http);
        assert_eq!(
            http.admin_root.unwrap(),
            Path::new("/usr/share/rustmail/admin")
        );
    }

    #[test]
    fn outbound_sections() {
        let config: Config = toml::from_str(SAMPLE).unwrap();
        assert_eq!(config.submission.listen.as_deref(), Some("0.0.0.0:587"));
        assert_eq!(config.submission.tls_listen.as_deref(), Some("0.0.0.0:465"));
        assert!(config.outbound.queue_worker);
        assert!(config.outbound.smarthosts.is_empty());

        let docker: Config = toml::from_str(DOCKER).unwrap();
        assert_eq!(docker.submission.listen.as_deref(), Some("0.0.0.0:1587"));
        assert_eq!(
            docker.submission.tls_listen.as_deref(),
            Some("0.0.0.0:1465")
        );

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
        assert_eq!(http.listen, "0.0.0.0:1443");
        assert_eq!(http.web_root.unwrap(), Path::new("/srv/webmail"));
        assert_eq!(http.admin_root.unwrap(), Path::new("/srv/admin"));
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
