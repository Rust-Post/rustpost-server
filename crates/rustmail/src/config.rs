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
    #[serde(default)]
    pub imap: ImapConfig,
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
pub struct ImapConfig {
    pub listen: Option<String>,
    pub tls_listen: Option<String>,
    /// For tests on loopback only.
    #[serde(default)]
    pub allow_plaintext_auth: bool,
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

    #[test]
    fn example_config_parses() {
        let config: Config = toml::from_str(SAMPLE).unwrap();
        assert_eq!(config.hostname, "mail.example.org");
        assert!(!config.imap.allow_plaintext_auth);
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
