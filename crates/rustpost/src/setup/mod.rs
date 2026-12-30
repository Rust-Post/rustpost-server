//! First-run setup (docs/setup.md): the questions, their validation, the
//! live checks and the step that writes the configuration. The browser
//! wizard (`web`) and `rustpost setup --non-interactive` (`cli`) both go
//! through here, so they accept and refuse exactly the same answers.

pub mod cli;
#[cfg(test)]
mod tests;
pub mod web;

use rp_admin_api::{DnsRecord, FieldError};
use rp_blob::{Backend, BlobsConfig, FsConfig, S3Config, Secret};
use rp_mail::Mail;
use rp_mail::admin::{Grant, MAX_PASSWORD_BYTES, MIN_PASSWORD_CHARS, NewUser};
use rp_store_postgres::PostgresStore;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The administrator's password for `rustpost setup --non-interactive`:
/// never a flag, which other users could read in the process list.
pub const PASSWORD_VAR: &str = "RUSTPOST_SETUP_ADMIN_PASSWORD";

const BLOB_PATH: &str = "/var/lib/rustpost/blobs";
const TLS_CERT: &str = "/etc/rustpost/fullchain.pem";
const TLS_KEY: &str = "/etc/rustpost/privkey.pem";
/// The names a generated certificate gets in the configuration directory.
const SELF_SIGNED_CERT: &str = "selfsigned.pem";
const SELF_SIGNED_KEY: &str = "selfsigned-key.pem";
/// The S3 secret the wizard was given, beside the configuration.
const S3_SECRET_FILE: &str = "s3-secret";
const SELF_SIGNED_DAYS: i64 = 365;
/// Let's Encrypt, the default authority (docs/acme.md).
pub const LETS_ENCRYPT: &str = "https://acme-v02.api.letsencrypt.org/directory";
pub const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

/// Where this installation keeps things and which ports it binds: the two
/// shipped sample files, deploy/rustpost.example.toml (`standard`) and
/// deploy/rustpost.docker.toml (`container`, high ports for an
/// unprivileged user; the image sets it).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Layout {
    Standard,
    Container,
}

pub struct Listeners {
    pub smtp: &'static str,
    pub submission: &'static str,
    pub submissions: &'static str,
    pub imap: &'static str,
    pub imaps: &'static str,
    pub managesieve: &'static str,
    pub http: &'static str,
}

impl Layout {
    pub fn listeners(self) -> Listeners {
        match self {
            Self::Standard => Listeners {
                smtp: "0.0.0.0:25",
                submission: "0.0.0.0:587",
                submissions: "0.0.0.0:465",
                imap: "0.0.0.0:143",
                imaps: "0.0.0.0:993",
                managesieve: "0.0.0.0:4190",
                http: "0.0.0.0:443",
            },
            Self::Container => Listeners {
                smtp: "[::]:2525",
                submission: "[::]:1587",
                submissions: "[::]:1465",
                imap: "[::]:1143",
                imaps: "[::]:1993",
                managesieve: "[::]:14190",
                http: "[::]:1443",
            },
        }
    }

    pub fn web_root(self) -> &'static str {
        match self {
            Self::Standard => "/usr/share/rustpost/webmail",
            Self::Container => "/srv/webmail",
        }
    }

    pub fn admin_root(self) -> &'static str {
        match self {
            Self::Standard => "/usr/share/rustpost/admin",
            Self::Container => "/srv/admin",
        }
    }

    /// The database URL to suggest: the compose service, or localhost.
    pub fn store_url(self) -> &'static str {
        match self {
            Self::Standard => "postgres://rustpost@localhost/rustpost",
            Self::Container => "postgres://rustpost@postgres:5432/rustpost",
        }
    }
}

/// What the configuration file says about setup.
pub enum ConfigState {
    /// No file: setup has not run.
    Missing,
    /// `[setup] done = false`: a file prepared for the wizard, whose values
    /// are suggestions.
    NotDone(toml::Table),
    /// Any other file. Setup refuses to run.
    Done,
}

pub fn config_state(path: &Path) -> anyhow::Result<ConfigState> {
    let text = match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(ConfigState::Missing);
        }
        Err(error) => return Err(anyhow::anyhow!("reading {}: {error}", path.display())),
    };
    let table: toml::Table = text
        .parse()
        .map_err(|error| anyhow::anyhow!("parsing {}: {error}", path.display()))?;
    let done = table
        .get("setup")
        .and_then(|setup| setup.get("done"))
        .and_then(toml::Value::as_bool);
    Ok(match done {
        Some(false) => ConfigState::NotDone(table),
        _ => ConfigState::Done,
    })
}

/// Values to offer, from a `done = false` file or the layout.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Defaults {
    pub store_url: String,
    pub hostname: String,
    pub domain: String,
    pub blob_path: String,
    pub tls_cert: String,
    pub tls_key: String,
}

impl Defaults {
    pub fn new(layout: Layout, prepared: Option<&toml::Table>) -> Self {
        let text = |section: Option<&str>, key: &str| {
            let table = match section {
                Some(section) => prepared?.get(section)?.as_table()?,
                None => prepared?,
            };
            table.get(key)?.as_str().map(str::to_owned)
        };
        let hostname = text(None, "hostname")
            .or_else(system_hostname)
            .unwrap_or_default();
        let domain = hostname
            .split_once('.')
            .map(|(_, rest)| rest)
            .filter(|rest| rest.contains('.'))
            .unwrap_or_default()
            .to_owned();
        Self {
            store_url: text(Some("store"), "url").unwrap_or_else(|| layout.store_url().into()),
            hostname,
            domain,
            blob_path: BLOB_PATH.into(),
            tls_cert: text(Some("tls"), "cert").unwrap_or_else(|| TLS_CERT.into()),
            tls_key: text(Some("tls"), "key").unwrap_or_else(|| TLS_KEY.into()),
        }
    }
}

/// This machine's name, when it looks like a fully qualified one.
pub fn system_hostname() -> Option<String> {
    let name = std::env::var("HOSTNAME")
        .ok()
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok())?;
    rp_mail::admin::normalize_domain(name.trim())
}

// The answers, as the wizard posts them and the flags fill them in.

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Answers {
    pub database: DatabaseAnswer,
    pub server: ServerAnswer,
    pub storage: StorageAnswer,
    pub tls: TlsAnswer,
    pub admin: AdminAnswer,
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DatabaseAnswer {
    pub url: String,
}

impl fmt::Debug for DatabaseAnswer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DatabaseAnswer")
            .field("url", &redact_url(&self.url))
            .finish()
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServerAnswer {
    pub hostname: String,
    pub domain: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(
    tag = "backend",
    rename_all = "lowercase",
    rename_all_fields = "camelCase"
)]
pub enum StorageAnswer {
    Fs {
        path: String,
    },
    S3 {
        bucket: String,
        #[serde(default)]
        region: Option<String>,
        #[serde(default)]
        endpoint: Option<String>,
        #[serde(default)]
        prefix: Option<String>,
        #[serde(default)]
        force_path_style: Option<bool>,
        #[serde(default)]
        access_key_id: Option<String>,
        /// Typed into the wizard: written to a file of its own.
        #[serde(default)]
        secret_access_key: Option<Secret>,
        /// An existing file with the secret (`--s3-secret-file`).
        #[serde(default)]
        secret_access_key_file: Option<String>,
    },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(
    tag = "mode",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum TlsAnswer {
    /// A certificate chain and key already on this machine.
    Files { cert: String, key: String },
    /// A certificate generated now, until a real one is installed.
    SelfSigned,
    /// A certificate the server gets from an ACME authority as it starts
    /// (docs/acme.md 11), Let's Encrypt unless `directory` names another.
    Acme {
        #[serde(default)]
        contact: Option<String>,
        #[serde(default)]
        agree_terms: bool,
        #[serde(default)]
        directory: Option<String>,
    },
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AdminAnswer {
    pub email: String,
    pub password: Secret,
    #[serde(default)]
    pub name: Option<String>,
}

/// The answers once valid. `Debug` leaves out the database password.
#[derive(Clone)]
pub struct Plan {
    pub store_url: String,
    pub hostname: String,
    pub domain: String,
    pub storage: Backend,
    /// A secret typed into the wizard, to be written beside the
    /// configuration. Already part of `storage` for the probe.
    pub s3_secret: Option<Secret>,
    pub tls: TlsPlan,
    pub admin_email: String,
    pub admin_name: String,
    pub admin_password: Secret,
}

impl fmt::Debug for Plan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Plan")
            .field("store_url", &redact_url(&self.store_url))
            .field("hostname", &self.hostname)
            .field("domain", &self.domain)
            .field("storage", &self.storage)
            .field("s3_secret", &self.s3_secret)
            .field("tls", &self.tls)
            .field("admin_email", &self.admin_email)
            .field("admin_name", &self.admin_name)
            .field("admin_password", &self.admin_password)
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum TlsPlan {
    Files {
        cert: PathBuf,
        key: PathBuf,
    },
    SelfSigned,
    /// `[tls] managed = true` and ACME settings in the database.
    Acme {
        directory: String,
        /// A `mailto:` URL.
        contact: Option<String>,
    },
}

/// Why a step was refused, as the wizard's API answers it (an RFC 9457
/// problem, shaped like the admin API's) and the command line prints it.
#[derive(Debug, Serialize)]
pub struct Failure {
    #[serde(skip)]
    pub status: u16,
    pub code: &'static str,
    /// The underlying error in English, for the operator; never holds a
    /// secret (see [`redact`]).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub errors: Vec<FieldError>,
}

impl Failure {
    pub fn invalid(errors: Vec<FieldError>) -> Self {
        Self {
            status: 422,
            code: "request.invalid",
            detail: None,
            errors,
        }
    }

    /// A live check that failed: the database, the storage, the TLS files.
    pub fn check(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            status: 422,
            code,
            detail: Some(detail.into()),
            errors: Vec::new(),
        }
    }

    pub fn status(status: u16, code: &'static str, detail: Option<String>) -> Self {
        Self {
            status,
            code,
            detail,
            errors: Vec::new(),
        }
    }

    /// The configuration exists: setup ran already.
    pub fn done() -> Self {
        Self::status(
            409,
            "setup.done",
            Some("the configuration file exists; setup only runs before it does".into()),
        )
    }

    /// Removes `secrets` from the detail.
    fn redacted(mut self, secrets: &[&str]) -> Self {
        self.detail = self.detail.map(|detail| redact(&detail, secrets));
        self
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code)?;
        if let Some(detail) = &self.detail {
            write!(f, ": {detail}")?;
        }
        for error in &self.errors {
            write!(f, "\n  {}: {}", error.field, error.code)?;
        }
        Ok(())
    }
}

impl std::error::Error for Failure {}

/// `text` with every non-empty secret in it replaced.
pub fn redact(text: &str, secrets: &[&str]) -> String {
    let mut out = text.to_owned();
    for secret in secrets.iter().filter(|s| s.len() >= 3) {
        out = out.replace(secret, "<redacted>");
    }
    out
}

/// A database URL with its password, if any, replaced.
pub fn redact_url(url: &str) -> String {
    match password_of(url) {
        Some(password) => url.replacen(&format!(":{password}@"), ":<redacted>@", 1),
        None => url.to_owned(),
    }
}

/// The password of `scheme://user:password@host/...`.
pub fn password_of(url: &str) -> Option<&str> {
    let rest = url.split_once("://")?.1;
    let authority = rest.split(['/', '?']).next()?;
    let userinfo = authority.rsplit_once('@')?.0;
    let password = userinfo.split_once(':')?.1;
    (!password.is_empty()).then_some(password)
}

fn field(field: &str, code: &str) -> FieldError {
    FieldError::new(field, code)
}

fn absolute(value: &str, name: &str, errors: &mut Vec<FieldError>) -> Option<PathBuf> {
    let value = value.trim();
    if value.is_empty() {
        errors.push(field(name, "value.required"));
        None
    } else if !Path::new(value).is_absolute() {
        errors.push(field(name, "path.relative"));
        None
    } else {
        Some(PathBuf::from(value))
    }
}

/// Step 1, without connecting.
pub fn check_database(answer: &DatabaseAnswer) -> Result<String, Failure> {
    let url = answer.url.trim();
    if url.is_empty() {
        return Err(Failure::invalid(vec![field(
            "database.url",
            "value.required",
        )]));
    }
    if !(url.starts_with("postgres://") || url.starts_with("postgresql://")) {
        return Err(Failure::invalid(vec![field("database.url", "url.invalid")]));
    }
    Ok(url.to_owned())
}

/// Step 2.
pub fn check_server(answer: &ServerAnswer) -> Result<(String, String), Failure> {
    let mut errors = Vec::new();
    let hostname = rp_mail::admin::normalize_domain(&answer.hostname);
    if answer.hostname.trim().is_empty() {
        errors.push(field("server.hostname", "value.required"));
    } else if hostname.is_none() {
        errors.push(field("server.hostname", "hostname.invalid"));
    }
    let domain = rp_mail::admin::normalize_domain(&answer.domain);
    if answer.domain.trim().is_empty() {
        errors.push(field("server.domain", "value.required"));
    } else if domain.is_none() {
        errors.push(field("server.domain", "domain.invalid"));
    }
    match (hostname, domain, errors.is_empty()) {
        (Some(hostname), Some(domain), true) => Ok((hostname, domain)),
        _ => Err(Failure::invalid(errors)),
    }
}

/// Step 3, without the probe. Returns the backend and a secret to write.
pub fn check_storage(answer: &StorageAnswer) -> Result<(Backend, Option<Secret>), Failure> {
    match answer {
        StorageAnswer::Fs { path } => {
            let mut errors = Vec::new();
            match absolute(path, "storage.path", &mut errors) {
                Some(path) => Ok((Backend::Fs(FsConfig { path }), None)),
                None => Err(Failure::invalid(errors)),
            }
        }
        StorageAnswer::S3 {
            bucket,
            region,
            endpoint,
            prefix,
            force_path_style,
            access_key_id,
            secret_access_key,
            secret_access_key_file,
        } => {
            if bucket.trim().is_empty() {
                return Err(Failure::invalid(vec![field(
                    "storage.bucket",
                    "value.required",
                )]));
            }
            let blank = |value: &Option<String>| {
                value
                    .as_deref()
                    .map(str::trim)
                    .filter(|v| !v.is_empty())
                    .map(str::to_owned)
            };
            let secret = secret_access_key
                .clone()
                .filter(|secret| !secret.expose().trim().is_empty());
            let config = S3Config {
                bucket: bucket.clone(),
                region: blank(region),
                endpoint: blank(endpoint),
                prefix: blank(prefix),
                force_path_style: *force_path_style,
                access_key_id: blank(access_key_id),
                secret_access_key_file: blank(secret_access_key_file).map(PathBuf::from),
                secret_access_key: secret.clone(),
            };
            let config = config
                .validated()
                .map_err(|error| Failure::check("storage.invalid", error.to_string()))?;
            Ok((Backend::S3(config), secret))
        }
    }
}

/// Step 4, without reading the files.
pub fn check_tls(answer: &TlsAnswer) -> Result<TlsPlan, Failure> {
    match answer {
        TlsAnswer::SelfSigned => Ok(TlsPlan::SelfSigned),
        TlsAnswer::Acme {
            contact,
            agree_terms,
            directory,
        } => {
            let mut errors = Vec::new();
            let directory = directory
                .as_deref()
                .map(str::trim)
                .filter(|d| !d.is_empty())
                .unwrap_or(LETS_ENCRYPT)
                .to_owned();
            let https = directory
                .strip_prefix("https://")
                .and_then(|rest| rest.split(['/', '?', '#']).next())
                .is_some_and(|host| !host.is_empty() && !host.contains(char::is_whitespace));
            if !https {
                errors.push(field("tls.directory", "url.invalid"));
            }
            let contact = match contact.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
                None => None,
                Some(contact) => {
                    let address = contact.strip_prefix("mailto:").unwrap_or(contact);
                    match rp_mail::admin::normalize_mail_address(address) {
                        Some(address) => Some(format!("mailto:{address}")),
                        None => {
                            errors.push(field("tls.contact", "address.invalid"));
                            None
                        }
                    }
                }
            };
            if !agree_terms {
                errors.push(field("tls.agreeTerms", "acme.terms"));
            }
            if errors.is_empty() {
                Ok(TlsPlan::Acme { directory, contact })
            } else {
                Err(Failure::invalid(errors))
            }
        }
        TlsAnswer::Files { cert, key } => {
            let mut errors = Vec::new();
            let cert = absolute(cert, "tls.cert", &mut errors);
            let key = absolute(key, "tls.key", &mut errors);
            match (cert, key) {
                (Some(cert), Some(key)) => Ok(TlsPlan::Files { cert, key }),
                _ => Err(Failure::invalid(errors)),
            }
        }
    }
}

/// Step 5: an address in the mail domain and a password the admin console
/// would accept.
pub fn check_admin(answer: &AdminAnswer, domain: &str) -> Result<(String, String), Failure> {
    let mut errors = Vec::new();
    let email = rp_mail::admin::normalize_mail_address(&answer.email);
    match &email {
        None if answer.email.trim().is_empty() => {
            errors.push(field("admin.email", "value.required"));
        }
        None => errors.push(field("admin.email", "address.invalid")),
        Some(email) if rp_core::domain_of(email) != Some(domain) => {
            errors.push(field("admin.email", "address.domain"));
        }
        Some(_) => {}
    }
    let password = answer.password.expose();
    if password.chars().count() < MIN_PASSWORD_CHARS {
        errors.push(field("admin.password", "password.weak"));
    } else if password.len() > MAX_PASSWORD_BYTES {
        errors.push(field("admin.password", "password.long"));
    }
    let name = answer
        .name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty());
    match (email, errors.is_empty()) {
        (Some(email), true) => {
            let name = name.unwrap_or(email.as_str()).to_owned();
            Ok((email, name))
        }
        _ => Err(Failure::invalid(errors)),
    }
}

/// Every step's validation at once, with all the field errors together.
pub fn plan(answers: &Answers) -> Result<Plan, Failure> {
    /// Field errors are gathered; the first other failure wins.
    #[derive(Default)]
    struct Gathered {
        errors: Vec<FieldError>,
        other: Option<Failure>,
    }
    impl Gathered {
        fn keep<T>(&mut self, result: Result<T, Failure>) -> Option<T> {
            match result {
                Ok(value) => Some(value),
                Err(failure) if failure.errors.is_empty() => {
                    self.other.get_or_insert(failure);
                    None
                }
                Err(failure) => {
                    self.errors.extend(failure.errors);
                    None
                }
            }
        }
    }
    let mut gathered = Gathered::default();
    let store_url = gathered.keep(check_database(&answers.database));
    let server = gathered.keep(check_server(&answers.server));
    let storage = gathered.keep(check_storage(&answers.storage));
    let tls = gathered.keep(check_tls(&answers.tls));
    // Checked against the domain even when the hostname is wrong, so every
    // field error comes back at once.
    let admin = match rp_mail::admin::normalize_domain(&answers.server.domain) {
        Some(domain) => gathered.keep(check_admin(&answers.admin, &domain)),
        None => None,
    };
    let Gathered { errors, other } = gathered;
    if let Some(failure) = other {
        return Err(failure);
    }
    match (store_url, server, storage, tls, admin) {
        (
            Some(store_url),
            Some((hostname, domain)),
            Some((storage, s3_secret)),
            Some(tls),
            Some((admin_email, admin_name)),
        ) if errors.is_empty() => Ok(Plan {
            store_url,
            hostname,
            domain,
            storage,
            s3_secret,
            tls,
            admin_email,
            admin_name,
            admin_password: answers.admin.password.clone(),
        }),
        _ => Err(Failure::invalid(errors)),
    }
}

// The live checks.

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DatabaseReport {
    pub domains: u64,
    pub users: u64,
}

/// Connects, applies the migrations, and counts what is already there.
pub async fn test_database(url: &str) -> Result<(DatabaseReport, Arc<PostgresStore>), Failure> {
    let secrets: Vec<&str> = password_of(url).into_iter().collect();
    let store = PostgresStore::open(url)
        .await
        .map_err(|error| Failure::check("database.failed", error.to_string()).redacted(&secrets))?;
    let store = Arc::new(store);
    let mail = Mail::new(store.clone() as Arc<dyn rp_store::Store>, Arc::new(NoBlobs));
    let totals = mail
        .totals(None)
        .await
        .map_err(|error| Failure::check("database.failed", error.to_string()).redacted(&secrets))?;
    Ok((
        DatabaseReport {
            domains: totals.domains,
            users: totals.users,
        },
        store,
    ))
}

/// Counting needs no blobs.
pub struct NoBlobs;

#[async_trait::async_trait]
impl rp_blob::BlobStore for NoBlobs {
    async fn put(&self, _: rp_core::OrgId, _: Arc<Vec<u8>>) -> rp_blob::Result<rp_core::BlobHash> {
        Err(rp_blob::BlobError::Unsupported)
    }
    async fn get(&self, _: rp_core::OrgId, hash: &rp_core::BlobHash) -> rp_blob::Result<Vec<u8>> {
        Err(rp_blob::BlobError::NotFound(hash.clone()))
    }
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StorageReport {
    pub backend: &'static str,
    pub location: String,
    pub elapsed_ms: u64,
}

/// The probe of docs/storage.md section 3.2.
pub async fn test_storage(backend: &Backend) -> Result<StorageReport, Failure> {
    let secrets: Vec<String> = match backend {
        Backend::S3(s3) => s3
            .secret_access_key
            .iter()
            .map(|s| s.expose().to_owned())
            .collect(),
        Backend::Fs(_) => Vec::new(),
    };
    let secrets: Vec<&str> = secrets.iter().map(String::as_str).collect();
    let probe = rp_blob::check(backend)
        .await
        .map_err(|error| Failure::check("storage.failed", error.to_string()).redacted(&secrets))?;
    Ok(StorageReport {
        backend: probe.backend,
        location: probe.location,
        elapsed_ms: probe.elapsed.as_millis() as u64,
    })
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TlsReport {
    pub self_signed: bool,
    /// The certificate's DNS names.
    pub names: Vec<String>,
    pub covers_hostname: bool,
    /// Unix seconds; absent for a certificate not generated yet.
    pub expires_at: Option<i64>,
    /// ACME: the addresses the hostname resolves to, which the authority
    /// will connect to; empty while it has none (setup may still finish:
    /// the server keeps trying, docs/acme.md 7). Absent for other plans.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub addresses: Option<Vec<String>>,
    /// ACME: the authority's terms of service, when its directory names
    /// them.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub terms_of_service: Option<String>,
}

/// Loads the files as the server will, and says what the certificate
/// covers.
pub fn test_tls(tls: &TlsPlan, hostname: &str) -> Result<TlsReport, Failure> {
    let (cert, key) = match tls {
        TlsPlan::Files { cert, key } => (cert, key),
        TlsPlan::SelfSigned | TlsPlan::Acme { .. } => {
            return Ok(TlsReport {
                self_signed: matches!(tls, TlsPlan::SelfSigned),
                names: vec![hostname.to_owned()],
                covers_hostname: true,
                expires_at: None,
                addresses: None,
                terms_of_service: None,
            });
        }
    };
    rp_net::load_tls(cert, key)
        .map_err(|error| Failure::check("tls.failed", format!("{error:#}")))?;
    let pem = std::fs::read(cert)
        .map_err(|error| Failure::check("tls.failed", format!("{}: {error}", cert.display())))?;
    let chain = rp_crypto::x509::pem_chain(&pem)
        .map_err(|error| Failure::check("tls.failed", error.to_string()))?;
    let leaf = chain
        .first()
        .ok_or_else(|| Failure::check("tls.failed", "the file holds no certificate"))?;
    let names = rp_crypto::x509::dns_names(leaf);
    let expires_at = rp_crypto::x509::ca_facts(leaf).ok().map(|(_, end, _)| end);
    Ok(TlsReport {
        self_signed: false,
        covers_hostname: rp_crypto::x509::names_cover(&names, hostname),
        names,
        expires_at,
        addresses: None,
        terms_of_service: None,
    })
}

/// The live check of an ACME plan: the hostname resolves (the authority
/// connects to it, docs/acme.md 4) and the directory can be read and needs
/// no external account binding, which only the console takes. Other plans
/// are checked by [`test_tls`].
pub async fn test_acme(
    tls: &TlsPlan,
    hostname: &str,
    resolver: &dyn rp_admin_api::DnsResolver,
) -> Result<TlsReport, Failure> {
    let mut report = test_tls(tls, hostname)?;
    let TlsPlan::Acme { directory, .. } = tls else {
        return Ok(report);
    };
    let name = format!("{hostname}.");
    let mut addresses = Vec::new();
    for kind in [rp_admin_api::RecordKind::A, rp_admin_api::RecordKind::Aaaa] {
        let found = resolver.lookup(&name, kind).await.map_err(|error| {
            Failure::check(
                "dns.failed",
                format!("looking {hostname} up failed ({})", error.code()),
            )
        })?;
        addresses.extend(found);
    }
    report.addresses = Some(addresses);
    let client = rp_acme::client::AcmeClient::new()
        .map_err(|error| Failure::check("tls.failed", error.to_string()))?;
    let info = client.directory(directory).await.map_err(|error| {
        Failure::status(
            502,
            "acme.unreachable",
            Some(format!("{directory}: {error}")),
        )
    })?;
    if info.eab_required {
        return Err(Failure::check(
            "acme.eab_required",
            format!(
                "{directory} needs an external account binding: finish with a self-signed \
                 certificate and choose this authority in the admin console"
            ),
        ));
    }
    report.terms_of_service = info.terms_of_service;
    Ok(report)
}

// Finishing.

/// Where the result goes: the configuration file and what this node runs.
#[derive(Clone, Debug)]
pub struct Target {
    pub config: PathBuf,
    pub layout: Layout,
    /// `[http] listen`: the wizard's own address, or the layout's.
    pub http_listen: String,
    pub web_root: Option<PathBuf>,
    pub admin_root: Option<PathBuf>,
}

impl Target {
    pub fn new(config: PathBuf, layout: Layout, http_listen: Option<String>) -> Self {
        let existing = |path: &str| Some(PathBuf::from(path)).filter(|p| p.is_dir());
        Self {
            config,
            layout,
            http_listen: http_listen.unwrap_or_else(|| layout.listeners().http.into()),
            web_root: existing(layout.web_root()),
            admin_root: existing(layout.admin_root()),
        }
    }

    fn dir(&self) -> PathBuf {
        self.config
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .map_or_else(|| PathBuf::from("."), Path::to_path_buf)
    }
}

/// Whether the configuration file can be written where it is expected,
/// which a read-only Docker mount prevents.
pub fn config_writable(target: &Target) -> bool {
    let dir = target.dir();
    if std::fs::create_dir_all(&dir).is_err() {
        return false;
    }
    let probe = dir.join(format!(".rustpost-setup-probe-{}", uuid::Uuid::now_v7()));
    let ok = std::fs::File::create(&probe).is_ok();
    let _ = std::fs::remove_file(&probe);
    ok
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Finished {
    pub config_path: String,
    pub admin_url: String,
    /// False when the account existed already (an earlier attempt).
    pub admin_created: bool,
    /// What to publish for the mail domain (`rustpost dns`).
    pub records: Vec<DnsRecord>,
    /// What to publish for this server: TLSA records for DANE.
    pub server_records: Vec<DnsRecord>,
}

/// Runs every check again, creates the domain and the administrator, and
/// writes the configuration, in that order: the file appears last, so a
/// failure anywhere leaves setup to be run again. `ours` is the address of
/// an administrator an earlier attempt of this process created, which a
/// retry may find in the database.
pub async fn apply(
    plan: &Plan,
    target: &Target,
    ours: &mut Option<String>,
) -> Result<Finished, Failure> {
    if !matches!(
        config_state(&target.config),
        Ok(ConfigState::Missing | ConfigState::NotDone(_))
    ) {
        return Err(Failure::done());
    }
    let (_, store) = test_database(&plan.store_url).await?;
    let mut storage = plan.storage.clone();
    test_storage(&storage).await?;
    test_tls(&plan.tls, &plan.hostname)?;

    let dir = target.dir();
    let failed = |what: &str, error: std::io::Error| {
        Failure::status(
            500,
            "config.unwritable",
            Some(format!("{what} in {}: {error}", dir.display())),
        )
    };
    std::fs::create_dir_all(&dir).map_err(|e| failed("creating the directory", e))?;

    let tls_lines = match &plan.tls {
        TlsPlan::Files { cert, key } => TlsLines::Files {
            cert: cert.clone(),
            key: key.clone(),
        },
        TlsPlan::Acme { .. } => TlsLines::Managed,
        TlsPlan::SelfSigned => {
            let (cert_pem, key_pem) = self_signed(&plan.hostname, SELF_SIGNED_DAYS)
                .map_err(|error| Failure::check("tls.failed", error.to_string()))?;
            let cert = dir.join(SELF_SIGNED_CERT);
            let key = dir.join(SELF_SIGNED_KEY);
            write_private(&key, key_pem.as_bytes()).map_err(|e| failed("writing the key", e))?;
            write_private(&cert, cert_pem.as_bytes())
                .map_err(|e| failed("writing the certificate", e))?;
            TlsLines::Files { cert, key }
        }
    };
    if let (Backend::S3(s3), Some(secret)) = (&mut storage, &plan.s3_secret) {
        let path = dir.join(S3_SECRET_FILE);
        let mut text = secret.expose().to_owned();
        text.push('\n');
        write_private(&path, text.as_bytes()).map_err(|e| failed("writing the S3 secret", e))?;
        s3.secret_access_key = None;
        s3.secret_access_key_file = Some(path);
    }

    let blobs = rp_blob::open(&storage)
        .map_err(|error| Failure::check("storage.failed", error.to_string()))?;
    let tls_store = store.clone();
    let mail = Mail::new(store as Arc<dyn rp_store::Store>, blobs);
    let server_error = |error: &dyn fmt::Display| {
        Failure::status(500, "server.error", Some(error.to_string()))
            .redacted(&[plan.admin_password.expose()])
    };
    match mail.create_domain(&plan.domain).await {
        Ok(_) => {}
        // Already there: an earlier attempt, or a database being reused.
        Err(rp_mail::AdminError::Invalid(errors))
            if errors.iter().any(|e| e.code == "domain.taken") => {}
        Err(error) => return Err(server_error(&format!("{error:?}"))),
    }
    // The DKIM keys are made on first use; making them now puts their
    // records in the list below.
    mail.dkim_dns_records(&plan.domain)
        .await
        .map_err(|error| server_error(&error))?;
    let existing = mail
        .lookup_recipient(&plan.admin_email)
        .await
        .map_err(|error| server_error(&error))?;
    let admin_created = match existing {
        None => {
            mail.add_user(NewUser {
                address: plan.admin_email.clone(),
                display_name: plan.admin_name.clone(),
                password: plan.admin_password.expose().to_owned(),
                quota_bytes: None,
                grants: vec![Grant::server_admin()],
                directory: None,
            })
            .await
            .map_err(|error| match error {
                rp_mail::AdminError::Invalid(errors) => Failure::invalid(
                    errors
                        .iter()
                        .map(|e| FieldError::new(format!("admin.{}", e.field), e.code))
                        .collect(),
                ),
                other => server_error(&format!("{other:?}")),
            })?;
            *ours = Some(plan.admin_email.clone());
            true
        }
        Some(_) if ours.as_deref() == Some(plan.admin_email.as_str()) => false,
        Some(_) => {
            return Err(Failure::invalid(vec![FieldError::new(
                "admin.email",
                "address.taken",
            )]));
        }
    };

    // ACME: the settings go in the database, before the file that points
    // the server at them. The certificate is ordered when it starts.
    if let TlsPlan::Acme { directory, contact } = &plan.tls {
        use rp_store::Store;
        let update = rp_store::tls::TlsSettingsUpdate {
            source: rp_store::tls::CertSource::Acme,
            directory_url: Some(directory.clone()),
            contact: contact.clone(),
            eab: rp_store::tls::EabUpdate::Clear,
            challenge: rp_store::tls::ChallengeKind::TlsAlpn01,
            key_type: rp_store::tls::KeyType::EcdsaP256,
            names: Vec::new(),
            expected_epoch: rp_store::tls::ExpectedEpoch::Any,
            account_credentials: None,
        };
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        tls_store
            .tls()
            .put_tls_settings(update, now)
            .await
            .map_err(|error| server_error(&error))?;
    }

    let text = render_config(plan, target, &BlobsConfig::new(storage), &tls_lines);
    write_private(&target.config, text.as_bytes())
        .map_err(|e| failed("writing the configuration", e))?;

    // With files the DNS records name the certificate's key and names; a
    // managed install has no certificate yet.
    let (certificates, cert) = match &tls_lines {
        TlsLines::Files { cert, key } => (
            rp_net::CertStore::from_files(cert, key)
                .ok()
                .map(std::sync::Arc::new),
            Some(cert.clone()),
        ),
        TlsLines::Managed => (None, None),
    };
    let admin = rp_admin_api::Admin::new(mail.clone(), &plan.hostname)
        .with_certificates(certificates, cert);
    let records = admin
        .domain_dns_records(&plan.domain)
        .await
        .map_err(|code| server_error(&code))?
        .unwrap_or_default();
    let server_records = admin
        .server_dns_records()
        .await
        .map_err(|why| server_error(&why))?;
    let https_port = match target.layout {
        Layout::Standard => target
            .http_listen
            .rsplit_once(':')
            .map(|(_, port)| port)
            .filter(|port| *port != "443")
            .map(|port| format!(":{port}"))
            .unwrap_or_default(),
        Layout::Container => String::new(),
    };
    Ok(Finished {
        config_path: target.config.display().to_string(),
        admin_url: format!("https://{}{https_port}/admin/", plan.hostname),
        admin_created,
        records,
        server_records,
    })
}

/// A TOML string.
fn quote(value: &str) -> String {
    toml::Value::String(value.to_owned()).to_string()
}

fn quote_path(path: &Path) -> String {
    quote(&path.to_string_lossy())
}

/// What `[tls]` says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TlsLines {
    Files {
        cert: PathBuf,
        key: PathBuf,
    },
    /// `managed = true`: the database holds the certificate.
    Managed,
}

/// The configuration file: the values asked for, the layout's listeners,
/// and nothing that has a good default.
pub fn render_config(plan: &Plan, target: &Target, blobs: &BlobsConfig, tls: &TlsLines) -> String {
    let l = target.layout.listeners();
    let mut http = format!("[http]\nlisten = {}\n", quote(&target.http_listen));
    if let Some(root) = &target.web_root {
        http.push_str(&format!("web_root = {}\n", quote_path(root)));
    }
    if let Some(root) = &target.admin_root {
        http.push_str(&format!("admin_root = {}\n", quote_path(root)));
    }
    let password_note = if password_of(&plan.store_url).is_some() {
        "# The URL holds the database password, so this file is readable by its\n\
         # owner only. Without a password in it, PGPASSWORD is read instead.\n"
    } else {
        "# No password in the URL: the server reads PGPASSWORD from its\n\
         # environment.\n"
    };
    format!(
        "# Written by RustPost's first-run setup ({layout} layout). \
         deploy/rustpost.example.toml\n\
         # explains every setting; what is not here has its default.\n\
         hostname = {hostname}\n\
         \n\
         {password_note}\
         [store]\n\
         url = {url}\n\
         \n\
         # Message bodies (docs/storage.md).\n\
         {blobs}\
         \n\
         [tls]\n\
         {tls}\
         \n\
         [smtp]\n\
         listen = {smtp}\n\
         \n\
         [submission]\n\
         listen = {submission}\n\
         tls_listen = {submissions}\n\
         \n\
         [imap]\n\
         listen = {imap}\n\
         tls_listen = {imaps}\n\
         \n\
         [managesieve]\n\
         listen = {managesieve}\n\
         \n\
         {http}",
        layout = match target.layout {
            Layout::Standard => "standard",
            Layout::Container => "container",
        },
        hostname = quote(&plan.hostname),
        url = quote(&plan.store_url),
        blobs = blobs.render(),
        tls = match tls {
            TlsLines::Files { cert, key } =>
                format!("cert = {}\nkey = {}\n", quote_path(cert), quote_path(key)),
            TlsLines::Managed => "# The certificate is in the database: see the admin console's\n\
                 # Certificates page (docs/acme.md).\nmanaged = true\n"
                .to_owned(),
        },
        smtp = quote(l.smtp),
        submission = quote(l.submission),
        submissions = quote(l.submissions),
        imap = quote(l.imap),
        imaps = quote(l.imaps),
        managesieve = quote(l.managesieve),
    )
}

/// Writes a file readable by its owner only, atomically: a temporary file
/// beside it, fsync, rename, fsync of the directory.
pub fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write;

    let dir = path
        .parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = dir.join(format!(".{name}.tmp-{}", uuid::Uuid::now_v7()));
    let result = (|| {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        drop(file);
        std::fs::rename(&tmp, path)?;
        std::fs::File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// A certificate for `hostname`, valid from yesterday for `days` days, and
/// its key, both PEM.
pub fn self_signed(hostname: &str, days: i64) -> anyhow::Result<(String, String)> {
    let key = rcgen::KeyPair::generate()?;
    let mut params = rcgen::CertificateParams::new(vec![hostname.to_owned()])?;
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::days(1);
    params.not_after = now + time::Duration::days(days);
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, hostname);
    let cert = params.self_signed(&key)?;
    Ok((cert.pem(), key.serialize_pem()))
}
