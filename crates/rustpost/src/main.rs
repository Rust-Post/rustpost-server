//! The `rustpost` binary. Every role runs in this one process.

mod acme;
mod blobs;
mod config;
mod directory;
mod doctor;
mod models;
mod setup;
mod spam;
mod spam_bayes;
mod sts;

use anyhow::{Context, bail};
use clap::{Parser, Subcommand};
use config::{Config, SmarthostTls};
use rp_blob::BlobStore;
use rp_mail::admin::Grant;
use rp_mail::{AdminError, Mail, MemoryRateLimiter, OutboundPolicy};
use rp_store::Store;
use rp_store_postgres::PostgresStore;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::task::JoinSet;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;

/// Expired rows are harmless (lookups check both expiries), so cleanup
/// only has to keep the table from growing.
const SESSION_CLEANUP_EVERY: Duration = Duration::from_secs(15 * 60);
/// Uploads expire after a day, so an hour late is soon enough.
const UPLOAD_CLEANUP_EVERY: Duration = Duration::from_secs(3600);
/// Authorization codes live a minute and access tokens an hour
/// (docs/mcp.md 4.7).
const OAUTH_CLEANUP_EVERY: Duration = Duration::from_secs(15 * 60);
/// Traces are kept for days, so an hour late is soon enough.
const TRACE_CLEANUP_EVERY: Duration = Duration::from_secs(3600);
/// How often the scheduling queues are looked at. Rows wait at most this
/// long after the change that wrote them.
const CALENDAR_WORK_EVERY: Duration = Duration::from_secs(5);
/// Calendar tombstones are kept for 30 days; an hour late is soon enough.
const CALENDAR_PURGE_EVERY: Duration = Duration::from_secs(3600);
/// How often the Autocrypt inbox is looked at.
const CRYPTO_WORK_EVERY: Duration = Duration::from_secs(5);
/// The crypto purge is daily (docs/crypto.md 2.6); its lease lets one node
/// at a time do it.
const CRYPTO_PURGE_EVERY: Duration = Duration::from_secs(24 * 3600);
/// How often the directory's token index is brought up to date, and how
/// many entries one round takes (docs/contacts.md 2.9).
const DIRECTORY_INDEX_EVERY: Duration = Duration::from_secs(10);
const DIRECTORY_INDEX_BATCH: usize = 500;
/// Contact tombstones and old recent recipients; hourly.
const CONTACTS_PURGE_EVERY: Duration = Duration::from_secs(3600);
/// How often "run on a folder" jobs are looked for.
const SIEVE_RUNS_EVERY: Duration = Duration::from_secs(5);
/// Reply records, counters and finished runs: hourly (docs/sieve.md 2.7).
const SIEVE_PURGE_EVERY: Duration = Duration::from_secs(3600);
/// Connections the AI node endpoint holds at once: one per request of a
/// node without models in flight; the model's own bound is
/// `classify.maxConcurrent`.
const AI_NODE_CONNECTIONS: usize = 256;
/// Connections the HTTP-01 listener holds at once (docs/acme.md 3.2).
const ACME_HTTP_CONNECTIONS: usize = 256;

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

/// The calendar workers: the scheduling outbox and the iMIP inbox (both
/// lease their rows, so any number of nodes may run them).
async fn calendar_workers(
    calendars: rp_calendar::Calendars,
    hostname: String,
) -> anyhow::Result<()> {
    let node = format!("{hostname}/{}", std::process::id());
    let mut tick = tokio::time::interval(CALENDAR_WORK_EVERY);
    loop {
        tick.tick().await;
        match calendars.run_sched_outbox(&node).await {
            Ok(0) => {}
            Ok(sent) => tracing::info!(sent, "scheduling messages delivered"),
            Err(error) => tracing::warn!(%error, "scheduling outbox failed"),
        }
        match calendars.run_imip_inbox(&node).await {
            Ok(0) => {}
            Ok(done) => tracing::info!(done, "invitations by email processed"),
            Err(error) => tracing::warn!(%error, "iMIP inbox failed"),
        }
    }
}

/// The Autocrypt inbox worker (rows are leased, so any number of nodes may
/// run it).
async fn crypto_workers(crypto: rp_crypto::Crypto, hostname: String) -> anyhow::Result<()> {
    let node = format!("{hostname}/{}", std::process::id());
    let mut tick = tokio::time::interval(CRYPTO_WORK_EVERY);
    loop {
        tick.tick().await;
        match crypto.run_inbox(&node).await {
            Ok(0) => {}
            Ok(done) => tracing::debug!(done, "autocrypt messages processed"),
            Err(error) => tracing::warn!(%error, "autocrypt inbox failed"),
        }
    }
}

/// Runs queued "run on a folder" jobs (leased per row, so every node may)
/// and purges filter bookkeeping under the `sieve-purge` job lease.
async fn sieve_workers(mail: Mail, hostname: String) -> anyhow::Result<()> {
    let node = format!("{hostname}/{}", std::process::id());
    let mut tick = tokio::time::interval(SIEVE_RUNS_EVERY);
    let mut last_purge = 0;
    loop {
        tick.tick().await;
        match mail.run_sieve_jobs(&node).await {
            Ok(0) => {}
            Ok(jobs) => tracing::info!(jobs, "rules run on folders"),
            Err(error) => tracing::warn!(%error, "running rules on folders failed"),
        }
        let now = unix_now();
        if now - last_purge >= SIEVE_PURGE_EVERY.as_secs() as i64 {
            last_purge = now;
            match mail.purge_sieve(&node, now).await {
                Ok(0) => {}
                Ok(removed) => tracing::info!(removed, "old mail filter records deleted"),
                Err(error) => tracing::warn!(%error, "deleting old mail filter records failed"),
            }
        }
    }
}

/// The crypto purge: expired caches, finished inbox rows, stale WKD rows,
/// and directory publication left over.
async fn purge_crypto(crypto: rp_crypto::Crypto) -> anyhow::Result<()> {
    let mut tick = tokio::time::interval(CRYPTO_PURGE_EVERY);
    loop {
        tick.tick().await;
        match crypto.purge(unix_now()).await {
            Ok(0) => {}
            Ok(removed) => tracing::info!(removed, "old crypto rows deleted"),
            Err(error) => tracing::warn!(%error, "the crypto purge failed"),
        }
    }
}

/// The crypto domain, with what `[crypto]` and the TLS certificate say.
async fn open_crypto(
    config: &Config,
    mail: &Mail,
    postgres: Arc<PostgresStore>,
    contacts: Option<&rp_contacts::Contacts>,
) -> anyhow::Result<rp_crypto::Crypto> {
    let section = &config.crypto;
    let mut crypto = rp_crypto::Config::new(&config.hostname);
    crypto.allow_private_fetch = section.allow_private_fetch;
    crypto.fetch_port = section.fetch_port;
    if let Some(keyserver) = &section.keyserver {
        crypto.keyserver = keyserver.clone();
    }
    for path in &section.fetch_roots {
        let pem = std::fs::read(path)
            .with_context(|| format!("[crypto] fetch_roots: reading {}", path.display()))?;
        let roots = rp_crypto::x509::pem_chain(&pem)
            .map_err(|error| anyhow::anyhow!("[crypto] fetch_roots {}: {error}", path.display()))?;
        crypto.fetch_roots.extend(
            roots
                .into_iter()
                .map(rustls_pki_types::CertificateDer::from),
        );
    }
    if !section.nameservers.is_empty() {
        let servers = section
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
    // Lookups must never reach this server itself (docs/crypto.md 4.3).
    if let Ok(addresses) = tokio::net::lookup_host((config.hostname.as_str(), 0)).await {
        crypto.own_addresses = addresses.map(|a| a.ip()).collect();
    }
    if section.allow_private_fetch {
        tracing::warn!(
            "[crypto] allow_private_fetch is on: key lookups may reach internal addresses"
        );
    }
    let store: Arc<dyn rp_store::CryptoStore> = postgres;
    // Contacts and the directory through the seam of docs/crypto.md 3.4;
    // without contacts, lookups say `contacts: unavailable` and directory
    // publication waits (keys stay unsynced for the purge).
    let directory: Arc<dyn rp_crypto::Directory> = match contacts {
        Some(contacts) => Arc::new(directory::ContactsDirectory(contacts.clone())),
        None => Arc::new(rp_crypto::directory::Unavailable),
    };
    Ok(rp_crypto::Crypto::new(store, mail.clone(), crypto)?.with_directory(directory))
}

/// The addresses of this server that client documents are never fetched
/// from: the hostname's, and those of the `[mcp] public_url` host that are
/// assigned to this machine (another name for it on another address).
/// Other addresses of the public_url host are a CDN or shared proxy in
/// front, which answers for unrelated sites at the same addresses:
/// refusing them would refuse those sites' client documents, and a fetch
/// through them reaches only the public face anyone reaches. A name that
/// does not resolve adds nothing and does not stop the start, as for key
/// lookups.
async fn mcp_own_addresses(hostname: &str, public_url: &str) -> Vec<std::net::IpAddr> {
    let public = match rp_http::public_url_host(public_url) {
        Some(host) => resolve_all(&host).await,
        None => Vec::new(),
    };
    own_addresses(resolve_all(hostname).await, public, is_local_address)
}

/// [`mcp_own_addresses`] once the names are resolved, with the test for an
/// address of this machine given: what the host's resolver and interfaces
/// answer is then up to the tests, which cover every case on any host.
fn own_addresses(
    hostname: Vec<std::net::IpAddr>,
    public_url: Vec<std::net::IpAddr>,
    is_local: impl Fn(std::net::IpAddr) -> bool,
) -> Vec<std::net::IpAddr> {
    let mut addresses = hostname;
    for address in public_url {
        if is_local(address) && !addresses.contains(&address) {
            addresses.push(address);
        }
    }
    addresses
}

/// The addresses `host` resolves to, each once; none if it does not.
async fn resolve_all(host: &str) -> Vec<std::net::IpAddr> {
    let mut addresses = Vec::new();
    if let Ok(found) = tokio::net::lookup_host((host, 0)).await {
        for address in found.map(|found| found.ip()) {
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
    }
    addresses
}

/// Whether `address` is assigned to an interface of this machine: only
/// then can a socket be bound to it. Binding a UDP socket sends nothing.
/// A Linux host with `ip_nonlocal_bind` set binds any address, so there a
/// bind proves nothing and no address counts (docs/mcp.md 4.2): counting
/// every one would refuse the CDN in front again.
fn is_local_address(address: std::net::IpAddr) -> bool {
    proves_local(address, binds_any_address(address), |address| {
        std::net::UdpSocket::bind((address, 0)).is_ok()
    })
}

/// Whether `binds` taking `address` proves it is this machine's: never on
/// a host that binds any address (`binds_any`), where it takes them all.
/// The bind is given so that tests can model either kind of host on any.
fn proves_local(
    address: std::net::IpAddr,
    binds_any: bool,
    binds: impl Fn(std::net::IpAddr) -> bool,
) -> bool {
    !binds_any && binds(address)
}

/// Whether this host lets a socket bind any address of `address`'s family
/// (Linux `ip_nonlocal_bind`, common on keepalived and Kubernetes nodes).
fn binds_any_address(address: std::net::IpAddr) -> bool {
    let family = if address.is_ipv4() { "ipv4" } else { "ipv6" };
    std::fs::read_to_string(format!("/proc/sys/net/{family}/ip_nonlocal_bind"))
        .is_ok_and(|setting| setting.trim() != "0")
}

/// The certificate every TLS listener serves (docs/acme.md 5.3), and
/// what the autoconfig answers and the admin DNS checks read; `None`
/// without `[tls]`.
///
/// `[tls]` names files: they are read once, here, and served until the
/// process ends. The managed mode (`[tls] managed = true`, docs/acme.md 1)
/// builds the store here instead, from the database's current certificate,
/// and the ACME controller installs into it (`CertStore::install_pem`).
fn cert_store(config: &Config) -> anyhow::Result<Option<Arc<rp_net::CertStore>>> {
    let Some(tls) = &config.tls else {
        return Ok(None);
    };
    let store = rp_net::CertStore::from_files(&tls.cert, &tls.key)?.with_hostname(&config.hostname);
    Ok(Some(Arc::new(store)))
}

/// The `[tls] cert` file, which the DNS check reads again for the next
/// key's TLSA entry (docs/dane.md 5).
fn tls_cert_path(config: &Config) -> Option<PathBuf> {
    config.tls.as_ref().map(|tls| tls.cert.clone())
}

/// Deletes old calendar tombstones and finished queue rows. Idempotent, so
/// every node may run it.
async fn purge_calendars(calendars: rp_calendar::Calendars) -> anyhow::Result<()> {
    let mut tick = tokio::time::interval(CALENDAR_PURGE_EVERY);
    loop {
        tick.tick().await;
        match calendars.purge(unix_now()).await {
            Ok(0) => {}
            Ok(removed) => tracing::info!(removed, "old calendar tombstones deleted"),
            Err(error) => tracing::warn!(%error, "deleting old calendar tombstones failed"),
        }
    }
}

/// The directory's token job. Idempotent, so every node runs it.
async fn index_directory(contacts: rp_contacts::Contacts) -> anyhow::Result<()> {
    let mut tick = tokio::time::interval(DIRECTORY_INDEX_EVERY);
    loop {
        tick.tick().await;
        loop {
            match contacts.index_directory(DIRECTORY_INDEX_BATCH).await {
                Ok(n) if n == DIRECTORY_INDEX_BATCH => continue,
                Ok(_) => break,
                Err(error) => {
                    tracing::warn!(%error, "indexing the directory failed");
                    break;
                }
            }
        }
    }
}

/// Deletes old contact tombstones and recent recipients. Idempotent.
async fn purge_contacts(contacts: rp_contacts::Contacts) -> anyhow::Result<()> {
    let mut tick = tokio::time::interval(CONTACTS_PURGE_EVERY);
    loop {
        tick.tick().await;
        match contacts.purge(unix_now()).await {
            Ok(0) => {}
            Ok(removed) => tracing::info!(removed, "old contact tombstones deleted"),
            Err(error) => tracing::warn!(%error, "deleting old contact tombstones failed"),
        }
    }
}

/// The mail domain's bus, for the contacts domain: one bus for everything
/// an account holds.
struct MailBus(Mail);

impl rp_bus::Bus for MailBus {
    fn publish(&self, account: rp_core::AccountId) {
        self.0.publish(account);
    }

    fn subscribe(&self, account: rp_core::AccountId) -> rp_bus::Subscription {
        self.0.subscribe(account)
    }
}

/// Deletes message traces older than `retention`, now and then every
/// [`TRACE_CLEANUP_EVERY`]. Every node runs this; the job's lease in the
/// database lets one of them at a time do the work.
async fn expire_traces(mail: Mail, hostname: String, retention: Duration) -> anyhow::Result<()> {
    let node = format!("{hostname}/{}", std::process::id());
    let retention = i64::try_from(retention.as_secs()).unwrap_or(i64::MAX);
    // Shorter than the interval, so a node that died does not hold the job.
    let lease = i64::try_from(TRACE_CLEANUP_EVERY.as_secs() / 2).unwrap_or(1800);
    loop {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        match mail
            .purge_traces(&node, now.saturating_sub(retention), lease)
            .await
        {
            Ok(0) => {}
            Ok(traces) => tracing::info!(traces, "deleted old message traces"),
            Err(error) => tracing::warn!(%error, "deleting old message traces failed"),
        }
        tokio::time::sleep(TRACE_CLEANUP_EVERY).await;
    }
}

#[derive(Parser)]
#[command(version, about = "RustPost mail server")]
struct Cli {
    /// Path to the configuration file
    #[arg(long, short, env = "RUSTPOST_CONFIG", default_value = "rustpost.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Top,
}

#[derive(Subcommand)]
enum Top {
    /// Run the mail server. Without a configuration file (or with one
    /// that says [setup] done = false) it starts the setup wizard instead:
    /// HTTPS only, with a one-time link in the log (docs/setup.md)
    Serve(setup::cli::WizardArgs),
    /// First-run setup: the browser wizard, exiting when done, or with
    /// --non-interactive every answer from flags and the environment
    Setup(Box<setup::cli::SetupArgs>),
    /// Manage mail domains
    #[command(subcommand)]
    Domain(DomainCommand),
    /// Manage users
    #[command(subcommand)]
    User(UserCommand),
    /// Manage administrator roles
    #[command(subcommand)]
    Admin(AdminCommand),
    /// Print the DNS records a domain and this server should publish,
    /// TLSA included; with --check, look them up and say how each stands
    Dns {
        domain: String,
        #[arg(long)]
        check: bool,
    },
    /// Look the installation over: configuration, database, certificate,
    /// storage, ports, port 25 out and DNS, with what to do about each
    /// problem. Exits with 1 when something is broken (docs/doctor.md)
    Doctor(doctor::DoctorArgs),
    /// Check or move the message store (docs/storage.md)
    #[command(subcommand)]
    Blobs(BlobsCommand),
    /// The content filter: train its classifier, show what it learned
    #[command(subcommand)]
    Antispam(spam_bayes::AntispamCommand),
    /// The content filter's local models (docs/classify.md)
    #[command(subcommand)]
    Models(ModelsCommand),
    /// The server's certificate in the database (docs/acme.md)
    #[command(subcommand)]
    Tls(TlsCommand),
}

#[derive(Subcommand)]
enum TlsCommand {
    /// Store a certificate and its key (PEM files) in the database as the
    /// uploaded certificate, its key the current one: what a server with
    /// [tls] managed = true serves, and the key a later ACME order keeps.
    /// The way from [tls] files to managed (docs/acme.md 1)
    Import {
        /// The certificate chain, server certificate first
        #[arg(long)]
        cert: PathBuf,
        /// Its private key
        #[arg(long)]
        key: PathBuf,
        /// Replace the key of a certificate already in the database even
        /// though a TLSA record names it
        #[arg(long)]
        confirm_key_change: bool,
    },
}

#[derive(Subcommand)]
enum ModelsCommand {
    /// Download a model from Hugging Face into <DIR>/<name>, checking
    /// every file's SHA-256 (the server never downloads anything itself)
    Fetch {
        /// e.g. Horizon-Labs/phishing-scam-detector-base
        id: String,
        /// The model directory (classify.modelDir)
        dir: PathBuf,
        /// A branch, tag or commit
        #[arg(long, default_value = "main")]
        revision: String,
        /// onnx/model.onnx (fp32, twice the memory) instead of the
        /// quantized graph
        #[arg(long)]
        full: bool,
    },
}

#[derive(Subcommand)]
enum BlobsCommand {
    /// Write, read back and delete a probe in a blob backend: the one
    /// [blobs] backend selects, or the one named
    Check {
        /// fs or s3: the [blobs.fs] or [blobs.s3] section of the
        /// configuration file
        #[arg(long)]
        backend: Option<String>,
    },
    /// Copy every blob the database refers to from the backend in use to
    /// another one, checking each copy. Safe to interrupt and run again;
    /// the source is never changed
    Migrate {
        /// The target: fs or s3, from the same configuration file (add its
        /// [blobs.fs] or [blobs.s3] section first), or the backend of
        /// --to-config
        #[arg(long)]
        to: Option<String>,
        /// A TOML file whose [blobs] section describes the target
        #[arg(long)]
        to_config: Option<PathBuf>,
        /// Blobs copied at the same time
        #[arg(long, default_value_t = 8)]
        concurrency: usize,
        /// Also read back blobs already in the target, and copy again those
        /// that are damaged there
        #[arg(long)]
        verify_existing: bool,
    },
}

#[derive(Subcommand)]
enum DomainCommand {
    /// Add a domain, creating an organization for it
    Add { domain: String },
    /// Print the DKIM records to publish for a domain
    Dkim { domain: String },
}

#[derive(Subcommand)]
enum UserCommand {
    /// Add a user. The password is read from RUSTPOST_PASSWORD
    Add {
        address: String,
        #[arg(long)]
        name: Option<String>,
        /// Make the user a server administrator
        #[arg(long)]
        admin: bool,
    },
}

#[derive(Subcommand)]
enum AdminCommand {
    /// Grant server_admin, or domain_admin of one domain with --domain
    Grant {
        address: String,
        #[arg(long)]
        domain: Option<String>,
    },
    /// Revoke server_admin, or domain_admin of one domain with --domain
    Revoke {
        address: String,
        #[arg(long)]
        domain: Option<String>,
    },
}

fn grant_for(domain: Option<&str>) -> Grant {
    match domain {
        Some(domain) => Grant::domain_admin(
            &rp_mail::admin::normalize_domain(domain).unwrap_or_else(|| domain.to_owned()),
        ),
        None => Grant::server_admin(),
    }
}

fn describe(grant: &Grant) -> String {
    if grant.scope == rp_mail::admin::SCOPE_ALL {
        grant.role.clone()
    } else {
        format!("{} of {}", grant.role, grant.scope)
    }
}

/// A record as a zone file line. TXT values are quoted, in strings of at
/// most 255 bytes; a record without a value (DNSSEC, which the zone's
/// signer produces) is a comment saying what to do.
/// What goes to the console also goes to a ring buffer in memory, which
/// the admin console's log page reads (per node, not durable).
fn init_logs(hostname: &str) -> rp_admin_api::LogBuffer {
    let logs = rp_admin_api::LogBuffer::new(hostname, rp_admin_api::DEFAULT_LOG_LINES);
    tracing_subscriber::registry()
        .with(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .with(tracing_subscriber::fmt::layer())
        .with(logs.layer())
        .init();
    logs
}

fn zone_line(record: &rp_admin_api::DnsRecord) -> String {
    let rp_admin_api::DnsRecord {
        kind, name, value, ..
    } = record;
    match *kind {
        "DS" => format!(
            "; {name} DS: sign the zone with DNSSEC and publish its DS record at the parent"
        ),
        "TXT" => {
            let strings: Vec<String> = value
                .as_bytes()
                .chunks(255)
                .map(|chunk| format!("\"{}\"", String::from_utf8_lossy(chunk)))
                .collect();
            format!("{name} TXT {}", strings.join(" "))
        }
        _ => format!("{name} {kind} {value}"),
    }
}

/// `rustpost dns`: the records to publish, or with `check` how they stand.
/// `rustpost tls import` (docs/acme.md 1).
async fn import_certificate(
    config: &Config,
    cert: &std::path::Path,
    key: &std::path::Path,
    confirm_key_change: bool,
) -> anyhow::Result<()> {
    let read = |path: &std::path::Path| {
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))
    };
    let (cert_pem, key_pem) = (read(cert)?, read(key)?);
    let (mail, postgres, _) = open_stores(config).await?;
    let admin = rp_admin_api::Admin::new(mail, &config.hostname).with_tls_store(postgres);
    let generation = admin
        .import_certificate(&cert_pem, &key_pem, confirm_key_change)
        .await
        .map_err(|why| anyhow::anyhow!("the certificate was not imported: {why}"))?;
    println!("imported the certificate as generation {generation}");
    if !config.tls_managed {
        println!(
            "to serve it: replace cert and key in [tls] with managed = true and restart \
             (docs/acme.md 1)"
        );
    }
    Ok(())
}

async fn print_dns(config: &Config, domain: &str, check: bool) -> anyhow::Result<()> {
    let (mail, postgres, _) = open_stores(config).await?;
    let certificates = if config.tls_managed {
        // What the database serves; a command that prints writes nothing.
        acme::served(&postgres, &config.hostname)
            .await
            .map(|served| served.map(Arc::new))
    } else {
        cert_store(config)
    };
    let certificates = certificates.unwrap_or_else(|error| {
        // The same certificate the server loads, the key included.
        eprintln!(
            "warning: the TLS certificate cannot be loaded ({error:#}): the TLSA records \
             and the certificate's names are left out"
        );
        None
    });
    let mut admin = rp_admin_api::Admin::new(mail.clone(), &config.hostname)
        .with_certificates(certificates, tls_cert_path(config));
    if config.tls_managed {
        // The staged key's TLSA record comes from the database.
        admin = admin
            .with_tls_mode(rp_admin_api::TlsMode::Managed)
            .with_tls_store(postgres.clone());
    }
    if config.crypto.enabled {
        admin = admin.with_crypto(open_crypto(config, &mail, postgres, None).await?);
    }
    if !check {
        let records = admin
            .domain_dns_records(domain)
            .await
            .map_err(|code| anyhow::anyhow!("reading the records failed: {code}"))?
            .with_context(|| format!("{domain} is not a domain of this server"))?;
        println!("; {domain}");
        for record in &records {
            println!("{}", zone_line(record));
        }
        let server = admin
            .server_dns_records()
            .await
            .map_err(|why| anyhow::anyhow!("{why}"))?;
        if !server.is_empty() {
            println!("; this server ({}), for DANE", config.hostname);
            for record in &server {
                println!("{}", zone_line(record));
            }
        }
        return Ok(());
    }
    let checked = admin
        .domain_dns_check(domain)
        .await
        .map_err(|code| anyhow::anyhow!("reading the records failed: {code}"))?
        .with_context(|| format!("{domain} is not a domain of this server"))?;
    for (title, list) in [
        (domain, &checked.records),
        (config.hostname.as_str(), &checked.server),
    ] {
        println!("; {title}");
        for entry in list {
            let record = &entry.record;
            let detail = entry.detail.map(|d| format!(" ({d})")).unwrap_or_default();
            let found = if entry.found.is_empty() {
                String::new()
            } else {
                format!(" found: {}", entry.found.join(" | "))
            };
            println!(
                "{:<8} {:<10} {} {} {}{detail}{found}",
                entry.status, record.purpose, record.name, record.kind, record.value
            );
        }
    }
    Ok(())
}

/// Explains an admin error in a sentence instead of a debug dump.
fn admin_error(error: AdminError) -> anyhow::Error {
    match error {
        AdminError::Invalid(errors) => {
            let reasons: Vec<String> = errors
                .iter()
                .map(|e| format!("{}: {}", e.field, e.code))
                .collect();
            anyhow::anyhow!("refused: {}", reasons.join(", "))
        }
        AdminError::NotFound => anyhow::anyhow!("not found"),
        AdminError::Conflict("admin.last_server_admin") => anyhow::anyhow!(
            "refused: this would leave the server without an enabled server_admin; \
             grant another one first"
        ),
        AdminError::Conflict(code) => anyhow::anyhow!("refused: {code}"),
        AdminError::Mail(error) => error.into(),
    }
}

async fn change_grant(
    config: &Config,
    address: &str,
    domain: Option<&str>,
    add: bool,
) -> anyhow::Result<()> {
    let mail = open_mail(config).await?;
    let account = mail
        .lookup_recipient(address)
        .await?
        .with_context(|| format!("no user with the address {address}"))?;
    let grant = grant_for(domain);
    let changed = if add {
        mail.grant(&account, grant.clone()).await
    } else {
        mail.revoke(&account, &grant).await
    }
    .map_err(admin_error)?;
    let what = describe(&grant);
    match (add, changed) {
        (true, true) => println!("granted {what}"),
        (true, false) => println!("already has {what}"),
        (false, true) => println!("revoked {what}"),
        (false, false) => println!("does not have {what}"),
    }
    Ok(())
}

async fn open_mail(config: &Config) -> anyhow::Result<Mail> {
    Ok(open_stores(config).await?.0)
}

/// The blob store `[blobs]` selects.
fn open_blobs(config: &Config) -> anyhow::Result<Arc<dyn BlobStore>> {
    let backend = config.blobs.selected()?;
    let blobs = rp_blob::open(&backend).context("opening the blob store in [blobs]")?;
    tracing::info!(backend = backend.name(), location = %backend.location(), "blob store");
    Ok(blobs)
}

/// The mail domain, the store behind it (which also holds calendars) and
/// the blob store.
async fn open_stores(
    config: &Config,
) -> anyhow::Result<(Mail, Arc<PostgresStore>, Arc<dyn BlobStore>)> {
    let postgres = Arc::new(
        PostgresStore::open(&config.store.url)
            .await
            .context("opening the PostgreSQL database in [store] url")?,
    );
    let store: Arc<dyn Store> = postgres.clone();
    let blobs = open_blobs(config)?;
    let outbound = &config.outbound;
    let policy = OutboundPolicy {
        dkim_ed25519: outbound.dkim_ed25519,
        limiter: Arc::new(MemoryRateLimiter::new(
            outbound.max_recipients_per_hour,
            Duration::from_secs(3600),
        )),
        hostname: config.hostname.clone(),
        ..OutboundPolicy::default()
    };
    let antispam = config.antispam.defaults(&config.hostname)?;
    let mail = Mail::new(store, blobs.clone())
        .with_outbound_policy(policy)
        .with_antispam_defaults(antispam)
        .with_tracing(config.tracking.enabled)
        .with_crypto_inbox(config.crypto.enabled);
    Ok((mail, postgres, blobs))
}

fn queue_config(config: &Config) -> anyhow::Result<rp_queue::Config> {
    let outbound = &config.outbound;
    let hostname = outbound
        .hostname
        .clone()
        .unwrap_or_else(|| config.hostname.clone());
    let settings = outbound.dns_settings()?;
    let resolver =
        Arc::new(rp_queue::HickoryResolver::new(&settings).context("reading DNS settings")?);
    if outbound.dane {
        // Says in the log at startup whether DANE can apply, rather than
        // at the first delivery.
        let probe = resolver.clone();
        tokio::spawn(async move { probe.dnssec_status().await });
    } else {
        tracing::warn!("[outbound] dane is off: TLSA records of MX hosts are ignored");
    }
    let mut queue = rp_queue::Config::new(hostname, resolver.clone());
    queue.dane = outbound.dane;
    if outbound.mta_sts {
        // The policy host is looked up where MX hosts are.
        let web: Arc<dyn rp_crypto::fetch::Resolve> = if settings.nameservers.is_empty() {
            Arc::new(rp_crypto::fetch::HickoryResolve::system()?)
        } else {
            Arc::new(rp_crypto::fetch::HickoryResolve::with_nameservers(
                &settings.nameservers,
            )?)
        };
        let policies = sts::HttpsPolicies::new(web).context("setting up MTA-STS")?;
        queue.tls_policy = Arc::new(rp_queue::MtaSts::new(resolver, Arc::new(policies)));
    } else {
        tracing::warn!("[outbound] mta_sts is off: MTA-STS policies are ignored");
    }
    // Local delivery's Authentication-Results carry the name inbound SMTP
    // uses, which is what the iMIP trust checks read.
    queue.authserv_id = config.hostname.clone();
    queue.smtp_port = outbound.smtp_port;
    queue.allow_loopback = outbound.allow_loopback;
    for relay in &outbound.smarthosts {
        let credentials = match (&relay.username, &relay.password) {
            (Some(username), Some(password)) => Some(rp_queue::Credentials {
                username: username.clone(),
                password: password.clone(),
            }),
            (None, None) => None,
            _ => bail!("smarthost {} needs both username and password", relay.host),
        };
        queue.smarthosts.push(rp_queue::Smarthost {
            host: relay.host.clone(),
            port: relay.port,
            tls: match relay.tls {
                SmarthostTls::Implicit => rp_queue::SmarthostTls::Implicit,
                SmarthostTls::Starttls => rp_queue::SmarthostTls::StartTls,
            },
            credentials,
            sender_domains: relay.sender_domains.clone(),
        });
    }
    Ok(queue)
}

/// The filter for port 25, with the settings in effect: the database's
/// once an administrator saved any, else those of `[antispam]`. It always
/// exists, also while switched off, so it can be switched on from the
/// admin console without a restart. `None` only when no DNS resolver can
/// be set up while the file has the filter off.
async fn inbound_filter(
    config: &Config,
    mail: &Mail,
) -> anyhow::Result<Option<(Arc<rp_antispam::Filter>, i64)>> {
    let antispam = &config.antispam;
    let settings = antispam.filter(&config.hostname)?;
    let servers = antispam.nameservers()?;
    let resolver = if servers.is_empty() {
        rp_antispam::Resolver::system()
    } else {
        rp_antispam::Resolver::with_nameservers(&servers)
    };
    let resolver = match resolver {
        Ok(resolver) => resolver,
        Err(error) if !antispam.enabled => {
            tracing::warn!(
                %error,
                "[antispam] is disabled and has no DNS resolver: inbound mail is neither \
                 verified nor filtered, and the filter cannot be turned on from the console"
            );
            return Ok(None);
        }
        Err(error) => bail!("setting up DNS for [antispam]: {error}"),
    };
    let filter = Arc::new(rp_antispam::Filter::new(settings, resolver));
    let revision = mail
        .load_antispam(&filter)
        .await
        .context("reading the antispam settings")?;
    let policy = filter.policy();
    if policy.enabled {
        tracing::info!(
            junk_threshold = policy.scoring.junk_threshold,
            reject_threshold = policy.scoring.reject_threshold,
            blocklists = policy.blocklists.iter().filter(|l| l.enabled).count(),
            senders = policy.senders.len(),
            "inbound filter enabled"
        );
    } else {
        tracing::warn!("antispam is disabled: inbound mail is neither verified nor filtered");
    }
    Ok(Some((filter, revision)))
}

async fn serve(config: Config, logs: rp_admin_api::LogBuffer) -> anyhow::Result<()> {
    config.check_serve()?;
    let trace_retention = config.tracking.retention()?;
    // Before anything is opened: a mistake in [mcp] stops the start.
    let mcp = config.mcp()?;
    let (mail, postgres, blobs) = open_stores(&config).await?;
    let contacts = if config.contacts.enabled {
        Some(rp_contacts::Contacts::new(
            postgres.clone() as Arc<dyn rp_store::ContactStore>,
            blobs.clone(),
            Arc::new(MailBus(mail.clone())),
            rp_contacts::Config {
                dav_directory: config.contacts.dav_directory,
            },
        ))
    } else {
        tracing::warn!("[contacts] is disabled: CardDAV answers 404");
        None
    };
    // The content filter's parts, before the observers: it records who
    // users write to (docs/spam-engine.md 5, reputation).
    let mut spam_parts = if config.antispam.content_filter {
        Some(
            spam::SpamParts::build(&config, postgres.clone() as Arc<dyn rp_store::Store>, &mail)
                .await?,
        )
    } else {
        None
    };
    // Every accepted submission (web, SMTP, iMIP) records its recipients
    // for suggestions (docs/contacts.md 2.10), and for the content
    // filter's correspondents. This comes before anything else takes a
    // copy of the mail domain, so every copy reports.
    let mut observers: Vec<Arc<dyn rp_mail::SubmitObserver>> = Vec::new();
    if let Some(contacts) = &contacts {
        observers.push(Arc::new(contacts.clone()));
    }
    if let Some(parts) = &spam_parts {
        observers.extend(parts.observers.iter().cloned());
    }
    let mail = match observers.len() {
        0 => mail,
        1 => mail.with_submit_observer(observers.remove(0)),
        _ => mail.with_submit_observer(Arc::new(rp_mail::spam_reputation::SubmitObservers(
            observers,
        ))),
    };
    let crypto = if config.crypto.enabled {
        Some(open_crypto(&config, &mail, postgres.clone(), contacts.as_ref()).await?)
    } else {
        tracing::warn!("[crypto] is disabled: WKD answers 404 and no keys are stored");
        None
    };
    let calendars = if config.calendar.enabled {
        let calendars = rp_calendar::Calendars::new(
            postgres.clone() as Arc<dyn rp_store::CalendarStore>,
            mail.clone(),
            rp_calendar::Config {
                default_time_zone: config.calendar.default_time_zone.clone(),
            },
        )
        .map_err(|error| anyhow::anyhow!("[calendar] default_time_zone: {error}"))?
        .with_planner(Arc::new(rp_calendar::sched::SchedulingPlanner))
        .with_authserv_id(&config.hostname);
        tracing::info!(tzdb = %rp_ical::tz::tzdb_version(), "calendars enabled");
        Some(calendars)
    } else {
        tracing::warn!("[calendar] is disabled: CalDAV answers 404");
        None
    };
    let mut tasks = JoinSet::new();
    // Managed: the database's certificate, kept current by the ACME
    // controller (docs/acme.md 5). Files: read once, as before.
    let (certificates, challenges, managed_tls) = if config.tls_managed {
        if config.http.is_none() {
            tracing::warn!(
                "[tls] managed = true without [http]: nothing answers the authority's \
                 challenges, so no certificate can be ordered"
            );
        }
        let managed = acme::start(
            postgres.clone(),
            &config.hostname,
            config.tls_acme_roots.as_deref(),
            &config.outbound.dns_settings()?.nameservers,
            &mut tasks,
        )
        .await?;
        (
            Some(managed.certificates),
            managed.challenges,
            Some(managed.admin),
        )
    } else {
        // Answers nothing: only the controller publishes challenges.
        (cert_store(&config)?, rp_net::Challenges::new(), None)
    };
    // Every mail listener shares this acceptor; the HTTP listener has one
    // of its own (ALPN), on the same store.
    let tls = certificates
        .as_ref()
        .map(|store| store.acceptor())
        .transpose()?;
    if tls.is_none() {
        tracing::warn!("no [tls] configured: IMAP logins will be refused");
    }

    if config.tracking.enabled {
        tasks.spawn(expire_traces(
            mail.clone(),
            config.hostname.clone(),
            trace_retention,
        ));
    } else {
        tracing::warn!("[tracking] is disabled: the tracking center will stay empty");
    }
    let mut smtp = rp_smtp::Config::new(config.hostname.clone());
    smtp.tls = tls.clone();
    let filter = inbound_filter(&config, &mail).await?;
    let spam = match spam_parts.as_mut() {
        Some(parts) if filter.is_some() => {
            let runtime = parts.runtime.clone();
            let revision = mail
                .load_spam(&runtime)
                .await
                .context("reading the content filter settings")?;
            let (settings, _) = runtime.engine.settings();
            tracing::info!(
                mode = settings.mode.as_str(),
                analyzers = runtime.engine.analyzers().len(),
                "content filter enabled"
            );
            parts.start(&mut tasks, &mail, revision);
            smtp.spam = Some(runtime.clone());
            Some(runtime)
        }
        _ => {
            tracing::warn!("the content filter is off on this node");
            None
        }
    };
    if let Some((filter, revision)) = &filter {
        smtp.filter = Some(filter.clone());
        let sync =
            mail.clone()
                .sync_antispam(filter.clone(), *revision, rp_mail::antispam::ANTISPAM_POLL);
        tasks.spawn(async move {
            sync.await;
            Ok(())
        });
    }
    let listener = TcpListener::bind(&config.smtp.listen)
        .await
        .with_context(|| format!("binding SMTP on {}", config.smtp.listen))?;
    tracing::info!(addr = %config.smtp.listen, "smtp listening");
    tasks.spawn(rp_smtp::serve(listener, mail.clone(), smtp));

    let submission = &config.submission;
    for (addr, implicit_tls) in [(&submission.listen, false), (&submission.tls_listen, true)] {
        let Some(addr) = addr else { continue };
        let Some(acceptor) = tls.clone() else {
            bail!("[submission] needs a [tls] section: logins only happen over TLS");
        };
        let mut smtp = rp_smtp::Config::submission(config.hostname.clone(), acceptor);
        smtp.implicit_tls = implicit_tls;
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding submission on {addr}"))?;
        tracing::info!(%addr, implicit_tls, "submission listening");
        tasks.spawn(rp_smtp::serve(listener, mail.clone(), smtp));
    }

    if let Some(calendars) = &calendars {
        tasks.spawn(purge_calendars(calendars.clone()));
    }
    if let Some(crypto) = &crypto {
        tasks.spawn(purge_crypto(crypto.clone()));
    }
    if let Some(contacts) = &contacts {
        tasks.spawn(index_directory(contacts.clone()));
        tasks.spawn(purge_contacts(contacts.clone()));
    }
    if config.outbound.queue_worker {
        let queue = rp_queue::Queue::new(mail.clone(), queue_config(&config)?);
        tasks.spawn(queue.run());
        if let Some(calendars) = &calendars {
            tasks.spawn(calendar_workers(calendars.clone(), config.hostname.clone()));
        }
        if let Some(crypto) = &crypto {
            tasks.spawn(crypto_workers(crypto.clone(), config.hostname.clone()));
        }
        tasks.spawn(sieve_workers(mail.clone(), config.hostname.clone()));
    } else {
        tracing::warn!("queue worker disabled: another node must deliver queued mail");
    }

    let imap = config.imap.server_config(tls.clone());
    if let Some(addr) = &config.imap.listen {
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding IMAP on {addr}"))?;
        tracing::info!(%addr, "imap listening");
        tasks.spawn(rp_imap::serve(listener, mail.clone(), imap.clone(), false));
    }
    if let Some(addr) = &config.imap.tls_listen {
        if tls.is_none() {
            bail!("imap.tls_listen needs a [tls] section");
        }
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding IMAPS on {addr}"))?;
        tracing::info!(%addr, "imaps listening");
        tasks.spawn(rp_imap::serve(listener, mail.clone(), imap.clone(), true));
    }

    if let Some(addr) = &config.managesieve.listen {
        let mut managesieve = rp_managesieve::Config::new();
        managesieve.tls = tls.clone();
        managesieve.allow_plaintext_auth = config.managesieve.allow_plaintext_auth;
        if tls.is_none() && !managesieve.allow_plaintext_auth {
            tracing::warn!("managesieve without [tls]: nobody can log in");
        }
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding ManageSieve on {addr}"))?;
        tracing::info!(%addr, "managesieve listening");
        tasks.spawn(rp_managesieve::serve(listener, mail.clone(), managesieve));
    }

    if let Some(http) = &config.http {
        let mut web = rp_http::Config::new();
        // A separate acceptor, because only HTTP offers h2 through ALPN.
        web.tls = certificates
            .as_ref()
            .map(|store| store.acceptor_alpn(vec![b"h2".to_vec(), b"http/1.1".to_vec()]))
            .transpose()?;
        web.acme = Some(challenges.clone());
        web.web_root = http.web_root.clone();
        web.admin_root = http.admin_root.clone();
        web.hostname = config.hostname.clone();
        web.managesieve_listen = config.managesieve.listen.clone();
        web.admin_logs = Some(logs);
        web.allow_insecure_http = http.allow_insecure_http;
        web.antispam = filter.as_ref().map(|(filter, _)| filter.clone());
        web.spam = spam.clone();
        web.classify = spam
            .clone()
            .zip(spam_parts.as_ref().map(|parts| parts.classify.clone()));
        web.metrics_token = config.antispam.metrics_token.clone();
        web.spam_bayes = spam_parts.as_ref().and_then(|parts| parts.bayes.clone());
        web.spam_models = spam
            .as_ref()
            .and(spam_parts.as_ref())
            .map(|parts| parts.models.clone());
        web.calendars = calendars.clone();
        web.crypto = crypto.clone();
        web.certificates = certificates.clone();
        web.tls_cert_path = tls_cert_path(&config);
        web.managed_tls = managed_tls.clone();
        web.acme_http = http.acme_listen.is_some();
        web.contacts = contacts.clone();
        web.autoconfig = config.autoconfig();
        web.mcp = mcp;
        // Client documents must never be fetched from this server itself
        // (docs/mcp.md 4.2), as with key lookups.
        if let Some(mcp) = web.mcp.as_mut() {
            mcp.own_addresses = mcp_own_addresses(&config.hostname, &mcp.public_url).await;
        }
        if web.tls.is_none() && !web.allow_insecure_http {
            bail!("[http] needs a [tls] section (or allow_insecure_http for development)");
        }
        let listener = TcpListener::bind(&http.listen)
            .await
            .with_context(|| format!("binding HTTP on {}", http.listen))?;
        tracing::info!(addr = %http.listen, tls = web.tls.is_some(), "http listening");
        tasks.spawn(rp_http::expire_sessions(
            mail.clone(),
            web.clone(),
            SESSION_CLEANUP_EVERY,
        ));
        tasks.spawn(rp_http::expire_uploads(mail.clone(), UPLOAD_CLEANUP_EVERY));
        if let Some(mcp) = &web.mcp {
            tracing::info!(public_url = %mcp.public_url, "mcp enabled");
            tasks.spawn(rp_http::expire_oauth(
                mail.clone(),
                web.clone(),
                OAUTH_CLEANUP_EVERY,
            ));
        }
        tasks.spawn(rp_http::serve(listener, mail.clone(), web));
        if let Some(addr) = &http.acme_listen {
            let listener = TcpListener::bind(addr)
                .await
                .with_context(|| format!("binding the ACME HTTP-01 listener on {addr}"))?;
            tracing::info!(%addr, "acme http-01 listening");
            tasks.spawn(rp_http::serve_acme_http(
                listener,
                config.hostname.clone(),
                challenges.clone(),
                ACME_HTTP_CONNECTIONS,
            ));
        }
    }

    // The AI node's internal endpoint (docs/classify.md 1): its own
    // listener, never the public one.
    if let Some(addr) = &config.classify.listen {
        let (Some(runtime), Some(parts)) = (spam.as_ref(), spam_parts.as_ref()) else {
            bail!("[classify] listen needs the content filter on this node");
        };
        let router = rp_http::ai_node_router(runtime.clone(), parts.classify.clone(), parts.ai_key);
        let tls = certificates
            .as_ref()
            .map(|store| store.acceptor_alpn(vec![b"http/1.1".to_vec()]))
            .transpose()?
            .map(rp_net::HttpsAcceptor::from);
        if tls.is_none() {
            tracing::warn!(
                %addr,
                "no [tls]: the AI node endpoint speaks plain HTTP; message text from other \
                 nodes crosses the network in clear"
            );
        }
        let listener = TcpListener::bind(addr)
            .await
            .with_context(|| format!("binding the AI node endpoint on {addr}"))?;
        tracing::info!(%addr, tls = tls.is_some(), "ai node endpoint listening");
        // HTTP/1.1 only: one request per connection at a time.
        tasks.spawn(rp_http::serve_router_http1(
            listener,
            router,
            tls,
            AI_NODE_CONNECTIONS,
        ));
    }

    tokio::select! {
        finished = tasks.join_next() => match finished {
            Some(result) => result?.context("server stopped"),
            None => bail!("nothing to serve"),
        },
        signal = shutdown_signal() => {
            tracing::info!(signal, "shutting down");
            // Trace records still in memory; not worth a long wait.
            let _ = tokio::time::timeout(Duration::from_secs(2), mail.flush_traces()).await;
            if let Some(parts) = &spam_parts {
                parts.shutdown().await;
            }
            Ok(())
        }
    }
}

/// Waits for Ctrl+C (SIGINT) or SIGTERM, which is what `docker stop` and
/// Kubernetes send. Without a SIGTERM handler a process that is PID 1 in a
/// container ignores it, and is killed only when the grace period ends.
pub(crate) async fn shutdown_signal() -> &'static str {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut term) => tokio::select! {
                _ = tokio::signal::ctrl_c() => "SIGINT",
                _ = term.recv() => "SIGTERM",
            },
            Err(error) => {
                tracing::warn!(%error, "cannot listen for SIGTERM; only Ctrl+C stops the server cleanly");
                let _ = tokio::signal::ctrl_c().await;
                "SIGINT"
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        "SIGINT"
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let command = match cli.command {
        Top::Serve(wizard) => {
            let state = setup::config_state(&cli.config)?;
            if matches!(state, setup::ConfigState::Done) {
                let config = Config::load(&cli.config)?;
                let logs = init_logs(&config.hostname);
                return serve(config, logs).await;
            }
            // Setup mode, then on into the server in this process: no
            // supervisor has to restart it (docs/setup.md section 5).
            let logs = init_logs(&setup::system_hostname().unwrap_or_else(|| "setup".into()));
            setup::web::run(wizard.options(&cli.config, &state)).await?;
            tracing::info!(config = %cli.config.display(), "setup is done: starting the server");
            let config = Config::load(&cli.config)?;
            return serve(config, logs).await;
        }
        Top::Setup(args) => {
            init_logs("setup");
            return setup::cli::run(&cli.config, *args).await;
        }
        // Before the configuration is loaded: a file that does not load is
        // one of its findings. Its log goes to stderr, apart from the
        // report.
        Top::Doctor(args) => {
            tracing_subscriber::fmt()
                .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "off".into()))
                .with_writer(std::io::stderr)
                .init();
            let healthy = doctor::run(&cli.config, &args).await?;
            std::io::Write::flush(&mut std::io::stdout())?;
            // Not a return: that would wait for a check stuck in a read.
            std::process::exit(doctor::exit_status(healthy));
        }
        // No configuration needed: it only writes files.
        Top::Models(ModelsCommand::Fetch {
            id,
            dir,
            revision,
            full,
        }) => return models::fetch(&id, &dir, &revision, full).await,
        command => command,
    };
    let config = Config::load(&cli.config)?;
    init_logs(&config.hostname);

    match command {
        Top::Serve(_) | Top::Setup(_) | Top::Models(_) | Top::Doctor(_) => {
            unreachable!("handled above")
        }
        Top::Domain(DomainCommand::Add { domain }) => {
            let mail = open_mail(&config).await?;
            let org = mail.create_org(&domain).await?;
            mail.add_domain(org, &domain).await?;
            println!("added {domain}");
            Ok(())
        }
        Top::Domain(DomainCommand::Dkim { domain }) => {
            let mail = open_mail(&config).await?;
            let records = mail.dkim_dns_records(&domain).await?;
            if records.is_empty() {
                anyhow::bail!("{domain} is not a domain of this server");
            }
            for (selector, value) in records {
                println!("{selector}._domainkey.{domain}. TXT {value}");
            }
            Ok(())
        }
        Top::User(UserCommand::Add {
            address,
            name,
            admin,
        }) => {
            let password = std::env::var("RUSTPOST_PASSWORD")
                .context("set RUSTPOST_PASSWORD to the new user's password")?;
            let domain = rp_core::domain_of(&address).context("expected user@domain")?;
            let mail = open_mail(&config).await?;
            let org = mail
                .org_of_domain(domain)
                .await?
                .with_context(|| format!("unknown domain {domain}; add it first"))?;
            let name = name.unwrap_or_else(|| address.clone());
            let account = mail.create_user(org, &address, &name, password).await?;
            if admin {
                mail.grant(&account, Grant::server_admin())
                    .await
                    .map_err(admin_error)?;
                println!("added {address} as server_admin");
            } else {
                println!("added {address}");
            }
            Ok(())
        }
        Top::Admin(AdminCommand::Grant { address, domain }) => {
            change_grant(&config, &address, domain.as_deref(), true).await
        }
        Top::Admin(AdminCommand::Revoke { address, domain }) => {
            change_grant(&config, &address, domain.as_deref(), false).await
        }
        Top::Dns { domain, check } => print_dns(&config, &domain, check).await,
        Top::Antispam(command) => {
            let (mail, postgres, _) = open_stores(&config).await?;
            spam_bayes::run(mail, postgres as Arc<dyn rp_store::Store>, &config, command).await
        }
        Top::Tls(TlsCommand::Import {
            cert,
            key,
            confirm_key_change,
        }) => import_certificate(&config, &cert, &key, confirm_key_change).await,
        Top::Blobs(BlobsCommand::Check { backend }) => {
            let backend = match backend {
                Some(name) => config.blobs.named(&name)?,
                None => config.blobs.selected()?,
            };
            println!("probing {} ({})", backend.location(), backend.name());
            let probe = rp_blob::check(&backend).await?;
            println!(
                "ok: wrote, read back and deleted a probe in {} ms",
                probe.elapsed.as_millis()
            );
            Ok(())
        }
        Top::Blobs(BlobsCommand::Migrate {
            to,
            to_config,
            concurrency,
            verify_existing,
        }) => {
            let options = blobs::Options {
                concurrency,
                verify_existing,
            };
            migrate_blobs(&config, to.as_deref(), to_config.as_deref(), options).await
        }
    }
}

/// A file with a `[blobs]` section, for `blobs migrate --to-config`. Any
/// other section (a whole configuration file) is ignored.
#[derive(serde::Deserialize)]
struct BlobsFile {
    blobs: rp_blob::BlobsConfig,
}

async fn migrate_blobs(
    config: &Config,
    to: Option<&str>,
    to_config: Option<&std::path::Path>,
    options: blobs::Options,
) -> anyhow::Result<()> {
    let source = config.blobs.selected()?;
    let target = match (to, to_config) {
        (None, None) => bail!("say where to copy to: --to fs|s3, or --to-config FILE"),
        (Some(name), None) => config.blobs.named(name)?,
        (name, Some(path)) => {
            let text = std::fs::read_to_string(path)
                .with_context(|| format!("reading {}", path.display()))?;
            let file: BlobsFile =
                toml::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
            match name {
                Some(name) => file.blobs.named(name)?,
                None => file.blobs.selected()?,
            }
        }
    };
    if source.same_place(&target) {
        bail!(
            "the target is the backend in use ({}): nothing to copy",
            source.location()
        );
    }
    println!(
        "copying blobs from {} ({}) to {} ({})",
        source.location(),
        source.name(),
        target.location(),
        target.name()
    );
    // Fail before the first page if the target cannot take a blob at all.
    rp_blob::check(&target)
        .await
        .context("the target did not pass the probe")?;
    let postgres = PostgresStore::open(&config.store.url)
        .await
        .context("opening the PostgreSQL database in [store] url")?;
    let from = rp_blob::open(&source)?;
    let into = rp_blob::open(&target)?;
    let started = std::time::Instant::now();
    let totals = blobs::migrate(&postgres, from, into, options, &mut |totals| {
        eprintln!(
            "  {} checked: {} copied, {} already there, {} missing, {} failed",
            totals.checked,
            totals.copied,
            totals.present,
            totals.missing.len(),
            totals.failed.len()
        );
    })
    .await?;
    println!(
        "done in {}s: {} blobs checked, {} copied, {} already in the target",
        started.elapsed().as_secs(),
        totals.checked,
        totals.copied,
        totals.present
    );
    for (org, hash) in &totals.missing {
        println!("missing in the source: {org}/{hash}");
    }
    for (org, hash, why) in &totals.failed {
        println!("failed: {org}/{hash}: {why}");
    }
    if !totals.failed.is_empty() {
        bail!(
            "{} blobs could not be copied; fix the cause and run the same command again \
             (it skips what is already copied). Do not switch backends yet.",
            totals.failed.len()
        );
    }
    if !totals.missing.is_empty() {
        println!(
            "{} blobs the database refers to are not in the source either; the messages \
             they belong to cannot be read with either backend.",
            totals.missing.len()
        );
    }
    println!(
        "The source was not changed. To switch: stop the server, run this command once more \
         (it copies what arrived meanwhile), make [blobs] in the configuration file say \
         what follows, and start the server.\n"
    );
    let mut switched = config.blobs.clone();
    switched.select(target);
    println!("{}", switched.render());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// The two kinds of host, modelled so that both run on any machine
    /// whatever its own setting: an ordinary one (`binds_any` false), where
    /// only its own addresses bind, here loopback and 192.0.2.1; and a Linux
    /// one with `ip_nonlocal_bind` set, where every bind succeeds.
    fn host(binds_any: bool) -> impl Fn(IpAddr) -> bool {
        move |address| {
            proves_local(address, binds_any, |address| {
                binds_any || address.is_loopback() || address == ip("192.0.2.1")
            })
        }
    }

    /// Where any address binds, no public_url address counts as this
    /// machine's, loopback included; the hostname's always do.
    #[test]
    fn the_public_url_host_is_one_of_the_servers_own_addresses() {
        let loopback = ip("127.0.0.1");
        let name = ip("192.0.2.1");
        for binds_any in [false, true] {
            let is_local = host(binds_any);
            // Loopback is on every machine: a public_url there is this
            // server, unless the host binds any address and so cannot tell.
            let local = if binds_any { vec![] } else { vec![loopback] };
            let own = own_addresses(vec![name], vec![loopback], &is_local);
            assert_eq!(own, [vec![name], local.clone()].concat(), "{binds_any}");
            let own = own_addresses(vec![name], vec![ip("198.51.100.7"), loopback], &is_local);
            assert_eq!(own, [vec![name], local.clone()].concat(), "{binds_any}");
            // The hostname's addresses count whether or not they are local,
            // each once.
            let own = own_addresses(vec![ip("198.51.100.9")], vec![], &is_local);
            assert_eq!(own, vec![ip("198.51.100.9")], "{binds_any}");
            let own = own_addresses(vec![loopback], vec![loopback], &is_local);
            assert_eq!(own, vec![loopback], "{binds_any}");
            // A name that does not resolve leaves the other's addresses.
            let own = own_addresses(vec![], vec![loopback], &is_local);
            assert_eq!(own, local, "{binds_any}");
            let own = own_addresses(vec![name], vec![], &is_local);
            assert_eq!(own, vec![name], "{binds_any}");
        }
    }

    /// A public_url host on addresses this machine does not have is a CDN
    /// or proxy in front, shared with other sites: refusing its addresses
    /// would refuse those sites' client documents. On a host that binds
    /// any address the bind succeeds, and still proves nothing.
    #[test]
    fn a_cdn_in_front_is_not_one_of_the_servers_own_addresses() {
        let cdn = [ip("198.51.100.7"), ip("2001:db8::1")];
        for binds_any in [false, true] {
            let own = own_addresses(vec![ip("192.0.2.1")], cdn.to_vec(), host(binds_any));
            assert_eq!(own, vec![ip("192.0.2.1")], "{binds_any}");
        }
        for address in cdn {
            assert!(!proves_local(address, true, |_| true), "{address}");
            assert!(!proves_local(address, false, |_| false), "{address}");
        }
        assert!(proves_local(ip("127.0.0.1"), false, |_| true));
    }

    /// What this machine answers, checked only for what holds on every
    /// host: documentation addresses are never assigned, and loopback
    /// counts exactly where the host does not bind any address.
    #[tokio::test]
    async fn the_server_asks_this_host() {
        let loopback = ip("127.0.0.1");
        let binds_any = binds_any_address(loopback);
        assert_eq!(is_local_address(loopback), !binds_any);
        let local = if binds_any { vec![] } else { vec![loopback] };
        let own = mcp_own_addresses("192.0.2.1", "https://127.0.0.1:8443").await;
        assert_eq!(own, [vec![ip("192.0.2.1")], local].concat());
        for (address, public_url) in [
            ("198.51.100.7", "https://198.51.100.7"),
            ("2001:db8::1", "https://[2001:db8::1]:8443"),
        ] {
            assert!(!is_local_address(ip(address)), "{address}");
            let own = mcp_own_addresses("192.0.2.1", public_url).await;
            assert_eq!(own, vec![ip("192.0.2.1")], "{public_url}");
        }
        assert_eq!(
            mcp_own_addresses("192.0.2.1", "not a url").await,
            vec![ip("192.0.2.1")]
        );
    }
}
