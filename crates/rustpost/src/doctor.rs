//! `rustpost doctor`: looks an installation over and says what is wrong and
//! what to do about it (docs/doctor.md).
//!
//! The rules it keeps:
//!
//! 1. Looking changes nothing: no migration runs, the database refuses
//!    writes, no certificate is made. The one exception is the blob store's
//!    probe, a small object written, read back and deleted, because nothing
//!    else proves that mail can be stored.
//! 2. Every check ends: each has a time limit, and one that fails or hangs
//!    keeps no other from being reported. That includes file reads, which
//!    cannot be cancelled: checks run on threads of their own
//!    ([`limited`]), and the process exits without waiting for them.
//! 3. "Could not look" is `unknown`, never `ok` and never `fail`.
//! 4. A `fail` or `warn` says what to do, and doing it breaks nothing that
//!    works: a record that may be right for a relay is not to be replaced.
//! 5. No secret is printed, and text from the network is printed without
//!    control characters.
//! 6. The exit status is 1 exactly when some check is a `fail`.

use crate::config::{Config, DnssecMode};
use crate::setup;
use rp_admin_api::{DnsError, DnsRecord, DnsRecordCheck, DnsResolver, RecordKind, SystemResolver};
use rp_blob::Backend;
use rp_store::{ListQuery, Store, StoreError};
use rp_store_postgres::{Inspection, PostgresStore, SchemaState};
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio::task::JoinSet;

/// The limit of one connection, its greeting included.
const CONNECT_LIMIT: Duration = Duration::from_secs(8);
/// The limit of one lookup of a host to connect to; with the connection it
/// stays inside the limit of a check.
const LOOKUP_LIMIT: Duration = Duration::from_secs(15);
/// The limit of one check. A domain's DNS check has 5 s per lookup and
/// a few rounds of them.
const CHECK_LIMIT: Duration = Duration::from_secs(30);
/// Port 25 of large providers, which answer everybody: whether any of them
/// can be reached says whether this host may send mail itself.
const OUTBOUND_HOSTS: [&str; 2] = [
    "gmail-smtp-in.l.google.com",
    "outlook-com.olc.protection.outlook.com",
];
/// Domains whose DNS is checked at the same time.
const DOMAINS_AT_ONCE: usize = 8;
/// Domains read from the database at a time.
const DOMAIN_PAGE: u32 = 100;
const DAY: i64 = 86_400;
const MIB: u64 = 1024 * 1024;

#[derive(clap::Args)]
pub struct DoctorArgs {
    /// Check the DNS of this domain only, instead of every domain of the
    /// server
    #[arg(long)]
    domain: Option<String>,
    /// Leave out what needs the Internet: DNS, DNSSEC, port 25 and
    /// smarthosts
    #[arg(long)]
    offline: bool,
    /// Print JSON
    #[arg(long)]
    json: bool,
    /// The hosts whose SMTP port is tried, instead of Gmail's and
    /// Outlook.com's
    #[arg(long = "smtp-host", value_name = "HOST")]
    smtp_hosts: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    Ok,
    Warn,
    Fail,
    Unknown,
}

/// The result of one check.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub check: String,
    pub status: Status,
    pub summary: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<String>,
}

impl Finding {
    fn new(check: &str, status: Status, summary: impl Into<String>, fix: Option<String>) -> Self {
        Self {
            check: shown(check),
            status,
            summary: shown(&summary.into()),
            fix: fix.map(|fix| shown(&fix)),
        }
    }
    fn ok(check: &str, summary: impl Into<String>) -> Self {
        Self::new(check, Status::Ok, summary, None)
    }
    fn warn(check: &str, summary: impl Into<String>, fix: impl Into<String>) -> Self {
        Self::new(check, Status::Warn, summary, Some(fix.into()))
    }
    fn fail(check: &str, summary: impl Into<String>, fix: impl Into<String>) -> Self {
        Self::new(check, Status::Fail, summary, Some(fix.into()))
    }
    fn unknown(check: &str, summary: impl Into<String>) -> Self {
        Self::new(check, Status::Unknown, summary, None)
    }
}

/// Rule 5, for everything a finding says: no control characters, and no
/// `user:password@host`, which a configuration may hold where only a host
/// belongs.
fn shown(text: &str) -> String {
    let secret = |word: &str| {
        word.rsplit_once('@')
            .is_some_and(|(before, _)| before.replace("mailto:", "").contains(':'))
    };
    printable(text)
        .split(' ')
        .map(|word| if secret(word) { LEFT_OUT } else { word })
        .collect::<Vec<_>>()
        .join(" ")
}

const LEFT_OUT: &str = "<left out>";

/// Rule 5: DNS answers and greetings are other people's text, and a
/// terminal obeys control characters.
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct Report {
    version: &'static str,
    time_zones: String,
    hostname: Option<String>,
    checks: Vec<Finding>,
}

impl Report {
    fn count(&self, status: Status) -> usize {
        self.checks.iter().filter(|f| f.status == status).count()
    }

    /// Rule 6.
    fn healthy(&self) -> bool {
        self.count(Status::Fail) == 0
    }

    fn text(&self) -> String {
        let mut out = format!(
            "RustPost {}{}, time zones: {}\n\n",
            self.version,
            self.hostname
                .as_ref()
                .map(|name| format!(" on {}", printable(name)))
                .unwrap_or_default(),
            printable(&self.time_zones)
        );
        for finding in &self.checks {
            let mark = match finding.status {
                Status::Ok => " ok ",
                Status::Warn => "warn",
                Status::Fail => "FAIL",
                Status::Unknown => " ?? ",
            };
            out += &format!("[{mark}] {}: {}\n", finding.check, finding.summary);
            if let Some(fix) = &finding.fix {
                out += &format!("       -> {fix}\n");
            }
        }
        out += &format!(
            "\n{} ok, {} failed, {} warnings, {} could not be checked\n",
            self.count(Status::Ok),
            self.count(Status::Fail),
            self.count(Status::Warn),
            self.count(Status::Unknown)
        );
        out
    }
}

/// Runs the checks and prints the report. `Ok(false)` when some check
/// failed.
pub async fn run(
    path: &Path,
    args: &DoctorArgs,
    out: &mut impl std::io::Write,
) -> anyhow::Result<bool> {
    let report = examine(path, args).await;
    if args.json {
        writeln!(out, "{}", serde_json::to_string_pretty(&report)?)?;
    } else {
        write!(out, "{}", report.text())?;
    }
    out.flush()?;
    Ok(report.healthy())
}

/// Rule 6.
pub fn exit_status(healthy: bool) -> i32 {
    i32::from(!healthy)
}

async fn examine(path: &Path, args: &DoctorArgs) -> Report {
    let mut report = Report {
        version: env!("CARGO_PKG_VERSION"),
        time_zones: rp_ical::tz::tzdb_version(),
        hostname: None,
        checks: Vec::new(),
    };
    let file = path.to_owned();
    let loaded = limited(CHECK_LIMIT, async move { load_config(&file) }).await;
    let config = match loaded {
        Ok((config, finding)) => {
            report.checks.push(finding);
            match config {
                Some(config) => Arc::new(config),
                None => return report,
            }
        }
        Err(why) => {
            report.checks.push(Finding::unknown("configuration", why));
            return report;
        }
    };
    report.hostname = Some(printable(&config.hostname));

    // Everything else runs at once, and is reported in this order.
    let mut checks = vec![(
        "database".to_owned(),
        tokio::spawn({
            let database = database_checks(
                config.clone(),
                args.domain.clone(),
                (!args.offline).then(|| Arc::new(SystemResolver::new()) as Arc<dyn DnsResolver>),
            );
            async { Ok(database.await) }
        }),
    )];
    // The probe has a limit of its own, whose answer says more.
    let blob_limit = rp_blob::CHECK_TIMEOUT + CONNECT_LIMIT;
    let c = config.clone();
    checks.push(start(
        "blob store",
        blob_limit,
        async move { blobs(&c).await },
    ));
    if let Ok(Backend::Fs(fs)) = config.blobs.selected() {
        checks.push(start(
            "disk",
            CHECK_LIMIT,
            async move { vec![disk(&fs.path)] },
        ));
    }
    let c = config.clone();
    checks.push(start("listeners", CHECK_LIMIT, async move {
        listeners(&c).await
    }));
    if !args.offline {
        let hosts: Vec<_> = args.smtp_hosts.iter().map(|h| host_only(h)).collect();
        checks.extend(outbound(&config, &hosts));
        let c = config.clone();
        checks.push(start("dnssec resolver", CHECK_LIMIT, async move {
            vec![dnssec(&c).await]
        }));
    }
    checks.push(start("memory", CHECK_LIMIT, async { memory() }));
    report.checks.extend(collect(checks).await);
    report
}

type Running = (
    String,
    tokio::task::JoinHandle<Result<Vec<Finding>, String>>,
);

fn start(
    name: &str,
    limit: Duration,
    check: impl Future<Output = Vec<Finding>> + Send + 'static,
) -> Running {
    (name.to_owned(), tokio::spawn(limited(limit, check)))
}

async fn collect(checks: Vec<Running>) -> Vec<Finding> {
    let mut findings = Vec::new();
    for (name, check) in checks {
        match check.await {
            Ok(Ok(found)) => findings.extend(found),
            Ok(Err(why)) => findings.push(Finding::unknown(&name, why)),
            Err(_) => findings.push(Finding::unknown(&name, STOPPED)),
        }
    }
    findings
}

const STOPPED: &str = "the check stopped with an internal error";

/// Rule 2: runs `check` on a thread of its own, so that one stuck in a file
/// read (a dead NFS mount) is left behind like one waiting for the network.
async fn limited<T: Send + 'static>(
    limit: Duration,
    check: impl Future<Output = T> + Send + 'static,
) -> Result<T, String> {
    let runtime = tokio::runtime::Handle::current();
    let task = tokio::task::spawn_blocking(move || runtime.block_on(check));
    match tokio::time::timeout(limit, task).await {
        Ok(Ok(result)) => Ok(result),
        Ok(Err(_)) => Err(STOPPED.into()),
        Err(_) => Err(format!("no result within {} seconds", limit.as_secs())),
    }
}

/// Rule 5: a host with an `@` is a URL with a password in the wrong place.
/// Names the key that has one: nothing else is then checked, so that no
/// check can print it, whole or in part, or ask DNS for it.
fn host_with_password(config: &Config) -> Option<&'static str> {
    let secret = |host: &String| host.contains('@');
    if secret(&config.hostname) {
        Some("hostname")
    } else if config.outbound.hostname.as_ref().is_some_and(secret) {
        Some("[outbound] hostname")
    } else if config.outbound.smarthosts.iter().any(|r| secret(&r.host)) {
        Some("[[outbound.smarthost]] host")
    } else {
        None
    }
}

fn host_only(host: &str) -> String {
    if host.contains('@') { LEFT_OUT } else { host }.to_owned()
}

/// Loads the file as `serve` does, and applies the same checks to it.
fn load_config(path: &Path) -> (Option<Config>, Finding) {
    const NAME: &str = "configuration";
    match setup::config_state(path) {
        Ok(setup::ConfigState::Done) => {}
        Ok(_) => {
            return (
                None,
                Finding::fail(
                    NAME,
                    format!("{}: the server is not set up yet", path.display()),
                    "start `rustpost serve` and open the link it logs, or run `rustpost setup`; \
                     for a file elsewhere, pass --config",
                ),
            );
        }
        Err(error) => return (None, misconfigured(NAME, &error)),
    }
    match Config::load(path) {
        Err(error) => (None, misconfigured(NAME, &error)),
        Ok(config) => {
            // Before anything that may repeat the value.
            if let Some(key) = host_with_password(&config) {
                let finding = Finding::fail(
                    NAME,
                    format!("{key} is not a host name: it has an @ in it"),
                    "write the name only; a smarthost's user and password go in username and \
                     password",
                );
                return (None, finding);
            }
            let finding = match config.check_serve() {
                Ok(()) => Finding::ok(NAME, path.display().to_string()),
                Err(error) => misconfigured(NAME, &error),
            };
            (Some(config), finding)
        }
    }
}

/// Rule 5: every error about the configuration's values goes through here,
/// because it may repeat them.
fn misconfigured(check: &str, error: &anyhow::Error) -> Finding {
    Finding::fail(
        check,
        format!(
            "the server refuses to start with it: {}",
            without_credentials(&without_source(&format!("{error:#}")))
        ),
        "correct the file",
    )
}

/// Leaves out whatever may be a URL with a password (`user:password@host`):
/// everything between the first and the last quote when an `@` is there,
/// and any other word with one.
fn without_credentials(text: &str) -> String {
    let mut text = text.to_owned();
    for quote in ['"', '`'] {
        if let (Some(from), Some(to)) = (text.find(quote), text.rfind(quote))
            && text[from..to].contains('@')
        {
            text.replace_range(from + 1..to, LEFT_OUT);
        }
    }
    text.split(' ')
        .map(|word| if word.contains('@') { LEFT_OUT } else { word })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Rule 5: a TOML error quotes the line it is about, and names a value of
/// the wrong type; either may be a password. What is left is the place, the
/// kind of error and the names of keys.
fn without_source(error: &str) -> String {
    let quoted = |line: &str| {
        line.trim_start()
            .trim_start_matches(|c: char| c.is_ascii_digit())
            .trim_start()
            .starts_with('|')
    };
    let without_value = |line: &str| {
        for kind in ["invalid type: ", "invalid value: "] {
            if let Some(at) = line.find(kind) {
                let end = at + kind.len();
                let expected = line.rfind(", expected").filter(|e| *e >= end);
                let word = line[end..]
                    .split([' ', '`', '"'])
                    .next()
                    .unwrap_or_default();
                let rest = expected.map_or("", |e| &line[e..]);
                return format!("{}{word}{rest}", &line[..end]);
            }
        }
        line.to_owned()
    };
    let kept: Vec<String> = error
        .lines()
        .filter(|line| !quoted(line))
        .map(without_value)
        .collect();
    kept.join(" ")
}

/// Whether a password with an unescaped `/`, `?` or `#` cut the URL short:
/// the rest of it is then taken for the database's name, and any error may
/// repeat it.
fn badly_escaped(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    rest.split_once(['/', '?', '#'])
        .is_some_and(|(authority, after)| !authority.contains('@') && after.contains('@'))
}

// ---- database, certificate and DNS ------------------------------------

/// The checks that read the database, one after another: the certificate
/// (in managed mode) and the domains are in it.
async fn database_checks(
    config: Arc<Config>,
    domain: Option<String>,
    resolver: Option<Arc<dyn DnsResolver>>,
) -> Vec<Finding> {
    let url = config.store.url.clone();
    let opened = limited(
        CHECK_LIMIT,
        async move { PostgresStore::inspect(&url).await },
    )
    .await;
    let (store, mut findings) = match opened {
        Ok(Ok((store, inspection))) => {
            let findings = judge_database(&inspection);
            let current = inspection.schema.is_current();
            (current.then(|| Arc::new(store)), findings)
        }
        failed => {
            // Rule 5: never the URL itself.
            let why = match failed {
                _ if badly_escaped(&config.store.url) => {
                    "in its password, write / as %2F, ? as %3F and # as %23".into()
                }
                Ok(Err(error)) => setup::redact(
                    &error.to_string(),
                    &setup::password_of(&config.store.url)
                        .into_iter()
                        .collect::<Vec<_>>(),
                ),
                Err(why) => {
                    return database_unread(
                        &config,
                        Finding::unknown("database", why),
                        resolver.is_some(),
                    )
                    .await;
                }
                Ok(Ok(_)) => unreachable!("handled above"),
            };
            let finding = judge_unopened(&why);
            (None, vec![finding])
        }
    };

    let (certificates, found) = certificate(&config, store.as_ref()).await;
    findings.extend(found);
    let Some(resolver) = resolver else {
        return findings;
    };
    let Some(store) = store else {
        findings.push(no_domains());
        return findings;
    };
    findings.extend(dns(&config, store, certificates, domain, resolver).await);
    findings
}

/// The checks that need the database, when it did not answer.
async fn database_unread(config: &Arc<Config>, finding: Finding, dns: bool) -> Vec<Finding> {
    let mut findings = vec![finding];
    findings.extend(certificate(config, None).await.1);
    if dns {
        findings.push(no_domains());
    }
    findings
}

fn no_domains() -> Finding {
    Finding::unknown(
        "dns",
        "the domains are in the database, which cannot be read",
    )
}

/// Why the database could not be opened. Rule 3: some refusals are of
/// doctor's connection only, and the server's own may work.
fn judge_unopened(why: &str) -> Finding {
    const NAME: &str = "database";
    if why.contains("startup parameter") {
        return Finding::unknown(
            NAME,
            format!(
                "a connection pooler does not pass on doctor's read-only setting ({why}); try with a \
                 [store] url that goes to PostgreSQL directly"
            ),
        );
    }
    // SQLSTATE 53300, in its three wordings.
    if [
        "too many clients",
        "too many connections",
        "connection slots",
    ]
    .iter()
    .any(|text| why.contains(text))
    {
        return Finding::unknown(NAME, format!("no connection is free for doctor: {why}"));
    }
    Finding::fail(
        NAME,
        format!("cannot open the database in [store] url: {why}"),
        "check that PostgreSQL runs and that [store] url and PGPASSWORD are right",
    )
}

fn judge_database(inspection: &Inspection) -> Vec<Finding> {
    let version = &inspection.server_version;
    let SchemaState {
        known,
        pending,
        newer,
        damaged,
    } = &inspection.schema;
    let mut findings = vec![if !damaged.is_empty() {
        Finding::fail(
            "database",
            format!("migrations {damaged:?} are half applied or not the ones of this version"),
            "restore a backup, or run the version that applied them; the server refuses to start",
        )
    } else if !newer.is_empty() {
        Finding::fail(
            "database",
            format!("a newer RustPost has migrated it (migrations {newer:?})"),
            "run that version or a later one; this one refuses to start",
        )
    } else if !pending.is_empty() {
        Finding::warn(
            "database",
            format!(
                "PostgreSQL {version}, {} of {known} migrations not applied",
                pending.len()
            ),
            "back up the database, then start this version of the server: it applies them",
        )
    } else {
        Finding::ok(
            "database",
            format!("PostgreSQL {version}, schema up to date"),
        )
    }];
    let off = inspection.clock_ahead;
    if off.abs() > 5 {
        findings.push(Finding::warn(
            "clock",
            format!("this host's clock and the database's differ by {off} seconds"),
            "synchronize both with NTP: certificates, DKIM and DNSSEC depend on the time",
        ));
    }
    findings
}

type Certificates = Option<Arc<rp_net::CertStore>>;

async fn certificate(
    config: &Arc<Config>,
    store: Option<&Arc<PostgresStore>>,
) -> (Certificates, Vec<Finding>) {
    const NAME: &str = "certificate";
    let none = |finding| (None, vec![finding]);
    let loaded = if config.tls_managed {
        let Some(store) = store.cloned() else {
            return none(Finding::unknown(
                NAME,
                "it is in the database, which cannot be read",
            ));
        };
        let hostname = config.hostname.clone();
        limited(CHECK_LIMIT, async move {
            crate::acme::served(&store, &hostname)
                .await
                .map(|served| served.map(Arc::new))
        })
        .await
    } else {
        let config = config.clone();
        limited(CHECK_LIMIT, async move { crate::cert_store(&config) }).await
    };
    let loaded = match loaded {
        Ok(loaded) => loaded,
        Err(why) => return none(Finding::unknown(NAME, why)),
    };
    match loaded {
        Ok(Some(certificates)) => {
            let served = certificates.current();
            let self_signed = served
                .chain
                .first()
                .and_then(|leaf| rp_acme::x509::certificate_facts(leaf).ok())
                .is_some_and(|facts| facts.self_signed);
            let findings = judge_certificate(
                &CertificateFacts {
                    covers: rp_net::names_cover(&served.names, &config.hostname),
                    not_before: served.not_before,
                    not_after: served.not_after,
                    self_signed,
                    chain: served.chain.len(),
                },
                &config.hostname,
                config.tls_managed,
                unix_now(),
            );
            (Some(certificates), findings)
        }
        Ok(None) if config.tls_managed => none(Finding::warn(
            NAME,
            "none yet",
            "start the server, then get one in the admin console under Certificates",
        )),
        Ok(None) => none(Finding::fail(
            NAME,
            "no [tls] section: mail apps cannot sign in securely",
            "add [tls] with managed = true, or with cert and key",
        )),
        // Rule 3: the database did not answer, so nothing is known of it.
        Err(error) if error.downcast_ref::<StoreError>().is_some() => none(Finding::unknown(
            NAME,
            format!("cannot be read from the database: {error:#}"),
        )),
        Err(error) => none(Finding::fail(
            NAME,
            format!("cannot be loaded: {error:#}"),
            if config.tls_managed {
                "issue or upload one again in the admin console under Certificates"
            } else {
                "check the files in [tls]: that this user can read them and that they match"
            },
        )),
    }
}

struct CertificateFacts {
    covers: bool,
    not_before: i64,
    not_after: i64,
    self_signed: bool,
    chain: usize,
}

/// What makes the certificate useless, or else everything that will.
fn judge_certificate(
    facts: &CertificateFacts,
    hostname: &str,
    managed: bool,
    now: i64,
) -> Vec<Finding> {
    const NAME: &str = "certificate";
    let renew = if managed {
        "see why renewal fails in the admin console under Certificates"
    } else {
        "renew it, put the new files in [tls] and restart the server"
    };
    let left = facts.not_after - now;
    if left <= 0 {
        return vec![Finding::fail(
            NAME,
            format!("expired {} days ago", -left / DAY),
            renew,
        )];
    }
    if facts.not_before > now {
        return vec![Finding::fail(
            NAME,
            "not valid yet",
            "check this host's clock, then the certificate",
        )];
    }
    if !facts.covers {
        return vec![Finding::fail(
            NAME,
            format!("does not name {hostname}"),
            "get a certificate for the hostname",
        )];
    }
    let mut findings = Vec::new();
    if facts.self_signed {
        findings.push(Finding::warn(
            NAME,
            "self-signed: mail apps and browsers do not trust it",
            "set up Let's Encrypt in the admin console under Certificates \
             (needs [tls] managed = true)",
        ));
    } else if facts.chain == 1 {
        findings.push(Finding::warn(
            NAME,
            "there is no intermediate certificate: some clients will not trust it",
            "use the full chain (fullchain.pem, not cert.pem)",
        ));
    }
    // Short-lived certificates renew days before the end, 90-day ones a
    // month before.
    let lifetime = facts.not_after - facts.not_before;
    if left < (14 * DAY).min(lifetime / 5) {
        findings.push(Finding::warn(
            NAME,
            format!("expires in {} days", left / DAY),
            renew,
        ));
    }
    if findings.is_empty() {
        findings.push(Finding::ok(
            NAME,
            format!("covers {hostname}, expires in {} days", left / DAY),
        ));
    }
    findings
}

/// Who sends a domain's mail, which SPF and the PTR are about.
#[derive(Clone, Debug, Default)]
struct Sending {
    /// A smarthost sends it, not this host.
    relayed: bool,
    /// The name of this host in EHLO.
    ehlo: String,
    /// That name is not the hostname, whose addresses may then be others
    /// than mail leaves from.
    ehlo_differs: bool,
    /// The families of the server's addresses that DNS failed to give, IPv4
    /// and IPv6: a domain's records were compared without them.
    unread: (bool, bool),
    /// The addresses DNS did give.
    read: Vec<IpAddr>,
}

impl Sending {
    /// `None` is mail of any domain: relayed only when one relay takes all.
    fn of(config: &Config, domain: Option<&str>) -> Self {
        let relayed = config.outbound.smarthosts.iter().any(|relay| {
            relay.sender_domains.is_empty()
                || domain.is_some_and(|domain| {
                    relay
                        .sender_domains
                        .iter()
                        .any(|listed| listed.eq_ignore_ascii_case(domain))
                })
        });
        let ehlo = config.outbound.hostname.as_ref();
        Self {
            relayed,
            ehlo: ehlo.unwrap_or(&config.hostname).clone(),
            ehlo_differs: ehlo.is_some_and(|ehlo| !same_name(ehlo, &config.hostname)),
            unread: (false, false),
            read: Vec::new(),
        }
    }

    /// `server` is what DNS said of the server when the records were judged.
    fn compared_with(self, server: &[DnsRecordCheck]) -> Self {
        let unread = |kind| {
            server
                .iter()
                .any(|checked| checked.record.kind == kind && checked.status == "error")
        };
        let found = server.iter().flat_map(|checked| &checked.found);
        Self {
            unread: (unread("A"), unread("AAAA")),
            read: found.filter_map(|found| found.parse().ok()).collect(),
            ..self
        }
    }
}

fn same_name(a: &str, b: &str) -> bool {
    a.trim_end_matches('.')
        .eq_ignore_ascii_case(b.trim_end_matches('.'))
}

/// `[outbound] hostname` in DNS: its addresses, and the PTR of each, as the
/// check of the domain does for the hostname.
async fn ehlo_records(resolver: Arc<dyn DnsResolver>, ehlo: String) -> Vec<DnsRecordCheck> {
    let record =
        |kind, name: String, value: &str, purpose, answer: Result<Vec<String>, DnsError>| {
            let (status, detail, found) = match answer {
                Err(error) => ("error", Some(error.code()), Vec::new()),
                Ok(found) if found.is_empty() => ("missing", None, found),
                Ok(found)
                    if purpose == "host" || found.iter().any(|name| same_name(name, value)) =>
                {
                    ("ok", None, found)
                }
                Ok(found) => ("mismatch", Some("ptr.other_name"), found),
            };
            DnsRecordCheck {
                record: DnsRecord {
                    kind,
                    name,
                    value: value.to_owned(),
                    purpose,
                    required: true,
                },
                status,
                found,
                detail,
            }
        };
    let name = format!("{}.", ehlo.trim_end_matches('.'));
    let look = async |name: &str, kind| {
        tokio::time::timeout(CONNECT_LIMIT, resolver.lookup(name, kind))
            .await
            .unwrap_or(Err(DnsError::Timeout))
    };
    let (v4, v6) = tokio::join!(look(&name, RecordKind::A), look(&name, RecordKind::Aaaa));
    let addresses: Vec<IpAddr> = [&v4, &v6]
        .into_iter()
        .flat_map(|answer| answer.iter().flatten())
        .filter_map(|address| address.parse().ok())
        .collect();
    if addresses.is_empty() {
        // An error of either says more than the other's empty answer.
        return vec![record("A", name, "", "host", v4.and(v6))];
    }
    let mut records = Vec::new();
    // The PTR of an address that is not known cannot be looked at.
    for (kind, answer) in [("A", v4), ("AAAA", v6)] {
        if answer.is_err() {
            records.push(record(kind, name.clone(), "", "host", answer));
        }
    }
    for address in addresses {
        let reverse = rp_admin_api::reverse_name(address);
        let answer = look(&reverse, RecordKind::Ptr).await;
        records.push(record("PTR", reverse, &ehlo, "ptr", answer));
    }
    records
}

/// The domains to look up, or none and the finding that says why.
fn listed_domains(
    listed: Result<rp_store::Result<Vec<String>>, String>,
    findings: &mut Vec<Finding>,
) -> Vec<String> {
    let names = match listed {
        Ok(Ok(names)) => names,
        Ok(Err(error)) => {
            let why = format!("cannot list the domains: {error}");
            findings.push(Finding::unknown("dns", why));
            return Vec::new();
        }
        Err(why) => {
            findings.push(Finding::unknown("dns", why));
            return Vec::new();
        }
    };
    if names.is_empty() {
        findings.push(Finding::warn(
            "dns",
            "the server has no mail domain",
            "add one in the admin console or with `rustpost domain add`",
        ));
    }
    names
}

async fn dns(
    config: &Arc<Config>,
    store: Arc<PostgresStore>,
    certificates: Certificates,
    only: Option<String>,
    resolver: Arc<dyn DnsResolver>,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let names = match only {
        Some(domain) => vec![domain],
        None => {
            let store = store.clone();
            let listed = limited(CHECK_LIMIT, async move { domains(&store).await }).await;
            // The server's own name is looked up all the same.
            listed_domains(listed, &mut findings)
        }
    };
    let keys = store.clone();
    let mail = rp_mail::Mail::new(store.clone(), Arc::new(setup::NoBlobs));
    let mut admin = rp_admin_api::Admin::new(mail.clone(), &config.hostname)
        .with_resolver(resolver.clone())
        .with_certificates(certificates, crate::tls_cert_path(config));
    if config.tls_managed {
        admin = admin
            .with_tls_mode(rp_admin_api::TlsMode::Managed)
            .with_tls_store(store.clone());
    }
    if config.crypto.enabled {
        let c = config.clone();
        let opened = limited(CHECK_LIMIT, async move {
            // `configuration` tells that already.
            if c.crypto.settings(&c.hostname).is_err() {
                return Ok(None);
            }
            crate::open_crypto(&c, &mail, store, None).await.map(Some)
        });
        match opened.await {
            Ok(Ok(Some(crypto))) => admin = admin.with_crypto(crypto),
            Ok(Ok(None)) => {}
            Ok(Err(error)) => findings.push(misconfigured("crypto", &error)),
            Err(why) => findings.push(Finding::unknown("crypto", why)),
        }
    }
    let slots = Arc::new(tokio::sync::Semaphore::new(DOMAINS_AT_ONCE));
    let checks: Vec<_> = names
        .into_iter()
        .map(|domain| {
            let (admin, slots, name) = (admin.clone(), slots.clone(), domain.clone());
            let keys = keys.clone();
            let check = tokio::spawn(async move {
                let _slot = slots.acquire_owned().await;
                limited(CHECK_LIMIT, async move {
                    // Rule 1: listing a domain's records makes the DKIM
                    // keys it lacks.
                    if lacks_keys(&keys, &name).await.map_err(|e| e.to_string())? {
                        return Ok(Dns::NoKeys);
                    }
                    admin.domain_dns_check(&name).await.map(Dns::Checked)
                })
                .await
            });
            (domain, check)
        })
        .collect();
    let about_server = {
        let admin = admin.clone();
        tokio::spawn(limited(CHECK_LIMIT, async move {
            admin.server_dns_check().await
        }))
    };
    for (domain, check) in checks {
        let name = format!("dns {domain}");
        match check.await.unwrap_or_else(|_| Err(STOPPED.into())) {
            Ok(Ok(Dns::Checked(Some(checked)))) => {
                let sending = Sending::of(config, Some(&domain)).compared_with(&checked.server);
                findings.extend(judge_dns(&name, &checked.records, &sending));
            }
            Ok(Ok(Dns::NoKeys)) => findings.push(Finding::warn(
                &name,
                "not checked: the domain has no DKIM keys yet",
                format!(
                    "run `rustpost dns {domain}`: it makes the keys and prints the records to \
                     publish"
                ),
            )),
            Ok(Ok(Dns::Checked(None))) => findings.push(Finding::fail(
                &name,
                "not a domain of this server",
                "add it in the admin console or with `rustpost domain add`",
            )),
            Ok(Err(why)) | Err(why) => findings.push(Finding::unknown(&name, why)),
        }
    }
    let sending = Sending::of(config, None);
    let name = format!("dns {}", config.hostname);
    match about_server.await.unwrap_or_else(|_| Err(STOPPED.into())) {
        Ok(mut server) => {
            // Other servers look at the address mail leaves from.
            server.retain(|checked| !(sending.ehlo_differs && checked.record.purpose == "ptr"));
            findings.extend(judge_dns(&name, &server, &sending));
        }
        Err(why) => findings.push(Finding::unknown(&name, why)),
    }
    if sending.ehlo_differs {
        let name = format!("dns {}", sending.ehlo);
        let look = ehlo_records(resolver, sending.ehlo.clone());
        match limited(CHECK_LIMIT, look).await {
            Ok(records) => findings.extend(judge_dns(&name, &records, &sending)),
            Err(why) => findings.push(Finding::unknown(&name, why)),
        }
    }
    findings
}

enum Dns {
    Checked(Option<rp_admin_api::DnsCheck>),
    NoKeys,
}

/// Whether a domain of ours has no signing key of some algorithm yet.
async fn lacks_keys(store: &PostgresStore, domain: &str) -> rp_store::Result<bool> {
    let domain = rp_core::normalize_address(domain);
    if !store.domain_exists(&domain).await? {
        return Ok(false);
    }
    let keys = store.dkim_keys(&domain).await?;
    Ok(["rsa", "ed25519"].iter().any(|algorithm| {
        !keys
            .iter()
            .any(|key| key.algorithm == *algorithm && key.state == rp_store::DKIM_ACTIVE)
    }))
}

async fn domains(store: &PostgresStore) -> rp_store::Result<Vec<String>> {
    let mut names = Vec::new();
    let mut after = None;
    loop {
        let page = store
            .list_domains(ListQuery {
                after,
                limit: DOMAIN_PAGE,
                ..ListQuery::default()
            })
            .await?;
        names.extend(page.items.into_iter().map(|domain| domain.name));
        after = page.next;
        if after.is_none() {
            return Ok(names);
        }
    }
}

/// One finding per record that needs attention, and one for the rest.
fn judge_dns(name: &str, records: &[DnsRecordCheck], sending: &Sending) -> Vec<Finding> {
    let mut findings = Vec::new();
    let mut good = 0;
    for checked in records {
        let record = &checked.record;
        let status = match (checked.status, record.required) {
            ("ok", _) => Status::Ok,
            ("error", _) => Status::Unknown,
            // They are about the host that sends, which is the relay.
            // Several SPF records are wrong whoever sends.
            _ if sending.relayed
                && matches!(record.purpose, "spf" | "ptr")
                && checked.detail != Some("spf.multiple") =>
            {
                Status::Warn
            }
            // Nobody looks up the name a relay is greeted with.
            _ if sending.relayed && greets_relay(checked, sending) => Status::Warn,
            // Rule 3: it was compared with addresses that are not known.
            _ if compares_unread(checked, sending) => Status::Unknown,
            // Rule 3: the check does not follow every term.
            _ if record.purpose == "spf" && spf_unclear(checked, sending) => Status::Warn,
            ("missing" | "mismatch", true) => Status::Fail,
            _ => Status::Warn,
        };
        if status == Status::Ok {
            good += 1;
            continue;
        }
        let detail = checked
            .detail
            .map(|code| format!(", {code}"))
            .unwrap_or_default();
        let found = if checked.found.is_empty() {
            String::new()
        } else {
            format!("; found {}", checked.found.join(" | "))
        };
        let summary = format!(
            "{} {} ({}): {}{detail}{found}",
            record.kind, record.name, record.purpose, checked.status
        );
        let fix = (status != Status::Unknown).then(|| dns_fix(checked, sending));
        findings.push(Finding::new(name, status, summary, fix));
    }
    if good > 0 {
        findings.insert(0, Finding::ok(name, format!("{good} records are right")));
    }
    findings
}

/// Whether this is the address of an `[outbound] hostname` of its own.
fn greets_relay(checked: &DnsRecordCheck, sending: &Sending) -> bool {
    checked.record.purpose == "host"
        && sending.ehlo_differs
        && same_name(&checked.record.name, &sending.ehlo)
}

/// Whether the verdict is that none of the server's addresses is in the
/// record, which names addresses of a family that could not be read.
fn compares_unread(checked: &DnsRecordCheck, sending: &Sending) -> bool {
    let (v4, v6) = sending.unread;
    let mut found = checked.found.iter();
    match checked.detail {
        Some("spf.not_authorized") => found
            .flat_map(|record| spf_terms(record))
            .any(|term| (v4 && term.starts_with("ip4:")) || (v6 && term.starts_with("ip6:"))),
        // Every address has to be the server's: a known wrong one settles it.
        Some("wkd.other_host") => found.all(|address| match address.parse() {
            Ok(address) if sending.read.contains(&address) => true,
            Ok(IpAddr::V4(_)) => v4,
            Ok(IpAddr::V6(_)) => v6,
            Err(_) => false,
        }),
        _ => false,
    }
}

/// The terms that can authorize a server, in lower case and without `+`:
/// none after `all` counts.
fn spf_terms(record: &str) -> impl Iterator<Item = String> {
    record
        .split_whitespace()
        .map(|term| term.trim_start_matches('+').to_ascii_lowercase())
        .take_while(|term| term.trim_start_matches(['-', '~', '?']) != "all")
}

/// Whether an SPF record that seems not to name this server may still do:
/// through a term the check does not look up, or by the address of another
/// EHLO name.
fn spf_unclear(checked: &DnsRecordCheck, sending: &Sending) -> bool {
    checked.detail == Some("spf.not_authorized")
        && (sending.ehlo_differs
            || checked.found.iter().any(|record| {
                spf_terms(record).any(|term| {
                    term == "a"
                        || ["a:", "a/", "mx:", "exists:", "ptr"]
                            .iter()
                            .any(|start| term.starts_with(start))
                })
            }))
}

/// Rule 4: a record that is there may be right for something this server
/// does not know of, so it is changed, not replaced.
fn dns_fix(checked: &DnsRecordCheck, sending: &Sending) -> String {
    let record = &checked.record;
    match (record.purpose, checked.detail) {
        ("spf", Some("spf.multiple")) => {
            "merge the records into one: with several, SPF fails for every sender".into()
        }
        ("spf", _) if sending.relayed => {
            "mail of this domain leaves through a smarthost: the record must authorize that \
             relay, as its provider says"
                .into()
        }
        ("spf", Some("spf.unverified_include")) => format!(
            "nothing, if one of its includes authorizes this server; else add a:{} before the \
             final term and keep the rest",
            sending.ehlo
        ),
        ("spf", Some("spf.not_authorized")) => format!(
            "unless one of its terms already covers this server, add a:{} before the final \
             term and keep the rest",
            sending.ehlo
        ),
        ("spf", Some(_)) => {
            "once the record lists every server that sends for the domain, end it with -all".into()
        }
        ("dmarc", Some("dmarc.policy_none")) => {
            "once the reports show that your own mail passes, change p=none to p=quarantine \
             and keep the rest"
                .into()
        }
        ("dmarc", Some("dmarc.no_reports")) => {
            "add rua=mailto:<an address that reads the reports> and keep the rest".into()
        }
        // Not p=quarantine at once: a sender nobody thought of would lose
        // its mail.
        ("dmarc", None) => format!(
            "publish: {} TXT \"{}\", and p=quarantine once the reports show that your own mail \
             passes",
            record.name,
            record.value.replace("p=quarantine", "p=none")
        ),
        ("dmarc", Some("dmarc.invalid")) => format!(
            "correct the record; a valid one is \"{}\"",
            record.value.replace("p=quarantine", "p=none")
        ),
        ("dmarc", Some("dmarc.multiple")) => "leave only one of the records".into(),
        ("mx", Some("mx.not_first")) => {
            "nothing, if the other server should get the domain's mail first; else give this \
             server's MX record the lowest number"
                .into()
        }
        ("mx", Some(_)) => format!(
            "if this server should receive the domain's mail, publish: {} (nothing to do for \
             mail that comes through a gateway)",
            crate::zone_line(record)
        ),
        ("ptr", _) if sending.relayed => {
            "nothing while a smarthost sends all mail; it matters if this host sends itself".into()
        }
        ("ptr", _) => format!(
            "ask the provider of the address to set its reverse DNS to {}",
            sending.ehlo
        ),
        ("host", _) if sending.relayed && greets_relay(checked, sending) => {
            "nothing while a smarthost sends all mail; it matters if this host sends itself".into()
        }
        ("host", _) => format!("publish an A or AAAA record for {}", record.name),
        ("wkd", Some("wkd.no_certificate")) => format!(
            "get a certificate that also names {}",
            record.name.trim_end_matches('.')
        ),
        ("dnssec", Some("dnssec.bogus")) => {
            "the zone is signed, but its signatures do not verify: correct them, or its DS record \
             at the registrar"
                .into()
        }
        (_, Some("dane.insecure")) | ("dnssec", _) => {
            "sign the zone with DNSSEC, publish its DS record at the registrar and use a \
             resolver that passes DNSSEC records along (docs/dane.md)"
                .into()
        }
        ("wkd" | "autoconfig" | "srv", _) if !checked.found.is_empty() => format!(
            "nothing, if another service or port is meant to answer there; for this server, \
             publish: {}",
            crate::zone_line(record)
        ),
        _ => format!("publish: {}", crate::zone_line(record)),
    }
}

// ---- storage and this host ----------------------------------------------

async fn blobs(config: &Config) -> Vec<Finding> {
    const NAME: &str = "blob store";
    let backend = match config.blobs.selected() {
        Ok(backend) => backend,
        Err(error) => return vec![misconfigured(NAME, &error.into())],
    };
    // The probe would make the directory, and hide that a volume is not
    // mounted.
    if let Backend::Fs(fs) = &backend
        && matches!(fs.path.try_exists(), Ok(false))
    {
        return vec![Finding::warn(
            NAME,
            format!("{} does not exist", fs.path.display()),
            "if it is on a volume of its own, mount it; else the server makes the directory \
             with the first message",
        )];
    }
    vec![match setup::test_storage(&backend).await {
        Ok(probe) => Finding::ok(
            NAME,
            format!(
                "{}: wrote, read and deleted a probe in {} ms",
                probe.location, probe.elapsed_ms
            ),
        ),
        Err(failure) => Finding::fail(
            NAME,
            format!(
                "{}: {}",
                backend.location(),
                failure.detail.as_deref().unwrap_or(failure.code)
            ),
            "mail cannot be stored: check that this user can write there, or the S3 credentials",
        ),
    }]
}

fn disk(path: &Path) -> Finding {
    let existing = path
        .ancestors()
        .find(|p| p.exists())
        .map_or_else(|| PathBuf::from("/"), Path::to_path_buf);
    match rustix::fs::statvfs(&existing) {
        Ok(stat) => judge_disk(
            stat.f_bavail.saturating_mul(stat.f_frsize),
            stat.f_blocks.saturating_mul(stat.f_frsize),
        ),
        Err(error) => Finding::unknown("disk", format!("{}: {error}", existing.display())),
    }
}

fn judge_disk(free: u64, total: u64) -> Finding {
    const FIX: &str = "free some space or enlarge the disk; when it is full, mail is refused";
    let summary = format!("{} MiB free of {} MiB", free / MIB, total / MIB);
    if free < 256 * MIB {
        Finding::fail("disk", summary, FIX)
    } else if free < 1024 * MIB || free < total / 20 {
        Finding::warn("disk", summary, FIX)
    } else {
        Finding::ok("disk", summary)
    }
}

/// Memory, on Linux only: elsewhere there is no `/proc`.
fn memory() -> Vec<Finding> {
    if !cfg!(target_os = "linux") {
        return Vec::new();
    }
    let read = |path: &str| {
        std::fs::read_to_string(path).map_err(|error| format!("reading {path}: {error}"))
    };
    let limit = memory_limit(
        read("/proc/meminfo"),
        read("/sys/fs/cgroup/memory.max").ok(),
    );
    vec![match limit {
        Ok(bytes) => judge_memory(bytes),
        Err(why) => Finding::unknown("memory", why),
    }]
}

/// The smaller of the machine's memory and the container's limit, or why
/// neither is known. Many hosts have no container limit to read.
fn memory_limit(meminfo: Result<String, String>, cgroup: Option<String>) -> Result<u64, String> {
    let machine = meminfo.and_then(|text| {
        text.lines()
            .find_map(|line| line.strip_prefix("MemTotal:"))
            .and_then(|rest| rest.trim().strip_suffix("kB")?.trim().parse::<u64>().ok())
            .and_then(|kib| kib.checked_mul(1024))
            .ok_or_else(|| "/proc/meminfo has no MemTotal".to_owned())
    });
    let container: Option<u64> = cgroup.and_then(|text| text.trim().parse().ok());
    match (machine, container) {
        (Ok(machine), Some(container)) => Ok(machine.min(container)),
        (Err(_), Some(container)) => Ok(container),
        (machine, None) => machine,
    }
}

fn judge_memory(bytes: u64) -> Finding {
    let summary = format!("{} MiB", bytes / MIB);
    // A machine sold as 512 MiB reports a little less.
    if bytes < 450 * MIB {
        Finding::warn(
            "memory",
            summary,
            "give the server at least 512 MiB (docs/sizing.md)",
        )
    } else {
        Finding::ok("memory", summary)
    }
}

// ---- connections ----------------------------------------------------------

/// How a listener of ours greets.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Greeting {
    Smtp,
    Imap,
    /// The server waits for the client: TLS, HTTP.
    None,
}

fn configured_listeners(config: &Config) -> Vec<(&'static str, String, Greeting)> {
    let some = |name, listen: &Option<String>, greeting| {
        listen.clone().map(|listen| (name, listen, greeting))
    };
    [
        Some(("smtp", config.smtp.listen.clone(), Greeting::Smtp)),
        some("submission", &config.submission.listen, Greeting::Smtp),
        some("submissions", &config.submission.tls_listen, Greeting::None),
        some("imap", &config.imap.listen, Greeting::Imap),
        some("imaps", &config.imap.tls_listen, Greeting::None),
        some("managesieve", &config.managesieve.listen, Greeting::None),
        some("classify", &config.classify.listen, Greeting::None),
        config
            .http
            .as_ref()
            .map(|http| ("https", http.listen.clone(), Greeting::None)),
        config
            .http
            .as_ref()
            .and_then(|http| some("acme http", &http.acme_listen, Greeting::None)),
    ]
    .into_iter()
    .flatten()
    .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Reached {
    /// With the first line, when one was asked for.
    Open(String),
    /// Refused, unreachable or silent, with why.
    Closed(String),
}

async fn listeners(config: &Config) -> Vec<Finding> {
    let mut tasks = Vec::new();
    for (name, listen, greeting) in configured_listeners(config) {
        let task = {
            let listen = listen.clone();
            tokio::spawn(async move { reach_listener(&listen, greeting).await })
        };
        tasks.push((name, listen, greeting, task));
    }
    let mut results = Vec::new();
    for (name, listen, greeting, task) in tasks {
        let reached = task
            .await
            .unwrap_or_else(|error| Reached::Closed(error.to_string()));
        results.push((name, listen, greeting, reached));
    }
    judge_listeners(&results, &config.hostname)
}

/// Connects to a `listen` value from this host.
///
/// Tries every address, as binding does: which of them the socket got is
/// not known.
async fn reach_listener(listen: &str, greeting: Greeting) -> Reached {
    let found = match tokio::net::lookup_host(listen).await {
        Ok(found) => found,
        Err(error) => return Reached::Closed(error.to_string()),
    };
    let mut last = Reached::Closed("the name has no address".into());
    for address in found.flat_map(from_here) {
        last = reach(address, greeting != Greeting::None).await;
        if matches!(last, Reached::Open(_)) {
            break;
        }
    }
    last
}

/// Where a socket bound to `address` is reached from this host. `[::]`
/// takes IPv4 too, and is all there is where IPv6 is switched off.
fn from_here(address: SocketAddr) -> Vec<SocketAddr> {
    let v4 = SocketAddr::new(Ipv4Addr::LOCALHOST.into(), address.port());
    let v6 = SocketAddr::new(Ipv6Addr::LOCALHOST.into(), address.port());
    match address.ip() {
        IpAddr::V4(ip) if ip.is_unspecified() => vec![v4],
        IpAddr::V6(ip) if ip.is_unspecified() => vec![v6, v4],
        _ => vec![address],
    }
}

fn judge_listeners(
    results: &[(&'static str, String, Greeting, Reached)],
    hostname: &str,
) -> Vec<Finding> {
    const NAME: &str = "listeners";
    let closed = |reached: &Reached| matches!(reached, Reached::Closed(_));
    if !results.is_empty() && results.iter().all(|(_, _, _, reached)| closed(reached)) {
        return vec![Finding::fail(
            NAME,
            "none of the configured ports answers: the server is not running here",
            "start it and read its log; with Docker, run doctor inside the running container \
             (docker compose exec rustpost rustpost doctor)",
        )];
    }
    let mut findings = Vec::new();
    let mut open = Vec::new();
    for (name, listen, greeting, reached) in results {
        match reached {
            Reached::Closed(why) => findings.push(Finding::fail(
                NAME,
                format!("{name} on {listen} does not answer: {why}"),
                "read the server's log; after changing the configuration, restart the server",
            )),
            Reached::Open(line)
                if *greeting == Greeting::Smtp && other_hostname(line, hostname) =>
            {
                findings.push(Finding::fail(
                    NAME,
                    format!("the server on {listen} runs with another hostname: {line}"),
                    "restart the server, so that it reads the configuration again",
                ));
            }
            Reached::Open(line) if !is_ours(*greeting, line, hostname) => {
                findings.push(Finding::fail(
                    NAME,
                    format!("another program answers for {name} on {listen}: {line}"),
                    "stop that program (often Postfix or Exim), then restart the server",
                ));
            }
            Reached::Open(_) => open.push(*name),
        }
    }
    if !open.is_empty() {
        findings.insert(0, Finding::ok(NAME, format!("{} answer", open.join(", "))));
    }
    findings
}

/// RustPost's greeting, with a name that is not in the configuration.
fn other_hostname(line: &str, hostname: &str) -> bool {
    line.strip_prefix("220 ")
        .and_then(|rest| rest.strip_suffix(" ESMTP RustPost"))
        .is_some_and(|name| name != hostname)
}

fn is_ours(greeting: Greeting, line: &str, hostname: &str) -> bool {
    match greeting {
        Greeting::Smtp => {
            // Too many connections is ours too.
            line.starts_with("421 4.3.2 too many")
                || line == format!("220 {hostname} ESMTP RustPost")
        }
        Greeting::Imap => {
            line.starts_with("* BYE too many")
                || (line.starts_with("* OK") && line.ends_with("RustPost ready"))
        }
        Greeting::None => true,
    }
}

/// Connects, and with `greeting` waits for the first line.
async fn reach(address: SocketAddr, greeting: bool) -> Reached {
    let attempt = async {
        let mut stream = TcpStream::connect(address).await?;
        let mut line = Vec::new();
        while greeting && line.len() < 1024 && !line.contains(&b'\n') {
            let mut buffer = [0; 256];
            let read = stream.read(&mut buffer).await?;
            if read == 0 {
                return Err(std::io::Error::other("closed without a greeting"));
            }
            line.extend_from_slice(&buffer[..read]);
        }
        let line = line.split(|byte| *byte == b'\n').next().unwrap_or_default();
        Ok(String::from_utf8_lossy(line).trim_end().to_owned())
    };
    match tokio::time::timeout(CONNECT_LIMIT, attempt).await {
        Ok(Ok(line)) => Reached::Open(line),
        Ok(Err(error)) => Reached::Closed(error.to_string()),
        Err(_) => Reached::Closed(format!("no answer in {} seconds", CONNECT_LIMIT.as_secs())),
    }
}

fn outbound(config: &Arc<Config>, hosts: &[String]) -> Vec<Running> {
    let outbound = &config.outbound;
    if !outbound.queue_worker {
        return vec![start("port 25 out", CHECK_LIMIT, async {
            vec![Finding::ok(
                "port 25 out",
                "not needed: this node does not deliver ([outbound] queue_worker = false)",
            )]
        })];
    }
    let mut checks = Vec::new();
    let c = config.clone();
    // A relay for all mail: port 25 is then not used.
    if !Sending::of(config, None).relayed {
        let hosts = if hosts.is_empty() {
            OUTBOUND_HOSTS.map(String::from).to_vec()
        } else {
            hosts.to_vec()
        };
        let c = c.clone();
        checks.push(start("port 25 out", CHECK_LIMIT, async move {
            vec![match queue_resolver(&c) {
                Ok(resolver) => port_25(resolver, &hosts, c.outbound.smtp_port).await,
                Err(why) => Finding::unknown("port 25 out", why),
            }]
        }));
    }
    for relay in &outbound.smarthosts {
        let (c, host, port) = (c.clone(), relay.host.clone(), relay.port);
        checks.push(start(
            &format!("smarthost {host}"),
            CHECK_LIMIT,
            async move {
                vec![match queue_resolver(&c) {
                    Ok(resolver) => smarthost(resolver, host, port).await,
                    Err(why) => Finding::unknown(&format!("smarthost {host}"), why),
                }]
            },
        ));
    }
    checks
}

/// The resolver deliveries use, `[outbound] nameservers` included.
fn queue_resolver(config: &Config) -> Result<Arc<dyn rp_queue::Resolve>, String> {
    let resolver = config
        .outbound
        .dns_settings()
        .and_then(|settings| rp_queue::HickoryResolver::new(&settings));
    match resolver {
        Ok(resolver) => Ok(Arc::new(resolver)),
        Err(error) => Err(format!("the DNS settings cannot be used: {error:#}")),
    }
}

async fn port_25(resolver: Arc<dyn rp_queue::Resolve>, hosts: &[String], port: u16) -> Finding {
    let lookups: JoinSet<_> = hosts
        .iter()
        .map(|host| resolve(resolver.clone(), host.clone(), port))
        .collect();
    let addresses: Vec<SocketAddr> = lookups
        .join_all()
        .await
        .into_iter()
        .flatten()
        .flatten()
        .collect();
    judge_port_25(&reach_all(addresses).await, hosts)
}

/// Tries every address at once: a host without IPv6 fails on those only.
async fn reach_all(addresses: Vec<SocketAddr>) -> Vec<Reached> {
    let tasks: JoinSet<Reached> = addresses
        .into_iter()
        .map(|address| reach(address, true))
        .collect();
    tasks.join_all().await
}

/// The addresses of `host`, none if DNS says it has none, or why that is not
/// known.
async fn resolve(
    resolver: Arc<dyn rp_queue::Resolve>,
    host: String,
    port: u16,
) -> Result<Vec<SocketAddr>, String> {
    if let Ok(address) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(address, port)]);
    }
    match tokio::time::timeout(LOOKUP_LIMIT, resolver.ips(&host)).await {
        Ok(found) => Ok(found?
            .into_iter()
            .map(|address| SocketAddr::new(address, port))
            .collect()),
        Err(_) => Err("DNS did not answer in time".into()),
    }
}

fn judge_port_25(results: &[Reached], hosts: &[String]) -> Finding {
    const NAME: &str = "port 25 out";
    let hosts = hosts.join(" and ");
    if results.is_empty() {
        return Finding::unknown(NAME, format!("cannot find the address of {hosts}"));
    }
    let lines = || {
        results.iter().filter_map(|reached| match reached {
            Reached::Open(line) => Some(line),
            Reached::Closed(_) => None,
        })
    };
    if lines().any(|line| line.starts_with("220")) {
        return Finding::ok(NAME, "other mail servers can be reached");
    }
    if let Some(line) = lines().next() {
        return Finding::warn(
            NAME,
            format!("open, but the greeting was: {line}"),
            "this address may be on a blocklist: look it up, or send through a smarthost",
        );
    }
    let why = results
        .iter()
        .find_map(|reached| match reached {
            Reached::Closed(why) => Some(why.as_str()),
            Reached::Open(_) => None,
        })
        .unwrap_or_default();
    Finding::fail(
        NAME,
        format!("{hosts} cannot be reached ({why}): mail to other servers will not leave"),
        "ask the hosting provider to open outbound port 25, or configure a relay in \
         [[outbound.smarthost]]",
    )
}

async fn smarthost(resolver: Arc<dyn rp_queue::Resolve>, host: String, port: u16) -> Finding {
    let name = format!("smarthost {host}");
    let addresses = match resolve(resolver, host, port).await {
        Ok(addresses) if addresses.is_empty() => {
            return Finding::fail(
                &name,
                "DNS has no address for its name",
                "check host in [[outbound.smarthost]]",
            );
        }
        Ok(addresses) => addresses,
        Err(why) => return Finding::unknown(&name, format!("cannot find its address: {why}")),
    };
    let mut tasks: JoinSet<Reached> = addresses
        .into_iter()
        .map(|address| reach(address, false))
        .collect();
    let mut why = String::new();
    while let Some(result) = tasks.join_next().await {
        match result {
            Ok(Reached::Open(_)) => {
                return Finding::ok(&name, format!("port {port} answers (sign-in is not tried)"));
            }
            Ok(Reached::Closed(error)) => why = error,
            Err(error) => why = error.to_string(),
        }
    }
    Finding::fail(
        &name,
        format!("port {port} does not answer: {why}"),
        "check host and port in [[outbound.smarthost]], and the provider's firewall",
    )
}

async fn dnssec(config: &Config) -> Finding {
    const NAME: &str = "dnssec resolver";
    if !config.outbound.queue_worker {
        return Finding::ok(
            NAME,
            "not needed: this node does not deliver ([outbound] queue_worker = false)",
        );
    }
    if !config.outbound.dane {
        return Finding::ok(NAME, "not needed: [outbound] dane = false");
    }
    let validate = config.outbound.dnssec == DnssecMode::Validate;
    let settings = config.outbound.dns_settings().map(|mut settings| {
        // In validate mode nothing is asked: it is taken for granted.
        if settings.mode == rp_dane::Mode::Validate {
            settings.mode = rp_dane::Mode::Auto;
        }
        // Well inside the check's limit, so that the verdict is its own.
        settings.timeout = Some(Duration::from_secs(2));
        settings.attempts = Some(1);
        settings
    });
    let resolver = match settings.and_then(|settings| rp_dane::Resolver::new(&settings)) {
        Ok(resolver) => resolver,
        Err(error) => {
            return Finding::fail(
                NAME,
                format!("{error:#}"),
                "correct the DNS settings in [outbound], or /etc/resolv.conf",
            );
        }
    };
    if Sending::of(config, None).relayed {
        return Finding::ok(NAME, "not needed: a smarthost sends all mail");
    }
    let why = match resolver.validation().await {
        Ok(true) => return Finding::ok(NAME, "validates: DANE protects outgoing mail"),
        Ok(false) => return Finding::ok(NAME, "validation is off: DANE does not apply"),
        Err(why) => why,
    };
    // Rule 3: a resolver that answers nothing says nothing about DNSSEC.
    let answers = resolver.plain().ns_lookup(".").await.is_ok();
    judge_dnssec(answers, validate, &why)
}

fn judge_dnssec(answers: bool, validate: bool, why: &str) -> Finding {
    const NAME: &str = "dnssec resolver";
    const FIX: &str = "use a resolver that passes DNSSEC records along, such as 1.1.1.1 or \
                       9.9.9.9 (docs/dane.md)";
    if !answers {
        Finding::unknown(NAME, format!("the resolver does not answer: {why}"))
    } else if validate {
        Finding::fail(
            NAME,
            format!("with [outbound] dnssec = \"validate\" no mail can leave: {why}"),
            FIX,
        )
    } else {
        Finding::warn(
            NAME,
            format!("DANE is not applied to outgoing mail: {why}"),
            FIX,
        )
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs() as i64)
}

#[cfg(test)]
mod tests;
