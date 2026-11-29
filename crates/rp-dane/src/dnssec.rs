//! DNS lookups that say whether DNSSEC vouches for the answer.
//!
//! Validation happens in this process, with hickory's validator and the
//! root zone's key-signing keys compiled into it (KSK-2017 and KSK-2024).
//! The configured resolver only has to pass DNSSEC records along when asked
//! (the DO bit); it does not have to validate, and its AD bit is never
//! read. Each answer is one of (RFC 4033, section 5; RFC 7672, section
//! 2.1.1):
//!
//! - secure: signed, with a chain of trust from the root;
//! - insecure: provably outside any signed zone (a DS record is proven
//!   absent with NSEC or NSEC3 somewhere above it);
//! - bogus: anything else that comes back, which callers treat as a
//!   failed lookup, the same as a timeout or SERVFAIL.
//!
//! A resolver that strips DNSSEC records makes everything signed look
//! bogus. In [`Mode::Auto`] the resolver is first asked for the root's
//! DNSKEY RRset; if that does not validate, lookups go out without
//! validation, every answer counts as insecure, and the question is asked
//! again after [`REPROBE_AFTER`]. [`Mode::Validate`] validates regardless.

use hickory_resolver::TokioResolver;
use hickory_resolver::config::{
    ConnectionConfig, NameServerConfig, ResolveHosts, ResolverConfig, ResolverOpts,
};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::net::{DnsError, NetError, NoRecords};
use hickory_resolver::proto::dnssec::rdata::DNSSECRData;
use hickory_resolver::proto::dnssec::{Proof, TrustAnchors};
use hickory_resolver::proto::op::ResponseCode;
use hickory_resolver::proto::rr::{RData, Record, RecordType};
use std::fmt;
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How far DNSSEC vouches for an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Status {
    Insecure,
    Secure,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Secure => "secure",
            Self::Insecure => "insecure",
        }
    }
}

/// A lookup without a usable answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LookupError {
    /// DNSSEC validation failed ("bogus", or "indeterminate"): forged,
    /// broken or cut-short data. Never treated as an absence of records.
    Bogus(String),
    /// No answer in time.
    Timeout,
    /// No answer: SERVFAIL, a resolver that cannot be reached and the like.
    Failed(String),
}

impl LookupError {
    pub fn is_bogus(&self) -> bool {
        matches!(self, Self::Bogus(_))
    }
}

impl fmt::Display for LookupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bogus(why) => write!(f, "DNSSEC validation failed ({why})"),
            Self::Timeout => f.write_str("timed out"),
            Self::Failed(why) => f.write_str(why),
        }
    }
}

/// What a lookup found.
#[derive(Clone, Debug)]
pub enum Found {
    /// The answer section: the records asked for and any CNAME chain that
    /// led to them, each with its own proof. RRSIGs are left out.
    Records(Vec<Record>),
    /// The name exists without records of that type.
    NoData,
    /// The name does not exist.
    NxDomain,
}

#[derive(Clone, Debug)]
pub struct Answer {
    pub found: Found,
    pub status: Status,
}

impl Answer {
    /// The records found, empty for a negative answer.
    pub fn records(&self) -> &[Record] {
        match &self.found {
            Found::Records(records) => records,
            Found::NoData | Found::NxDomain => &[],
        }
    }
}

/// When validation applies.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mode {
    /// Validate when the resolver passes DNSSEC records along; otherwise
    /// treat every answer as insecure (and say so in the log).
    #[default]
    Auto,
    /// Always validate. With a resolver that strips DNSSEC records, every
    /// lookup fails.
    Validate,
    /// Never validate: every answer is insecure.
    Off,
}

impl FromStr for Mode {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        match text {
            "auto" => Ok(Self::Auto),
            "validate" => Ok(Self::Validate),
            "off" => Ok(Self::Off),
            _ => Err(format!("{text:?} is not auto, validate or off")),
        }
    }
}

/// How often [`Mode::Auto`] asks again after the resolver failed the
/// probe.
pub const REPROBE_AFTER: Duration = Duration::from_secs(600);

#[derive(Clone, Debug, Default)]
pub struct Settings {
    /// `ip:port` of recursive resolvers; empty means the system's.
    pub nameservers: Vec<SocketAddr>,
    pub mode: Mode,
    /// DNSKEY records in zone-file syntax to trust instead of the root
    /// zone's keys, for closed networks and tests.
    pub trust_anchor: Option<String>,
    /// Keep answers for their TTL. Off for checks that watch a change.
    pub cache: bool,
    /// The limit of each query and how many are sent; hickory's defaults
    /// when `None`.
    pub timeout: Option<Duration>,
    pub attempts: Option<usize>,
}

enum Probe {
    Unknown,
    Available,
    Unavailable { at: Instant },
}

/// A resolver that validates, and one that does not for when validation
/// is off or unavailable.
pub struct Resolver {
    plain: TokioResolver,
    validating: Option<TokioResolver>,
    mode: Mode,
    probe: tokio::sync::Mutex<Probe>,
}

fn build(settings: &Settings, validate: bool) -> anyhow::Result<TokioResolver> {
    let provider = TokioRuntimeProvider::default();
    let mut builder = if settings.nameservers.is_empty() {
        TokioResolver::builder(provider)?
    } else {
        let servers = settings
            .nameservers
            .iter()
            .map(|server| {
                let mut udp = ConnectionConfig::udp();
                udp.port = server.port();
                let mut tcp = ConnectionConfig::tcp();
                tcp.port = server.port();
                NameServerConfig::new(server.ip(), true, vec![udp, tcp])
            })
            .collect();
        let config = ResolverConfig::from_parts(None, Vec::new(), servers);
        let mut builder = TokioResolver::builder_with_config(config, provider);
        *builder.options_mut() = ResolverOpts::default();
        builder
    };
    let options = builder.options_mut();
    if !settings.cache {
        options.cache_size = 0;
    }
    if let Some(timeout) = settings.timeout {
        options.timeout = timeout;
    }
    if let Some(attempts) = settings.attempts {
        options.attempts = attempts;
    }
    if validate {
        // With several name servers asked at once, hickory 0.26 gives up on
        // a truncated answer when a second truncated one arrives after the
        // first switched the pool to TCP. Signed answers are often too big
        // for UDP; one server at a time, the retry over TCP happens. (The
        // plain resolver keeps hickory's default, as before.)
        options.num_concurrent_reqs = 1;
        options.validate = true;
        options.edns0 = true;
        // A hosts file entry carries no proof and would look bogus.
        options.use_hosts_file = ResolveHosts::Never;
        if let Some(anchor) = &settings.trust_anchor {
            let anchors = TrustAnchors::from_str(anchor)
                .map_err(|e| anyhow::anyhow!("reading the DNSSEC trust anchor: {e}"))?;
            builder = builder.with_trust_anchor(Arc::new(anchors));
        }
    }
    Ok(builder.build()?)
}

fn absolute(name: &str) -> String {
    if name.ends_with('.') {
        name.to_owned()
    } else {
        format!("{name}.")
    }
}

/// The status of a set of records each validated on its own; `Err` if any
/// failed validation.
fn status_of<'a>(records: impl IntoIterator<Item = &'a Record>) -> Result<Status, LookupError> {
    let mut status = Status::Secure;
    for record in records {
        match record.proof {
            Proof::Secure => {}
            Proof::Insecure => status = Status::Insecure,
            Proof::Bogus | Proof::Indeterminate => {
                return Err(LookupError::Bogus(format!(
                    "{} {} is {}",
                    record.name,
                    record.record_type(),
                    record.proof
                )));
            }
        }
    }
    Ok(status)
}

fn negative(code: ResponseCode) -> Found {
    if code == ResponseCode::NXDomain {
        Found::NxDomain
    } else {
        Found::NoData
    }
}

/// A validated negative answer is secure when an NSEC or NSEC3 record
/// proved it: hickory only lets one through unproven when it showed the
/// name to be insecure.
fn negative_status(no_records: &NoRecords) -> Status {
    let proven = no_records
        .authorities
        .iter()
        .flat_map(|a| a.iter())
        .any(|r| {
            r.proof == Proof::Secure
                && matches!(
                    r.data,
                    RData::DNSSEC(DNSSECRData::NSEC(_)) | RData::DNSSEC(DNSSECRData::NSEC3(_))
                )
        });
    if proven {
        Status::Secure
    } else {
        Status::Insecure
    }
}

fn failed(error: &NetError) -> LookupError {
    match error {
        NetError::Timeout => LookupError::Timeout,
        other => LookupError::Failed(other.to_string()),
    }
}

impl Resolver {
    pub fn new(settings: &Settings) -> anyhow::Result<Self> {
        let validating = match settings.mode {
            Mode::Off => None,
            Mode::Auto | Mode::Validate => Some(build(settings, true)?),
        };
        let probe = match settings.mode {
            Mode::Validate => Probe::Available,
            Mode::Auto | Mode::Off => Probe::Unknown,
        };
        Ok(Self {
            plain: build(settings, false)?,
            validating,
            mode: settings.mode,
            probe: tokio::sync::Mutex::new(probe),
        })
    }

    /// The resolver without validation, for lookups DNSSEC does not
    /// matter to.
    pub fn plain(&self) -> &TokioResolver {
        &self.plain
    }

    pub fn mode(&self) -> Mode {
        self.mode
    }

    /// Whether lookups are validated right now. `Err` says why not, in
    /// [`Mode::Auto`] with a resolver that failed the probe.
    pub async fn validation(&self) -> Result<bool, String> {
        let Some(validating) = &self.validating else {
            return Ok(false);
        };
        let mut probe = self.probe.lock().await;
        match *probe {
            Probe::Available => return Ok(true),
            Probe::Unavailable { at } if at.elapsed() < REPROBE_AFTER => {
                return Err("the resolver does not return validatable DNSSEC records".into());
            }
            Probe::Unknown | Probe::Unavailable { .. } => {}
        }
        let first = matches!(*probe, Probe::Unknown);
        match Self::ask(validating, ".", RecordType::DNSKEY).await {
            Ok(answer) if answer.status == Status::Secure && !answer.records().is_empty() => {
                tracing::info!("DNSSEC validation is available: DANE applies to outbound mail");
                *probe = Probe::Available;
                Ok(true)
            }
            result => {
                let why = match result {
                    Ok(_) => "the root zone's keys came back unsigned".to_owned(),
                    Err(error) => error.to_string(),
                };
                if first {
                    tracing::warn!(
                        reason = %why,
                        "DNSSEC validation is unavailable through the configured resolver: \
                         every answer counts as insecure and DANE does not apply; \
                         asking again in 10 minutes"
                    );
                }
                *probe = Probe::Unavailable { at: Instant::now() };
                Err(format!(
                    "the resolver does not return validatable DNSSEC records: {why}"
                ))
            }
        }
    }

    /// Looks up `name` (absolute or not; no search domain is appended).
    pub async fn lookup(&self, name: &str, kind: RecordType) -> Result<Answer, LookupError> {
        match (&self.validating, self.validation().await) {
            (Some(validating), Ok(true)) => Self::validated(validating, name, kind, 0).await,
            _ => Self::ask_plain(&self.plain, name, kind).await,
        }
    }

    /// A validated lookup that also gets through a CNAME whose target has
    /// no records of the type. hickory judges the denial in such an answer
    /// against the name asked for, not the CNAME's target, and calls it
    /// bogus; here the CNAME and the target are then asked for one by one,
    /// each validated, and the answer is secure only if both are.
    async fn validated(
        resolver: &TokioResolver,
        name: &str,
        kind: RecordType,
        depth: usize,
    ) -> Result<Answer, LookupError> {
        let error = match Self::ask(resolver, name, kind).await {
            Err(error @ LookupError::Bogus(_)) if kind != RecordType::CNAME && depth < 8 => error,
            other => return other,
        };
        let Ok(alias) = Self::ask(resolver, name, RecordType::CNAME).await else {
            return Err(error);
        };
        let Some(target) = alias.records().iter().find_map(|r| match &r.data {
            RData::CNAME(target) => Some(target.0.to_ascii()),
            _ => None,
        }) else {
            return Err(error);
        };
        let rest = Box::pin(Self::validated(resolver, &target, kind, depth + 1)).await?;
        let status = alias.status.min(rest.status);
        let found = match rest.found {
            Found::Records(records) => {
                Found::Records(alias.records().iter().cloned().chain(records).collect())
            }
            negative => negative,
        };
        Ok(Answer { found, status })
    }

    async fn ask(
        resolver: &TokioResolver,
        name: &str,
        kind: RecordType,
    ) -> Result<Answer, LookupError> {
        match resolver.lookup(absolute(name), kind).await {
            Ok(lookup) => {
                let records: Vec<Record> = lookup
                    .answers()
                    .iter()
                    .filter(|r| r.record_type() != RecordType::RRSIG)
                    .cloned()
                    .collect();
                let status = status_of(&records)?;
                Ok(Answer {
                    found: Found::Records(records),
                    status,
                })
            }
            Err(NetError::Dns(DnsError::NoRecordsFound(no_records))) => Ok(Answer {
                status: negative_status(&no_records),
                found: negative(no_records.response_code),
            }),
            Err(NetError::Dns(DnsError::Nsec {
                proof: Proof::Insecure,
                response,
                ..
            })) => Ok(Answer {
                found: negative(response.response_code),
                status: Status::Insecure,
            }),
            Err(NetError::Dns(DnsError::Nsec { proof, .. })) => Err(LookupError::Bogus(format!(
                "the denial of {name} {kind} is {proof}"
            ))),
            Err(NetError::Dns(DnsError::DnssecBogus)) => {
                Err(LookupError::Bogus(format!("{name} {kind}")))
            }
            Err(error) => Err(failed(&error)),
        }
    }

    async fn ask_plain(
        resolver: &TokioResolver,
        name: &str,
        kind: RecordType,
    ) -> Result<Answer, LookupError> {
        match resolver.lookup(absolute(name), kind).await {
            Ok(lookup) => Ok(Answer {
                found: Found::Records(lookup.answers().to_vec()),
                status: Status::Insecure,
            }),
            Err(NetError::Dns(DnsError::NoRecordsFound(no_records))) => Ok(Answer {
                found: negative(no_records.response_code),
                status: Status::Insecure,
            }),
            Err(error) => Err(failed(&error)),
        }
    }
}
