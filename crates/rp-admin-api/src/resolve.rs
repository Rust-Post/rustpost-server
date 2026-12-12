//! DNS lookups for the DNS check, behind a trait so tests never touch the
//! network.

use async_trait::async_trait;
use hickory_resolver::TokioResolver;
use hickory_resolver::net::NetError;
use hickory_resolver::proto::rr::{RData, RecordType};
pub use rp_dane::Status;
use std::net::IpAddr;
use std::sync::OnceLock;
use std::time::Duration;

/// The record types the check asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RecordKind {
    A,
    Aaaa,
    Cname,
    Mx,
    Ptr,
    Srv,
    Tlsa,
    Txt,
}

impl RecordKind {
    /// The type as zone files spell it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::A => "A",
            Self::Aaaa => "AAAA",
            Self::Cname => "CNAME",
            Self::Mx => "MX",
            Self::Ptr => "PTR",
            Self::Srv => "SRV",
            Self::Tlsa => "TLSA",
            Self::Txt => "TXT",
        }
    }

    pub(crate) fn parse(kind: &str) -> Option<Self> {
        [
            Self::A,
            Self::Aaaa,
            Self::Cname,
            Self::Mx,
            Self::Ptr,
            Self::Srv,
            Self::Tlsa,
            Self::Txt,
        ]
        .into_iter()
        .find(|k| k.as_str() == kind)
    }
}

/// Why a lookup gave no answer at all. A name or record that does not exist
/// is an answer (an empty one), not an error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsError {
    /// Nobody answered in time.
    Timeout,
    /// SERVFAIL, an unreachable resolver, a malformed name and the like.
    Failed,
    /// DNSSEC validation failed: the answer is "bogus".
    Bogus,
    /// This resolver cannot validate: its upstream does not pass DNSSEC
    /// records along, or it never validates (test resolvers).
    Unvalidated,
}

impl DnsError {
    /// The `detail` code of a check entry that failed this way.
    pub fn code(self) -> &'static str {
        match self {
            Self::Timeout => "dns.timeout",
            Self::Failed => "dns.failed",
            Self::Bogus => "dnssec.bogus",
            Self::Unvalidated => "dnssec.unavailable",
        }
    }
}

#[async_trait]
pub trait DnsResolver: Send + Sync + 'static {
    /// The records of `kind` at `name`, each in zone-file syntax as the
    /// admin API shows them: `10 mail.example.org.` for MX,
    /// `0 1 465 mail.example.org.` for SRV, the target with its trailing
    /// dot for CNAME and PTR, the address for A and AAAA, and for TXT the
    /// text with its strings joined and without quotes. Empty when the name
    /// or the record does not exist.
    ///
    /// `name` is absolute, with the trailing dot. A PTR lookup gets the
    /// reverse name (see [`reverse_name`]). Answers must not come from a
    /// cache: the caller is watching a change propagate.
    async fn lookup(&self, name: &str, kind: RecordKind) -> Result<Vec<String>, DnsError>;

    /// The same lookup, validated with DNSSEC (docs/dane.md), and whether
    /// DNSSEC vouches for the answer; for an empty one, for the denial.
    /// The default cannot validate.
    async fn lookup_validated(
        &self,
        name: &str,
        kind: RecordKind,
    ) -> Result<(Vec<String>, Status), DnsError> {
        let _ = (name, kind);
        Err(DnsError::Unvalidated)
    }

    /// [`DnsResolver::lookup_validated`], with the lowest TTL of the
    /// records found, when the resolver tells it (the key switch waits
    /// that long, docs/acme.md 6). The default does not.
    async fn lookup_validated_ttl(
        &self,
        name: &str,
        kind: RecordKind,
    ) -> Result<(Vec<String>, Status, Option<u32>), DnsError> {
        let (records, status) = self.lookup_validated(name, kind).await?;
        Ok((records, status, None))
    }
}

/// `4.3.2.1.in-addr.arpa.` or the nibble form under `ip6.arpa.`.
pub fn reverse_name(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, d] = v4.octets();
            format!("{d}.{c}.{b}.{a}.in-addr.arpa.")
        }
        IpAddr::V6(v6) => {
            let mut name = String::with_capacity(73);
            for byte in v6.octets().iter().rev() {
                name.push_str(&format!("{:x}.{:x}.", byte & 0x0f, byte >> 4));
            }
            name.push_str("ip6.arpa.");
            name
        }
    }
}

/// The system resolver (`/etc/resolv.conf`), through hickory, without its
/// cache. Built on first use, so creating one needs neither a runtime nor
/// a readable resolver configuration. Validated lookups go through
/// `rp_dane` in auto mode: when the resolver strips DNSSEC records they
/// answer [`DnsError::Unvalidated`].
#[derive(Default)]
pub struct SystemResolver(
    OnceLock<Option<TokioResolver>>,
    OnceLock<Option<rp_dane::Resolver>>,
);

/// One query and one retry fit inside the check's 5 s limit per lookup.
const QUERY_TIMEOUT: Duration = Duration::from_secs(2);

impl SystemResolver {
    pub fn new() -> Self {
        Self::default()
    }

    fn resolver(&self) -> Option<&TokioResolver> {
        self.0
            .get_or_init(|| {
                let build = || {
                    let mut builder = TokioResolver::builder_tokio()?;
                    let options = builder.options_mut();
                    options.cache_size = 0;
                    options.timeout = QUERY_TIMEOUT;
                    options.attempts = 2;
                    builder.build()
                };
                build()
                    .inspect_err(|error| tracing::warn!(%error, "cannot read the DNS settings"))
                    .ok()
            })
            .as_ref()
    }

    fn validating(&self) -> Option<&rp_dane::Resolver> {
        self.1
            .get_or_init(|| {
                let settings = rp_dane::Settings {
                    mode: rp_dane::Mode::Auto,
                    cache: false,
                    timeout: Some(QUERY_TIMEOUT),
                    attempts: Some(2),
                    ..rp_dane::Settings::default()
                };
                rp_dane::Resolver::new(&settings)
                    .inspect_err(|error| tracing::warn!(%error, "cannot read the DNS settings"))
                    .ok()
            })
            .as_ref()
    }
}

fn record_type(kind: RecordKind) -> RecordType {
    match kind {
        RecordKind::A => RecordType::A,
        RecordKind::Aaaa => RecordType::AAAA,
        RecordKind::Cname => RecordType::CNAME,
        RecordKind::Mx => RecordType::MX,
        RecordKind::Ptr => RecordType::PTR,
        RecordKind::Srv => RecordType::SRV,
        RecordKind::Tlsa => RecordType::TLSA,
        RecordKind::Txt => RecordType::TXT,
    }
}

fn absolute(name: String) -> String {
    if name.ends_with('.') {
        name
    } else {
        format!("{name}.")
    }
}

fn render(data: &RData, kind: RecordKind) -> Option<String> {
    match (kind, data) {
        (RecordKind::A, RData::A(a)) => Some(a.0.to_string()),
        (RecordKind::Aaaa, RData::AAAA(aaaa)) => Some(aaaa.0.to_string()),
        (RecordKind::Cname, RData::CNAME(cname)) => Some(absolute(cname.0.to_ascii())),
        (RecordKind::Ptr, RData::PTR(ptr)) => Some(absolute(ptr.0.to_ascii())),
        (RecordKind::Mx, RData::MX(mx)) => Some(format!(
            "{} {}",
            mx.preference,
            absolute(mx.exchange.to_ascii())
        )),
        (RecordKind::Srv, RData::SRV(srv)) => Some(format!(
            "{} {} {} {}",
            srv.priority,
            srv.weight,
            srv.port,
            absolute(srv.target.to_ascii())
        )),
        (RecordKind::Tlsa, RData::TLSA(tlsa)) => Some(rp_dane::tlsa_of(tlsa).to_string()),
        (RecordKind::Txt, RData::TXT(txt)) => Some(
            txt.txt_data
                .iter()
                .map(|part| String::from_utf8_lossy(part))
                .collect(),
        ),
        _ => None,
    }
}

#[async_trait]
impl DnsResolver for SystemResolver {
    async fn lookup(&self, name: &str, kind: RecordKind) -> Result<Vec<String>, DnsError> {
        let resolver = self.resolver().ok_or(DnsError::Failed)?;
        match resolver
            .lookup(absolute(name.to_owned()), record_type(kind))
            .await
        {
            // The answer section can carry the CNAME chain that led here;
            // only the records of the type asked for count.
            Ok(lookup) => Ok(lookup
                .answers()
                .iter()
                .filter_map(|record| render(&record.data, kind))
                .collect()),
            Err(error) if error.is_nx_domain() || error.is_no_records_found() => Ok(Vec::new()),
            Err(NetError::Timeout) => Err(DnsError::Timeout),
            Err(error) => {
                tracing::debug!(%name, kind = kind.as_str(), %error, "DNS lookup failed");
                Err(DnsError::Failed)
            }
        }
    }

    async fn lookup_validated(
        &self,
        name: &str,
        kind: RecordKind,
    ) -> Result<(Vec<String>, Status), DnsError> {
        let (records, status, _) = self.lookup_validated_ttl(name, kind).await?;
        Ok((records, status))
    }

    async fn lookup_validated_ttl(
        &self,
        name: &str,
        kind: RecordKind,
    ) -> Result<(Vec<String>, Status, Option<u32>), DnsError> {
        let resolver = self.validating().ok_or(DnsError::Failed)?;
        if resolver.validation().await != Ok(true) {
            return Err(DnsError::Unvalidated);
        }
        match resolver.lookup(name, record_type(kind)).await {
            Ok(answer) => {
                let wanted = || {
                    answer
                        .records()
                        .iter()
                        .filter(move |record| render(&record.data, kind).is_some())
                };
                Ok((
                    wanted()
                        .filter_map(|record| render(&record.data, kind))
                        .collect(),
                    answer.status,
                    wanted().map(|record| record.ttl).min(),
                ))
            }
            Err(rp_dane::LookupError::Bogus(why)) => {
                tracing::debug!(%name, kind = kind.as_str(), %why, "DNSSEC validation failed");
                Err(DnsError::Bogus)
            }
            Err(rp_dane::LookupError::Timeout) => Err(DnsError::Timeout),
            Err(rp_dane::LookupError::Failed(why)) => {
                tracing::debug!(%name, kind = kind.as_str(), %why, "DNS lookup failed");
                Err(DnsError::Failed)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reverse_names() {
        assert_eq!(
            reverse_name("192.0.2.25".parse().unwrap()),
            "25.2.0.192.in-addr.arpa."
        );
        assert_eq!(
            reverse_name("2001:db8::25".parse().unwrap()),
            "5.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa."
        );
    }

    #[test]
    fn kinds_round_trip() {
        for kind in ["A", "AAAA", "CNAME", "MX", "PTR", "SRV", "TLSA", "TXT"] {
            assert_eq!(RecordKind::parse(kind).unwrap().as_str(), kind);
        }
        assert_eq!(RecordKind::parse("NS"), None);
    }
}
