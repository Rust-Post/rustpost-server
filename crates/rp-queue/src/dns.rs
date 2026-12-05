//! Name resolution for delivery, behind a trait so tests never touch the
//! network.

use async_trait::async_trait;
use hickory_resolver::proto::rr::{RData, RecordType};
use rp_dane::{Found, Tlsa};
pub use rp_dane::{LookupError, Status};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MxAnswer {
    /// `(preference, exchange)` pairs as published. An exchange of `.` is a
    /// null MX (RFC 7505).
    Records(Vec<(u16, String)>),
    /// The domain exists but publishes no MX: deliver to its own address
    /// (RFC 5321, section 5.1).
    NoRecords,
    /// The domain does not exist.
    NxDomain,
}

/// An answer and how far DNSSEC vouches for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Validated<T> {
    pub value: T,
    pub status: Status,
}

impl<T> Validated<T> {
    pub fn insecure(value: T) -> Self {
        Self {
            value,
            status: Status::Insecure,
        }
    }

    pub fn secure(value: T) -> Self {
        Self {
            value,
            status: Status::Secure,
        }
    }
}

/// The addresses of a host. `status` covers the address records found
/// (a family without any does not count) and any CNAME on the way.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HostAddresses {
    pub ips: Vec<IpAddr>,
    /// Where a CNAME chain led, without the trailing dot, and the status
    /// of the CNAME records alone. `None` when the name had none.
    pub cname: Option<(String, Status)>,
}

#[async_trait]
pub trait Resolve: Send + Sync + 'static {
    /// MX lookup. `Err` is a temporary failure (timeout, SERVFAIL).
    async fn mx(&self, domain: &str) -> Result<MxAnswer, String>;
    /// A and AAAA lookup. An empty list means the name has no address.
    async fn ips(&self, host: &str) -> Result<Vec<IpAddr>, String>;

    /// MX lookup with its DNSSEC status, for DANE. The default is what a
    /// resolver without validation knows: everything is insecure.
    async fn mx_validated(&self, domain: &str) -> Result<Validated<MxAnswer>, LookupError> {
        self.mx(domain)
            .await
            .map(Validated::insecure)
            .map_err(LookupError::Failed)
    }

    /// A and AAAA lookup with its DNSSEC status.
    async fn ips_validated(&self, host: &str) -> Result<Validated<HostAddresses>, LookupError> {
        self.ips(host)
            .await
            .map(|ips| Validated::insecure(HostAddresses { ips, cname: None }))
            .map_err(LookupError::Failed)
    }

    /// The TLSA RRset at `name` (`_25._tcp.<host>`), empty when there is
    /// none, with its status.
    async fn tlsa(&self, name: &str) -> Result<Validated<Vec<Tlsa>>, LookupError> {
        let _ = name;
        Ok(Validated::insecure(Vec::new()))
    }

    /// The TXT records at `name`, each with its strings joined; empty when
    /// there are none or the name does not exist. `Err` is a temporary
    /// failure. MTA-STS asks for `_mta-sts.<domain>`; a resolver that does
    /// not answer TXT finds no policy anywhere.
    async fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        let _ = name;
        Ok(Vec::new())
    }
}

/// The system resolver (`/etc/resolv.conf`) or configured name servers,
/// through hickory, with DNSSEC validation as `rp_dane` does it.
pub struct HickoryResolver(rp_dane::Resolver);

impl HickoryResolver {
    pub fn new(settings: &rp_dane::Settings) -> anyhow::Result<Self> {
        Ok(Self(rp_dane::Resolver::new(settings)?))
    }

    /// The system resolver, without validation.
    pub fn from_system() -> anyhow::Result<Self> {
        Self::new(&rp_dane::Settings {
            mode: rp_dane::Mode::Off,
            cache: true,
            ..rp_dane::Settings::default()
        })
    }

    /// Asks only these servers (UDP, then TCP), without validation, for
    /// closed networks and tests.
    pub fn with_nameservers(servers: &[SocketAddr]) -> anyhow::Result<Self> {
        Self::new(&rp_dane::Settings {
            nameservers: servers.to_vec(),
            mode: rp_dane::Mode::Off,
            cache: true,
            ..rp_dane::Settings::default()
        })
    }

    /// Whether answers are validated: `Ok(false)` when validation is off,
    /// `Err` with the reason when the resolver cannot do it (auto mode).
    pub async fn dnssec_status(&self) -> Result<bool, String> {
        self.0.validation().await
    }

    /// Validates and gathers one address family. An empty answer counts as
    /// secure: only the records found decide.
    async fn family(&self, host: &str, kind: RecordType) -> Result<Family, LookupError> {
        let answer = self.0.lookup(host, kind).await?;
        let mut family = Family::default();
        for record in answer.records() {
            match &record.data {
                RData::A(a) => family.ips.push(IpAddr::V4(a.0)),
                RData::AAAA(aaaa) => family.ips.push(IpAddr::V6(aaaa.0)),
                RData::CNAME(target) => {
                    family.cname = Some(
                        target
                            .0
                            .to_ascii()
                            .trim_end_matches('.')
                            .to_ascii_lowercase(),
                    );
                    family.cname_secure &= record.proof.is_secure();
                }
                _ => {}
            }
        }
        family.status = if family.ips.is_empty() {
            Status::Secure
        } else {
            answer.status
        };
        Ok(family)
    }
}

/// One address family of a validated lookup.
struct Family {
    ips: Vec<IpAddr>,
    status: Status,
    cname: Option<String>,
    cname_secure: bool,
}

impl Default for Family {
    fn default() -> Self {
        Self {
            ips: Vec::new(),
            status: Status::Secure,
            cname: None,
            cname_secure: true,
        }
    }
}

/// Lookups use the absolute name, so a search domain is never appended.
fn absolute(name: &str) -> String {
    if name.ends_with('.') {
        name.to_owned()
    } else {
        format!("{name}.")
    }
}

#[async_trait]
impl Resolve for HickoryResolver {
    async fn mx(&self, domain: &str) -> Result<MxAnswer, String> {
        match self.0.plain().mx_lookup(absolute(domain)).await {
            Ok(lookup) => {
                let records: Vec<_> = lookup
                    .answers()
                    .iter()
                    .filter_map(|record| match &record.data {
                        RData::MX(mx) => Some((mx.preference, mx.exchange.to_ascii())),
                        _ => None,
                    })
                    .collect();
                if records.is_empty() {
                    Ok(MxAnswer::NoRecords)
                } else {
                    Ok(MxAnswer::Records(records))
                }
            }
            Err(error) if error.is_nx_domain() => Ok(MxAnswer::NxDomain),
            Err(error) if error.is_no_records_found() => Ok(MxAnswer::NoRecords),
            Err(error) => Err(error.to_string()),
        }
    }

    async fn ips(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        match self.0.plain().lookup_ip(absolute(host)).await {
            Ok(lookup) => Ok(lookup.iter().collect()),
            Err(error) if error.is_nx_domain() || error.is_no_records_found() => Ok(Vec::new()),
            Err(error) => Err(error.to_string()),
        }
    }

    async fn mx_validated(&self, domain: &str) -> Result<Validated<MxAnswer>, LookupError> {
        let answer = self.0.lookup(domain, RecordType::MX).await?;
        let value = match &answer.found {
            Found::NxDomain => MxAnswer::NxDomain,
            Found::NoData => MxAnswer::NoRecords,
            Found::Records(records) => {
                let records: Vec<_> = records
                    .iter()
                    .filter_map(|record| match &record.data {
                        RData::MX(mx) => Some((mx.preference, mx.exchange.to_ascii())),
                        _ => None,
                    })
                    .collect();
                if records.is_empty() {
                    MxAnswer::NoRecords
                } else {
                    MxAnswer::Records(records)
                }
            }
        };
        Ok(Validated {
            value,
            status: answer.status,
        })
    }

    async fn ips_validated(&self, host: &str) -> Result<Validated<HostAddresses>, LookupError> {
        let (a, aaaa) = tokio::join!(
            self.family(host, RecordType::A),
            self.family(host, RecordType::AAAA)
        );
        // A family that fails is left out while the other gives addresses,
        // as delivery without DANE does; a bogus one never is.
        let families: Vec<Family> = match (a, aaaa) {
            (Err(e), _) | (_, Err(e)) if e.is_bogus() => return Err(e),
            (Err(e), Err(_)) => return Err(e),
            (Ok(a), Ok(aaaa)) => vec![a, aaaa],
            (Ok(one), Err(_)) | (Err(_), Ok(one)) => vec![one],
        };
        let status = families
            .iter()
            .map(|f| f.status)
            .min()
            .unwrap_or(Status::Insecure);
        let cname = families.iter().find_map(|f| {
            f.cname.clone().map(|target| {
                let secure = families.iter().all(|f| f.cname_secure);
                (
                    target,
                    if secure {
                        Status::Secure
                    } else {
                        Status::Insecure
                    },
                )
            })
        });
        let ips = families.into_iter().flat_map(|f| f.ips).collect();
        Ok(Validated {
            value: HostAddresses { ips, cname },
            status,
        })
    }

    async fn tlsa(&self, name: &str) -> Result<Validated<Vec<Tlsa>>, LookupError> {
        let answer = self.0.lookup(name, RecordType::TLSA).await?;
        Ok(Validated {
            value: rp_dane::tlsa_records(answer.records()),
            status: answer.status,
        })
    }

    async fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        match self.0.plain().txt_lookup(absolute(name)).await {
            Ok(lookup) => Ok(lookup
                .answers()
                .iter()
                .filter_map(|record| match &record.data {
                    RData::TXT(txt) => Some(
                        txt.txt_data
                            .iter()
                            .map(|part| String::from_utf8_lossy(part))
                            .collect(),
                    ),
                    _ => None,
                })
                .collect()),
            Err(error) if error.is_nx_domain() || error.is_no_records_found() => Ok(Vec::new()),
            Err(error) => Err(error.to_string()),
        }
    }
}

/// Fixed answers, for tests and closed networks. Names are matched without
/// case or trailing dot; anything unknown does not exist.
#[derive(Clone, Default)]
pub struct StaticResolver {
    pub mx: HashMap<String, MxAnswer>,
    pub hosts: HashMap<String, Vec<IpAddr>>,
    pub txt: HashMap<String, Vec<String>>,
}

fn key(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

impl StaticResolver {
    pub fn with_mx(mut self, domain: &str, records: &[(u16, &str)]) -> Self {
        let records = records.iter().map(|(p, h)| (*p, h.to_string())).collect();
        self.mx.insert(key(domain), MxAnswer::Records(records));
        self
    }

    pub fn with_host(mut self, host: &str, ips: &[IpAddr]) -> Self {
        self.hosts.insert(key(host), ips.to_vec());
        self
    }

    pub fn with_txt(mut self, name: &str, records: &[&str]) -> Self {
        let records = records.iter().map(|r| r.to_string()).collect();
        self.txt.insert(key(name), records);
        self
    }
}

#[async_trait]
impl Resolve for StaticResolver {
    async fn mx(&self, domain: &str) -> Result<MxAnswer, String> {
        let name = key(domain);
        Ok(match self.mx.get(&name) {
            Some(answer) => answer.clone(),
            None if self.hosts.contains_key(&name) => MxAnswer::NoRecords,
            None => MxAnswer::NxDomain,
        })
    }

    async fn ips(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        Ok(self.hosts.get(&key(host)).cloned().unwrap_or_default())
    }

    async fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        Ok(self.txt.get(&key(name)).cloned().unwrap_or_default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A one-shot name server that answers every query with one MX.
    async fn answer_once(socket: tokio::net::UdpSocket) {
        let mut query = [0u8; 512];
        let (len, peer) = socket.recv_from(&mut query).await.unwrap();
        let query = &query[..len];
        let mut at = 12;
        while query[at] != 0 {
            at += usize::from(query[at]) + 1;
        }
        let question = &query[12..at + 5];
        let mut answer = query[..2].to_vec();
        answer.extend_from_slice(&[0x85, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]);
        answer.extend_from_slice(question);
        let exchange = b"\x02mx\x07partner\x04test\x00";
        answer.extend_from_slice(&[0xc0, 0x0c, 0, 15, 0, 1, 0, 0, 0, 60]);
        answer.extend_from_slice(&u16::try_from(2 + exchange.len()).unwrap().to_be_bytes());
        answer.extend_from_slice(&[0, 10]);
        answer.extend_from_slice(exchange);
        socket.send_to(&answer, peer).await.unwrap();
    }

    #[tokio::test]
    async fn asks_the_configured_name_servers() {
        let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server = socket.local_addr().unwrap();
        tokio::spawn(answer_once(socket));
        let resolver = HickoryResolver::with_nameservers(&[server]).unwrap();
        assert_eq!(
            resolver.mx("partner.test").await.unwrap(),
            MxAnswer::Records(vec![(10, "mx.partner.test.".into())])
        );
    }
}
