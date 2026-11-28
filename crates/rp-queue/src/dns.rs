//! Name resolution for delivery, behind a trait so tests never touch the
//! network.

use async_trait::async_trait;
use hickory_resolver::TokioResolver;
use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
use hickory_resolver::net::runtime::TokioRuntimeProvider;
use hickory_resolver::proto::rr::RData;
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

#[async_trait]
pub trait Resolve: Send + Sync + 'static {
    /// MX lookup. `Err` is a temporary failure (timeout, SERVFAIL).
    async fn mx(&self, domain: &str) -> Result<MxAnswer, String>;
    /// A and AAAA lookup. An empty list means the name has no address.
    async fn ips(&self, host: &str) -> Result<Vec<IpAddr>, String>;
}

/// The system resolver (`/etc/resolv.conf`), through hickory.
pub struct HickoryResolver(TokioResolver);

impl HickoryResolver {
    pub fn from_system() -> anyhow::Result<Self> {
        Ok(Self(TokioResolver::builder_tokio()?.build()?))
    }

    /// Asks only these servers (UDP, then TCP), for closed networks and
    /// tests.
    pub fn with_nameservers(servers: &[SocketAddr]) -> anyhow::Result<Self> {
        let servers = servers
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
        let provider = TokioRuntimeProvider::default();
        Ok(Self(
            TokioResolver::builder_with_config(config, provider).build()?,
        ))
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
        match self.0.mx_lookup(absolute(domain)).await {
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
        match self.0.lookup_ip(absolute(host)).await {
            Ok(lookup) => Ok(lookup.iter().collect()),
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
