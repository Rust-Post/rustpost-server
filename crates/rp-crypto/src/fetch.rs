//! The only code that makes outbound HTTP requests on behalf of users
//! (docs/crypto.md 4.3), and so the home of the SSRF defences:
//!
//! - `https` only, except for the PKI relay, which may use `http`; ports
//!   443 and 80 only; no user info in URLs.
//! - The host is resolved once, every address returned is checked, and the
//!   request goes by IP to the first address that passes, with SNI and
//!   certificate verification against the host name. DNS rebinding cannot
//!   switch an approved name to an internal address.
//! - Redirects are followed at most three times, each re-checked from
//!   scratch, or not at all when the request says so.
//! - Bodies are read up to a limit and then the connection is dropped;
//!   DNS, connect and the whole request have timeouts.

use async_trait::async_trait;
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use rp_mail::{MemoryRateLimiter, RateLimiter};
use rustls_pki_types::{CertificateDer, ServerName};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::timeout;

pub const DNS_TIMEOUT: Duration = Duration::from_secs(3);
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(8);
pub const MAX_REDIRECTS: usize = 3;
/// Fetches per destination host per minute, per node (docs/crypto.md 2.4).
pub const PER_HOST_PER_MINUTE: u32 = 20;
const USER_AGENT: &str = "RustPost-KeyLookup/1";
/// What the queue's MTA-STS policy fetches call themselves.
pub const MTA_STS_USER_AGENT: &str = "RustPost-MTA-STS/1";

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FetchError {
    /// The SSRF rules refused the URL or every address of its host.
    Forbidden(String),
    /// The host does not exist: NXDOMAIN, or neither A nor AAAA records.
    NoSuchHost,
    Timeout,
    TooLarge,
    RateLimited,
    Failed(String),
}

impl std::fmt::Display for FetchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Forbidden(why) => write!(f, "refused: {why}"),
            Self::NoSuchHost => f.write_str("no such host"),
            Self::Timeout => f.write_str("timed out"),
            Self::TooLarge => f.write_str("response too large"),
            Self::RateLimited => f.write_str("rate limited"),
            Self::Failed(why) => write!(f, "failed: {why}"),
        }
    }
}

/// Name resolution, behind a trait so tests can answer what they like.
#[async_trait]
pub trait Resolve: Send + Sync + 'static {
    /// The A and AAAA addresses of `host`; empty for NXDOMAIN or no data.
    async fn ips(&self, host: &str) -> Result<Vec<IpAddr>, String>;
}

pub struct HickoryResolve(hickory_resolver::TokioResolver);

impl HickoryResolve {
    pub fn system() -> anyhow::Result<Self> {
        Ok(Self(
            hickory_resolver::TokioResolver::builder_tokio()?.build()?,
        ))
    }

    pub fn with_nameservers(servers: &[SocketAddr]) -> anyhow::Result<Self> {
        use hickory_resolver::config::{ConnectionConfig, NameServerConfig, ResolverConfig};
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
        let provider = hickory_resolver::net::runtime::TokioRuntimeProvider::default();
        Ok(Self(
            hickory_resolver::TokioResolver::builder_with_config(config, provider).build()?,
        ))
    }
}

#[async_trait]
impl Resolve for HickoryResolve {
    async fn ips(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        let name = if host.ends_with('.') {
            host.to_owned()
        } else {
            format!("{host}.")
        };
        match self.0.lookup_ip(name).await {
            Ok(lookup) => Ok(lookup.iter().collect()),
            Err(error) if error.is_nx_domain() || error.is_no_records_found() => Ok(Vec::new()),
            Err(error) => Err(error.to_string()),
        }
    }
}

/// Fixed answers, for tests.
#[derive(Clone, Default)]
pub struct StaticResolve(pub std::collections::HashMap<String, Vec<IpAddr>>);

#[async_trait]
impl Resolve for StaticResolve {
    async fn ips(&self, host: &str) -> Result<Vec<IpAddr>, String> {
        let key = host.trim_end_matches('.').to_ascii_lowercase();
        Ok(self.0.get(&key).cloned().unwrap_or_default())
    }
}

/// Whether the address may never be fetched from (docs/crypto.md 4.3).
pub fn is_refused(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => refused_v4(v4),
        IpAddr::V6(v6) => refused_v6(v6),
    }
}

fn in_v4(ip: Ipv4Addr, net: [u8; 4], prefix: u32) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    u32::from(ip) & mask == u32::from(Ipv4Addr::from(net)) & mask
}

fn refused_v4(ip: Ipv4Addr) -> bool {
    const RANGES: &[([u8; 4], u32)] = &[
        ([0, 0, 0, 0], 8),       // "this network", unspecified
        ([10, 0, 0, 0], 8),      // RFC 1918
        ([100, 64, 0, 0], 10),   // CGNAT
        ([127, 0, 0, 0], 8),     // loopback
        ([169, 254, 0, 0], 16),  // link-local
        ([172, 16, 0, 0], 12),   // RFC 1918
        ([192, 0, 0, 0], 24),    // IETF protocol assignments
        ([192, 0, 2, 0], 24),    // TEST-NET-1
        ([192, 88, 99, 0], 24),  // 6to4 relay anycast
        ([192, 168, 0, 0], 16),  // RFC 1918
        ([198, 18, 0, 0], 15),   // benchmarking
        ([198, 51, 100, 0], 24), // TEST-NET-2
        ([203, 0, 113, 0], 24),  // TEST-NET-3
        ([224, 0, 0, 0], 4),     // multicast
        ([240, 0, 0, 0], 4),     // reserved, and the broadcast address
    ];
    RANGES.iter().any(|(net, prefix)| in_v4(ip, *net, *prefix))
}

fn in_v6(ip: Ipv6Addr, net: [u16; 8], prefix: u32) -> bool {
    let mask = if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    };
    u128::from(ip) & mask == u128::from(Ipv6Addr::from(net)) & mask
}

fn embedded_v4(bits: u128, shift: u32) -> Ipv4Addr {
    Ipv4Addr::from(((bits >> shift) & 0xFFFF_FFFF) as u32)
}

fn refused_v6(ip: Ipv6Addr) -> bool {
    let bits = u128::from(ip);
    // Forms that embed an IPv4 address are judged by that address.
    if in_v6(ip, [0, 0, 0, 0, 0, 0xFFFF, 0, 0], 96)       // IPv4-mapped
        || (in_v6(ip, [0; 8], 96) && bits > 1)              // IPv4-compatible
        || in_v6(ip, [0x64, 0xFF9B, 0, 0, 0, 0, 0, 0], 96)
    // NAT64
    {
        return refused_v4(embedded_v4(bits, 0));
    }
    if in_v6(ip, [0x2002, 0, 0, 0, 0, 0, 0, 0], 16) {
        // 6to4
        return refused_v4(embedded_v4(bits, 80));
    }
    const RANGES: &[([u16; 8], u32)] = &[
        ([0, 0, 0, 0, 0, 0, 0, 0], 127),         // unspecified and loopback
        ([0x64, 0xFF9B, 1, 0, 0, 0, 0, 0], 48),  // local-use NAT64
        ([0x100, 0, 0, 0, 0, 0, 0, 0], 64),      // discard-only
        ([0x2001, 0, 0, 0, 0, 0, 0, 0], 23),     // IETF protocol assignments (Teredo …)
        ([0x2001, 0xDB8, 0, 0, 0, 0, 0, 0], 32), // documentation
        ([0x3FFF, 0, 0, 0, 0, 0, 0, 0], 20),     // documentation (RFC 9637)
        ([0xFC00, 0, 0, 0, 0, 0, 0, 0], 7),      // unique local
        ([0xFE80, 0, 0, 0, 0, 0, 0, 0], 10),     // link-local
        ([0xFEC0, 0, 0, 0, 0, 0, 0, 0], 10),     // site-local (deprecated)
        ([0xFF00, 0, 0, 0, 0, 0, 0, 0], 8),      // multicast
    ];
    RANGES.iter().any(|(net, prefix)| in_v6(ip, *net, *prefix))
}

/// A URL as the fetcher accepts it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Url {
    pub https: bool,
    /// Lowercase; an IPv6 literal without brackets.
    pub host: String,
    pub port: u16,
    /// Path and query, starting with `/`.
    pub target: String,
}

impl Url {
    pub fn parse(url: &str) -> Result<Self, FetchError> {
        let bad = |why: &str| FetchError::Forbidden(why.to_owned());
        let (scheme, rest) = url.split_once("://").ok_or_else(|| bad("not a URL"))?;
        let https = match scheme.to_ascii_lowercase().as_str() {
            "https" => true,
            "http" => false,
            _ => return Err(bad("scheme")),
        };
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(end);
        if authority.contains('@') {
            return Err(bad("user info in the URL"));
        }
        let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
            let (host, after) = inner.split_once(']').ok_or_else(|| bad("host"))?;
            (host.to_owned(), after.strip_prefix(':'))
        } else {
            match authority.rsplit_once(':') {
                Some((host, port)) => (host.to_owned(), Some(port)),
                None => (authority.to_owned(), None),
            }
        };
        let default = if https { 443 } else { 80 };
        let port = match port {
            None | Some("") => default,
            Some(port) => port.parse().map_err(|_| bad("port"))?,
        };
        if port != default {
            return Err(bad("port"));
        }
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if host.is_empty()
            || !host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'))
        {
            return Err(bad("host"));
        }
        let tail = tail.split('#').next().unwrap_or("");
        let target = if tail.starts_with('/') {
            tail.to_owned()
        } else {
            format!("/{tail}")
        };
        if target.chars().any(|c| c.is_ascii_control() || c == ' ') {
            return Err(bad("path"));
        }
        Ok(Self {
            https,
            host,
            port,
            target,
        })
    }

    /// `location` resolved against this URL.
    fn join(&self, location: &str) -> String {
        if location.contains("://") {
            return location.to_owned();
        }
        let scheme = if self.https { "https" } else { "http" };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if location.starts_with("//") {
            return format!("{scheme}:{location}");
        }
        if location.starts_with('/') {
            return format!("{scheme}://{host}{location}");
        }
        let base = self.target.split('?').next().unwrap_or("/");
        let dir = &base[..base.rfind('/').map_or(0, |i| i + 1)];
        format!("{scheme}://{host}{dir}{location}")
    }
}

/// One fetch.
#[derive(Clone, Debug)]
pub struct Request {
    pub url: String,
    /// A POST body with its content type; GET otherwise.
    pub post: Option<(Vec<u8>, &'static str)>,
    pub accept: &'static str,
    pub max_size: usize,
    /// Refuse `http`, also in redirects (WKD and VKS).
    pub https_only: bool,
    /// Follow redirects. When false a redirect is the answer, with its
    /// status and no body (MTA-STS: RFC 8461, section 3.3).
    pub follow_redirects: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Response {
    pub status: u16,
    pub content_type: Option<String>,
    pub body: Vec<u8>,
}

#[derive(Clone)]
pub struct Fetcher {
    resolver: Arc<dyn Resolve>,
    tls: Arc<rustls::ClientConfig>,
    allow_private: bool,
    /// Tests only: connect to this port instead of 443 or 80.
    port_override: Option<u16>,
    own_addresses: Arc<Vec<IpAddr>>,
    /// Tests only: addresses allowed although the rules refuse them.
    exempt: Arc<Vec<IpAddr>>,
    per_host: Arc<MemoryRateLimiter>,
    user_agent: &'static str,
}

impl Fetcher {
    pub fn new(
        resolver: Arc<dyn Resolve>,
        extra_roots: &[CertificateDer<'static>],
        allow_private: bool,
    ) -> anyhow::Result<Self> {
        let mut roots = rustls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        for root in extra_roots {
            roots.add(root.clone())?;
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            resolver,
            tls: Arc::new(tls),
            allow_private,
            port_override: None,
            own_addresses: Arc::new(Vec::new()),
            exempt: Arc::new(Vec::new()),
            per_host: Arc::new(MemoryRateLimiter::new(
                PER_HOST_PER_MINUTE,
                Duration::from_secs(60),
            )),
            user_agent: USER_AGENT,
        })
    }

    /// The `User-Agent` of every request, for a fetcher that does not
    /// look keys up.
    pub fn with_user_agent(mut self, user_agent: &'static str) -> Self {
        self.user_agent = user_agent;
        self
    }

    /// The server's own addresses, which are refused too.
    pub fn with_own_addresses(mut self, addresses: Vec<IpAddr>) -> Self {
        self.own_addresses = Arc::new(addresses);
        self
    }

    /// Tests only: every connection goes to this port.
    pub fn with_port_override(mut self, port: Option<u16>) -> Self {
        self.port_override = port;
        self
    }

    /// Tests only: these addresses pass although the rules refuse them,
    /// so a test server on loopback can stand for a public one.
    pub fn with_exempt_addresses(mut self, addresses: Vec<IpAddr>) -> Self {
        self.exempt = Arc::new(addresses);
        self
    }

    fn allowed(&self, ip: IpAddr) -> bool {
        self.allow_private
            || self.exempt.contains(&ip)
            || (!is_refused(ip) && !self.own_addresses.contains(&ip))
    }

    /// The addresses of `host` that may be used, in the order returned.
    pub async fn resolve(&self, host: &str) -> Result<Vec<IpAddr>, FetchError> {
        if let Ok(ip) = host.parse::<IpAddr>() {
            return if self.allowed(ip) {
                Ok(vec![ip])
            } else {
                Err(FetchError::Forbidden(format!("address {ip}")))
            };
        }
        let ips = match timeout(DNS_TIMEOUT, self.resolver.ips(host)).await {
            Err(_) => return Err(FetchError::Timeout),
            Ok(Err(error)) => return Err(FetchError::Failed(error)),
            Ok(Ok(ips)) => ips,
        };
        if ips.is_empty() {
            return Err(FetchError::NoSuchHost);
        }
        let allowed: Vec<IpAddr> = ips.into_iter().filter(|ip| self.allowed(*ip)).collect();
        if allowed.is_empty() {
            return Err(FetchError::Forbidden(format!("every address of {host}")));
        }
        Ok(allowed)
    }

    /// Fetches, following redirects, within the overall time limit.
    pub async fn fetch(&self, request: &Request) -> Result<Response, FetchError> {
        let mut url = request.url.clone();
        let mut post = request.post.clone();
        for _ in 0..=MAX_REDIRECTS {
            let parsed = Url::parse(&url)?;
            if request.https_only && !parsed.https {
                return Err(FetchError::Forbidden("not https".into()));
            }
            if !self.per_host.try_acquire(&parsed.host, 1) {
                return Err(FetchError::RateLimited);
            }
            let response = match timeout(REQUEST_TIMEOUT, self.once(&parsed, request, &post)).await
            {
                Err(_) => return Err(FetchError::Timeout),
                Ok(result) => result?,
            };
            match response {
                Hop::Done(response) => return Ok(response),
                Hop::Redirect(status, _) if !request.follow_redirects => {
                    return Ok(Response {
                        status,
                        content_type: None,
                        body: Vec::new(),
                    });
                }
                Hop::Redirect(status, location) => {
                    url = parsed.join(&location);
                    if status == 303 {
                        post = None;
                    }
                }
            }
        }
        Err(FetchError::Failed("too many redirects".into()))
    }

    async fn once(
        &self,
        url: &Url,
        request: &Request,
        post: &Option<(Vec<u8>, &'static str)>,
    ) -> Result<Hop, FetchError> {
        let ips = self.resolve(&url.host).await?;
        let port = self.port_override.unwrap_or(url.port);
        let mut last = FetchError::Failed("no address".into());
        for ip in ips {
            let addr = SocketAddr::new(ip, port);
            match timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
                Ok(Ok(tcp)) => return self.exchange(tcp, url, request, post).await,
                Ok(Err(error)) => last = FetchError::Failed(error.to_string()),
                Err(_) => last = FetchError::Timeout,
            }
        }
        Err(last)
    }

    async fn exchange(
        &self,
        tcp: TcpStream,
        url: &Url,
        request: &Request,
        post: &Option<(Vec<u8>, &'static str)>,
    ) -> Result<Hop, FetchError> {
        let failed = |e: &dyn std::fmt::Display| FetchError::Failed(e.to_string());
        let host_header = if url.host.contains(':') {
            format!("[{}]", url.host)
        } else {
            url.host.clone()
        };
        let mut builder = hyper::Request::builder()
            .uri(url.target.as_str())
            .header(hyper::header::HOST, host_header)
            .header(hyper::header::USER_AGENT, self.user_agent)
            .header(hyper::header::ACCEPT, request.accept);
        let body = match post {
            Some((body, content_type)) => {
                builder = builder
                    .method(hyper::Method::POST)
                    .header(hyper::header::CONTENT_TYPE, *content_type);
                Bytes::from(body.clone())
            }
            None => {
                builder = builder.method(hyper::Method::GET);
                Bytes::new()
            }
        };
        let http_request = builder.body(Full::new(body)).map_err(|e| failed(&e))?;
        let response = if url.https {
            let name = ServerName::try_from(url.host.clone()).map_err(|e| failed(&e))?;
            let connector = tokio_rustls::TlsConnector::from(self.tls.clone());
            let tls = connector.connect(name, tcp).await.map_err(|e| failed(&e))?;
            send(TokioIo::new(tls), http_request).await?
        } else {
            send(TokioIo::new(tcp), http_request).await?
        };
        let status = response.status().as_u16();
        if matches!(status, 301 | 302 | 303 | 307 | 308) {
            let location = response
                .headers()
                .get(hyper::header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .ok_or_else(|| FetchError::Failed("redirect without Location".into()))?;
            return Ok(Hop::Redirect(status, location.to_owned()));
        }
        let content_type = response
            .headers()
            .get(hyper::header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned);
        let declared = response
            .headers()
            .get(hyper::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<u64>().ok());
        if declared.is_some_and(|n| n > request.max_size as u64) {
            return Err(FetchError::TooLarge);
        }
        let body = Limited::new(response.into_body(), request.max_size)
            .collect()
            .await
            .map_err(|error| {
                if error.is::<http_body_util::LengthLimitError>() {
                    FetchError::TooLarge
                } else {
                    FetchError::Failed(error.to_string())
                }
            })?
            .to_bytes()
            .to_vec();
        Ok(Hop::Done(Response {
            status,
            content_type,
            body,
        }))
    }
}

enum Hop {
    Done(Response),
    Redirect(u16, String),
}

async fn send<T>(
    io: TokioIo<T>,
    request: hyper::Request<Full<Bytes>>,
) -> Result<hyper::Response<hyper::body::Incoming>, FetchError>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let failed = |e: hyper::Error| FetchError::Failed(e.to_string());
    let (mut sender, connection) = hyper::client::conn::http1::handshake(io)
        .await
        .map_err(failed)?;
    // The connection lives as long as this request; dropping the response
    // body (or a timeout) drops it.
    tokio::spawn(async move {
        let _ = connection.await;
    });
    sender.send_request(request).await.map_err(failed)
}

#[cfg(test)]
mod tests;
