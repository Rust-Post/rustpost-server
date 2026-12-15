//! The live DNS check (docs/admin-api.md, "DNS check and DKIM keys"): looks
//! up each record a domain should publish and says how it stands.
//!
//! Lookups run in parallel, each with its own time limit, and a failed one
//! is a result like any other. Judging the answers is pure code over the
//! strings the resolver returned.

use crate::model::{DnsRecord, DnsRecordCheck};
use crate::resolve::{DnsError, DnsResolver, RecordKind, Status, reverse_name};
use rp_dane::Tlsa;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

/// The limit of each lookup.
pub const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

type Answer = Result<Vec<String>, DnsError>;
type Validated = Result<(Vec<String>, Status), DnsError>;

/// The server's certificate chains, server certificate first, for the
/// DANE entries: the one the listener serves, a real one to be served
/// (the certificate file now; in managed mode a stored certificate the
/// listener has not loaded yet), and throwaway ones carrying a key a
/// future certificate may have (in managed mode the current key after a
/// switch and the staged one). Empty without `[tls]`.
#[derive(Clone, Debug, Default)]
pub struct Certificates {
    pub served: Vec<Vec<u8>>,
    pub pending: Option<Vec<Vec<u8>>>,
    pub upcoming: Vec<Vec<Vec<u8>>>,
    /// When the chains were read, Unix seconds: what a DANE-TA check
    /// judges dates at.
    pub now: i64,
    /// False when the upcoming keys could not be read: the TLSA list is
    /// incomplete, and the check says so (`dane.keys_unreadable`).
    pub incomplete: bool,
}

/// How one record stands.
#[derive(Debug, PartialEq, Eq)]
struct Verdict {
    status: &'static str,
    detail: Option<&'static str>,
}

const OK: Verdict = Verdict {
    status: "ok",
    detail: None,
};
const MISSING: Verdict = Verdict {
    status: "missing",
    detail: None,
};

const fn warning(detail: &'static str) -> Verdict {
    Verdict {
        status: "warning",
        detail: Some(detail),
    }
}

const fn mismatch(detail: &'static str) -> Verdict {
    Verdict {
        status: "mismatch",
        detail: Some(detail),
    }
}

/// Names compare without case or trailing dot.
fn norm(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn absolute(name: &str) -> String {
    format!("{}.", name.trim_end_matches('.'))
}

/// Starts a lookup on its own task, so all of them run at once.
fn spawn_lookup(
    resolver: &Arc<dyn DnsResolver>,
    name: String,
    kind: RecordKind,
) -> tokio::task::JoinHandle<Answer> {
    let resolver = resolver.clone();
    tokio::spawn(async move {
        match tokio::time::timeout(LOOKUP_TIMEOUT, resolver.lookup(&name, kind)).await {
            Ok(answer) => answer,
            Err(_) => Err(DnsError::Timeout),
        }
    })
}

async fn finish(handle: tokio::task::JoinHandle<Answer>) -> Answer {
    handle.await.unwrap_or(Err(DnsError::Failed))
}

/// Starts a validated lookup on its own task.
fn spawn_validated(
    resolver: &Arc<dyn DnsResolver>,
    name: String,
    kind: RecordKind,
) -> tokio::task::JoinHandle<Validated> {
    let resolver = resolver.clone();
    tokio::spawn(async move {
        match tokio::time::timeout(LOOKUP_TIMEOUT, resolver.lookup_validated(&name, kind)).await {
            Ok(answer) => answer,
            Err(_) => Err(DnsError::Timeout),
        }
    })
}

async fn finish_validated(handle: tokio::task::JoinHandle<Validated>) -> Validated {
    handle.await.unwrap_or(Err(DnsError::Failed))
}

fn entry(
    record: DnsRecord,
    status: &'static str,
    detail: Option<&'static str>,
    found: Vec<String>,
) -> DnsRecordCheck {
    DnsRecordCheck {
        record,
        status,
        found,
        detail,
    }
}

/// A `dnssec` entry: are the records looked up secure? `found` says
/// `secure`, `insecure` or `bogus`. Without records (no MX, no address,
/// or no such name) there is nothing for DNSSEC to vouch for: `missing`.
fn dnssec(record: DnsRecord, answer: Validated) -> DnsRecordCheck {
    match answer {
        Ok((found, _)) if found.is_empty() => entry(record, "missing", None, Vec::new()),
        Ok((_, Status::Secure)) => entry(record, "ok", None, vec!["secure".into()]),
        Ok((_, Status::Insecure)) => entry(
            record,
            "warning",
            Some("dnssec.insecure"),
            vec!["insecure".into()],
        ),
        Err(DnsError::Bogus) => entry(
            record,
            "mismatch",
            Some("dnssec.bogus"),
            vec!["bogus".into()],
        ),
        Err(error) => entry(record, "error", Some(error.code()), Vec::new()),
    }
}

/// A `dane` entry: does the published TLSA RRset cover the entry's chain,
/// as a DANE sender checks it, and every other real chain with its key
/// (`also`)? `next` marks the entry for a key the server has not loaded
/// yet; an `also` chain not covered is one too.
fn dane(
    tlsa: &crate::dns::TlsaEntry,
    answer: Validated,
    hostname: &str,
    now: i64,
) -> DnsRecordCheck {
    let (record, chain, next) = (tlsa.record.clone(), &tlsa.chain, tlsa.next);
    let (found, status) = match answer {
        Ok(found) => found,
        Err(DnsError::Bogus) => return entry(record, "mismatch", Some("dnssec.bogus"), Vec::new()),
        Err(error) => return entry(record, "error", Some(error.code()), Vec::new()),
    };
    let published: Vec<Tlsa> = found.iter().filter_map(|t| Tlsa::parse(t).ok()).collect();
    let accepts = |chain: &[Vec<u8>]| crate::dns::dane_accepts(&found, hostname, chain, now);
    let covered = accepts(chain);
    let (status, detail) = if found.is_empty() && !next {
        ("missing", None)
    } else if found.is_empty() || (next && (!covered || status != Status::Secure)) {
        ("warning", Some("dane.next_key"))
    } else if status != Status::Secure {
        ("warning", Some("dane.insecure"))
    } else if covered {
        ("ok", None)
    } else if !published.iter().any(Tlsa::usable) {
        ("mismatch", Some("dane.unusable"))
    } else {
        ("mismatch", Some("dane.other_key"))
    };
    // A certificate to be served with the same key: a record that names
    // the served certificate (`3 0 1`) does not cover it.
    let (status, detail) = if status == "ok" && !tlsa.also.iter().all(|other| accepts(other)) {
        ("warning", Some("dane.next_key"))
    } else {
        (status, detail)
    };
    entry(record, status, detail, found)
}

fn checked(
    record: DnsRecord,
    answer: Answer,
    judge: impl FnOnce(&[String]) -> Verdict,
) -> DnsRecordCheck {
    let (verdict, found) = match answer {
        Ok(found) => (judge(&found), found),
        Err(error) => {
            let verdict = Verdict {
                status: "error",
                detail: Some(error.code()),
            };
            (verdict, Vec::new())
        }
    };
    DnsRecordCheck {
        record,
        status: verdict.status,
        found,
        detail: verdict.detail,
    }
}

/// What the rules need to know about the server.
struct Server {
    /// Normalized.
    hostname: String,
    /// The hostname's addresses, as far as DNS gave them.
    addresses: Vec<IpAddr>,
}

/// One lookup of the check under way.
enum Pending {
    Plain(tokio::task::JoinHandle<Answer>),
    Validated(tokio::task::JoinHandle<Validated>),
    Nothing,
}

/// Checks `records` (what `GET .../dns` lists for a domain) and the
/// server's own name. Returns `(records, server)`.
pub async fn run(
    resolver: &Arc<dyn DnsResolver>,
    hostname: &str,
    records: Vec<DnsRecord>,
    tls_names: &[String],
    certificates: &Certificates,
) -> (Vec<DnsRecordCheck>, Vec<DnsRecordCheck>) {
    let lookups: Vec<_> = records
        .iter()
        .map(
            |record| match (record.purpose, RecordKind::parse(record.kind)) {
                // DNSSEC is what senders see of the domain: its MX RRset.
                ("dnssec", _) => Pending::Validated(spawn_validated(
                    resolver,
                    record.name.clone(),
                    RecordKind::Mx,
                )),
                (_, Some(kind)) => {
                    Pending::Plain(spawn_lookup(resolver, record.name.clone(), kind))
                }
                (_, None) => Pending::Nothing,
            },
        )
        .collect();
    let host_dnssec = crate::dns::host_dnssec_record(hostname);
    let host_secure = spawn_validated(resolver, host_dnssec.name.clone(), RecordKind::A);
    let tlsa = crate::dns::tlsa_entries(
        hostname,
        &certificates.served,
        certificates.pending.as_deref(),
        &certificates.upcoming,
    );
    let tlsa_lookup = (!tlsa.is_empty())
        .then(|| spawn_validated(resolver, tlsa[0].record.name.clone(), RecordKind::Tlsa));
    // WKD's name may hold the server's addresses instead of a CNAME.
    let wkd_addresses: Vec<_> = records
        .iter()
        .map(|record| {
            (record.purpose == "wkd").then(|| {
                (
                    spawn_lookup(resolver, record.name.clone(), RecordKind::A),
                    spawn_lookup(resolver, record.name.clone(), RecordKind::Aaaa),
                )
            })
        })
        .collect();
    // The server's own chain (addresses, then their reverse names) runs
    // next to the domain's lookups, not after them.
    let host = absolute(hostname);
    let a = spawn_lookup(resolver, host.clone(), RecordKind::A);
    let aaaa = spawn_lookup(resolver, host.clone(), RecordKind::Aaaa);
    let (a, aaaa) = (finish(a).await, finish(aaaa).await);
    let addresses: Vec<IpAddr> = [&a, &aaaa]
        .into_iter()
        .flat_map(|answer| answer.iter().flatten())
        .filter_map(|address| address.parse().ok())
        .collect();
    let reverse: Vec<_> = addresses
        .iter()
        .map(|ip| {
            let name = reverse_name(*ip);
            (name.clone(), spawn_lookup(resolver, name, RecordKind::Ptr))
        })
        .collect();

    let server = Server {
        hostname: norm(hostname),
        addresses,
    };
    let mut checks = Vec::with_capacity(records.len());
    for ((record, lookup), addresses) in records.into_iter().zip(lookups).zip(wkd_addresses) {
        let answer = match lookup {
            Pending::Plain(handle) => finish(handle).await,
            Pending::Validated(handle) => {
                checks.push(dnssec(record, finish_validated(handle).await));
                continue;
            }
            Pending::Nothing => Err(DnsError::Failed),
        };
        if let Some((a, aaaa)) = addresses {
            let (a, aaaa) = (finish(a).await, finish(aaaa).await);
            checks.push(wkd(record, answer, a, aaaa, &server, tls_names));
            continue;
        }
        checks.push(judge_record(record, answer, &server));
    }

    let mut about_server = host_checks(&host, a, aaaa);
    for (name, lookup) in reverse {
        let record = DnsRecord {
            kind: "PTR",
            name,
            value: host.clone(),
            purpose: "ptr",
            required: true,
        };
        about_server.push(checked(record, finish(lookup).await, |found| {
            if found.is_empty() {
                MISSING
            } else if found.iter().any(|name| norm(name) == server.hostname) {
                OK
            } else {
                mismatch("ptr.other_name")
            }
        }));
    }
    about_server.push(dnssec(host_dnssec, finish_validated(host_secure).await));
    if certificates.incomplete {
        // Which keys are to come could not be read: say so, rather than
        // judge an incomplete list as complete.
        about_server.push(entry(
            DnsRecord {
                kind: "TLSA",
                name: format!("_25._tcp.{}.", hostname.trim_end_matches('.')),
                value: String::new(),
                purpose: "dane",
                required: false,
            },
            "error",
            Some("dane.keys_unreadable"),
            Vec::new(),
        ));
    }
    if let Some(lookup) = tlsa_lookup {
        let answer = finish_validated(lookup).await;
        let upcoming = tlsa.iter().any(|entry| entry.next) || certificates.incomplete;
        for entry in &tlsa {
            let mut check = dane(entry, answer.clone(), hostname, certificates.now);
            // The served key's record stays until the served certificate
            // carries the new key (docs/acme.md 6): say so while one waits.
            if upcoming && !entry.next && check.status == "ok" {
                check.detail = Some("dane.in_use");
            }
            about_server.push(check);
        }
    }
    (checks, about_server)
}

/// One entry per address family the hostname has; a family whose lookup
/// failed is an `error` entry; `missing` if DNS knows no address at all.
fn host_checks(host: &str, a: Answer, aaaa: Answer) -> Vec<DnsRecordCheck> {
    let resolved = |answer: &Answer| matches!(answer, Ok(found) if !found.is_empty());
    let any_resolved = resolved(&a) || resolved(&aaaa);
    let record = |kind, required| DnsRecord {
        kind,
        name: host.to_owned(),
        // Any address will do, so there is nothing to recommend.
        value: String::new(),
        purpose: "host",
        required,
    };
    let mut checks = Vec::new();
    for (kind, answer) in [("A", a), ("AAAA", aaaa)] {
        match &answer {
            Ok(found) if found.is_empty() => {}
            Ok(_) => checks.push(checked(record(kind, true), answer, |_| OK)),
            // A family that cannot be looked up only matters while the
            // other one gives no address either.
            Err(_) => checks.push(checked(record(kind, !any_resolved), answer, |_| OK)),
        }
    }
    if checks.is_empty() {
        checks.push(checked(record("A", true), Ok(Vec::new()), |_| MISSING));
    }
    checks
}

fn judge_record(record: DnsRecord, answer: Answer, server: &Server) -> DnsRecordCheck {
    match record.purpose {
        "mx" => checked(record, answer, |found| mx(found, &server.hostname)),
        "spf" => {
            // The apex has other TXT records; only SPF ones are an answer.
            let answer = answer.map(|found| found.into_iter().filter(|t| is_spf(t)).collect());
            let domain = norm(&record.name);
            checked(record, answer, |found| spf(found, &domain, server))
        }
        "dmarc" => checked(record, answer, dmarc),
        "dkim" => {
            let ours = dkim_public_key(&record.value);
            checked(record, answer, |found| dkim(found, ours.as_deref()))
        }
        _ => {
            let wanted = canonical(&record.value);
            checked(record, answer, |found| {
                if found.is_empty() {
                    MISSING
                } else if found.iter().any(|value| canonical(value) == wanted) {
                    OK
                } else {
                    Verdict {
                        status: "mismatch",
                        detail: None,
                    }
                }
            })
        }
    }
}

/// The WKD name (docs/crypto.md 6.2): a CNAME to the hostname, or address
/// records equal to the hostname's; and the TLS certificate must name it.
fn wkd(
    record: DnsRecord,
    cname: Answer,
    a: Answer,
    aaaa: Answer,
    server: &Server,
    tls_names: &[String],
) -> DnsRecordCheck {
    let name = norm(&record.name);
    let certified = rp_crypto::x509::names_cover(tls_names, &name);
    let cname = match cname {
        Ok(found) => found,
        Err(error) => return checked(record, Err(error), |_| OK),
    };
    if !cname.is_empty() {
        return checked(record, Ok(cname), |found| {
            if !found.iter().any(|target| norm(target) == server.hostname) {
                mismatch("wkd.other_host")
            } else if !certified {
                warning("wkd.no_certificate")
            } else {
                OK
            }
        });
    }
    let addresses: Vec<String> = match (a, aaaa) {
        (Err(error), _) | (_, Err(error)) => return checked(record, Err(error), |_| OK),
        (Ok(a), Ok(aaaa)) => a.into_iter().chain(aaaa).collect(),
    };
    checked(record, Ok(addresses), |found| {
        let ips: Vec<IpAddr> = found.iter().filter_map(|ip| ip.parse().ok()).collect();
        if found.is_empty() {
            MISSING
        } else if server.addresses.is_empty()
            || ips.len() != found.len()
            || !ips.iter().all(|ip| server.addresses.contains(ip))
        {
            mismatch("wkd.other_host")
        } else if !certified {
            warning("wkd.no_certificate")
        } else {
            OK
        }
    })
}

/// A record value with trailing dots, case and spacing out of the way.
fn canonical(value: &str) -> String {
    value
        .split_whitespace()
        .map(norm)
        .collect::<Vec<_>>()
        .join(" ")
}

fn mx(found: &[String], hostname: &str) -> Verdict {
    if found.is_empty() {
        return MISSING;
    }
    let records: Vec<(u32, String)> = found
        .iter()
        .filter_map(|record| {
            let (preference, exchange) = record.split_once(' ')?;
            Some((preference.trim().parse().ok()?, norm(exchange)))
        })
        .collect();
    let ours = records
        .iter()
        .filter(|(_, exchange)| exchange == hostname)
        .map(|(preference, _)| *preference)
        .min();
    let best = records.iter().map(|(preference, _)| *preference).min();
    match ours {
        None => mismatch("mx.other_host"),
        Some(ours) if Some(ours) != best => warning("mx.not_first"),
        Some(_) => OK,
    }
}

fn has_version(txt: &str, version: &str) -> bool {
    let txt = txt.trim_start();
    txt.get(..version.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(version))
        && txt[version.len()..]
            .chars()
            .next()
            .is_none_or(|next| next == ';' || next.is_ascii_whitespace())
}

fn is_spf(txt: &str) -> bool {
    has_version(txt, "v=spf1")
}

/// Whether `ip4:`/`ip6:` argument `network` (an address with an optional
/// prefix length) covers `address`.
fn network_covers(network: &str, address: IpAddr) -> bool {
    let (base, prefix) = match network.split_once('/') {
        Some((base, prefix)) => (base, prefix.parse::<u32>().ok()),
        None => (network, None),
    };
    let bits = |ip: IpAddr| match ip {
        IpAddr::V4(v4) => (u128::from(u32::from(v4)), 32),
        IpAddr::V6(v6) => (u128::from(v6), 128),
    };
    let Ok(base) = base.parse::<IpAddr>() else {
        return false;
    };
    if base.is_ipv4() != address.is_ipv4() {
        return false;
    }
    let ((base, width), (address, _)) = (bits(base), bits(address));
    let prefix = match (network.contains('/'), prefix) {
        (false, _) => width,
        (true, Some(prefix)) if prefix <= width => prefix,
        (true, _) => return false,
    };
    if prefix == 0 {
        return true;
    }
    let shift = width - prefix;
    (base >> shift) == (address >> shift)
}

fn spf(found: &[String], domain: &str, server: &Server) -> Verdict {
    let record = match found {
        [] => return MISSING,
        [record] => record,
        _ => return mismatch("spf.multiple"),
    };
    let mut authorized = false;
    let mut delegated = false;
    // The qualifier of `all`; terms after it are never evaluated.
    let mut all = None;
    for term in record.split_whitespace().skip(1) {
        let term = term.to_ascii_lowercase();
        let name_end = term.find([':', '/', '=']).unwrap_or(term.len());
        if term[name_end..].starts_with('=') {
            delegated |= &term[..name_end] == "redirect";
            continue;
        }
        let (qualifier, mechanism) = match term.chars().next() {
            Some(q @ ('+' | '-' | '~' | '?')) => (q, &term[1..]),
            _ => ('+', term.as_str()),
        };
        let (name, argument) = match mechanism.find([':', '/']) {
            Some(at) => mechanism.split_at(at),
            None => (mechanism, ""),
        };
        // `a:host/24` and `mx/24`: the name is what counts here.
        let target = argument
            .strip_prefix(':')
            .map(|rest| rest.split('/').next().unwrap_or(rest));
        match name {
            "all" => {
                all = Some(qualifier);
                break;
            }
            "include" => delegated = true,
            _ if qualifier != '+' => {}
            "mx" => authorized |= target.is_none_or(|target| norm(target) == domain),
            "a" => authorized |= target.is_some_and(|target| norm(target) == server.hostname),
            "ip4" | "ip6" => {
                let network = argument.strip_prefix(':').unwrap_or("");
                authorized |= server
                    .addresses
                    .iter()
                    .any(|address| network_covers(network, *address));
            }
            _ => {}
        }
    }
    match (authorized, all) {
        (_, Some('+')) => warning("spf.pass_all"),
        (false, _) if delegated => warning("spf.unverified_include"),
        (false, _) => mismatch("spf.not_authorized"),
        (true, Some('~')) => warning("spf.soft_fail"),
        (true, Some('-')) => OK,
        (true, _) => warning("spf.neutral"),
    }
}

/// `tag=value` pairs of a DKIM or DMARC record, tags in lower case.
fn tags(txt: &str) -> Vec<(String, String)> {
    txt.split(';')
        .filter_map(|pair| {
            let (tag, value) = pair.split_once('=')?;
            Some((tag.trim().to_ascii_lowercase(), value.trim().to_owned()))
        })
        .collect()
}

fn tag<'a>(tags: &'a [(String, String)], name: &str) -> Option<&'a str> {
    tags.iter()
        .find(|(tag, _)| tag == name)
        .map(|(_, value)| value.as_str())
}

fn dmarc(found: &[String]) -> Verdict {
    if found.is_empty() {
        return MISSING;
    }
    let records: Vec<_> = found
        .iter()
        .filter(|txt| has_version(txt, "v=DMARC1"))
        .collect();
    let record = match records.as_slice() {
        [] => return mismatch("dmarc.invalid"),
        [record] => tags(record),
        _ => return mismatch("dmarc.multiple"),
    };
    let policy = tag(&record, "p").map(str::to_ascii_lowercase);
    match policy.as_deref() {
        Some("quarantine" | "reject") => {
            if tag(&record, "rua").is_some_and(|rua| !rua.is_empty()) {
                OK
            } else {
                warning("dmarc.no_reports")
            }
        }
        Some("none") => warning("dmarc.policy_none"),
        _ => mismatch("dmarc.invalid"),
    }
}

/// The `p=` of a DKIM record without the spaces DNS tools fold in. `None`
/// if the record has no `p=` at all.
fn dkim_public_key(txt: &str) -> Option<String> {
    tag(&tags(txt), "p").map(|p| p.split_whitespace().collect())
}

fn dkim(found: &[String], ours: Option<&str>) -> Verdict {
    if found.is_empty() {
        return MISSING;
    }
    let keys: Vec<_> = found.iter().map(|txt| dkim_public_key(txt)).collect();
    if ours.is_some() && keys.iter().any(|key| key.as_deref() == ours) {
        OK
    } else if keys.iter().any(|key| key.as_deref() == Some("")) {
        mismatch("dkim.revoked")
    } else {
        mismatch("dkim.other_key")
    }
}

/// Whether the DKIM `record` is published as it stands: what activating a
/// key asks before it lets the key sign.
pub async fn dkim_published(resolver: &Arc<dyn DnsResolver>, record: &DnsRecord) -> bool {
    let lookup = spawn_lookup(resolver, record.name.clone(), RecordKind::Txt);
    match finish(lookup).await {
        Ok(found) => dkim(&found, dkim_public_key(&record.value).as_deref()) == OK,
        Err(_) => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server() -> Server {
        Server {
            hostname: "mail.example.net".into(),
            addresses: vec![
                "192.0.2.25".parse().unwrap(),
                "2001:db8::25".parse().unwrap(),
            ],
        }
    }

    fn spf_of(record: &str) -> Verdict {
        spf(&[record.to_owned()], "example.org", &server())
    }

    #[test]
    fn spf_authorization() {
        for record in [
            "v=spf1 mx -all",
            "v=spf1 +MX -all",
            "v=spf1 mx/24 -all",
            "v=spf1 mx:example.org -all",
            "v=spf1 a:mail.example.net -all",
            "v=spf1 a:MAIL.example.net./24 -all",
            "v=spf1 ip4:192.0.2.25 -all",
            "v=spf1 ip4:192.0.2.0/24 -all",
            "v=spf1 ip6:2001:db8::/32 -all",
            "v=spf1 ip4:198.51.100.1 ip6:2001:db8::25 -all",
            "v=spf1 include:_spf.example.com mx -all",
        ] {
            assert_eq!(spf_of(record), OK, "{record}");
        }
        for record in [
            "v=spf1 -all",
            "v=spf1 a -all",
            "v=spf1 a:other.example.net -all",
            "v=spf1 mx:other.org -all",
            "v=spf1 -mx -all",
            "v=spf1 ~mx ~all",
            "v=spf1 ip4:192.0.2.0/28 -all",
            "v=spf1 ip4:192.0.2.25/33 -all",
            "v=spf1 ip4:nonsense -all",
            "v=spf1 ip6:2001:db9::/32 -all",
            // Terms after `all` are never reached.
            "v=spf1 -all mx",
        ] {
            assert_eq!(spf_of(record), mismatch("spf.not_authorized"), "{record}");
        }
    }

    #[test]
    fn spf_warnings() {
        assert_eq!(spf_of("v=spf1 mx ~all"), warning("spf.soft_fail"));
        assert_eq!(spf_of("v=spf1 mx ?all"), warning("spf.neutral"));
        assert_eq!(spf_of("v=spf1 mx"), warning("spf.neutral"));
        assert_eq!(spf_of("v=spf1 mx +all"), warning("spf.pass_all"));
        assert_eq!(spf_of("v=spf1 all"), warning("spf.pass_all"));
        for record in [
            "v=spf1 include:_spf.example.com -all",
            "v=spf1 ?include:_spf.example.com ~all",
            "v=spf1 redirect=_spf.example.com",
        ] {
            assert_eq!(
                spf_of(record),
                warning("spf.unverified_include"),
                "{record}"
            );
        }
        let two = ["v=spf1 mx -all".to_owned(), "v=spf1 -all".to_owned()];
        assert_eq!(
            spf(&two, "example.org", &server()),
            mismatch("spf.multiple")
        );
        assert_eq!(spf(&[], "example.org", &server()), MISSING);
    }

    #[test]
    fn spf_records_are_told_from_other_txt() {
        assert!(is_spf("v=spf1 mx -all"));
        assert!(is_spf("V=SPF1"));
        assert!(!is_spf("v=spf10 mx"));
        assert!(!is_spf("google-site-verification=v=spf1"));
    }

    #[test]
    fn networks() {
        let v4: IpAddr = "192.0.2.25".parse().unwrap();
        let v6: IpAddr = "2001:db8::25".parse().unwrap();
        assert!(network_covers("192.0.2.25", v4));
        assert!(network_covers("192.0.2.24/31", v4));
        assert!(network_covers("0.0.0.0/0", v4));
        assert!(!network_covers("192.0.2.26", v4));
        assert!(!network_covers("192.0.2.25/", v4));
        assert!(!network_covers("::/0", v4));
        assert!(network_covers("2001:db8::/64", v6));
        assert!(network_covers("::/0", v6));
        assert!(!network_covers("2001:db8:1::/64", v6));
        assert!(!network_covers("0.0.0.0/0", v6));
    }

    #[test]
    fn mx_preferences() {
        let mx_of = |records: &[&str]| {
            let found: Vec<String> = records.iter().map(|r| (*r).to_owned()).collect();
            mx(&found, "mail.example.net")
        };
        assert_eq!(mx_of(&[]), MISSING);
        assert_eq!(mx_of(&["10 MAIL.example.net."]), OK);
        assert_eq!(
            mx_of(&["10 mail.example.net.", "20 backup.example.com."]),
            OK
        );
        assert_eq!(
            mx_of(&["10 mail.example.net.", "10 other.example.com."]),
            OK
        );
        assert_eq!(
            mx_of(&["20 mail.example.net.", "10 other.example.com."]),
            warning("mx.not_first")
        );
        assert_eq!(mx_of(&["10 other.example.com."]), mismatch("mx.other_host"));
        assert_eq!(mx_of(&["0 ."]), mismatch("mx.other_host"));
    }

    #[test]
    fn dmarc_policies() {
        let dmarc_of = |records: &[&str]| {
            let found: Vec<String> = records.iter().map(|r| (*r).to_owned()).collect();
            dmarc(&found)
        };
        assert_eq!(dmarc_of(&[]), MISSING);
        assert_eq!(
            dmarc_of(&["v=DMARC1; p=quarantine; rua=mailto:a@example.org"]),
            OK
        );
        assert_eq!(
            dmarc_of(&["v=dmarc1;P=Reject;RUA=mailto:a@example.org;"]),
            OK
        );
        assert_eq!(
            dmarc_of(&["v=DMARC1; p=none; rua=mailto:a@example.org"]),
            warning("dmarc.policy_none")
        );
        // Without reports and with p=none, the policy is the news.
        assert_eq!(
            dmarc_of(&["v=DMARC1; p=none"]),
            warning("dmarc.policy_none")
        );
        assert_eq!(
            dmarc_of(&["v=DMARC1; p=reject"]),
            warning("dmarc.no_reports")
        );
        assert_eq!(
            dmarc_of(&["v=DMARC1; p=reject; rua="]),
            warning("dmarc.no_reports")
        );
        assert_eq!(dmarc_of(&["v=DMARC1"]), mismatch("dmarc.invalid"));
        assert_eq!(dmarc_of(&["v=DMARC1; p=maybe"]), mismatch("dmarc.invalid"));
        assert_eq!(dmarc_of(&["something else"]), mismatch("dmarc.invalid"));
        assert_eq!(
            dmarc_of(&["v=DMARC1; p=reject", "v=DMARC1; p=none"]),
            mismatch("dmarc.multiple")
        );
    }

    #[test]
    fn dkim_keys_compare_by_public_key() {
        let ours = Some("AAAABBBB");
        let dkim_of = |records: &[&str]| {
            let found: Vec<String> = records.iter().map(|r| (*r).to_owned()).collect();
            dkim(&found, ours)
        };
        assert_eq!(dkim_of(&[]), MISSING);
        assert_eq!(dkim_of(&["v=DKIM1; k=rsa; p=AAAABBBB"]), OK);
        // Folded by a DNS tool, other tags added, tag names in capitals.
        assert_eq!(dkim_of(&["k=rsa; t=s; P=AAAA BBBB;"]), OK);
        assert_eq!(
            dkim_of(&["v=DKIM1; k=rsa; p=CCCC"]),
            mismatch("dkim.other_key")
        );
        assert_eq!(dkim_of(&["v=DKIM1; k=rsa"]), mismatch("dkim.other_key"));
        assert_eq!(dkim_of(&["v=DKIM1; k=rsa; p="]), mismatch("dkim.revoked"));
        assert_eq!(dkim_of(&["v=DKIM1; p=", "v=DKIM1; p=AAAABBBB"]), OK);
    }

    #[test]
    fn values_compare_without_dots_case_or_spacing() {
        assert_eq!(
            canonical("0 1  465 Mail.Example.NET"),
            canonical("0 1 465 mail.example.net.")
        );
        assert_ne!(
            canonical("0 1 587 mail.example.net."),
            canonical("0 1 465 mail.example.net.")
        );
    }
}
