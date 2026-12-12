//! The DNS preflight of the optional names (docs/acme.md 4), as a pure
//! function of the lookups. The hostname is never left out: when it does
//! not resolve, the controller orders nothing.

use crate::plan::{DNS_ELSEWHERE, DNS_FAILED, DNS_MISSING};
use std::net::IpAddr;

/// The answer for one name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Lookup {
    Addresses(Vec<IpAddr>),
    /// NXDOMAIN or no address: an answer.
    NotFound,
    /// The lookup failed or timed out: a hint.
    Failed(String),
}

/// A name the preflight leaves out of this order, and why.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Omitted {
    pub name: String,
    pub reason: &'static str,
    pub detail: Option<String>,
}

/// Which optional names go into the order. A name goes in when all its
/// addresses are addresses of the hostname. A failed lookup is not a
/// verdict (rule 8): the name stays when the served certificate already
/// holds it, and is left out for now otherwise.
pub fn classify(
    hostname_addresses: &[IpAddr],
    optional: &[(String, Lookup)],
    on_certificate: &[String],
) -> (Vec<String>, Vec<Omitted>) {
    let mut keep = Vec::new();
    let mut omitted = Vec::new();
    for (name, lookup) in optional {
        match lookup {
            Lookup::Addresses(addresses)
                if !addresses.is_empty()
                    && addresses.iter().all(|a| hostname_addresses.contains(a)) =>
            {
                keep.push(name.clone());
            }
            Lookup::Addresses(addresses) if addresses.is_empty() => omitted.push(Omitted {
                name: name.clone(),
                reason: DNS_MISSING,
                detail: None,
            }),
            Lookup::Addresses(addresses) => omitted.push(Omitted {
                name: name.clone(),
                reason: DNS_ELSEWHERE,
                detail: Some(
                    addresses
                        .iter()
                        .map(|a| a.to_string())
                        .collect::<Vec<_>>()
                        .join(", "),
                ),
            }),
            Lookup::NotFound => omitted.push(Omitted {
                name: name.clone(),
                reason: DNS_MISSING,
                detail: None,
            }),
            Lookup::Failed(_) if on_certificate.contains(name) => keep.push(name.clone()),
            Lookup::Failed(detail) => omitted.push(Omitted {
                name: name.clone(),
                reason: DNS_FAILED,
                detail: Some(detail.clone()),
            }),
        }
    }
    (keep, omitted)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn classifies() {
        let host = [ip("192.0.2.1"), ip("2001:db8::1")];
        let names = [
            ("a".to_string(), Lookup::Addresses(vec![ip("192.0.2.1")])),
            ("b".to_string(), Lookup::Addresses(vec![ip("198.51.100.7")])),
            (
                "c".to_string(),
                Lookup::Addresses(vec![ip("192.0.2.1"), ip("198.51.100.7")]),
            ),
            ("d".to_string(), Lookup::NotFound),
            ("e".to_string(), Lookup::Failed("timeout".into())),
            ("f".to_string(), Lookup::Failed("timeout".into())),
            ("g".to_string(), Lookup::Addresses(vec![])),
        ];
        let (keep, omitted) = classify(&host, &names, &["e".to_string()]);
        assert_eq!(keep, vec!["a", "e"]);
        let reasons: Vec<(&str, &str)> = omitted
            .iter()
            .map(|o| (o.name.as_str(), o.reason))
            .collect();
        assert_eq!(
            reasons,
            vec![
                ("b", DNS_ELSEWHERE),
                ("c", DNS_ELSEWHERE),
                ("d", DNS_MISSING),
                ("f", DNS_FAILED),
                ("g", DNS_MISSING),
            ]
        );
    }
}
