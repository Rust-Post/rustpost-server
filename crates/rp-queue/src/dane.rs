//! Which TLS an MX host gets under DANE (RFC 7672, section 2.2).
//!
//! DANE applies to a host only when the MX RRset that named it and the
//! host's address records are secure. Then the TLSA RRset at
//! `_25._tcp.<base>` decides, where the base domain is the host name, or
//! first its CNAME-expanded name when a secure CNAME led to it (section
//! 2.2.3):
//!
//! | TLSA RRset at the base | the host gets |
//! |---|---|
//! | secure, a usable record | STARTTLS required, certificate authenticated by the records |
//! | secure, no usable record | STARTTLS required, certificate not checked |
//! | secure denial, or insecure | what it would get without DANE |
//! | lookup failed or bogus | nothing: the host is skipped |
//!
//! A host that fails under DANE is skipped like one that does not answer;
//! when no host takes the message it waits for the next attempt. Mail is
//! never sent in plaintext to a host whose TLSA RRset is secure.

use crate::dns::{HostAddresses, LookupError, Resolve, Status, Validated};
use rp_dane::Tlsa;

/// The TLSA records of one host and the names its certificate may carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DaneTarget {
    /// The TLSA base domain, sent as SNI (section 8.1).
    pub base: String,
    /// Usable records only.
    pub records: Vec<Tlsa>,
    /// Reference identifiers for DANE-TA (section 3.2.2): the base domain,
    /// the MX host name, the destination domain.
    pub names: Vec<String>,
}

/// What DANE says about one MX host.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostTls {
    /// DANE does not apply: opportunistic TLS, or the domain's policy.
    Default,
    /// STARTTLS required and the certificate must match a record.
    Dane(DaneTarget),
    /// A secure TLSA RRset without usable records: STARTTLS required, the
    /// certificate is not checked (section 2.2). `base` goes in SNI.
    EncryptOnly { base: String },
}

impl HostTls {
    /// The name the tracking center shows for the policy.
    pub fn label(&self) -> &'static str {
        match self {
            Self::Default => "opportunistic",
            Self::Dane(_) => "dane",
            Self::EncryptOnly { .. } => "dane-encrypt-only",
        }
    }
}

/// The candidate TLSA base domains for a host (section 2.2.2): none when
/// its addresses are insecure; with a secure CNAME, the expanded name
/// first and then the original one, the original alone when the CNAME's
/// target is insecure.
pub fn base_domains(host: &str, addresses: &Validated<HostAddresses>) -> Vec<String> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    match &addresses.value.cname {
        None if addresses.status == Status::Secure => vec![host],
        None => Vec::new(),
        Some((_, Status::Insecure)) => Vec::new(),
        Some((target, Status::Secure)) if addresses.status == Status::Secure => {
            if *target == host {
                vec![host]
            } else {
                vec![target.clone(), host]
            }
        }
        Some((_, Status::Secure)) => vec![host],
    }
}

/// What one TLSA lookup says: use it, try the next base, or give up on
/// the host.
#[derive(Debug, PartialEq, Eq)]
pub enum Step {
    Use(HostTls),
    Next,
    Fail(String),
}

pub fn step(
    base: &str,
    host: &str,
    domain: &str,
    answer: Result<Validated<Vec<Tlsa>>, LookupError>,
) -> Step {
    let found = match answer {
        Err(error) => {
            return Step::Fail(format!("TLSA lookup for _25._tcp.{base} failed: {error}"));
        }
        Ok(found) => found,
    };
    if found.status != Status::Secure || found.value.is_empty() {
        return Step::Next;
    }
    let records: Vec<Tlsa> = found.value.into_iter().filter(Tlsa::usable).collect();
    if records.is_empty() {
        return Step::Use(HostTls::EncryptOnly { base: base.into() });
    }
    let mut names: Vec<String> = Vec::new();
    for name in [base, host, domain] {
        let name = name.trim_end_matches('.').to_ascii_lowercase();
        if !names.contains(&name) {
            names.push(name);
        }
    }
    Step::Use(HostTls::Dane(DaneTarget {
        base: base.into(),
        records,
        names,
    }))
}

/// DANE's verdict on `host`, an MX host of `domain`. `Err` means the host
/// must not be used (a TLSA lookup failed or was bogus).
pub async fn host_tls(
    resolver: &dyn Resolve,
    mx: Status,
    host: &str,
    domain: &str,
    addresses: &Validated<HostAddresses>,
) -> Result<HostTls, String> {
    if mx != Status::Secure {
        return Ok(HostTls::Default);
    }
    for base in base_domains(host, addresses) {
        let answer = resolver.tlsa(&format!("_25._tcp.{base}")).await;
        match step(&base, host, domain, answer) {
            Step::Use(tls) => return Ok(tls),
            Step::Next => {}
            Step::Fail(why) => return Err(why),
        }
    }
    Ok(HostTls::Default)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn addresses(status: Status, cname: Option<(&str, Status)>) -> Validated<HostAddresses> {
        Validated {
            value: HostAddresses {
                ips: vec!["192.0.2.1".parse().unwrap()],
                cname: cname.map(|(t, s)| (t.to_owned(), s)),
            },
            status,
        }
    }

    #[test]
    fn base_domains_follow_section_2_2_2() {
        use Status::{Insecure, Secure};
        let mx = "MX.Example.TEST.";
        assert_eq!(
            base_domains(mx, &addresses(Secure, None)),
            ["mx.example.test"]
        );
        assert!(base_domains(mx, &addresses(Insecure, None)).is_empty());
        assert_eq!(
            base_domains(mx, &addresses(Secure, Some(("pool.example.net", Secure)))),
            ["pool.example.net", "mx.example.test"]
        );
        // A secure CNAME to an insecure target: the original name only.
        assert_eq!(
            base_domains(mx, &addresses(Insecure, Some(("pool.example.net", Secure)))),
            ["mx.example.test"]
        );
        // An insecure CNAME makes everything after it insecure.
        assert!(
            base_domains(
                mx,
                &addresses(Insecure, Some(("pool.example.net", Insecure)))
            )
            .is_empty()
        );
    }

    fn tlsa(usage: u8) -> Tlsa {
        Tlsa {
            usage,
            selector: 1,
            matching: 1,
            data: vec![7; 32],
        }
    }

    #[test]
    fn tlsa_answers_decide_the_host() {
        let host = "mx.example.test";
        let run = |answer| step(host, host, "example.test", answer);
        let secure = |records: Vec<Tlsa>| Ok(Validated::secure(records));
        assert_eq!(
            run(secure(vec![tlsa(3), tlsa(0)])),
            Step::Use(HostTls::Dane(DaneTarget {
                base: host.into(),
                records: vec![tlsa(3)],
                names: vec![host.into(), "example.test".into()],
            }))
        );
        assert!(matches!(
            run(secure(vec![tlsa(2)])),
            Step::Use(HostTls::Dane(_))
        ));
        // Only PKIX usages: encryption without authentication.
        assert_eq!(
            run(secure(vec![tlsa(0), tlsa(1)])),
            Step::Use(HostTls::EncryptOnly { base: host.into() })
        );
        // No records (a secure denial), or insecure ones: not DANE.
        assert_eq!(run(secure(Vec::new())), Step::Next);
        assert_eq!(run(Ok(Validated::insecure(vec![tlsa(3)]))), Step::Next);
        // Failures and bogus answers rule the host out.
        assert!(matches!(
            run(Err(LookupError::Bogus("x".into()))),
            Step::Fail(_)
        ));
        assert!(matches!(
            run(Err(LookupError::Failed("x".into()))),
            Step::Fail(_)
        ));
    }

    type TlsaAnswer = Result<Validated<Vec<Tlsa>>, LookupError>;

    struct Tlsas(Vec<(&'static str, TlsaAnswer)>);

    #[async_trait::async_trait]
    impl Resolve for Tlsas {
        async fn mx(&self, _: &str) -> Result<crate::MxAnswer, String> {
            Err("unused".into())
        }
        async fn ips(&self, _: &str) -> Result<Vec<std::net::IpAddr>, String> {
            Err("unused".into())
        }
        async fn tlsa(&self, name: &str) -> TlsaAnswer {
            self.0
                .iter()
                .find(|(n, _)| *n == name)
                .map(|(_, answer)| answer.clone())
                .unwrap_or_else(|| Ok(Validated::secure(Vec::new())))
        }
    }

    #[tokio::test]
    async fn the_mx_rrset_and_the_cname_chain_decide_where_to_look() {
        use Status::{Insecure, Secure};
        let resolver = Tlsas(vec![
            (
                "_25._tcp.mx.example.test",
                Ok(Validated::secure(vec![tlsa(3)])),
            ),
            (
                "_25._tcp.pool.example.net",
                Err(LookupError::Bogus("x".into())),
            ),
        ]);
        let host = "mx.example.test";
        let decide = |mx, addresses| {
            let resolver = &resolver;
            async move { host_tls(resolver, mx, host, "example.test", &addresses).await }
        };
        // An insecure MX RRset: DANE does not apply, whatever TLSA says.
        assert_eq!(
            decide(Insecure, addresses(Secure, None)).await,
            Ok(HostTls::Default)
        );
        // Insecure addresses: no TLSA lookup.
        assert_eq!(
            decide(Secure, addresses(Insecure, None)).await,
            Ok(HostTls::Default)
        );
        assert!(matches!(
            decide(Secure, addresses(Secure, None)).await,
            Ok(HostTls::Dane(_))
        ));
        // The expanded name is tried first; its failure rules the host out.
        assert!(
            decide(
                Secure,
                addresses(Secure, Some(("pool.example.net", Secure)))
            )
            .await
            .is_err()
        );
        // A secure denial at the expanded name moves on to the original.
        let resolver = Tlsas(vec![(
            "_25._tcp.mx.example.test",
            Ok(Validated::secure(vec![tlsa(3)])),
        )]);
        let tls = host_tls(
            &resolver,
            Secure,
            host,
            "example.test",
            &addresses(Secure, Some(("pool.example.net", Secure))),
        )
        .await;
        let Ok(HostTls::Dane(target)) = tls else {
            panic!("{tls:?}");
        };
        assert_eq!(target.base, host);
    }
}
