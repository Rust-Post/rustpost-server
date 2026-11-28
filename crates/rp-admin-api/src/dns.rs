//! The DNS records a domain needs to receive mail here and let clients find
//! the server.

use crate::model::DnsRecord;

pub fn records(domain: &str, hostname: &str) -> Vec<DnsRecord> {
    let host = format!("{}.", hostname.trim_end_matches('.'));
    let zone = format!("{}.", domain.trim_end_matches('.'));
    let record = |kind, name: String, value: String, purpose, required| DnsRecord {
        kind,
        name,
        value,
        purpose,
        required,
    };
    let srv = |service: &str, port: u16| {
        record(
            "SRV",
            format!("{service}.{zone}"),
            format!("0 1 {port} {host}"),
            "srv",
            false,
        )
    };
    vec![
        record("MX", zone.clone(), format!("10 {host}"), "mx", true),
        record("TXT", zone.clone(), "v=spf1 mx -all".into(), "spf", true),
        record(
            "TXT",
            format!("_dmarc.{zone}"),
            format!(
                "v=DMARC1; p=quarantine; rua=mailto:postmaster@{}",
                domain.trim_end_matches('.')
            ),
            "dmarc",
            true,
        ),
        record(
            "CNAME",
            format!("autoconfig.{zone}"),
            host.clone(),
            "autoconfig",
            false,
        ),
        record(
            "CNAME",
            format!("autodiscover.{zone}"),
            host.clone(),
            "autoconfig",
            false,
        ),
        srv("_submissions._tcp", 465),
        srv("_imaps._tcp", 993),
        srv("_autodiscover._tcp", 443),
    ]
}

/// The DKIM records for the domain's signing keys, as `(selector, TXT value)`
/// pairs from `Mail::dkim_dns_records`. The RSA key is required; the Ed25519
/// one only matters to verifiers that support it.
pub fn dkim_records(domain: &str, keys: Vec<(String, String)>) -> Vec<DnsRecord> {
    let zone = format!("{}.", domain.trim_end_matches('.'));
    keys.into_iter()
        .map(|(selector, value)| DnsRecord {
            kind: "TXT",
            name: format!("{selector}._domainkey.{zone}"),
            required: selector.starts_with("rsa-"),
            value,
            purpose: "dkim",
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_point_at_the_hostname() {
        let records = records("example.org", "mail.example.net");
        let lines: Vec<String> = records
            .iter()
            .map(|r| format!("{} {} {} {}", r.purpose, r.name, r.kind, r.value))
            .collect();
        assert_eq!(
            lines,
            [
                "mx example.org. MX 10 mail.example.net.",
                "spf example.org. TXT v=spf1 mx -all",
                "dmarc _dmarc.example.org. TXT v=DMARC1; p=quarantine; \
                 rua=mailto:postmaster@example.org",
                "autoconfig autoconfig.example.org. CNAME mail.example.net.",
                "autoconfig autodiscover.example.org. CNAME mail.example.net.",
                "srv _submissions._tcp.example.org. SRV 0 1 465 mail.example.net.",
                "srv _imaps._tcp.example.org. SRV 0 1 993 mail.example.net.",
                "srv _autodiscover._tcp.example.org. SRV 0 1 443 mail.example.net.",
            ]
        );
        let required: Vec<_> = records.iter().filter(|r| r.required).collect();
        assert_eq!(required.len(), 3);
    }

    #[test]
    fn dkim_records_sit_under_domainkey_and_only_rsa_is_required() {
        let records = dkim_records(
            "example.org",
            vec![
                ("rsa-20261127".into(), "v=DKIM1; k=rsa; p=AAAA".into()),
                ("ed-20261127".into(), "v=DKIM1; k=ed25519; p=BBBB".into()),
            ],
        );
        assert_eq!(records[0].name, "rsa-20261127._domainkey.example.org.");
        assert_eq!(records[0].value, "v=DKIM1; k=rsa; p=AAAA");
        assert!(records[0].required);
        assert_eq!(records[1].name, "ed-20261127._domainkey.example.org.");
        assert!(!records[1].required);
        assert!(
            records
                .iter()
                .all(|r| r.purpose == "dkim" && r.kind == "TXT")
        );
    }
}
