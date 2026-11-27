//! The DNS records a domain needs to receive mail here and let clients find
//! the server. DKIM joins once signing lands.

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
}
