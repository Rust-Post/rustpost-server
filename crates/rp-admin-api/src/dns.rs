//! The DNS records a domain needs to receive mail here and let clients find
//! the server.

use crate::model::DnsRecord;
use rp_mail::{DkimKeyInfo, DkimState};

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

/// DNSSEC for the domain (docs/dane.md): its zone signed and a DS record
/// at the registrar, so that DANE senders trust its MX records. Nothing to
/// copy: the signer makes the DS record. Not required.
pub fn dnssec_record(domain: &str) -> DnsRecord {
    DnsRecord {
        kind: "DS",
        name: format!("{}.", domain.trim_end_matches('.')),
        value: String::new(),
        purpose: "dnssec",
        required: false,
    }
}

/// DNSSEC for the server's own name: senders only look its TLSA records
/// up when its address records are secure. For the check's `server` list.
pub fn host_dnssec_record(hostname: &str) -> DnsRecord {
    DnsRecord {
        name: format!("{}.", hostname.trim_end_matches('.')),
        ..dnssec_record(hostname)
    }
}

/// One TLSA record to publish for the server, with the chain whose key it
/// names, and whether that key is not served yet.
pub struct TlsaEntry {
    pub record: DnsRecord,
    pub chain: Vec<Vec<u8>>,
    pub next: bool,
    /// Other real chains with the same key that are to be served (a
    /// pending certificate that keeps the served key): the record is the
    /// same, but a record that names a certificate (`3 0 1`, `2 x x`) may
    /// accept one and not the other, so each is checked.
    pub also: Vec<Vec<Vec<u8>>>,
}

/// Whether a DANE sender accepts `chain` (server certificate first) at
/// `now` under the published TLSA `values`: rp_dane's own check, with the
/// hostname as the reference identifier, so a `2 x x` record counts only
/// when the server certificate chains to the certificate it matched.
pub(crate) fn dane_accepts(values: &[String], hostname: &str, chain: &[Vec<u8>], now: i64) -> bool {
    let records: Vec<rp_dane::Tlsa> = values
        .iter()
        .filter_map(|value| rp_dane::Tlsa::parse(value).ok())
        .collect();
    let names = [hostname.trim_end_matches('.').to_ascii_lowercase()];
    rp_dane::verify::accepts(&records, &names, chain, now)
}

/// The TLSA records to publish for the server (RFC 7672, section 3.1):
/// `3 1 1` with the key of the certificate it serves, and one for every
/// other key a future certificate may carry, to publish before the server
/// serves it: `pending`, a real certificate stored or on disk that is not
/// served yet, and `upcoming`, keys shown through throwaway certificates.
/// Each key once, the served one first; a pending chain whose key has an
/// entry already goes into its `also`. Empty without a certificate.
pub fn tlsa_entries(
    hostname: &str,
    served: &[Vec<u8>],
    pending: Option<&[Vec<u8>]>,
    upcoming: &[Vec<Vec<u8>>],
) -> Vec<TlsaEntry> {
    let name = format!("_25._tcp.{}.", hostname.trim_end_matches('.'));
    let recommended =
        |chain: &[Vec<u8>]| chain.first().and_then(|cert| rp_dane::Tlsa::dane_ee(cert));
    let mut seen = Vec::new();
    let mut entries: Vec<TlsaEntry> = Vec::new();
    let served_chain = std::iter::once((served, false, true));
    let pending_chain = pending.map(|chain| (chain, true, true));
    let upcoming_chains = upcoming.iter().map(|chain| (chain.as_slice(), true, false));
    for (chain, next, real) in served_chain.chain(pending_chain).chain(upcoming_chains) {
        let Some(tlsa) = recommended(chain) else {
            continue;
        };
        if let Some(at) = seen.iter().position(|known| *known == tlsa) {
            let entry = &mut entries[at];
            if real && entry.chain != chain {
                entry.also.push(chain.to_vec());
            }
            continue;
        }
        entries.push(TlsaEntry {
            record: DnsRecord {
                kind: "TLSA",
                name: name.clone(),
                value: tlsa.to_string(),
                purpose: "dane",
                required: false,
            },
            chain: chain.to_vec(),
            next,
            also: Vec::new(),
        });
        seen.push(tlsa);
    }
    entries
}

/// The records of [`tlsa_entries`].
pub fn tlsa_records(
    hostname: &str,
    served: &[Vec<u8>],
    pending: Option<&[Vec<u8>]>,
    upcoming: &[Vec<Vec<u8>>],
) -> Vec<DnsRecord> {
    tlsa_entries(hostname, served, pending, upcoming)
        .into_iter()
        .map(|entry| entry.record)
        .collect()
}

/// The record WKD's advanced method needs (docs/crypto.md 4.2 and 6.2):
/// `openpgpkey.<domain>` pointing at this server. Not required: mail works
/// without it.
pub fn wkd_record(domain: &str, hostname: &str) -> DnsRecord {
    DnsRecord {
        kind: "CNAME",
        name: format!("openpgpkey.{}.", domain.trim_end_matches('.')),
        value: format!("{}.", hostname.trim_end_matches('.')),
        purpose: "wkd",
        required: false,
    }
}

/// The DKIM record of one key. Only the RSA key that signs is required:
/// the Ed25519 one only matters to verifiers that support it, and a pending
/// or retired key does not sign.
pub fn dkim_record(domain: &str, key: &DkimKeyInfo) -> DnsRecord {
    let zone = format!("{}.", domain.trim_end_matches('.'));
    DnsRecord {
        kind: "TXT",
        name: format!("{}._domainkey.{zone}", key.selector),
        value: key.dns_value.clone(),
        purpose: "dkim",
        required: key.state == DkimState::Active && key.algorithm == "rsa",
    }
}

/// The DKIM records to publish: the keys that sign, RSA first, then the
/// pending ones waiting to replace them. Retired keys are left out; their
/// records only need to stay where they are.
pub fn dkim_records(domain: &str, keys: &[DkimKeyInfo]) -> Vec<DnsRecord> {
    let mut listed: Vec<_> = keys
        .iter()
        .filter(|key| key.state != DkimState::Retired)
        .collect();
    listed.sort_by_key(|key| (key.state != DkimState::Active, key.algorithm != "rsa"));
    listed
        .into_iter()
        .map(|key| dkim_record(domain, key))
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

    fn key(selector: &str, algorithm: &'static str, state: DkimState) -> DkimKeyInfo {
        DkimKeyInfo {
            selector: selector.into(),
            algorithm,
            state,
            created_at: 0,
            activated_at: None,
            dns_value: format!("v=DKIM1; k={algorithm}; p=AAAA"),
        }
    }

    #[test]
    fn dkim_records_sit_under_domainkey_and_only_the_signing_rsa_key_is_required() {
        // Newest first, as the key list comes.
        let keys = [
            key("ed-20261201", "ed25519", DkimState::Pending),
            key("rsa-20261201", "rsa", DkimState::Pending),
            key("ed-20261127", "ed25519", DkimState::Active),
            key("rsa-20261127", "rsa", DkimState::Active),
            key("rsa-20260101", "rsa", DkimState::Retired),
        ];
        let records = dkim_records("example.org", &keys);
        let lines: Vec<_> = records
            .iter()
            .map(|r| (r.name.as_str(), r.required))
            .collect();
        assert_eq!(
            lines,
            [
                ("rsa-20261127._domainkey.example.org.", true),
                ("ed-20261127._domainkey.example.org.", false),
                ("rsa-20261201._domainkey.example.org.", false),
                ("ed-20261201._domainkey.example.org.", false),
            ]
        );
        assert_eq!(records[0].value, "v=DKIM1; k=rsa; p=AAAA");
        assert!(
            records
                .iter()
                .all(|r| r.purpose == "dkim" && r.kind == "TXT")
        );
        assert!(!dkim_record("example.org", &keys[4]).required);
    }
}
