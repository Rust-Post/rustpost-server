//! DANE for SMTP (RFC 7672) and the DNSSEC it stands on (docs/dane.md):
//! TLSA records and certificate matching, a rustls verifier that
//! authenticates a server by its TLSA records, and DNS lookups that say
//! whether DNSSEC vouches for the answer. The policy that decides how to
//! deliver to an MX host lives in `rp-queue`; the DNS check of the admin
//! console uses the same lookups.

pub mod dnssec;
pub mod tlsa;
pub mod verify;

#[cfg(any(test, feature = "test-support"))]
pub mod testzone;

#[cfg(test)]
mod dnssec_tests;

pub use dnssec::{Answer, Found, LookupError, Mode, Resolver, Settings, Status};
pub use hickory_resolver::proto::rr::{RData, Record, RecordType};
pub use tlsa::Tlsa;
pub use verify::{DaneVerifier, Matched};

/// A TLSA record as hickory parsed it.
pub fn tlsa_of(record: &hickory_resolver::proto::rr::rdata::TLSA) -> Tlsa {
    Tlsa {
        usage: record.cert_usage.into(),
        selector: record.selector.into(),
        matching: record.matching.into(),
        data: record.cert_data.clone(),
    }
}

/// The TLSA records among `records`.
pub fn tlsa_records(records: &[Record]) -> Vec<Tlsa> {
    records
        .iter()
        .filter_map(|r| match &r.data {
            RData::TLSA(tlsa) => Some(tlsa_of(tlsa)),
            _ => None,
        })
        .collect()
}
