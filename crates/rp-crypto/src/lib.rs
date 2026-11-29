//! The crypto domain (docs/crypto.md): the only API that reads or changes
//! crypto state.

mod asn1;
pub mod autocrypt;
pub mod directory;
pub mod fetch;
pub mod openpgp;
#[cfg(test)]
mod testutil;
mod types;
pub mod wkd;
pub mod x509;

pub use types::*;

pub(crate) fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
