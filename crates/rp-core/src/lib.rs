//! Identifiers and small value types shared by every RustPost crate.

mod cidr;

pub use cidr::Cidr;

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use uuid::Uuid;

macro_rules! uuid_id {
    ($name:ident) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
        pub struct $name(pub Uuid);

        impl $name {
            pub fn generate() -> Self {
                Self(Uuid::now_v7())
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                self.0.fmt(f)
            }
        }

        impl FromStr for $name {
            type Err = uuid::Error;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Uuid::parse_str(s).map(Self)
            }
        }
    };
}

uuid_id!(OrgId);
uuid_id!(AccountId);

/// Per-account identifiers come from the account's change sequence, so they
/// never need a central allocator.
pub type MailboxId = i64;
pub type EmailId = i64;
pub type Uid = u32;
pub type Seq = i64;
/// Calendars and the objects in them get their ids from the owner's change
/// sequence too.
pub type CalendarId = i64;
pub type CalendarObjectId = i64;
/// Address books and cards too (docs/contacts.md 2.3).
pub type AddressBookId = i64;
pub type CardId = i64;

/// Lowercase hex SHA-256 of a blob's content.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct BlobHash(pub String);

impl fmt::Display for BlobHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// System flags stored on `email`. `\Deleted` is deliberately absent: it is
/// per-mailbox state and lives on `mailbox_message`.
pub mod flags {
    pub const SEEN: i64 = 1;
    pub const ANSWERED: i64 = 1 << 1;
    pub const FLAGGED: i64 = 1 << 2;
    pub const DRAFT: i64 = 1 << 3;
}

/// Lowercases an address or login for lookups. Local parts are treated as
/// case-insensitive on purpose: that is what users expect.
pub fn normalize_address(address: &str) -> String {
    address.trim().to_lowercase()
}

/// Returns the domain of `local@domain`, if there is one.
pub fn domain_of(address: &str) -> Option<&str> {
    address
        .rsplit_once('@')
        .map(|(_, domain)| domain)
        .filter(|domain| !domain.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn splits_domain_at_last_at_sign() {
        assert_eq!(domain_of("a@b@example.org"), Some("example.org"));
        assert_eq!(domain_of("nobody"), None);
        assert_eq!(domain_of("trailing@"), None);
    }

    #[test]
    fn normalizes_case_and_whitespace() {
        assert_eq!(normalize_address(" Ana@Example.ORG "), "ana@example.org");
    }
}
