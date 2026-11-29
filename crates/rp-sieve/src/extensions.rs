//! The set of Sieve extensions a script may `require` (docs/sieve.md 2.2).

/// Capability strings in the order they are advertised (ManageSieve
/// `SIEVE`, JMAP `sieveExtensions`). The bit of each is its index here.
pub(crate) const NAMES: [&str; 21] = [
    "fileinto",
    "reject",
    "ereject",
    "envelope",
    "encoded-character",
    "imap4flags",
    "copy",
    "body",
    "variables",
    "vacation",
    "vacation-seconds",
    "relational",
    "comparator-i;ascii-numeric",
    "subaddress",
    "date",
    "index",
    "mailbox",
    "mailboxid",
    "special-use",
    "spamtest",
    "vnd.rustpost.attachment",
];

/// Bit positions, by name, for use inside the crate.
pub(crate) mod bit {
    pub const FILEINTO: u32 = 1 << 0;
    pub const REJECT: u32 = 1 << 1;
    pub const EREJECT: u32 = 1 << 2;
    pub const ENVELOPE: u32 = 1 << 3;
    pub const ENCODED_CHARACTER: u32 = 1 << 4;
    pub const IMAP4FLAGS: u32 = 1 << 5;
    pub const COPY: u32 = 1 << 6;
    pub const BODY: u32 = 1 << 7;
    pub const VARIABLES: u32 = 1 << 8;
    pub const VACATION: u32 = 1 << 9;
    pub const VACATION_SECONDS: u32 = 1 << 10;
    pub const RELATIONAL: u32 = 1 << 11;
    pub const ASCII_NUMERIC: u32 = 1 << 12;
    pub const SUBADDRESS: u32 = 1 << 13;
    pub const DATE: u32 = 1 << 14;
    pub const INDEX: u32 = 1 << 15;
    pub const MAILBOX: u32 = 1 << 16;
    pub const MAILBOXID: u32 = 1 << 17;
    pub const SPECIAL_USE: u32 = 1 << 18;
    pub const SPAMTEST: u32 = 1 << 19;
    pub const ATTACHMENT: u32 = 1 << 20;
}

/// The extensions that work in this build. An extension is listed here
/// (and so advertised through [`Extensions::ALL`]) only once it is
/// implemented (docs/sieve.md 9.5 step 4).
const IMPLEMENTED: u32 =
    bit::FILEINTO | bit::ENVELOPE | bit::IMAP4FLAGS | bit::COPY | bit::VACATION;

/// A set of extensions, as a bit set. `Extensions::ALL` is section 2.2.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Extensions(u32);

impl Extensions {
    /// Every extension this build implements, which is what the server
    /// advertises.
    pub const ALL: Extensions = Extensions(IMPLEMENTED);
    /// No extension: the base language only.
    pub const NONE: Extensions = Extensions(0);

    /// Capability strings, in section 2.2 order.
    pub fn names(self) -> Vec<&'static str> {
        NAMES
            .iter()
            .enumerate()
            .filter(|(i, _)| self.0 & (1 << i) != 0)
            .map(|(_, name)| *name)
            .collect()
    }

    /// The set without `name` (policy, e.g. no "vacation"). Removing
    /// "vacation" also removes "vacation-seconds", which implies it
    /// (RFC 6131 §2). Unknown names change nothing.
    pub fn without(self, name: &str) -> Extensions {
        let mut bits = self.0 & !bit_of(name);
        if name == "vacation" {
            bits &= !bit::VACATION_SECONDS;
        }
        Extensions(bits)
    }

    /// Whether `name` (a capability string, exact) is in the set.
    pub fn contains(self, name: &str) -> bool {
        let bit = bit_of(name);
        bit != 0 && self.0 & bit == bit
    }

    pub(crate) fn has(self, bit: u32) -> bool {
        self.0 & bit == bit
    }

    pub(crate) fn from_bits(bits: u32) -> Extensions {
        Extensions(bits)
    }
}

/// The bit of a capability string, 0 when it is not one of ours.
pub(crate) fn bit_of(name: &str) -> u32 {
    NAMES.iter().position(|n| *n == name).map_or(0, |i| 1 << i)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_follow_the_advertised_order() {
        let all = Extensions(u32::MAX >> (32 - NAMES.len()));
        assert_eq!(all.names(), NAMES.to_vec());
        assert_eq!(Extensions::NONE.names(), Vec::<&str>::new());
    }

    #[test]
    fn without_vacation_drops_vacation_seconds() {
        let all = Extensions(bit::VACATION | bit::VACATION_SECONDS | bit::FILEINTO);
        let policy = all.without("vacation");
        assert!(!policy.contains("vacation"));
        assert!(!policy.contains("vacation-seconds"));
        assert!(policy.contains("fileinto"));
        assert_eq!(all.without("nonsense"), all);
    }
}
