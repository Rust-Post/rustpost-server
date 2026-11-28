//! Keywords, shared by IMAP and JMAP so both accept and show the same set.
//!
//! The syntax is IMAP's `flag-keyword` atom, which RFC 8621 §4.1.1 adopts:
//! 1 to 255 printable ASCII characters except `( ) { ] % * " \`. Keywords are
//! case-insensitive, so they are stored and shown in lowercase. The four
//! that are IMAP system flags (`$seen`, `$answered`, `$flagged`, `$draft`)
//! live as bits in `sys_flags`; every other one, `$junk` included, is a user
//! keyword in `email_keyword`.

use rp_core::flags;
use rp_store::KeywordSet;

pub use rp_store::MAX_KEYWORDS;

const MAX_LEN: usize = 255;

/// The keyword mail clients use to mark spam (RFC 8621, section 4.1.1).
pub const JUNK: &str = "$junk";

pub const SYSTEM: [(&str, i64); 4] = [
    ("$seen", flags::SEEN),
    ("$answered", flags::ANSWERED),
    ("$flagged", flags::FLAGGED),
    ("$draft", flags::DRAFT),
];

/// Every bit a keyword can stand for.
pub const SYSTEM_FLAGS: i64 = flags::SEEN | flags::ANSWERED | flags::FLAGGED | flags::DRAFT;

/// The stored form of a keyword, or `None` if it is not valid.
pub fn normalize(keyword: &str) -> Option<String> {
    let valid = !keyword.is_empty()
        && keyword.len() <= MAX_LEN
        && keyword
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && !b"(){]%*\"\\".contains(&b));
    valid.then(|| keyword.to_ascii_lowercase())
}

/// The system flag a stored keyword stands for, if any.
pub fn system_flag(keyword: &str) -> Option<i64> {
    SYSTEM
        .iter()
        .find(|(name, _)| *name == keyword)
        .map(|(_, flag)| *flag)
}

/// The system keywords set in `sys_flags`.
pub fn system_keywords(sys_flags: i64) -> impl Iterator<Item = &'static str> {
    SYSTEM
        .iter()
        .filter(move |(_, flag)| sys_flags & flag != 0)
        .map(|(name, _)| *name)
}

/// Splits stored keywords into system flag bits and user keywords.
pub fn split<I, S>(keywords: I) -> KeywordSet
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    let mut set = KeywordSet::default();
    for keyword in keywords {
        let keyword = keyword.into();
        match system_flag(&keyword) {
            Some(flag) => set.sys_flags |= flag,
            None => set.keywords.push(keyword),
        }
    }
    set.keywords.sort();
    set.keywords.dedup();
    set
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_atoms_and_lowercases_them() {
        assert_eq!(normalize("$Forwarded").as_deref(), Some("$forwarded"));
        assert_eq!(normalize("NonJunk").as_deref(), Some("nonjunk"));
        assert_eq!(normalize("a[b").as_deref(), Some("a[b"));
        for bad in [
            "", "a b", "a(b", "a)b", "a{b", "a]b", "a%", "a*", "a\"", "a\\", "ñ", "\t",
        ] {
            assert_eq!(normalize(bad), None, "{bad:?}");
        }
        assert!(normalize(&"k".repeat(255)).is_some());
        assert!(normalize(&"k".repeat(256)).is_none());
    }

    #[test]
    fn system_keywords_become_flags() {
        let set = split(["$seen", "work", "$draft", "work"]);
        assert_eq!(set.sys_flags, flags::SEEN | flags::DRAFT);
        assert_eq!(set.keywords, vec!["work"]);
        let names: Vec<_> = system_keywords(flags::FLAGGED | flags::SEEN).collect();
        assert_eq!(names, vec!["$seen", "$flagged"]);
        assert_eq!(system_flag("$junk"), None);
    }
}
