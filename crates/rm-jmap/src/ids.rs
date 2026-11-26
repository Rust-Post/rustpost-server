//! JMAP ids. The store's ids are per-account sequence numbers; a letter in
//! front says what kind of object each one is, so an id of one kind can
//! never be mistaken for another.
//!
//! - Mailbox `M<n>`, email `E<n>`, thread `T<n>` (every email is its own
//!   thread in v1, so `n` is the email's), identity `I1`.
//! - Blob `B<email>` is the whole raw message, `B<email>-<a>-<b>` the body
//!   part at IMAP section `a.b`, whose `partId` is `"a.b"`.
//!
//! Parsing accepts only the canonical form (no leading zeros), so every
//! object has exactly one id.

use rm_core::{EmailId, MailboxId};

pub(crate) const IDENTITY: &str = "I1";

fn number(digits: &str) -> Option<i64> {
    if digits.is_empty() || digits.starts_with('0') || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok()
}

pub(crate) fn mailbox(id: MailboxId) -> String {
    format!("M{id}")
}

pub(crate) fn parse_mailbox(id: &str) -> Option<MailboxId> {
    number(id.strip_prefix('M')?)
}

pub(crate) fn email(id: EmailId) -> String {
    format!("E{id}")
}

pub(crate) fn parse_email(id: &str) -> Option<EmailId> {
    number(id.strip_prefix('E')?)
}

pub(crate) fn thread(id: EmailId) -> String {
    format!("T{id}")
}

pub(crate) fn parse_thread(id: &str) -> Option<EmailId> {
    number(id.strip_prefix('T')?)
}

pub(crate) fn blob(email: EmailId) -> String {
    format!("B{email}")
}

pub(crate) fn part_id(path: &[u32]) -> String {
    path.iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(".")
}

pub(crate) fn part_blob(email: EmailId, path: &[u32]) -> String {
    let mut id = blob(email);
    for n in path {
        id.push('-');
        id.push_str(&n.to_string());
    }
    id
}

/// The email and, for a body part, its section path.
pub(crate) fn parse_blob(id: &str) -> Option<(EmailId, Vec<u32>)> {
    let mut tokens = id.strip_prefix('B')?.split('-');
    let email = number(tokens.next()?)?;
    let path = tokens
        .map(|token| number(token).and_then(|n| u32::try_from(n).ok()))
        .collect::<Option<Vec<_>>>()?;
    Some((email, path))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_round_trip_and_reject_other_kinds() {
        assert_eq!(parse_email(&email(42)), Some(42));
        assert_eq!(parse_mailbox(&mailbox(7)), Some(7));
        assert_eq!(parse_thread(&thread(9)), Some(9));
        assert_eq!(parse_email("M42"), None);
        assert_eq!(parse_email("E042"), None);
        assert_eq!(parse_email("E"), None);
        assert_eq!(parse_email("E-1"), None);
        assert_eq!(parse_email("E99999999999999999999"), None);
    }

    #[test]
    fn blob_ids_carry_the_part_path() {
        assert_eq!(part_blob(5, &[2, 1]), "B5-2-1");
        assert_eq!(part_id(&[2, 1]), "2.1");
        assert_eq!(parse_blob("B5-2-1"), Some((5, vec![2, 1])));
        assert_eq!(parse_blob("B5"), Some((5, vec![])));
        assert_eq!(parse_blob("B5-"), None);
        assert_eq!(parse_blob("B5-0"), None);
        assert_eq!(parse_blob("E5"), None);
        assert_eq!(parse_blob("../etc"), None);
    }

    #[test]
    fn ids_follow_the_jmap_id_syntax() {
        for id in [email(1), mailbox(1), thread(1), part_blob(1, &[1, 2])] {
            assert!(
                id.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            );
            assert!((1..=255).contains(&id.len()));
        }
    }
}
