//! JMAP ids. The store's ids are per-account sequence numbers; a letter in
//! front says what kind of object each one is, so an id of one kind can
//! never be mistaken for another.
//!
//! - Mailbox `M<n>`, email `E<n>`, thread `T<n>` (every email is its own
//!   thread in v1, so `n` is the email's), submission `S<n>`.
//! - Identity `I<h>`, where `h` is the start of the SHA-256 of its address,
//!   so an identity keeps its id without a row of its own.
//! - Blob `B<email>` is the whole raw message, `B<email>-<a>-<b>` the body
//!   part at IMAP section `a.b`, whose `partId` is `"a.b"`. An upload is
//!   `U<hash>`, the SHA-256 of its bytes.
//!
//! Parsing accepts only the canonical form (no leading zeros), so every
//! object has exactly one id.

use rm_core::{BlobHash, EmailId, MailboxId, Seq, normalize_address};
use sha2::{Digest, Sha256};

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

pub(crate) fn submission(id: Seq) -> String {
    format!("S{id}")
}

pub(crate) fn parse_submission(id: &str) -> Option<Seq> {
    number(id.strip_prefix('S')?)
}

/// 64 bits of the hash: collisions among one account's addresses are out of
/// reach.
pub(crate) fn identity(address: &str) -> String {
    let digest = Sha256::digest(normalize_address(address).as_bytes());
    let mut id = String::from("I");
    for byte in &digest[..8] {
        id.push_str(&format!("{byte:02x}"));
    }
    id
}

pub(crate) fn upload_blob(hash: &BlobHash) -> String {
    format!("U{hash}")
}

pub(crate) fn parse_upload_blob(id: &str) -> Option<BlobHash> {
    let hex = id.strip_prefix('U')?;
    let canonical = hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    canonical.then(|| BlobHash(hex.to_owned()))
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
    fn upload_and_identity_ids() {
        let hash = BlobHash("ab".repeat(32));
        assert_eq!(parse_upload_blob(&upload_blob(&hash)), Some(hash));
        assert_eq!(parse_upload_blob(&format!("U{}", "AB".repeat(32))), None);
        assert_eq!(parse_upload_blob("U../../etc"), None);
        assert_eq!(parse_upload_blob("Uab"), None);
        assert_eq!(identity("Ana@Example.org"), identity("ana@example.org"));
        assert_ne!(identity("ana@example.org"), identity("eva@example.org"));
        assert_eq!(identity("a@b").len(), 17);
        assert_eq!(parse_submission(&submission(3)), Some(3));
        assert_eq!(parse_submission("E3"), None);
    }

    #[test]
    fn ids_follow_the_jmap_id_syntax() {
        let hash = BlobHash("0".repeat(64));
        for id in [
            email(1),
            mailbox(1),
            thread(1),
            part_blob(1, &[1, 2]),
            submission(1),
            identity("a@b"),
            upload_blob(&hash),
        ] {
            assert!(
                id.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            );
            assert!((1..=255).contains(&id.len()));
        }
    }
}
