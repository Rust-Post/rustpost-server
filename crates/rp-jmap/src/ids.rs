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
//! - Calendar `C<n>`, calendar event `K<n>`, one instance of a recurring
//!   event `K<n>~<YYYYMMDDTHHMMSS>` (its recurrence id in the event's local
//!   time), principal `P<account id>`, participant identity `Q<h>`
//!   (docs/calendar.md section 5.1).
//! - Own key `W<n>`, peer key `Z<n>`; crypto settings are `singleton`
//!   (docs/crypto.md section 5.1).
//!
//! - Sieve script `F<n>`, its content blob `H<n>-<modseq>` (a changed
//!   script gets a new one), "run on a folder" job `R<n>`
//!   (docs/sieve.md section 5.1).
//!
//! Parsing accepts only the canonical form (no leading zeros), so every
//! object has exactly one id.

use rp_ical::jiff;

use rp_core::{AccountId, BlobHash, EmailId, MailboxId, Seq, normalize_address};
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

pub(crate) fn calendar(id: i64) -> String {
    format!("C{id}")
}

pub(crate) fn parse_calendar(id: &str) -> Option<i64> {
    number(id.strip_prefix('C')?)
}

pub(crate) fn event(id: i64) -> String {
    format!("K{id}")
}

/// One instance of an event, by its recurrence id.
pub(crate) fn instance(id: i64, recurrence: jiff::civil::DateTime) -> String {
    format!("K{id}~{}", rp_calendar::sched::ical::compact(recurrence))
}

/// An event id: the object and, for one instance, its recurrence id.
pub(crate) fn parse_event(id: &str) -> Option<(i64, Option<jiff::civil::DateTime>)> {
    let rest = id.strip_prefix('K')?;
    match rest.split_once('~') {
        None => Some((number(rest)?, None)),
        Some((n, recurrence)) => {
            let value = rp_calendar::sched::ical::parse_value(recurrence)?;
            let rp_ical::value::DateOrDateTime::DateTime {
                local,
                utc: false,
                tzid: None,
            } = value
            else {
                return None;
            };
            // Canonical only: the same text comes back out.
            (rp_calendar::sched::ical::compact(local) == recurrence)
                .then_some((number(n)?, Some(local)))
        }
    }
}

pub(crate) fn script(id: i64) -> String {
    format!("F{id}")
}

pub(crate) fn parse_script(id: &str) -> Option<i64> {
    number(id.strip_prefix('F')?)
}

pub(crate) fn script_blob(id: i64, modseq: Seq) -> String {
    format!("H{id}-{modseq}")
}

/// The script and the modseq its content had.
pub(crate) fn parse_script_blob(id: &str) -> Option<(i64, Seq)> {
    let (script, modseq) = id.strip_prefix('H')?.split_once('-')?;
    Some((number(script)?, number(modseq)?))
}

pub(crate) fn run(id: i64) -> String {
    format!("R{id}")
}

pub(crate) fn parse_run(id: &str) -> Option<i64> {
    number(id.strip_prefix('R')?)
}

pub(crate) fn principal(account: AccountId) -> String {
    format!("P{account}")
}

pub(crate) fn parse_principal(id: &str) -> Option<AccountId> {
    let account: AccountId = id.strip_prefix('P')?.parse().ok()?;
    (principal(account) == id).then_some(account)
}

/// A participant identity, like an identity: by the hash of its address.
pub(crate) fn participant_identity(address: &str) -> String {
    let mut id = identity(address);
    id.replace_range(0..1, "Q");
    id
}

/// The participant id of an address in every event (section 5.4): the
/// first 8 hex characters of the SHA-256 of the lowercase calendar
/// address, so patch paths are stable.
pub(crate) fn participant(address: &str) -> String {
    let calendar_address = format!("mailto:{}", normalize_address(address));
    let digest = Sha256::digest(calendar_address.as_bytes());
    digest[..4]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub(crate) fn crypto_key(id: i64) -> String {
    format!("W{id}")
}

pub(crate) fn parse_crypto_key(id: &str) -> Option<i64> {
    number(id.strip_prefix('W')?)
}

pub(crate) fn peer_key(id: i64) -> String {
    format!("Z{id}")
}

pub(crate) fn parse_peer_key(id: &str) -> Option<i64> {
    number(id.strip_prefix('Z')?)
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
    fn calendar_ids_round_trip() {
        assert_eq!(parse_calendar(&calendar(7)), Some(7));
        assert_eq!(parse_event(&event(51)), Some((51, None)));
        let at = jiff::civil::date(2026, 12, 1).at(10, 0, 0, 0);
        assert_eq!(instance(40, at), "K40~20261201T100000");
        assert_eq!(parse_event("K40~20261201T100000"), Some((40, Some(at))));
        assert_eq!(parse_event("K40~20261201T100000Z"), None);
        assert_eq!(parse_event("K40~2026"), None);
        assert_eq!(parse_event("C40"), None);
        let account = AccountId(uuid::Uuid::now_v7());
        assert_eq!(parse_principal(&principal(account)), Some(account));
        assert_eq!(parse_principal("Pnope"), None);
        assert_eq!(
            participant("Ana@Example.org"),
            participant("ana@example.org")
        );
        assert_eq!(participant("ana@example.org").len(), 8);
        assert!(participant_identity("a@b").starts_with('Q'));
    }

    #[test]
    fn crypto_ids_round_trip() {
        assert_eq!(parse_crypto_key(&crypto_key(4411)), Some(4411));
        assert_eq!(parse_peer_key(&peer_key(77)), Some(77));
        assert_eq!(parse_crypto_key("Z77"), None);
        assert_eq!(parse_peer_key("W77"), None);
        assert_eq!(parse_crypto_key("W077"), None);
        assert_eq!(parse_peer_key("Z"), None);
    }

    #[test]
    fn sieve_ids_round_trip() {
        assert_eq!(parse_script(&script(54)), Some(54));
        assert_eq!(parse_script("F054"), None);
        assert_eq!(parse_script("M54"), None);
        assert_eq!(script_blob(12, 340), "H12-340");
        assert_eq!(parse_script_blob("H12-340"), Some((12, 340)));
        assert_eq!(parse_script_blob("H12"), None);
        assert_eq!(parse_script_blob("H12-"), None);
        assert_eq!(parse_script_blob("H12-0340"), None);
        assert_eq!(parse_script_blob("G12-340"), None);
        assert_eq!(parse_script_blob("H12-3-4"), None);
        assert_eq!(parse_run(&run(62)), Some(62));
        assert_eq!(parse_run("F62"), None);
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
            crypto_key(1),
            peer_key(1),
            script(1),
            script_blob(1, 2),
            run(1),
        ] {
            assert!(
                id.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            );
            assert!((1..=255).contains(&id.len()));
        }
    }
}
