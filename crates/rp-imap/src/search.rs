//! SEARCH (RFC 3501 section 6.4.4).
//!
//! Keys are evaluated per message in the order given, stopping as soon as
//! the answer is known. Flags, UIDs, sizes and internal dates come with the
//! session's view of the mailbox and cost nothing; the envelope (FROM, TO,
//! CC, BCC, SUBJECT, SENT*) needs the message's cached metadata, and HEADER,
//! BODY and TEXT need the message itself. Those are loaded only for a
//! message whose answer still depends on them: `UNSEEN BODY x` reads only
//! the unseen messages.
//!
//! Text matching is a case-insensitive substring test (Unicode lowercase)
//! on decoded text: RFC 2047 words in headers, transfer encodings and
//! charsets in bodies. BODY and TEXT look at `text/*` parts only, and at no
//! more than [`MAX_BODY_SCAN`] bytes of them per message.
//!
//! The answer is `* SEARCH` (RFC 3501 7.2.5) for an IMAP4rev1 client that
//! gave no result options, and otherwise one ESEARCH response (RFC 9051
//! 7.3.4, from RFC 4731): a client that sends `RETURN` has used ESEARCH,
//! and IMAP4rev2 has only ESEARCH, so after `ENABLE IMAP4rev2` a SEARCH
//! without `RETURN` answers as `RETURN (ALL)` would.

use crate::Session;
use rp_core::{Seq, flags};
use rp_imap_wire::{SearchKey, SearchReturn, encode};
use rp_mail::{MessageMeta, MessageRow};
use std::cell::OnceCell;
use std::cmp::Ordering;

/// How many bytes of a message's text parts (before decoding) BODY and
/// TEXT look at. Text beyond this is not searched; it bounds the work a
/// single huge message can cause.
pub(crate) const MAX_BODY_SCAN: usize = 4 * 1024 * 1024;

/// The charsets SEARCH accepts; others answer `NO [BADCHARSET ...]`.
const CHARSETS: [&str; 2] = ["US-ASCII", "UTF-8"];

struct Context {
    /// The message is `\\Recent` in this session.
    recent: bool,
    /// The message is in the search result variable `$`.
    saved: bool,
    seq: u32,
    largest_seq: u32,
    largest_uid: u32,
}

/// What has been loaded for one message so far. Derived text is computed
/// once, lowercased, however many keys look at it.
#[derive(Default)]
struct Data {
    meta: Option<MessageMeta>,
    raw: Option<Vec<u8>>,
    headers: OnceCell<String>,
    body: OnceCell<String>,
}

impl Data {
    fn header_text(&self) -> Option<&str> {
        let (raw, meta) = (self.raw.as_deref()?, self.meta.as_ref()?);
        Some(self.headers.get_or_init(|| {
            let end = (meta.body.offset_body as usize).min(raw.len());
            rp_mime::header_text(&raw[..end]).to_lowercase()
        }))
    }

    fn body_text(&self) -> Option<&str> {
        let (raw, meta) = (self.raw.as_deref()?, self.meta.as_ref()?);
        Some(
            self.body
                .get_or_init(|| rp_mime::body_text(raw, meta, MAX_BODY_SCAN).to_lowercase()),
        )
    }
}

fn has(row: &MessageRow, flag: i64) -> bool {
    row.sys_flags & flag != 0
}

/// `$seen` and the other system names are flags here too, as in STORE.
fn has_keyword(row: &MessageRow, keyword: &str) -> bool {
    match rp_mail::keyword::system_flag(keyword) {
        Some(flag) => has(row, flag),
        None => row.keywords.iter().any(|k| k == keyword),
    }
}

/// `haystack` is already lowercase.
fn contains(haystack: &str, needle: &str) -> bool {
    haystack.contains(&needle.to_lowercase())
}

fn contains_any(haystack: &str, needle: &str) -> bool {
    needle.is_empty() || contains(&haystack.to_lowercase(), needle)
}

/// An address field as text: `Name <address>` per mailbox, so a search
/// string can match the display name, the address or both, and after them
/// the names of the field's groups.
fn addresses(envelope: &rp_mime::Envelope, field: &str, needle: &str) -> bool {
    let list = match field {
        "from" => &envelope.from,
        "to" => &envelope.to,
        "cc" => &envelope.cc,
        _ => &envelope.bcc,
    };
    let mut text: Vec<String> = list
        .iter()
        .map(|addr| {
            format!(
                "{} <{}>",
                addr.name.as_deref().unwrap_or_default(),
                addr.address.as_deref().unwrap_or_default()
            )
        })
        .collect();
    // A group's name is part of the field too.
    let groups = envelope.groups_of(field).unwrap_or_default();
    text.extend(groups.iter().filter_map(|group| group.name.clone()));
    contains_any(&text.join(", "), needle)
}

/// The Date header's day, `None` if it has none or it is not a date.
fn sent_day(meta: &MessageMeta) -> Option<i64> {
    meta.envelope.date.as_deref().and_then(rp_mime::date_day)
}

/// Whether the message matches, or `None` if that depends on data not
/// loaded yet. AND, OR and NOT follow three-valued logic, so a key that
/// already decides the answer spares loading anything for the others.
fn matches(key: &SearchKey, row: &MessageRow, ctx: &Context, data: &Data) -> Option<bool> {
    let meta = || data.meta.as_ref();
    let sent = |day: i64, test: fn(Ordering) -> bool| {
        meta().map(|m| sent_day(m).is_some_and(|sent| test(sent.cmp(&day))))
    };
    Some(match key {
        SearchKey::All | SearchKey::Unsupported => true,
        SearchKey::Saved => ctx.saved,
        SearchKey::Answered => has(row, flags::ANSWERED),
        SearchKey::Deleted => row.deleted,
        SearchKey::Draft => has(row, flags::DRAFT),
        SearchKey::Flagged => has(row, flags::FLAGGED),
        SearchKey::Seen => has(row, flags::SEEN),
        SearchKey::Unanswered => !has(row, flags::ANSWERED),
        SearchKey::Undeleted => !row.deleted,
        SearchKey::Undraft => !has(row, flags::DRAFT),
        SearchKey::Unflagged => !has(row, flags::FLAGGED),
        SearchKey::Unseen => !has(row, flags::SEEN),
        SearchKey::Keyword(keyword) => has_keyword(row, keyword),
        SearchKey::Unkeyword(keyword) => !has_keyword(row, keyword),
        SearchKey::Larger(size) => row.size > *size,
        SearchKey::Smaller(size) => row.size < *size,
        SearchKey::Before(day) => row.internal_date.div_euclid(86_400) < *day,
        SearchKey::On(day) => row.internal_date.div_euclid(86_400) == *day,
        SearchKey::Since(day) => row.internal_date.div_euclid(86_400) >= *day,
        SearchKey::Recent => ctx.recent,
        SearchKey::New => ctx.recent && !has(row, flags::SEEN),
        SearchKey::Old => !ctx.recent,
        SearchKey::Seq(set) => set.contains(ctx.seq, ctx.largest_seq),
        SearchKey::Uid(set) => set.contains(row.uid, ctx.largest_uid),
        SearchKey::ModSeq(value) => u64::try_from(row.modseq).unwrap_or(0) >= *value,
        SearchKey::SentBefore(day) => sent(*day, Ordering::is_lt)?,
        SearchKey::SentOn(day) => sent(*day, Ordering::is_eq)?,
        SearchKey::SentSince(day) => sent(*day, Ordering::is_ge)?,
        SearchKey::From(needle) => addresses(&meta()?.envelope, "from", needle),
        SearchKey::To(needle) => addresses(&meta()?.envelope, "to", needle),
        SearchKey::Cc(needle) => addresses(&meta()?.envelope, "cc", needle),
        SearchKey::Bcc(needle) => addresses(&meta()?.envelope, "bcc", needle),
        SearchKey::Subject(needle) => contains_any(
            meta()?.envelope.subject.as_deref().unwrap_or_default(),
            needle,
        ),
        SearchKey::Header(name, needle) => {
            // An empty needle matches any value, so only presence counts.
            rp_mime::decoded_header_values(data.raw.as_deref()?, name)
                .iter()
                .any(|value| contains_any(value, needle))
        }
        SearchKey::Body(needle) => contains(data.body_text()?, needle),
        SearchKey::Text(needle) => {
            contains(data.header_text()?, needle) || contains(data.body_text()?, needle)
        }
        SearchKey::And(keys) => return all(keys, row, ctx, data),
        SearchKey::Or(a, b) => match matches(a, row, ctx, data) {
            Some(true) => true,
            first => match (first, matches(b, row, ctx, data)) {
                (_, Some(true)) => true,
                (Some(false), Some(false)) => false,
                _ => return None,
            },
        },
        SearchKey::Not(inner) => !matches(inner, row, ctx, data)?,
    })
}

fn all(keys: &[SearchKey], row: &MessageRow, ctx: &Context, data: &Data) -> Option<bool> {
    let mut known = true;
    for key in keys {
        match matches(key, row, ctx, data) {
            Some(false) => return Some(false),
            Some(true) => {}
            None => known = false,
        }
    }
    known.then_some(true)
}

/// Which of the message's data some key may need.
#[derive(Clone, Copy, Default)]
struct Needs {
    meta: bool,
    raw: bool,
}

impl Needs {
    fn add(&mut self, key: &SearchKey) {
        match key {
            SearchKey::SentBefore(_)
            | SearchKey::SentOn(_)
            | SearchKey::SentSince(_)
            | SearchKey::From(_)
            | SearchKey::To(_)
            | SearchKey::Cc(_)
            | SearchKey::Bcc(_)
            | SearchKey::Subject(_) => self.meta = true,
            SearchKey::Header(..) => self.raw = true,
            SearchKey::Body(_) | SearchKey::Text(_) => {
                self.meta = true;
                self.raw = true;
            }
            SearchKey::And(keys) => keys.iter().for_each(|k| self.add(k)),
            SearchKey::Or(a, b) => {
                self.add(a);
                self.add(b);
            }
            SearchKey::Not(inner) => self.add(inner),
            _ => {}
        }
    }
}

/// Whether a MODSEQ key appears anywhere in the query.
fn uses_modseq(key: &SearchKey) -> bool {
    match key {
        SearchKey::ModSeq(_) => true,
        SearchKey::And(keys) => keys.iter().any(uses_modseq),
        SearchKey::Or(a, b) => uses_modseq(a) || uses_modseq(b),
        SearchKey::Not(inner) => uses_modseq(inner),
        _ => false,
    }
}

/// Whether `$` appears anywhere in the query.
fn uses_saved(key: &SearchKey) -> bool {
    match key {
        SearchKey::Saved => true,
        SearchKey::And(keys) => keys.iter().any(uses_saved),
        SearchKey::Or(a, b) => uses_saved(a) || uses_saved(b),
        SearchKey::Not(inner) => uses_saved(inner),
        _ => false,
    }
}

fn unsupported(key: &SearchKey) -> bool {
    match key {
        SearchKey::Unsupported => true,
        SearchKey::And(keys) => keys.iter().any(unsupported),
        SearchKey::Or(a, b) => unsupported(a) || unsupported(b),
        SearchKey::Not(inner) => unsupported(inner),
        _ => false,
    }
}

/// The ESEARCH response (RFC 9051 7.3.4, RFC 4731 3.1) to the SEARCH
/// tagged `tag`: `found` holds the number of each message found (its UID
/// with `uid`, its sequence number otherwise) and its mod-sequence, in
/// ascending order. `modseq` says the query had a MODSEQ key.
///
/// MIN, MAX and ALL are left out when nothing was found, COUNT never is
/// (6.4.4). ALL is a sequence set whose ranges join only consecutive
/// numbers that were all found, so each one is complete (7.3.4). With a
/// MODSEQ key and something found, MODSEQ follows (RFC 7162 3.1.10): the
/// highest mod-sequence of the messages returned, which RFC 4731 3.2
/// reads as the MIN or MAX message's alone when that is all that was
/// asked for, the higher of the two when both are, and of every message
/// found otherwise.
pub(crate) fn esearch(
    tag: &str,
    uid: bool,
    ret: SearchReturn,
    found: &[(u32, Seq)],
    modseq: bool,
) -> Vec<u8> {
    let mut out = b"* ESEARCH (TAG ".to_vec();
    encode::string(&mut out, tag);
    out.push(b')');
    if uid {
        out.extend_from_slice(b" UID");
    }
    let (Some(first), Some(last)) = (found.first(), found.last()) else {
        if ret.count {
            out.extend_from_slice(b" COUNT 0");
        }
        out.extend_from_slice(b"\r\n");
        return out;
    };
    let mut text = String::new();
    if ret.min {
        text.push_str(&format!(" MIN {}", first.0));
    }
    if ret.max {
        text.push_str(&format!(" MAX {}", last.0));
    }
    if ret.all {
        let numbers: Vec<u32> = found.iter().map(|&(number, _)| number).collect();
        text.push_str(&format!(" ALL {}", crate::condstore::uid_ranges(&numbers)));
    }
    if ret.count {
        text.push_str(&format!(" COUNT {}", found.len()));
    }
    if modseq {
        let highest = if ret.all || ret.count {
            found.iter().map(|&(_, modseq)| modseq).max()
        } else {
            let ends = [ret.min.then_some(first.1), ret.max.then_some(last.1)];
            ends.into_iter().flatten().max()
        };
        if let Some(highest) = highest {
            let highest = crate::condstore::modseq(highest);
            text.push_str(&format!(" MODSEQ {highest}"));
        }
    }
    out.extend_from_slice(text.as_bytes());
    out.extend_from_slice(b"\r\n");
    out
}

/// US-ASCII is a subset of UTF-8, and search strings arrive as UTF-8.
fn charset_supported(charset: &str) -> bool {
    CHARSETS.iter().any(|c| c.eq_ignore_ascii_case(charset))
}

/// IMAP4rev1's SEARCH response (RFC 3501 7.2.5) for what [`esearch`]
/// takes: the numbers, and after them, with a MODSEQ key, the highest
/// mod-sequence of the messages found, if any were (RFC 7162 3.1.5).
fn search_response(found: &[(u32, Seq)], modseq: bool) -> String {
    let mut line = String::from("* SEARCH");
    for (number, _) in found {
        line.push_str(&format!(" {number}"));
    }
    let highest = found.iter().map(|&(_, modseq)| modseq).max();
    if modseq && let Some(highest) = highest {
        line.push_str(&format!(" (MODSEQ {})", crate::condstore::modseq(highest)));
    }
    line.push_str("\r\n");
    line
}

impl Session {
    pub(crate) async fn search(
        &mut self,
        tag: String,
        charset: Option<String>,
        keys: Vec<SearchKey>,
        uid: bool,
        ret: Option<SearchReturn>,
    ) -> anyhow::Result<()> {
        let save = ret.is_some_and(|ret| ret.save);
        if charset.as_deref().is_some_and(|c| !charset_supported(c)) {
            // RFC 9051 6.4.4.1: a SAVE that ends in NO empties `$`.
            self.forget_saved(save);
            let list = CHARSETS.join(" ");
            return self
                .send(
                    format!("{tag} NO [BADCHARSET ({list})] charset not supported\r\n").as_bytes(),
                )
                .await;
        }
        // Refusing is honest: answering with a guess would hide real mail.
        if keys.iter().any(unsupported) {
            self.forget_saved(save);
            return self
                .send(format!("{tag} NO [CANNOT] search key not supported\r\n").as_bytes())
                .await;
        }
        let account = self.account()?;
        if self.selected.is_none() {
            return self
                .send(format!("{tag} BAD no mailbox selected\r\n").as_bytes())
                .await;
        }
        let all_keys = SearchKey::And(keys);
        let modseq = uses_modseq(&all_keys);
        // Looked up per message only when a key asks.
        let reads_saved = uses_saved(&all_keys);
        if modseq {
            self.enable_condstore().await?;
        }
        let Some(selected) = self.selected.as_ref() else {
            return Ok(());
        };
        let mut needs = Needs::default();
        needs.add(&all_keys);
        let largest_seq = selected.rows.len() as u32;
        let largest_uid = selected.largest_uid();
        let mut found: Vec<(u32, Seq)> = Vec::new();
        // The UIDs of what `found` holds, kept only for SAVE.
        let mut found_uids: Vec<u32> = Vec::new();
        let mut unreadable = false;
        for (i, row) in selected.rows.iter().enumerate() {
            let seq = i as u32 + 1;
            let ctx = Context {
                recent: selected.recent.contains(&row.uid),
                saved: reads_saved && selected.saved.binary_search(&row.uid).is_ok(),
                seq,
                largest_seq,
                largest_uid,
            };
            let mut data = Data::default();
            let mut matched = matches(&all_keys, row, &ctx, &data);
            // A message removed meanwhile matches nothing.
            if matched.is_none() && needs.meta {
                match self.mail.meta(account.id, row).await {
                    Ok(meta) => data.meta = Some(meta),
                    Err(error) if error.is_gone() => continue,
                    Err(error) if error.is_unreadable() => {
                        self.log_unreadable(row, &error);
                        unreadable = true;
                        continue;
                    }
                    Err(error) => return Err(error.into()),
                }
                matched = matches(&all_keys, row, &ctx, &data);
            }
            if matched.is_none() && needs.raw {
                match self.mail.raw(account.org_id, row).await {
                    Ok(raw) => data.raw = Some(raw),
                    Err(error) if error.is_gone() => continue,
                    Err(error) if error.is_unreadable() => {
                        self.log_unreadable(row, &error);
                        unreadable = true;
                        continue;
                    }
                    Err(error) => return Err(error.into()),
                }
                matched = matches(&all_keys, row, &ctx, &data);
            }
            if matched == Some(true) {
                found.push((if uid { row.uid } else { seq }, row.modseq));
                if save {
                    found_uids.push(row.uid);
                }
            }
        }
        // Whether that message matches is not known, and a result without it
        // would say it does not (as for the unsupported keys above).
        if unreadable {
            self.forget_saved(save);
            return self
                .send(
                    format!("{tag} NO [SERVERBUG] some messages could not be read\r\n").as_bytes(),
                )
                .await;
        }
        if let Some(ret) = ret.filter(|ret| ret.save)
            && let Some(selected) = self.selected.as_mut()
        {
            selected.saved = saved_result(ret, found_uids);
        }
        // IMAP4rev2 has no SEARCH response (RFC 9051 Appendix E 4): its
        // SEARCH without result options is `RETURN (ALL)`.
        let ret = match ret {
            Some(ret) => ret,
            None if self.rev2 => SearchReturn {
                all: true,
                ..SearchReturn::default()
            },
            None => {
                self.send(search_response(&found, modseq).as_bytes())
                    .await?;
                return self.ok(&tag, "SEARCH").await;
            }
        };
        // RFC 9051 6.4.4: SAVE alone sends no ESEARCH.
        if ret.min || ret.max || ret.all || ret.count {
            self.send(&esearch(&tag, uid, ret, &found, modseq)).await?;
        }
        self.ok(&tag, "SEARCH").await
    }

    /// Empties `$` after a SEARCH with SAVE that ends in NO (RFC 9051
    /// 6.4.4.1); without SAVE, or with nothing selected, there is nothing
    /// to change.
    fn forget_saved(&mut self, save: bool) {
        if save && let Some(selected) = self.selected.as_mut() {
            // Its memory too, not just its contents.
            selected.saved = Vec::new();
        }
    }
}

/// What a SEARCH with SAVE keeps in `$`, from the UIDs it found in
/// ascending order (RFC 9051 6.4.4.1, Table 4): with MIN or MAX and neither
/// ALL nor COUNT, just the messages those return; otherwise all of them.
fn saved_result(ret: SearchReturn, mut found: Vec<u32>) -> Vec<u32> {
    if !ret.all && !ret.count && (ret.min || ret.max) {
        let (first, last) = (found.first().copied(), found.last().copied());
        let ends = [ret.min.then_some(first), ret.max.then_some(last)];
        found = ends.into_iter().flatten().flatten().collect();
    }
    // Ascending already; kept so for `binary_search`.
    found.sort_unstable();
    found.dedup();
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(sys_flags: i64) -> MessageRow {
        MessageRow {
            uid: 1,
            email_id: 1,
            modseq: 1,
            sys_flags,
            deleted: false,
            internal_date: 0,
            size: 10,
            blob_hash: rp_core::BlobHash(String::new()),
            keywords: Vec::new(),
        }
    }

    const CTX: Context = Context {
        recent: false,
        saved: false,
        seq: 1,
        largest_seq: 1,
        largest_uid: 1,
    };

    #[test]
    fn three_valued_logic_spares_loading() {
        let none = Data::default();
        let unseen = row(0);
        let subject = || SearchKey::Subject("x".into());
        let and = |keys: Vec<SearchKey>| SearchKey::And(keys);
        let or = |a, b| SearchKey::Or(Box::new(a), Box::new(b));
        let not = |a| SearchKey::Not(Box::new(a));
        // A false flag decides an AND, in either order.
        assert_eq!(
            matches(&and(vec![SearchKey::Seen, subject()]), &unseen, &CTX, &none),
            Some(false)
        );
        assert_eq!(
            matches(&and(vec![subject(), SearchKey::Seen]), &unseen, &CTX, &none),
            Some(false)
        );
        assert_eq!(
            matches(
                &and(vec![SearchKey::Unseen, subject()]),
                &unseen,
                &CTX,
                &none
            ),
            None
        );
        // A true flag decides an OR.
        assert_eq!(
            matches(&or(subject(), SearchKey::Unseen), &unseen, &CTX, &none),
            Some(true)
        );
        assert_eq!(
            matches(&or(subject(), SearchKey::Seen), &unseen, &CTX, &none),
            None
        );
        assert_eq!(matches(&not(subject()), &unseen, &CTX, &none), None);
        assert_eq!(
            matches(&not(SearchKey::Seen), &unseen, &CTX, &none),
            Some(true)
        );

        let meta = Data {
            meta: Some(MessageMeta::default()),
            ..Data::default()
        };
        // No Date header: no SENT* key matches, so NOT SENTON does.
        assert_eq!(
            matches(&SearchKey::SentSince(0), &unseen, &CTX, &meta),
            Some(false)
        );
        assert_eq!(
            matches(&not(SearchKey::SentOn(0)), &unseen, &CTX, &meta),
            Some(true)
        );
        // HEADER needs the message, not the metadata.
        let header = SearchKey::Header("X".into(), String::new());
        assert_eq!(matches(&header, &unseen, &CTX, &meta), None);
    }

    fn esearch_text(ret: SearchReturn, found: &[(u32, Seq)], modseq: bool) -> String {
        String::from_utf8(esearch("a1", false, ret, found, modseq)).unwrap()
    }

    #[test]
    fn esearch_leaves_out_what_nothing_found_cannot_give() {
        let every = SearchReturn {
            min: true,
            max: true,
            all: true,
            count: true,
            save: false,
        };
        assert_eq!(
            esearch_text(every, &[], true),
            "* ESEARCH (TAG \"a1\") COUNT 0\r\n"
        );
        assert_eq!(
            esearch_text(SearchReturn::default(), &[], false),
            "* ESEARCH (TAG \"a1\")\r\n"
        );
        assert_eq!(
            String::from_utf8(esearch("x", true, every, &[], false)).unwrap(),
            "* ESEARCH (TAG \"x\") UID COUNT 0\r\n"
        );
        let found = [(2, 5), (3, 9), (4, 7), (10, 1)];
        assert_eq!(
            esearch_text(every, &found, true),
            "* ESEARCH (TAG \"a1\") MIN 2 MAX 10 ALL 2:4,10 COUNT 4 MODSEQ 9\r\n"
        );
        let min = SearchReturn {
            min: true,
            ..SearchReturn::default()
        };
        let max = SearchReturn {
            max: true,
            ..SearchReturn::default()
        };
        let both = SearchReturn { max: true, ..min };
        assert!(esearch_text(min, &found, true).ends_with(" MIN 2 MODSEQ 5\r\n"));
        assert!(esearch_text(max, &found, true).ends_with(" MAX 10 MODSEQ 1\r\n"));
        assert!(esearch_text(both, &found, true).ends_with(" MIN 2 MAX 10 MODSEQ 5\r\n"));
        assert!(esearch_text(both, &found, false).ends_with(" MIN 2 MAX 10\r\n"));
        // A mod-sequence is never 0 (RFC 7162 3.1.1).
        assert!(esearch_text(min, &[(1, 0)], true).ends_with(" MODSEQ 1\r\n"));
    }

    /// For random ascending numbers, up to the largest UID, ALL expands
    /// back to them, and its ranges join only consecutive numbers.
    #[test]
    fn esearch_all_expands_to_what_was_found() {
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        let mut roll = |below: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state % below
        };
        let all = SearchReturn {
            all: true,
            ..SearchReturn::default()
        };
        for _ in 0..2000 {
            // Now and then near the largest UID, where a range ends.
            let mut number = match roll(4) {
                0 => u32::MAX - roll(100) as u32,
                _ => 1 + roll(50) as u32,
            };
            let mut found = Vec::new();
            for _ in 0..roll(40) {
                found.push((number, 1));
                let step = 1 + roll(3) as u32;
                let Some(next) = number.checked_add(step) else {
                    break;
                };
                number = next;
            }
            let text = esearch_text(all, &found, false);
            let numbers: Vec<u32> = found.iter().map(|&(n, _)| n).collect();
            let Some(set) = text.strip_prefix("* ESEARCH (TAG \"a1\") ALL ") else {
                assert!(numbers.is_empty(), "{text}");
                continue;
            };
            let mut expanded = Vec::new();
            for range in set.trim_end().split(',') {
                let (a, b) = range.split_once(':').unwrap_or((range, range));
                let (a, b): (u32, u32) = (a.parse().unwrap(), b.parse().unwrap());
                assert!(a <= b, "{text}");
                expanded.extend(a..=b);
            }
            assert_eq!(expanded, numbers, "{text}");
            // No two ranges could have been one.
            assert_eq!(
                set.split(',').count(),
                1 + numbers.windows(2).filter(|w| w[1] != w[0] + 1).count(),
                "{text}"
            );
        }
    }

    #[test]
    fn charsets() {
        assert!(charset_supported("utf-8"));
        assert!(charset_supported("US-ASCII"));
        assert!(!charset_supported("ISO-8859-1"));
    }
}
