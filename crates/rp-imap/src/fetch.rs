use crate::{Session, condstore, row_flags};
use rp_core::flags;
use rp_imap_wire::{FetchItem, NumSet, Section, SectionKind, encode};
use rp_mail::{
    Account, BodyNode, FlagChange, FlagOp, MailError, MessageMeta, MessageRow, filter_headers,
};
use rp_mime::DecodedParts;
use std::borrow::Cow;
use std::collections::{BTreeMap, HashSet};
use std::hash::Hash;
use std::ops::Range;

fn slice(raw: &[u8], start: u32, end: u32) -> &[u8] {
    raw.get(start as usize..end as usize).unwrap_or_default()
}

fn node_body<'a>(raw: &'a [u8], node: &BodyNode) -> &'a [u8] {
    slice(raw, node.offset_body, node.offset_end)
}

/// The bytes with each NUL sent as 0x80, as Dovecot does: a literal cannot
/// carry a NUL (RFC 9051 4.3 and `CHAR8`).
fn without_nul(mut bytes: Vec<u8>) -> Vec<u8> {
    for byte in &mut bytes {
        if *byte == 0 {
            *byte = 0x80;
        }
    }
    bytes
}

/// Resolves a BODY section to bytes, and whether they were cut from a
/// decoded body. A section that does not exist is empty, which is how IMAP
/// reports it. Inside a message part that was base64 or quoted-printable,
/// which RFC 6532 3.5 allows for `message/global`, the sections are cut
/// from the decoded body in `decoded`: the message inside was read from
/// there. The transfer encoding may have hidden a NUL, which no check on
/// the stored message sees, so the caller sends one in such bytes as 0x80.
///
/// Only a header field filter makes new bytes; every other section is
/// borrowed from the message or from the body decoded once for it, as a
/// FETCH can name a large section a million times with different
/// `<partial>` windows, and copying or decoding it whole for each would
/// cost a copy of the message per item for a few octets of output.
fn section_bytes<'a>(
    raw: &'a [u8],
    meta: &MessageMeta,
    decoded: &'a DecodedParts,
    section: &Section,
) -> (Cow<'a, [u8]>, bool) {
    let filter = |block: &'a [u8]| match &section.kind {
        SectionKind::HeaderFields(names) => Cow::Owned(filter_headers(block, names, true)),
        SectionKind::HeaderFieldsNot(names) => Cow::Owned(filter_headers(block, names, false)),
        _ => Cow::Borrowed(block),
    };

    if section.path.is_empty() {
        let bytes = match section.kind {
            SectionKind::Full => raw,
            SectionKind::Text => node_body(raw, &meta.body),
            SectionKind::Mime => &[],
            // `rp_mail::header_block`, borrowed rather than copied.
            _ => raw.get(..meta.body.offset_body as usize).unwrap_or(raw),
        };
        return (filter(bytes), false);
    }
    let Some(node) = meta.part(&section.path) else {
        return (Cow::Borrowed(&[]), false);
    };
    let inside = !matches!(section.kind, SectionKind::Full | SectionKind::Mime);
    let source = decoded.get(&section.path, inside);
    let bytes = source.unwrap_or(raw);
    let block = match (&section.kind, &node.nested) {
        (SectionKind::Full, _) => node_body(bytes, node),
        (SectionKind::Mime, _) => slice(bytes, node.offset_header, node.offset_body),
        (SectionKind::Text, Some(nested)) => node_body(bytes, &nested.body),
        (_, Some(nested)) => slice(bytes, nested.body.offset_header, nested.body.offset_body),
        (_, None) => &[],
    };
    (filter(block), source.is_some())
}

/// Decodes, once each, the message parts whose decoded body the BODY,
/// BINARY and BINARY.SIZE items in `items` read under (see
/// [`section_bytes`]).
fn decode_message_parts(items: &[FetchItem], raw: &[u8], meta: &MessageMeta) -> DecodedParts {
    let mut decoded = DecodedParts::default();
    for item in items {
        match item {
            FetchItem::Body { section, .. } => {
                let inside = !matches!(section.kind, SectionKind::Full | SectionKind::Mime);
                meta.decode_into(raw, &section.path, inside, &mut decoded);
            }
            FetchItem::Binary { section, .. } | FetchItem::BinarySize(section) => {
                meta.decode_into(raw, section, false, &mut decoded);
            }
            _ => {}
        }
    }
    decoded
}

/// The octets of `0..len` that a `<start.length>` partial asks for, cut to
/// what exists: a start past the end gives none (RFC 9051 6.4.5).
fn partial_range(len: usize, partial: Option<(u32, u32)>) -> Range<usize> {
    match partial {
        None => 0..len,
        Some((start, length)) => {
            let start = (start as usize).min(len);
            start..start.saturating_add(length as usize).min(len)
        }
    }
}

/// Why a BINARY or BINARY.SIZE item cannot be answered for a message.
/// Ordered so the greatest is the one to report.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Unfetchable {
    /// The section is not a leaf part: see [`is_leaf`].
    NotLeaf,
    /// The part's Content-Transfer-Encoding is not one the server can
    /// remove. RFC 9051 7.5.2 says the server "MUST fail the request and
    /// issue a "NO" response that contains the "UNKNOWN-CTE" response
    /// code", so this wins over any other reason.
    UnknownCte,
}

/// RFC 9051 6.4.5: BINARY and BINARY.SIZE "can only be requested for leaf
/// body parts: those that have media types other than multipart/*,
/// message/rfc822, or message/global". A part that holds a parsed message
/// is not one either, whatever it declares: in a multipart/digest, a part
/// without a Content-Type is a message/rfc822 (RFC 2046 5.1.5).
fn is_leaf(node: &BodyNode) -> bool {
    let message = node.media_type.eq_ignore_ascii_case("message")
        && ["rfc822", "global"]
            .iter()
            .any(|subtype| node.media_subtype.eq_ignore_ascii_case(subtype));
    !(node.is_multipart() || message || node.nested.is_some())
}

/// `text` with every line break as CRLF. RFC 9051 7.5.2: "servers MUST
/// ensure that textual line-oriented sections are always transmitted using
/// the IMAP CRLF line termination syntax, regardless of the underlying
/// storage representation of the data on the server." RFC 2046 4.1.1
/// allows CR and LF in text only as CRLF, so a bare LF or a bare CR is a
/// line break that was stored or encoded otherwise, and becomes CRLF.
fn crlf_lines(text: Vec<u8>) -> Vec<u8> {
    let bare = text
        .iter()
        .enumerate()
        .filter(|&(i, &byte)| match byte {
            b'\n' => i == 0 || text.get(i - 1) != Some(&b'\r'),
            b'\r' => text.get(i + 1) != Some(&b'\n'),
            _ => false,
        })
        .count();
    if bare == 0 {
        return text;
    }
    let mut out = Vec::with_capacity(text.len() + bare);
    let mut bytes = text.iter().peekable();
    while let Some(&byte) = bytes.next() {
        match byte {
            b'\r' => {
                bytes.next_if_eq(&&b'\n');
                out.extend_from_slice(b"\r\n");
            }
            b'\n' => out.extend_from_slice(b"\r\n"),
            _ => out.push(byte),
        }
    }
    out
}

/// Whether a part is one of the "textual line-oriented sections" whose line
/// breaks BINARY must send as CRLF (RFC 9051 7.5.2): a `text/*` part whose
/// line breaks are the octets CR and LF. Text in a charset with wider code
/// units, such as UTF-16, is not ([`rp_mime::wide_charset`]): there those
/// octets also occur inside other characters, and making them CRLF would
/// corrupt it. Nor is data that holds NUL, which RFC 9051 4.3.1 calls a
/// "binary string" and no MIME text has (RFC 2045 2.7 and 2.8: "no NULs
/// are allowed"); it is mostly UTF-16 sent without its charset. Both are
/// sent as stored, as a client decoding `BODY` itself would get them.
fn line_oriented(node: &BodyNode, data: &[u8]) -> bool {
    node.is_text()
        && !rp_mime::charset(node).is_some_and(rp_mime::wide_charset)
        && !data.contains(&0)
}

/// The content of a part as BINARY sends it and BINARY.SIZE counts it: its
/// body without the Content-Transfer-Encoding, with CRLF line breaks if it
/// is line-oriented text (see [`line_oriented`]), and nothing else changed
/// (no charset conversion). A part that does not exist is `None`, which
/// BINARY sends as NIL: RFC 9051 7.5.2 makes its value an `nstring` or
/// `literal8`, and NIL is "the non-existence of a particular data item that
/// is represented as a string, as distinct from the empty string" (4.5),
/// which an empty part is. The empty section is the whole message (RFC 9051
/// 6.4.5.1), header and all, which is no leaf part. A part inside an
/// attached message that was base64 or quoted-printable is read from the
/// decoded body in `decoded`, as the message inside was: RFC
/// 9051 6.4.5.1 numbers the parts of the encapsulated message, which only
/// the decoded body holds.
fn binary_content(
    raw: &[u8],
    meta: &MessageMeta,
    decoded: &DecodedParts,
    path: &[u32],
) -> Result<Option<Vec<u8>>, Unfetchable> {
    if path.is_empty() {
        return Err(Unfetchable::NotLeaf);
    }
    let Some(node) = meta.part(path) else {
        return Ok(None);
    };
    if !is_leaf(node) {
        return Err(Unfetchable::NotLeaf);
    }
    let source = decoded.get(path, false).unwrap_or(raw);
    let decoded = rp_mime::transfer_decoded(source, node).ok_or(Unfetchable::UnknownCte)?;
    Ok(Some(if line_oriented(node, &decoded) {
        crlf_lines(decoded)
    } else {
        decoded
    }))
}

/// The part a BINARY or BINARY.SIZE item names.
fn binary_section(item: &FetchItem) -> Option<&[u32]> {
    match item {
        FetchItem::Binary { section, .. } | FetchItem::BinarySize(section) => Some(section),
        _ => None,
    }
}

/// The content of every part the BINARY and BINARY.SIZE items name, each
/// decoded once however many items name it (`None` for a part that does
/// not exist), or why one of them cannot be sent.
fn binary_parts(
    items: &[FetchItem],
    raw: &[u8],
    meta: &MessageMeta,
    decoded: &DecodedParts,
) -> Result<BTreeMap<Vec<u32>, Option<Vec<u8>>>, Unfetchable> {
    let mut parts = BTreeMap::new();
    let mut refused = None;
    for path in items.iter().filter_map(binary_section) {
        if parts.contains_key(path) {
            continue;
        }
        match binary_content(raw, meta, decoded, path) {
            Ok(content) => {
                parts.insert(path.to_vec(), content);
            }
            Err(why) => refused = refused.max(Some(why)),
        }
        if refused == Some(Unfetchable::UnknownCte) {
            break;
        }
    }
    refused.map_or(Ok(parts), Err)
}

fn needs_raw(items: &[FetchItem]) -> bool {
    items.iter().any(|item| {
        matches!(
            item,
            FetchItem::Body { .. }
                | FetchItem::Rfc822
                | FetchItem::Rfc822Header
                | FetchItem::Rfc822Text
                | FetchItem::Binary { .. }
                | FetchItem::BinarySize(_)
        )
    })
}

fn needs_meta(items: &[FetchItem]) -> bool {
    needs_raw(items)
        || items
            .iter()
            .any(|item| matches!(item, FetchItem::Envelope | FetchItem::Structure(_)))
}

fn marks_seen(items: &[FetchItem]) -> bool {
    items.iter().any(|item| {
        matches!(
            item,
            FetchItem::Body { peek: false, .. }
                | FetchItem::Binary { peek: false, .. }
                | FetchItem::Rfc822
                | FetchItem::Rfc822Text
        )
    })
}

/// What one message's FETCH response is made from.
struct Loaded {
    meta: Option<MessageMeta>,
    raw: Option<Vec<u8>>,
    /// The content of each part a BINARY or BINARY.SIZE item names, `None`
    /// for one that does not exist.
    binary: BTreeMap<Vec<u32>, Option<Vec<u8>>>,
    /// The message parts the items read under, decoded once.
    decoded: DecodedParts,
}

/// The tagged NO for a FETCH that some message could not answer.
fn refusal(why: Unfetchable) -> &'static str {
    match why {
        Unfetchable::NotLeaf => "NO BINARY needs a body part that is not a multipart or a message",
        Unfetchable::UnknownCte => {
            "NO [UNKNOWN-CTE] cannot remove the Content-Transfer-Encoding of a part"
        }
    }
}

/// Drops the repeats in `items`, keeping each where it first came. A set
/// remembers what was kept: a FETCH line can be as long as a message, a
/// million items, and comparing each with every one kept would take tens of
/// minutes.
fn first_of_each<T: Clone + Eq + Hash>(items: &mut Vec<T>) {
    let mut seen = HashSet::with_capacity(items.len());
    items.retain(|item| seen.insert(item.clone()));
}

/// A FETCH response is written in pieces of about this many octets rather
/// than whole: a client can name one large part many times, and the whole
/// response would be that many copies of it.
const PIECE: usize = 64 * 1024;

/// One message's FETCH response, in pieces: each but the last ends after
/// the item that brings it to [`PIECE`] octets. The next one starts with
/// the space before an item, never with a tag `send` would log as a
/// status.
fn response_pieces<'a>(
    index: usize,
    row: &'a MessageRow,
    recent: bool,
    rev2: bool,
    items: &'a [FetchItem],
    loaded: &'a Loaded,
) -> impl Iterator<Item = Vec<u8>> + 'a {
    let mut out = format!("* {} FETCH (", index + 1).into_bytes();
    let mut items = items.iter().enumerate();
    let mut done = false;
    std::iter::from_fn(move || {
        if done {
            return None;
        }
        for (i, item) in items.by_ref() {
            if i > 0 {
                out.push(b' ');
            }
            render_item(&mut out, row, recent, rev2, item, loaded);
            if out.len() >= PIECE {
                return Some(std::mem::take(&mut out));
            }
        }
        done = true;
        out.extend_from_slice(b")\r\n");
        Some(std::mem::take(&mut out))
    })
}

impl Session {
    pub(crate) async fn fetch(
        &mut self,
        tag: String,
        set: NumSet,
        mut items: Vec<FetchItem>,
        uid: bool,
        changed_since: Option<u64>,
        vanished: bool,
    ) -> anyhow::Result<()> {
        let account = self.account()?;
        if self.selected.is_none() {
            return self.line_bad(&tag).await;
        }
        // RFC 7162 3.2.6: VANISHED needs UID FETCH, CHANGEDSINCE and QRESYNC.
        if vanished && (!uid || changed_since.is_none() || !self.qresync) {
            return self
                .send(
                    format!("{tag} BAD VANISHED needs UID FETCH, CHANGEDSINCE and QRESYNC\r\n")
                        .as_bytes(),
                )
                .await;
        }
        // The command enables CONDSTORE (RFC 7162 3.1) even if it is then
        // refused below.
        if changed_since.is_some() || items.contains(&FetchItem::ModSeq) {
            self.enable_condstore().await?;
        }
        // BINARY of the empty section, the whole message, cannot be answered
        // for any message (see `binary_content`). Unless another BINARY
        // item names a part, that is refused before anything is read or
        // changed. If one does, every message is still looked at, as an
        // encoding of that part the server cannot remove must be reported
        // as UNKNOWN-CTE (RFC 9051 7.5.2).
        let whole = items
            .iter()
            .any(|item| binary_section(item).is_some_and(<[u32]>::is_empty));
        if whole
            && items
                .iter()
                .filter_map(binary_section)
                .all(<[u32]>::is_empty)
        {
            let line = format!("{tag} {}\r\n", refusal(Unfetchable::NotLeaf));
            return self.send(line.as_bytes()).await;
        }
        let since = changed_since.map(condstore::to_seq);
        if vanished && let Some(since) = since {
            self.vanished_earlier(Some(&set), since).await?;
        }
        let Some(selected) = self.selected.as_ref() else {
            return self.line_bad(&tag).await;
        };
        let (mailbox, read_only) = (selected.mailbox.id, selected.read_only);
        let mut indexes = selected.matching(&set, uid);
        if let Some(since) = since {
            indexes.retain(|&i| selected.rows[i].modseq > since);
        }

        // Each item is answered once, however often it was asked for.
        first_of_each(&mut items);
        let set_seen = !read_only && marks_seen(&items);
        // UID FETCH answers with the UID (RFC 9051 6.4.9), and so does a
        // FETCH that sets \Seen once CONDSTORE is on (RFC 7162 3.2.4, see
        // `flag_fetch`). That section leaves other FETCH answers as asked.
        if (uid || (set_seen && self.condstore)) && !items.contains(&FetchItem::Uid) {
            items.insert(0, FetchItem::Uid);
        }
        if set_seen && !items.contains(&FetchItem::Flags) {
            items.push(FetchItem::Flags);
        }
        // Under CONDSTORE, flags travel with their mod-sequence, and
        // CHANGEDSINCE asks for it outright (RFC 7162 3.1.4.1).
        let wants_modseq = since.is_some() || (self.condstore && items.contains(&FetchItem::Flags));
        if wants_modseq && !items.contains(&FetchItem::ModSeq) {
            items.push(FetchItem::ModSeq);
        }

        let mut expunged = false;
        let mut unreadable = false;
        let mut refused = whole.then_some(Unfetchable::NotLeaf);
        for index in indexes {
            let Some(mut row) = self
                .selected
                .as_ref()
                .and_then(|s| s.rows.get(index).cloned())
            else {
                continue;
            };
            // Everything is read before `\Seen` is set, so a message that
            // cannot be answered is left as it was.
            let mut loaded = match self.load(&account, &row, &items).await {
                Ok(loaded) => loaded,
                Err(error) if error.is_gone() => {
                    expunged = true;
                    continue;
                }
                // Ending the session here would end it again at every
                // reconnection, and the mailbox would never sync.
                Err(error) if error.is_unreadable() => {
                    self.log_unreadable(&row, &error);
                    unreadable = true;
                    continue;
                }
                Err(error) => return Err(error.into()),
            };
            if let (Some(raw), Some(meta)) = (&loaded.raw, &loaded.meta) {
                let decoded = decode_message_parts(&items, raw, meta);
                match binary_parts(&items, raw, meta, &decoded) {
                    Ok(parts) => (loaded.binary, loaded.decoded) = (parts, decoded),
                    Err(why) => {
                        // RFC 9051 7.5.2 fails the request: nothing of this
                        // message is sent, the others still are.
                        refused = refused.max(Some(why));
                        continue;
                    }
                }
            }
            if set_seen && row.sys_flags & flags::SEEN == 0 {
                let change = FlagChange {
                    op: FlagOp::Add,
                    sys_flags: flags::SEEN,
                    deleted: false,
                };
                let changed = self
                    .mail
                    .store_flags(account.id, mailbox, vec![row.uid], change)
                    .await?;
                if let Some(updated) = changed.into_iter().next() {
                    row = updated;
                    if let Some(slot) = self.selected.as_mut().and_then(|s| s.rows.get_mut(index)) {
                        *slot = row.clone();
                    }
                }
            }
            let recent = self.is_recent(row.uid);
            for piece in response_pieces(index, &row, recent, self.rev2, &items, &loaded) {
                self.send(&piece).await?;
            }
        }
        if uid {
            self.sync().await?;
        } else {
            self.sync_keeping_expunged().await?;
        }
        if let Some(why) = refused {
            return self
                .send(format!("{tag} {}\r\n", refusal(why)).as_bytes())
                .await;
        }
        if unreadable {
            return self
                .send(
                    format!("{tag} NO [SERVERBUG] some messages could not be read\r\n").as_bytes(),
                )
                .await;
        }
        if expunged {
            // RFC 5530: what still existed was sent.
            return self
                .send(
                    format!("{tag} NO [EXPUNGEISSUED] some messages were expunged\r\n").as_bytes(),
                )
                .await;
        }
        self.ok(&tag, "FETCH").await
    }

    async fn line_bad(&mut self, tag: &str) -> anyhow::Result<()> {
        self.send(format!("{tag} BAD no mailbox selected\r\n").as_bytes())
            .await
    }

    /// The metadata and raw bytes `items` need.
    async fn load(
        &self,
        account: &Account,
        row: &MessageRow,
        items: &[FetchItem],
    ) -> Result<Loaded, MailError> {
        let meta = if needs_meta(items) {
            Some(self.mail.meta(account.id, row).await?)
        } else {
            None
        };
        let raw = if needs_raw(items) {
            Some(self.mail.raw(account.org_id, row).await?)
        } else {
            None
        };
        Ok(Loaded {
            meta,
            raw,
            binary: BTreeMap::new(),
            decoded: DecodedParts::default(),
        })
    }

    /// The client is told only that some message could not be read; which
    /// one, and why, is for the operator.
    pub(crate) fn log_unreadable(&self, row: &MessageRow, error: &MailError) {
        tracing::error!(
            peer = %self.peer,
            email = %row.email_id,
            uid = row.uid,
            %error,
            "imap could not read a message"
        );
    }
}

/// One FETCH data item. `rev2`: the session enabled IMAP4rev2, whose
/// forms BODY and BODYSTRUCTURE then take (RFC 9051 7.2.2).
fn render_item(
    out: &mut Vec<u8>,
    row: &MessageRow,
    recent: bool,
    rev2: bool,
    item: &FetchItem,
    loaded: &Loaded,
) {
    let meta = loaded.meta.as_ref();
    let data = loaded.raw.as_deref().zip(meta);
    let mut put = |text: String| out.extend_from_slice(text.as_bytes());
    match item {
        FetchItem::Flags => put(format!(
            "FLAGS {}",
            encode::flag_list_with(&row_flags(row), recent)
        )),
        FetchItem::Uid => put(format!("UID {}", row.uid)),
        FetchItem::ModSeq => put(format!("MODSEQ ({})", condstore::modseq(row.modseq))),
        FetchItem::InternalDate => put(format!(
            "INTERNALDATE {}",
            encode::internal_date(row.internal_date)
        )),
        FetchItem::Size => put(format!("RFC822.SIZE {}", row.size)),
        FetchItem::Envelope => {
            put("ENVELOPE ".to_owned());
            if let Some(meta) = meta {
                encode::envelope(out, &meta.envelope);
            }
        }
        FetchItem::Structure(extended) => {
            put(if *extended { "BODYSTRUCTURE " } else { "BODY " }.to_owned());
            if let Some(meta) = meta {
                // RFC 3501's forms until the client enables IMAP4rev2
                // (RFC 9051 7.2.2): there a message/global part is a
                // basic one, in RFC 9051 a message like message/rfc822.
                encode::body_structure(out, &meta.body, *extended, rev2);
            }
        }
        FetchItem::Body {
            section, partial, ..
        } => {
            let name = encode::section_name(section);
            let origin = partial.map_or(String::new(), |(start, _)| format!("<{start}>"));
            put(format!("BODY[{name}]{origin} "));
            if let Some((raw, meta)) = data {
                let (bytes, decoded) = section_bytes(raw, meta, &loaded.decoded, section);
                let window = bytes.get(partial_range(bytes.len(), *partial));
                let window = window.unwrap_or_default();
                if decoded && window.contains(&0) {
                    encode::literal(out, &without_nul(window.to_vec()));
                } else {
                    encode::literal(out, window);
                }
            }
        }
        FetchItem::Rfc822 | FetchItem::Rfc822Header | FetchItem::Rfc822Text => {
            let (name, kind) = match item {
                FetchItem::Rfc822 => ("RFC822", SectionKind::Full),
                FetchItem::Rfc822Header => ("RFC822.HEADER", SectionKind::Header),
                _ => ("RFC822.TEXT", SectionKind::Text),
            };
            put(format!("{name} "));
            if let Some((raw, meta)) = data {
                let section = Section {
                    path: Vec::new(),
                    kind,
                };
                encode::literal(out, &section_bytes(raw, meta, &loaded.decoded, &section).0);
            }
        }
        // The origin is echoed as for BODY: RFC 9051 7.5.2 names the item
        // `BINARY[<section-binary>]<<number>>`, though its ABNF leaves the
        // number out (errata 7246 and RFC 3516's 8217, both unverified, pull
        // opposite ways); Dovecot sends it and imaptest expects it.
        FetchItem::Binary {
            section, partial, ..
        } => {
            let origin = partial.map_or(String::new(), |(start, _)| format!("<{start}>"));
            put(format!("BINARY[{}]{origin} ", encode::part_number(section)));
            // A part that does not exist is NIL, with `<partial>` too; an
            // empty part, or a window past the end of one, is empty.
            match loaded.binary.get(section).and_then(Option::as_deref) {
                Some(content) => {
                    let window = content.get(partial_range(content.len(), *partial));
                    encode::binary(out, window.unwrap_or_default());
                }
                None => out.extend_from_slice(b"NIL"),
            }
        }
        // Its value is a number, so a part that does not exist, which
        // BINARY sends as NIL, has the size 0, as in Cyrus and Dovecot.
        FetchItem::BinarySize(section) => {
            let size = loaded
                .binary
                .get(section)
                .and_then(Option::as_ref)
                .map_or(0, Vec::len);
            put(format!(
                "BINARY.SIZE[{}] {size}",
                encode::part_number(section)
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use std::cell::Cell;
    use std::rc::Rc;

    /// One leaf part per transfer encoding, then an attached message and a
    /// nested multipart, whose own parts are leaves.
    const PARTS: &[u8] = b"Content-Type: multipart/mixed; boundary=b\r\n\
        \r\n\
        --b\r\n\
        Content-Type: application/octet-stream\r\n\
        Content-Transfer-Encoding: base64\r\n\
        \r\n\
        AAECA3+A/w==\r\n\
        --b\r\n\
        Content-Type: text/plain; charset=utf-8\r\n\
        Content-Transfer-Encoding: quoted-printable\r\n\
        \r\n\
        Caf=C3=A9 con le=\r\n\
        che=0Auno\r\n\
        --b\r\n\
        Content-Type: text/plain\r\n\
        \r\n\
        siete\nbits\r\n\
        --b\r\n\
        Content-Type: text/plain; charset=iso-8859-1\r\n\
        Content-Transfer-Encoding: 8bit\r\n\
        \r\n\
        ma\xf1ana\r\n\
        --b\r\n\
        Content-Type: application/octet-stream\r\n\
        Content-Transfer-Encoding: binary\r\n\
        \r\n\
        a\x00b\rc\nd\r\n\
        --b\r\n\
        Content-Type: application/octet-stream\r\n\
        Content-Transfer-Encoding: x-uuencode\r\n\
        \r\n\
        begin 644 a\r\n\
        --b\r\n\
        Content-Type: message/rfc822\r\n\
        \r\n\
        Subject: dentro\r\n\
        \r\n\
        hola\r\n\
        --b\r\n\
        Content-Type: multipart/alternative; boundary=c\r\n\
        \r\n\
        --c\r\n\
        Content-Type: text/plain\r\n\
        \r\n\
        alt\r\n\
        --c--\r\n\
        --b--\r\n";

    /// The content of a part that exists, or why it cannot be sent.
    fn content(raw: &[u8], path: &[u32]) -> Result<Vec<u8>, Unfetchable> {
        let meta = rp_mime::parse(raw);
        let items = [FetchItem::BinarySize(path.to_vec())];
        let decoded = decode_message_parts(&items, raw, &meta);
        binary_content(raw, &meta, &decoded, path)
            .map(|content| content.unwrap_or_else(|| panic!("no part {path:?}")))
    }

    /// [`binary_parts`] with the message parts the items read under decoded.
    fn parts_of(
        items: &[FetchItem],
        raw: &[u8],
        meta: &MessageMeta,
    ) -> Result<BTreeMap<Vec<u32>, Option<Vec<u8>>>, Unfetchable> {
        binary_parts(items, raw, meta, &decode_message_parts(items, raw, meta))
    }

    /// What `items` read from `raw`, as the session loads it.
    fn loaded(items: &[FetchItem], raw: Vec<u8>) -> Loaded {
        let meta = rp_mime::parse(&raw);
        let decoded = decode_message_parts(items, &raw, &meta);
        Loaded {
            binary: binary_parts(items, &raw, &meta, &decoded).unwrap(),
            decoded,
            meta: Some(meta),
            raw: Some(raw),
        }
    }

    fn b64(data: &[u8]) -> String {
        base64::engine::general_purpose::STANDARD.encode(data)
    }

    fn row() -> MessageRow {
        MessageRow {
            uid: 1,
            email_id: 1,
            modseq: 1,
            sys_flags: 0,
            deleted: false,
            internal_date: 0,
            size: 0,
            blob_hash: rp_core::BlobHash(String::new()),
            keywords: Vec::new(),
        }
    }

    #[test]
    fn binary_removes_each_transfer_encoding() {
        assert_eq!(
            content(PARTS, &[1]).unwrap(),
            b"\x00\x01\x02\x03\x7f\x80\xff"
        );
        // Text gets CRLF line breaks, whether a break was escaped or
        // stored bare; its charset is left alone.
        assert_eq!(
            content(PARTS, &[2]).unwrap(),
            "Café con leche\r\nuno".as_bytes()
        );
        assert_eq!(content(PARTS, &[3]).unwrap(), b"siete\r\nbits");
        assert_eq!(content(PARTS, &[4]).unwrap(), b"ma\xf1ana");
        // Other parts keep NUL, CR and LF as they are.
        assert_eq!(content(PARTS, &[5]).unwrap(), b"a\x00b\rc\nd");
        assert_eq!(content(PARTS, &[6]), Err(Unfetchable::UnknownCte));
        // The leaves of an attached message and of a nested multipart.
        assert_eq!(content(PARTS, &[7, 1]).unwrap(), b"hola");
        assert_eq!(content(PARTS, &[8, 1]).unwrap(), b"alt");
        // A part that does not exist has no content, not an empty one.
        let meta = rp_mime::parse(PARTS);
        for path in [&[9][..], &[1, 1], &[8, 2], &[7, 1, 1]] {
            let decoded = DecodedParts::default();
            assert_eq!(
                binary_content(PARTS, &meta, &decoded, path),
                Ok(None),
                "{path:?}"
            );
        }
    }

    /// RFC 9051 7.5.2 makes BINARY's value an `nstring` or `literal8`, and
    /// 4.5 NIL "the non-existence of a particular data item that is
    /// represented as a string, as distinct from the empty string": a part
    /// that does not exist is NIL, with a `<partial>` too, and BINARY.SIZE,
    /// a number, is 0 for it. An empty part, and a window past the end of
    /// one that exists, are empty literals.
    #[test]
    fn binary_of_a_part_that_does_not_exist_is_nil() {
        let raw = b"Content-Type: multipart/mixed; boundary=b\r\n\
            \r\n\
            --b\r\n\
            Content-Type: text/plain\r\n\
            \r\n\
            \r\n\
            --b\r\n\
            Content-Type: application/octet-stream\r\n\
            Content-Transfer-Encoding: base64\r\n\
            \r\n\
            AAE=\r\n\
            --b--\r\n"
            .to_vec();
        let binary = |section: &[u32], partial| FetchItem::Binary {
            section: section.to_vec(),
            partial,
            peek: true,
        };
        let items = [
            binary(&[9], None),
            binary(&[9], Some((0, 10))),
            FetchItem::BinarySize(vec![9]),
            binary(&[2, 1], None),
            binary(&[1], None),
            FetchItem::BinarySize(vec![1]),
            binary(&[2], Some((5, 10))),
            FetchItem::BinarySize(vec![2]),
        ];
        let loaded = loaded(&items, raw);
        let got: Vec<u8> = response_pieces(0, &row(), false, false, &items, &loaded)
            .flatten()
            .collect();
        assert_eq!(
            String::from_utf8(got).unwrap(),
            "* 1 FETCH (BINARY[9] NIL BINARY[9]<0> NIL BINARY.SIZE[9] 0 \
             BINARY[2.1] NIL BINARY[1] {0}\r\n BINARY.SIZE[1] 0 \
             BINARY[2]<5> {0}\r\n BINARY.SIZE[2] 2)\r\n"
        );
    }

    #[test]
    fn binary_is_only_for_leaf_parts() {
        // The whole message, an attached message and a multipart.
        for path in [&[][..], &[7], &[8]] {
            assert_eq!(content(PARTS, path), Err(Unfetchable::NotLeaf), "{path:?}");
        }
        // A message that is not multipart has its body as part 1, unless
        // that body is itself a message.
        let single = b"Content-Type: text/plain\r\n\
            Content-Transfer-Encoding: base64\r\n\r\naG9sYQ==";
        assert_eq!(content(single, &[1]).unwrap(), b"hola");
        assert_eq!(content(single, &[]), Err(Unfetchable::NotLeaf));
        let forwarded = b"Content-Type: message/rfc822\r\n\r\nSubject: x\r\n\r\ncuerpo";
        assert_eq!(content(forwarded, &[1]), Err(Unfetchable::NotLeaf));
        assert_eq!(content(forwarded, &[1, 1]).unwrap(), b"cuerpo");
        // message/global as message/rfc822; in a digest, a part without a
        // Content-Type is a message (RFC 2046 5.1.5).
        let global = b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\
            Content-Type: Message/Global\r\n\r\nSubject: x\r\n\r\ncuerpo\r\n--b--\r\n";
        assert_eq!(content(global, &[1]), Err(Unfetchable::NotLeaf));
        assert_eq!(content(global, &[1, 1]).unwrap(), b"cuerpo");
        let digest = b"Content-Type: multipart/digest; boundary=d\r\n\r\n--d\r\n\
            \r\nSubject: x\r\n\r\ncuerpo\r\n--d--\r\n";
        assert_eq!(content(digest, &[1]), Err(Unfetchable::NotLeaf));
        assert_eq!(content(digest, &[1, 1]).unwrap(), b"cuerpo");
    }

    #[test]
    fn text_line_breaks_become_crlf() {
        for (text, expected) in [
            (&b""[..], &b""[..]),
            (b"a\r\nb\r\n", b"a\r\nb\r\n"),
            (b"a\nb\n", b"a\r\nb\r\n"),
            (b"\na\rb\r", b"\r\na\r\nb\r\n"),
            (b"a\r\r\nb", b"a\r\n\r\nb"),
            (b"a\n\rb", b"a\r\n\r\nb"),
            (b"\xff\n\x80", b"\xff\r\n\x80"),
        ] {
            assert_eq!(crlf_lines(text.to_vec()), expected, "{text:?}");
        }
    }

    #[test]
    fn text_that_is_not_line_oriented_is_sent_as_stored() {
        // "\u{10a} ok\r\nline2\r\n" in UTF-16LE: U+010A is the octets 0A 01,
        // and each CR and LF a code unit with a NUL.
        let utf16: Vec<u8> = "\u{10a} ok\r\nline2\r\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        // U+4E0A in UTF-16BE is 4E 0A: an LF octet, and no NUL.
        let cjk: Vec<u8> = "\u{4e0a}\u{4e0a}"
            .encode_utf16()
            .flat_map(u16::to_be_bytes)
            .collect();
        let utf32: Vec<u8> = "a\nb"
            .chars()
            .flat_map(|c| u32::from(c).to_le_bytes())
            .collect();
        for (media, data) in [
            ("text/plain; charset=utf-16le; name=a.txt", &utf16[..]),
            ("text/plain; charset=UTF-16BE", &cjk[..]),
            ("text/plain; charset=utf-32", &utf32[..]),
            // UTF-16 without its charset, and other text with NUL.
            ("text/plain; name=a.txt", &utf16[..]),
            ("text/csv", &b"a\x00\nb"[..]),
        ] {
            let raw = format!(
                "Content-Type: {media}\r\nContent-Transfer-Encoding: base64\r\n\r\n{}",
                b64(data)
            );
            assert_eq!(content(raw.as_bytes(), &[1]).unwrap(), data, "{media}");
        }
        // Text in a charset of octets still gets CRLF, multi-octet
        // characters and all.
        let raw = format!(
            "Content-Type: text/plain; charset=utf-8\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}",
            b64("\u{4e0a}\n".as_bytes())
        );
        assert_eq!(
            content(raw.as_bytes(), &[1]).unwrap(),
            "\u{4e0a}\r\n".as_bytes()
        );
    }

    #[test]
    fn parts_of_a_transfer_encoded_message_are_read_from_its_decoded_body() {
        // The message inside was parsed from the decoded body, and its
        // parts' offsets count there (see `MessageMeta::part_in`).
        let inner = b"Subject: dentro\r\nContent-Type: text/plain\r\n\r\nhola\r\n";
        let single = format!(
            "From: a@example.net\r\nTo: ana@example.org\r\n\
             Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\n\
             {}\r\n",
            b64(inner)
        );
        let single = single.as_bytes();
        assert_eq!(content(single, &[1, 1]).unwrap(), b"hola\r\n");
        // In quoted-printable this text is itself; its own encoding is one
        // the server cannot remove.
        let uuencoded = "Subject: dentro\r\nContent-Transfer-Encoding: x-uuencode\r\n\r\nbegin";
        let mixed = format!(
            "From: a@example.net\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
             --b\r\nContent-Type: text/plain\r\n\r\nfuera\r\n\
             --b\r\nContent-Type: message/rfc822\r\n\
             Content-Transfer-Encoding: base64 (hop)\r\n\r\n{}\r\n\
             --b\r\nContent-Type: message/global\r\n\
             Content-Transfer-Encoding: quoted-printable\r\n\r\n{uuencoded}\r\n\
             --b--\r\n",
            b64(inner)
        );
        let mixed = mixed.as_bytes();
        assert_eq!(content(mixed, &[1]).unwrap(), b"fuera");
        assert_eq!(content(mixed, &[2, 1]).unwrap(), b"hola\r\n");
        // An encoding the server cannot remove is still the reason given
        // (RFC 9051 7.5.2), and wins over the others.
        assert_eq!(content(mixed, &[3, 1]), Err(Unfetchable::UnknownCte));
        let meta = rp_mime::parse(mixed);
        let refused = parts_of(&sizes(&[&[2, 1], &[3, 1]]), mixed, &meta);
        assert_eq!(refused, Err(Unfetchable::UnknownCte));
        let refused = parts_of(&sizes(&[&[2], &[2, 1]]), mixed, &meta);
        assert_eq!(refused, Err(Unfetchable::NotLeaf));
        let parts = parts_of(&sizes(&[&[2, 1], &[1]]), mixed, &meta).unwrap();
        assert_eq!(parts[&vec![2, 1]].as_deref(), Some(&b"hola\r\n"[..]));
    }

    fn sizes(paths: &[&[u32]]) -> Vec<FetchItem> {
        paths
            .iter()
            .map(|path| FetchItem::BinarySize(path.to_vec()))
            .collect()
    }

    #[test]
    fn an_unknown_encoding_is_reported_over_a_part_that_is_not_a_leaf() {
        let meta = rp_mime::parse(PARTS);
        for paths in [[&[7][..], &[6]], [&[6], &[7]]] {
            let refused = parts_of(&sizes(&paths), PARTS, &meta);
            assert_eq!(refused, Err(Unfetchable::UnknownCte), "{paths:?}");
        }
        let refused = parts_of(&sizes(&[&[1], &[8]]), PARTS, &meta);
        assert_eq!(refused, Err(Unfetchable::NotLeaf));
        // Each part is decoded once, however many items name it.
        let parts = parts_of(&sizes(&[&[1], &[1], &[9]]), PARTS, &meta).unwrap();
        assert_eq!(parts.keys().collect::<Vec<_>>(), [&vec![1], &vec![9]]);
    }

    /// Equal when the numbers are; counts how often it is compared.
    #[derive(Clone)]
    struct Counted(u32, Rc<Cell<usize>>);

    impl PartialEq for Counted {
        fn eq(&self, other: &Self) -> bool {
            self.1.set(self.1.get() + 1);
            self.0 == other.0
        }
    }

    impl Eq for Counted {}

    impl Hash for Counted {
        fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
            self.0.hash(state);
        }
    }

    #[test]
    fn repeated_items_are_dropped_in_linear_time() {
        let mut items = sizes(&[&[1], &[2], &[1], &[3], &[2]]);
        items.insert(1, FetchItem::Uid);
        items.push(FetchItem::Uid);
        first_of_each(&mut items);
        let mut expected = sizes(&[&[1], &[2], &[3]]);
        expected.insert(1, FetchItem::Uid);
        assert_eq!(items, expected);

        // Each item is compared with the few kept that share its hash, not
        // with all of them: n items cost about n comparisons, not n * n / 2.
        let compared = Rc::new(Cell::new(0));
        let n = 10_000;
        let mut many: Vec<Counted> = (0..n)
            .chain(0..n)
            .map(|i| Counted(i, compared.clone()))
            .collect();
        first_of_each(&mut many);
        assert!(many.iter().map(|item| item.0).eq(0..n));
        assert!(compared.get() < 3 * n as usize, "{}", compared.get());
    }

    #[test]
    fn a_large_response_is_written_in_pieces() {
        let row = row();
        let part = "0123456789abcdef".repeat(2500);
        let raw = format!("Content-Type: text/plain\r\n\r\n{part}").into_bytes();
        // One 40,000-octet part, 80 times over.
        let mut items = Vec::new();
        for start in 0..40 {
            items.push(FetchItem::Binary {
                section: vec![1],
                partial: Some((start, 100_000)),
                peek: true,
            });
            items.push(FetchItem::Body {
                section: Section {
                    path: vec![1],
                    kind: SectionKind::Full,
                },
                partial: Some((start, 100_000)),
                peek: true,
            });
        }
        let loaded = loaded(&items, raw);
        let mut whole = b"* 1 FETCH (".to_vec();
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                whole.push(b' ');
            }
            render_item(&mut whole, &row, false, false, item, &loaded);
        }
        whole.extend_from_slice(b")\r\n");

        let pieces: Vec<Vec<u8>> =
            response_pieces(0, &row, false, false, &items, &loaded).collect();
        assert_eq!(pieces.concat(), whole);
        let largest = pieces.iter().map(Vec::len).max().unwrap_or(0);
        assert!(
            largest < whole.len() / 16,
            "a piece of {largest} octets of {}",
            whole.len()
        );
        // A short response is one piece.
        let short: Vec<Vec<u8>> =
            response_pieces(4, &row, false, false, &[FetchItem::Uid], &loaded).collect();
        assert_eq!(short, [b"* 5 FETCH (UID 1)\r\n".to_vec()]);
    }

    #[test]
    fn body_sections_are_borrowed_from_the_message() {
        // One copy of the message, as a const names a new one at each use.
        let raw = PARTS.to_vec();
        let meta = rp_mime::parse(&raw);
        let none = DecodedParts::default();
        let within = |bytes: &[u8]| {
            let (raw, got) = (raw.as_ptr_range(), bytes.as_ptr_range());
            raw.start <= got.start && got.end <= raw.end
        };
        let section = |path: &[u32], kind: SectionKind| Section {
            path: path.to_vec(),
            kind,
        };
        let header = b"Content-Type: multipart/mixed; boundary=b\r\n\r\n";
        for (section, expected) in [
            (section(&[], SectionKind::Full), PARTS),
            (section(&[], SectionKind::Header), &header[..]),
            (section(&[], SectionKind::Text), &PARTS[header.len()..]),
            (
                section(&[2], SectionKind::Full),
                b"Caf=C3=A9 con le=\r\nche=0Auno",
            ),
            (
                section(&[3], SectionKind::Mime),
                b"Content-Type: text/plain\r\n\r\n",
            ),
            (
                section(&[7], SectionKind::Header),
                b"Subject: dentro\r\n\r\n",
            ),
            (section(&[7], SectionKind::Text), b"hola"),
        ] {
            let (bytes, decoded) = section_bytes(&raw, &meta, &none, &section);
            assert!(!decoded, "{section:?}");
            assert_eq!(&*bytes, expected, "{section:?}");
            // A copy per item would make a FETCH that names this section
            // with a million `<partial>` windows copy it a million times.
            assert!(
                matches!(bytes, Cow::Borrowed(b) if within(b)),
                "{section:?} was copied"
            );
        }
        // A header field filter is the one section that makes new bytes.
        let fields = section(&[7], SectionKind::HeaderFields(vec!["subject".into()]));
        assert_eq!(
            &*section_bytes(&raw, &meta, &none, &fields).0,
            b"Subject: dentro\r\n\r\n"
        );
        // Sections that do not exist are empty.
        for section in [
            section(&[], SectionKind::Mime),
            section(&[9], SectionKind::Full),
            section(&[2], SectionKind::Text),
        ] {
            assert!(
                section_bytes(&raw, &meta, &none, &section).0.is_empty(),
                "{section:?}"
            );
        }
    }

    #[test]
    fn sections_inside_an_encoded_message_are_decoded_once() {
        let inner = b"Subject: dentro\r\n\r\nun\0dos\r\n";
        let raw = format!(
            "Content-Type: multipart/mixed; boundary=b\r\n\r\n\
             --b\r\nContent-Type: text/plain\r\n\r\nfuera\r\n\
             --b\r\nContent-Type: message/global\r\n\
             Content-Transfer-Encoding: base64\r\n\r\n{}\r\n--b--\r\n",
            b64(inner)
        )
        .into_bytes();
        let meta = rp_mime::parse(&raw);
        let section = |path: &[u32], kind: SectionKind| Section {
            path: path.to_vec(),
            kind,
        };
        let body = |section: Section, partial| FetchItem::Body {
            section,
            partial,
            peek: true,
        };
        // Many windows on two sections cut from one decoded body, which
        // is kept once for the message.
        let mut items: Vec<FetchItem> = (0..6)
            .map(|start| body(section(&[2], SectionKind::Text), Some((start, 3))))
            .collect();
        items.push(body(section(&[2, 1], SectionKind::Full), None));
        items.push(body(section(&[2], SectionKind::Header), None));
        items.push(body(section(&[2], SectionKind::Full), None));
        let decoded = decode_message_parts(&items, &raw, &meta);
        let kept = decoded.get(&[2], true).unwrap();
        assert_eq!(kept, inner);
        let within = |bytes: &[u8]| {
            let (kept, got) = (kept.as_ptr_range(), bytes.as_ptr_range());
            kept.start <= got.start && got.end <= kept.end
        };
        for (section, expected) in [
            (section(&[2], SectionKind::Text), &b"un\0dos\r\n"[..]),
            (section(&[2, 1], SectionKind::Full), b"un\0dos\r\n"),
            (
                section(&[2], SectionKind::Header),
                b"Subject: dentro\r\n\r\n",
            ),
        ] {
            let (bytes, from_decoded) = section_bytes(&raw, &meta, &decoded, &section);
            assert!(from_decoded, "{section:?}");
            assert_eq!(&*bytes, expected, "{section:?}");
            assert!(
                matches!(bytes, Cow::Borrowed(b) if within(b)),
                "{section:?} was copied"
            );
        }
        // The part itself is cut from the message as written.
        let (bytes, from_decoded) =
            section_bytes(&raw, &meta, &decoded, &section(&[2], SectionKind::Full));
        assert!(!from_decoded);
        assert_eq!(&*bytes, b64(inner).as_bytes());

        // The NUL is sent as 0x80 in the windows that hold it alone.
        let loaded = loaded(&items, raw.clone());
        let out: Vec<u8> = response_pieces(0, &row(), false, false, &items, &loaded)
            .flatten()
            .collect();
        for (start, window) in [(0, &b"un\x80"[..]), (2, b"\x80do"), (3, b"dos")] {
            let (got, literal8) = literal_after(&out, &format!("BODY[2.TEXT]<{start}>"));
            assert_eq!((got, literal8), (window, false), "<{start}>");
        }
        assert!(!out.contains(&0));
    }

    /// The octets of the literal or literal8 that follows `name ` in `out`,
    /// and whether it was a literal8.
    fn literal_after<'a>(out: &'a [u8], name: &str) -> (&'a [u8], bool) {
        let needle = format!("{name} ");
        let at = out
            .windows(needle.len())
            .position(|w| w == needle.as_bytes())
            .unwrap_or_else(|| panic!("no {name} in {:?}", String::from_utf8_lossy(out)));
        let rest = &out[at + needle.len()..];
        let literal8 = rest.starts_with(b"~");
        let open = rest.iter().position(|&b| b == b'{').unwrap();
        let close = rest.iter().position(|&b| b == b'}').unwrap();
        let length: usize = std::str::from_utf8(&rest[open + 1..close])
            .unwrap()
            .parse()
            .unwrap();
        assert_eq!(&rest[close + 1..close + 3], b"\r\n");
        (&rest[close + 3..close + 3 + length], literal8)
    }

    fn number_after(out: &[u8], name: &str) -> usize {
        let text = String::from_utf8_lossy(out);
        let at = text.find(&format!("{name} ")).unwrap() + name.len() + 1;
        text[at..]
            .chars()
            .take_while(char::is_ascii_digit)
            .collect::<String>()
            .parse()
            .unwrap()
    }

    /// `data` as quoted-printable that escapes every octet, CR and LF too,
    /// with a soft line break every 20.
    fn quoted_printable(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, byte) in data.iter().enumerate() {
            if i > 0 && i % 20 == 0 {
                out.extend_from_slice(b"=\r\n");
            }
            out.extend_from_slice(format!("={byte:02X}").as_bytes());
        }
        out
    }

    struct Rng(u64);

    impl Rng {
        fn next(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n as u64) as usize
        }
    }

    /// RFC 9051 7.5.2: BINARY.SIZE "MUST match the size of the <nstring> or
    /// <literal8> that will be returned by the corresponding FETCH BINARY
    /// request". Checked on what `render_item` writes, for random data in
    /// every encoding, as text or not, with a partial window too.
    #[test]
    fn binary_size_is_the_length_binary_sends() {
        let row = row();
        let alphabet = [0, b'\r', b'\n', b'a', b'=', b' ', b'\t', 0x80, 0xff];
        let mut rng = Rng(0x2545_f491_4f6c_dd1d);
        for _ in 0..2000 {
            let data: Vec<u8> = (0..rng.next(48))
                .map(|_| alphabet[rng.next(alphabet.len())])
                .collect();
            let media = [
                "application/octet-stream",
                "text/plain",
                "text/plain; charset=utf-8",
                "text/plain; charset=UTF-16LE",
            ][rng.next(4)];
            let (cte, body) = match rng.next(3) {
                0 => (
                    "base64",
                    base64::engine::general_purpose::STANDARD
                        .encode(&data)
                        .into_bytes(),
                ),
                1 => ("quoted-printable", quoted_printable(&data)),
                _ => ("binary", data.clone()),
            };
            let mut raw = format!(
                "Content-Type: multipart/mixed; boundary=zz\r\n\r\n--zz\r\n\
                 Content-Type: {media}\r\nContent-Transfer-Encoding: {cte}\r\n\r\n"
            )
            .into_bytes();
            raw.extend_from_slice(&body);
            raw.extend_from_slice(b"\r\n--zz--\r\n");

            // Line breaks become CRLF in text of octets without NUL only.
            let lines =
                media.starts_with("text/") && !media.contains("UTF-16") && !data.contains(&0);
            let expected = if lines {
                crlf_lines(data.clone())
            } else {
                data.clone()
            };
            let (start, length) = (rng.next(56) as u32, rng.next(56) as u32 + 1);
            let items = [
                FetchItem::BinarySize(vec![1]),
                FetchItem::Binary {
                    section: vec![1],
                    partial: None,
                    peek: true,
                },
                FetchItem::Binary {
                    section: vec![1],
                    partial: Some((start, length)),
                    peek: false,
                },
            ];
            let loaded = loaded(&items, raw);
            let mut out = Vec::new();
            for item in &items {
                render_item(&mut out, &row, false, false, item, &loaded);
                out.push(b' ');
            }

            let case = format!("{cte} {media} {data:?}");
            let (sent, literal8) = literal_after(&out, "BINARY[1]");
            assert_eq!(sent, expected, "{case}");
            assert_eq!(number_after(&out, "BINARY.SIZE[1]"), sent.len(), "{case}");
            assert_eq!(literal8, sent.contains(&0), "{case}");
            let (window, literal8) = literal_after(&out, &format!("BINARY[1]<{start}>"));
            let from = (start as usize).min(sent.len());
            let to = (from + length as usize).min(sent.len());
            assert_eq!(window, &sent[from..to], "{case} <{start}.{length}>");
            assert_eq!(literal8, window.contains(&0), "{case} <{start}.{length}>");
            if lines {
                let crlf = crlf_lines(sent.to_vec());
                assert_eq!(crlf, sent, "text has bare line ends: {case}");
            }
        }
    }
}
