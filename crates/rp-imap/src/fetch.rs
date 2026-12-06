use crate::{Session, condstore, row_flags};
use rp_core::flags;
use rp_imap_wire::{FetchItem, NumSet, Section, SectionKind, encode};
use rp_mail::{
    BodyNode, FlagChange, FlagOp, MessageMeta, MessageRow, filter_headers, header_block,
};
use std::borrow::Cow;

fn slice(raw: &[u8], start: u32, end: u32) -> Vec<u8> {
    raw.get(start as usize..end as usize)
        .unwrap_or_default()
        .to_vec()
}

fn node_header(raw: &[u8], node: &BodyNode) -> Vec<u8> {
    slice(raw, node.offset_header, node.offset_body)
}

fn node_body(raw: &[u8], node: &BodyNode) -> Vec<u8> {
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

/// Resolves a BODY section to bytes. A section that does not exist is empty,
/// which is how IMAP reports it. Inside a message part that was base64 or
/// quoted-printable, which RFC 6532 3.5 allows for `message/global`, the
/// sections are cut from the decoded body: the message inside was read
/// from there. The transfer encoding may have hidden a NUL, which no check
/// on the stored message sees; one in decoded bytes is sent as 0x80.
fn section_bytes(raw: &[u8], meta: &MessageMeta, section: &Section) -> Vec<u8> {
    let headers = |block: Vec<u8>| match &section.kind {
        SectionKind::HeaderFields(names) => filter_headers(&block, names, true),
        SectionKind::HeaderFieldsNot(names) => filter_headers(&block, names, false),
        _ => block,
    };

    if section.path.is_empty() {
        return match section.kind {
            SectionKind::Full => raw.to_vec(),
            SectionKind::Text => node_body(raw, &meta.body),
            SectionKind::Mime => Vec::new(),
            _ => headers(header_block(raw, meta)),
        };
    }
    let Some((source, node)) = meta.part_in(raw, &section.path) else {
        return Vec::new();
    };
    // `part_in` and `nested_source` borrow the message's own bytes and own
    // only what they decoded.
    let mut decoded = matches!(source, Cow::Owned(_));
    let bytes = match section.kind {
        SectionKind::Full => node_body(&source, node),
        SectionKind::Mime => node_header(&source, node),
        _ => {
            let Some(nested) = &node.nested else {
                return Vec::new();
            };
            let inside = rp_mime::nested_source(&source, node);
            decoded |= matches!(inside, Cow::Owned(_));
            match section.kind {
                SectionKind::Text => node_body(&inside, &nested.body),
                _ => headers(node_header(&inside, &nested.body)),
            }
        }
    };
    if decoded { without_nul(bytes) } else { bytes }
}

fn apply_partial(bytes: Vec<u8>, partial: Option<(u32, u32)>) -> Vec<u8> {
    match partial {
        None => bytes,
        Some((start, length)) => {
            let start = (start as usize).min(bytes.len());
            let end = start.saturating_add(length as usize).min(bytes.len());
            bytes[start..end].to_vec()
        }
    }
}

fn needs_raw(items: &[FetchItem]) -> bool {
    items.iter().any(|item| {
        matches!(
            item,
            FetchItem::Body { .. }
                | FetchItem::Rfc822
                | FetchItem::Rfc822Header
                | FetchItem::Rfc822Text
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
            FetchItem::Body { peek: false, .. } | FetchItem::Rfc822 | FetchItem::Rfc822Text
        )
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
        if changed_since.is_some() || items.contains(&FetchItem::ModSeq) {
            self.enable_condstore().await?;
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
        let mut seen_items = Vec::with_capacity(items.len());
        items.retain(|item| {
            let fresh = !seen_items.contains(item);
            if fresh {
                seen_items.push(item.clone());
            }
            fresh
        });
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
        for index in indexes {
            let Some(mut row) = self
                .selected
                .as_ref()
                .and_then(|s| s.rows.get(index).cloned())
            else {
                continue;
            };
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
            match self.render(index, &row, &items).await? {
                Some(line) => self.send(&line).await?,
                None => expunged = true,
            }
        }
        if uid {
            self.sync().await?;
        } else {
            self.sync_keeping_expunged().await?;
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

    /// One FETCH response, or `None` if the message is gone.
    async fn render(
        &mut self,
        index: usize,
        row: &MessageRow,
        items: &[FetchItem],
    ) -> anyhow::Result<Option<Vec<u8>>> {
        let account = self.account()?;
        let meta = if needs_meta(items) {
            match self.mail.meta(account.id, row).await {
                Ok(meta) => Some(meta),
                Err(error) if error.is_gone() => return Ok(None),
                Err(error) => return Err(error.into()),
            }
        } else {
            None
        };
        let raw = if needs_raw(items) {
            match self.mail.raw(account.org_id, row).await {
                Ok(raw) => Some(raw),
                Err(error) if error.is_gone() => return Ok(None),
                Err(error) => return Err(error.into()),
            }
        } else {
            None
        };

        let recent = self.is_recent(row.uid);
        let mut out = format!("* {} FETCH (", index + 1).into_bytes();
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                out.push(b' ');
            }
            let data = raw.as_deref().zip(meta.as_ref());
            render_item(&mut out, row, recent, item, meta.as_ref(), data);
        }
        out.extend_from_slice(b")\r\n");
        Ok(Some(out))
    }
}

fn render_item(
    out: &mut Vec<u8>,
    row: &MessageRow,
    recent: bool,
    item: &FetchItem,
    meta: Option<&MessageMeta>,
    data: Option<(&[u8], &MessageMeta)>,
) {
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
                // Only IMAP4rev1 is advertised, so every session gets
                // RFC 3501's forms (RFC 9051 7.2.2), in which a
                // message/global part is a basic one.
                encode::body_structure(out, &meta.body, *extended, false);
            }
        }
        FetchItem::Body {
            section, partial, ..
        } => {
            let name = encode::section_name(section);
            let origin = partial.map_or(String::new(), |(start, _)| format!("<{start}>"));
            put(format!("BODY[{name}]{origin} "));
            if let Some((raw, meta)) = data {
                let bytes = apply_partial(section_bytes(raw, meta, section), *partial);
                encode::literal(out, &bytes);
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
                encode::literal(out, &section_bytes(raw, meta, &section));
            }
        }
    }
}
