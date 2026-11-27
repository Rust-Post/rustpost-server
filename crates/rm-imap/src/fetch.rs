use crate::{Session, row_flags};
use rm_core::flags;
use rm_imap_wire::{FetchItem, NumSet, Section, SectionKind, encode};
use rm_mail::{
    BodyNode, FlagChange, FlagOp, MessageMeta, MessageRow, filter_headers, header_block,
};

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

/// Resolves a BODY section to bytes. A section that does not exist is empty,
/// which is how IMAP reports it.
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
    let Some(node) = meta.part(&section.path) else {
        return Vec::new();
    };
    match section.kind {
        SectionKind::Full => node_body(raw, node),
        SectionKind::Mime => node_header(raw, node),
        SectionKind::Text => node
            .nested
            .as_ref()
            .map(|m| node_body(raw, &m.body))
            .unwrap_or_default(),
        _ => node
            .nested
            .as_ref()
            .map(|m| headers(node_header(raw, &m.body)))
            .unwrap_or_default(),
    }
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
    ) -> anyhow::Result<()> {
        let account = self.account()?;
        let Some(selected) = self.selected.as_ref() else {
            return self.line_bad(&tag).await;
        };
        let (mailbox, read_only) = (selected.mailbox.id, selected.read_only);
        let indexes = selected.matching(&set, uid);

        if uid && !items.contains(&FetchItem::Uid) {
            items.insert(0, FetchItem::Uid);
        }
        let set_seen = !read_only && marks_seen(&items);
        if set_seen && !items.contains(&FetchItem::Flags) {
            items.push(FetchItem::Flags);
        }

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
            let line = self.render(index, &row, &items).await?;
            self.send(&line).await?;
        }
        self.sync().await?;
        self.ok(&tag, "FETCH").await
    }

    async fn line_bad(&mut self, tag: &str) -> anyhow::Result<()> {
        self.send(format!("{tag} BAD no mailbox selected\r\n").as_bytes())
            .await
    }

    async fn render(
        &mut self,
        index: usize,
        row: &MessageRow,
        items: &[FetchItem],
    ) -> anyhow::Result<Vec<u8>> {
        let account = self.account()?;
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

        let mut out = format!("* {} FETCH (", index + 1).into_bytes();
        for (i, item) in items.iter().enumerate() {
            if i > 0 {
                out.push(b' ');
            }
            let data = raw.as_deref().zip(meta.as_ref());
            render_item(&mut out, row, item, meta.as_ref(), data);
        }
        out.extend_from_slice(b")\r\n");
        Ok(out)
    }
}

fn render_item(
    out: &mut Vec<u8>,
    row: &MessageRow,
    item: &FetchItem,
    meta: Option<&MessageMeta>,
    data: Option<(&[u8], &MessageMeta)>,
) {
    let mut put = |text: String| out.extend_from_slice(text.as_bytes());
    match item {
        FetchItem::Flags => put(format!("FLAGS {}", encode::flag_list(&row_flags(row)))),
        FetchItem::Uid => put(format!("UID {}", row.uid)),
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
                encode::body_structure(out, &meta.body, *extended);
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
