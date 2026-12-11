//! Notes an assistant writes over MCP (docs/virtual-folders.md): the
//! checks on what it sends, the message the server makes of it, and the
//! calls the protocols make. The rules the notes folder keeps are the
//! store's (`rp_store::note`).

use crate::{Account, Mail, Mailbox, Result};
use pulldown_cmark::{CowStr, Event, LinkType, Options, Parser, Tag, TagEnd};
use rp_core::{AccountId, EmailId};
use rp_store::note::{NewNote, note_keyword};
use std::sync::Arc;
use unicode_normalization::UnicodeNormalization;

pub use rp_store::note::{
    MAX_NOTE_ABOUT, MAX_NOTE_SOURCES, NOTE_KINDS, NOTES_ROLE, NoteClient, NoteQuery, NoteRecord,
    NoteWritten,
};

/// The folder's name when it is made; taken by a folder of the user's,
/// `IA 2`, `IA 3`, ... The webmail shows a translated label instead.
pub const NOTES_FOLDER_NAME: &str = "IA";
/// The sender of every note. `.invalid` is nobody's domain (RFC 2606), so
/// a note cannot pass for mail from a person and a reply goes nowhere.
pub const NOTE_SENDER: &str = "assistant@rustpost.invalid";
/// The field that marks a message as a note, with its kind.
pub const NOTE_HEADER: &str = "X-RustPost-Note";

pub const MAX_TITLE_CHARS: usize = 200;
pub const MAX_BODY_CHARS: usize = 100_000;
pub const MAX_KEY_CHARS: usize = 100;
/// Characters of the client's name kept for the sender.
const MAX_CLIENT_NAME_CHARS: usize = 64;
/// Sources the footer lists by subject; the rest are counted.
const FOOTER_SOURCES: usize = 20;
/// Characters of a source's subject in the footer.
const FOOTER_SUBJECT_CHARS: usize = 120;

/// What the assistant asked for.
#[derive(Clone, Debug, Default)]
pub struct NoteInput {
    pub kind: String,
    pub title: String,
    /// Markdown.
    pub body: String,
    pub key: Option<String>,
    pub about: Vec<EmailId>,
    pub sources: Vec<EmailId>,
}

/// Who writes: the client and grant of the access token.
#[derive(Clone, Copy, Debug)]
pub struct NoteAuthor<'a> {
    pub grant_id: &'a str,
    pub client_id: &'a str,
    pub client_name: &'a str,
}

/// Why a note is not acceptable, in words the assistant can act on.
pub fn check_note(input: &NoteInput) -> std::result::Result<(), String> {
    if note_keyword(&input.kind).is_none() {
        let kinds: Vec<&str> = NOTE_KINDS.iter().map(|(kind, _)| *kind).collect();
        return Err(format!("`kind` must be one of {}", kinds.join(", ")));
    }
    let title = clean_line(&input.title);
    if title.is_empty() {
        return Err("`title` must not be empty".into());
    }
    if title.chars().count() > MAX_TITLE_CHARS {
        return Err(format!(
            "`title` is longer than {MAX_TITLE_CHARS} characters"
        ));
    }
    if input.body.trim().is_empty() {
        return Err("`body` must not be empty".into());
    }
    if input.body.chars().count() > MAX_BODY_CHARS {
        return Err(format!("`body` is longer than {MAX_BODY_CHARS} characters"));
    }
    if let Some(key) = &input.key
        && !valid_key(key)
    {
        return Err(format!(
            "`key` must be 1 to {MAX_KEY_CHARS} characters of A-Z, a-z, 0-9, '.', '_' and '-'"
        ));
    }
    if input.about.len() > MAX_NOTE_ABOUT {
        return Err(format!("`about` names more than {MAX_NOTE_ABOUT} emails"));
    }
    if input.sources.len() > MAX_NOTE_SOURCES {
        return Err(format!(
            "`sources` names more than {MAX_NOTE_SOURCES} emails"
        ));
    }
    Ok(())
}

fn valid_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= MAX_KEY_CHARS
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// One line of text: control characters (line breaks included) become
/// spaces, runs of spaces one, and the ends are trimmed.
fn clean_line(text: &str) -> String {
    let spaced: String = text
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect();
    spaced.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn clip(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}

/// What a sender's name may hold, in its compatibility form (NFKC, where
/// the fullwidth and circled look-alikes are the plain characters): letters
/// and digits of any script with their marks, spaces and a few ASCII marks.
/// Listed rather than the misleading ones: anything else could make the
/// name pass for an address, reorder what a reader sees or hide in it.
fn plain(c: char) -> bool {
    visible(c)
        || unicode_normalization::char::is_combining_mark(c)
        || " -_.,:;'&+!?/#()[]".contains(c)
}

/// A letter or digit a reader sees: a few count as letters, yet are blank.
fn visible(c: char) -> bool {
    let blank = matches!(
        c,
        '\u{115F}'
            | '\u{1160}'
            | '\u{17B4}'
            | '\u{17B5}'
            | '\u{3164}'
            | '\u{FFA0}'
            | '\u{13441}'
            | '\u{13442}'
    );
    c.is_alphanumeric() && !blank
}

/// The name a note is signed with: the client's, cleaned, or "Assistant".
/// The sender shows it as "<name> (assistant)" (see [`note_message`]), so
/// it reads as an assistant's and never as an address.
pub fn author_name(client_name: &str) -> String {
    let text: String = client_name
        .nfkc()
        .map(|c| if plain(c) { c } else { ' ' })
        .collect();
    let name = clip(&clean_line(&text), MAX_CLIENT_NAME_CHARS);
    if !name.chars().any(visible) {
        "Assistant".to_owned()
    } else {
        name
    }
}

/// The subject prefix of a kind: `[Brief]`, `[Summary]`, ...
fn kind_label(kind: &str) -> &'static str {
    match kind {
        "brief" => "Brief",
        "summary" => "Summary",
        "tasks" => "Tasks",
        _ => "Note",
    }
}

/// Markdown as HTML that carries nothing but text: raw HTML is shown as
/// text, an image as its description, a link whose target is not `http`,
/// `https` or `mailto` as its text, and task list markers as ☐ and ☑.
pub fn render_markdown(markdown: &str) -> String {
    let options =
        Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS;
    // Links do not nest, so one flag says whether the open one was kept.
    let mut link_kept = true;
    let events = Parser::new_ext(markdown, options).filter_map(|event| match event {
        Event::Html(raw) | Event::InlineHtml(raw) => Some(Event::Text(raw)),
        Event::Start(Tag::HtmlBlock) | Event::End(TagEnd::HtmlBlock) => None,
        Event::Start(Tag::Image { .. }) | Event::End(TagEnd::Image) => None,
        Event::Start(Tag::Link {
            link_type,
            dest_url,
            title,
            id,
        }) => {
            link_kept = link_type == LinkType::Email || safe_link(&dest_url);
            link_kept.then_some(Event::Start(Tag::Link {
                link_type,
                dest_url,
                title,
                id,
            }))
        }
        Event::End(TagEnd::Link) => link_kept.then_some(Event::End(TagEnd::Link)),
        Event::TaskListMarker(done) => Some(Event::Text(CowStr::Borrowed(if done {
            "☑ "
        } else {
            "☐ "
        }))),
        other => Some(other),
    });
    let mut html = String::new();
    pulldown_cmark::html::push_html(&mut html, events);
    html
}

fn safe_link(url: &str) -> bool {
    let lower = url.trim_start().to_ascii_lowercase();
    ["https://", "http://", "mailto:"]
        .iter()
        .any(|scheme| lower.starts_with(scheme))
}

fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// A message a note draws on, for the footer.
struct Source {
    subject: String,
    date: Option<String>,
}

/// The note as a message: the Markdown as text, the HTML made of it, and
/// a footer that says who wrote it and from what.
fn note_message(
    account: &Account,
    author: &str,
    input: &NoteInput,
    sources: &[Source],
    now: i64,
) -> Vec<u8> {
    let mut footer_text = format!("-- \nWritten by {author} through MCP.");
    let mut footer_html = format!(
        "<hr><p style=\"color:#666;font-size:smaller\">Written by {} through MCP.",
        escape_html(author)
    );
    if !input.sources.is_empty() {
        footer_text.push_str("\nBased on:");
        footer_html.push_str("<br>Based on:</p><ul style=\"color:#666;font-size:smaller\">");
        for source in sources.iter().take(FOOTER_SOURCES) {
            let line = match &source.date {
                Some(date) => format!("{} ({date})", source.subject),
                None => source.subject.clone(),
            };
            footer_text.push_str(&format!("\n- {line}"));
            footer_html.push_str(&format!("<li>{}</li>", escape_html(&line)));
        }
        let more = input
            .sources
            .len()
            .saturating_sub(sources.len().min(FOOTER_SOURCES));
        if more > 0 {
            footer_text.push_str(&format!("\n- and {more} more"));
            footer_html.push_str(&format!("<li>and {more} more</li>"));
        }
        footer_html.push_str("</ul>");
    } else {
        footer_html.push_str("</p>");
    }
    let text = format!("{}\n\n{footer_text}\n", input.body.trim_end());
    let html = format!("<div>{}</div>{footer_html}", render_markdown(&input.body));
    let id = uuid::Uuid::now_v7().simple().to_string();
    let message = rp_mime::Message {
        from: vec![rp_mime::Mailbox {
            name: Some(format!("{author} (assistant)")),
            email: NOTE_SENDER.to_owned(),
        }],
        sender: None,
        to: vec![rp_mime::Mailbox {
            name: Some(account.display_name.clone()).filter(|name| !name.is_empty()),
            email: account.login.clone(),
        }],
        cc: Vec::new(),
        bcc: Vec::new(),
        reply_to: Vec::new(),
        subject: Some(format!(
            "[{}] {}",
            kind_label(&input.kind),
            clean_line(&input.title)
        )),
        date: rp_mime::date_rfc5322(now),
        message_id: format!("{id}@rustpost.invalid"),
        in_reply_to: Vec::new(),
        references: Vec::new(),
        body: rp_mime::Body::standard(Some(text), Some(html), Vec::new(), Vec::new()),
        boundary_seed: uuid::Uuid::now_v7().simple().to_string(),
    };
    let mut raw = format!("{NOTE_HEADER}: {}\r\n", input.kind).into_bytes();
    raw.extend(rp_mime::build(&message));
    raw
}

impl Mail {
    /// Writes a note into the account's notes folder (docs/virtual-folders.md
    /// 4): the folder is made if there is none, the client's note with the
    /// same key is replaced, and nothing is written if the grant is gone
    /// or an id in `about` or `sources` is no email of the account.
    pub async fn write_note(
        &self,
        account: &Account,
        author: NoteAuthor<'_>,
        input: NoteInput,
        now: i64,
    ) -> Result<NoteWritten> {
        if let Err(why) = check_note(&input) {
            return Err(crate::MailError::Submission(why));
        }
        // Before the message is stored: one no email refers to would stay.
        let mut linked = [&input.about[..], &input.sources[..]].concat();
        linked.sort_unstable();
        linked.dedup();
        let notes = self.store.notes();
        let unknown = notes.unknown_emails(account.id, linked).await?;
        if !unknown.is_empty() {
            return Ok(NoteWritten::UnknownEmails(unknown));
        }
        let name = author_name(author.client_name);
        let mut sources = Vec::new();
        for id in input.sources.iter().take(FOOTER_SOURCES) {
            // A source that went meanwhile: the store refuses the note.
            let Ok(meta) = self.email_meta(account.id, *id).await else {
                continue;
            };
            sources.push(Source {
                subject: clip(
                    &clean_line(meta.envelope.subject.as_deref().unwrap_or("(no subject)")),
                    FOOTER_SUBJECT_CHARS,
                ),
                date: meta.envelope.date.as_deref().map(clean_line),
            });
        }
        let raw = note_message(account, &name, &input, &sources, now);
        let meta = rp_mime::encode_meta(&rp_mime::parse(&raw));
        let size = raw.len() as u64;
        let blob_hash = self.blobs.put(account.org_id, Arc::new(raw)).await?;
        let written = self
            .store
            .notes()
            .write_note(NewNote {
                org_id: account.org_id,
                account_id: account.id,
                grant_id: author.grant_id.to_owned(),
                client_id: author.client_id.to_owned(),
                client_name: name,
                kind: input.kind,
                key: input.key,
                about: input.about,
                sources: input.sources,
                folder_name: NOTES_FOLDER_NAME.to_owned(),
                blob_hash,
                size,
                internal_date: now,
                meta,
                created_at: now,
            })
            .await?;
        if matches!(written, NoteWritten::Written { .. }) {
            self.changed(account.id);
        }
        Ok(written)
    }

    pub async fn notes(
        &self,
        account: AccountId,
        query: NoteQuery,
    ) -> Result<(Vec<NoteRecord>, u64)> {
        Ok(self.store.notes().list_notes(account, query).await?)
    }

    pub async fn notes_folder(&self, account: AccountId) -> Result<Option<Mailbox>> {
        Ok(self.store.notes().notes_folder(account).await?)
    }

    /// The clients with notes in the notes folder, and how many.
    pub async fn note_authors(&self, account: AccountId) -> Result<Vec<NoteClient>> {
        Ok(self.store.notes().note_authors(account).await?)
    }

    /// Takes a client's notes out of the notes folder, whether or not it
    /// still has a grant (rule 6 of docs/virtual-folders.md). Returns how
    /// many.
    pub async fn remove_client_notes(&self, account: &Account, client: &str) -> Result<usize> {
        let taken = self
            .store
            .notes()
            .remove_client_notes(account.id, client)
            .await?;
        if !taken.is_empty() {
            tracing::info!(?client, notes = taken.len(), "notes removed by their user");
            self.changed(account.id);
        }
        Ok(taken.len())
    }

    /// Ends one of the account's grants as [`Mail::oauth_delete_grant`]
    /// does, and takes the notes of `client`, the grant's, out of the notes
    /// folder, also when the grant was already gone (rules 5 and 6 of
    /// docs/virtual-folders.md). Returns how many.
    pub async fn oauth_delete_grant_with_notes(
        &self,
        account: &Account,
        grant: &str,
        client: &str,
    ) -> Result<usize> {
        let removed = self
            .store
            .notes()
            .delete_grant_with_notes(account.id, grant, client)
            .await?;
        if removed.grant.is_some() || !removed.notes.is_empty() {
            tracing::info!(
                // As the request gave them: quoted, so no line can be forged.
                ?grant,
                ?client,
                live = removed.grant.is_some(),
                notes = removed.notes.len(),
                "grant revoked by its user, with its notes"
            );
        }
        if !removed.notes.is_empty() {
            self.changed(account.id);
        }
        Ok(removed.notes.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markdown_keeps_text_and_drops_what_could_load_or_run() {
        let html = render_markdown(
            "# Day\n\n- [ ] call Ana\n- [x] send *report*\n\n\
             <script>alert(1)</script>\n\n![tracker](https://t.example/p.gif)\n\n\
             [site](https://example.org) [bad](javascript:alert(1)) [rel](/x) <ana@example.org>",
        );
        assert!(html.contains("<h1>Day</h1>"));
        assert!(html.contains("☐ call Ana"));
        assert!(html.contains("☑ send <em>report</em>"));
        assert!(html.contains("&lt;script&gt;"), "{html}");
        assert!(!html.contains("<script"));
        assert!(!html.contains("<img"));
        assert!(html.contains("tracker"));
        assert!(html.contains("<a href=\"https://example.org\">site</a>"));
        assert!(!html.contains("javascript:"));
        assert!(!html.contains("href=\"/x\""));
        assert!(html.contains("mailto:ana@example.org"));
        assert!(!html.contains("<input"));
    }

    #[test]
    fn notes_are_checked() {
        let good = NoteInput {
            kind: "brief".into(),
            title: "Meeting".into(),
            body: "text".into(),
            key: Some("daily-2026-12-10".into()),
            ..NoteInput::default()
        };
        assert!(check_note(&good).is_ok());
        let bad = [
            NoteInput {
                kind: "diary".into(),
                ..good.clone()
            },
            NoteInput {
                title: " \r\n".into(),
                ..good.clone()
            },
            NoteInput {
                title: "x".repeat(MAX_TITLE_CHARS + 1),
                ..good.clone()
            },
            NoteInput {
                body: "  ".into(),
                ..good.clone()
            },
            NoteInput {
                key: Some("a b".into()),
                ..good.clone()
            },
            NoteInput {
                key: Some(String::new()),
                ..good.clone()
            },
            NoteInput {
                about: vec![1; MAX_NOTE_ABOUT + 1],
                ..good.clone()
            },
        ];
        for input in bad {
            assert!(check_note(&input).is_err(), "{input:?}");
        }
    }

    #[test]
    fn the_message_says_who_wrote_it_and_cannot_pass_for_a_person() {
        let account = Account {
            id: AccountId::generate(),
            org_id: rp_core::OrgId::generate(),
            login: "ana@example.org".into(),
            display_name: "Ana".into(),
        };
        let input = NoteInput {
            kind: "summary".into(),
            title: "Wednesday\r\nBcc: eve@example.org".into(),
            body: "**Busy** day".into(),
            sources: vec![1, 2],
            ..NoteInput::default()
        };
        let author = author_name("Claude\r\nX-Evil: 1");
        // A name made to look like a person's address, or reordered.
        assert_eq!(
            author_name("Boss\" <boss@corp.example>"),
            "Boss boss corp.example"
        );
        assert_eq!(author_name("\u{202E}evil\u{200B}"), "evil");
        assert_eq!(
            author_name("boss\u{FF20}corp\u{FE6B}x \u{FF1C}a\u{FF1E}"),
            "boss corp x a"
        );
        for hidden in [
            '\u{AD}',
            '\u{600}',
            '\u{61C}',
            '\u{180E}',
            '\u{200E}',
            '\u{202A}',
            '\u{2060}',
            '\u{2068}',
            '\u{FEFF}',
            '\u{FFFA}',
            '\u{E0041}',
            '\u{2800}',
            '\u{3164}',
            '\u{115F}',
            '\u{FFA0}',
            '\u{0}',
            '\u{13441}',
            '\u{301}',
        ] {
            assert_eq!(author_name(&hidden.to_string()), "Assistant", "{hidden:?}");
        }
        assert_eq!(author_name(" \r\n"), "Assistant");
        for name in ["Asistente Ñandú 助手 2", "ผู้ช่วย", "हिन्दी"] {
            assert_eq!(author_name(name), name);
        }
        assert_eq!(author_name("Jose\u{301}"), "José");
        assert_eq!(author_name("boss\u{24D0}corp"), "bossacorp");
        assert_eq!(
            author_name(&"x".repeat(MAX_CLIENT_NAME_CHARS + 1))
                .chars()
                .count(),
            MAX_CLIENT_NAME_CHARS + 1,
            "clipped, with an ellipsis"
        );
        assert!(author_name(&"x".repeat(500)).ends_with('…'));
        let sources = [Source {
            subject: "Budget".into(),
            date: Some("Wed, 10 Dec 2026 09:00:00 +0000".into()),
        }];
        let raw = note_message(&account, &author, &input, &sources, 1_796_000_000);
        let text = String::from_utf8(raw.clone()).unwrap();
        assert!(text.starts_with("X-RustPost-Note: summary\r\n"));
        let meta = rp_mime::parse(&raw);
        assert_eq!(
            meta.envelope.subject.as_deref(),
            Some("[Summary] Wednesday Bcc: eve@example.org")
        );
        assert_eq!(meta.envelope.from[0].address.as_deref(), Some(NOTE_SENDER));
        assert_eq!(
            meta.envelope.from[0].name.as_deref(),
            Some("Claude X-Evil: 1 (assistant)")
        );
        assert!(meta.envelope.bcc.is_empty());
        assert!(!text.contains("\r\nX-Evil"));
        assert!(text.contains("Written by Claude X-Evil: 1 through MCP."));
        assert!(text.contains("- Budget (Wed, 10 Dec 2026 09:00:00 +0000)"));
        assert!(text.contains("- and 1 more"));
    }

    /// A note refused for an email it names stores no message: nothing
    /// would ever refer to it, and no quota counts it.
    #[tokio::test]
    async fn a_refused_note_stores_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(rp_store_postgres::testing::store().await);
        let blobs = rp_blob::FsBlobStore::new(dir.path().join("blobs"));
        let mail = Mail::new(store.clone(), Arc::new(blobs));
        let org = mail.create_org("o").await.unwrap();
        mail.add_domain(org, "example.org").await.unwrap();
        let ana = mail
            .create_user(
                org,
                "ana@example.org",
                "Ana",
                rp_core::AccountId::generate().to_string(),
            )
            .await
            .unwrap();
        store.insert_grant(ana.id, "c", "Claude", "g").await;
        let write = async |about: Vec<i64>, sources: Vec<i64>| {
            let author = NoteAuthor {
                grant_id: "g",
                client_id: "c",
                client_name: "Claude",
            };
            let input = NoteInput {
                kind: "note".into(),
                title: "t".into(),
                body: "b".into(),
                about,
                sources,
                ..NoteInput::default()
            };
            mail.write_note(&ana, author, input, 1).await.unwrap()
        };
        fn files(path: &std::path::Path) -> usize {
            std::fs::read_dir(path).map_or(0, |entries| {
                entries
                    .map(|entry| {
                        let path = entry.unwrap().path();
                        if path.is_dir() { files(&path) } else { 1 }
                    })
                    .sum()
            })
        }
        for (about, sources) in [(vec![7], vec![]), (vec![], vec![9, 7])] {
            let refused = write(about, sources).await;
            assert!(
                matches!(&refused, NoteWritten::UnknownEmails(ids) if ids.contains(&7)),
                "{refused:?}"
            );
        }
        assert_eq!(files(dir.path()), 0);
        let written = write(vec![], vec![]).await;
        assert!(matches!(written, NoteWritten::Written { .. }));
        assert_eq!(files(dir.path()), 1);
    }
}
