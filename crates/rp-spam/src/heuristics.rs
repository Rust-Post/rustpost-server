//! The heuristics analyzer (docs/spam-engine.md 5, "heuristics"): how the
//! message is built, what its text says, who it claims to come from, and
//! what it carries.
//!
//! Rules it keeps:
//!
//! 1. It only reads the shared [`MessageView`]; it never waits on anything.
//! 2. Every scan is linear in the text and bounded by [`TEXT_LIMIT`].
//! 3. Thresholds are conservative: a newsletter (with its hidden
//!    preheader), a mailing list post, a patch with its diff, a GitHub
//!    notification or a genuine password reset fires nothing of weight.
//!    Quoted lines and the diff of a patch are not prose and are not read
//!    for language rules.
//! 4. A phrase is a weak signal. Credential, urgency and threat rules need
//!    two different phrases, or one phrase and a link that does not go to
//!    the authenticated sender's own domain.
//! 5. Evidence is rule material only: phrase list entries, counts, domain
//!    names, attachment names cut to 100 characters. Never body text.

use crate::catalog;
use crate::engine::{BoxFuture, Failure, Hit, Input, Kind, Output, SpamAnalyzer};
use crate::lexicon::{self, List};
use crate::message::{Attachment, MessageView, Sniffed};
use crate::unicode::UnicodeFacts;
use crate::url::{LinkSource, cut, normalize_domain, registrable_domain};
use std::collections::HashSet;
use std::sync::Arc;

/// The most text, in bytes, any one scan reads.
pub const TEXT_LIMIT: usize = 256 * 1024;

pub struct Heuristics;

/// The heuristics analyzer, for the engine.
pub fn heuristics() -> Arc<dyn SpamAnalyzer> {
    Arc::new(Heuristics)
}

impl SpamAnalyzer for Heuristics {
    fn name(&self) -> &'static str {
        catalog::HEURISTICS
    }

    fn kind(&self) -> Kind {
        Kind::Cpu
    }

    fn analyze<'a>(&'a self, input: &'a Input) -> BoxFuture<'a, Result<Output, Failure>> {
        Box::pin(std::future::ready(Ok(analyze(input))))
    }
}

/// Runs every heuristic over one message.
pub fn analyze(input: &Input) -> Output {
    let mut hits = Vec::new();
    structure(&input.view, &mut hits);
    content(input, &mut hits);
    headers(input, &mut hits);
    attachments(&input.view, &mut hits);
    Output {
        hits,
        ..Output::default()
    }
}

fn letters(text: &str) -> usize {
    cut(text, TEXT_LIMIT)
        .chars()
        .filter(|c| c.is_alphabetic())
        .count()
}

fn words(text: &str) -> usize {
    cut(text, TEXT_LIMIT)
        .split_whitespace()
        .filter(|w| w.chars().any(char::is_alphanumeric))
        .count()
}

/// Letters of the words of `text` that do not appear among `known`.
fn novel_letters(text: &str, known: &HashSet<String>) -> usize {
    cut(text, TEXT_LIMIT)
        .split(|c: char| !c.is_alphanumeric())
        .filter(|w| !w.is_empty() && !known.contains(&w.to_lowercase()))
        .map(|w| w.chars().filter(|c| c.is_alphabetic()).count())
        .sum()
}

/// How strong a signal of `amount` is, between `half` (0.5) and `full`
/// (1.0).
fn grade(amount: usize, full: usize) -> f64 {
    (amount as f64 / full as f64).clamp(0.5, 1.0)
}

fn structure(view: &MessageView, hits: &mut Vec<Hit>) {
    if view.truncated {
        hits.push(Hit::new(
            catalog::TRUNCATED,
            "only the start of the message was analyzed",
        ));
    }
    let s = &view.structure;
    let problems: Vec<String> = s
        .problems
        .iter()
        .filter(|p| **p != "charset")
        .map(|p| (*p).to_owned())
        .collect();
    if !problems.is_empty() {
        hits.push(Hit::new("MIME_MALFORMED", "the MIME structure is broken").evidence(problems));
    }
    if s.over_limit {
        hits.push(
            Hit::new(
                "MIME_TOO_DEEP",
                "the MIME structure is deeper or larger than the limit",
            )
            .evidence([format!("parts {}, depth {}", s.parts, s.depth)]),
        );
    }
    if s.empty_alternative {
        hits.push(Hit::new(
            "MIME_MISSING_TEXT",
            "the text alternative of the HTML is empty",
        ));
    }
    let Some(html) = &view.html else {
        return;
    };
    if view.text.trim().is_empty() && !s.empty_alternative {
        hits.push(Hit::new("HTML_ONLY", "HTML without a text alternative"));
    }
    let visible_letters = letters(&html.visible_text);
    let text_letters = letters(&view.text).max(visible_letters);
    let text_words = words(&view.text).max(words(&html.visible_text));
    let shown_images = html.images.saturating_sub(html.pixel_images);
    if shown_images >= 1 && text_words < 25 {
        hits.push(
            Hit::new("IMAGE_ONLY", "images with almost no text")
                .evidence([format!("{shown_images} images, {text_words} words")]),
        );
    } else if shown_images >= 1
        && text_letters < 200
        && (html.image_area >= 250_000 || shown_images >= 3)
    {
        hits.push(
            Hit::new("HTML_IMAGE_RATIO", "mostly images, little text")
                .evidence([format!("{shown_images} images, {text_letters} letters")]),
        );
    }
    // Hidden text: a preheader or a mobile-only copy of the content is
    // ordinary; a salad of words a reader never sees is not.
    // Words in a tiny font or in the background's color are "visible" to
    // the reader only on paper: they do not make hidden words ordinary.
    let word_set = |text: &str| -> HashSet<String> {
        cut(text, TEXT_LIMIT)
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| !w.is_empty())
            .map(str::to_lowercase)
            .collect()
    };
    let unseen: HashSet<String> = word_set(&html.tiny_text)
        .union(&word_set(&html.same_color_text))
        .cloned()
        .collect();
    let known: HashSet<String> = word_set(&html.visible_text)
        .difference(&unseen)
        .cloned()
        .collect();
    let hidden = novel_letters(&html.hidden_text, &known);
    if hidden >= 200 {
        hits.push(
            Hit::new("HTML_HIDDEN_TEXT", "text that is not displayed")
                .factor(grade(hidden, 600))
                .evidence([format!("{hidden} hidden letters")]),
        );
    }
    let tiny = letters(&html.tiny_text);
    if tiny >= 60 {
        hits.push(
            Hit::new("HTML_TINY_FONT", "text in a zero or tiny font")
                .factor(grade(tiny, 300))
                .evidence([format!("{tiny} letters")]),
        );
    }
    let same = letters(&html.same_color_text);
    if same >= 100 {
        hits.push(
            Hit::new("HTML_COLOR_MATCH", "text in its background's color")
                .factor(grade(same, 400))
                .evidence([format!("{same} letters")]),
        );
    }
    let visible_words = words(&html.visible_text);
    if (html.encoded_letters >= 20 && html.encoded_letters * 20 >= visible_letters)
        || (html.split_words >= 8 && html.split_words * 10 >= visible_words)
    {
        hits.push(
            Hit::new(
                "HTML_OBFUSCATED",
                "words split by markup or written as character references",
            )
            .evidence([format!(
                "{} encoded letters, {} split words",
                html.encoded_letters, html.split_words
            )]),
        );
    }
    if html.forms >= 1 && html.input_fields + html.password_fields >= 1 {
        hits.push(
            Hit::new("HTML_FORM", "a form with input fields").evidence([format!(
                "{} forms, {} fields",
                html.forms,
                html.input_fields + html.password_fields
            )]),
        );
    }
    if html.password_fields >= 1 {
        hits.push(Hit::new("HTML_PASSWORD_FIELD", "a password field"));
    }
}

/// Whether a line starts a diff: the body of a patch from here on is code.
fn diff_start(line: &str) -> bool {
    line.starts_with("diff --git ")
        || line.starts_with("--- a/")
        || line.starts_with("Index: ")
        || line.starts_with("diff -")
}

/// The prose of a plain text body: quoted lines dropped, and a patch cut
/// before its diffstat and diff.
pub fn prose(text: &str) -> String {
    let text = cut(text, TEXT_LIMIT);
    let mut out = String::with_capacity(text.len().min(64 * 1024));
    let mut kept_before_separator: Option<usize> = None;
    for line in text.lines() {
        let trimmed = line.trim_end();
        if diff_start(trimmed) {
            if let Some(at) = kept_before_separator {
                out.truncate(at);
            }
            break;
        }
        if trimmed == "---" {
            // `git format-patch`: the message ends here, the diffstat and
            // the diff follow. Remember where, in case a diff does follow.
            kept_before_separator.get_or_insert(out.len());
        }
        if trimmed.starts_with('>') {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

struct Language {
    /// Subject and prose, folded.
    folded: lexicon::Folded,
    /// Links a reader may follow that leave the authenticated domain.
    foreign_links: usize,
}

fn content(input: &Input, hits: &mut Vec<Hit>) {
    let view = &input.view;
    let mut body = prose(&view.text);
    if let Some(html) = &view.html {
        body.push('\n');
        body.push_str(cut(&html.visible_text, TEXT_LIMIT));
    }

    // Unicode tricks: subject, display names, attachment names, prose.
    let mut unicode = UnicodeFacts::default();
    unicode.scan(&view.subject);
    for mailbox in view.from.iter().chain(&view.reply_to).chain(&view.sender) {
        if let Some(name) = &mailbox.name {
            unicode.scan(name);
        }
    }
    for attachment in &view.attachments {
        unicode.scan(&attachment.name);
    }
    unicode.scan(&body);
    if unicode.zero_width_words > 0 {
        hits.push(
            Hit::new("UNICODE_ZERO_WIDTH", "invisible characters inside words")
                .factor(if unicode.zero_width_words >= 2 {
                    1.0
                } else {
                    0.7
                })
                .evidence([format!("{} words", unicode.zero_width_words)]),
        );
    }
    if unicode.mixed_words > 0 {
        hits.push(
            Hit::new(
                "UNICODE_MIXED_SCRIPT",
                "Latin words with look-alike Cyrillic or Greek letters",
            )
            .evidence([format!("{} words", unicode.mixed_words)]),
        );
    }
    if unicode.bidi > 0 {
        hits.push(
            Hit::new(
                "UNICODE_BIDI",
                "bidirectional overrides in left-to-right text",
            )
            .evidence([format!("{} characters", unicode.bidi)]),
        );
    }

    // Shouting.
    let subject = subject_core(&view.subject);
    let (upper, lower) = case_counts(&subject);
    if upper + lower >= 12 && upper * 10 >= (upper + lower) * 8 {
        hits.push(Hit::new("SUBJECT_CAPS", "the subject is in capitals"));
    }
    let (runs, long_runs, bangs) = punctuation(&view.subject);
    if long_runs >= 1 || bangs >= 3 || runs >= 2 {
        hits.push(Hit::new(
            "SUBJECT_PUNCT",
            "the subject has runs of exclamation or question marks",
        ));
    }
    let (upper, lower) = case_counts(&body);
    if upper + lower >= 150 && upper * 10 >= (upper + lower) * 6 {
        hits.push(Hit::new("BODY_CAPS", "the text is in capitals"));
    }
    let (runs, long_runs, _) = punctuation(&body);
    if runs >= 5 || long_runs >= 3 {
        hits.push(
            Hit::new(
                "BODY_PUNCT",
                "the text has many runs of exclamation or question marks",
            )
            .evidence([format!("{runs} runs")]),
        );
    }

    // Language.
    let mut text = view.subject.clone();
    text.push('\n');
    text.push_str(&body);
    let own = input
        .authenticated_domain
        .as_deref()
        .map(|d| registrable_domain(d).unwrap_or_else(|| d.to_ascii_lowercase()));
    let foreign_links = view
        .links
        .iter()
        .filter(|l| l.is_http() && l.source != LinkSource::Image)
        .filter(|l| own.is_none() || l.registrable != own)
        .count();
    let language = Language {
        folded: lexicon::fold(&text, TEXT_LIMIT),
        foreign_links,
    };
    let disguised = lexicon::disguised(&language.folded);
    if !disguised.is_empty() {
        hits.push(
            Hit::new(
                "OBFUSCATED_WORDS",
                "spam words spelled with symbols, digits or spaces",
            )
            .evidence(disguised.iter().map(|w| (*w).to_owned())),
        );
    }
    let financial = lexicon::find(List::Financial, &language.folded.normalized);
    if !financial.is_empty() {
        hits.push(
            Hit::new(
                "FINANCIAL_OFFER",
                "offers money, prizes, loans or investments",
            )
            .factor(if financial.len() >= 2 { 1.0 } else { 0.5 })
            .evidence(financial.iter().map(|p| (*p).to_owned())),
        );
    }
    for (list, rule, explanation) in [
        (
            List::Credential,
            "CREDENTIAL_REQUEST",
            "asks to confirm a password, account or payment details",
        ),
        (List::Urgency, "URGENCY", "presses for immediate action"),
        (
            List::Threat,
            "ACCOUNT_THREAT",
            "threatens to suspend or close an account",
        ),
    ] {
        let found = lexicon::find(list, &language.folded.normalized);
        if found.len() >= 2 || (found.len() == 1 && language.foreign_links >= 1) {
            hits.push(Hit::new(rule, explanation).evidence(found.iter().map(|p| (*p).to_owned())));
        }
    }
}

/// The subject without list tags and reply prefixes: `[PATCH v2 3/7]`,
/// `Re:`, `Fwd:`.
fn subject_core(subject: &str) -> String {
    let mut out = String::new();
    let mut depth = 0usize;
    for c in cut(subject, 4096).chars() {
        match c {
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    out
}

fn case_counts(text: &str) -> (usize, usize) {
    let mut upper = 0;
    let mut lower = 0;
    for c in cut(text, TEXT_LIMIT).chars() {
        if c.is_uppercase() {
            upper += 1;
        } else if c.is_lowercase() {
            lower += 1;
        }
    }
    (upper, lower)
}

/// Runs of two or more `!`/`?` (and `¡`/`¿`), runs of three or more, and
/// the number of `!`.
fn punctuation(text: &str) -> (usize, usize, usize) {
    let (mut runs, mut long_runs, mut bangs, mut run) = (0, 0, 0, 0);
    let close = |run: usize, runs: &mut usize, long_runs: &mut usize| {
        if run >= 2 {
            *runs += 1;
        }
        if run >= 3 {
            *long_runs += 1;
        }
    };
    for c in cut(text, TEXT_LIMIT).chars() {
        if matches!(c, '!' | '?' | '¡' | '¿') {
            run += 1;
            if c == '!' {
                bangs += 1;
            }
        } else {
            close(run, &mut runs, &mut long_runs);
            run = 0;
        }
    }
    close(run, &mut runs, &mut long_runs);
    (runs, long_runs, bangs)
}

/// A name folded for comparison: its TR39 skeleton (so `PayPaI` with a
/// capital i and `Pаypal` with a Cyrillic a read `paypal`), lower case,
/// everything but letters and digits a single space.
fn fold_name(text: &str) -> String {
    let skeleton: String = unicode_security::skeleton(cut(text, 512)).collect();
    let mut out = String::from(" ");
    for c in skeleton.chars().flat_map(char::to_lowercase) {
        if c.is_alphanumeric() {
            out.push(c);
        } else if !out.ends_with(' ') {
            out.push(' ');
        }
    }
    if !out.ends_with(' ') {
        out.push(' ');
    }
    out
}

/// Whether the display name names the brand, as whole words. Names of
/// three letters or less (`UPS`, `DHL`) count only in capitals.
fn names_brand(display: &str, folded_display: &str, brand: &str) -> bool {
    let brand = brand.trim();
    if brand.chars().count() <= 3 {
        return display
            .split(|c: char| !c.is_alphanumeric())
            .any(|w| w == brand);
    }
    let folded = fold_name(brand);
    folded.trim().len() >= 3 && folded_display.contains(&folded)
}

/// The domain of an address written in a display name (`"service@paypal.com"
/// <x@evil.example>`).
fn address_in_name(name: &str) -> Option<String> {
    let at = name.find('@')?;
    let domain: String = name[at + 1..]
        .chars()
        .take_while(|c| c.is_alphanumeric() || matches!(c, '.' | '-'))
        .collect();
    normalize_domain(domain.trim_end_matches('.'))
}

fn headers(input: &Input, hits: &mut Vec<Hit>) {
    let view = &input.view;
    let Some(author) = view.author() else {
        return;
    };
    let Some(author_domain) = author.domain() else {
        return;
    };
    let author_domain = author_domain.to_ascii_lowercase();
    let own = registrable_domain(&author_domain).unwrap_or_else(|| author_domain.clone());
    let phishing = &input.settings.phishing;
    let free_mail = |domain: &str| {
        phishing
            .free_mail_domains
            .iter()
            .any(|d| d.eq_ignore_ascii_case(domain))
    };

    let mut elsewhere = Vec::new();
    for reply in &view.reply_to {
        let (Some(domain), Some(address)) = (reply.domain(), reply.address.as_deref()) else {
            continue;
        };
        let domain = domain.to_ascii_lowercase();
        let theirs = registrable_domain(&domain).unwrap_or_else(|| domain.clone());
        if author.address.as_deref() != Some(address) && theirs != own && free_mail(&theirs) {
            elsewhere.push(theirs);
        }
    }
    if !elsewhere.is_empty() {
        hits.push(
            Hit::new(
                "REPLYTO_MISMATCH",
                "replies go to a free mail provider, not the author's domain",
            )
            .evidence(elsewhere),
        );
    }

    let Some(name) = author.name.as_deref() else {
        return;
    };
    // Lists that rewrite From write "Ana via the-list"; they are not
    // impersonating anyone.
    let relayed = view.is_bulk() || name.to_ascii_lowercase().contains(" via ");
    if !relayed
        && let Some(claimed) = address_in_name(name)
        && registrable_domain(&claimed).unwrap_or_else(|| claimed.clone()) != own
    {
        hits.push(
            Hit::new(
                "DISPLAY_NAME_SPOOF",
                "the display name is another domain's address",
            )
            .evidence([claimed, own.clone()]),
        );
    }
    let folded = fold_name(name);
    for brand in &phishing.brands {
        if names_brand(name, &folded, &brand.name)
            && !brand.domains.iter().any(|d| d.eq_ignore_ascii_case(&own))
        {
            hits.push(
                Hit::new(
                    "DISPLAY_NAME_BRAND",
                    "the display name names a brand the sender is not",
                )
                .evidence([cut(&brand.name, 64).to_owned(), own.clone()]),
            );
            break;
        }
    }
}

/// Extensions of programs and scripts a click runs.
const EXECUTABLE: &[&str] = &[
    "exe",
    "scr",
    "com",
    "pif",
    "bat",
    "cmd",
    "vbs",
    "vbe",
    "js",
    "jse",
    "wsf",
    "wsh",
    "hta",
    "msi",
    "msp",
    "msc",
    "ps1",
    "psm1",
    "jar",
    "lnk",
    "cpl",
    "reg",
    "scf",
    "gadget",
    "application",
    "appref-ms",
    "iso",
    "img",
    "vhd",
    "vhdx",
    "url",
    "chm",
    "dll",
    "apk",
];

/// Extensions of documents a double extension pretends to be.
const DOCUMENT: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "rtf", "txt", "csv", "jpg",
    "jpeg", "png", "gif", "bmp", "tif", "tiff", "zip", "rar", "mp3", "mp4", "wav", "htm", "html",
    "eml", "xml", "json",
];

const MACRO: &[&str] = &[
    "docm", "dotm", "xlsm", "xltm", "xlam", "pptm", "potm", "ppam", "sldm",
];

const HTML: &[&str] = &["htm", "html", "shtml", "xhtml", "mht", "mhtml", "xht"];

/// The last two extensions of a file name, lower case.
fn extensions(name: &str) -> (String, String) {
    let name = name.trim().trim_end_matches(['.', ' ']).to_lowercase();
    let mut parts = name.rsplit('.');
    let last = parts.next().unwrap_or("").to_owned();
    let before = parts
        .next()
        .map(|p| p.trim().rsplit(' ').next().unwrap_or("").to_owned())
        .unwrap_or_default();
    if name.contains('.') {
        (last, before)
    } else {
        (String::new(), String::new())
    }
}

fn executable_name(name: &str) -> bool {
    let (ext, _) = extensions(name);
    EXECUTABLE.contains(&ext.as_str())
}

/// `invoice.pdf.exe`, `invoice.pdf          .exe`, or a right-to-left
/// override that turns `invoice\u{202E}fdp.exe` into "invoiceexe.pdf".
fn double_extension(name: &str) -> bool {
    let (ext, before) = extensions(name);
    let executable = EXECUTABLE.contains(&ext.as_str());
    name.contains('\u{202E}')
        || (executable && DOCUMENT.contains(&before.as_str()))
        || (executable && name.contains("     "))
}

/// Whether what the file is agrees with what its name says.
fn type_matches(ext: &str, sniffed: Sniffed) -> bool {
    use Sniffed as S;
    let expected: &[Sniffed] = match ext {
        "pdf" => &[S::Pdf],
        "jpg" | "jpeg" | "png" | "gif" => &[S::Jpeg, S::Png, S::Gif],
        "docx" | "xlsx" | "pptx" | "odt" | "ods" | "odp" | "zip" | "jar" | "apk" => &[S::Zip],
        "doc" | "xls" | "ppt" | "msg" => &[S::Ole, S::Text, S::Html],
        "txt" | "csv" => &[S::Text],
        _ => return true,
    };
    // Unknown first bytes say nothing. Text says nothing about a binary
    // format, but a program, an archive or a page does.
    sniffed == S::Unknown
        || expected.contains(&sniffed)
        || (sniffed == S::Text && !matches!(ext, "txt" | "csv"))
}

fn label(attachment: &Attachment) -> String {
    let name: String = attachment
        .name
        .chars()
        .map(|c| {
            if c.is_control()
                || crate::lexicon::is_invisible(c)
                || matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
            {
                '?'
            } else {
                c
            }
        })
        .collect();
    if name.is_empty() {
        format!("({})", attachment.content_type)
    } else {
        cut(&name, 100).to_owned()
    }
}

fn attachments(view: &MessageView, hits: &mut Vec<Hit>) {
    let mut executable = Vec::new();
    let mut double = Vec::new();
    let mut archive = Vec::new();
    let mut mismatch = Vec::new();
    let mut html = Vec::new();
    let mut macros = Vec::new();
    for attachment in &view.attachments {
        let (ext, _) = extensions(&attachment.name);
        if attachment.sniffed.is_executable() || EXECUTABLE.contains(&ext.as_str()) {
            executable.push(label(attachment));
        }
        if double_extension(&attachment.name) {
            double.push(label(attachment));
        }
        if attachment
            .entries
            .iter()
            .any(|entry| executable_name(entry) || double_extension(entry))
        {
            archive.push(label(attachment));
        }
        let declared_pdf = attachment.content_type == "application/pdf";
        if !type_matches(&ext, attachment.sniffed)
            || (declared_pdf && !matches!(attachment.sniffed, Sniffed::Pdf | Sniffed::Unknown))
        {
            mismatch.push(format!(
                "{} ({})",
                label(attachment),
                attachment.sniffed.as_str()
            ));
        }
        if !attachment.inline
            && (HTML.contains(&ext.as_str()) || attachment.sniffed == Sniffed::Html)
        {
            html.push(label(attachment));
        }
        if attachment.macros || MACRO.contains(&ext.as_str()) {
            macros.push(label(attachment));
        }
    }
    for (rule, explanation, names) in [
        (
            "ATTACH_EXECUTABLE",
            "a program or script is attached",
            executable,
        ),
        (
            "ATTACH_DOUBLE_EXT",
            "an attachment hides its real extension",
            double,
        ),
        (
            "ATTACH_ARCHIVE_EXEC",
            "an archive holds a program or script",
            archive,
        ),
        (
            "ATTACH_TYPE_MISMATCH",
            "an attachment is not what its name says",
            mismatch,
        ),
        ("ATTACH_HTML", "an HTML page is attached", html),
        (
            "ATTACH_MACRO",
            "an office document with macros is attached",
            macros,
        ),
    ] {
        if !names.is_empty() {
            hits.push(Hit::new(rule, explanation).evidence(names));
        }
    }
}

#[cfg(test)]
mod tests;
