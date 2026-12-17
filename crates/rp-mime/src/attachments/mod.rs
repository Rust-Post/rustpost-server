//! Blocked attachment types (docs/attachments.md): which files a message
//! carries, by name and inside archives, and whether a domain's policy
//! refuses it. No I/O: the callers read the policies and say what to do.
//!
//! The rules this module keeps, numbered as in docs/attachments.md 1:
//!
//! 1. A file's extension is what follows the last dot of its name, lower
//!    case, after removing trailing dots and white space; a name with a
//!    NUL is read whole and cut at the NUL. A message is refused when an
//!    extension of one of its files is on the list.
//! 2. Every reading readers may make is checked: every `filename` and
//!    `name` of a part (not a `message/rfc822` part's own), at any depth;
//!    every name of every ZIP entry, found through every end-of-directory
//!    record and by walking the local headers. A ZIP inside a ZIP is
//!    opened, one level, and so is a RAR or 7z inside a ZIP for rule 3.
//! 3. With `block_encrypted`, an archive protected by a password refuses
//!    the message: a ZIP with an encrypted entry, a RAR 4 or 5 with
//!    encrypted headers or files, a 7z whose coders include AES.
//! 4. The scan fails closed: whatever it cannot finish (a parser limit, a
//!    limit of section 4, an encoding it cannot undo, an archive it cannot
//!    read, a ZIP nested deeper than rule 2 opens) refuses the message as
//!    "could not be checked", unless a definite reason was found.
//!
//! The outcome is decided in one place, [`Scanner::outcome`]: a definite
//! refusal, else the first thing that could not be checked, else clean.
//! Work is counted in [`Budget`] (section 4), on input as well as output.

mod lzma;
mod rar;
mod sevenz;
mod zip;

#[cfg(test)]
mod tests;

use crate::BodyNode;
use std::collections::BTreeSet;

/// The built-in list, sorted (docs/attachments.md 2).
pub const DEFAULT_BLOCKED: &[&str] = &[
    "ade",
    "adp",
    "apk",
    "application",
    "appref-ms",
    "appx",
    "appxbundle",
    "bat",
    "cab",
    "chm",
    "cmd",
    "com",
    "cpl",
    "diagcab",
    "diagcfg",
    "diagpack",
    "dll",
    "dmg",
    "ex_",
    "exe",
    "gadget",
    "hta",
    "img",
    "inf",
    "ins",
    "iso",
    "isp",
    "jar",
    "jnlp",
    "js",
    "jse",
    "lib",
    "lnk",
    "mde",
    "mjs",
    "msc",
    "msi",
    "msix",
    "msixbundle",
    "msp",
    "mst",
    "nsh",
    "pif",
    "ps1",
    "psm1",
    "reg",
    "scf",
    "scr",
    "sct",
    "settingcontent-ms",
    "shb",
    "sys",
    "url",
    "vb",
    "vbe",
    "vbs",
    "vhd",
    "vhdx",
    "vxd",
    "wsc",
    "wsf",
    "wsh",
    "xll",
];

/// Most extensions a custom list holds.
pub const MAX_EXTENSIONS: usize = 500;
/// Longest extension of a custom list, in characters.
pub const MAX_EXTENSION_CHARS: usize = 32;
/// MIME parts read per message (section 4).
pub const MAX_PARTS: usize = 1000;
/// Archive entries (and RAR headers) read per message, in all archives.
pub const MAX_ENTRIES: usize = 10_000;
/// Bytes one nested archive, or one 7z header, is decompressed to.
pub const MAX_INFLATED: usize = 32 << 20;
/// Bytes decompressed in all for one message, so that a message cannot
/// make the scan inflate gigabytes from many small bombs.
pub const MAX_INFLATED_TOTAL: usize = 4 * MAX_INFLATED;
/// Compressed bytes fed to decoders in all for one message: blocks that
/// produce nothing still cost this.
pub const MAX_INPUT_TOTAL: usize = 64 << 20;
/// LZMA2 chunks a 7z header may hold.
pub const MAX_LZMA2_CHUNKS: usize = 4096;
/// Bytes searched in all for one message: signature sweeps of archives,
/// stub searches, header and boundary checks.
pub const MAX_SEARCHED: usize = 256 << 20;
/// Characters of a file name in a reply.
const MAX_NAME_CHARS: usize = 64;

/// A domain's policy in the scanner's terms.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Policy {
    pub enabled: bool,
    pub extensions: BTreeSet<String>,
    pub block_encrypted: bool,
}

impl Default for Policy {
    /// A domain without a stored policy (rule 9).
    fn default() -> Self {
        Self::builtin()
    }
}

impl Policy {
    /// Enabled, the built-in list, `block_encrypted` off.
    pub fn builtin() -> Self {
        Self {
            enabled: true,
            extensions: DEFAULT_BLOCKED.iter().map(|e| (*e).to_owned()).collect(),
            block_encrypted: false,
        }
    }

    /// Refuses nothing.
    pub fn off() -> Self {
        Self {
            enabled: false,
            extensions: BTreeSet::new(),
            block_encrypted: false,
        }
    }

    /// Whether no message can be refused under it.
    pub fn refuses_nothing(&self) -> bool {
        !self.enabled || (self.extensions.is_empty() && !self.block_encrypted)
    }

    /// The policy in the form two recipients are compared in (rule 5):
    /// two policies that refuse the same messages are equal here.
    pub fn effective(&self) -> Self {
        if self.refuses_nothing() {
            Self::off()
        } else {
            self.clone()
        }
    }
}

/// A file's extension under rule 1, or `None` when its name has none. A
/// name with a path needs no splitting: when the last dot is before the
/// last `/` or `\\`, what follows it holds that separator, which no listed
/// extension has, so the result refuses nothing either way.
pub fn extension(name: &str) -> Option<String> {
    let base = name.trim_end_matches(|c: char| c == '.' || c.is_whitespace());
    // Never empty: the trailing dots are gone.
    let (_, extension) = base.rsplit_once('.')?;
    Some(extension.to_lowercase())
}

/// An administrator's extension, normalised (trimmed, lower case, without
/// a leading dot), or `None` when it is not 1 to 32 characters of `a-z`,
/// `0-9`, `-` and `_` (docs/attachments.md 6).
pub fn normalize_extension(input: &str) -> Option<String> {
    let value = input.trim().to_lowercase();
    let value = value.strip_prefix('.').unwrap_or(&value);
    let valid = (1..=MAX_EXTENSION_CHARS).contains(&value.chars().count())
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-' || c == '_');
    valid.then(|| value.to_owned())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RefusalKind {
    /// Rule 1: a file of a blocked type.
    Type,
    /// Rule 3: an archive protected by a password.
    Encrypted,
    /// Rule 4: the scan could not finish.
    Unchecked,
}

/// Why a message is refused: the reason of section 3, without the code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub kind: RefusalKind,
    /// The file, made safe and cut (section 3); for an entry of an archive
    /// `<archive> (contains <entry>)`.
    pub name: String,
}

impl Refusal {
    /// `attachment type not allowed: <name>`, `password-protected archive
    /// not allowed: <name>` or `attachment could not be checked: <name>`.
    pub fn text(&self) -> String {
        let what = match self.kind {
            RefusalKind::Type => "attachment type not allowed",
            RefusalKind::Encrypted => "password-protected archive not allowed",
            RefusalKind::Unchecked => "attachment could not be checked",
        };
        format!("{what}: {}", self.name)
    }

    /// [`Refusal::text`] in US-ASCII, for SMTP replies and DSNs: any other
    /// character is `?`.
    pub fn ascii_text(&self) -> String {
        self.text()
            .chars()
            .map(|c| if c.is_ascii() { c } else { '?' })
            .collect()
    }
}

/// The first reason `policy` refuses the message, if any.
pub fn scan(raw: &[u8], policy: &Policy) -> Option<Refusal> {
    scan_all(raw, std::slice::from_ref(policy))
}

/// The first reason any of `policies` refuses the message, if any. The
/// message is read once whatever their number.
pub fn scan_all(raw: &[u8], policies: &[Policy]) -> Option<Refusal> {
    scan_counted(raw, policies).0
}

/// [`scan_all`], and the work it did.
pub(crate) fn scan_counted(raw: &[u8], policies: &[Policy]) -> (Option<Refusal>, Budget) {
    let active: Vec<&Policy> = policies.iter().filter(|p| !p.refuses_nothing()).collect();
    if active.is_empty() {
        return (None, Budget::default());
    }
    let mut scanner = Scanner {
        policies: active,
        budget: Budget::default(),
        parts: 0,
        unchecked: None,
    };
    let flow = scanner.message(raw);
    let budget = scanner.budget;
    (scanner.outcome(flow), budget)
}

/// Why an archive could not be read through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fail {
    /// Damaged, or in a form the scan does not read: this archive only.
    Unreadable,
    /// A limit of section 4: nothing more is read.
    Limit,
}

/// The work done so far for one message, against the limits of section 4.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Budget {
    /// Archive entries and RAR headers read.
    pub entries: usize,
    /// Bytes decompressed or copied out of archives.
    pub output: usize,
    /// Compressed bytes fed to decoders, and stored bytes copied.
    pub input: usize,
    /// Bytes searched (sweeps, signatures, headers, boundaries).
    pub searched: usize,
}

impl Budget {
    fn spend(used: &mut usize, n: usize, limit: usize) -> Result<(), Fail> {
        *used = used.saturating_add(n);
        if *used > limit {
            Err(Fail::Limit)
        } else {
            Ok(())
        }
    }

    pub(crate) fn entries(&mut self, n: usize) -> Result<(), Fail> {
        Self::spend(&mut self.entries, n, MAX_ENTRIES)
    }

    pub(crate) fn output(&mut self, n: usize) -> Result<(), Fail> {
        Self::spend(&mut self.output, n, MAX_INFLATED_TOTAL)
    }

    pub(crate) fn input(&mut self, n: usize) -> Result<(), Fail> {
        Self::spend(&mut self.input, n, MAX_INPUT_TOTAL)
    }

    /// Charged before the search: a search that would pass the limit is
    /// not made.
    pub(crate) fn search(&mut self, n: usize) -> Result<(), Fail> {
        if n > MAX_SEARCHED.saturating_sub(self.searched) {
            return Err(Fail::Limit);
        }
        self.searched += n;
        Ok(())
    }

    /// What one more archive or 7z header may decompress to.
    pub(crate) fn output_left(&self) -> usize {
        MAX_INFLATED.min(MAX_INFLATED_TOTAL.saturating_sub(self.output))
    }

    /// What may still be fed to decoders.
    pub(crate) fn input_left(&self) -> usize {
        MAX_INPUT_TOTAL.saturating_sub(self.input)
    }
}

/// A file name made header safe (control characters removed) and cut to
/// 64 characters (section 3).
fn display(name: &str) -> String {
    name.chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME_CHARS)
        .collect()
}

/// The name of a file inside archives: `path` is the attachment's display
/// name, then each entry's name, outermost first. `a (contains b
/// (contains c))`.
fn label(path: &[String]) -> String {
    let mut out = String::new();
    for (i, name) in path.iter().enumerate() {
        if i > 0 {
            out.push_str(" (contains ");
        }
        out.push_str(name);
    }
    out.push_str(&")".repeat(path.len().saturating_sub(1)));
    out
}

/// `path` with `entry` (made safe) added.
fn within(path: &[String], entry: &str) -> Vec<String> {
    let mut path = path.to_vec();
    path.push(display(entry));
    path
}

/// The readings of a name (rule 1): itself, and cut at its first NUL.
fn readings(name: &str) -> impl Iterator<Item = &str> {
    let cut = name.split_once('\0').map(|(before, _)| before);
    std::iter::once(name).chain(cut)
}

/// What an attachment is, from its name, type and first bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Zip,
    Rar,
    SevenZ,
}

const ZIP_MAGIC: &[u8] = b"PK\x03\x04";
const RAR_MAGIC: &[u8] = b"Rar!\x1a\x07";
const SEVENZ_MAGIC: &[u8] = b"7z\xbc\xaf\x27\x1c";
/// Bytes needed to recognise any of the kinds.
const MAGIC_LEN: usize = 8;
/// How far into an archive known by its name or type its signature is
/// looked for: a self-extractor's code comes first, and RAR and 7z
/// extractors find the archive after it. A ZIP is found from its end and
/// by its local headers instead.
const MAX_STUB: usize = 1 << 20;
/// The name a refusal gives when the message itself could not be read.
const MESSAGE: &str = "the message";

/// Where `signature` starts in the first [`MAX_STUB`] bytes of `data`;
/// the bytes searched are charged first.
fn find_signature(data: &[u8], signature: &[u8], budget: &mut Budget) -> Result<usize, Fail> {
    let window = &data[..data.len().min(MAX_STUB + signature.len())];
    budget.search(window.len())?;
    window
        .windows(signature.len())
        .position(|w| w == signature)
        .ok_or(Fail::Unreadable)
}

/// The fields a part must give once: readers that take the first and
/// readers that take the last see different parts otherwise.
const SINGLE_FIELDS: [&str; 3] = [
    "content-type",
    "content-disposition",
    "content-transfer-encoding",
];

/// Whether the header block gives one of [`SINGLE_FIELDS`] twice.
fn doubled_field(header: &[u8]) -> bool {
    let mut seen = [0usize; SINGLE_FIELDS.len()];
    for line in header.split(|&b| b == b'\n') {
        // Continuation lines start with white space.
        let Some(colon) = line.iter().position(|&b| b == b':') else {
            continue;
        };
        if line.first().is_none_or(|b| b.is_ascii_whitespace()) {
            continue;
        }
        let name = line[..colon].trim_ascii();
        for (field, count) in SINGLE_FIELDS.iter().zip(&mut seen) {
            if name.eq_ignore_ascii_case(field.as_bytes()) {
                *count += 1;
            }
        }
    }
    seen.iter().any(|&n| n > 1)
}

/// Whether a multipart's structure can be trusted: one `boundary`
/// parameter, and a body that holds it unless it is empty. The bytes
/// looked at are charged as the search goes.
fn sound_multipart(raw: &[u8], node: &BodyNode, budget: &mut Budget) -> Result<bool, Fail> {
    let mut boundaries = node
        .params
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("boundary"));
    let (Some((_, boundary)), None) = (boundaries.next(), boundaries.next()) else {
        return Ok(false);
    };
    let body = raw
        .get(node.offset_body as usize..node.offset_end as usize)
        .unwrap_or_default();
    let delimiter = format!("--{boundary}");
    let window = &body[..body.len().min(MAX_SEARCHED.saturating_sub(budget.searched))];
    let found = window
        .windows(delimiter.len())
        .position(|w| w == delimiter.as_bytes());
    let blank = || body.iter().all(u8::is_ascii_whitespace);
    match found {
        Some(at) => {
            budget.search(at + delimiter.len())?;
            Ok(true)
        }
        None => {
            budget.search(window.len())?;
            if window.len() < body.len() {
                return Err(Fail::Limit);
            }
            Ok(blank())
        }
    }
}

fn kind_by_bytes(head: &[u8]) -> Option<Kind> {
    if head.starts_with(ZIP_MAGIC) {
        Some(Kind::Zip)
    } else if head.starts_with(RAR_MAGIC) {
        Some(Kind::Rar)
    } else if head.starts_with(SEVENZ_MAGIC) {
        Some(Kind::SevenZ)
    } else {
        None
    }
}

fn kind_by_name(name: &str) -> Option<Kind> {
    readings(name).find_map(|name| match extension(name).as_deref() {
        Some("zip") => Some(Kind::Zip),
        Some("rar") => Some(Kind::Rar),
        Some("7z") => Some(Kind::SevenZ),
        _ => None,
    })
}

fn kind_by_type(node: &BodyNode) -> Option<Kind> {
    if !node.media_type.eq_ignore_ascii_case("application") {
        return None;
    }
    match node.media_subtype.to_ascii_lowercase().as_str() {
        "zip" | "x-zip" | "x-zip-compressed" => Some(Kind::Zip),
        "vnd.rar" | "x-rar" | "x-rar-compressed" => Some(Kind::Rar),
        "x-7z-compressed" => Some(Kind::SevenZ),
        _ => None,
    }
}

/// How a walk ends early.
enum Halt {
    /// A definite reason was found: nothing more is needed.
    Refused(Refusal),
    /// A limit of section 4 was reached: nothing more is read.
    Exhausted,
}

type Flow = Result<(), Halt>;

struct Scanner<'p> {
    policies: Vec<&'p Policy>,
    budget: Budget,
    /// MIME parts read so far.
    parts: usize,
    /// The first thing that could not be checked.
    unchecked: Option<String>,
}

impl Scanner<'_> {
    /// The one place the outcome is decided: a definite refusal, else the
    /// first thing that could not be checked, else clean.
    fn outcome(self, flow: Flow) -> Option<Refusal> {
        if let Err(Halt::Refused(refusal)) = flow {
            return Some(refusal);
        }
        self.unchecked.map(|name| Refusal {
            kind: RefusalKind::Unchecked,
            name,
        })
    }

    fn unchecked(&mut self, name: String) {
        self.unchecked.get_or_insert(name);
    }

    /// Notes that what `path` names could not be checked; a limit stops
    /// the scan, damage only this file.
    fn fail(&mut self, path: &[String], fail: Fail) -> Flow {
        self.unchecked(label(path));
        match fail {
            Fail::Unreadable => Ok(()),
            Fail::Limit => Err(Halt::Exhausted),
        }
    }

    fn blocks_encrypted(&self) -> bool {
        self.policies.iter().any(|p| p.block_encrypted)
    }

    /// Rule 1 for one name of a file at `path` (empty for a MIME part).
    fn check(&self, path: &[String], name: &str) -> Flow {
        for reading in readings(name) {
            let blocked = extension(reading)
                .is_some_and(|ext| self.policies.iter().any(|p| p.extensions.contains(&ext)));
            if blocked {
                return Err(Halt::Refused(Refusal {
                    kind: RefusalKind::Type,
                    name: label(&within(path, name)),
                }));
            }
        }
        Ok(())
    }

    fn message(&mut self, raw: &[u8]) -> Flow {
        let (meta, limited) = crate::parse_checked(raw);
        if limited {
            self.unchecked(MESSAGE.to_owned());
        }
        self.node(raw, &meta.body)
    }

    /// One MIME part and everything under it, with `raw` the bytes its
    /// offsets count in.
    fn node(&mut self, raw: &[u8], node: &BodyNode) -> Flow {
        self.parts += 1;
        if self.parts > MAX_PARTS {
            self.unchecked(MESSAGE.to_owned());
            return Err(Halt::Exhausted);
        }
        let names = part_names(node);
        for name in &names {
            self.check(&[], name)?;
        }
        let path = [names
            .first()
            .map_or_else(|| "unnamed attachment".to_owned(), |n| display(n))];
        // The header block is searched, and a multipart's body for its
        // boundary.
        let header = raw
            .get(node.offset_header as usize..node.offset_body as usize)
            .unwrap_or_default();
        if let Err(fail) = self.budget.search(header.len()) {
            return self.fail(&path, fail);
        }
        let sound = match node.is_multipart() {
            true => sound_multipart(raw, node, &mut self.budget),
            false => Ok(true),
        };
        match sound {
            Ok(true) if !doubled_field(header) => {}
            Ok(_) if node.is_multipart() => self.unchecked(MESSAGE.to_owned()),
            Ok(_) => self.unchecked(label(&path)),
            Err(fail) => return self.fail(&path, fail),
        }
        if node.is_multipart() {
            for child in &node.children {
                self.node(raw, child)?;
            }
            return Ok(());
        }
        if let Some(nested) = &node.nested {
            let source = crate::nested_source(raw, node);
            return self.node(&source, &nested.body);
        }
        let Some(data) = crate::transfer_decoded(raw, node) else {
            // Any part may be an archive by its bytes, which the encoding
            // hides; a text part without a name is a body.
            if !node.is_text() || !names.is_empty() {
                self.unchecked(label(&path));
            }
            return Ok(());
        };
        let named = names
            .iter()
            .find_map(|n| kind_by_name(n))
            .or_else(|| kind_by_type(node));
        match kind_by_bytes(&data).or(named) {
            Some(kind) => self.archive(&path, kind, &data, 0),
            None => Ok(()),
        }
    }

    /// An archive at `depth` (0 for an attachment, 1 inside a ZIP).
    fn archive(&mut self, path: &[String], kind: Kind, data: &[u8], depth: usize) -> Flow {
        if kind != Kind::Zip && !self.blocks_encrypted() {
            return Ok(());
        }
        let result = match kind {
            Kind::Zip => return self.zip(path, data, depth),
            Kind::Rar => find_signature(data, RAR_MAGIC, &mut self.budget)
                .and_then(|start| rar::encrypted(&data[start..], &mut self.budget)),
            Kind::SevenZ => find_signature(data, SEVENZ_MAGIC, &mut self.budget)
                .and_then(|start| sevenz::encrypted(&data[start..], &mut self.budget)),
        };
        match result {
            Ok(true) => Err(Halt::Refused(Refusal {
                kind: RefusalKind::Encrypted,
                name: label(path),
            })),
            Ok(false) => Ok(()),
            Err(fail) => self.fail(path, fail),
        }
    }

    fn zip(&mut self, path: &[String], data: &[u8], depth: usize) -> Flow {
        let archive = match zip::Archive::read(data, &mut self.budget) {
            Ok(archive) => archive,
            Err(fail) => return self.fail(path, fail),
        };
        for entry in &archive.entries {
            for name in &entry.names {
                self.check(path, name)?;
            }
        }
        if self.blocks_encrypted() && archive.entries.iter().any(|e| e.encrypted) {
            return Err(Halt::Refused(Refusal {
                kind: RefusalKind::Encrypted,
                name: label(path),
            }));
        }
        for entry in &archive.entries {
            let inner = within(path, entry.names.first().map_or("", String::as_str));
            let named = entry.names.iter().find_map(|n| kind_by_name(n));
            if entry.encrypted {
                // Refused above when passwords matter; otherwise accepted
                // unseen, by the administrator's choice, and not opened.
                continue;
            }
            let head = match archive.extract(entry, Some(MAGIC_LEN), &mut self.budget) {
                Ok(head) => head,
                Err(fail) => {
                    self.fail(&inner, fail)?;
                    continue;
                }
            };
            let Some(kind) = kind_by_bytes(&head).or(named) else {
                continue;
            };
            if depth > 0 {
                // Deeper than rule 2 opens: a ZIP is unchecked, and so is
                // a RAR or 7z when passwords matter.
                if kind == Kind::Zip || self.blocks_encrypted() {
                    self.unchecked(label(&inner));
                }
                continue;
            }
            match archive.extract(entry, None, &mut self.budget) {
                Ok(content) => self.archive(&inner, kind, &content, depth + 1)?,
                Err(fail) => self.fail(&inner, fail)?,
            }
        }
        Ok(())
    }
}

/// Every name the part gives itself: each `filename` of its disposition
/// and each `name` of its type, repeated or not (rule 2).
fn part_names(node: &BodyNode) -> Vec<&str> {
    let disposition = node.disposition.iter().flat_map(|(_, params)| params);
    disposition
        .filter(|(key, _)| key.eq_ignore_ascii_case("filename"))
        .chain(
            node.params
                .iter()
                .filter(|(key, _)| key.eq_ignore_ascii_case("name")),
        )
        .map(|(_, value)| value.as_str())
        .collect()
}
