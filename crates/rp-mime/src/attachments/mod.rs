//! Blocked attachment types (docs/attachments.md): which files a message
//! carries, by name and inside archives, and whether a domain's policy
//! refuses it. No I/O: the callers read the policies and say what to do.
//!
//! The rules this module keeps, numbered as in docs/attachments.md 1:
//!
//! 1. A file's extension is what follows the last dot of its name (of the
//!    last path component, for names that carry a path), lower case, after
//!    removing trailing dots and white space. A message is refused when an
//!    extension of one of its files is on the list.
//! 2. Its files are every MIME part with a `filename` or `name` (both are
//!    read when both are given), at any depth, attached messages included,
//!    and every entry of a ZIP among them. A ZIP inside a ZIP is opened
//!    too, one level, and so is a RAR or 7z inside a ZIP for rule 3.
//! 3. With `block_encrypted`, an archive protected by a password refuses
//!    the message: a ZIP with an encrypted entry, a RAR 4 or 5 with
//!    encrypted headers or files, a 7z whose coders include AES (in its
//!    header, or in the header its encoded header unpacks to).
//! 4. An archive that cannot be read, or that goes past a limit, refuses
//!    nothing by itself; what was found before the limit still counts.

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
/// Entries (or headers) read per archive.
pub const MAX_ENTRIES: usize = 10_000;
/// Bytes one nested archive, or one 7z header, is decompressed to.
pub const MAX_INFLATED: usize = 32 << 20;
/// Bytes decompressed in all for one message, so that a message cannot
/// make the scan inflate gigabytes from many small bombs.
pub const MAX_INFLATED_TOTAL: usize = 4 * MAX_INFLATED;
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

/// A file's extension under rule 1, or `None` when its name has none.
pub fn extension(name: &str) -> Option<String> {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let base = base.trim_end_matches(|c: char| c == '.' || c.is_whitespace());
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
    /// `attachment type not allowed: <name>` or `password-protected
    /// archive not allowed: <name>`.
    pub fn text(&self) -> String {
        match self.kind {
            RefusalKind::Type => format!("attachment type not allowed: {}", self.name),
            RefusalKind::Encrypted => {
                format!("password-protected archive not allowed: {}", self.name)
            }
        }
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
    let active: Vec<&Policy> = policies.iter().filter(|p| !p.refuses_nothing()).collect();
    if active.is_empty() {
        return None;
    }
    let mut scanner = Scanner {
        policies: active,
        parts: 0,
        inflated: 0,
    };
    let meta = crate::parse(raw);
    scanner.node(raw, &meta.body)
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
        if i == 0 {
            out.push_str(name);
        } else {
            out.push_str(" (contains ");
            out.push_str(name);
        }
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

/// What an attachment is, from its name and first bytes.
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
/// How far into an archive known by its name its signature is looked for:
/// a self-extractor's code comes first, and RAR and 7z extractors find the
/// archive after it. A ZIP is found from its end instead.
const MAX_STUB: usize = 1 << 20;

/// Where `signature` starts in the first [`MAX_STUB`] bytes of `data`.
fn find_signature(data: &[u8], signature: &[u8]) -> Option<usize> {
    let window = &data[..data.len().min(MAX_STUB + signature.len())];
    window.windows(signature.len()).position(|w| w == signature)
}

fn kind_of(name: Option<&str>, head: &[u8]) -> Option<Kind> {
    if head.starts_with(ZIP_MAGIC) {
        return Some(Kind::Zip);
    }
    if head.starts_with(RAR_MAGIC) {
        return Some(Kind::Rar);
    }
    if head.starts_with(SEVENZ_MAGIC) {
        return Some(Kind::SevenZ);
    }
    match name.and_then(extension).as_deref() {
        Some("zip") => Some(Kind::Zip),
        Some("rar") => Some(Kind::Rar),
        Some("7z") => Some(Kind::SevenZ),
        _ => None,
    }
}

struct Scanner<'p> {
    policies: Vec<&'p Policy>,
    /// MIME parts read so far.
    parts: usize,
    /// Bytes decompressed so far.
    inflated: usize,
}

impl Scanner<'_> {
    fn blocks(&self, name: &str) -> bool {
        extension(name).is_some_and(|ext| self.policies.iter().any(|p| p.extensions.contains(&ext)))
    }

    /// What one more decompression may produce: [`MAX_INFLATED`], or less
    /// when the message's total is nearly spent.
    fn budget(&self) -> usize {
        MAX_INFLATED.min(MAX_INFLATED_TOTAL.saturating_sub(self.inflated))
    }

    fn blocks_encrypted(&self) -> bool {
        self.policies.iter().any(|p| p.block_encrypted)
    }

    /// One MIME part and everything under it, with `raw` the bytes its
    /// offsets count in.
    fn node(&mut self, raw: &[u8], node: &BodyNode) -> Option<Refusal> {
        self.parts += 1;
        if self.parts > MAX_PARTS {
            return None;
        }
        let names = part_names(node);
        for name in &names {
            if self.blocks(name) {
                return Some(Refusal {
                    kind: RefusalKind::Type,
                    name: display(name),
                });
            }
        }
        if node.is_multipart() {
            for child in &node.children {
                if let Some(refusal) = self.node(raw, child) {
                    return Some(refusal);
                }
            }
            return None;
        }
        if let Some(nested) = &node.nested {
            let source = crate::nested_source(raw, node);
            return self.node(&source, &nested.body);
        }
        let name = names.first().copied();
        let head = crate::decode::decoded_prefix(raw, node, MAGIC_LEN);
        let kind = kind_of(name, &head)?;
        let data = crate::transfer_decoded(raw, node)?;
        let path = [name.map_or_else(|| "unnamed attachment".to_owned(), display)];
        self.archive(&path, kind, &data, true)
    }

    /// An archive: its entries' names (a ZIP's), whether it is encrypted,
    /// and with `outer` the archives inside it.
    fn archive(
        &mut self,
        path: &[String],
        kind: Kind,
        data: &[u8],
        outer: bool,
    ) -> Option<Refusal> {
        let encrypted = || Refusal {
            kind: RefusalKind::Encrypted,
            name: label(path),
        };
        match kind {
            Kind::Rar => {
                let start = find_signature(data, RAR_MAGIC)?;
                (self.blocks_encrypted() && rar::encrypted(&data[start..])).then(encrypted)
            }
            Kind::SevenZ => {
                if !self.blocks_encrypted() {
                    return None;
                }
                let start = find_signature(data, SEVENZ_MAGIC)?;
                let (found, spent) = sevenz::encrypted(&data[start..], self.budget());
                self.inflated += spent;
                found.then(encrypted)
            }
            Kind::Zip => {
                let archive = zip::Archive::open(data)?;
                let mut nested = Vec::new();
                for entry in archive.entries().take(MAX_ENTRIES) {
                    for name in &entry.names {
                        if self.blocks(name) {
                            return Some(Refusal {
                                kind: RefusalKind::Type,
                                name: label(&within(path, name)),
                            });
                        }
                    }
                    if entry.encrypted && self.blocks_encrypted() {
                        return Some(encrypted());
                    }
                    if outer && !entry.encrypted {
                        nested.push(entry);
                    }
                }
                for entry in nested {
                    if let Some(refusal) = self.nested(path, &archive, &entry) {
                        return Some(refusal);
                    }
                }
                None
            }
        }
    }

    /// An entry of a ZIP, opened when it is an archive itself.
    fn nested(
        &mut self,
        path: &[String],
        archive: &zip::Archive<'_>,
        entry: &zip::Entry,
    ) -> Option<Refusal> {
        let name = entry.names.first().map(String::as_str);
        let (head, spent) = archive.extract(entry, MAGIC_LEN.min(self.budget()));
        self.inflated += spent;
        let kind = kind_of(name, &head)?;
        let budget = self.budget();
        let (data, spent) = archive.extract(entry, budget + 1);
        self.inflated += spent;
        if data.len() > budget {
            return None;
        }
        self.archive(&within(path, name.unwrap_or_default()), kind, &data, false)
    }
}

/// Every name the part gives itself: the disposition's `filename` and the
/// content type's `name`, as clients read either (rule 2).
fn part_names(node: &BodyNode) -> Vec<&str> {
    let param = |params: &[(String, String)], key: &str| -> Option<usize> {
        params
            .iter()
            .position(|(k, v)| k.eq_ignore_ascii_case(key) && !v.is_empty())
    };
    let mut names = Vec::new();
    if let Some((_, params)) = &node.disposition
        && let Some(i) = param(params, "filename")
    {
        names.push(params[i].1.as_str());
    }
    if let Some(i) = param(&node.params, "name") {
        names.push(node.params[i].1.as_str());
    }
    names
}
