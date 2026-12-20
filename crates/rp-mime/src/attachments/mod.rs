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
//! 2. Every reading readers may make is checked: every name a part's
//!    header block gives (mail-parser's reading and a lexical sweep of the
//!    raw block, [`header::names`]), at any depth; every name of every ZIP
//!    header a sweep of the bytes finds. A part is an archive by what its
//!    bytes hold, never by its name alone: every part but a text body
//!    without a name is swept for ZIP headers, and under `block_encrypted`
//!    for a RAR or 7z signature. ZIPs are opened four levels deep.
//!    Structure no reader this module models follows (an entry no
//!    directory lists and no walk from the start reaches, a RAR or 7z
//!    signature anywhere in the first MiB) may add names, passwords and
//!    claims a reader would see, and never takes one away: real readers
//!    skip junk and read past signatures inside data.
//! 3. With `block_encrypted`, an archive protected by a password refuses
//!    the message: a ZIP with an encrypted entry, a RAR 4 or 5 with
//!    encrypted headers or files, a 7z whose coders include AES.
//! 4. The scan fails closed: whatever it cannot finish (a parser limit, a
//!    doubtful structure, a limit of section 4, an encoding it cannot
//!    undo, an archive its name or type claims that it cannot read, a ZIP
//!    nested deeper than rule 2 opens) refuses the message as "could not
//!    be checked", unless a definite reason was found.
//!
//! The outcome is decided in one place, [`Scanner::outcome`]: a definite
//! refusal, else the first thing that could not be checked, else clean.
//! Work is counted in [`Budget`] (section 4), on input as well as output.

mod cost;
mod header;
mod lzma;
mod rar;
mod sevenz;
mod transfer;
mod zip;

#[cfg(test)]
mod tests;

pub use cost::{take_peak_held, take_work};

use crate::BodyNode;
use memchr::memmem;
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
/// Archive entries (and RAR headers) read per message, in all archives:
/// enough for a ZIP of a thousand Office documents, each opened. Each also
/// costs [`ENTRY_BYTES`] of the search budget.
pub const MAX_ENTRIES: usize = 50_000;
/// What each entry counted costs besides its names, against
/// [`MAX_SEARCHED`]: the fixed fields of its header, read whatever it
/// names.
pub const ENTRY_BYTES: usize = 46;
/// Bytes one nested archive, or one 7z header, is decompressed to.
pub const MAX_INFLATED: usize = 32 << 20;
/// Bytes decompressed in all for one message, so that a message cannot
/// make the scan inflate gigabytes from many small bombs.
pub const MAX_INFLATED_TOTAL: usize = 4 * MAX_INFLATED;
/// Compressed bytes fed to decoders in all for one message: blocks that
/// produce nothing still cost this.
pub const MAX_INPUT_TOTAL: usize = 64 << 20;
/// Bytes searched in all for one message: signature sweeps of archives,
/// stub searches, header and boundary checks.
pub const MAX_SEARCHED: usize = 256 << 20;
/// Bytes of names kept for one message: every name a header block or an
/// archive header gives, in every reading, before duplicates are dropped.
pub const MAX_NAME_BYTES: usize = 16 << 20;
/// Names kept for one message, whatever their length: an empty name costs
/// its place too.
pub const MAX_NAMES: usize = 200_000;
/// What each name kept costs besides its bytes (its place in the lists
/// and sets that hold it), charged against [`MAX_NAME_BYTES`].
pub const NAME_OVERHEAD: usize = 32;
/// Characters of a file name in a reply.
const MAX_NAME_CHARS: usize = 64;
/// Characters of a name in a refusal's path (docs/attachments.md 3).
const MAX_PATH_CHARS: usize = 255;
/// ZIP levels opened: the attachment and three inside it.
pub const MAX_NESTING: usize = 4;
/// The longest multipart boundary (RFC 2046 section 5.1.1).
const MAX_BOUNDARY: usize = 70;
/// The name a refusal gives when the message itself could not be read.
const MESSAGE: &str = "the message";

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
    // ASCII lower-casing only: some characters lower-case into ASCII
    // under Unicode rules (the Kelvin sign into `k`), and stay what they
    // are here, which the check below refuses.
    let value = input.trim().to_ascii_lowercase();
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

impl RefusalKind {
    /// The `reason` JMAP clients get (docs/attachments.md 3).
    pub fn as_str(self) -> &'static str {
        match self {
            RefusalKind::Type => "type",
            RefusalKind::Encrypted => "encrypted",
            RefusalKind::Unchecked => "unchecked",
        }
    }
}

/// Why a message is refused (docs/attachments.md 3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub kind: RefusalKind,
    /// The file for people: each name made safe and cut, as
    /// `<archive> (contains <entry>)`; `the message` for the message.
    pub name: String,
    /// The file for programs: each name as found (control characters
    /// removed, at most 255 characters, `""` without a name), outermost
    /// first; empty for the message itself.
    pub path: Vec<String>,
}

impl Refusal {
    fn new(kind: RefusalKind, path: Vec<String>) -> Self {
        let name = if path.is_empty() {
            MESSAGE.to_owned()
        } else {
            label(&path)
        };
        Self { kind, name, path }
    }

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

/// Proof that a message went through the scan: the hash (hex SHA-256, as
/// the blob store names blobs) of exactly the bytes scanned, and the
/// policy they were scanned under. Only [`checked`] makes one, so whatever
/// asks for it (a queue row) holds the very bytes that were checked
/// (docs/attachments.md rule 12), and can tell under which policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Checked {
    sha256: String,
    policy: Policy,
}

impl Checked {
    /// The hash of the bytes scanned.
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    /// The policy they were scanned under ([`Policy::off`] for a kind that
    /// refuses nothing, passed as such).
    pub fn policy(&self) -> &Policy {
        &self.policy
    }
}

/// Scans `raw` under `policy`: the proof that these bytes were checked
/// under it when it refuses nothing in them, else why it refuses them.
pub fn checked(raw: &[u8], policy: &Policy) -> Result<Checked, Refusal> {
    use sha2::{Digest, Sha256};
    if let Some(refusal) = scan(raw, policy) {
        return Err(refusal);
    }
    let digest = Sha256::digest(raw);
    let sha256 = digest.iter().map(|b| format!("{b:02x}")).collect();
    Ok(Checked {
        sha256,
        policy: policy.clone(),
    })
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
        ledger: zip::Ledger::default(),
        hints: 0,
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
    /// Bytes searched (sweeps, signatures, headers, boundaries, names
    /// read, decoder tables set up).
    pub searched: usize,
    /// Bytes of names kept, in every reading, with [`NAME_OVERHEAD`] each.
    pub names: usize,
    /// Names kept.
    pub name_count: usize,
}

impl Budget {
    /// Charges `n` and counts it as work ([`cost::work`]): the one way
    /// work is charged, so that what is charged and what is counted
    /// cannot drift apart.
    fn spend(used: &mut usize, n: usize, limit: usize) -> Result<(), Fail> {
        cost::work(n);
        *used = used.saturating_add(n);
        if *used > limit {
            Err(Fail::Limit)
        } else {
            Ok(())
        }
    }

    /// Counts `n` entries, and charges the fixed fields each one's header
    /// has as searched.
    pub(crate) fn entries(&mut self, n: usize) -> Result<(), Fail> {
        self.entries = self.entries.saturating_add(n);
        if self.entries > MAX_ENTRIES {
            return Err(Fail::Limit);
        }
        self.search(n.saturating_mul(ENTRY_BYTES))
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
        cost::work(n);
        self.searched += n;
        Ok(())
    }

    /// Charged as each name of `n` bytes is kept, with its overhead: a
    /// name past either limit is not.
    pub(crate) fn names(&mut self, n: usize) -> Result<(), Fail> {
        let n = n.saturating_add(NAME_OVERHEAD);
        if n > MAX_NAME_BYTES.saturating_sub(self.names) || self.name_count >= MAX_NAMES {
            return Err(Fail::Limit);
        }
        cost::work(n);
        self.names += n;
        self.name_count += 1;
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

/// A name as found, for a path: control characters removed, at most 255
/// characters.
fn found(name: &str) -> String {
    name.chars()
        .filter(|c| !c.is_control())
        .take(MAX_PATH_CHARS)
        .collect()
}

/// A path element for people (section 3): `unnamed attachment` when it
/// is empty, else cut to 64 characters, ending with `...` when cut.
fn display(name: &str) -> String {
    if name.is_empty() {
        return "unnamed attachment".to_owned();
    }
    if name.chars().count() <= MAX_NAME_CHARS {
        return name.to_owned();
    }
    let mut cut: String = name.chars().take(MAX_NAME_CHARS - 3).collect();
    cut.push_str("...");
    cut
}

/// The name of a file inside archives: `a (contains b (contains c))`.
fn label(path: &[String]) -> String {
    let mut out = String::new();
    for (i, name) in path.iter().enumerate() {
        if i > 0 {
            out.push_str(" (contains ");
        }
        out.push_str(&display(name));
    }
    out.push_str(&")".repeat(path.len().saturating_sub(1)));
    out
}

/// `path` with `entry` added.
fn within(path: &[String], entry: &str) -> Vec<String> {
    let mut path = path.to_vec();
    path.push(found(entry));
    path
}

/// The readings of a name (rule 1): itself, and cut at its first NUL;
/// each also without an NTFS stream suffix (`::$DATA` or `:$DATA`, in any
/// case, at the end), which Windows writes the file without. A colon
/// elsewhere is part of the name (`Amazon.com: Your order.eml`).
fn readings(name: &str) -> impl Iterator<Item = &str> {
    let cut = name.split_once('\0').map(|(before, _)| before);
    std::iter::once(name).chain(cut).flat_map(|name| {
        let stream = ["::$DATA", ":$DATA"].iter().find_map(|suffix| {
            let at = name.len().checked_sub(suffix.len())?;
            let tail = name.get(at..)?;
            tail.eq_ignore_ascii_case(suffix).then(|| &name[..at])
        });
        std::iter::once(name).chain(stream)
    })
}

/// What a file is, by its name, type or first bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Zip,
    Rar,
    SevenZ,
}

/// The kinds of archive a file claims to be, each once: every kind one of
/// its names (in any reading), its type or its first bytes gives. Readers
/// go by one or another, so none takes another's place, and their order
/// says nothing (rule 2; review of #42: the first name that gave a kind
/// decided it, and a `.rar` in front hid a `.zip` that was no ZIP).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Claims {
    zip: bool,
    rar: bool,
    seven_z: bool,
}

impl Claims {
    fn add(&mut self, kind: Kind) {
        match kind {
            Kind::Zip => self.zip = true,
            Kind::Rar => self.rar = true,
            Kind::SevenZ => self.seven_z = true,
        }
    }

    fn has(self, kind: Kind) -> bool {
        match kind {
            Kind::Zip => self.zip,
            Kind::Rar => self.rar,
            Kind::SevenZ => self.seven_z,
        }
    }

    fn any(self) -> bool {
        self.zip || self.rar || self.seven_z
    }
}

impl Extend<Kind> for Claims {
    fn extend<I: IntoIterator<Item = Kind>>(&mut self, kinds: I) {
        for kind in kinds {
            self.add(kind);
        }
    }
}

const ZIP_MAGIC: &[u8] = b"PK\x03\x04";
const RAR_MAGIC: &[u8] = b"Rar!\x1a\x07";
const SEVENZ_MAGIC: &[u8] = b"7z\xbc\xaf\x27\x1c";
/// Bytes needed to recognise any of the kinds.
const MAGIC_LEN: usize = 8;
/// How far into a file a RAR or 7z signature is looked for: a
/// self-extractor's code comes first, and their extractors find the
/// archive after it. ZIP headers are swept for in all of it.
const MAX_STUB: usize = 1 << 20;

/// Every place `signature` starts in the first [`MAX_STUB`] bytes of
/// `data`: an extractor that finds a damaged archive at the first tries
/// the next. The bytes searched are charged first.
fn find_signatures(data: &[u8], signature: &[u8], budget: &mut Budget) -> Result<Vec<usize>, Fail> {
    let window = &data[..data.len().min(MAX_STUB + signature.len())];
    budget.search(window.len())?;
    Ok(memmem::find_iter(window, signature).collect())
}

/// The fields a part must give once: readers that take the first and
/// readers that take the last see different parts otherwise.
const SINGLE_FIELDS: [&str; 3] = [
    "content-type",
    "content-disposition",
    "content-transfer-encoding",
];

/// Whether the header block gives one of [`SINGLE_FIELDS`] twice, with
/// lines split at CRLF and LF or also at a bare CR.
fn doubled_field(header: &[u8], budget: &mut Budget) -> Result<bool, Fail> {
    for bare_cr in [false, true] {
        let names = header::field_names(header, bare_cr, budget)?;
        let doubled = SINGLE_FIELDS
            .iter()
            .any(|field| names.iter().filter(|n| n.as_str() == *field).count() > 1);
        if doubled {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether readers may disagree on where the part's body starts: its
/// header block ends without a blank line (at the next boundary or the
/// end), and a line of it is not a field or a fold, which a reader that
/// ends the header there reads as the start of the body. Lines are split
/// at LF, and in a second reading at a bare CR too; both passes are
/// charged.
fn header_without_end(header: &[u8], budget: &mut Budget) -> Result<bool, Fail> {
    let ended = header.is_empty() || header.ends_with(b"\n\n") || header.ends_with(b"\n\r\n");
    if ended {
        return Ok(false);
    }
    budget.search(2 * header.len())?;
    let field = |line: &[u8]| {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if line.is_empty() || line.starts_with(b" ") || line.starts_with(b"\t") {
            return true;
        }
        match line.iter().position(|&b| b == b':') {
            Some(colon) => {
                colon > 0
                    && line[..colon]
                        .iter()
                        .all(|&b| b.is_ascii_graphic() && b != b':')
            }
            None => false,
        }
    };
    let lf = header.split(|&b| b == b'\n').all(field);
    let cr = header.split(|&b| b == b'\n' || b == b'\r').all(field);
    Ok(!(lf && cr))
}

/// Whether a multipart's structure can be trusted: one `boundary`
/// parameter of at most 70 characters, and a body that holds it unless it
/// is empty. The search is linear, and charged for the bytes it reads.
fn sound_multipart(raw: &[u8], node: &BodyNode, budget: &mut Budget) -> Result<bool, Fail> {
    let mut boundaries = node
        .params
        .iter()
        .filter(|(key, _)| key.eq_ignore_ascii_case("boundary"));
    let (Some((_, boundary)), None) = (boundaries.next(), boundaries.next()) else {
        return Ok(false);
    };
    if boundary.is_empty() || boundary.chars().count() > MAX_BOUNDARY {
        return Ok(false);
    }
    let body = raw
        .get(node.offset_body as usize..node.offset_end as usize)
        .unwrap_or_default();
    let delimiter = format!("--{boundary}");
    let left = MAX_SEARCHED.saturating_sub(budget.searched);
    let window = &body[..body.len().min(left)];
    let found = memmem::find(window, delimiter.as_bytes());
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
            Ok(body.iter().all(u8::is_ascii_whitespace))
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

/// The kind one reading of a name gives.
fn kind_by_reading(name: &str) -> Option<Kind> {
    match extension(name).as_deref() {
        Some("zip") => Some(Kind::Zip),
        Some("rar") => Some(Kind::Rar),
        Some("7z") => Some(Kind::SevenZ),
        _ => None,
    }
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
    /// The path of the first thing that could not be checked.
    unchecked: Option<Vec<String>>,
    /// The archive headers counted so far, by where they are.
    ledger: zip::Ledger,
    /// How many files read as messages (rule 2's superset reading) the
    /// walk is inside: there, names are checked but nothing is noted as
    /// unchecked, except a limit.
    hints: usize,
}

impl Scanner<'_> {
    /// The one place the outcome is decided: a definite refusal, else the
    /// first thing that could not be checked, else clean.
    fn outcome(self, flow: Flow) -> Option<Refusal> {
        if let Err(Halt::Refused(refusal)) = flow {
            return Some(refusal);
        }
        self.unchecked
            .map(|path| Refusal::new(RefusalKind::Unchecked, path))
    }

    /// Notes that what `path` names could not be checked, outside a file
    /// read as a message only for its names.
    fn unchecked(&mut self, path: &[String]) {
        if self.hints == 0 {
            self.unchecked.get_or_insert_with(|| path.to_vec());
        }
    }

    /// A limit: the scan stops, and what it did not read is unchecked,
    /// wherever it was.
    fn exhausted(&mut self, path: &[String]) -> Flow {
        self.unchecked.get_or_insert_with(|| path.to_vec());
        Err(Halt::Exhausted)
    }

    /// Notes that what `path` names could not be checked; a limit stops
    /// the scan, damage only this file.
    fn fail(&mut self, path: &[String], fail: Fail) -> Flow {
        match fail {
            Fail::Unreadable => {
                self.unchecked(path);
                Ok(())
            }
            Fail::Limit => self.exhausted(path),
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
                return Err(Halt::Refused(Refusal::new(
                    RefusalKind::Type,
                    within(path, name),
                )));
            }
        }
        Ok(())
    }

    fn message(&mut self, raw: &[u8]) -> Flow {
        let (meta, doubtful, records) = crate::parse_checked(raw);
        let _parsed = cost::Held::new(parsed_bytes(&meta, records));
        if doubtful {
            self.unchecked(&[]);
        }
        self.node(raw, &meta.body)
    }

    /// One MIME part and everything under it, with `raw` the bytes its
    /// offsets count in.
    fn node(&mut self, raw: &[u8], node: &BodyNode) -> Flow {
        self.parts += 1;
        if self.parts > MAX_PARTS {
            return self.exhausted(&[]);
        }
        // The header block is searched for names, for fields given twice
        // and for where it ends, and a multipart's body for its boundary:
        // each search charges what it reads.
        let header = raw
            .get(node.offset_header as usize..node.offset_body as usize)
            .unwrap_or_default();
        // The sweep reads every name mail-parser reads and more (a test
        // holds it to that on every message of the corpus).
        let swept = match header::sweep(header, &mut self.budget) {
            Ok(swept) => swept,
            Err(fail) => return self.fail(&[], fail),
        };
        // The sweep's names and mail-parser's, which decodes what the
        // sweep may not (other charsets, lax encoded words).
        let mut names = swept.names;
        let more = {
            // Borrowed, and held while it lives.
            let given = part_names(node);
            let _set = cost::Held::new(cost::SET_ENTRY * (names.len() + given.len()));
            let mut seen: std::collections::HashSet<&str> =
                names.iter().map(String::as_str).collect();
            let mut more = Vec::new();
            for name in given {
                if !name.is_empty() && seen.insert(name) {
                    if let Err(fail) = self.budget.names(name.len()) {
                        return self.fail(&[], fail);
                    }
                    more.push(name.to_owned());
                }
            }
            more
        };
        names.extend(more);
        // An inline web resource (a page's script or image, named by its
        // URL) is no attachment: its `Content-Location` names nothing.
        let web_resource = (node.media_type.eq_ignore_ascii_case("text")
            || node.media_type.eq_ignore_ascii_case("image"))
            && node.disposition.is_none();
        let location = if web_resource {
            Vec::new()
        } else {
            swept.location
        };
        let _names = cost::Held::new(
            names
                .iter()
                .chain(&location)
                .map(|n| NAME_OVERHEAD + n.len())
                .sum(),
        );
        for name in names.iter().chain(&location) {
            self.check(&[], name)?;
        }
        let first = names.first().or(location.first());
        let path = [first.map_or_else(String::new, |n| found(n))];
        let sound = match node.is_multipart() {
            true => sound_multipart(raw, node, &mut self.budget),
            false => Ok(true),
        }
        .and_then(|sound| Ok(sound && !doubled_field(header, &mut self.budget)?))
        .and_then(|sound| Ok(sound && !header_without_end(header, &mut self.budget)?));
        match sound {
            Ok(true) => {}
            Ok(false) if node.is_multipart() => self.unchecked(&[]),
            Ok(false) => self.unchecked(&path),
            Err(fail) => return self.fail(&[], fail),
        }
        if node.is_multipart() {
            for child in &node.children {
                self.node(raw, child)?;
            }
            return Ok(());
        }
        if let Some(nested) = &node.nested {
            // The bytes the parser read the message from are the bytes
            // checked; a message other readers decode otherwise is not the
            // one checked.
            // Decoding reads the body: charged like a search, before it
            // runs (a message read in place is not decoded).
            let decoded = nested.body.offset_header < node.offset_body;
            if decoded && let Err(fail) = self.budget.search(crate::decode::body(raw, node).len()) {
                return self.fail(&path, fail);
            }
            let source = crate::nested_source(raw, node);
            let _source = match &source {
                std::borrow::Cow::Owned(decoded) => cost::Held::new(decoded.len()),
                std::borrow::Cow::Borrowed(_) => cost::Held::default(),
            };
            let parsed = match &source {
                std::borrow::Cow::Owned(decoded) => Some(decoded.as_slice()),
                std::borrow::Cow::Borrowed(_) => None,
            };
            match transfer::consistent(raw, node, parsed, &mut self.budget) {
                Ok(true) => {}
                Ok(false) => self.unchecked(&path),
                Err(fail) => return self.fail(&path, fail),
            }
            return self.node(&source, &nested.body);
        }
        // A part of a message sent in pieces (RFC 2046 5.2.2): what the
        // pieces make is not here to check.
        if node.media_type.eq_ignore_ascii_case("message")
            && node.media_subtype.eq_ignore_ascii_case("partial")
        {
            self.unchecked(&path);
            return Ok(());
        }
        // A text body without a name is a body; anything else may be an
        // archive, whatever its name says.
        if node.is_text() && names.is_empty() && location.is_empty() {
            return Ok(());
        }
        let (readings, known) = match transfer::readings(raw, node, &mut self.budget) {
            Ok(transfer::Decoded::Readings(readings)) => (readings, true),
            Ok(transfer::Decoded::Unclear(parser)) => {
                self.unchecked(&path);
                (vec![parser], true)
            }
            // What the bytes hold as they are still counts, as readers
            // that know no such encoding take them.
            Ok(transfer::Decoded::Unknown(body)) => {
                self.unchecked(&path);
                (vec![body], false)
            }
            Err(fail) => return self.fail(&path, fail),
        };
        let _readings = cost::Held::new(readings.iter().map(Vec::len).sum());
        let mut named = Claims::default();
        let each = names.iter().flat_map(|n| self::readings(n));
        named.extend(each.filter_map(kind_by_reading));
        // An AppleDouble part (RFC 1740's `application/applefile`, or its
        // bytes) is a file's Finder data, sent under the file's name: like
        // an AppleDouble entry of a ZIP, it claims no archive.
        let applefile = node.media_type.eq_ignore_ascii_case("application")
            && node.media_subtype.eq_ignore_ascii_case("applefile");
        for data in &readings {
            // What a reader opens the file as: by a name, its first bytes,
            // or its type. When the names and the bytes agree on one kind,
            // the type adds no other: mail programs send a `.rar` or a
            // `.7z` as `application/zip`, and it is no damaged ZIP.
            let mut claimed = Claims::default();
            if known && !applefile && !data.starts_with(APPLE_DOUBLE) {
                let mut bytes = Claims::default();
                bytes.extend(kind_by_bytes(data));
                claimed = named;
                if !bytes.any() || named != bytes {
                    claimed.extend(kind_by_bytes(data));
                    claimed.extend(kind_by_type(node));
                }
            }
            let origin = self.ledger.buffer();
            self.contents(&path, data, claimed, 0, origin)?;
        }
        // A message sent as a file (named `.eml`, or bytes that read as a
        // header block over a MIME structure) is opened as one by mail
        // readers: its names are read too. A superset reading: it adds
        // names, and notes nothing unchecked but a limit.
        let eml = names
            .iter()
            .chain(&location)
            .any(|n| self::readings(n).any(|r| extension(r).as_deref() == Some("eml")));
        if self.hints < MAX_NESTING {
            for data in &readings {
                if eml || starts_with_field(data) {
                    self.as_message(data, eml)?;
                }
            }
        }
        Ok(())
    }

    /// `data` read as a message, for its names (see [`Scanner::node`]):
    /// when `named` says it is one, or its body has a MIME structure.
    fn as_message(&mut self, data: &[u8], named: bool) -> Flow {
        // Parsing reads it: charged like a search, before it runs.
        if let Err(fail) = self.budget.search(data.len()) {
            return self.fail(&[], fail);
        }
        let (meta, _, records) = crate::parse_checked(data);
        let _parsed = cost::Held::new(parsed_bytes(&meta, records));
        if !named && !meta.body.is_multipart() && meta.body.nested.is_none() {
            return Ok(());
        }
        self.hints += 1;
        let flow = self.node(data, &meta.body);
        self.hints -= 1;
        flow
    }

    /// What a file holds (rule 2): ZIP headers anywhere in it, and with
    /// passwords mattering a RAR or 7z signature in its first MiB. What
    /// names, type or first bytes `claimed` and cannot be read, whichever
    /// kind of those claimed, cannot be checked; what nothing claimed and holds nothing is clean. `depth`
    /// is 0 for an attachment.
    fn contents(
        &mut self,
        path: &[String],
        data: &[u8],
        claimed: Claims,
        depth: usize,
        origin: zip::Origin,
    ) -> Flow {
        // Empty, it holds nothing, whatever it claims.
        if data.is_empty() {
            return Ok(());
        }
        match zip::Archive::read(data, &mut self.budget, &mut self.ledger, origin) {
            Ok(archive) => self.zip(path, &archive, depth)?,
            Err(Fail::Unreadable) if claimed.zip => self.unchecked(path),
            Err(Fail::Unreadable) => {}
            Err(Fail::Limit) => return self.fail(path, Fail::Limit),
        }
        if !self.blocks_encrypted() {
            return Ok(());
        }
        for (kind, magic) in [(Kind::Rar, RAR_MAGIC), (Kind::SevenZ, SEVENZ_MAGIC)] {
            let starts = match find_signatures(data, magic, &mut self.budget) {
                Ok(starts) => starts,
                Err(fail) => return self.fail(path, fail),
            };
            // Each place is tried, a damaged one first included; a
            // password anywhere refuses.
            let mut opened = false;
            for start in starts {
                let read = match kind {
                    Kind::Rar => rar::encrypted(&data[start..], &mut self.budget),
                    _ => sevenz::encrypted(&data[start..], &mut self.budget),
                };
                match read {
                    Ok(true) => {
                        return Err(Halt::Refused(Refusal::new(
                            RefusalKind::Encrypted,
                            path.to_vec(),
                        )));
                    }
                    Ok(false) => opened = true,
                    // A 7z anywhere is one a reader may open (rule 2:
                    // structure no reader here follows only adds): when
                    // its CRCs say it is whole, as 7-Zip checks before it
                    // opens one, and this scan cannot read it through, it
                    // could hide a password (rule 4). A signature no
                    // reader can open past holds no file.
                    Err(Fail::Unreadable) if kind == Kind::SevenZ => {
                        match sevenz::intact(&data[start..], &mut self.budget) {
                            Ok(true) => self.unchecked(path),
                            Ok(false) => {}
                            Err(fail) => return self.fail(path, fail),
                        }
                    }
                    Err(Fail::Unreadable) => {}
                    Err(fail) => return self.fail(path, fail),
                }
            }
            // What is claimed to be an archive must be one.
            if !opened && claimed.has(kind) {
                self.unchecked(path);
            }
        }
        Ok(())
    }

    /// A ZIP's entries: their names, their encryption, and the archives in
    /// them, opened to [`MAX_NESTING`] levels. Every entry's names are
    /// checked, and every entry's encryption counts, whether or not a
    /// reader this scan models follows it: readers skip junk, read deflate
    /// streams past signatures in them, and find what this scan does not
    /// (rule 2: structure no reader follows may add, never take away). Only
    /// a listed entry (one a reader follows) is claimed to be an archive;
    /// an entry that is not listed is opened when its bytes hold an
    /// archive, and what that holds counts as anywhere else.
    fn zip(&mut self, path: &[String], archive: &zip::Archive<'_>, depth: usize) -> Flow {
        for entry in &archive.entries {
            for name in &entry.names {
                self.check(path, name)?;
            }
        }
        let encrypted = archive.entries.iter().any(|e| e.encrypted);
        if self.blocks_encrypted() && encrypted {
            return Err(Halt::Refused(Refusal::new(
                RefusalKind::Encrypted,
                path.to_vec(),
            )));
        }
        for entry in &archive.entries {
            let inner = within(path, entry.names.first().map_or("", String::as_str));
            if entry.encrypted {
                // Refused above when passwords matter; otherwise accepted
                // unseen, by the administrator's choice.
                continue;
            }
            // An AppleDouble file is metadata: whatever its name or bytes
            // say, it claims no archive, but what it holds is swept for
            // names like any other bytes.
            // So for each name, and each reading of one (rule 1): one takes
            // away no other's claim.
            let each = || entry.names.iter().flat_map(|n| readings(n));
            let only_apple = each().all(apple_double);
            let head = match archive.extract(entry, Some(MAGIC_LEN), &mut self.budget) {
                Ok(head) => head,
                // Only an entry a central header lists can miss its data
                // (a streamed one whose data runs past the end was cut
                // short); a directory entry has none to miss, and in a
                // piece of a split archive the data may go on in the next
                // piece.
                Err(Fail::Unreadable)
                    if !entry.central
                        || only_apple
                        || archive.is_piece()
                        || each().all(|n| n.ends_with('/')) =>
                {
                    continue;
                }
                Err(fail) => {
                    self.fail(&inner, fail)?;
                    continue;
                }
            };
            let apple_bytes = head.starts_with(APPLE_DOUBLE);
            let mut claimed = Claims::default();
            if !only_apple && !apple_bytes {
                let names = each().filter(|n| !apple_double(n));
                claimed.extend(names.filter_map(kind_by_reading));
                claimed.extend(kind_by_bytes(&head));
            }
            let apple = apple_bytes || each().any(apple_double);
            if !claimed.any() && !apple {
                continue;
            }
            // What claims nothing is opened only for the names it holds.
            if !entry.listed {
                claimed = Claims::default();
            }
            if depth + 1 >= MAX_NESTING {
                // Deeper than rule 2 opens: a ZIP is unchecked, and so is
                // a RAR or 7z when passwords matter.
                if claimed.zip || (claimed.any() && self.blocks_encrypted()) {
                    self.unchecked(&inner);
                }
                continue;
            }
            // What it claims must be whole; what its stream gave before it
            // stopped is swept all the same, claiming nothing more: a
            // claim that fails adds "could not be checked", and takes away
            // nothing the bytes hold (review of #42).
            match archive.extract_as_far(entry, &mut self.budget) {
                Ok((content, whole)) => {
                    if !whole {
                        if claimed.any() && !archive.is_piece() {
                            self.unchecked(&inner);
                        }
                        claimed = Claims::default();
                    }
                    let _content = cost::Held::new(content.len());
                    let origin = archive
                        .stored_origin(entry)
                        .unwrap_or_else(|| self.ledger.buffer());
                    // What an entry cut short gave claims what the whole
                    // would: an archive it names or starts as must still
                    // read as one, else it is unchecked (rule 4).
                    self.contents(&inner, &content, claimed, depth + 1, origin)?;
                }
                Err(Fail::Unreadable) if !claimed.any() || archive.is_piece() => {}
                Err(fail) => self.fail(&inner, fail)?,
            }
        }
        Ok(())
    }
}

/// The parser's record of a part, and of a field, with their spare room.
const PARSER_PART: usize = 128;
const PARSER_FIELD: usize = 64;

/// What parsing a message held at most, for [`cost::Held`]: the parser's
/// record of each part and header field (`records`: how many of each),
/// which it drops once the metadata is made, and the metadata, which the
/// scan keeps while it walks the parts. A message of many short parts or
/// fields makes both many times its size (review of #42).
fn parsed_bytes(meta: &crate::MessageMeta, records: (usize, usize)) -> usize {
    fn text(text: &str) -> usize {
        cost::ALLOCATION + text.len()
    }
    fn some(value: &Option<String>) -> usize {
        value.as_deref().map_or(0, text)
    }
    fn pairs(list: &[(String, String)]) -> usize {
        cost::ALLOCATION + list.iter().map(|(a, b)| text(a) + text(b)).sum::<usize>()
    }
    fn addresses(list: &[crate::Addr]) -> usize {
        cost::ALLOCATION
            + list
                .iter()
                .map(|a| std::mem::size_of::<crate::Addr>() + some(&a.name) + some(&a.address))
                .sum::<usize>()
    }
    fn message(meta: &crate::MessageMeta) -> usize {
        let envelope = &meta.envelope;
        let lists = [
            &envelope.from,
            &envelope.sender,
            &envelope.reply_to,
            &envelope.to,
            &envelope.cc,
            &envelope.bcc,
        ];
        let groups: usize = envelope
            .groups
            .values()
            .flatten()
            .map(|g| cost::ALLOCATION + some(&g.name) + addresses(&g.members))
            .sum();
        std::mem::size_of::<crate::MessageMeta>()
            + some(&envelope.date)
            + some(&envelope.subject)
            + some(&envelope.in_reply_to)
            + some(&envelope.message_id)
            + lists.into_iter().map(|l| addresses(l)).sum::<usize>()
            + groups
            + node(&meta.body)
    }
    fn node(part: &crate::BodyNode) -> usize {
        std::mem::size_of::<crate::BodyNode>()
            + text(&part.media_type)
            + text(&part.media_subtype)
            + pairs(&part.params)
            + some(&part.content_id)
            + some(&part.description)
            + some(&part.encoding)
            + part
                .disposition
                .as_ref()
                .map_or(0, |(kind, params)| text(kind) + pairs(params))
            + part.language.iter().map(|l| text(l)).sum::<usize>()
            + some(&part.location)
            + part.children.iter().map(node).sum::<usize>()
            + part.nested.as_deref().map_or(0, message)
    }
    let (parts, fields) = records;
    PARSER_PART * parts + PARSER_FIELD * fields + message(meta)
}

/// Whether `data` starts with a header field (`name:`, the name printable
/// ASCII), as a message does.
fn starts_with_field(data: &[u8]) -> bool {
    let line = &data[..data.len().min(1000)];
    let line = line.split(|&b| b == b'\n').next().unwrap_or_default();
    line.iter()
        .position(|&b| b == b':')
        .is_some_and(|colon| colon > 0 && line[..colon].iter().all(u8::is_ascii_graphic))
}

/// The first bytes of an AppleDouble file (RFC 1740): resource forks and
/// Finder data a Mac writes next to a file, never an archive.
const APPLE_DOUBLE: &[u8] = b"\x00\x05\x16\x07";

/// Whether a ZIP entry's name is an AppleDouble file's: `._name`, or
/// anything under `__MACOSX/`.
fn apple_double(name: &str) -> bool {
    let last = name.rsplit(['/', '\\']).next().unwrap_or(name);
    last.starts_with("._") || name.starts_with("__MACOSX/")
}

/// The names mail-parser reads for the part: each `filename` of its
/// disposition and each `name` of its type, decoded its way.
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
