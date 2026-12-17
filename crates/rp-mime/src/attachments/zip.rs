//! Just enough of ZIP (APPNOTE 6.3) to list an archive's entries the way
//! every kind of extractor would, tell which are encrypted and extract
//! one: central directories, ZIP64, the Info-ZIP Unicode path, stored and
//! deflated data.
//!
//! Extractors disagree on where entries are. Those that seek read the
//! central directory found from the end (and not all pick the same end
//! record); those that stream walk the local headers from the start. So
//! every end record that leads to a directory is read, and the local
//! headers are walked too. An entry is keyed by where its local header
//! is: directory entries pointing at one header make one entry, whose
//! header is read once. Every directory entry counts against the
//! message's entry budget, and so does every header the walk finds that
//! no directory entry points at.

use super::{Budget, Fail, MAX_STUB};
use flate2::read::DeflateDecoder;
use std::collections::BTreeMap;
use std::io::Read;

const EOCD: &[u8] = b"PK\x05\x06";
const EOCD64_LOCATOR: &[u8] = b"PK\x06\x07";
const EOCD64: &[u8] = b"PK\x06\x06";
const CENTRAL: &[u8] = b"PK\x01\x02";
const LOCAL: &[u8] = b"PK\x03\x04";
const EOCD_LEN: usize = 22;
const CENTRAL_LEN: usize = 46;
const LOCAL_LEN: usize = 30;
/// General purpose flag bit 0: the entry is encrypted (APPNOTE 4.4.4).
const FLAG_ENCRYPTED: u16 = 0x0001;
/// Bit 3: sizes follow the data in a descriptor (they may be 0 here).
const FLAG_DESCRIPTOR: u16 = 0x0008;
/// Compression method 99: WinZip AES, which sets bit 0 too.
const METHOD_AES: u16 = 99;
const METHOD_STORED: u16 = 0;
const METHOD_DEFLATED: u16 = 8;
const EXTRA_ZIP64: u16 = 0x0001;
const EXTRA_UNICODE_PATH: u16 = 0x7075;
const SATURATED: u64 = u32::MAX as u64;

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    let bytes = data.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    let bytes = data.get(at..at.checked_add(8)?)?;
    Some(u64::from_le_bytes(bytes.try_into().ok()?))
}

fn has(data: &[u8], at: usize, signature: &[u8]) -> bool {
    at.checked_add(signature.len())
        .and_then(|end| data.get(at..end))
        == Some(signature)
}

/// Where `signature` next starts at or after `from`.
fn next(data: &[u8], from: usize, signature: &[u8]) -> Option<usize> {
    let rest = data.get(from..)?;
    rest.windows(signature.len())
        .position(|w| w == signature)
        .map(|i| from + i)
}

/// One entry, under every name it has.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    /// The directory's names, then the local header's (Unicode paths
    /// included); they may repeat each other.
    pub names: Vec<String>,
    pub encrypted: bool,
    method: u16,
    /// Where its compressed data starts in the archive's bytes, and how
    /// many bytes it may take; `None` when no local header was found.
    data: Option<(usize, usize)>,
}

/// What one header (directory or local) says about an entry.
struct Header {
    names: Vec<String>,
    flags: u16,
    method: u16,
    compressed: u64,
}

pub struct Archive<'a> {
    data: &'a [u8],
    pub entries: Vec<Entry>,
}

impl<'a> Archive<'a> {
    /// Every entry any directory or the local headers give. `Unreadable`
    /// when none of them can be read at all.
    pub fn read(data: &'a [u8], budget: &mut Budget) -> Result<Self, Fail> {
        let mut readable = false;
        // By where the local header is; directory entries that point
        // nowhere keep their names in `lost`.
        let mut entries: BTreeMap<usize, Entry> = BTreeMap::new();
        let mut lost = Vec::new();
        for eocd in eocd_candidates(data) {
            let Some(directory) = Directory::find(data, eocd) else {
                continue;
            };
            readable = true;
            let mut at = directory.start;
            while has(data, at, CENTRAL) {
                budget.entries(1)?;
                let Some((header, local, after)) = central(data, at) else {
                    break;
                };
                at = after;
                let local = local
                    .checked_add(directory.shift)
                    .and_then(|l| usize::try_from(l).ok());
                match local.filter(|&l| has(data, l, LOCAL)) {
                    Some(local) => {
                        // A header several directory entries point at is
                        // read once.
                        let entry = entries
                            .entry(local)
                            .or_insert_with(|| local_entry(data, local).unwrap_or_default());
                        merge(entry, header, data);
                    }
                    None => lost.push(Entry {
                        names: header.names,
                        encrypted: header.flags & FLAG_ENCRYPTED != 0
                            || header.method == METHOD_AES,
                        method: header.method,
                        data: None,
                    }),
                }
            }
        }
        // The local headers, from the first one (after a self-extractor's
        // code, if any).
        let mut at = if has(data, 0, LOCAL) {
            Some(0)
        } else {
            next(&data[..data.len().min(MAX_STUB + LOCAL.len())], 0, LOCAL)
        };
        while let Some(local) = at.filter(|&a| has(data, a, LOCAL)) {
            // A header a directory entry points at was counted there.
            if !entries.contains_key(&local) {
                budget.entries(1)?;
            }
            let Some(walked) = local_entry(data, local) else {
                break;
            };
            readable = true;
            let end = walked
                .data
                .map_or(local + LOCAL_LEN, |(start, len)| start + len);
            // Already read through a directory: the walk only moves on.
            entries.entry(local).or_insert(walked);
            at = next(data, end, LOCAL);
        }
        if !readable {
            return Err(Fail::Unreadable);
        }
        let mut list: Vec<Entry> = entries.into_values().collect();
        list.extend(lost);
        Ok(Self {
            data,
            entries: list,
        })
    }

    /// The entry's content: with `head`, its first `head` bytes or fewer;
    /// else all of it, within the budget (`Limit` past it). Every byte fed
    /// to the inflater and every byte out counts. An entry whose header is
    /// lost is `Unreadable` (the scan asks for no encrypted entry); a
    /// method this reader does not know gives an empty head and an
    /// `Unreadable` whole.
    pub fn extract(
        &self,
        entry: &Entry,
        head: Option<usize>,
        budget: &mut Budget,
    ) -> Result<Vec<u8>, Fail> {
        let Some((start, len)) = entry.data else {
            return Err(Fail::Unreadable);
        };
        let input = self
            .data
            .get(start..start.checked_add(len).ok_or(Fail::Unreadable)?)
            .ok_or(Fail::Unreadable)?;
        let cap = head.unwrap_or_else(|| budget.output_left());
        match entry.method {
            METHOD_STORED => {
                if head.is_none() && input.len() > cap {
                    return Err(Fail::Limit);
                }
                let out = &input[..input.len().min(cap)];
                budget.input(out.len())?;
                budget.output(out.len())?;
                Ok(out.to_vec())
            }
            METHOD_DEFLATED => {
                let fed = &input[..input.len().min(budget.input_left())];
                let mut inflater = DeflateDecoder::new(fed);
                let mut out = Vec::new();
                let read = (&mut inflater)
                    .take(u64::try_from(cap).unwrap_or(u64::MAX).saturating_add(1))
                    .read_to_end(&mut out);
                let consumed = usize::try_from(inflater.total_in()).unwrap_or(usize::MAX);
                budget.input(consumed)?;
                budget.output(out.len())?;
                // Out of input budget before the data ended.
                let starved = fed.len() < input.len() && consumed >= fed.len();
                match head {
                    Some(n) if out.len() >= n => {
                        out.truncate(n);
                        Ok(out)
                    }
                    _ if starved => Err(Fail::Limit),
                    Some(_) => Ok(out),
                    None if out.len() > cap => Err(Fail::Limit),
                    None if read.is_err() => Err(Fail::Unreadable),
                    None => Ok(out),
                }
            }
            _ if head.is_some() => Ok(Vec::new()),
            _ => Err(Fail::Unreadable),
        }
    }
}

/// Adds what a directory header says to an entry: its names, its
/// encryption, and its sizes, which a directory knows better than a local
/// header with a descriptor.
fn merge(entry: &mut Entry, header: Header, data: &[u8]) {
    let local_names = std::mem::take(&mut entry.names);
    entry.names.extend(header.names);
    entry.names.extend(local_names);
    entry.encrypted |= header.flags & FLAG_ENCRYPTED != 0 || header.method == METHOD_AES;
    entry.method = header.method;
    if let Some((start, _)) = entry.data
        && let Ok(len) = usize::try_from(header.compressed)
        && start.checked_add(len).is_some_and(|end| end <= data.len())
    {
        entry.data = Some((start, len));
    }
}

/// The end of central directory records, last first, in the last 64 KiB
/// (a comment is at most 65535 bytes).
fn eocd_candidates(data: &[u8]) -> impl Iterator<Item = usize> + '_ {
    let last = data.len().checked_sub(EOCD_LEN);
    let first = last.map_or(0, |l| l.saturating_sub(usize::from(u16::MAX)));
    last.into_iter()
        .flat_map(move |last| (first..=last).rev())
        .filter(move |&at| has(data, at, EOCD))
}

/// A central directory an end record leads to.
struct Directory {
    start: usize,
    /// What to add to the archive's offsets to find them in the bytes:
    /// the length of whatever is in front of the archive.
    shift: u64,
}

impl Directory {
    fn find(data: &[u8], eocd: usize) -> Option<Self> {
        let mut size = u64::from(u32_at(data, eocd + 12)?);
        let mut offset = u64::from(u32_at(data, eocd + 16)?);
        // The directory ends where the record that follows it starts.
        let mut end = eocd;
        if let Some(locator) = eocd.checked_sub(20)
            && has(data, locator, EOCD64_LOCATOR)
        {
            let at = usize::try_from(u64_at(data, locator + 8)?).ok()?;
            // The record's offset counts from the archive's start; with
            // data in front it sits right before the locator.
            let record = if has(data, at, EOCD64) {
                Some(at)
            } else {
                (0..locator)
                    .rev()
                    .take(1 << 16)
                    .find(|&i| has(data, i, EOCD64))
            };
            if let Some(record) = record {
                size = u64_at(data, record + 40)?;
                offset = u64_at(data, record + 48)?;
                end = record;
            }
        }
        let start = u64::try_from(end).ok()?.checked_sub(size)?;
        let shift = start.checked_sub(offset)?;
        let start = usize::try_from(start).ok()?;
        (size == 0 || has(data, start, CENTRAL)).then_some(Self { start, shift })
    }
}

/// A central directory header at `at`: what it says, where its local
/// header is (in the archive's numbering), and where the next one starts.
fn central(data: &[u8], at: usize) -> Option<(Header, u64, usize)> {
    let flags = u16_at(data, at + 8)?;
    let method = u16_at(data, at + 10)?;
    let mut compressed = u64::from(u32_at(data, at + 20)?);
    let mut uncompressed = u64::from(u32_at(data, at + 24)?);
    let name_len = usize::from(u16_at(data, at + 28)?);
    let extra_len = usize::from(u16_at(data, at + 30)?);
    let comment_len = usize::from(u16_at(data, at + 32)?);
    let mut local = u64::from(u32_at(data, at + 42)?);
    let name_at = at.checked_add(CENTRAL_LEN)?;
    let extra_at = name_at.checked_add(name_len)?;
    let after = extra_at.checked_add(extra_len)?.checked_add(comment_len)?;
    let name = data.get(name_at..extra_at)?;
    let extra = data.get(extra_at..extra_at + extra_len)?;
    let mut names = vec![String::from_utf8_lossy(name).into_owned()];
    for (id, field) in extra_fields(extra) {
        match id {
            // Only the saturated fields are there, in this order
            // (APPNOTE 4.5.3).
            EXTRA_ZIP64 => {
                let mut values = field
                    .as_chunks::<8>()
                    .0
                    .iter()
                    .map(|c| u64::from_le_bytes(*c));
                for value in [&mut uncompressed, &mut compressed, &mut local] {
                    if *value == SATURATED {
                        match values.next() {
                            Some(v) => *value = v,
                            None => break,
                        }
                    }
                }
            }
            EXTRA_UNICODE_PATH => names.extend(unicode_path(field)),
            _ => {}
        }
    }
    let header = Header {
        names,
        flags,
        method,
        compressed,
    };
    Some((header, local, after))
}

/// The local header at `at` as an entry: its names, flags, method, and
/// where its data is. With a descriptor and no size, the data runs to the
/// next local header or directory.
fn local_entry(data: &[u8], at: usize) -> Option<Entry> {
    let flags = u16_at(data, at + 6)?;
    let method = u16_at(data, at + 8)?;
    let mut compressed = u64::from(u32_at(data, at + 18)?);
    let name_len = usize::from(u16_at(data, at + 26)?);
    let extra_len = usize::from(u16_at(data, at + 28)?);
    let name_at = at.checked_add(LOCAL_LEN)?;
    let extra_at = name_at.checked_add(name_len)?;
    let start = extra_at.checked_add(extra_len)?;
    let name = data.get(name_at..extra_at)?;
    let extra = data.get(extra_at..start)?;
    let mut names = vec![String::from_utf8_lossy(name).into_owned()];
    for (id, field) in extra_fields(extra) {
        match id {
            // Both sizes are there, uncompressed first (APPNOTE 4.5.3).
            EXTRA_ZIP64 if compressed == SATURATED => {
                compressed = u64_at(field, 8)?;
            }
            EXTRA_UNICODE_PATH => names.extend(unicode_path(field)),
            _ => {}
        }
    }
    let len = if flags & FLAG_DESCRIPTOR != 0 && compressed == 0 {
        let end = [LOCAL, CENTRAL]
            .iter()
            .filter_map(|sig| next(data, start, sig))
            .min()
            .unwrap_or(data.len());
        end - start
    } else {
        usize::try_from(compressed).ok()?
    };
    let fits = start.checked_add(len).is_some_and(|end| end <= data.len());
    Some(Entry {
        names,
        encrypted: flags & FLAG_ENCRYPTED != 0 || method == METHOD_AES,
        method,
        data: fits.then_some((start, len)),
    })
}

/// The name of an Info-ZIP Unicode path field: a version, the CRC of the
/// header's name, then the name. Any version is read: one more name can
/// only refuse more.
fn unicode_path(field: &[u8]) -> Option<String> {
    field
        .get(5..)
        .map(|name| String::from_utf8_lossy(name).into_owned())
}

/// The extra field's records: (header id, data).
fn extra_fields(mut extra: &[u8]) -> impl Iterator<Item = (u16, &[u8])> {
    std::iter::from_fn(move || {
        let id = u16_at(extra, 0)?;
        let len = usize::from(u16_at(extra, 2)?);
        let field = extra.get(4..4 + len)?;
        extra = &extra[4 + len..];
        Some((id, field))
    })
}
