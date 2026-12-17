//! Just enough of ZIP (APPNOTE 6.3) to list an archive's entries, tell
//! which are encrypted and extract one: the central directory, ZIP64, the
//! Info-ZIP Unicode path, stored and deflated data.
//!
//! The central directory is what extractors list, so it is read first and
//! found from the end, which also finds archives with data in front (a
//! self-extractor). Each entry's local header is read too, for readers
//! that stream the archive from the start and use the names there.

use flate2::read::DeflateDecoder;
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
/// Compression method 99: WinZip AES, which sets bit 0 too.
const METHOD_AES: u16 = 99;
const METHOD_STORED: u16 = 0;
const METHOD_DEFLATED: u16 = 8;
const EXTRA_ZIP64: u16 = 0x0001;
const EXTRA_UNICODE_PATH: u16 = 0x7075;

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

/// One entry of the central directory.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Entry {
    /// The central directory's name, then the Unicode path and the local
    /// header's name when they differ from it.
    pub names: Vec<String>,
    pub encrypted: bool,
    method: u16,
    compressed: u64,
    /// Where the local header is, in the archive's own numbering.
    local: u64,
}

pub struct Archive<'a> {
    data: &'a [u8],
    /// Where the central directory starts in `data`.
    central: usize,
    /// What to add to an offset the archive gives to find it in `data`:
    /// the length of whatever is in front of the archive.
    shift: u64,
}

impl<'a> Archive<'a> {
    /// The archive, if an end of central directory record is found and
    /// leads to a central directory.
    pub fn open(data: &'a [u8]) -> Option<Self> {
        let eocd = find_eocd(data)?;
        let mut size = u64::from(u32_at(data, eocd + 12)?);
        let mut offset = u64::from(u32_at(data, eocd + 16)?);
        // Where the directory would end if nothing were in front: the
        // record that follows it.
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
        let central = usize::try_from(start).ok()?;
        if size > 0 && !has(data, central, CENTRAL) {
            return None;
        }
        Some(Self {
            data,
            central,
            shift,
        })
    }

    /// The entries, in directory order, until one cannot be read.
    pub fn entries(&self) -> impl Iterator<Item = Entry> + '_ {
        let mut at = self.central;
        std::iter::from_fn(move || {
            let (entry, next) = self.entry(at)?;
            at = next;
            Some(entry)
        })
    }

    fn entry(&self, at: usize) -> Option<(Entry, usize)> {
        let data = self.data;
        if !has(data, at, CENTRAL) {
            return None;
        }
        let flags = u16_at(data, at + 8)?;
        let method = u16_at(data, at + 10)?;
        let mut compressed = u64::from(u32_at(data, at + 20)?);
        let mut uncompressed = u64::from(u32_at(data, at + 24)?);
        let name_len = usize::from(u16_at(data, at + 28)?);
        let extra_len = usize::from(u16_at(data, at + 30)?);
        let comment_len = usize::from(u16_at(data, at + 32)?);
        let mut local = u64::from(u32_at(data, at + 42)?);
        let name_at = at + CENTRAL_LEN;
        let extra_at = name_at + name_len;
        let next = extra_at + extra_len + comment_len;
        let name = data.get(name_at..extra_at)?;
        let extra = data.get(extra_at..extra_at + extra_len)?;

        let mut names = vec![String::from_utf8_lossy(name).into_owned()];
        for (id, field) in extra_fields(extra) {
            match id {
                EXTRA_ZIP64 => {
                    // Only the fields whose 32-bit value is saturated are
                    // there, in this order (APPNOTE 4.5.3).
                    let mut values = field
                        .as_chunks::<8>()
                        .0
                        .iter()
                        .map(|c| u64::from_le_bytes(*c));
                    for value in [&mut uncompressed, &mut compressed, &mut local] {
                        if *value == u64::from(u32::MAX) {
                            match values.next() {
                                Some(v) => *value = v,
                                None => break,
                            }
                        }
                    }
                }
                // Version 1, the CRC of the header's name, then the name.
                EXTRA_UNICODE_PATH if field.len() > 5 && field[0] == 1 => {
                    let unicode = String::from_utf8_lossy(&field[5..]).into_owned();
                    if !names.contains(&unicode) {
                        names.push(unicode);
                    }
                }
                _ => {}
            }
        }
        let mut encrypted = flags & FLAG_ENCRYPTED != 0 || method == METHOD_AES;
        if let Some(header) = self.local_header(local) {
            let flags = u16_at(data, header + 6)?;
            encrypted |= flags & FLAG_ENCRYPTED != 0;
            let len = usize::from(u16_at(data, header + 26)?);
            if let Some(name) = data.get(header + LOCAL_LEN..header + LOCAL_LEN + len) {
                let name = String::from_utf8_lossy(name).into_owned();
                if !names.contains(&name) {
                    names.push(name);
                }
            }
        }
        let entry = Entry {
            names,
            encrypted,
            method,
            compressed,
            local,
        };
        Some((entry, next))
    }

    /// Where the entry's local header is in `data`, if one is there.
    fn local_header(&self, local: u64) -> Option<usize> {
        let at = usize::try_from(local.checked_add(self.shift)?).ok()?;
        has(self.data, at, LOCAL).then_some(at)
    }

    /// The entry's first `limit` bytes, or fewer if it is shorter, and the
    /// bytes inflated to get them. Empty when it cannot be read: encrypted,
    /// another method, damaged.
    pub fn extract(&self, entry: &Entry, limit: usize) -> (Vec<u8>, usize) {
        let Some(compressed) = self.compressed(entry) else {
            return (Vec::new(), 0);
        };
        match entry.method {
            METHOD_STORED => (compressed[..compressed.len().min(limit)].to_vec(), 0),
            METHOD_DEFLATED => {
                let mut out = Vec::new();
                let read = DeflateDecoder::new(compressed)
                    .take(u64::try_from(limit).unwrap_or(u64::MAX))
                    .read_to_end(&mut out);
                let spent = out.len();
                match read {
                    Ok(_) => (out, spent),
                    // Damaged, or ends early: what came out still counts
                    // as work, and is not the entry.
                    Err(_) => (Vec::new(), spent),
                }
            }
            _ => (Vec::new(), 0),
        }
    }

    fn compressed(&self, entry: &Entry) -> Option<&'a [u8]> {
        if entry.encrypted {
            return None;
        }
        let header = self.local_header(entry.local)?;
        let name_len = usize::from(u16_at(self.data, header + 26)?);
        let extra_len = usize::from(u16_at(self.data, header + 28)?);
        let start = header + LOCAL_LEN + name_len + extra_len;
        let end = start.checked_add(usize::try_from(entry.compressed).ok()?)?;
        self.data.get(start..end)
    }
}

/// The last end of central directory record, searched for in the last
/// 64 KiB (its comment is at most 65535 bytes).
fn find_eocd(data: &[u8]) -> Option<usize> {
    let last = data.len().checked_sub(EOCD_LEN)?;
    let first = last.saturating_sub(usize::from(u16::MAX));
    (first..=last).rev().find(|&at| has(data, at, EOCD))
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
