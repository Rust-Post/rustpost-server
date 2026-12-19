//! Whether a RAR archive is protected by a password, from its block
//! headers: RAR 4 (`Rar!\x1a\x07\x00`) and RAR 5 (`Rar!\x1a\x07\x01\x00`).
//! Nothing is decompressed. The headers are walked to the end of the
//! archive: one that cannot be walked is `Unreadable`, never "clean".

use super::{Budget, Fail};

const RAR4: &[u8] = b"Rar!\x1a\x07\x00";
const RAR5: &[u8] = b"Rar!\x1a\x07\x01\x00";

/// RAR 4 block types and flags (RAR 4 technote).
const RAR4_MAIN: u8 = 0x73;
const RAR4_FILE: u8 = 0x74;
const RAR4_END: u8 = 0x7b;
/// Main header: the block headers are encrypted.
const RAR4_MAIN_PASSWORD: u16 = 0x0080;
/// File header: the file is encrypted.
const RAR4_FILE_PASSWORD: u16 = 0x0004;
/// File header: high 32 bits of the sizes follow.
const RAR4_FILE_LARGE: u16 = 0x0100;
/// Any block: ADD_SIZE follows the header and counts data after it.
const RAR4_LONG_BLOCK: u16 = 0x8000;
/// The smallest block header.
const RAR4_HEADER: u64 = 7;

/// RAR 5 header types and fields (RAR 5.0 archive format).
const RAR5_FILE: u64 = 2;
const RAR5_SERVICE: u64 = 3;
const RAR5_ENCRYPTION: u64 = 4;
const RAR5_END: u64 = 5;
const RAR5_HAS_EXTRA: u64 = 0x0001;
const RAR5_HAS_DATA: u64 = 0x0002;
/// Extra record of file and service headers: the file is encrypted.
const RAR5_RECORD_ENCRYPTION: u64 = 0x01;

/// Whether the archive has encrypted headers or files. Every header read
/// counts against the entry budget.
pub fn encrypted(data: &[u8], budget: &mut Budget) -> Result<bool, Fail> {
    if let Some(rest) = data.strip_prefix(RAR5) {
        rar5(rest, budget)
    } else if let Some(rest) = data.strip_prefix(RAR4) {
        rar4(rest, budget)
    } else {
        Err(Fail::Unreadable)
    }
}

fn u16_at(data: &[u8], at: usize) -> Result<u16, Fail> {
    let bytes = data
        .get(at..at.checked_add(2).ok_or(Fail::Unreadable)?)
        .ok_or(Fail::Unreadable)?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn u32_at(data: &[u8], at: usize) -> Result<u32, Fail> {
    let bytes = data
        .get(at..at.checked_add(4).ok_or(Fail::Unreadable)?)
        .ok_or(Fail::Unreadable)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// `at + by`, an offset in `data`'s numbering, or `Unreadable` when it
/// overflows.
fn advance(at: usize, by: u64) -> Result<usize, Fail> {
    u64::try_from(at)
        .ok()
        .and_then(|at| at.checked_add(by))
        .and_then(|next| usize::try_from(next).ok())
        .ok_or(Fail::Unreadable)
}

fn rar4(data: &[u8], budget: &mut Budget) -> Result<bool, Fail> {
    let mut at = 0usize;
    let mut blocks = 0usize;
    // The archive may end without an end block, or with bytes after its
    // last block that are no block (a cut download, a tool's padding):
    // unrar lists what came before, so once one block was read, a block
    // that cannot be read ends the archive. A first block that cannot be
    // read is no archive.
    while at < data.len() {
        budget.entries(1)?;
        match rar4_block(data, at) {
            Rar4Block::Encrypted => return Ok(true),
            Rar4Block::End => return Ok(false),
            Rar4Block::Next(next) => {
                blocks += 1;
                at = next;
            }
            Rar4Block::Broken if blocks > 0 => return Ok(false),
            Rar4Block::Broken => return Err(Fail::Unreadable),
        }
    }
    // A signature and nothing after it: no block was read, no archive.
    if blocks == 0 {
        return Err(Fail::Unreadable);
    }
    Ok(false)
}

enum Rar4Block {
    Encrypted,
    End,
    /// Where the next block starts.
    Next(usize),
    /// Not a block: out of shape, or past the end of the bytes.
    Broken,
}

fn rar4_block(data: &[u8], at: usize) -> Rar4Block {
    // HEAD_CRC (2), HEAD_TYPE (1), HEAD_FLAGS (2), HEAD_SIZE (2).
    let (Some(&kind), Ok(flags), Ok(size)) =
        (data.get(at + 2), u16_at(data, at + 3), u16_at(data, at + 5))
    else {
        return Rar4Block::Broken;
    };
    let size = u64::from(size);
    match kind {
        RAR4_MAIN if flags & RAR4_MAIN_PASSWORD != 0 => return Rar4Block::Encrypted,
        RAR4_FILE if flags & RAR4_FILE_PASSWORD != 0 => return Rar4Block::Encrypted,
        RAR4_END => return Rar4Block::End,
        _ => {}
    }
    if size < RAR4_HEADER {
        return Rar4Block::Broken;
    }
    // A file header's PACK_SIZE is its ADD_SIZE.
    let mut added = 0u64;
    if flags & RAR4_LONG_BLOCK != 0 || kind == RAR4_FILE {
        let Ok(low) = u32_at(data, at + 7) else {
            return Rar4Block::Broken;
        };
        added = u64::from(low);
        if kind == RAR4_FILE && flags & RAR4_FILE_LARGE != 0 {
            let Ok(high) = u32_at(data, at + 32) else {
                return Rar4Block::Broken;
            };
            added |= u64::from(high) << 32;
        }
    }
    let Some(by) = size.checked_add(added) else {
        return Rar4Block::Broken;
    };
    match advance(at, by) {
        Ok(next) if next <= data.len() => Rar4Block::Next(next),
        _ => Rar4Block::Broken,
    }
}

/// A RAR 5 variable-length integer: seven bits a byte, low first.
pub(super) fn vint(data: &[u8], at: usize) -> Result<(u64, usize), Fail> {
    let mut value = 0u64;
    for i in 0..10 {
        let byte = *data
            .get(at.checked_add(i).ok_or(Fail::Unreadable)?)
            .ok_or(Fail::Unreadable)?;
        let bits = u64::from(byte & 0x7f);
        // The tenth byte has room for one bit: more would not fit in 64.
        if i == 9 && bits > 1 {
            return Err(Fail::Unreadable);
        }
        value |= bits << (7 * i);
        if byte & 0x80 == 0 {
            return Ok((value, i + 1));
        }
    }
    Err(Fail::Unreadable)
}

fn rar5(data: &[u8], budget: &mut Budget) -> Result<bool, Fail> {
    // A signature and nothing after it: no header, no archive.
    if data.is_empty() {
        return Err(Fail::Unreadable);
    }
    let mut at = 0usize;
    while at < data.len() {
        budget.entries(1)?;
        match rar5_header(data, at, budget)? {
            Header::Encrypted => return Ok(true),
            Header::End => return Ok(false),
            Header::Next(next) => at = next,
        }
    }
    if at > data.len() {
        return Err(Fail::Unreadable);
    }
    Ok(false)
}

enum Header {
    Encrypted,
    End,
    /// Where the next header starts.
    Next(usize),
}

/// A RAR 5 header, its extra area walked record by record: charged as
/// searched before it is walked, since headers found at many signatures
/// may share one extra area as long as the attachment (review of #42).
fn rar5_header(data: &[u8], at: usize, budget: &mut Budget) -> Result<Header, Fail> {
    // CRC32 (4), header size (vint), then the header from its type on.
    let (size, n) = vint(data, advance(at, 4)?)?;
    let start = advance(at, 4)?.checked_add(n).ok_or(Fail::Unreadable)?;
    let end = advance(start, size)?;
    let header = data.get(start..end).ok_or(Fail::Unreadable)?;
    let (kind, a) = vint(header, 0)?;
    let (flags, b) = vint(header, a)?;
    let mut pos = a + b;
    let mut extra = 0u64;
    if flags & RAR5_HAS_EXTRA != 0 {
        let (value, n) = vint(header, pos)?;
        extra = value;
        pos += n;
    }
    let mut data_size = 0u64;
    if flags & RAR5_HAS_DATA != 0 {
        data_size = vint(header, pos)?.0;
    }
    match kind {
        RAR5_ENCRYPTION => return Ok(Header::Encrypted),
        RAR5_END => return Ok(Header::End),
        RAR5_FILE | RAR5_SERVICE if extra > 0 => {
            let extra = usize::try_from(extra).map_err(|_| Fail::Unreadable)?;
            let from = header.len().checked_sub(extra).ok_or(Fail::Unreadable)?;
            budget.search(extra)?;
            let mut records = &header[from..];
            while !records.is_empty() {
                let (len, n) = vint(records, 0)?;
                let record_end = advance(n, len)?;
                let record = records.get(n..record_end).ok_or(Fail::Unreadable)?;
                if vint(record, 0)?.0 == RAR5_RECORD_ENCRYPTION {
                    return Ok(Header::Encrypted);
                }
                records = &records[record_end..];
            }
        }
        _ => {}
    }
    Ok(Header::Next(advance(end, data_size)?))
}
