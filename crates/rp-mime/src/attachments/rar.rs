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
    // The archive may end without an end block, after a whole block.
    while at < data.len() {
        budget.entries(1)?;
        // HEAD_CRC (2), HEAD_TYPE (1), HEAD_FLAGS (2), HEAD_SIZE (2).
        let kind = *data.get(at + 2).ok_or(Fail::Unreadable)?;
        let flags = u16_at(data, at + 3)?;
        let size = u64::from(u16_at(data, at + 5)?);
        match kind {
            RAR4_MAIN if flags & RAR4_MAIN_PASSWORD != 0 => return Ok(true),
            RAR4_FILE if flags & RAR4_FILE_PASSWORD != 0 => return Ok(true),
            RAR4_END => return Ok(false),
            _ => {}
        }
        if size < RAR4_HEADER {
            return Err(Fail::Unreadable);
        }
        // A file header's PACK_SIZE is its ADD_SIZE.
        let mut added = 0u64;
        if flags & RAR4_LONG_BLOCK != 0 || kind == RAR4_FILE {
            added = u64::from(u32_at(data, at + 7)?);
            if kind == RAR4_FILE && flags & RAR4_FILE_LARGE != 0 {
                added |= u64::from(u32_at(data, at + 32)?) << 32;
            }
        }
        let by = size.checked_add(added).ok_or(Fail::Unreadable)?;
        at = advance(at, by)?;
    }
    // Past the end: the last block claimed more than there is.
    if at > data.len() {
        return Err(Fail::Unreadable);
    }
    Ok(false)
}

/// A RAR 5 variable-length integer: seven bits a byte, low first.
fn vint(data: &[u8], at: usize) -> Result<(u64, usize), Fail> {
    let mut value = 0u64;
    for i in 0..10 {
        let byte = *data
            .get(at.checked_add(i).ok_or(Fail::Unreadable)?)
            .ok_or(Fail::Unreadable)?;
        value |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Ok((value, i + 1));
        }
    }
    Err(Fail::Unreadable)
}

fn rar5(data: &[u8], budget: &mut Budget) -> Result<bool, Fail> {
    let mut at = 0usize;
    while at < data.len() {
        budget.entries(1)?;
        match rar5_header(data, at)? {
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

fn rar5_header(data: &[u8], at: usize) -> Result<Header, Fail> {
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
