//! Whether a RAR archive is protected by a password, from its block
//! headers: RAR 4 (`Rar!\x1a\x07\x00`) and RAR 5 (`Rar!\x1a\x07\x01\x00`).
//! Nothing is decompressed.

use super::MAX_ENTRIES;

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

/// RAR 5 header types and fields (RAR 5.0 archive format).
const RAR5_FILE: u64 = 2;
const RAR5_SERVICE: u64 = 3;
const RAR5_ENCRYPTION: u64 = 4;
const RAR5_END: u64 = 5;
const RAR5_HAS_EXTRA: u64 = 0x0001;
const RAR5_HAS_DATA: u64 = 0x0002;
/// Extra record of file and service headers: the file is encrypted.
const RAR5_RECORD_ENCRYPTION: u64 = 0x01;

/// Whether the archive has encrypted headers or files. A damaged archive
/// is read up to the damage.
pub fn encrypted(data: &[u8]) -> bool {
    if let Some(rest) = data.strip_prefix(RAR5) {
        rar5(rest)
    } else if let Some(rest) = data.strip_prefix(RAR4) {
        rar4(rest)
    } else {
        false
    }
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*data.get(at)?, *data.get(at + 1)?]))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    let bytes = data.get(at..at.checked_add(4)?)?;
    Some(u32::from_le_bytes(bytes.try_into().ok()?))
}

fn rar4(data: &[u8]) -> bool {
    let mut at = 0usize;
    for _ in 0..MAX_ENTRIES {
        // HEAD_CRC (2), HEAD_TYPE (1), HEAD_FLAGS (2), HEAD_SIZE (2).
        let (Some(&kind), Some(flags), Some(size)) =
            (data.get(at + 2), u16_at(data, at + 3), u16_at(data, at + 5))
        else {
            return false;
        };
        match kind {
            RAR4_MAIN if flags & RAR4_MAIN_PASSWORD != 0 => return true,
            RAR4_FILE if flags & RAR4_FILE_PASSWORD != 0 => return true,
            RAR4_END => return false,
            _ => {}
        }
        let size = u64::from(size);
        if size < 7 {
            return false;
        }
        // A file header's PACK_SIZE is its ADD_SIZE.
        let mut added = 0u64;
        if flags & RAR4_LONG_BLOCK != 0 || kind == RAR4_FILE {
            let Some(low) = u32_at(data, at + 7) else {
                return false;
            };
            added = u64::from(low);
            if kind == RAR4_FILE && flags & RAR4_FILE_LARGE != 0 {
                let Some(high) = u32_at(data, at + 32) else {
                    return false;
                };
                added |= u64::from(high) << 32;
            }
        }
        let next = u64::try_from(at)
            .ok()
            .and_then(|at| at.checked_add(size)?.checked_add(added))
            .and_then(|next| usize::try_from(next).ok());
        match next {
            Some(next) if next < data.len() => at = next,
            _ => return false,
        }
    }
    false
}

/// A RAR 5 variable-length integer: seven bits a byte, low first.
fn vint(data: &[u8], at: usize) -> Option<(u64, usize)> {
    let mut value = 0u64;
    for i in 0..10 {
        let byte = *data.get(at + i)?;
        value |= u64::from(byte & 0x7f) << (7 * i);
        if byte & 0x80 == 0 {
            return Some((value, i + 1));
        }
    }
    None
}

fn rar5(data: &[u8]) -> bool {
    let mut at = 0usize;
    for _ in 0..MAX_ENTRIES {
        match rar5_header(data, at) {
            Some(Header::Encrypted) => return true,
            Some(Header::Next(next)) if next < data.len() => at = next,
            _ => return false,
        }
    }
    false
}

enum Header {
    Encrypted,
    /// Where the next header starts.
    Next(usize),
}

fn rar5_header(data: &[u8], at: usize) -> Option<Header> {
    // CRC32 (4), header size (vint), then the header from its type on.
    let (size, n) = vint(data, at + 4)?;
    let start = at + 4 + n;
    let end = start.checked_add(usize::try_from(size).ok()?)?;
    let header = data.get(start..end)?;
    let (kind, a) = vint(header, 0)?;
    let (flags, b) = vint(header, a)?;
    let mut pos = a + b;
    let mut extra = 0;
    if flags & RAR5_HAS_EXTRA != 0 {
        let (value, n) = vint(header, pos)?;
        extra = usize::try_from(value).ok()?;
        pos += n;
    }
    let mut data_size = 0;
    if flags & RAR5_HAS_DATA != 0 {
        let (value, _) = vint(header, pos)?;
        data_size = usize::try_from(value).ok()?;
    }
    match kind {
        RAR5_ENCRYPTION => return Some(Header::Encrypted),
        RAR5_END => return None,
        RAR5_FILE | RAR5_SERVICE if extra > 0 => {
            let mut records = header.get(header.len().checked_sub(extra)?..)?;
            while !records.is_empty() {
                let (len, n) = vint(records, 0)?;
                let record = records.get(n..n.checked_add(usize::try_from(len).ok()?)?)?;
                let (record_type, _) = vint(record, 0)?;
                if record_type == RAR5_RECORD_ENCRYPTION {
                    return Some(Header::Encrypted);
                }
                records = &records[n + record.len()..];
            }
        }
        _ => {}
    }
    end.checked_add(data_size).map(Header::Next)
}
