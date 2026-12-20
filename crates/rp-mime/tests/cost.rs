//! The scan's cost is bounded by the size of the message (docs/
//! attachments.md 4). Adversarial messages of several sizes are scanned,
//! and for each the test asserts
//!
//! - the most memory the scan holds at once <= `MEMORY_PER_BYTE` x size +
//!   `MEMORY_FIXED`, as the scan counts its own buffers (`take_peak_held`:
//!   names, decoded readings, extracted entries; the workspace forbids the
//!   unsafe code a counting global allocator needs), and
//! - work counted by the scan (`take_work`: bytes read, compared, searched
//!   or written, and tables set up) <= `WORK_PER_BYTE` x size +
//!   `WORK_FIXED`.
//!
//! The scan's own count of what it holds is checked against what the
//! process really holds: [`the_scan_costs_what_it_counts`] runs each
//! message's scan in a child process and reads its peak resident memory
//! from the operating system.
//!
//! No clock is read. The fixed parts are what section 4's limits allow
//! whatever the size; the parts per byte are what the readings of rule 2
//! multiply a message by. Work that grows faster than the message, or that
//! no limit charges, passes these lines at some size: the sizes run up to
//! 1 MiB, smaller first, and a generator that fails at one size is not run
//! at the larger ones.

use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rp_mime::attachments::{
    MAX_INFLATED, MAX_INFLATED_TOTAL, MAX_INPUT_TOTAL, MAX_NAME_BYTES, MAX_NESTING, MAX_SEARCHED,
    Policy, scan, take_peak_held, take_work,
};
use std::io::Write;

const MIB: usize = 1 << 20;
/// Copies of the message the scan holds at once: a part's decoded
/// readings (up to five for quoted-printable), the names its header gives
/// in every reading (two line splits, two fold readings, two encoded-word
/// readings), and what archives list.
const MEMORY_PER_BYTE: usize = 32;
/// What the limits allow whatever the size: one decompressed archive per
/// level of nesting at once, and the names kept (twice: the list and the
/// set that drops duplicates), with room to spare.
const MEMORY_FIXED: usize = MAX_INFLATED * MAX_NESTING + 2 * MAX_NAME_BYTES + 32 * MIB;
/// Passes over the message: parsing, decoding, the sweeps of each reading.
const WORK_PER_BYTE: usize = 64;
/// What the limits let the scan do whatever the size: every byte searched,
/// decompressed and fed to a decoder.
const WORK_FIXED: usize = MAX_SEARCHED + MAX_INFLATED_TOTAL + MAX_INPUT_TOTAL + 64 * MIB;

fn message(parts: &[String]) -> Vec<u8> {
    let mut out = String::from(
        "From: a@example.org\r\nTo: b@example.org\r\nSubject: s\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=b0\r\n\r\n--b0\r\nContent-Type: text/plain\r\n\r\n\
         hello\r\n",
    );
    for part in parts {
        out.push_str("--b0\r\n");
        out.push_str(part);
        out.push_str("\r\n");
    }
    out.push_str("--b0--\r\n");
    out.into_bytes()
}

fn base64_lines(data: &[u8]) -> String {
    let encoded = STANDARD.encode(data);
    let lines: Vec<&str> = encoded
        .as_bytes()
        .chunks(76)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    lines.join("\r\n")
}

fn attachment(name: &str, data: &[u8]) -> String {
    format!(
        "Content-Type: application/octet-stream; name=\"{name}\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{}",
        base64_lines(data)
    )
}

/// Bytes of raw data that fill a base64 part of a message of `size`.
fn raw_for(size: usize) -> usize {
    size * 3 / 4 - 512
}

/// ZIP headers every 30 (or 46) bytes, each naming the same long run of
/// bytes after them: names overlap.
fn zip_names(size: usize, central: bool) -> Vec<u8> {
    let blob = raw_for(size);
    let name_len = (blob / 2).min(65_535);
    let (signature, len) = if central {
        (b"PK\x01\x02", 46)
    } else {
        (b"PK\x03\x04", 30)
    };
    let mut data = Vec::new();
    while data.len() + len < blob - name_len {
        let mut header = vec![0u8; len];
        header[..4].copy_from_slice(signature);
        let at = if central { 28 } else { 26 };
        header[at..at + 2].copy_from_slice(&(name_len as u16).to_le_bytes());
        data.extend_from_slice(&header);
    }
    data.resize(blob, b'A');
    message(&[attachment("a.bin", &data)])
}

fn encoded_words(size: usize) -> Vec<u8> {
    let value = "=?a?q?x".repeat(raw_for(size) / 7);
    message(&[format!(
        "Content-Type: application/octet-stream; name=\"{value}\"\r\n\r\nhi"
    )])
}

fn many_names(size: usize) -> Vec<u8> {
    let mut value = String::new();
    let mut i = 0;
    while value.len() < raw_for(size) {
        value.push_str(&format!("name={i:x};"));
        i += 1;
    }
    message(&[format!(
        "Content-Type: application/octet-stream; {value}\r\n\r\nhi"
    )])
}

fn folds(size: usize) -> Vec<u8> {
    let mut value = String::from("a");
    while value.len() < raw_for(size) {
        value.push_str("\r\n x\rb=?u?q?c");
    }
    message(&[format!(
        "Content-Type: application/octet-stream;\r\n name=\"{value}\"\r\n\r\nhi"
    )])
}

fn quoted_printable(size: usize) -> Vec<u8> {
    let body = "P=K=03=04= \r\n".repeat(raw_for(size) / 13);
    message(&[format!(
        "Content-Type: application/octet-stream; name=\"a.bin\"\r\n\
         Content-Transfer-Encoding: quoted-printable\r\n\r\n{body}"
    )])
}

fn base64_not_canonical(size: usize) -> Vec<u8> {
    let body = "UEsD=BBQA\r\n".repeat(raw_for(size) / 11);
    message(&[format!(
        "Content-Type: application/octet-stream; name=\"a.bin\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\n{body}"
    )])
}

fn many_parts(size: usize) -> Vec<u8> {
    let part = "Content-Type: application/zip; name=\"a.zip\"\r\n\r\nPK\x03\x04".to_owned();
    let count = raw_for(size) / (part.len() + 8);
    message(&vec![part; count])
}

/// A part whose header is as many short fields as fit: each is a record
/// of the parser's.
fn many_fields(size: usize) -> Vec<u8> {
    let fields = "a:b\r\n".repeat(raw_for(size) / 5);
    message(&[format!(
        "Content-Type: application/octet-stream; name=\"a.bin\"\r\n{fields}\r\nhi"
    )])
}

/// As many empty parts as fit.
fn empty_parts(size: usize) -> Vec<u8> {
    message(&vec![String::new(); raw_for(size) / 8])
}

fn unbounded_body(size: usize) -> Vec<u8> {
    let filler = "x".repeat(raw_for(size));
    let inner = format!("Content-Type: multipart/mixed; boundary=zz\r\n\r\n{filler}");
    message(&[inner])
}

/// A ZIP holding one stored entry.
fn stored_zip(name: &str, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"PK\x03\x04");
    out.extend_from_slice(&[20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(data);
    let central = out.len() as u32;
    out.extend_from_slice(b"PK\x01\x02");
    out.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&[0; 12]);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    let central_len = out.len() as u32 - central;
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
    out.extend_from_slice(&central_len.to_le_bytes());
    out.extend_from_slice(&central.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// One stored entry, a ZIP, that many central headers of one directory
/// point at, each with its own size: each is a reading of its own.
fn readings_of_one_entry(size: usize) -> Vec<u8> {
    let inner = stored_zip("a.txt", &vec![b'a'; raw_for(size) / 2]);
    let mut out = b"PK\x03\x04\x14\x00\x00\x00\x00\x00".to_vec();
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&(inner.len() as u32).to_le_bytes());
    out.extend_from_slice(&(inner.len() as u32).to_le_bytes());
    out.extend_from_slice(&5u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(b"x.zip");
    out.extend_from_slice(&inner);
    let room = raw_for(size).saturating_sub(out.len() + 22);
    let count = (room / 51).min(inner.len());
    let mut central = Vec::new();
    for i in 0..count {
        central.extend_from_slice(b"PK\x01\x02\x14\x00\x14\x00\x00\x00\x00\x00");
        central.extend_from_slice(&[0; 8]);
        central.extend_from_slice(&((inner.len() - i) as u32).to_le_bytes());
        central.extend_from_slice(&((inner.len() - i) as u32).to_le_bytes());
        central.extend_from_slice(&5u16.to_le_bytes());
        central.extend_from_slice(&[0; 12]);
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(b"x.zip");
    }
    let offset = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0\xFF\xFF\xFF\xFF");
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    message(&[attachment("a.zip", &out)])
}

/// One stored local header of 1000 bytes and as many central headers as
/// fit, all pointing at it and named `a`: the first half with its size,
/// the second half each with a size of its own (or all agreeing).
fn central_readings(size: usize, differ: bool) -> Vec<u8> {
    let data = vec![b'x'; 1000];
    let mut out = b"PK\x03\x04\x14\x00\x00\x00\x00\x00".to_vec();
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&1000u32.to_le_bytes());
    out.extend_from_slice(&1000u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(b"a");
    out.extend_from_slice(&data);
    let count = raw_for(size).saturating_sub(out.len() + 22) / 47;
    let mut central = Vec::new();
    for i in 0..count {
        let len = if differ && i >= count / 2 {
            1000 - (i - count / 2) % 1000
        } else {
            1000
        } as u32;
        central.extend_from_slice(b"PK\x01\x02\x14\x00\x14\x00\x00\x00\x00\x00");
        central.extend_from_slice(&[0; 8]);
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&1u16.to_le_bytes());
        central.extend_from_slice(&[0; 12]);
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(b"a");
    }
    let offset = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0\xFF\xFF\xFF\xFF");
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    message(&[attachment("a.zip", &out)])
}

/// A directory of as many central headers as half the size holds, and as
/// many end records as fit, their disks alternating: each disk walks the
/// directory once.
fn alternating_disks(size: usize) -> Vec<u8> {
    end_records_of_disks(size, 2)
}

/// [`alternating_disks`] with each record on a disk of its own, up to
/// `disks` of them.
fn end_records_of_disks(size: usize, disks: u16) -> Vec<u8> {
    let mut central = Vec::new();
    while central.len() < raw_for(size) / 2 {
        central.extend_from_slice(b"PK\x01\x02\x14\x00\x14\x00\x00\x00\x00\x00");
        central.extend_from_slice(&[0; 16]);
        central.extend_from_slice(&1u16.to_le_bytes());
        central.extend_from_slice(&[0; 16]);
        central.extend_from_slice(b"a");
    }
    let mut out = central.clone();
    let mut disk = 0u16;
    while out.len() + 22 < raw_for(size) {
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&disk.to_le_bytes());
        out.extend_from_slice(&[0; 6]);
        out.extend_from_slice(&3u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        disk = (disk + 1) % disks;
    }
    message(&[attachment("a.zip", &out)])
}

/// A 7z archive whose next header is `header`.
fn seven_z(header: &[u8]) -> Vec<u8> {
    let mut out = b"7z\xbc\xaf\x27\x1c\x00\x04\0\0\0\0".to_vec();
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&(header.len() as u64).to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(header);
    out
}

/// A 7z NUMBER of at most 28 bits, in four bytes.
fn number7z(out: &mut Vec<u8>, n: u32) {
    out.push(0xE0 | (n >> 24) as u8);
    out.extend_from_slice(&n.to_le_bytes()[..3]);
}

/// Additional streams of many stored folders, each with its CRC, then as
/// many kCRC tags in their SubStreamsInfo as the size allows: each tag
/// asks which files have no CRC.
fn seven_z_crc_tags(size: usize) -> Vec<u8> {
    let folders = (raw_for(size) / 16) as u32;
    let tags = raw_for(size) / 4;
    let mut h = vec![0x01, 0x03, 0x07, 0x0B];
    number7z(&mut h, folders);
    h.push(0x00);
    for _ in 0..folders {
        h.extend_from_slice(&[0x01, 0x01, 0x00]);
    }
    h.push(0x0C);
    h.extend(std::iter::repeat_n(0x10u8, folders as usize));
    h.extend_from_slice(&[0x0A, 0x01]);
    h.extend(std::iter::repeat_n(0u8, 4 * folders as usize));
    h.extend_from_slice(&[0x00, 0x08]);
    for _ in 0..tags {
        h.extend_from_slice(&[0x0A, 0x01]);
    }
    h.extend_from_slice(&[0x00, 0x00, 0x00]);
    message(&[attachment("a.7z", &seven_z(&h))])
}

/// SubStreamsInfo of one folder holding eight files for every byte of a
/// digest bit vector that fills the size.
fn seven_z_digests(size: usize) -> Vec<u8> {
    let bytes = raw_for(size).saturating_sub(64);
    let mut h = vec![
        0x01, 0x03, 0x07, 0x0B, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0C, 0x10, 0x00,
    ];
    h.extend_from_slice(&[0x08, 0x0D]);
    number7z(&mut h, (8 * bytes) as u32);
    h.extend_from_slice(&[0x0A, 0x00]);
    h.extend(std::iter::repeat_n(0u8, bytes));
    h.extend_from_slice(&[0x00, 0x00, 0x00]);
    message(&[attachment("a.7z", &seven_z(&h))])
}

/// Main streams whose unpack info comes again and again, each time with
/// as many folders of one coder as a count allows (review of #42): a
/// reader that adds each block's folders to the last keeps them all.
fn seven_z_unpack_blocks(size: usize) -> Vec<u8> {
    let raw = raw_for(size);
    let per = (raw / 4).min(50_000) as u32;
    let mut h = vec![0x01, 0x04];
    while h.len() + 3 * per as usize + 16 < raw {
        h.extend_from_slice(&[0x07, 0x0B]);
        number7z(&mut h, per);
        h.push(0x00);
        for _ in 0..per {
            h.extend_from_slice(&[0x01, 0x00]);
        }
        h.push(0x0C);
        h.extend(std::iter::repeat_n(0x01u8, per as usize));
        h.push(0x00);
    }
    h.push(0x00);
    message(&[attachment("a.7z", &seven_z(&h))])
}

/// Main streams of as many folders as fit, each of 64 coders (the most)
/// chained by their bind pairs: four bytes of header for each coder and
/// the size of its output.
fn seven_z_coders(size: usize) -> Vec<u8> {
    let folder_len = 1 + 64 + 2 * 63;
    let folders = (raw_for(size) / (folder_len + 64)).clamp(1, 50_000) as u32;
    let mut h = vec![0x01, 0x04, 0x07, 0x0B];
    number7z(&mut h, folders);
    h.push(0x00);
    for _ in 0..folders {
        h.push(64);
        h.extend(std::iter::repeat_n(0x00u8, 64));
        for i in 0..63u8 {
            h.extend_from_slice(&[i + 1, i]);
        }
    }
    h.push(0x0C);
    h.extend(std::iter::repeat_n(0x01u8, 64 * folders as usize));
    h.extend_from_slice(&[0x00, 0x00]);
    message(&[attachment("a.7z", &seven_z(&h))])
}

/// A RAR 5 variable-length integer in four bytes, whatever its value.
fn vint4(out: &mut Vec<u8>, n: usize) {
    for i in 0..3 {
        out.push(((n >> (7 * i)) & 0x7f) as u8 | 0x80);
    }
    out.push(((n >> 21) & 0x7f) as u8);
}

/// RAR 5 signatures in the first half of a file, each with a file header
/// that runs to the end of the file, whose extra area is the same run of
/// small records after them all: each header walks it (review of #42).
fn rar5_extra_records(size: usize) -> Vec<u8> {
    const BLOCK: usize = 22;
    let raw = raw_for(size);
    let starts = raw / 2 / BLOCK;
    let records = (raw - starts * BLOCK) / 2;
    let mut data = Vec::new();
    for i in 0..starts {
        data.extend_from_slice(b"Rar!\x1a\x07\x01\x00");
        data.extend_from_slice(&[0; 4]);
        // The header, from its type to the end of the file.
        vint4(&mut data, (starts - i) * BLOCK - 16 + 2 * records);
        // A file header with an extra area: the records.
        data.extend_from_slice(&[0x02, 0x01]);
        vint4(&mut data, 2 * records);
    }
    for _ in 0..records {
        data.extend_from_slice(&[0x01, 0x00]);
    }
    message(&[attachment("a.bin", &data)])
}

/// 7z signatures in the first half of a file, each pointing at the same
/// header after them: archive properties, as many as fit.
fn seven_z_properties(size: usize) -> Vec<u8> {
    let raw = raw_for(size);
    let starts = raw / 2 / 32;
    let shared = starts * 32;
    let mut header = vec![0x01, 0x02];
    while shared + header.len() + 4 < raw {
        header.extend_from_slice(&[0x19, 0x00]);
    }
    header.extend_from_slice(&[0x00, 0x00]);
    let mut data = Vec::new();
    for i in 0..starts {
        data.extend_from_slice(b"7z\xbc\xaf\x27\x1c\x00\x04\0\0\0\0");
        data.extend_from_slice(&((shared - 32 * i - 32) as u64).to_le_bytes());
        data.extend_from_slice(&(header.len() as u64).to_le_bytes());
        data.extend_from_slice(&[0; 4]);
    }
    data.extend_from_slice(&header);
    message(&[attachment("a.bin", &data)])
}

/// 7z signatures in the first half of a file, each with an encoded header
/// that stores its header in the same packed stream after them all: each
/// unpacks it and reads what it unpacked.
fn seven_z_unpacked_again(size: usize) -> Vec<u8> {
    const BLOCK: usize = 32 + 27;
    let raw = raw_for(size);
    let starts = raw / 2 / BLOCK;
    let shared = starts * BLOCK;
    let mut header = vec![0x01, 0x02];
    while shared + header.len() + 4 < raw {
        header.extend_from_slice(&[0x19, 0x00]);
    }
    header.extend_from_slice(&[0x00, 0x00]);
    let mut data = Vec::new();
    for i in 0..starts {
        // The packed stream, from the end of this signature header.
        let pack_pos = (shared - BLOCK * i - 32) as u32;
        let mut encoded = vec![0x17, 0x06];
        number7z(&mut encoded, pack_pos);
        encoded.extend_from_slice(&[0x01, 0x09]);
        number7z(&mut encoded, header.len() as u32);
        encoded.extend_from_slice(&[0x00, 0x07, 0x0B, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0C]);
        number7z(&mut encoded, header.len() as u32);
        encoded.extend_from_slice(&[0x00, 0x00]);
        assert_eq!(encoded.len(), 27);
        data.extend_from_slice(b"7z\xbc\xaf\x27\x1c\x00\x04\0\0\0\0");
        data.extend_from_slice(&0u64.to_le_bytes());
        data.extend_from_slice(&(encoded.len() as u64).to_le_bytes());
        data.extend_from_slice(&[0; 4]);
        data.extend_from_slice(&encoded);
    }
    data.extend_from_slice(&header);
    message(&[attachment("a.bin", &data)])
}

/// Central headers one after the other, each with the largest extra field,
/// which runs over the headers after it into as many small records as
/// fit.
fn zip_extra_records(size: usize) -> Vec<u8> {
    let raw = raw_for(size);
    let headers = raw / 2 / 46;
    let mut data = Vec::new();
    for _ in 0..headers {
        data.extend_from_slice(b"PK\x01\x02");
        data.extend_from_slice(&[0; 24]);
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&u16::MAX.to_le_bytes());
        data.extend_from_slice(&[0; 14]);
    }
    while data.len() + 4 <= raw {
        data.extend_from_slice(&[0x99, 0x99, 0, 0]);
    }
    message(&[attachment("a.zip", &data)])
}

/// ZIP64 end record signatures one after the other, each with a size of
/// its own: each is noted, and kept by where it says it ends.
fn zip64_records(size: usize) -> Vec<u8> {
    let mut data = Vec::new();
    let mut i = 0u64;
    while data.len() + 12 <= raw_for(size) {
        data.extend_from_slice(b"PK\x06\x06");
        data.extend_from_slice(&(1000 + i).to_le_bytes());
        i += 1;
    }
    message(&[attachment("a.zip", &data)])
}

/// ZIP64 end records that all end at one locator, as many as fit, each
/// giving a directory with a shift of its own.
fn zip64_records_at_one_locator(size: usize) -> Vec<u8> {
    let count = raw_for(size).saturating_sub(64) / 56;
    let mut data = Vec::new();
    for _ in 0..count {
        data.extend_from_slice(b"PK\x06\x06");
        data.extend_from_slice(&[0; 52]);
    }
    let locator = data.len();
    for i in 0..count {
        let at = 56 * i;
        let size = (locator - at - 12) as u64;
        data[at + 4..at + 12].copy_from_slice(&size.to_le_bytes());
    }
    data.extend_from_slice(b"PK\x06\x07");
    data.extend_from_slice(&[0; 16]);
    data.extend_from_slice(b"PK\x05\x06");
    data.extend_from_slice(&[0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF]);
    data.extend_from_slice(&[0xFF; 8]);
    data.extend_from_slice(&[0; 2]);
    message(&[attachment("a.zip", &data)])
}

/// `locals` empty local headers, `centrals` central headers whose offset
/// is 0, and `ends` end records, each of a directory around all of those,
/// with a shift of its own: `past` bytes past each local header, then
/// places with no header. So every directory looks for every central
/// header's local header at a place of its own, and with `past` 0 finds
/// one there.
fn crossed(locals: usize, centrals: usize, ends: usize, past: usize) -> Vec<u8> {
    let mut data = Vec::new();
    for _ in 0..locals {
        data.extend_from_slice(b"PK\x03\x04\x14\x00");
        data.extend_from_slice(&[0; 24]);
    }
    data.extend(std::iter::repeat_n(0u8, ends.saturating_sub(locals)));
    let directory = data.len();
    for _ in 0..centrals {
        data.extend_from_slice(b"PK\x01\x02\x14\x00\x14\x00");
        data.extend_from_slice(&[0; 38]);
    }
    for i in 0..ends {
        let size = (data.len() - directory) as u32;
        let shift = if i < locals {
            30 * i + past
        } else {
            30 * locals + i - locals
        };
        data.extend_from_slice(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
        data.extend_from_slice(&size.to_le_bytes());
        data.extend_from_slice(&((directory - shift) as u32).to_le_bytes());
        data.extend_from_slice(&[0; 2]);
    }
    message(&[attachment("a.zip", &data)])
}

/// Directories, central headers and local headers crossed (review of
/// #42): a reading for each directory and central header.
fn crossed_readings(size: usize) -> Vec<u8> {
    let third = raw_for(size) / (3 * 30 + 46 + 3 * 22);
    crossed(3 * third, third, 3 * third, 0)
}

/// Many directories around many central headers, whose shifts lead to no
/// local header: as many looks, and no reading.
fn crossed_directories(size: usize) -> Vec<u8> {
    let third = raw_for(size) / 3;
    crossed(third / 30, third / 46, third / 23, 1)
}

/// One stored local header and as many central headers pointing at it as
/// fit, each with a size of its own that fits: as many readings.
fn zip_distinct_readings(size: usize) -> Vec<u8> {
    let count = raw_for(size) / 50;
    let mut out = b"PK\x03\x04\x14\x00\x00\x00\x00\x00".to_vec();
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&(count as u32).to_le_bytes());
    out.extend_from_slice(&(count as u32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(b"a");
    out.extend(std::iter::repeat_n(b'x', count));
    let mut central = Vec::new();
    for i in 0..count {
        let len = (count - i) as u32;
        central.extend_from_slice(b"PK\x01\x02\x14\x00\x14\x00\x00\x00\x00\x00");
        central.extend_from_slice(&[0; 8]);
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&len.to_le_bytes());
        central.extend_from_slice(&1u16.to_le_bytes());
        central.extend_from_slice(&[0; 12]);
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(b"a");
    }
    let offset = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0\xFF\xFF\xFF\xFF");
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    message(&[attachment("a.zip", &out)])
}

fn nested_zips(size: usize) -> Vec<u8> {
    let mut data = vec![b'z'; raw_for(size) / 2];
    for level in 0..6 {
        data = stored_zip(&format!("l{level}.zip"), &data);
    }
    message(&[attachment("a.zip", &data)])
}

fn deflate_bombs(size: usize) -> Vec<u8> {
    let mut encoder = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    encoder.write_all(&vec![0u8; 40 << 20]).unwrap();
    let bomb = encoder.finish().unwrap();
    let mut zip = stored_zip("inner.zip", &bomb);
    // The entry is deflated: method 8 in both headers.
    zip[8] = 8;
    let central = zip.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    zip[central + 10] = 8;
    let count = (raw_for(size) / zip.len()).clamp(1, 900);
    let part = attachment("a.zip", &zip);
    message(&vec![part; count])
}

/// Messages inside messages, as deep as the size allows (at most 64),
/// each level base64: every level is decoded and compared.
fn nested_messages(size: usize) -> Vec<u8> {
    let mut inner = b"From: a@example.org\r\nSubject: in\r\n\r\nhello\r\n".to_vec();
    for _ in 0..64 {
        let next = format!(
            "From: a@example.org\r\nSubject: s\r\nMIME-Version: 1.0\r\n\
             Content-Type: message/rfc822\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\r\n",
            base64_lines(&inner)
        );
        if next.len() > size {
            break;
        }
        inner = next.into_bytes();
    }
    inner
}

/// Messages inside messages 64 deep, unencoded.
fn deep_messages(size: usize) -> Vec<u8> {
    let filler = "x".repeat(raw_for(size) / 2);
    let mut inner = format!("From: a@example.org\r\nSubject: in\r\n\r\n{filler}\r\n");
    for _ in 0..64 {
        inner = format!(
            "From: a@example.org\r\nMIME-Version: 1.0\r\nContent-Type: message/rfc822\r\n\r\n{inner}"
        );
    }
    inner.into_bytes()
}

/// Messages sent as files (`.eml`, unencoded) inside each other, 64
/// deep: each level is read as a message for its names.
fn messages_as_files(size: usize) -> Vec<u8> {
    let filler = "x".repeat(raw_for(size) / 2);
    let mut inner = format!("From: a@example.org\r\nSubject: in\r\n\r\n{filler}\r\n");
    for _ in 0..64 {
        inner = format!(
            "From: a@example.org\r\nMIME-Version: 1.0\r\n\
             Content-Type: multipart/mixed; boundary=m\r\n\r\n--m\r\n\
             Content-Type: application/octet-stream; name=\"m.eml\"\r\n\r\n{inner}\r\n--m--\r\n"
        );
    }
    inner.into_bytes()
}

/// Many small files that read as messages with parts.
fn many_message_files(size: usize) -> Vec<u8> {
    let file = "Subject: x\r\nContent-Type: multipart/mixed; boundary=f\r\n\r\n\
                --f\r\nContent-Type: application/octet-stream; name=\"a.txt\"\r\n\r\nhi\r\n--f--\r\n";
    let part = attachment("note.bin", file.as_bytes());
    let count = (raw_for(size) / (part.len() + 8)).min(900);
    message(&vec![part; count])
}

/// Parts whose bytes hold a RAR and a 7z signature that lead nowhere.
fn many_signatures(size: usize) -> Vec<u8> {
    let mut data = b"MZ".to_vec();
    data.extend_from_slice(b"Rar!\x1a\x07\x00");
    data.extend_from_slice(&[0xEE; 64]);
    data.extend_from_slice(b"7z\xbc\xaf\x27\x1c");
    data.extend_from_slice(&[0xEE; 64]);
    let part = attachment("a.bin", &data);
    let count = (raw_for(size) / part.len()).clamp(1, 900);
    message(&vec![part; count])
}

/// 7z archives whose header is packed with LZMA at the largest literal
/// table (lc 8, lp 4): each sets up 6 MiB of table, whatever its size.
fn lzma_tables(size: usize) -> Vec<u8> {
    let header = [
        0x17, 0x06, 0x00, 0x01, 0x09, 26, 0x00, 0x07, 0x0B, 0x01, 0x00, 0x01, 0x23, 0x03, 0x01,
        0x01, 0x05, 44, 0, 0, 1, 0, 0x0C, 0x10, 0x00, 0x00,
    ];
    let mut archive = b"7z\xbc\xaf\x27\x1c\x00\x04\0\0\0\0".to_vec();
    archive.extend_from_slice(&0u64.to_le_bytes());
    archive.extend_from_slice(&(header.len() as u64).to_le_bytes());
    archive.extend_from_slice(&[0; 4]);
    archive.extend_from_slice(&header);
    let part = attachment("a.7z", &archive);
    let count = (raw_for(size) / part.len()).clamp(1, 900);
    message(&vec![part; count])
}

type Generator = fn(usize) -> Vec<u8>;

/// Local headers whose extra fields overlap one run of empty Info-ZIP
/// Unicode path records: names of no bytes, each costing its place.
fn empty_names(size: usize) -> Vec<u8> {
    let blob = raw_for(size);
    let record = [0x75u8, 0x70, 5, 0, 1, 0, 0, 0, 0];
    let mut data = vec![0u8];
    while data.len() + 34 + 38 * 9 < blob.saturating_sub(70_000) {
        data.extend_from_slice(&[0, 0, 34, 0]);
        data.extend_from_slice(b"PK\x03\x04");
        data.extend_from_slice(&[
            20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]);
        data.extend_from_slice(&0u16.to_le_bytes());
        data.extend_from_slice(&0xffffu16.to_le_bytes());
        data.extend_from_slice(&[0, 0, 0, 0]);
        for _ in 0..38 {
            data.extend_from_slice(&record);
        }
    }
    while data.len() < blob {
        data.extend_from_slice(&record);
    }
    message(&[attachment("photos.bin", &data)])
}

/// Generators whose messages make the scan search as much as
/// [`MAX_SEARCHED`] allows, whatever their size.
const SEARCH_THE_LIMIT: &[&str] = &[
    "RAR 5 extra areas shared by many headers",
    "7z archive properties read from many signatures",
    "7z headers unpacked again and again",
    "ZIP extra fields of many records",
];

fn generators() -> Vec<(&'static str, Generator)> {
    vec![
        ("empty names sharing their bytes", empty_names),
        ("messages in messages, encoded", nested_messages),
        ("messages in messages, 64 deep", deep_messages),
        ("messages sent as files, 64 deep", messages_as_files),
        ("many files that read as messages", many_message_files),
        ("RAR and 7z signatures that lead nowhere", many_signatures),
        ("LZMA tables", lzma_tables),
        ("overlapping local names", |n| zip_names(n, false)),
        ("overlapping central names", |n| zip_names(n, true)),
        ("encoded words without a close", encoded_words),
        ("many name parameters", many_names),
        ("folds and bare CRs", folds),
        ("quoted-printable read four ways", quoted_printable),
        ("base64 not canonical", base64_not_canonical),
        ("many parts", many_parts),
        ("many header fields", many_fields),
        ("many empty parts", empty_parts),
        ("a body without its boundary", unbounded_body),
        ("nested ZIPs", nested_zips),
        ("one entry read many ways", readings_of_one_entry),
        ("central headers that agree, then differ", |n| {
            central_readings(n, true)
        }),
        ("central headers that all agree", |n| {
            central_readings(n, false)
        }),
        ("end records of alternating disks", alternating_disks),
        ("end records of many disks", |n| {
            end_records_of_disks(n, u16::MAX)
        }),
        (
            "7z SubStreamsInfo of many folders and kCRC tags",
            seven_z_crc_tags,
        ),
        ("a 7z digest list of many files", seven_z_digests),
        ("7z unpack info again and again", seven_z_unpack_blocks),
        ("7z folders of 64 coders", seven_z_coders),
        (
            "RAR 5 extra areas shared by many headers",
            rar5_extra_records,
        ),
        (
            "7z archive properties read from many signatures",
            seven_z_properties,
        ),
        (
            "7z headers unpacked again and again",
            seven_z_unpacked_again,
        ),
        ("ZIP extra fields of many records", zip_extra_records),
        ("ZIP64 end record signatures", zip64_records),
        (
            "ZIP64 end records at one locator",
            zip64_records_at_one_locator,
        ),
        (
            "directories, central and local headers crossed",
            crossed_readings,
        ),
        (
            "directories around many central headers",
            crossed_directories,
        ),
        ("ZIP readings of many sizes", zip_distinct_readings),
        ("deflate bombs", deflate_bombs),
        ("a long subject", |n| {
            let mut raw = message(&[attachment("a.txt", b"hi")]);
            let subject = format!("Subject: {}\r\n", "=?a?b?".repeat(raw_for(n) / 6));
            raw.splice(0..0, subject.into_bytes());
            raw
        }),
    ]
}

/// A backstop for work no count sees (a quadratic pass that reports
/// nothing): in a release build, each generator's 1 MiB message scans in
/// well under two seconds, and in at most eight times what its 256 KiB
/// message takes (four times the bytes; a quadratic pass takes sixteen),
/// with 5 ms of room for the clock. Debug builds are too slow to say
/// anything.
#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "timing means something in release builds only"
)]
fn each_mebibyte_scans_quickly_in_release() {
    let strict = Policy {
        block_encrypted: true,
        ..Policy::builtin()
    };
    let time = |raw: &[u8]| {
        // The best of three: what the scan takes, not what the machine
        // did meanwhile.
        (0..3)
            .map(|_| {
                let start = std::time::Instant::now();
                let _ = scan(raw, &strict);
                start.elapsed()
            })
            .min()
            .unwrap()
    };
    for (name, generate) in generators() {
        let quarter = time(&generate(256 << 10));
        let took = time(&generate(1 << 20));
        assert!(took < std::time::Duration::from_secs(2), "{name}: {took:?}");
        let bound = quarter * 8 + std::time::Duration::from_millis(5);
        assert!(
            took <= bound,
            "{name}: {took:?} at 1 MiB, {quarter:?} at 256 KiB"
        );
    }
}

#[test]
fn the_scan_costs_at_most_linear_work_and_memory() {
    let strict = Policy {
        block_encrypted: true,
        ..Policy::builtin()
    };
    let mut failures = Vec::new();
    for (name, generate) in generators() {
        // Those that search to the limit at every size: in a debug build
        // only the smallest, which reaches it too.
        let sizes: &[usize] = if cfg!(debug_assertions) && SEARCH_THE_LIMIT.contains(&name) {
            &[64 << 10]
        } else {
            &[64 << 10, 256 << 10, 1 << 20]
        };
        for &size in sizes {
            let raw = generate(size);
            let len = raw.len();
            take_work();
            take_peak_held();
            let _ = scan(&raw, &strict);
            let peak = take_peak_held();
            let work = take_work() as usize;
            let memory_bound = MEMORY_PER_BYTE * len + MEMORY_FIXED;
            let work_bound = WORK_PER_BYTE * len + WORK_FIXED;
            println!("{name} at {len} bytes: peak {peak}, work {work}");
            if peak > memory_bound || work > work_bound {
                failures.push(format!(
                    "{name} at {len} bytes: peak {peak} (bound {memory_bound}), \
                     work {work} (bound {work_bound})"
                ));
                break;
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Set in a child process of [`the_scan_costs_what_it_counts`]: the file
/// of the message, and whether to only read it (`0`), scan it once for
/// its memory (`1`), or three times for its time (`2`).
const CHILD: &str = "RP_MIME_COST_CHILD";
/// Resident bytes a scan may add for each byte it counts as held: a
/// buffer's slack past its length, a map's empty slots, the allocator's
/// own records.
const RESIDENT_PER_HELD: usize = 2;
/// Resident bytes a scan may add whatever it holds: the stacks of its
/// threads, the allocator's arenas, the pages a run touches and frees.
const RESIDENT_FIXED: usize = 4 * MIB;
/// Time a scan may take for each unit of work it counts, in units of the
/// time a search takes per byte: a decoder's or a parser's step costs more
/// than a search's.
const TIME_PER_WORK: f64 = 400.0;
/// Time a scan may take whatever its work: starting up, the clock's grain.
const TIME_FIXED: std::time::Duration = std::time::Duration::from_millis(20);

/// The process's peak resident memory, where the system says it of the
/// process itself (Linux: `VmHWM`).
fn own_peak() -> Option<usize> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|l| l.starts_with("VmHWM:"))?;
    let kib: usize = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(kib * 1024)
}

/// What a child process held at most, as the system saw it, and what its
/// scan counted as held; the work its scan counted, the time the scan
/// took (the best of three), and the time a search of every byte of the
/// message took (the best of three).
struct Peak {
    resident: usize,
    held: usize,
    work: usize,
    took: std::time::Duration,
    searched: std::time::Duration,
}

/// Runs this test's child with the message in `file`: elsewhere than
/// Linux, under time(1), which reports the child's peak.
fn child_peak(file: &std::path::Path, scan: u8) -> Option<Peak> {
    let exe = std::env::current_exe().unwrap();
    let linux = own_peak().is_some();
    let mut command = if linux {
        std::process::Command::new(&exe)
    } else if std::path::Path::new("/usr/bin/time").exists() {
        let mut command = std::process::Command::new("/usr/bin/time");
        command.arg("-l").arg(&exe);
        command
    } else {
        return None;
    };
    command
        .args([
            "the_scan_costs_what_it_counts",
            "--exact",
            "--nocapture",
            "--test-threads",
            "1",
        ])
        .env(CHILD, format!("{},{scan}", file.display()));
    let output = command.output().unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "{stdout}\n{stderr}");
    let line = stdout
        .lines()
        .find_map(|l| l.split_once("PEAK ").map(|(_, rest)| rest))
        .unwrap_or_else(|| panic!("{stdout}"));
    let mut fields = line.split_whitespace().map(|f| f.parse::<usize>().unwrap());
    let mut field = || fields.next().unwrap();
    let (own, held, work) = (field(), field(), field());
    let nanos = |n: usize| std::time::Duration::from_nanos(n as u64);
    let (took, searched) = (nanos(field()), nanos(field()));
    let resident = if linux {
        own
    } else {
        // time -l: "<bytes>  maximum resident set size".
        stderr
            .lines()
            .find(|l| l.contains("maximum resident set size"))
            .and_then(|l| l.split_whitespace().next())
            .and_then(|n| n.parse().ok())
            .unwrap_or_else(|| panic!("{stderr}"))
    };
    Some(Peak {
        resident,
        held,
        work,
        took,
        searched,
    })
}

/// What the scan counts as held ([`take_peak_held`]) is what it holds,
/// and the work it counts ([`take_work`], what it charges) is what it
/// does. Each generator's message is scanned in a child process.
///
/// - The peak resident memory the system reports for it, past that of a
///   child that only reads the message, is at most `RESIDENT_PER_HELD` x
///   the count + `RESIDENT_FIXED`, and within the bound by size of
///   [`the_scan_costs_at_most_linear_work_and_memory`].
/// - The time the scan takes is at most
///   `TIME_PER_WORK` times what a search of as many bytes as the work it
///   counted (and the message) takes, + `TIME_FIXED`: the time of a
///   search of the message, measured in the same process, is the unit.
///
/// Memory the scan keeps and does not count (review of #42: 7z folders
/// kept across sections), and passes over bytes it does not charge
/// (review of #42: RAR 5 extra areas walked once for every signature)
/// pass these lines at some size.
#[test]
#[cfg_attr(
    debug_assertions,
    ignore = "a scan per process per size: release builds only, as time is measured too"
)]
fn the_scan_costs_what_it_counts() {
    let strict = Policy {
        block_encrypted: true,
        ..Policy::builtin()
    };
    if let Ok(spec) = std::env::var(CHILD) {
        let (file, scan_it) = spec.rsplit_once(',').unwrap();
        let raw = std::fs::read(file).unwrap();
        take_peak_held();
        take_work();
        let mut took = std::time::Duration::MAX;
        // One scan for its memory (`1`), or three for their time (`2`):
        // the memory a process keeps after a scan would add to the next.
        let runs = match scan_it {
            "1" => 1,
            "2" => 3,
            _ => 0,
        };
        let mut work = 0;
        for _ in 0..runs {
            let start = std::time::Instant::now();
            let _ = scan(&raw, &strict);
            took = took.min(start.elapsed());
            work = take_work();
        }
        let held = take_peak_held();
        let searched = (0..3)
            .map(|_| {
                let start = std::time::Instant::now();
                let found = std::hint::black_box(&raw)
                    .iter()
                    .filter(|&&b| b == b'P')
                    .count();
                std::hint::black_box(found);
                start.elapsed()
            })
            .min()
            .unwrap();
        println!(
            "PEAK {} {held} {work} {} {}",
            own_peak().unwrap_or(0),
            took.as_nanos().min(u128::from(u64::MAX)),
            searched.as_nanos()
        );
        return;
    }
    let mut failures = Vec::new();
    for (index, (name, generate)) in generators().into_iter().enumerate() {
        for size in [64 << 10, 256 << 10, 1 << 20] {
            let raw = generate(size);
            let file = std::env::temp_dir().join(format!(
                "rp-mime-cost-{}-{index}-{size}.eml",
                std::process::id()
            ));
            std::fs::write(&file, &raw).unwrap();
            let read = child_peak(&file, 0);
            let scanned = child_peak(&file, 1);
            let timed = child_peak(&file, 2);
            std::fs::remove_file(&file).unwrap();
            let (Some(read), Some(scanned), Some(timed)) = (read, scanned, timed) else {
                eprintln!("no peak memory to read on this system");
                return;
            };
            let added = scanned.resident.saturating_sub(read.resident);
            let by_held = RESIDENT_PER_HELD * scanned.held + RESIDENT_FIXED;
            let by_size = MEMORY_PER_BYTE * raw.len() + MEMORY_FIXED;
            // What searching as many bytes as the scan counted takes.
            let per_byte = timed.searched.as_secs_f64() / raw.len() as f64;
            let by_work = std::time::Duration::from_secs_f64(
                TIME_PER_WORK * per_byte * (timed.work + raw.len()) as f64,
            ) + TIME_FIXED;
            println!(
                "{name} at {} bytes: resident {added}, held {}, took {:?}, work {}, \
                 searched {:?}",
                raw.len(),
                scanned.held,
                timed.took,
                timed.work,
                timed.searched
            );
            if added > by_held || added > by_size || timed.took > by_work {
                failures.push(format!(
                    "{name} at {} bytes: resident {added} (held {}, bound {by_held}; \
                     by size {by_size}); took {:?} (work {}, bound {by_work:?})",
                    raw.len(),
                    scanned.held,
                    timed.took,
                    timed.work
                ));
                break;
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
