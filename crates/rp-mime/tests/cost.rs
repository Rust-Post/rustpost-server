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
        for size in [64 << 10, 256 << 10, 1 << 20] {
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
