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

type Generator = fn(usize) -> Vec<u8>;

#[test]
fn the_scan_costs_at_most_linear_work_and_memory() {
    let strict = Policy {
        block_encrypted: true,
        ..Policy::builtin()
    };
    let generators: [(&str, Generator); 12] = [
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
        ("deflate bombs", deflate_bombs),
        ("a long subject", |n| {
            let mut raw = message(&[attachment("a.txt", b"hi")]);
            let subject = format!("Subject: {}\r\n", "=?a?b?".repeat(raw_for(n) / 6));
            raw.splice(0..0, subject.into_bytes());
            raw
        }),
    ];
    let mut failures = Vec::new();
    for (name, generate) in generators {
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
