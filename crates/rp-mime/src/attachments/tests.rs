//! Rules 1 to 4 of docs/attachments.md, case by case. ZIP and RAR
//! archives are built here by their format descriptions; 7z archives and
//! LZMA streams come from `fixtures/make.py`.

use super::*;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use std::io::Write;

fn fixture(name: &str) -> Vec<u8> {
    let path = format!(
        "{}/src/attachments/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn policy(extensions: &[&str], block_encrypted: bool) -> Policy {
    Policy {
        enabled: true,
        extensions: extensions.iter().map(|e| (*e).to_owned()).collect(),
        block_encrypted,
    }
}

fn strict() -> Policy {
    Policy {
        block_encrypted: true,
        ..Policy::builtin()
    }
}

fn kind_name(refusal: Option<Refusal>) -> Option<(RefusalKind, String)> {
    refusal.map(|r| (r.kind, r.name))
}

fn blocked(name: &str) -> Option<(RefusalKind, String)> {
    Some((RefusalKind::Type, name.to_owned()))
}

fn locked(name: &str) -> Option<(RefusalKind, String)> {
    Some((RefusalKind::Encrypted, name.to_owned()))
}

fn unchecked(name: &str) -> Option<(RefusalKind, String)> {
    Some((RefusalKind::Unchecked, name.to_owned()))
}

fn fresh() -> Budget {
    Budget::default()
}

/// A decoder's output and the input it read.
fn pair(decoded: lzma::Decoded) -> (Option<Vec<u8>>, usize) {
    (decoded.out, decoded.read)
}

/// A message with one text part and one attachment per `(headers, body)`;
/// bodies are sent in base64.
fn message(attachments: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = String::from(
        "From: a@example.org\r\nTo: b@example.org\r\nSubject: s\r\n\
         MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b0\r\n\r\n\
         --b0\r\nContent-Type: text/plain\r\n\r\nhello\r\n",
    );
    for (headers, body) in attachments {
        out.push_str("--b0\r\n");
        out.push_str(headers);
        out.push_str("\r\nContent-Transfer-Encoding: base64\r\n\r\n");
        let encoded = STANDARD.encode(body);
        for line in encoded.as_bytes().chunks(76) {
            out.push_str(std::str::from_utf8(line).unwrap());
            out.push_str("\r\n");
        }
    }
    out.push_str("--b0--\r\n");
    out.into_bytes()
}

fn named(name: &str) -> String {
    format!(
        "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"{name}\""
    )
}

fn scan_one(name: &str, body: &[u8], policy: &Policy) -> Option<(RefusalKind, String)> {
    kind_name(scan(&message(&[(&named(name), body)]), policy))
}

// --- ZIP and RAR builders ------------------------------------------------

#[derive(Clone, Default)]
struct Z<'a> {
    name: &'a str,
    data: &'a [u8],
    deflate: bool,
    flags: u16,
    method: Option<u16>,
    /// The local header's name, when it differs.
    local_name: Option<&'a str>,
    /// The local header's flags, when they differ.
    local_flags: Option<u16>,
    /// The local header's method and compressed size, when they differ.
    local_method: Option<u16>,
    local_size: Option<u32>,
    /// The central header's local header offset, when it differs.
    central_local: Option<u32>,
    /// Extra field of the central directory entry.
    extra: Vec<u8>,
}

fn file<'a>(name: &'a str, data: &'a [u8]) -> Z<'a> {
    Z {
        name,
        data,
        ..Z::default()
    }
}

fn deflated(data: &[u8]) -> Vec<u8> {
    let mut encoder =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

/// A ZIP of `entries`, after `prefix` (a self-extractor's code).
fn zip_after(prefix: &[u8], entries: &[Z<'_>]) -> Vec<u8> {
    let mut out = prefix.to_vec();
    let mut central = Vec::new();
    for z in entries {
        let local = (out.len() - prefix.len()) as u32;
        let packed = if z.deflate {
            deflated(z.data)
        } else {
            z.data.to_vec()
        };
        let method = z.method.unwrap_or(if z.deflate { 8 } else { 0 });
        let local_name = z.local_name.unwrap_or(z.name);
        out.extend_from_slice(b"PK\x03\x04");
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&z.local_flags.unwrap_or(z.flags).to_le_bytes());
        out.extend_from_slice(&z.local_method.unwrap_or(method).to_le_bytes());
        out.extend_from_slice(&[0; 8]); // time, date, crc
        out.extend_from_slice(&z.local_size.unwrap_or(packed.len() as u32).to_le_bytes());
        out.extend_from_slice(&(z.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(local_name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(local_name.as_bytes());
        out.extend_from_slice(&packed);

        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&20u16.to_le_bytes());
        central.extend_from_slice(&z.flags.to_le_bytes());
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&[0; 8]);
        central.extend_from_slice(&(packed.len() as u32).to_le_bytes());
        central.extend_from_slice(&(z.data.len() as u32).to_le_bytes());
        central.extend_from_slice(&(z.name.len() as u16).to_le_bytes());
        central.extend_from_slice(&(z.extra.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0; 10]); // comment, disk, attributes
        central.extend_from_slice(&z.central_local.unwrap_or(local).to_le_bytes());
        central.extend_from_slice(z.name.as_bytes());
        central.extend_from_slice(&z.extra);
    }
    let offset = (out.len() - prefix.len()) as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn zip(entries: &[Z<'_>]) -> Vec<u8> {
    zip_after(b"", entries)
}

/// The same archive with ZIP64 end records, and the classic record's
/// values saturated.
fn zip64(entries: &[Z<'_>]) -> Vec<u8> {
    zip64_after(b"", entries)
}

/// [`zip64`] after `prefix`.
fn zip64_after(prefix: &[u8], entries: &[Z<'_>]) -> Vec<u8> {
    let mut out = zip_after(prefix, entries);
    let eocd = out.len() - 22;
    let size = u32::from_le_bytes(out[eocd + 12..eocd + 16].try_into().unwrap()) as u64;
    let offset = u32::from_le_bytes(out[eocd + 16..eocd + 20].try_into().unwrap()) as u64;
    out.truncate(eocd);
    let record = (out.len() - prefix.len()) as u64;
    out.extend_from_slice(b"PK\x06\x06");
    out.extend_from_slice(&44u64.to_le_bytes());
    out.extend_from_slice(&[45, 0, 45, 0]);
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    out.extend_from_slice(&(entries.len() as u64).to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(b"PK\x06\x07");
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&record.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(b"PK\x05\x06");
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(&[0xFF; 4]);
    out.extend_from_slice(&[0xFF; 8]);
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

fn rar4_block(kind: u8, flags: u16, body: &[u8]) -> Vec<u8> {
    let mut out = vec![0, 0, kind];
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&((7 + body.len()) as u16).to_le_bytes());
    out.extend_from_slice(body);
    out
}

/// A RAR 4 archive with one file.
fn rar4(main_flags: u16, file_flags: u16) -> Vec<u8> {
    let data = b"packed data";
    let mut out = b"Rar!\x1a\x07\x00".to_vec();
    out.extend(rar4_block(0x73, main_flags, &[0; 6]));
    let name = b"notes.txt";
    let mut file = Vec::new();
    file.extend_from_slice(&(data.len() as u32).to_le_bytes()); // PACK_SIZE
    file.extend_from_slice(&(data.len() as u32).to_le_bytes()); // UNP_SIZE
    file.extend_from_slice(&[2, 0, 0, 0, 0, 0, 0, 0, 0, 29, 0x30]);
    file.extend_from_slice(&(name.len() as u16).to_le_bytes());
    file.extend_from_slice(&[0; 4]);
    file.extend_from_slice(name);
    out.extend(rar4_block(0x74, 0x8000 | file_flags, &file));
    out.extend_from_slice(data);
    out.extend(rar4_block(0x7b, 0x4000, &[]));
    out
}

fn vint(mut n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}

/// A RAR 5 header of `kind` with `fields` after the flags, and an extra
/// area of `records` (each a type and its data).
fn rar5_header(kind: u64, fields: &[u8], records: &[(u64, &[u8])], data: &[u8]) -> Vec<u8> {
    let mut extra = Vec::new();
    for (record_type, body) in records {
        let mut record = vint(*record_type);
        record.extend_from_slice(body);
        extra.extend(vint(record.len() as u64));
        extra.extend(record);
    }
    let mut flags = 0;
    let mut sizes = Vec::new();
    if !extra.is_empty() {
        flags |= 1;
        sizes.extend(vint(extra.len() as u64));
    }
    if !data.is_empty() {
        flags |= 2;
        sizes.extend(vint(data.len() as u64));
    }
    let mut header = vint(kind);
    header.extend(vint(flags));
    header.extend(sizes);
    header.extend_from_slice(fields);
    header.extend(extra);
    let mut out = vec![0; 4];
    out.extend(vint(header.len() as u64));
    out.extend(header);
    out.extend_from_slice(data);
    out
}

/// A RAR 5 archive: `encryption_header` puts an archive encryption header
/// first, `file_encryption` an encryption record on the file.
fn rar5(encryption_header: bool, file_encryption: bool) -> Vec<u8> {
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    if encryption_header {
        let mut fields = vec![0, 0, 15];
        fields.extend_from_slice(&[0xAA; 16]);
        out.extend(rar5_header(4, &fields, &[], &[]));
    }
    out.extend(rar5_header(1, &[0], &[], &[]));
    let name = b"notes.txt";
    // File flags, unpacked size, attributes, compression, host OS, name.
    let mut fields = vec![0, 11, 0x20, 0, 0];
    fields.extend(vint(name.len() as u64));
    fields.extend_from_slice(name);
    let record = [0u8; 34];
    let records: &[(u64, &[u8])] = if file_encryption {
        &[(3, &[0, 0, 0, 0, 0]), (1, &record)]
    } else {
        &[(3, &[0, 0, 0, 0, 0])]
    };
    out.extend(rar5_header(2, &fields, records, b"packed data"));
    out.extend(rar5_header(5, &[0], &[], &[]));
    out
}

// --- Rule 1: names and extensions -----------------------------------------

#[test]
fn extension_is_the_last_one_lower_case_without_trailing_dots_or_spaces() {
    for (name, expected) in [
        ("factura.pdf.exe", Some("exe")),
        ("Invoice.PDF.exe.", Some("exe")),
        ("Invoice.PDF.exe. . ", Some("exe")),
        ("SETUP.EXE", Some("exe")),
        ("C:\\Users\\x\\run.Exe", Some("exe")),
        ("folder.d/run.js", Some("js")),
        ("folder.d/run", Some("d/run")),
        ("archive.tar.gz", Some("gz")),
        ("README", None),
        ("trailing.", None),
        (".hidden", Some("hidden")),
        ("", None),
    ] {
        assert_eq!(extension(name).as_deref(), expected, "{name:?}");
    }
}

#[test]
fn administrator_extensions_are_normalised_and_checked() {
    for (input, expected) in [
        (".JS", Some("js")),
        ("  exe ", Some("exe")),
        ("appref-ms", Some("appref-ms")),
        ("ex_", Some("ex_")),
        ("7z", Some("7z")),
        ("", None),
        (".", None),
        ("e x", None),
        ("..exe", None),
        ("é", None),
        ("exe;", None),
        // The Kelvin sign lower-cases into an ASCII `k`.
        ("lin\u{212A}", None),
    ] {
        assert_eq!(normalize_extension(input).as_deref(), expected, "{input:?}");
    }
    let longest = "a".repeat(MAX_EXTENSION_CHARS);
    assert_eq!(normalize_extension(&longest), Some(longest.clone()));
    assert_eq!(normalize_extension(&format!("{longest}a")), None);
}

#[test]
fn the_builtin_list_is_sorted_valid_and_the_default() {
    let mut sorted = DEFAULT_BLOCKED.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    assert_eq!(sorted, DEFAULT_BLOCKED);
    for ext in DEFAULT_BLOCKED {
        assert_eq!(normalize_extension(ext).as_deref(), Some(*ext));
    }
    assert_eq!(Policy::default(), Policy::builtin());
    assert!(Policy::default().enabled && !Policy::default().block_encrypted);
}

#[test]
fn a_double_extension_is_refused_and_a_document_is_not() {
    let p = Policy::builtin();
    assert_eq!(
        scan_one("factura.pdf.exe", b"MZ", &p),
        blocked("factura.pdf.exe")
    );
    assert_eq!(
        scan_one("Invoice.PDF.EXE. ", b"MZ", &p),
        blocked("Invoice.PDF.EXE. ")
    );
    assert_eq!(scan_one("factura.pdf", b"%PDF", &p), None);
    assert_eq!(scan_one("factura.exe.pdf", b"%PDF", &p), None);
}

#[test]
fn names_are_decoded_from_rfc_2231_and_encoded_words() {
    let p = Policy::builtin();
    let cases = [
        "Content-Type: application/octet-stream\r\n\
         Content-Disposition: attachment; filename*=UTF-8''factura%2Epdf%2Eexe",
        "Content-Type: application/octet-stream\r\n\
         Content-Disposition: attachment; filename*0=\"fact\"; filename*1=\"ura.e\"; filename*2=\"xe\"",
        "Content-Type: application/octet-stream; name=\"=?UTF-8?B?ZmFjdHVyYS5leGU=?=\"",
        "Content-Type: application/octet-stream\r\n\
         Content-Disposition: attachment; filename=\"=?utf-8?Q?f=C3=A1ctura.exe?=\"",
    ];
    for headers in cases {
        let refusal = scan(&message(&[(headers, b"MZ")]), &p);
        assert_eq!(
            refusal.as_ref().map(|r| r.kind),
            Some(RefusalKind::Type),
            "{headers}"
        );
        assert!(refusal.unwrap().name.ends_with(".exe"));
    }
}

#[test]
fn a_name_only_in_the_content_type_counts_and_so_does_either_of_two() {
    let p = Policy::builtin();
    let only_type = "Content-Type: application/x-msdownload; name=\"setup.exe\"";
    assert_eq!(
        kind_name(scan(&message(&[(only_type, b"MZ")]), &p)),
        blocked("setup.exe")
    );
    let both = "Content-Type: application/octet-stream; name=\"run.js\"\r\n\
                Content-Disposition: attachment; filename=\"notes.txt\"";
    assert_eq!(
        kind_name(scan(&message(&[(both, b"x")]), &p)),
        blocked("run.js")
    );
    let inline = "Content-Type: text/plain; name=\"tool.vbs\"\r\nContent-Disposition: inline";
    assert_eq!(
        kind_name(scan(&message(&[(inline, b"x")]), &p)),
        blocked("tool.vbs")
    );
}

#[test]
fn parts_of_attached_messages_are_files_too() {
    let p = Policy::builtin();
    let inner = message(&[(&named("payload.scr"), b"MZ")]);
    let attached = "Content-Type: message/rfc822";
    assert_eq!(
        kind_name(scan(&message(&[(attached, &inner)]), &p)),
        blocked("payload.scr")
    );
    // Sent in 8bit rather than base64, and as message/global.
    let raw = format!(
        "Content-Type: multipart/mixed; boundary=o\r\n\r\n--o\r\n\
         Content-Type: message/global\r\n\r\n{}\r\n--o--\r\n",
        String::from_utf8(inner).unwrap()
    );
    assert_eq!(kind_name(scan(raw.as_bytes(), &p)), blocked("payload.scr"));
}

#[test]
fn custom_lists_disabled_policies_and_empty_lists() {
    let pdf = policy(&["pdf"], false);
    assert_eq!(scan_one("a.PDF", b"%PDF", &pdf), blocked("a.PDF"));
    assert_eq!(scan_one("a.exe", b"MZ", &pdf), None);
    let disabled = Policy {
        enabled: false,
        ..strict()
    };
    assert_eq!(scan_one("a.exe", b"MZ", &disabled), None);
    let empty = policy(&[], false);
    assert_eq!(scan_one("a.exe", b"MZ", &empty), None);
    // Several policies: any of them refuses.
    let raw = message(&[(&named("a.pdf"), b"%PDF")]);
    assert!(scan_all(&raw, &[Policy::builtin(), pdf.clone()]).is_some());
    assert!(scan_all(&raw, &[Policy::builtin(), Policy::off()]).is_none());
    assert!(scan_all(&raw, &[]).is_none());
}

#[test]
fn equal_effects_compare_equal() {
    assert_eq!(Policy::off().effective(), policy(&[], false).effective());
    let disabled = Policy {
        enabled: false,
        ..strict()
    };
    assert_eq!(disabled.effective(), Policy::off());
    assert_ne!(Policy::builtin().effective(), strict().effective());
    assert_ne!(policy(&[], true).effective(), Policy::off());
    assert_eq!(policy(&["exe"], false).effective(), policy(&["exe"], false));
}

// --- Section 3: the reason ---------------------------------------------------

#[test]
fn the_reason_names_the_file_safely_and_briefly() {
    let r = Refusal::new(RefusalKind::Type, vec!["a.exe".into()]);
    assert_eq!(r.text(), "attachment type not allowed: a.exe");
    let r = Refusal::new(RefusalKind::Encrypted, vec!["a.zip".into()]);
    assert_eq!(r.text(), "password-protected archive not allowed: a.zip");
    let r = Refusal::new(RefusalKind::Unchecked, vec![]);
    assert_eq!(r.text(), "attachment could not be checked: the message");
    // Cut to 64 characters, marked with "...", so a cut never looks like
    // a whole name; the path keeps the name up to 255 characters.
    let long = format!("{}.exe", "x".repeat(300));
    let refusal = scan(&message(&[(&named(&long), b"MZ")]), &Policy::builtin()).unwrap();
    assert_eq!(refusal.name, format!("{}...", "x".repeat(61)));
    assert_eq!(refusal.path, [long.chars().take(255).collect::<String>()]);
    // Empty names, or names of control characters only, are unnamed.
    let r = Refusal::new(RefusalKind::Type, vec!["a.zip".into(), "".into()]);
    assert_eq!(r.name, "a.zip (contains unnamed attachment)");
    let raw = message(&[(
        "Content-Type: application/octet-stream; name=\"=?UTF-8?Q?a=0D=0Ab=C3=A9.exe?=\"",
        b"MZ",
    )]);
    let refusal = scan(&raw, &Policy::builtin()).unwrap();
    assert_eq!(refusal.name, "abé.exe");
    assert_eq!(refusal.ascii_text(), "attachment type not allowed: ab?.exe");
}

// --- Rule 2: ZIP entries -----------------------------------------------------

#[test]
fn zip_entries_are_files() {
    let p = Policy::builtin();
    let archive = zip(&[file("readme.txt", b"hi"), file("bin/run.exe", b"MZ")]);
    assert_eq!(
        scan_one("docs.zip", &archive, &p),
        blocked("docs.zip (contains bin/run.exe)")
    );
    let clean = zip(&[file("readme.txt", b"hi"), file("photo.jpg", b"\xff\xd8")]);
    assert_eq!(scan_one("docs.zip", &clean, &p), None);
    // Deflated entries are listed alike.
    let archive = zip(&[Z {
        deflate: true,
        ..file("run.vbs", b"MsgBox 1")
    }]);
    assert_eq!(
        scan_one("docs.zip", &archive, &p),
        blocked("docs.zip (contains run.vbs)")
    );
}

#[test]
fn a_zip_is_recognised_by_its_bytes_whatever_its_name() {
    let p = Policy::builtin();
    let archive = zip(&[file("run.exe", b"MZ")]);
    assert_eq!(
        scan_one("report.docx", &archive, &p),
        blocked("report.docx (contains run.exe)")
    );
    let unnamed = "Content-Type: application/octet-stream";
    assert_eq!(
        kind_name(scan(&message(&[(unnamed, &archive)]), &p)),
        blocked("unnamed attachment (contains run.exe)")
    );
    // Quoted-printable and unencoded bodies too.
    let raw = format!(
        "Content-Type: multipart/mixed; boundary=o\r\n\r\n--o\r\n\
         Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: binary\r\n\r\n{}\r\n--o--\r\n",
        String::from_utf8_lossy(&zip(&[file("run.bat", b"echo")]))
    );
    assert_eq!(
        kind_name(scan(raw.as_bytes(), &p)),
        blocked("unnamed attachment (contains run.bat)")
    );
}

#[test]
fn a_zip_by_name_with_data_in_front_is_read_from_its_end() {
    let p = Policy::builtin();
    let archive = zip_after(b"MZ self-extractor code", &[file("run.cmd", b"x")]);
    assert_eq!(
        scan_one("tool.zip", &archive, &p),
        blocked("tool.zip (contains run.cmd)")
    );
    let archive = zip64(&[file("a.txt", b"x"), file("run.ps1", b"x")]);
    assert_eq!(
        scan_one("big.zip", &archive, &p),
        blocked("big.zip (contains run.ps1)")
    );
}

#[test]
fn every_name_an_entry_gives_is_checked() {
    let p = Policy::builtin();
    // The local header names an .exe where the directory says .txt.
    let archive = zip(&[Z {
        local_name: Some("run.exe"),
        ..file("run.txt", b"MZ")
    }]);
    assert_eq!(
        scan_one("a.zip", &archive, &p),
        blocked("a.zip (contains run.exe)")
    );
    // The Info-ZIP Unicode path names one.
    let mut extra = 0x7075u16.to_le_bytes().to_vec();
    let path = b"\x01\0\0\0\0run.lnk";
    extra.extend_from_slice(&(path.len() as u16).to_le_bytes());
    extra.extend_from_slice(path);
    let archive = zip(&[Z {
        extra,
        ..file("run.txt", b"x")
    }]);
    assert_eq!(
        scan_one("a.zip", &archive, &p),
        blocked("a.zip (contains run.lnk)")
    );
}

#[test]
fn a_zip_in_a_zip_is_opened_once() {
    let p = Policy::builtin();
    let inner = zip(&[file("run.exe", b"MZ")]);
    let outer = zip(&[Z {
        deflate: true,
        ..file("inner.zip", &inner)
    }]);
    assert_eq!(
        scan_one("outer.zip", &outer, &p),
        blocked("outer.zip (contains inner.zip (contains run.exe))")
    );
    // Stored, the inner archive's own end record is read with the outer
    // one's (rule 2: every end record), and refuses there.
    let outer = zip(&[file("inner.zip", &inner)]);
    assert_eq!(
        kind_name(scan(&message(&[(&named("outer.zip"), &outer)]), &p)).map(|r| r.0),
        Some(RefusalKind::Type)
    );
    // Recognised by its bytes inside, too.
    let outer = zip(&[Z {
        deflate: true,
        ..file("data.bin", &inner)
    }]);
    assert_eq!(
        scan_one("outer.zip", &outer, &p),
        blocked("outer.zip (contains data.bin (contains run.exe))")
    );
}

// --- Rule 3: archives with a password --------------------------------------

#[test]
fn an_encrypted_zip_entry_is_refused_only_with_block_encrypted() {
    let archive = zip(&[
        file("a.txt", b"x"),
        Z {
            flags: 1,
            ..file("b.txt", b"x")
        },
    ]);
    assert_eq!(scan_one("a.zip", &archive, &strict()), locked("a.zip"));
    assert_eq!(scan_one("a.zip", &archive, &Policy::builtin()), None);
    let aes = zip(&[Z {
        method: Some(99),
        ..file("b.txt", b"x")
    }]);
    assert_eq!(scan_one("a.zip", &aes, &strict()), locked("a.zip"));
    // Made by Info-ZIP `zip -P`.
    let real = fixture("info-zip-password.zip");
    assert_eq!(scan_one("notes.zip", &real, &strict()), locked("notes.zip"));
    assert_eq!(scan_one("notes.zip", &real, &Policy::builtin()), None);
    // An encrypted entry's name still counts.
    let archive = zip(&[Z {
        flags: 1,
        ..file("run.exe", b"x")
    }]);
    assert_eq!(
        scan_one("a.zip", &archive, &Policy::builtin()),
        blocked("a.zip (contains run.exe)")
    );
}

#[test]
fn an_encrypted_archive_inside_a_zip_is_refused() {
    let inner = zip(&[Z {
        flags: 1,
        ..file("b.txt", b"x")
    }]);
    let outer = zip(&[Z {
        deflate: true,
        ..file("inner.zip", &inner)
    }]);
    assert_eq!(
        scan_one("outer.zip", &outer, &strict()),
        locked("outer.zip (contains inner.zip)")
    );
    let outer = zip(&[file("inner.rar", &rar5(true, false))]);
    assert_eq!(
        scan_one("outer.zip", &outer, &strict()),
        locked("outer.zip (contains inner.rar)")
    );
}

#[test]
fn rar_archives_with_a_password_are_refused() {
    let p = strict();
    assert_eq!(scan_one("a.rar", &rar4(0x0080, 0), &p), locked("a.rar"));
    assert_eq!(scan_one("a.rar", &rar4(0, 0x0004), &p), locked("a.rar"));
    assert_eq!(scan_one("a.rar", &rar4(0, 0), &p), None);
    assert_eq!(scan_one("a.rar", &rar5(true, false), &p), locked("a.rar"));
    assert_eq!(scan_one("a.rar", &rar5(false, true), &p), locked("a.rar"));
    assert_eq!(scan_one("a.rar", &rar5(false, false), &p), None);
    // By bytes, under another name.
    assert_eq!(scan_one("a.bin", &rar5(true, false), &p), locked("a.bin"));
    assert_eq!(scan_one("a.bin", &rar4(0x0080, 0), &p), locked("a.bin"));
    assert_eq!(
        scan_one("a.rar", &rar4(0x0080, 0), &Policy::builtin()),
        None
    );
}

#[test]
fn seven_zip_archives_with_aes_are_refused() {
    let p = strict();
    for (name, encrypted) in [
        ("plain-header-aes.7z", true),
        ("plain-header.7z", false),
        ("lzma-header-aes.7z", true),
        ("lzma-header.7z", false),
        ("lzma2-header-aes.7z", true),
        ("encrypted-header.7z", true),
    ] {
        let expected = encrypted.then(|| (RefusalKind::Encrypted, "a.7z".to_owned()));
        assert_eq!(scan_one("a.7z", &fixture(name), &p), expected, "{name}");
        assert_eq!(scan_one("a.7z", &fixture(name), &Policy::builtin()), None);
        // By bytes too.
        let expected = encrypted.then(|| (RefusalKind::Encrypted, "a.dat".to_owned()));
        assert_eq!(scan_one("a.dat", &fixture(name), &p), expected, "{name}");
    }
}

// --- Rule 4: what cannot be read is refused --------------------------------

#[test]
fn an_archive_that_cannot_be_read_cannot_be_checked() {
    let p = strict();
    let archive = zip(&[file("run.exe", b"MZ")]);
    // Without its end record the local headers still give the entry.
    let truncated = &archive[..archive.len() - 10];
    assert_eq!(
        scan_one("a.zip", truncated, &p),
        blocked("a.zip (contains run.exe)")
    );
    assert_eq!(
        scan_one("a.zip", b"not a zip at all", &p),
        unchecked("a.zip")
    );
    assert_eq!(
        scan_one("a.rar", b"Rar!\x1a\x07\x01\x00\xff", &p),
        unchecked("a.rar")
    );
    assert_eq!(
        scan_one("a.7z", b"7z\xbc\xaf\x27\x1c\0\x04", &p),
        unchecked("a.7z")
    );
    let mut seven = fixture("lzma-header-aes.7z");
    seven.truncate(seven.len() - 30);
    assert_eq!(scan_one("a.7z", &seven, &p), unchecked("a.7z"));
    // RAR and 7z are not read when passwords do not matter.
    assert_eq!(scan_one("a.rar", b"junk", &Policy::builtin()), None);
    assert_eq!(scan_one("a.7z", b"junk", &Policy::builtin()), None);
    // The outer name is still a file name, and a definite reason wins.
    assert_eq!(scan_one("a.exe", b"not a zip", &p), blocked("a.exe"));
    let raw = message(&[(&named("a.zip"), b"junk"), (&named("run.exe"), b"MZ")]);
    assert_eq!(kind_name(scan(&raw, &p)), blocked("run.exe"));
    let text = Refusal::new(RefusalKind::Unchecked, vec!["a.zip".into()]);
    assert_eq!(text.text(), "attachment could not be checked: a.zip");
}

#[test]
fn a_policy_that_refuses_nothing_checks_nothing() {
    let raw = message(&[(&named("a.zip"), b"junk")]);
    assert_eq!(scan(&raw, &policy(&[], false)), None);
    assert_eq!(
        kind_name(scan(&raw, &policy(&[], true))),
        unchecked("a.zip")
    );
}

#[test]
fn the_part_limit_refuses() {
    let p = Policy::builtin();
    let build = |before: usize| {
        let mut parts: Vec<(String, &[u8])> = (0..before)
            .map(|i| (named(&format!("f{i}.txt")), &b"x"[..]))
            .collect();
        parts.push((named("run.exe"), b"MZ"));
        let refs: Vec<(&str, &[u8])> = parts.iter().map(|(h, b)| (h.as_str(), *b)).collect();
        message(&refs)
    };
    // The root and the text part come first: the .exe is part 999 + 3.
    assert_eq!(
        kind_name(scan(&build(MAX_PARTS - 3), &p)),
        blocked("run.exe")
    );
    assert_eq!(
        kind_name(scan(&build(MAX_PARTS - 2), &p)),
        unchecked("the message")
    );
}

#[test]
fn the_parsers_own_limits_refuse() {
    let p = Policy::builtin();
    for depth in [20usize, 100] {
        let mut raw = String::from("From: a@b\r\nMIME-Version: 1.0\r\n");
        for i in 0..depth {
            raw.push_str(&format!(
                "Content-Type: multipart/mixed; boundary=b{i}\r\n\r\n--b{i}\r\n"
            ));
        }
        raw.push_str("Content-Type: application/octet-stream; name=run.exe\r\n\r\nMZ\r\n");
        for i in (0..depth).rev() {
            raw.push_str(&format!("--b{i}--\r\n"));
        }
        assert!(
            scan(raw.as_bytes(), &p).is_some(),
            "multipart depth {depth}"
        );
        let mut raw = String::new();
        for _ in 0..depth {
            raw.push_str("From: a@b\r\nMIME-Version: 1.0\r\nContent-Type: message/rfc822\r\n\r\n");
        }
        raw.push_str(
            "From: a@b\r\nContent-Type: application/octet-stream; name=run.exe\r\n\r\nMZ\r\n",
        );
        assert!(scan(raw.as_bytes(), &p).is_some(), "message depth {depth}");
    }
    // Attached messages in base64, one inside the other.
    let mut inner = message(&[(&named("run.exe"), b"MZ")]);
    for level in 1..=5 {
        inner = message(&[("Content-Type: message/rfc822", &inner)]);
        assert!(scan(&inner, &p).is_some(), "base64 levels {level}");
    }
    // Shallow ones are read, not refused for depth.
    let clean = message(&[("Content-Type: message/rfc822", &message(&[]))]);
    assert_eq!(scan(&clean, &p), None);
}

#[test]
fn the_entry_limit_counts_every_entry_of_every_archive() {
    let p = Policy::builtin();
    // A walked header the directory points at is not counted again: an
    // archive of n files costs n.
    let names: Vec<String> = (0..=MAX_ENTRIES).map(|i| format!("{i}.txt")).collect();
    let build = |n: usize| {
        let entries: Vec<Z<'_>> = names[..n].iter().map(|n| file(n, b"")).collect();
        zip(&entries)
    };
    let raw = message(&[(&named("a.zip"), &build(9000))]);
    let (refusal, work) = scan_counted(&raw, std::slice::from_ref(&p));
    assert_eq!((refusal, work.entries), (None, 9000));
    assert_eq!(
        scan_one("a.zip", &build(MAX_ENTRIES + 1), &p),
        unchecked("a.zip")
    );
    // Across archives too.
    let half = build(MAX_ENTRIES / 2 + 1);
    let raw = message(&[(&named("a.zip"), &half), (&named("b.zip"), &half)]);
    assert_eq!(kind_name(scan(&raw, &p)), unchecked("b.zip"));
}

#[test]
fn a_nested_zip_past_the_size_limit_cannot_be_checked() {
    let p = Policy::builtin();
    let inner = zip(&[
        Z {
            deflate: true,
            ..file("zeros.txt", &vec![0; MAX_INFLATED])
        },
        file("run.exe", b"MZ"),
    ]);
    let outer = zip(&[Z {
        deflate: true,
        ..file("inner.zip", &inner)
    }]);
    assert!(inner.len() < MAX_INFLATED);
    assert!(scan_one("outer.zip", &outer, &p).is_some());
    let padded: Vec<u8> = [vec![0; MAX_INFLATED], inner].concat();
    let outer = zip(&[Z {
        deflate: true,
        ..file("inner.zip", &padded)
    }]);
    assert_eq!(
        scan_one("outer.zip", &outer, &p),
        unchecked("outer.zip (contains inner.zip)")
    );
}

#[test]
fn an_archive_past_the_size_limit_is_not_read_even_from_its_start() {
    // A RAR's headers come first: cut at the limit it would still read.
    let big = [rar5(true, false), vec![0; MAX_INFLATED]].concat();
    let outer = zip(&[Z {
        deflate: true,
        ..file("big.rar", &big)
    }]);
    assert_eq!(
        scan_one("outer.zip", &outer, &strict()),
        unchecked("outer.zip (contains big.rar)")
    );
    let small = zip(&[file("small.rar", &rar5(true, false))]);
    assert_eq!(
        scan_one("outer.zip", &small, &strict()),
        locked("outer.zip (contains small.rar)")
    );
    // Past the limit the scan stops: a program in a later part is not
    // reached, and the message is unchecked, not refused for its type.
    let zeros = zip(&[Z {
        deflate: true,
        ..file("inner.zip", &vec![0; MAX_INFLATED + 1])
    }]);
    let raw = message(&[(&named("outer.zip"), &zeros), (&named("run.exe"), b"MZ")]);
    assert_eq!(
        kind_name(scan(&raw, &Policy::builtin())).map(|r| r.0),
        Some(RefusalKind::Unchecked)
    );
}

#[test]
fn entries_of_a_self_extractor_are_extracted_where_they_are() {
    let inner = zip(&[file("run.exe", b"MZ")]);
    let archive = zip_after(
        &[b'M'; 300],
        &[Z {
            deflate: true,
            ..file("inner.zip", &inner)
        }],
    );
    assert_eq!(
        scan_one("tool.zip", &archive, &Policy::builtin()),
        blocked("tool.zip (contains inner.zip (contains run.exe))")
    );
}

#[test]
fn the_total_inflated_is_bounded() {
    let p = Policy::builtin();
    let clean = zip(&[file("a.txt", b"x")]);
    let big = [vec![0; MAX_INFLATED - clean.len()], clean].concat();
    let bomb = || Z {
        deflate: true,
        ..file("bomb.zip", &big)
    };
    let last = zip(&[file("run.exe", b"MZ")]);
    // One bomb leaves room for the archive after it.
    let last_entry = || Z {
        deflate: true,
        ..file("last.zip", &last)
    };
    let outer = zip(&[bomb(), last_entry()]);
    assert!(outer.len() < 100_000);
    assert_eq!(
        scan_one("outer.zip", &outer, &p),
        blocked("outer.zip (contains last.zip (contains run.exe))")
    );
    // As many as the total allows leave none: refused, not let through.
    let mut entries: Vec<Z<'_>> = (0..MAX_INFLATED_TOTAL / MAX_INFLATED)
        .map(|_| bomb())
        .collect();
    entries.push(last_entry());
    let raw = message(&[(&named("outer.zip"), &zip(&entries))]);
    let (refusal, work) = scan_counted(&raw, std::slice::from_ref(&p));
    assert_eq!(
        kind_name(refusal).map(|r| r.0),
        Some(RefusalKind::Unchecked)
    );
    assert!(work.output <= MAX_INFLATED_TOTAL + MAGIC_LEN, "{work:?}");
}

#[test]
fn zips_are_opened_four_levels_deep() {
    let p = Policy::builtin();
    // Deflated, so that no end record of an inner archive shows through.
    let packed = |name: &str, data: &[u8]| {
        zip(&[Z {
            deflate: true,
            ..file(name, data)
        }])
    };
    let innermost = zip(&[file("run.exe", b"MZ")]);
    // Four levels: the attachment and three inside; the .exe in the
    // fourth is seen.
    let two = packed("l2.zip", &packed("l3.zip", &packed("l4.zip", &innermost)));
    assert_eq!(
        scan_one("l1.zip", &two, &p),
        blocked("l1.zip (contains l2.zip (contains l3.zip (contains l4.zip (contains run.exe))))")
    );
    // A fifth cannot be checked, by its name or by its bytes.
    assert_eq!(
        scan_one("l0.zip", &packed("l1.zip", &two), &p),
        unchecked("l0.zip (contains l1.zip (contains l2.zip (contains l3.zip (contains l4.zip))))")
    );
    let renamed = packed(
        "l1.zip",
        &packed("l2.zip", &packed("l3.zip", &packed("data.bin", &innermost))),
    );
    assert_eq!(
        scan_one("l0.zip", &renamed, &p),
        unchecked(
            "l0.zip (contains l1.zip (contains l2.zip (contains l3.zip (contains data.bin))))"
        )
    );
    // A RAR at that depth matters only for passwords.
    let rar = rar5(false, false);
    let deep = packed(
        "l1.zip",
        &packed("l2.zip", &packed("l3.zip", &packed("x.rar", &rar))),
    );
    assert_eq!(scan_one("l0.zip", &deep, &p), None);
    assert_eq!(
        scan_one("l0.zip", &deep, &strict()),
        unchecked("l0.zip (contains l1.zip (contains l2.zip (contains l3.zip (contains x.rar))))")
    );
}

#[test]
fn an_undecodable_part_that_may_be_an_archive_cannot_be_checked() {
    let p = Policy::builtin();
    let part = |headers: &str| {
        format!(
            "Content-Type: multipart/mixed; boundary=o\r\n\r\n--o\r\n{headers}\r\n\
             Content-Transfer-Encoding: x-uuencode\r\n\r\nbegin 644 a.zip\r\n`\r\nend\r\n--o--\r\n"
        )
    };
    let raw = part("Content-Type: application/zip; name=\"a.zip\"");
    assert_eq!(kind_name(scan(raw.as_bytes(), &p)), unchecked("a.zip"));
    let raw = part("Content-Type: application/octet-stream");
    assert_eq!(
        kind_name(scan(raw.as_bytes(), &p)),
        unchecked("unnamed attachment")
    );
    // A text body in an odd encoding is a body.
    let raw = part("Content-Type: text/plain");
    assert_eq!(scan(raw.as_bytes(), &p), None);
}

// --- Rule 2: every reading -------------------------------------------------

#[test]
fn every_filename_and_name_parameter_is_read() {
    let p = Policy::builtin();
    for headers in [
        "Content-Type: application/octet-stream\r\n\
         Content-Disposition: attachment; filename=\"notes.txt\"; filename*=UTF-8''run.exe",
        "Content-Type: application/octet-stream\r\n\
         Content-Disposition: attachment; filename*=UTF-8''run.exe; filename=\"notes.txt\"",
        "Content-Type: application/octet-stream\r\n\
         Content-Disposition: attachment; filename=\"notes.txt\"; filename=\"run.exe\"",
        "Content-Type: application/octet-stream; name=\"notes.txt\"; name=\"run.exe\"",
        "Content-Type: application/octet-stream; name=\"notes.txt\"\r\n\
         Content-Disposition: attachment; filename=\"a.txt\"; filename=\"run.exe\"",
        "Content-Type: application/octet-stream\r\n\
         Content-Disposition: attachment; filename*=UTF-8''run.exe%00.txt",
    ] {
        let refusal = scan(&message(&[(headers, b"MZ")]), &p);
        assert_eq!(
            refusal.map(|r| r.kind),
            Some(RefusalKind::Type),
            "{headers}"
        );
    }
}

#[test]
fn a_name_is_read_whole_and_cut_at_a_nul() {
    assert_eq!(
        scan_one("a.zip", &fixture("nul.zip"), &Policy::builtin()),
        blocked("a.zip (contains run.exe.txt)")
    );
    // Whole, too: the part after the NUL.
    let archive = zip(&[file("notes.txt\0run.exe", b"MZ")]);
    assert!(scan_one("a.zip", &archive, &Policy::builtin()).is_some());
}

#[test]
fn zip_layouts_some_extractors_open_are_read() {
    for name in [
        "local-upath.zip",
        "no-cd.zip",
        "cdsize0.zip",
        "fake-eocd-comment.zip",
        "extra-local.zip",
    ] {
        let refusal = scan_one("a.zip", &fixture(name), &Policy::builtin());
        assert_eq!(refusal, blocked("a.zip (contains run.exe)"), "{name}");
    }
}

#[test]
fn an_attached_messages_own_name_is_a_file_too() {
    // Every reading wins over a subject that ends like an extension.
    let p = Policy::builtin();
    let inner = message(&[]);
    let attached = "Content-Type: message/rfc822; name=\"x.hta\"";
    assert_eq!(
        kind_name(scan(&message(&[(attached, &inner)]), &p)),
        blocked("x.hta")
    );
    let attached = "Content-Type: message/rfc822\r\n\
                    Content-Disposition: attachment; filename=\"Order from example.com\"";
    assert_eq!(
        kind_name(scan(&message(&[(attached, &inner)]), &p)),
        blocked("Order from example.com")
    );
}

#[test]
fn archives_are_known_by_their_type() {
    let archive = zip_after(b"stub", &[file("run.exe", b"MZ")]);
    for kind in [
        "application/zip",
        "application/x-zip-compressed",
        "APPLICATION/X-ZIP",
    ] {
        let headers = format!("Content-Type: {kind}");
        assert_eq!(
            kind_name(scan(&message(&[(&headers, &archive)]), &Policy::builtin())),
            blocked("unnamed attachment (contains run.exe)"),
            "{kind}"
        );
    }
    let rar = [vec![b'M'; 100], rar5(true, false)].concat();
    for kind in [
        "application/vnd.rar",
        "application/x-rar",
        "application/x-rar-compressed",
    ] {
        let headers = format!("Content-Type: {kind}");
        assert_eq!(
            kind_name(scan(&message(&[(&headers, &rar)]), &strict())),
            locked("unnamed attachment"),
            "{kind}"
        );
    }
    let seven = [vec![b'M'; 100], fixture("aes-plain.7z")].concat();
    let headers = "Content-Type: application/x-7z-compressed";
    assert_eq!(
        kind_name(scan(&message(&[(headers, &seven)]), &strict())),
        locked("unnamed attachment")
    );
    assert_eq!(
        scan(&message(&[("Content-Type: text/zip", &rar)]), &strict()),
        None
    );
}

#[test]
fn first_bytes_are_judged_after_the_whole_body_is_decoded() {
    // A soft line break after many spaces, then the archive.
    let archive = zip(&[file("run.exe", b"MZ")]);
    let mut body = format!("={}\r\n", " ".repeat(300));
    for chunk in archive.chunks(20) {
        for b in chunk {
            body.push_str(&format!("={b:02X}"));
        }
        body.push_str("=\r\n");
    }
    let raw = format!(
        "Content-Type: multipart/mixed; boundary=o\r\n\r\n--o\r\n\
         Content-Type: application/octet-stream\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n\
         {body}\r\n--o--\r\n"
    );
    assert_eq!(
        kind_name(scan(raw.as_bytes(), &Policy::builtin())),
        blocked("unnamed attachment (contains run.exe)")
    );
}

// --- Section 4: work is counted, not only output ---------------------------

/// An outer ZIP whose `n` directory entries all point at the one local
/// header at 0, which holds `payload`.
fn overlapping(n: usize, name: &str, payload: &[u8], method: u16) -> Vec<u8> {
    let mut out = b"PK\x03\x04".to_vec();
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(payload);
    let mut central = Vec::new();
    for _ in 0..n {
        central.extend_from_slice(b"PK\x01\x02");
        central.extend_from_slice(&[20, 0, 20, 0, 0, 0]);
        central.extend_from_slice(&method.to_le_bytes());
        central.extend_from_slice(&[0; 8]);
        central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        central.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0; 12]);
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let offset = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0\xFF\xFF\xFF\xFF");
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn directory_entries_sharing_a_header_read_it_once() {
    let n = 2000;
    let names: Vec<String> = (0..n).map(|i| format!("{i:05}")).collect();
    let entries: Vec<Z<'_>> = names.iter().map(|s| file(s, b"")).collect();
    let inner = zip(&entries);
    let outer = overlapping(n, "x.zip", &inner, 0);
    let raw = message(&[(&named("a.zip"), &outer)]);
    let (refusal, work) = scan_counted(&raw, &[Policy::builtin()]);
    assert_eq!(refusal, None);
    // At the outer level the sweep finds the n central headers and the
    // inner archive's n central headers, whose local headers each is
    // pointed at through the inner directory's own end record; opening the
    // inner archive, stored, reads the same bytes, and nothing counts
    // twice.
    assert_eq!(work.entries, 2 * n);
    assert_eq!(work.input, MAGIC_LEN + inner.len());
}

/// A deflate stream of `n` empty stored blocks, then a final empty one.
fn empty_blocks(n: usize) -> Vec<u8> {
    let mut stream = Vec::new();
    for _ in 0..n {
        stream.extend_from_slice(&[0x00, 0x00, 0x00, 0xFF, 0xFF]);
    }
    stream.extend_from_slice(&[0x01, 0x00, 0x00, 0xFF, 0xFF]);
    stream
}

#[test]
fn input_that_inflates_to_nothing_still_spends_the_budget() {
    let stream = empty_blocks(200_000);
    let outer = overlapping(400, "x.bin", &stream, 8);
    let raw = message(&[(&named("a.zip"), &outer)]);
    let (refusal, work) = scan_counted(&raw, &[Policy::builtin()]);
    assert_eq!(refusal, None);
    assert_eq!(work.input, stream.len());
    // With little budget left, reading the head stops at the limit.
    let archive = read_zip(&outer, &mut fresh()).unwrap();
    let mut nearly = Budget {
        input: MAX_INPUT_TOTAL - 1000,
        ..Budget::default()
    };
    let entry = &archive.entries[0];
    assert_eq!(
        archive.extract(entry, Some(MAGIC_LEN), &mut nearly),
        Err(Fail::Limit)
    );
    assert!(nearly.input <= MAX_INPUT_TOTAL);
}

// --- The decoders ------------------------------------------------------------

#[test]
fn lzma_and_lzma2_streams_of_liblzma_decode() {
    let plain = fixture("text.bin");
    let packed = fixture("text.lzma");
    let props = [0x5D, 0, 0, 1, 0];
    let (out, used) = pair(lzma::lzma(&props, &packed, plain.len()));
    assert_eq!(out.as_deref(), Some(&plain[..]));
    assert!(used > packed.len() - 16 && used <= packed.len(), "{used}");
    assert_eq!(
        pair(lzma::lzma(&props, &packed[..packed.len() / 2], plain.len())).0,
        None
    );
    assert_eq!(pair(lzma::lzma(&props, &packed, plain.len() + 1)).0, None);
    assert_eq!(
        pair(lzma::lzma(&[0xFF, 0, 0, 1, 0], &packed, plain.len())).0,
        None
    );
    assert_eq!(pair(lzma::lzma(&props[..4], &packed, plain.len())).0, None);

    let packed = fixture("text.lzma2");
    let (out, used) = pair(lzma::lzma2(&packed, plain.len(), usize::MAX));
    assert_eq!(out.as_deref(), Some(&plain[..]));
    assert_eq!(used, packed.len());
    assert_eq!(
        pair(lzma::lzma2(&packed, plain.len() - 1, usize::MAX)).0,
        None
    );
    assert_eq!(
        pair(lzma::lzma2(&packed, plain.len() + 1, usize::MAX)).0,
        None
    );
    assert_eq!(
        pair(lzma::lzma2(
            &packed[..packed.len() / 2],
            plain.len(),
            usize::MAX
        ))
        .0,
        None
    );
}

#[test]
fn lzma2_chunks_are_counted() {
    // Chunks of one LZMA byte that each reset the state.
    let chunks = |n: usize| {
        let mut packed = vec![0xE0, 0x00, 0x00, 0x00, 0x06, 0x04, 0, 0, 0, 0, 0, 0, 0];
        for _ in 1..n {
            packed.extend_from_slice(&[0xA0, 0x00, 0x00, 0x00, 0x06, 0, 0, 0, 0, 0, 0, 0]);
        }
        packed.push(0);
        packed
    };
    let n = 5000;
    let decoded = lzma::lzma2(&chunks(n), n, usize::MAX);
    // Each reset sets the literal table (lc 4) up again, and counts; each
    // chunk's input counts.
    let table = 2 * (0x300 << 4);
    assert_eq!(decoded.tables, n * table);
    let (out, used) = pair(decoded);
    assert_eq!(out.map(|o| o.len()), Some(n));
    assert_eq!(used, 13 + 12 * (n - 1) + 1);
    // Tables past the limit are not set up: the chunk that would pass it
    // stops the decoder, and its table counts.
    let decoded = lzma::lzma2(&chunks(100), 100, 10 * table);
    assert_eq!((decoded.out, decoded.tables), (None, 11 * table));
    // Stored chunks, with and without a dictionary reset.
    let mut stored = vec![
        0x01, 0x00, 0x02, b'a', b'b', b'c', 0x02, 0x00, 0x00, b'd', 0x00,
    ];
    assert_eq!(
        pair(lzma::lzma2(&stored, 4, usize::MAX)).0.as_deref(),
        Some(&b"abcd"[..])
    );
    assert_eq!(pair(lzma::lzma2(&stored, 3, usize::MAX)).0, None);
    stored[0] = 0x03;
    assert_eq!(pair(lzma::lzma2(&stored, 4, usize::MAX)).0, None);
}

#[test]
fn decoders_survive_garbage() {
    // Every prefix and a few corruptions of every fixture: no panic.
    let mut inputs: Vec<Vec<u8>> = [
        "lzma-header-aes.7z",
        "lzma2-header-aes.7z",
        "encrypted-header.7z",
        "aes-deflate.7z",
        "info-zip-password.zip",
        "local-upath.zip",
    ]
    .iter()
    .map(|n| fixture(n))
    .collect();
    inputs.push(rar4(0, 0));
    inputs.push(rar5(false, true));
    inputs.push(zip(&[file("a.zip", &zip(&[file("b", b"c")]))]));
    inputs.push(zip64(&[file("a", b"b")]));
    for input in inputs {
        for end in 0..input.len() {
            let cut = &input[..end];
            let _ = rar::encrypted(cut, &mut fresh());
            let _ = sevenz::encrypted(cut, &mut fresh());
            let _ = scan_one("a.zip", cut, &strict());
        }
        for at in 0..input.len() {
            for flip in [0x5A, 0xFF, 0x80] {
                let mut bad = input.clone();
                bad[at] ^= flip;
                let _ = rar::encrypted(&bad, &mut fresh());
                let _ = sevenz::encrypted(&bad, &mut fresh());
                let _ = scan_one("a.zip", &bad, &strict());
            }
        }
    }
    let packed = fixture("text.lzma");
    for at in 0..packed.len() {
        let mut bad = packed.clone();
        bad[at] ^= 0xA5;
        let _ = pair(lzma::lzma(&[0x5D, 0, 0, 1, 0], &bad, 8002));
        let _ = pair(lzma::lzma2(&bad, 8002, usize::MAX));
    }
}

#[test]
fn rar_sizes_that_overflow_are_unreadable() {
    let mut data = b"Rar!\x1a\x07\x00".to_vec();
    let mut block = vec![0, 0, 0x74];
    block.extend_from_slice(&0x0100u16.to_le_bytes());
    block.extend_from_slice(&36u16.to_le_bytes());
    block.extend_from_slice(&0xFFFF_FFDBu32.to_le_bytes());
    block.resize(32, 0);
    block.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    data.extend(block);
    assert_eq!(rar::encrypted(&data, &mut fresh()), Err(Fail::Unreadable));
    // A RAR 5 header whose data size reaches past usize::MAX.
    let mut header = vint(1);
    header.extend(vint(2));
    header.extend(vint(u64::MAX - 20));
    let mut data = b"Rar!\x1a\x07\x01\x00".to_vec();
    data.extend_from_slice(&[0; 4]);
    data.extend(vint(header.len() as u64));
    data.extend(header);
    assert_eq!(rar::encrypted(&data, &mut fresh()), Err(Fail::Unreadable));
}

// --- Guards the cases above do not reach ------------------------------------

#[test]
fn either_header_saying_encrypted_is_enough() {
    let central_only = zip(&[Z {
        flags: 1,
        local_flags: Some(0),
        ..file("b.txt", b"x")
    }]);
    assert_eq!(scan_one("a.zip", &central_only, &strict()), locked("a.zip"));
    let local_only = zip(&[Z {
        local_flags: Some(1),
        ..file("b.txt", b"x")
    }]);
    assert_eq!(scan_one("a.zip", &local_only, &strict()), locked("a.zip"));
}

#[test]
fn an_archive_in_an_encrypted_entry_is_not_opened() {
    // The test's "encryption" leaves the bytes readable; a real one would
    // not, and the scanner must not try. Without blockEncrypted encrypted
    // content is accepted unseen; with it, it is refused.
    let inner = zip(&[file("run.exe", b"MZ")]);
    let outer = zip(&[Z {
        flags: 1,
        deflate: true,
        ..file("x.zip", &inner)
    }]);
    assert_eq!(scan_one("outer.zip", &outer, &Policy::builtin()), None);
    assert_eq!(
        scan_one("outer.zip", &outer, &strict()),
        locked("outer.zip")
    );
}

#[test]
fn an_empty_filename_leaves_the_name() {
    let archive = zip_after(b"stub", &[file("run.exe", b"MZ")]);
    let headers = "Content-Type: application/octet-stream; name=\"tool.zip\"\r\n\
                   Content-Disposition: attachment; filename=\"\"";
    assert_eq!(
        kind_name(scan(&message(&[(headers, &archive)]), &Policy::builtin())),
        blocked("tool.zip (contains run.exe)")
    );
}

#[test]
fn rar_and_7z_known_by_name_are_found_after_a_stub() {
    let p = strict();
    let stub = vec![b'M'; 5000];
    let rar = [stub.clone(), rar5(true, false)].concat();
    assert_eq!(scan_one("a.rar", &rar, &p), locked("a.rar"));
    // By its bytes, whatever the name (rule 2).
    assert_eq!(scan_one("a.bin", &rar, &p), locked("a.bin"));
    let seven = [stub, fixture("lzma-header-aes.7z")].concat();
    assert_eq!(scan_one("a.7z", &seven, &p), locked("a.7z"));
    assert_eq!(scan_one("a.bin", &seven, &p), locked("a.bin"));
    // Past the stub's limit it is not looked for.
    let far = [vec![0; MAX_STUB + 1], rar5(true, false)].concat();
    assert_eq!(scan_one("a.rar", &far, &p), unchecked("a.rar"));
}

#[test]
fn rar_blocks_out_of_shape_or_past_the_end() {
    // A main header 2 bytes long: read on from there, the bytes would make
    // up an encrypted file header.
    let mut bad = b"Rar!\x1a\x07\x00".to_vec();
    bad.extend_from_slice(&[0, 0, 0x73, 0, 0, 2, 0]);
    bad.extend_from_slice(&[7, 0]);
    bad.extend_from_slice(&[0, 0, 0x74, 0x04, 0x80, 0x20, 0, 0, 0, 0, 0]);
    bad.extend_from_slice(&[0; 40]);
    assert_eq!(rar::encrypted(&bad, &mut fresh()), Err(Fail::Unreadable));
    // After the end block, nothing belongs to the archive.
    let after = [rar4(0, 0), rar4_block(0x73, 0x0080, &[0; 6])].concat();
    assert_eq!(rar::encrypted(&after, &mut fresh()), Ok(false));
    let mut after = rar5(false, false);
    after.extend(rar5_header(4, &[0, 0, 15], &[], &[]));
    assert_eq!(rar::encrypted(&after, &mut fresh()), Ok(false));
    // Without an end block, or cut short, or with bytes after the last
    // block, unrar lists what came before: clean, as long as the first
    // block was one.
    let whole = rar4(0, 0);
    let no_end = &whole[..whole.len() - 7];
    assert_eq!(rar::encrypted(no_end, &mut fresh()), Ok(false));
    assert_eq!(
        rar::encrypted(&no_end[..no_end.len() - 1], &mut fresh()),
        Ok(false)
    );
    let trailing = [no_end, &[0xEE; 5][..]].concat();
    assert_eq!(rar::encrypted(&trailing, &mut fresh()), Ok(false));
    let trailing = [&whole[..], &[0xEE; 40][..]].concat();
    assert_eq!(rar::encrypted(&trailing, &mut fresh()), Ok(false));
    assert_eq!(
        scan_one("a.rar", &[no_end, &[0xEE; 5][..]].concat(), &strict()),
        None
    );
    // An encrypted file after a block that cannot be read is not reached
    // by unrar either; one before it is.
    let locked = rar4(0, 0x0004);
    assert_eq!(
        rar::encrypted(&[&locked[..], &[0xEE; 5][..]].concat(), &mut fresh()),
        Ok(true)
    );
    let whole = rar5(false, false);
    let no_end = &whole[..whole.len() - 8];
    assert_eq!(rar::encrypted(no_end, &mut fresh()), Ok(false));
    assert_eq!(
        rar::encrypted(&no_end[..no_end.len() - 1], &mut fresh()),
        Err(Fail::Unreadable)
    );
    // Every header counts.
    let mut budget = fresh();
    rar::encrypted(&rar4(0, 0), &mut budget).unwrap();
    assert_eq!(budget.entries, 3);
}

/// A 7z of only a header: `header` follows the signature header.
fn seven_z(header: &[u8]) -> Vec<u8> {
    let mut out = b"7z\xbc\xaf\x27\x1c\x00\x04\0\0\0\0".to_vec();
    out.extend_from_slice(&0u64.to_le_bytes());
    out.extend_from_slice(&(header.len() as u64).to_le_bytes());
    out.extend_from_slice(&[0; 4]);
    out.extend_from_slice(header);
    out
}

#[test]
fn a_packed_7z_header_is_unpacked_once_and_within_the_budget() {
    // An encoded header whose packed stream is itself, stored: read once,
    // then unreadable.
    let header = [
        0x17, 0x06, 0x00, 0x01, 0x09, 18, 0x00, 0x07, 0x0B, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0C, 18,
        0x00, 0x00,
    ];
    assert_eq!(header.len(), 18);
    assert_eq!(
        sevenz::encrypted(&seven_z(&header), &mut fresh()),
        Err(Fail::Unreadable)
    );
    // A header that does not fit the budget is not unpacked.
    let archive = fixture("lzma-header-aes.7z");
    let mut spent = Budget {
        output: MAX_INFLATED_TOTAL - 10,
        ..Budget::default()
    };
    assert_eq!(sevenz::encrypted(&archive, &mut spent), Err(Fail::Limit));
    assert_eq!(spent.input, 0);
    let mut budget = fresh();
    assert_eq!(sevenz::encrypted(&archive, &mut budget), Ok(true));
    assert!(budget.output > 10 && budget.input > 10, "{budget:?}");
    let mut budget = fresh();
    assert_eq!(
        sevenz::encrypted(&fixture("lzma2-header-aes.7z"), &mut budget),
        Ok(true)
    );
    assert!(budget.output > 10 && budget.input > 10, "{budget:?}");
    // The decoder's literal table is work too, charged as searched: with
    // too little left, neither header is unpacked.
    for name in ["lzma-header-aes.7z", "lzma2-header-aes.7z"] {
        let mut budget = fresh();
        sevenz::encrypted(&fixture(name), &mut budget).unwrap();
        assert!(budget.searched >= 2 * 0x300, "{name}: {budget:?}");
        let mut spent = Budget {
            searched: MAX_SEARCHED - 100,
            ..Budget::default()
        };
        assert_eq!(
            sevenz::encrypted(&fixture(name), &mut spent),
            Err(Fail::Limit),
            "{name}"
        );
    }
}

#[test]
fn seven_zip_headers_packed_with_deflate_are_read_and_others_are_not() {
    let p = strict();
    assert_eq!(
        scan_one("a.7z", &fixture("aes-plain.7z"), &p),
        locked("a.7z")
    );
    assert_eq!(
        scan_one("a.7z", &fixture("aes-deflate.7z"), &p),
        locked("a.7z")
    );
    assert_eq!(scan_one("a.7z", &fixture("copy-plain.7z"), &p), None);
    assert_eq!(scan_one("a.7z", &fixture("copy-deflate.7z"), &p), None);
    assert_eq!(
        scan_one("a.7z", &fixture("aes-bzip2.7z"), &p),
        unchecked("a.7z")
    );
    assert_eq!(
        scan_one("a.7z", &fixture("aes-bzip2.7z"), &Policy::builtin()),
        None
    );
}

#[test]
fn aes_in_additional_7z_streams_counts() {
    // kHeader, kAdditionalStreamsInfo: one pack stream, one folder of one
    // AES coder.
    let mut header = vec![0x01, 0x03];
    header.extend_from_slice(&[0x06, 0x00, 0x01, 0x09, 16, 0x00]);
    header.extend_from_slice(&[0x07, 0x0B, 0x01, 0x00, 0x01, 0x04, 0x06, 0xF1, 0x07, 0x01]);
    header.extend_from_slice(&[0x0C, 16, 0x00, 0x00, 0x00]);
    assert_eq!(sevenz::encrypted(&seven_z(&header), &mut fresh()), Ok(true));
    header[1] = 0x04; // the same as main streams
    assert_eq!(sevenz::encrypted(&seven_z(&header), &mut fresh()), Ok(true));
    header[8 + 7] = 0x02; // not AES
    assert_eq!(
        sevenz::encrypted(&seven_z(&header), &mut fresh()),
        Ok(false)
    );
}

// --- Guards, one case each (found by the seeded-bug check) -----------------

#[test]
fn lzma2_chunks_reset_state_and_properties() {
    let plain = fixture("chunks.bin");
    let packed = fixture("chunks.lzma2");
    let (out, used) = pair(lzma::lzma2(&packed, plain.len(), usize::MAX));
    assert_eq!(out.as_deref(), Some(&plain[..]));
    assert_eq!(used, packed.len());
    // lc + lp over 4 is refused before the chunk is read.
    let packed = fixture("lc4lp1.lzma2");
    let (out, used) = pair(lzma::lzma2(
        &packed,
        fixture("lc4lp1.bin").len(),
        usize::MAX,
    ));
    assert_eq!((out, used), (None, 5));
    // A chunk that would pass the size is not read.
    let packed = fixture("text.lzma2");
    assert_eq!(pair(lzma::lzma2(&packed, 100, usize::MAX)), (None, 1));
    let stored = [0x01, 0x00, 0x02, b'a', b'b', b'c', 0x00];
    assert_eq!(pair(lzma::lzma2(&stored, 2, usize::MAX)), (None, 1));
}

#[test]
fn an_lzma_stream_must_start_with_a_zero_byte() {
    let plain = fixture("text.bin");
    let mut packed = fixture("text.lzma");
    packed[0] = 1;
    assert_eq!(
        pair(lzma::lzma(&[0x5D, 0, 0, 1, 0], &packed, plain.len())).0,
        None
    );
}

#[test]
fn zip_entries_only_one_reader_finds() {
    let p = Policy::builtin();
    // A directory entry whose local header is not where it says.
    let mut archive = zip(&[file("run.exe", b"MZ")]);
    let central = archive.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    archive[central + 42..central + 46].copy_from_slice(&9999u32.to_le_bytes());
    archive[0..4].copy_from_slice(b"XX\x03\x04");
    assert_eq!(
        scan_one("a.zip", &archive, &p),
        blocked("a.zip (contains run.exe)")
    );
    // Local headers after a self-extractor's code, without a directory.
    let local = &zip(&[file("run.exe", b"MZ")])[..32 + 2 + 7];
    let sfx = [vec![b'M'; 1000], local.to_vec()].concat();
    assert_eq!(
        scan_one("a.zip", &sfx, &p),
        blocked("a.zip (contains run.exe)")
    );
    // An empty archive is readable and clean.
    let empty = zip(&[]);
    assert_eq!(scan_one("a.zip", &empty, &p), None);
}

#[test]
fn zip64_and_offsets_are_followed_where_only_the_directory_tells() {
    let p = Policy::builtin();
    // The directory names an .exe; the local header does not.
    let entry = Z {
        local_name: Some("run.txt"),
        ..file("run.exe", b"MZ")
    };
    let mut archive = zip64(std::slice::from_ref(&entry));
    // Break the walk, so that only the directory can be read.
    archive[0..4].copy_from_slice(b"XX\x03\x04");
    assert_eq!(
        scan_one("a.zip", &archive, &p),
        blocked("a.zip (contains run.exe)")
    );
    // With data in front, the ZIP64 record is found before the locator.
    let mut shifted = [vec![b'M'; 100], zip64(&[entry])].concat();
    shifted[100..104].copy_from_slice(b"XX\x03\x04");
    assert_eq!(
        scan_one("a.zip", &shifted, &p),
        blocked("a.zip (contains run.exe)")
    );
    // A stub longer than the walk looks through: only the directory's
    // offsets, shifted, lead to the data of the inner archive.
    let inner = zip(&[file("run.exe", b"MZ")]);
    let big = zip_after(
        &vec![b'M'; MAX_STUB + 100],
        &[Z {
            deflate: true,
            ..file("inner.zip", &inner)
        }],
    );
    assert_eq!(
        scan_one("tool.zip", &big, &p),
        blocked("tool.zip (contains inner.zip (contains run.exe))")
    );
}

/// A local header with no directory: `flags` and the sizes as given, a
/// ZIP64 extra field when `zip64`.
fn bare_local(name: &str, data: &[u8], flags: u16, sizes: u32, zip64: bool) -> Vec<u8> {
    let mut extra = Vec::new();
    if zip64 {
        extra.extend_from_slice(&1u16.to_le_bytes());
        extra.extend_from_slice(&16u16.to_le_bytes());
        extra.extend_from_slice(&(data.len() as u64).to_le_bytes());
        extra.extend_from_slice(&(data.len() as u64).to_le_bytes());
    }
    let mut out = b"PK\x03\x04\x14\x00".to_vec();
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&8u16.to_le_bytes());
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&sizes.to_le_bytes());
    out.extend_from_slice(&sizes.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&(extra.len() as u16).to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&extra);
    out.extend_from_slice(data);
    out
}

#[test]
fn streamed_entries_are_extracted_by_their_local_headers() {
    let p = Policy::builtin();
    let inner = deflated(&zip(&[file("run.exe", b"MZ")]));
    let want = blocked("a.zip (contains inner.zip (contains run.exe))");
    // Sizes in a descriptor after the data (bit 3), zero here.
    let streamed = [
        bare_local("inner.zip", &inner, 0x0008, 0, false),
        b"PK\x07\x08".to_vec(),
        vec![0; 12],
    ]
    .concat();
    assert_eq!(scan_one("a.zip", &streamed, &p), want);
    // Sizes in a ZIP64 extra field.
    let big = bare_local("inner.zip", &inner, 0, u32::MAX, true);
    assert_eq!(scan_one("a.zip", &big, &p), want);
}

#[test]
fn inflating_stops_where_it_must() {
    // Content that inflates in full, then a block of a reserved type.
    // The entry is damaged, though what came out reads as a ZIP; and what
    // that holds still counts.
    let damaged = |inner: &[u8]| {
        let mut stream = sync_flushed(inner);
        stream.push(0x07);
        scan_one(
            "outer.zip",
            &overlapping(1, "inner.zip", &stream, 8),
            &Policy::builtin(),
        )
    };
    let inner = zip(&[file("notes.txt", b"hi")]);
    assert_eq!(damaged(&inner), unchecked("outer.zip (contains inner.zip)"));
    let inner = zip(&[file("run.exe", b"MZ")]);
    assert_eq!(
        damaged(&inner),
        blocked("outer.zip (contains inner.zip (contains run.exe))")
    );
    // A stored entry over what is left is not copied.
    let archive = read_zip(&inner, &mut fresh()).unwrap();
    let mut nearly = Budget {
        output: MAX_INFLATED_TOTAL - 1,
        ..Budget::default()
    };
    let entry = &archive.entries[0];
    assert_eq!(archive.extract(entry, None, &mut nearly), Err(Fail::Limit));
    assert_eq!(nearly.output, MAX_INFLATED_TOTAL - 1);
    // A method this reader does not know: nothing to judge, no refusal.
    let unknown = zip(&[Z {
        method: Some(12),
        ..file("notes.txt", b"BZh9")
    }]);
    assert_eq!(scan_one("a.zip", &unknown, &Policy::builtin()), None);
    let unknown = zip(&[Z {
        method: Some(12),
        ..file("inner.zip", b"BZh9")
    }]);
    assert_eq!(
        scan_one("a.zip", &unknown, &Policy::builtin()),
        unchecked("a.zip (contains inner.zip)")
    );
}

#[test]
fn copying_and_inflating_both_count() {
    let names: Vec<String> = (0..10).map(|i| format!("{i}")).collect();
    let entries: Vec<Z<'_>> = names.iter().map(|s| file(s, b"")).collect();
    let inner = zip(&entries);
    let outer = overlapping(3, "x.zip", &inner, 0);
    let raw = message(&[(&named("a.zip"), &outer)]);
    let (_, work) = scan_counted(&raw, &[Policy::builtin()]);
    assert_eq!(
        (work.input, work.output),
        (MAGIC_LEN + inner.len(), MAGIC_LEN + inner.len())
    );
}

#[test]
fn rar_blocks_that_carry_data() {
    let budget = &mut fresh();
    // A long block (a RAR 3 subblock) with data of its own, then an
    // encrypted file: the data is skipped by its ADD_SIZE.
    let mut long = rar4_block(0x7a, 0x8000, &[4, 0, 0, 0]);
    long.extend_from_slice(b"\x74\x00\x00\x00");
    let data = [
        b"Rar!\x1a\x07\x00".to_vec(),
        rar4_block(0x73, 0, &[0; 6]),
        long,
        rar4(0, 0x0004)[7 + 13..].to_vec(),
    ]
    .concat();
    assert_eq!(rar::encrypted(&data, budget), Ok(true));
    // A large file's high size moves past the end: the archive ends there,
    // and the encrypted header the low size alone would reach is not read.
    let mut file = vec![0u8; 25];
    file[0] = 1; // PACK_SIZE low
    file.extend_from_slice(&1u32.to_le_bytes()); // HIGH_PACK_SIZE
    file.extend_from_slice(&[0; 4]);
    let data = [
        b"Rar!\x1a\x07\x00".to_vec(),
        rar4_block(0x73, 0, &[0; 6]),
        rar4_block(0x74, 0x8100, &file),
        b"x".to_vec(),
        rar4_block(0x74, 0x8004, &[0; 25]),
    ]
    .concat();
    assert_eq!(rar::encrypted(&data, &mut fresh()), Ok(false));
    // A RAR 5 service header that is encrypted.
    let mut data = b"Rar!\x1a\x07\x01\x00".to_vec();
    data.extend(rar5_header(1, &[0], &[], &[]));
    data.extend(rar5_header(
        3,
        &[0, 0, 0, 0, 0, 3, b'C', b'M', b'T'],
        &[(1, &[0u8; 34])],
        b"x",
    ));
    data.extend(rar5_header(5, &[0], &[], &[]));
    assert_eq!(rar::encrypted(&data, &mut fresh()), Ok(true));
}

/// 7z StreamsInfo of one pack stream of 16 bytes and the folder `folder`
/// (its bytes after the coder count), unpacking to `outputs` streams.
fn streams_with(folder: &[u8], outputs: usize) -> Vec<u8> {
    let mut out = vec![0x06, 0x00, 0x01, 0x09, 16, 0x00, 0x07, 0x0B, 0x01, 0x00];
    out.extend_from_slice(folder);
    out.push(0x0C);
    out.extend(std::iter::repeat_n(16u8, outputs));
    out.extend_from_slice(&[0x00, 0x00]);
    out
}

fn plain_7z(streams: &[u8]) -> Vec<u8> {
    let mut header = vec![0x01, 0x04];
    header.extend_from_slice(streams);
    header.push(0x00);
    seven_z(&header)
}

#[test]
fn main_7z_streams_after_additional_ones_with_substreams_are_read() {
    // Additional streams of one stored folder holding two files (their
    // SubStreamsInfo), then main streams of one AES folder.
    let copy = [0x01, 0x01, 0x00];
    let aes = [0x01, 0x04, 0x06, 0xF1, 0x07, 0x01];
    let mut additional = streams_with(&copy, 1);
    additional.pop(); // its kEnd comes after the substreams
    additional.extend_from_slice(&[0x08, 0x0D, 0x02, 0x09, 0x05, 0x0A, 0x01]);
    additional.extend_from_slice(&[0; 8]);
    additional.extend_from_slice(&[0x00, 0x00]);
    let mut header = vec![0x01, 0x03];
    header.extend_from_slice(&additional);
    header.push(0x04);
    header.extend_from_slice(&streams_with(&aes, 1));
    header.push(0x00);
    assert_eq!(sevenz::encrypted(&seven_z(&header), &mut fresh()), Ok(true));
}

#[test]
fn substream_crcs_are_asked_only_for_files_their_folder_does_not_check() {
    // One stored folder; main streams of one AES folder after.
    let copy = [0x01, 0x01, 0x00];
    let aes = [0x01, 0x04, 0x06, 0xF1, 0x07, 0x01];
    let build = |folder_crc: bool, files: u8, crcs: usize| {
        let mut additional = streams_with(&copy, 1);
        additional.pop(); // the StreamsInfo's kEnd, after the substreams
        if folder_crc {
            // Before the unpack info's kEnd: the folder's CRC.
            let end = additional.len() - 1;
            additional.splice(end..end, [0x0A, 0x01, 0x11, 0x11, 0x11, 0x11]);
        }
        additional.extend_from_slice(&[0x08, 0x0D, files, 0x0A, 0x01]);
        additional.extend(std::iter::repeat_n(0x11u8, 4 * crcs));
        additional.extend_from_slice(&[0x00, 0x00]);
        let mut header = vec![0x01, 0x03];
        header.extend_from_slice(&additional);
        header.push(0x04);
        header.extend_from_slice(&streams_with(&aes, 1));
        header.push(0x00);
        sevenz::encrypted(&seven_z(&header), &mut fresh())
    };
    // One file whose folder gives its CRC: none asked.
    assert_eq!(build(true, 1, 0), Ok(true));
    // One file, no folder CRC: one asked.
    assert_eq!(build(false, 1, 1), Ok(true));
    // Two files: both asked, the folder's CRC notwithstanding.
    assert_eq!(build(true, 2, 2), Ok(true));
    // A bit vector whose last byte has bits past the files: they are no
    // files, and ask for no CRC.
    let mut additional = streams_with(&copy, 1);
    additional.pop();
    additional.extend_from_slice(&[0x08, 0x0D, 0x01, 0x0A, 0x00, 0xFF, 0x11, 0x11, 0x11, 0x11]);
    additional.extend_from_slice(&[0x00, 0x00]);
    let mut header = vec![0x01, 0x03];
    header.extend_from_slice(&additional);
    header.push(0x04);
    header.extend_from_slice(&streams_with(&aes, 1));
    header.push(0x00);
    assert_eq!(sevenz::encrypted(&seven_z(&header), &mut fresh()), Ok(true));
}

#[test]
fn every_pack_streams_crc_is_skipped() {
    // Additional streams packed in three streams, each with its CRC (all
    // defined, or a bit vector), then main streams of one AES folder: the
    // AES coder is found only past all three CRCs.
    let copy = [0x01, 0x01, 0x00];
    let aes = [0x01, 0x04, 0x06, 0xF1, 0x07, 0x01];
    for digests in [vec![0x01], vec![0x00, 0xE0]] {
        let mut additional = vec![0x06, 0x00, 0x03, 0x09, 16, 16, 16, 0x0A];
        additional.extend_from_slice(&digests);
        additional.extend(std::iter::repeat_n(0x11u8, 12));
        additional.extend_from_slice(&[0x00, 0x07, 0x0B, 0x01, 0x00]);
        additional.extend_from_slice(&copy);
        additional.extend_from_slice(&[0x0C, 16, 0x00, 0x00]);
        let mut header = vec![0x01, 0x03];
        header.extend_from_slice(&additional);
        header.push(0x04);
        header.extend_from_slice(&streams_with(&aes, 1));
        header.push(0x00);
        assert_eq!(
            sevenz::encrypted(&seven_z(&header), &mut fresh()),
            Ok(true),
            "{digests:?}"
        );
    }
}

#[test]
fn a_7z_section_given_again_or_out_of_order_is_unreadable() {
    // 7-Zip reads the pack info, the unpack info and the substreams info
    // once each, in that order (7zIn.cpp, ReadStreamsInfo); a reader
    // that took each block of folders as more of them kept every one
    // (review of #42).
    let copy = [0x01, 0x01, 0x00];
    let aes = [0x01, 0x04, 0x06, 0xF1, 0x07, 0x01];
    let pack = [0x06, 0x00, 0x01, 0x09, 16, 0x00];
    let unpack = |folder: &[u8]| {
        let mut out = vec![0x07, 0x0B, 0x01, 0x00];
        out.extend_from_slice(folder);
        out.extend_from_slice(&[0x0C, 16, 0x00]);
        out
    };
    let read = |sections: &[&[u8]]| {
        let mut streams = sections.concat();
        streams.push(0x00);
        sevenz::encrypted(&plain_7z(&streams), &mut fresh())
    };
    assert_eq!(read(&[&pack, &unpack(&aes)]), Ok(true));
    assert_eq!(read(&[&unpack(&aes)]), Ok(true));
    assert_eq!(read(&[&pack, &pack, &unpack(&aes)]), Err(Fail::Unreadable));
    assert_eq!(
        read(&[&pack, &unpack(&copy), &unpack(&aes)]),
        Err(Fail::Unreadable)
    );
    assert_eq!(read(&[&unpack(&aes), &pack]), Err(Fail::Unreadable));
}

#[test]
fn a_7z_header_is_read_as_7_zip_reads_it() {
    // Review of #42: what 7-Zip skips is skipped, so the coders after it
    // are read (an AES coder found where 7-Zip finds it).
    let aes = [0x01, 0x04, 0x06, 0xF1, 0x07, 0x01];
    let read = |pack: &[u8], unpack: &[u8]| {
        let mut streams = [pack, unpack].concat();
        streams.push(0x00);
        sevenz::encrypted(&plain_7z(&streams), &mut fresh())
    };
    let pack = [0x06, 0x00, 0x01, 0x09, 16, 0x00];
    let unpack = |folder: &[u8], before_folder: &[u8], before_sizes: &[u8], after: &[u8]| {
        let mut out = vec![0x07];
        out.extend_from_slice(before_folder);
        out.extend_from_slice(&[0x0B, 0x01, 0x00]);
        out.extend_from_slice(folder);
        out.extend_from_slice(before_sizes);
        out.extend_from_slice(&[0x0C, 16]);
        out.extend_from_slice(after);
        out.push(0x00);
        out
    };
    let plain = unpack(&aes, &[], &[], &[]);
    assert_eq!(read(&pack, &plain), Ok(true));
    // A second kSize after the pack sizes, and a property 7-Zip does not
    // know, each skipped by its size (ReadPackInfo: SkipData).
    let second_size = [0x06, 0x00, 0x01, 0x09, 16, 0x09, 0x01, 0xAA, 0x00];
    assert_eq!(read(&second_size, &plain), Ok(true));
    let unknown = [0x06, 0x00, 0x01, 0x09, 16, 0x19, 0x02, 0xAA, 0xBB, 0x00];
    assert_eq!(read(&unknown, &plain), Ok(true));
    // Before the sizes too (WaitId).
    let before = [0x06, 0x00, 0x01, 0x19, 0x01, 0xAA, 0x09, 16, 0x00];
    assert_eq!(read(&before, &plain), Ok(true));
    // In the unpack info: before kFolder, before kCodersUnpackSize, and
    // after the sizes.
    let skipped = [0x19, 0x01, 0xAA];
    assert_eq!(read(&pack, &unpack(&aes, &skipped, &[], &[])), Ok(true));
    assert_eq!(read(&pack, &unpack(&aes, &[], &skipped, &[])), Ok(true));
    assert_eq!(read(&pack, &unpack(&aes, &[], &[], &skipped)), Ok(true));
    // A method id with leading zero bytes is the same number: 7zAES.
    let padded = [0x01, 0x05, 0x00, 0x06, 0xF1, 0x07, 0x01];
    assert_eq!(read(&pack, &unpack(&padded, &[], &[], &[])), Ok(true));
    // More than eight id bytes, or the bits 7-Zip does not support: no
    // header it reads.
    let long = [0x01, 0x09, 0, 0, 0, 0, 0, 0x06, 0xF1, 0x07, 0x01];
    assert_eq!(
        read(&pack, &unpack(&long, &[], &[], &[])),
        Err(Fail::Unreadable)
    );
    let bit6 = [0x01, 0x44, 0x06, 0xF1, 0x07, 0x01];
    assert_eq!(
        read(&pack, &unpack(&bit6, &[], &[], &[])),
        Err(Fail::Unreadable)
    );
}

/// A 7z of only `header`, with both CRCs as 7-Zip checks them.
fn intact_7z(header: &[u8]) -> Vec<u8> {
    let crc = |bytes: &[u8]| {
        let mut crc = flate2::Crc::new();
        crc.update(bytes);
        crc.sum().to_le_bytes()
    };
    let mut fields = 0u64.to_le_bytes().to_vec();
    fields.extend_from_slice(&(header.len() as u64).to_le_bytes());
    fields.extend_from_slice(&crc(header));
    let mut out = b"7z\xbc\xaf\x27\x1c\x00\x04".to_vec();
    out.extend_from_slice(&crc(&fields));
    out.extend_from_slice(&fields);
    out.extend_from_slice(header);
    out
}

#[test]
fn a_7z_anywhere_counts() {
    // Review of #42: behind junk, in a file whose name claims nothing.
    let junk = vec![0x11u8; 64];
    let aes = [0x01, 0x04, 0x06, 0xF1, 0x07, 0x01];
    // An AES coder after a property 7-Zip skips.
    let mut header = vec![
        0x01, 0x04, 0x06, 0x00, 0x01, 0x09, 16, 0x19, 0x01, 0xAA, 0x00,
    ];
    header.extend_from_slice(&[0x07, 0x0B, 0x01, 0x00]);
    header.extend_from_slice(&aes);
    header.extend_from_slice(&[0x0C, 16, 0x00, 0x00, 0x00]);
    let file = [junk.clone(), intact_7z(&header)].concat();
    assert_eq!(scan_one("a.dat", &file, &strict()), locked("a.dat"));
    // A whole 7z this scan cannot read through (its header packed with a
    // coder it does not unpack): it could hide a password.
    let mut encoded = vec![
        0x17, 0x06, 0x00, 0x01, 0x09, 0x01, 0x00, 0x07, 0x0B, 0x01, 0x00,
    ];
    encoded.extend_from_slice(&[0x01, 0x03, 0x03, 0x04, 0x01]);
    encoded.extend_from_slice(&[0x0C, 0x01, 0x00, 0x00]);
    let whole = [junk.clone(), intact_7z(&encoded)].concat();
    assert_eq!(scan_one("a.dat", &whole, &strict()), unchecked("a.dat"));
    assert_eq!(scan_one("a.dat", &whole, &Policy::builtin()), None);
    // Its next header's CRC wrong (a 7z split by a compressor's blocks):
    // no reader opens it there.
    let mut split = whole.clone();
    let last = split.len() - 1;
    split[last] ^= 0xFF;
    assert_eq!(scan_one("a.dat", &split, &strict()), None);
    // Its signature header's CRC wrong too.
    let mut start = whole.clone();
    start[64 + 8] ^= 0xFF;
    assert_eq!(scan_one("a.dat", &start, &strict()), None);
}

#[test]
fn a_7z_folder_count_past_the_entry_limit_is_unreadable() {
    // As many stored folders as the count says, and their sizes: at the
    // entry limit the header reads; one past it, it does not.
    let read = |count: usize| {
        let mut h = vec![0x01, 0x04, 0x07, 0x0B, 0xE0 | (count >> 24) as u8];
        h.extend_from_slice(&(count as u32).to_le_bytes()[..3]);
        h.push(0x00);
        for _ in 0..count {
            h.extend_from_slice(&[0x01, 0x01, 0x00]);
        }
        h.push(0x0C);
        h.extend(std::iter::repeat_n(0x10u8, count));
        h.extend_from_slice(&[0x00, 0x00, 0x00]);
        sevenz::encrypted(&seven_z(&h), &mut fresh())
    };
    assert_eq!(read(MAX_ENTRIES), Ok(false));
    assert_eq!(read(MAX_ENTRIES + 1), Err(Fail::Unreadable));
}

#[test]
fn a_7z_section_no_writer_makes_is_unreadable() {
    let copy = [0x01, 0x01, 0x00];
    let read = |next: u8| {
        let mut header = vec![0x01, 0x03];
        header.extend_from_slice(&streams_with(&copy, 1));
        header.extend_from_slice(&[next, 0x00]);
        sevenz::encrypted(&seven_z(&header), &mut fresh())
    };
    // After the additional streams: the files' names, or the end, or
    // something no header holds.
    assert_eq!(read(0x05), Ok(false));
    assert_eq!(read(0x00), Ok(false));
    assert_eq!(read(0x42), Err(Fail::Unreadable));
}

#[test]
fn checking_a_body_is_charged_like_decoding_it() {
    // Room for decoding a base64 body, none for checking it.
    let encoded = STANDARD.encode(b"hello there");
    let raw = encoded_part(&named("a.bin"), "base64", &encoded);
    let meta = crate::parse(&raw);
    let part = &meta.body.children[1];
    let body = crate::decode::body(&raw, part).len();
    let mut budget = Budget {
        searched: MAX_SEARCHED - body,
        ..fresh()
    };
    assert!(matches!(
        transfer::readings(&raw, part, &mut budget),
        Err(Fail::Limit)
    ));
    let mut budget = Budget {
        searched: MAX_SEARCHED - 2 * body,
        ..fresh()
    };
    assert!(transfer::readings(&raw, part, &mut budget).is_ok());
    // Quoted-printable: its check for an `=` readers read otherwise.
    let raw = encoded_part(&named("a.bin"), "quoted-printable", "hello=3Dthere");
    let meta = crate::parse(&raw);
    let part = &meta.body.children[1];
    let body = crate::decode::body(&raw, part).len();
    let mut budget = Budget {
        searched: MAX_SEARCHED - body,
        ..fresh()
    };
    assert!(matches!(
        transfer::readings(&raw, part, &mut budget),
        Err(Fail::Limit)
    ));
    // And the check of an attached message's base64, in `consistent` (its
    // decoding's own charge is the_parsers_decoding_is_charged's).
    let inner = message(&[]);
    let raw = message(&[("Content-Type: message/rfc822", &inner)]);
    let meta = crate::parse(&raw);
    let part = &meta.body.children[1];
    let body = crate::decode::body(&raw, part).len();
    let parsed = crate::nested_source(&raw, part);
    let mut budget = Budget {
        searched: MAX_SEARCHED + 1 - body,
        ..fresh()
    };
    assert!(matches!(
        transfer::consistent(&raw, part, Some(&parsed), &mut budget),
        Err(Fail::Limit)
    ));
}

#[test]
fn a_rar_signature_with_nothing_after_it_is_no_archive() {
    assert_eq!(
        rar::encrypted(b"Rar!\x1a\x07\x00", &mut fresh()),
        Err(Fail::Unreadable)
    );
    assert_eq!(
        rar::encrypted(b"Rar!\x1a\x07\x01\x00", &mut fresh()),
        Err(Fail::Unreadable)
    );
    // Named so, it cannot be checked.
    assert_eq!(
        scan_one("a.rar", b"Rar!\x1a\x07\x00", &strict()),
        unchecked("a.rar")
    );
}

#[test]
fn a_rar5_number_past_64_bits_is_unreadable() {
    let mut max = vec![0xFF; 9];
    max.push(0x01);
    assert_eq!(rar::vint(&max, 0), Ok((u64::MAX, 10)));
    let mut over = vec![0x80; 9];
    over.push(0x02);
    assert_eq!(rar::vint(&over, 0), Err(Fail::Unreadable));
}

#[test]
fn seven_zip_headers_out_of_shape_are_unreadable() {
    let read = |archive: Vec<u8>| sevenz::encrypted(&archive, &mut fresh());
    // A folder of one AES coder reads as encrypted.
    let aes = [0x01, 0x04, 0x06, 0xF1, 0x07, 0x01];
    assert_eq!(read(plain_7z(&streams_with(&aes, 1))), Ok(true));
    // 65 coders.
    let mut many = vec![65];
    for _ in 0..65 {
        many.extend_from_slice(&[0x01, 0x00]);
    }
    assert_eq!(
        read(plain_7z(&streams_with(&many, 65))),
        Err(Fail::Unreadable)
    );
    // Alternative methods (bit 7).
    assert_eq!(
        read(plain_7z(&streams_with(&[0x01, 0x81, 0x00], 1))),
        Err(Fail::Unreadable)
    );
    // A complex coder with 65 inputs.
    assert_eq!(
        read(plain_7z(&streams_with(&[0x01, 0x11, 0x00, 65, 0x01], 1))),
        Err(Fail::Unreadable)
    );
    // Two packed streams, listed: readable.
    assert_eq!(
        read(plain_7z(&streams_with(
            &[0x01, 0x11, 0x00, 0x02, 0x01, 0x00, 0x01],
            1
        ))),
        Ok(false)
    );
    // Folders kept elsewhere ("external").
    let mut external = streams_with(&aes, 1);
    external[9] = 0x01;
    assert_eq!(read(plain_7z(&external)), Err(Fail::Unreadable));
    // A folder count no archive has.
    let mut huge = vec![0x06, 0x00, 0x01, 0x09, 16, 0x00, 0x07, 0x0B];
    huge.extend_from_slice(&[0xFF; 9]);
    assert_eq!(read(plain_7z(&huge)), Err(Fail::Unreadable));
    // Archive properties come first and are skipped.
    let mut header = vec![0x01, 0x02, 0x19, 0x02, 0xAA, 0xBB, 0x00, 0x04];
    header.extend_from_slice(&streams_with(&aes, 1));
    header.push(0x00);
    assert_eq!(read(seven_z(&header)), Ok(true));
    // Digests for some streams only (a bit vector), then AES.
    let mut streams = vec![
        0x06, 0x00, 0x02, 0x09, 8, 8, 0x0A, 0x00, 0x80, 1, 2, 3, 4, 0x00,
    ];
    streams.extend_from_slice(&[0x07, 0x0B, 0x01, 0x00]);
    streams.extend_from_slice(&aes);
    streams.extend_from_slice(&[0x0C, 16, 0x00, 0x00]);
    assert_eq!(read(plain_7z(&streams)), Ok(true));
}

#[test]
fn a_seven_zip_header_within_the_input_budget() {
    let archive = fixture("lzma-header-aes.7z");
    let mut nearly = Budget {
        input: MAX_INPUT_TOTAL - 5,
        ..Budget::default()
    };
    assert_eq!(sevenz::encrypted(&archive, &mut nearly), Err(Fail::Limit));
    assert!(nearly.input <= MAX_INPUT_TOTAL);
    // A Deflate header shorter than it says.
    assert_eq!(
        sevenz::encrypted(&fixture("aes-deflate-short.7z"), &mut fresh()),
        Err(Fail::Unreadable)
    );
}

#[test]
fn the_parser_limits_are_each_read() {
    // Depth only (no encoded nesting): LIMIT_REACHED.
    let mut raw = String::from("From: a@b\r\nMIME-Version: 1.0\r\n");
    for i in 0..100 {
        raw.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=b{i}\r\n\r\n--b{i}\r\n"
        ));
    }
    raw.push_str("Content-Type: text/plain\r\n\r\nhi\r\n");
    assert_eq!(
        kind_name(scan(raw.as_bytes(), &Policy::builtin())),
        unchecked("the message")
    );
    // Encoded nesting only: NESTING_LIMIT.
    let mut inner = message(&[]);
    for _ in 0..5 {
        inner = message(&[("Content-Type: message/rfc822", &inner)]);
    }
    assert_eq!(
        kind_name(scan(&inner, &Policy::builtin())),
        unchecked("the message")
    );
}

// --- More guards (the second seeded-bug run) --------------------------------

/// `archive` with `comment` as the comment of its end record.
fn with_comment(mut archive: Vec<u8>, comment: &[u8]) -> Vec<u8> {
    let at = archive.len() - 2;
    archive[at..].copy_from_slice(&(comment.len() as u16).to_le_bytes());
    archive.extend_from_slice(comment);
    archive
}

#[test]
fn every_end_record_is_tried() {
    // The directory names an .exe, the local header something else; a
    // broken record in the comment comes last and is tried first.
    let archive = zip(&[Z {
        local_name: Some("notes.txt"),
        ..file("run.exe", b"MZ")
    }]);
    let archive = with_comment(
        archive,
        b"xxPK\x05\x06\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff",
    );
    assert_eq!(
        scan_one("a.zip", &archive, &Policy::builtin()),
        blocked("a.zip (contains run.exe)")
    );
}

#[test]
fn the_directory_says_how_an_entry_is_stored() {
    let p = Policy::builtin();
    let inner = zip(&[file("run.exe", b"MZ")]);
    let want = blocked("a.zip (contains inner.zip (contains run.exe))");
    // Deflated, though the local header says stored.
    let archive = zip(&[Z {
        deflate: true,
        local_method: Some(0),
        ..file("inner.zip", &inner)
    }]);
    assert_eq!(scan_one("a.zip", &archive, &p), want);
    // Its size, where the local header gives none.
    let archive = zip(&[Z {
        deflate: true,
        local_size: Some(0),
        ..file("inner.zip", &inner)
    }]);
    assert_eq!(scan_one("a.zip", &archive, &p), want);
}

#[test]
fn an_aes_entry_only_the_local_headers_show() {
    let archive = zip(&[Z {
        method: Some(99),
        ..file("b.txt", b"x")
    }]);
    let local_only = &archive[..archive.len() - 22];
    assert_eq!(scan_one("a.zip", local_only, &strict()), locked("a.zip"));
}

#[test]
fn an_entry_whose_data_cannot_be_found_cannot_be_checked() {
    // The directory points nowhere and the local header is broken.
    let mut archive = zip(&[file("notes.dat", b"PK\x03\x04")]);
    archive[0..4].copy_from_slice(b"XX\x03\x04");
    assert_eq!(
        scan_one("a.zip", &archive, &Policy::builtin()),
        unchecked("a.zip (contains notes.dat)")
    );
}

#[test]
fn the_first_thing_unchecked_is_named() {
    let raw = message(&[(&named("a.zip"), b"junk"), (&named("b.zip"), b"junk")]);
    assert_eq!(
        kind_name(scan(&raw, &Policy::builtin())),
        unchecked("a.zip")
    );
}

#[test]
fn the_entry_limit_is_exact() {
    let names: Vec<String> = (0..MAX_ENTRIES).map(|i| format!("{i}.txt")).collect();
    let entries: Vec<Z<'_>> = names.iter().map(|n| file(n, b"")).collect();
    let full = zip(&entries);
    // One more entry, through a local header only.
    let one = &zip(&[file("notes.txt", b"x")])[..30 + 9 + 1];
    let raw = message(&[(&named("a.zip"), &full), (&named("b.zip"), one)]);
    assert_eq!(
        kind_name(scan(&raw, &Policy::builtin())),
        unchecked("b.zip")
    );
    let raw = message(&[(&named("a.zip"), &full)]);
    assert_eq!(scan(&raw, &Policy::builtin()), None);
}

#[test]
fn a_packed_7z_header_of_two_coders_is_not_unpacked() {
    // The packed stream is a plain header with an AES folder, described
    // by an encoded header of two stored coders bound together.
    let mut plain = vec![0x01, 0x04];
    plain.extend_from_slice(&streams_with(&[0x01, 0x04, 0x06, 0xF1, 0x07, 0x01], 1));
    plain.push(0x00);
    let n = plain.len() as u8;
    let mut encoded = vec![
        0x17, 0x06, 0x00, 0x01, 0x09, n, 0x00, 0x07, 0x0B, 0x01, 0x00,
    ];
    encoded.extend_from_slice(&[0x02, 0x01, 0x00, 0x01, 0x00, 0x01, 0x00]);
    encoded.extend_from_slice(&[0x0C, n, n, 0x00, 0x00]);
    let mut archive = b"7z\xbc\xaf\x27\x1c\x00\x04\0\0\0\0".to_vec();
    archive.extend_from_slice(&(plain.len() as u64).to_le_bytes());
    archive.extend_from_slice(&(encoded.len() as u64).to_le_bytes());
    archive.extend_from_slice(&[0; 4]);
    archive.extend_from_slice(&plain);
    archive.extend_from_slice(&encoded);
    assert_eq!(
        sevenz::encrypted(&archive, &mut fresh()),
        Err(Fail::Unreadable)
    );
    // With one coder it is read.
    let one = [&encoded[..11], &[0x01, 0x01, 0x00], &[0x0C, n, 0x00, 0x00]].concat();
    let mut archive = archive[..32 + plain.len()].to_vec();
    archive[20..28].copy_from_slice(&(one.len() as u64).to_le_bytes());
    archive.extend_from_slice(&one);
    assert_eq!(sevenz::encrypted(&archive, &mut fresh()), Ok(true));
}

#[test]
fn seven_zip_folders_past_the_coder_limits() {
    let read = |archive: Vec<u8>| sevenz::encrypted(&archive, &mut fresh());
    // A well-formed folder of n stored coders chained by n - 1 bind pairs.
    let chain = |n: u8| {
        let mut folder = vec![n];
        for _ in 0..n {
            folder.extend_from_slice(&[0x01, 0x00]);
        }
        for i in 1..n {
            folder.extend_from_slice(&[i, i - 1]);
        }
        plain_7z(&streams_with(&folder, usize::from(n)))
    };
    assert_eq!(read(chain(64)), Ok(false));
    assert_eq!(read(chain(65)), Err(Fail::Unreadable));
    // One complex coder of n inputs, each a packed stream, listed.
    let inputs = |n: u8| {
        let mut folder = vec![0x01, 0x11, 0x00, n, 0x01];
        folder.extend(0..n);
        plain_7z(&streams_with(&folder, 1))
    };
    assert_eq!(read(inputs(64)), Ok(false));
    assert_eq!(read(inputs(65)), Err(Fail::Unreadable));
}

#[test]
fn an_lzma2_chunk_that_does_not_decode_is_counted_whole() {
    let mut packed = fixture("text.lzma2");
    let compressed = usize::from(u16::from_be_bytes([packed[3], packed[4]])) + 1;
    packed[6] = 1; // the range coder's first byte
    let (out, used) = pair(lzma::lzma2(&packed, fixture("text.bin").len(), usize::MAX));
    assert_eq!((out, used), (None, 6 + compressed));
}

// --- The third review: one reading, work not charged ----------------------

#[test]
fn a_descriptor_entry_does_not_hide_the_local_header_after_it() {
    // Bit 3 with a local size that runs over a second local header,
    // run.exe, which no central header lists: the sweep sees it.
    assert_eq!(
        scan_one(
            "a.zip",
            &fixture("descriptor-over-local.zip"),
            &Policy::builtin()
        ),
        blocked("a.zip (contains run.exe)")
    );
}

#[test]
fn a_directory_whose_size_is_wrong_is_still_read() {
    // The end record's size is short; an extractor falls back to the
    // offset and shows the central name, run.exe.
    assert_eq!(
        scan_one(
            "a.zip",
            &fixture("directory-size-short.zip"),
            &Policy::builtin()
        ),
        blocked("a.zip (contains run.exe)")
    );
}

fn eml(text: &str) -> Vec<u8> {
    text.replace('\n', "\r\n").into_bytes()
}

#[test]
fn a_part_with_a_field_twice_cannot_be_checked() {
    let p = Policy::builtin();
    for (field, value) in [
        ("Content-Disposition", "attachment; filename=\"a.txt\""),
        ("Content-Type", "application/pdf"),
        ("Content-Transfer-Encoding", "7bit"),
    ] {
        let raw = eml(&format!(
            "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b0\n\n\
             --b0\nContent-Type: text/plain\n\nhello\n\
             --b0\nContent-Type: application/octet-stream\n\
             Content-Disposition: attachment; filename=\"x.bin\"\n\
             Content-Transfer-Encoding: base64\n{field}: {value}\n\nTVo=\n--b0--\n"
        ));
        let refusal = scan(&raw, &p);
        assert_eq!(
            refusal.map(|r| r.kind),
            Some(RefusalKind::Unchecked),
            "{field}"
        );
    }
    // The review's messages.
    for name in ["dup_disp.eml", "dup_type.eml"] {
        let raw = fixture(name);
        assert!(scan(&raw, &p).is_some(), "{name}");
    }
    // Other fields may repeat; a folded field is one field.
    let raw = eml(
        "MIME-Version: 1.0\nContent-Type: multipart/mixed;\n boundary=b0\nReceived: a\nReceived: b\n\n\
         --b0\nContent-Type: text/plain\n\nhello\n--b0--\n",
    );
    assert_eq!(scan(&raw, &p), None);
}

#[test]
fn a_multipart_whose_boundary_is_in_doubt_cannot_be_checked() {
    let p = Policy::builtin();
    let raw = fixture("dup_boundary.eml");
    assert_eq!(kind_name(scan(&raw, &p)), unchecked("the message"));
    // mail-parser takes the first; a reader that takes the last finds a
    // program where mail-parser sees one text part.
    let raw = eml(
        "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b0; boundary=b1\n\n\
         --b0\nContent-Type: text/plain\n\n--b1\n\
         Content-Type: application/octet-stream; name=\"run.exe\"\n\nMZ\n--b1--\n--b0--\n",
    );
    assert_eq!(kind_name(scan(&raw, &p)), unchecked("the message"));
    // A boundary that never appears in a body with something in it.
    let raw = eml(
        "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b0\n\n\
         --b1\nContent-Type: application/octet-stream; name=\"run.exe\"\n\nMZ\n--b1--\n",
    );
    assert_eq!(kind_name(scan(&raw, &p)), unchecked("the message"));
    // An empty multipart is fine.
    let raw = eml("MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b0\n\n\n");
    assert_eq!(scan(&raw, &p), None);
}

#[test]
fn a_failing_7z_header_decode_stops_where_its_input_ends() {
    // The packed header says it unpacks to 32 MiB but holds 40 bytes of
    // LZMA: the decoder stops when they are used up.
    let packed = [0u8; 40];
    let (out, used) = pair(lzma::lzma(&[0x5D, 0, 0, 1, 0], &packed, MAX_INFLATED));
    assert_eq!(out, None);
    assert!(used <= packed.len(), "{used}");
    let decoded = lzma::lzma(&[0x5D, 0, 0, 1, 0], &packed, MAX_INFLATED);
    assert!(decoded.produced < 1000, "{}", decoded.produced);
    // Through a 7z: what it did is charged though it failed.
    let mut header = vec![
        0x17, 0x06, 0x00, 0x01, 0x09, 40, 0x00, 0x07, 0x0B, 0x01, 0x00,
    ];
    header.extend_from_slice(&[0x01, 0x23, 0x03, 0x01, 0x01, 0x05, 0x5D, 0, 0, 1, 0]);
    header.extend_from_slice(&[0x0C, 0xE2, 0x00, 0x00, 0x00, 0x00, 0x00]);
    let mut archive = b"7z\xbc\xaf\x27\x1c\x00\x04\0\0\0\0".to_vec();
    archive.extend_from_slice(&40u64.to_le_bytes());
    archive.extend_from_slice(&(header.len() as u64).to_le_bytes());
    archive.extend_from_slice(&[0; 4]);
    archive.extend_from_slice(&[0; 40]);
    archive.extend_from_slice(&header);
    let mut budget = fresh();
    assert_eq!(
        sevenz::encrypted(&archive, &mut budget),
        Err(Fail::Unreadable)
    );
    assert!(budget.input > 0 && budget.input <= 40, "{budget:?}");
    assert!(budget.output < 1000, "{budget:?}");
}

#[test]
fn a_zip64_record_is_looked_for_only_where_it_should_be() {
    // A locator that points nowhere, after 64 KiB of zip64 signatures
    // that a back-scan would try one by one: none is read, and the
    // archive's own entries still are.
    let entry = file("run.exe", b"MZ");
    let mut archive = zip(std::slice::from_ref(&entry));
    let eocd = archive.len() - 22;
    let mut decoys = Vec::new();
    for _ in 0..4096 {
        decoys.extend_from_slice(b"PK\x06\x06");
        decoys.extend_from_slice(&[0xFF; 12]);
    }
    let mut locator = b"PK\x06\x07\0\0\0\0".to_vec();
    locator.extend_from_slice(&u64::MAX.to_le_bytes());
    locator.extend_from_slice(&1u32.to_le_bytes());
    let tail = archive.split_off(eocd);
    archive.extend_from_slice(&decoys);
    archive.extend_from_slice(&locator);
    archive.extend_from_slice(&tail);
    let raw = message(&[(&named("a.zip"), &archive)]);
    let (refusal, work) = scan_counted(&raw, &[Policy::builtin()]);
    assert_eq!(kind_name(refusal), blocked("a.zip (contains run.exe)"));
    // One sweep of the archive, the MIME headers, the body decoded and
    // checked: no probe per decoy.
    assert!(
        work.searched < 2 * archive.len() + 2 * raw.len(),
        "{work:?}"
    );
}

// --- Seeded property test: work stays within section 4 --------------------

/// Every fixture an archive or a message, mutated at random: bits
/// flipped, cut short, size and offset fields rewritten, slices doubled.
/// Scanned under the strict policy, no scan may panic and none may do more
/// work than section 4 allows. A failure prints its seed and step.
#[test]
fn mutated_inputs_stay_within_the_limits() {
    let dir = format!("{}/src/attachments/fixtures", env!("CARGO_MANIFEST_DIR"));
    let mut inputs: Vec<(String, Vec<u8>)> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| [".zip", ".7z", ".eml"].iter().any(|ext| n.ends_with(ext)))
        .map(|n| {
            let bytes = fixture(&n);
            (n, bytes)
        })
        .collect();
    inputs.sort();
    inputs.push(("a.rar".into(), rar4(0, 0)));
    inputs.push(("b.rar".into(), rar5(false, true)));
    inputs.push((
        "nested.zip".into(),
        zip(&[Z {
            deflate: true,
            ..file("inner.zip", &zip(&[file("a.txt", b"x")]))
        }]),
    ));
    let p = strict();
    for seed in 1..=6u64 {
        let mut rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        let mut next = move || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        for step in 0..400 {
            let (name, original) = &inputs[next() as usize % inputs.len()];
            let mut bytes = original.clone();
            for _ in 0..1 + next() % 3 {
                if bytes.is_empty() {
                    break;
                }
                let at = next() as usize % bytes.len();
                match next() % 5 {
                    0 => bytes[at] ^= 1 << (next() % 8),
                    1 => bytes.truncate(at),
                    2 => {
                        let value: u32 = match next() % 4 {
                            0 => 0,
                            1 => u32::MAX,
                            2 => bytes.len() as u32,
                            _ => next() as u32,
                        };
                        let end = (at + 4).min(bytes.len());
                        bytes[at..end].copy_from_slice(&value.to_le_bytes()[..end - at]);
                    }
                    3 => {
                        let len = (next() as usize % 64).min(bytes.len() - at);
                        let slice = bytes[at..at + len].to_vec();
                        bytes.splice(at..at, slice);
                    }
                    _ => bytes[at] = next() as u8,
                }
            }
            let raw = if name.ends_with(".eml") {
                eml(&String::from_utf8_lossy(&bytes))
            } else {
                message(&[(&named(name), &bytes)])
            };
            let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                scan_counted(&raw, std::slice::from_ref(&p))
            }));
            let Ok((_, work)) = outcome else {
                panic!("seed {seed} step {step} ({name}): the scan panicked");
            };
            let within = work.entries <= MAX_ENTRIES + 1
                && work.output <= MAX_INFLATED_TOTAL + 1
                && work.input <= MAX_INPUT_TOTAL
                && work.searched <= MAX_SEARCHED;
            assert!(within, "seed {seed} step {step} ({name}): {work:?}");
        }
    }
}

// --- Guards of the sweep and the meters (the fourth seeded-bug run) -------

#[test]
fn a_truncated_lzma_stream_is_refused_to_its_last_byte() {
    // liblzma's stream for text.bin needs 2514 of its 2519 bytes (the rest
    // is the end marker): every shorter prefix fails, also when the byte
    // missing is read in the last step.
    let plain = fixture("text.bin");
    let packed = fixture("text.lzma");
    let props = [0x5D, 0, 0, 1, 0];
    let decode = |n: usize| lzma::lzma(&props, &packed[..n], plain.len()).out;
    assert_eq!(decode(2514).as_deref(), Some(&plain[..]));
    for n in 2504..2514 {
        assert_eq!(decode(n), None, "{n}");
    }
}

#[test]
fn searches_are_charged() {
    let p = strict();
    // The stub before a RAR.
    let rar = [vec![b'M'; 5000], rar5(true, false)].concat();
    let raw = message(&[(&named("a.rar"), &rar)]);
    let (_, work) = scan_counted(&raw, std::slice::from_ref(&p));
    assert!(work.searched >= 5000, "{work:?}");
    // A long header block.
    let subject = "x".repeat(20_000);
    let raw = format!("Subject: {subject}\r\nContent-Type: text/plain\r\n\r\nhi\r\n");
    let (_, work) = scan_counted(raw.as_bytes(), std::slice::from_ref(&p));
    assert!(work.searched >= 20_000, "{work:?}");
    // A preamble before the first boundary.
    let raw = format!(
        "Content-Type: multipart/mixed; boundary=b\r\n\r\n{}\r\n--b\r\n\r\nhi\r\n--b--\r\n",
        "y".repeat(20_000)
    );
    let (_, work) = scan_counted(raw.as_bytes(), std::slice::from_ref(&p));
    assert!(work.searched >= 20_000, "{work:?}");
    // The sweep of an archive.
    let archive = zip(&[file("a.txt", &[b'z'; 30_000])]);
    let raw = message(&[(&named("a.zip"), &archive)]);
    let (_, work) = scan_counted(&raw, std::slice::from_ref(&p));
    assert!(work.searched >= 30_000, "{work:?}");
    // The bound: a search past it is not made.
    let mut nearly = Budget {
        searched: MAX_SEARCHED - 10,
        ..Budget::default()
    };
    assert_eq!(nearly.search(11), Err(Fail::Limit));
    assert_eq!(nearly.searched, MAX_SEARCHED - 10);
    assert_eq!(nearly.search(10), Ok(()));
    // The ZIP64 probes too: a budget that holds the sweep and no probe.
    let archive = zip64(&[file("a.txt", b"x")]);
    let mut tight = Budget {
        searched: MAX_SEARCHED - archive.len() - 2,
        ..Budget::default()
    };
    assert!(matches!(read_zip(&archive, &mut tight), Err(Fail::Limit)));
}

#[test]
fn a_folded_line_is_part_of_its_field() {
    let raw = eml(
        "MIME-Version: 1.0\nSubject: about the\n Content-Type: of a part\n\
         Content-Type: text/plain\n\nhi\n",
    );
    assert_eq!(scan(&raw, &Policy::builtin()), None);
}

#[test]
fn central_headers_alone_are_readable() {
    let archive = zip(&[file("run.exe", b"MZ")]);
    let central = archive.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    let eocd = archive.len() - 22;
    assert_eq!(
        scan_one("a.zip", &archive[central..eocd], &Policy::builtin()),
        blocked("a.zip (contains run.exe)")
    );
}

/// An archive whose inner ZIP is found only through its central header:
/// the local header gives no size.
fn sized_by_the_directory(prefix: &[u8], zip64: bool) -> Vec<u8> {
    let inner = zip(&[file("run.exe", b"MZ")]);
    let entry = Z {
        deflate: true,
        local_size: Some(0),
        ..file("inner.zip", &inner)
    };
    if zip64 {
        zip64_after(prefix, &[entry])
    } else {
        zip_after(prefix, &[entry])
    }
}

#[test]
fn central_headers_are_matched_to_their_local_headers() {
    let p = Policy::builtin();
    let want = blocked("a.zip (contains inner.zip (contains run.exe))");
    // As they are: raw offsets.
    let mut archive = sized_by_the_directory(b"", false);
    assert_eq!(scan_one("a.zip", &archive, &p), want);
    // Also when the end record's size is wrong.
    let eocd = archive.len() - 22;
    archive[eocd + 12..eocd + 16].copy_from_slice(&3u32.to_le_bytes());
    assert_eq!(scan_one("a.zip", &archive, &p), want);
    // After a stub: shifted by what the end record says.
    let stub = vec![b'M'; 777];
    assert_eq!(
        scan_one("a.zip", &sized_by_the_directory(&stub, false), &p),
        want
    );
    // And by what a ZIP64 record before its locator says.
    assert_eq!(
        scan_one("a.zip", &sized_by_the_directory(&stub, true), &p),
        want
    );
}

#[test]
fn a_central_header_no_directory_lists_changes_nothing_a_reader_follows() {
    // data.txt is a ZIP holding run.exe; a copy of its central header,
    // with another method or the encrypted bit, comes after the end
    // record, where no reader looks.
    let inner = zip(&[file("run.exe", b"MZ")]);
    let archive = zip(&[Z {
        deflate: true,
        ..file("data.txt", &inner)
    }]);
    let central = archive.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    let eocd = archive.len() - 22;
    let copy = archive[central..eocd].to_vec();
    for (at, value) in [(10, 12u16), (8, 1u16)] {
        let mut stray = copy.clone();
        stray[at..at + 2].copy_from_slice(&value.to_le_bytes());
        let tampered = [archive.clone(), stray].concat();
        assert_eq!(
            scan_one("a.zip", &tampered, &Policy::builtin()),
            blocked("a.zip (contains data.txt (contains run.exe))"),
            "{at}"
        );
    }
    // Its names still count.
    let mut stray = copy.clone();
    let name = stray.windows(8).position(|w| w == b"data.txt").unwrap();
    stray[name..name + 8].copy_from_slice(b"data.exe");
    let tampered = [archive.clone(), stray].concat();
    assert_eq!(
        scan_one("a.zip", &tampered, &Policy::builtin()),
        blocked("a.zip (contains data.exe)")
    );
}

#[test]
fn each_listed_central_header_gives_its_own_reading() {
    // Two directories, two end records: the first lists data.txt as
    // deflated (a ZIP holding run.exe), the second, a copy, with another
    // method. A reader may follow either.
    let inner = zip(&[file("run.exe", b"MZ")]);
    let archive = zip(&[Z {
        deflate: true,
        ..file("data.txt", &inner)
    }]);
    let central = archive.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    let eocd = archive.len() - 22;
    let mut copy = archive[central..eocd].to_vec();
    copy[10..12].copy_from_slice(&12u16.to_le_bytes());
    let mut record = archive[eocd..].to_vec();
    record[16..20].copy_from_slice(&(archive.len() as u32).to_le_bytes());
    let tampered = [archive.clone(), copy, record].concat();
    assert_eq!(
        scan_one("a.zip", &tampered, &Policy::builtin()),
        blocked("a.zip (contains data.txt (contains run.exe))")
    );
}

#[test]
fn a_streaming_reader_reads_the_local_header_as_it_says() {
    // data.txt is deflated (a ZIP holding run.exe); the directory says it
    // is stored. A reader that follows the directory sees deflate bytes,
    // one that streams the local headers inflates it.
    let inner = zip(&[file("run.exe", b"MZ")]);
    let archive = zip(&[Z {
        deflate: true,
        ..file("data.txt", &inner)
    }]);
    let central = archive.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    let mut stored = archive.clone();
    stored[central + 10..central + 12].copy_from_slice(&0u16.to_le_bytes());
    assert_eq!(
        scan_one("a.zip", &stored, &Policy::builtin()),
        blocked("a.zip (contains data.txt (contains run.exe))")
    );
}

#[test]
fn a_directory_size_that_runs_past_the_end_is_missing_data() {
    // The local header fits; the directory says more than there is. A
    // reader that follows the directory finds nothing (after a stub, so
    // that no streaming reader reaches the local header).
    let stub = [b'S'; 16];
    let mut archive = zip_after(&stub, &[file("notes.txt", b"hello")]);
    let central = archive.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    archive[central + 20..central + 24].copy_from_slice(&0x00FF_FFFFu32.to_le_bytes());
    assert_eq!(
        scan_one("a.zip", &archive, &Policy::builtin()),
        unchecked("a.zip (contains notes.txt)")
    );
}

#[test]
fn readings_that_agree_are_one_whatever_their_order() {
    // Readings A, B, B and B, B, A of one local header: two readings
    // each time, the local name charged once more each time.
    let count = |sizes: &[u32]| {
        let archive = read_by("a.txt", 5, b"hello", sizes);
        let mut budget = fresh();
        let read = read_zip(&archive, &mut budget).unwrap();
        (read.entries.len(), budget.name_count)
    };
    assert_eq!(count(&[5, 4, 4]), count(&[4, 4, 5]));
    assert_eq!(count(&[5, 4, 4]).0, 2);
}

#[test]
fn a_later_directory_gives_its_own_reading() {
    // The first directory says data.txt is packed with a method no reader
    // knows; the last, which readers use, says deflated.
    let inner = zip(&[file("run.exe", b"MZ")]);
    let archive = zip(&[Z {
        deflate: true,
        ..file("data.txt", &inner)
    }]);
    let central = archive.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    let eocd = archive.len() - 22;
    let good = archive[central..eocd].to_vec();
    let mut bad = archive.clone();
    bad[central + 10..central + 12].copy_from_slice(&12u16.to_le_bytes());
    let mut record = archive[eocd..].to_vec();
    record[16..20].copy_from_slice(&(bad.len() as u32).to_le_bytes());
    let tampered = [bad, good, record].concat();
    assert_eq!(
        scan_one("a.zip", &tampered, &Policy::builtin()),
        blocked("a.zip (contains data.txt (contains run.exe))")
    );
}

/// A streamed local header `name` with stated size `stated` and `data`,
/// then a directory of central headers pointing at it, one per size, and
/// an end record.
fn read_by(name: &str, stated: u32, data: &[u8], sizes: &[u32]) -> Vec<u8> {
    let mut out = b"PK\x03\x04\x14\x00\x00\x00\x00\x00".to_vec();
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&stated.to_le_bytes());
    out.extend_from_slice(&stated.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(data);
    let mut central = Vec::new();
    for size in sizes {
        central.extend_from_slice(b"PK\x01\x02\x14\x00\x14\x00\x00\x00\x00\x00");
        central.extend_from_slice(&[0; 8]);
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&size.to_le_bytes());
        central.extend_from_slice(&(name.len() as u16).to_le_bytes());
        central.extend_from_slice(&[0; 12]);
        central.extend_from_slice(&0u32.to_le_bytes());
        central.extend_from_slice(name.as_bytes());
    }
    let offset = out.len() as u32;
    out.extend_from_slice(&central);
    out.extend_from_slice(b"PK\x05\x06\0\0\0\0");
    out.extend_from_slice(&(sizes.len() as u16).to_le_bytes());
    out.extend_from_slice(&(sizes.len() as u16).to_le_bytes());
    out.extend_from_slice(&(central.len() as u32).to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn each_reading_starts_from_the_local_header() {
    // Stated 5000 bytes, five there: one directory entry says five (it
    // fits), the other 5000 (missing). In either order, the same.
    let p = Policy::builtin();
    let fits_first = read_by("a.txt", 5000, b"hello", &[5, 5000]);
    let missing_first = read_by("a.txt", 5000, b"hello", &[5000, 5]);
    let want = unchecked("a.zip (contains a.txt)");
    assert_eq!(scan_one("a.zip", &fits_first, &p), want);
    assert_eq!(scan_one("a.zip", &missing_first, &p), want);
    // The same readings each time, one of them missing its data.
    let readings = |archive: &[u8]| {
        let read = read_zip(archive, &mut fresh()).unwrap();
        let mut found: Vec<bool> = read
            .entries
            .iter()
            .map(|e| read.extract(e, Some(1), &mut fresh()).is_ok())
            .collect();
        found.sort();
        found
    };
    assert_eq!(readings(&fits_first), readings(&missing_first));
    assert!(readings(&fits_first).contains(&false));
}

#[test]
fn readings_that_agree_keep_every_encryption() {
    // Two directory entries read the header alike; the second says it is
    // encrypted.
    let mut archive = read_by("a.txt", 5, b"hello", &[5, 5]);
    let second = archive
        .windows(4)
        .rposition(|w| w == b"PK\x01\x02")
        .unwrap();
    archive[second + 8] = 1;
    assert_eq!(scan_one("a.zip", &archive, &strict()), locked("a.zip"));
}

#[test]
fn a_reading_of_its_own_keeps_every_encryption_of_those_that_agree_with_it() {
    // Readings 5, 4, 4: the second 4 agrees with the first and says it is
    // encrypted.
    let mut archive = read_by("a.txt", 5, b"hello", &[5, 4, 4]);
    let third = archive
        .windows(4)
        .rposition(|w| w == b"PK\x01\x02")
        .unwrap();
    archive[third + 8] = 1;
    assert_eq!(scan_one("a.zip", &archive, &strict()), locked("a.zip"));
}

#[test]
fn the_scanners_working_memory_is_held() {
    let peak_of = |f: &dyn Fn()| {
        cost::take_peak_held();
        f();
        cost::take_peak_held()
    };
    // A ZIP's headers: each entry's fields and names, what the sweep
    // found, the readings.
    let names: Vec<String> = (0..100).map(|i| format!("n{i:04}.txt")).collect();
    let entries: Vec<Z<'_>> = names.iter().map(|n| file(n, b"")).collect();
    let archive = zip(&entries);
    let name_bytes = NAME_OVERHEAD + 9;
    let headers = 100 * (192 + name_bytes) + 2 * 100 * (192 + name_bytes);
    let found = 16 * (201 + 201) + 48 * 100;
    let readings = 64 * 100;
    let peak = peak_of(&|| drop(read_zip(&archive, &mut fresh()).unwrap()));
    assert!(
        peak >= headers + found + readings,
        "{peak} {headers} {found} {readings}"
    );
    // Readings of one local header that differ from each other: each
    // after the first is an entry of its own, which holds its place in
    // the index of readings and a copy of the local names. The archives
    // are the same size and differ by their readings alone.
    let agree = read_by("a", 100, &[b'x'; 100], &[100; 20]);
    let sizes: Vec<u32> = (0..20).map(|i| 100 - i).collect();
    let differ = read_by("a", 100, &[b'x'; 100], &sizes);
    assert_eq!(agree.len(), differ.len());
    let held_by = |archive: &[u8]| peak_of(&|| drop(read_zip(archive, &mut fresh()).unwrap()));
    let (agreeing, differing) = (held_by(&agree), held_by(&differ));
    let lost = 19 * (64 + NAME_OVERHEAD + 1);
    assert!(
        differing >= agreeing + lost,
        "{differing} {agreeing} {lost}"
    );
    // A header block's lines.
    let header = "a:b\r\n".repeat(1000);
    let peak = peak_of(&|| {
        let _ = header::sweep(header.as_bytes(), &mut fresh());
    });
    assert!(peak >= 16 * 1000 + 2 * header.len(), "{peak}");
    // An LZMA model's literal table (lc 3, lp 0: 0x300 << 3 entries).
    let packed = fixture("lzma-header.7z");
    let peak = peak_of(&|| {
        let _ = sevenz::encrypted(&packed, &mut fresh());
    });
    assert!(peak >= 2 * (0x300 << 3), "{peak}");
    // A 7z header unpacked (stored): the header it gives.
    let mut plain = vec![0x01, 0x00];
    plain.resize(5000, 0);
    let mut encoded = vec![0x17, 0x06, 0x00, 0x01, 0x09];
    encoded.extend_from_slice(&[0x80 | (5000u16 >> 8) as u8, (5000u16 & 0xFF) as u8]);
    encoded.extend_from_slice(&[0x00, 0x07, 0x0B, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0C]);
    encoded.extend_from_slice(&[0x80 | (5000u16 >> 8) as u8, (5000u16 & 0xFF) as u8]);
    encoded.extend_from_slice(&[0x00, 0x00]);
    let mut archive = b"7z\xbc\xaf\x27\x1c\x00\x04\0\0\0\0".to_vec();
    archive.extend_from_slice(&(plain.len() as u64).to_le_bytes());
    archive.extend_from_slice(&(encoded.len() as u64).to_le_bytes());
    archive.extend_from_slice(&[0; 4]);
    archive.extend_from_slice(&plain);
    archive.extend_from_slice(&encoded);
    assert_eq!(sevenz::encrypted(&archive, &mut fresh()), Ok(false));
    let peak = peak_of(&|| {
        let _ = sevenz::encrypted(&archive, &mut fresh());
    });
    assert!(peak >= plain.len(), "{peak}");
}

#[test]
fn each_held_count_is_made() {
    // Each count the scan keeps of what it holds, alone where it can be
    // (the resident memory check bounds them only within a factor).
    let peak_of = |f: &mut dyn FnMut()| {
        cost::take_peak_held();
        f();
        cost::take_peak_held()
    };
    // A header block's lines and its fields.
    let block = "a:b\r\n".repeat(1000);
    let peak = peak_of(&mut || {
        let _ = header::sweep(block.as_bytes(), &mut fresh());
    });
    assert!(
        peak >= 16 * 1000 + 2 * block.len() + 1000 * header::FIELD_BYTES,
        "{peak}"
    );
    // The parameters found, and the names they make while they are held.
    let value: String = (0..1000).map(|i| format!("name=n{i:03};")).collect();
    let peak = peak_of(&mut || {
        let _ = header::parameters(&value, &mut fresh());
    });
    let made = 1000 * (header::PARAMETER_BYTES + 4) + 1000 * (NAME_OVERHEAD + 4);
    assert!(peak >= made, "{peak} {made}");
    // The set that drops duplicates.
    let names: Vec<String> = (0..1000).map(|i| i.to_string()).collect();
    let peak = peak_of(&mut || {
        let _ = header::unique(names.clone());
    });
    assert!(peak >= cost::SET_ENTRY * 1000, "{peak}");
    // ZIP64 end record signatures: noted by the sweep, and kept by where
    // each says it ends while the directories are read.
    let mut records = Vec::new();
    for i in 0..1000u64 {
        records.extend_from_slice(b"PK\x06\x06");
        records.extend_from_slice(&(1000 + i).to_le_bytes());
    }
    let peak = peak_of(&mut || {
        let _ = read_zip(&records, &mut fresh());
    });
    assert!(peak >= 1000 * (16 + zip::BY_END_BYTES), "{peak}");
    // The directories end records give, each with a shift of its own:
    // ZIP64 end records that all end at one locator.
    let mut records = Vec::new();
    for _ in 0..1000 {
        records.extend_from_slice(b"PK\x06\x06");
        records.extend_from_slice(&[0; 52]);
    }
    let locator = records.len();
    for i in 0..1000 {
        let at = 56 * i;
        let size = (locator - at - 12) as u64;
        records[at + 4..at + 12].copy_from_slice(&size.to_le_bytes());
    }
    records.extend_from_slice(b"PK\x06\x07");
    records.extend_from_slice(&[0; 16]);
    records.extend_from_slice(b"PK\x05\x06");
    records.extend_from_slice(&[0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF]);
    records.extend_from_slice(&[0xFF; 8]);
    records.extend_from_slice(&[0; 2]);
    let peak = peak_of(&mut || {
        let _ = read_zip(&records, &mut fresh());
    });
    // The records' counts, while the directories they give are read.
    let all = 1000 * (16 + zip::BY_END_BYTES + zip::DIRECTORY_BYTES);
    assert!(peak >= all, "{peak} {all}");
    // A 7z's folder CRC flags.
    let folders = 10_000;
    let mut h = vec![0x01, 0x04, 0x07, 0x0B, 0xE0];
    h.extend_from_slice(&(folders as u32).to_le_bytes()[..3]);
    h.push(0x00);
    for _ in 0..folders {
        h.extend_from_slice(&[0x01, 0x01, 0x00]);
    }
    h.push(0x0C);
    h.extend(std::iter::repeat_n(0x10u8, folders));
    h.extend_from_slice(&[0x00, 0x00, 0x00]);
    let archive = seven_z(&h);
    let peak = peak_of(&mut || {
        assert_eq!(sevenz::encrypted(&archive, &mut fresh()), Ok(false));
    });
    assert!(peak >= folders, "{peak}");
    // A 7z header's decoder output, held up to its size while it writes,
    // whether or not it gets there: 5,000 bytes stored, 10 there.
    let mut encoded = vec![
        0x17, 0x06, 0x00, 0x01, 0x09, 10, 0x00, 0x07, 0x0B, 0x01, 0x00,
    ];
    encoded.extend_from_slice(&[0x01, 0x01, 0x00, 0x0C]);
    encoded.extend_from_slice(&[0x80 | (5000u16 >> 8) as u8, (5000u16 & 0xFF) as u8]);
    encoded.extend_from_slice(&[0x00, 0x00]);
    let mut short = b"7z\xbc\xaf\x27\x1c\x00\x04\0\0\0\0".to_vec();
    short.extend_from_slice(&10u64.to_le_bytes());
    short.extend_from_slice(&(encoded.len() as u64).to_le_bytes());
    short.extend_from_slice(&[0; 4]);
    short.extend_from_slice(&[0x01; 10]);
    short.extend_from_slice(&encoded);
    let peak = peak_of(&mut || {
        assert_eq!(
            sevenz::encrypted(&short, &mut fresh()),
            Err(Fail::Unreadable)
        );
    });
    assert!(peak >= 5000, "{peak}");
    // The header it unpacked, held while it is read: with the CRC flags
    // of its folders, more than either alone.
    let mut encoded = vec![0x17, 0x06, 0x00, 0x01, 0x09];
    encoded.extend_from_slice(&[0xC0 | (h.len() >> 16) as u8]);
    encoded.extend_from_slice(&(h.len() as u16).to_le_bytes());
    encoded.extend_from_slice(&[0x00, 0x07, 0x0B, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0C]);
    encoded.extend_from_slice(&[0xC0 | (h.len() >> 16) as u8]);
    encoded.extend_from_slice(&(h.len() as u16).to_le_bytes());
    encoded.extend_from_slice(&[0x00, 0x00]);
    let mut packed = b"7z\xbc\xaf\x27\x1c\x00\x04\0\0\0\0".to_vec();
    packed.extend_from_slice(&(h.len() as u64).to_le_bytes());
    packed.extend_from_slice(&(encoded.len() as u64).to_le_bytes());
    packed.extend_from_slice(&[0; 4]);
    packed.extend_from_slice(&h);
    packed.extend_from_slice(&encoded);
    let peak = peak_of(&mut || {
        assert_eq!(sevenz::encrypted(&packed, &mut fresh()), Ok(false));
    });
    assert!(peak >= h.len() + folders, "{peak}");
    // A message's parse: the parser's records of its parts, and the tree
    // made of them; and the same for a message sent as a file.
    let parts = 1000;
    let mut raw = String::from(
        "From: a@example.org\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=b0\r\n\r\n",
    );
    for _ in 0..parts {
        raw.push_str("--b0\r\nContent-Type: text/plain\r\n\r\nx\r\n");
    }
    raw.push_str("--b0--\r\n");
    let parsed =
        parts * (PARSER_PART + std::mem::size_of::<crate::BodyNode>() + 3 * cost::ALLOCATION);
    let peak = peak_of(&mut || {
        let _ = scan(raw.as_bytes(), &strict());
    });
    assert!(peak >= parsed, "{peak} {parsed}");
    let peak = peak_of(&mut || {
        let _ = scan_one("m.eml", raw.as_bytes(), &strict());
    });
    assert!(peak >= parsed, "{peak} {parsed}");
}

#[test]
fn an_encoded_7z_header_is_the_first_folder_of_several() {
    // The packed stream of the first folder (stored) is the header; a
    // second folder, of another size, is listed after it.
    let mut plain = vec![0x01, 0x04];
    plain.extend_from_slice(&streams_with(&[0x01, 0x04, 0x06, 0xF1, 0x07, 0x01], 1));
    plain.push(0x00);
    let n = plain.len() as u8;
    let encoded = [
        0x17, 0x06, 0x00, 0x02, 0x09, n, 0x03, 0x00, 0x07, 0x0B, 0x02, 0x00, 0x01, 0x01, 0x00,
        0x01, 0x01, 0x00, 0x0C, n, 0x03, 0x00, 0x00,
    ];
    let mut archive = b"7z\xbc\xaf\x27\x1c\x00\x04\0\0\0\0".to_vec();
    archive.extend_from_slice(&(plain.len() as u64 + 3).to_le_bytes());
    archive.extend_from_slice(&(encoded.len() as u64).to_le_bytes());
    archive.extend_from_slice(&[0; 4]);
    archive.extend_from_slice(&plain);
    archive.extend_from_slice(&[0xAA; 3]);
    archive.extend_from_slice(&encoded);
    assert_eq!(sevenz::encrypted(&archive, &mut fresh()), Ok(true));
}

#[test]
fn files_of_folders_without_a_crc_have_theirs_in_the_substreams() {
    // Three stored folders, the first with its CRC, one file each (no
    // kNumUnpackStream): the substreams give the CRCs of the other two.
    let copy = [0x01, 0x01, 0x00];
    let aes = [0x01, 0x04, 0x06, 0xF1, 0x07, 0x01];
    let mut additional = vec![0x06, 0x00, 0x01, 0x09, 16, 0x00, 0x07, 0x0B, 0x03, 0x00];
    for _ in 0..3 {
        additional.extend_from_slice(&copy);
    }
    additional.extend_from_slice(&[0x0C, 16, 16, 16]);
    additional.extend_from_slice(&[0x0A, 0x00, 0x80, 0x11, 0x11, 0x11, 0x11, 0x00]);
    additional.extend_from_slice(&[0x08, 0x0A, 0x01]);
    additional.extend(std::iter::repeat_n(0x22u8, 8));
    additional.extend_from_slice(&[0x00, 0x00]);
    let mut header = vec![0x01, 0x03];
    header.extend_from_slice(&additional);
    header.push(0x04);
    header.extend_from_slice(&streams_with(&aes, 1));
    header.push(0x00);
    assert_eq!(sevenz::encrypted(&seven_z(&header), &mut fresh()), Ok(true));
}

#[test]
fn the_walk_index_is_held() {
    // Central headers only (no local header: no reading), found by a walk
    // from the offset, or not found at all (an offset into nothing): the
    // archives differ by the walk's index alone.
    let names: Vec<String> = (0..200).map(|i| format!("{i}.txt")).collect();
    let entries: Vec<Z<'_>> = names.iter().map(|n| file(n, b"")).collect();
    let full = zip(&entries);
    let first = full.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    let eocd = full.len() - 22;
    let centrals = full[first..eocd].to_vec();
    let with = |offset: u32| [centrals.clone(), walked_record(0, offset)].concat();
    let peak = |archive: &[u8]| {
        cost::take_peak_held();
        let read = read_zip(archive, &mut fresh()).unwrap();
        let peak = cost::take_peak_held();
        drop(read);
        peak
    };
    let walked = with(0);
    let unwalked = with(1);
    assert_eq!(zip::walk_index_len(&walked), 200);
    assert_eq!(zip::walk_index_len(&unwalked), 0);
    assert!(peak(&walked) >= peak(&unwalked) + 32 * 200);
}

#[test]
fn a_reading_of_its_own_holds_and_charges_its_names() {
    // A long local name, and readings that each differ: each keeps the
    // central header's name and the local header's again, charged to the
    // names budget and held while the archive is.
    let name = "n".repeat(10_000);
    let sizes: Vec<u32> = (0..20).map(|i| 100 - i).collect();
    let archive = read_by(&name, 100, &[b'x'; 100], &sizes);
    let mut budget = fresh();
    cost::take_peak_held();
    let read = read_zip(&archive, &mut budget).unwrap();
    let peak = cost::take_peak_held();
    assert_eq!(read.entries.len(), 20);
    // 20 central names, the local one, and 19 copies of it.
    assert!(budget.names >= 40 * name.len(), "{budget:?}");
    assert!(peak >= 40 * name.len(), "{peak}");
}

#[test]
fn the_order_of_end_records_of_other_disks_does_not_matter() {
    // The directory is found only by walking from the offset (its size is
    // wrong); its second entry is encrypted. A record of disk 1 lists
    // nothing of disk 0, before or after the record of disk 0.
    let mut archive = zip(&[
        file("a.txt", b"a"),
        Z {
            flags: 1,
            ..file("b.txt", b"secret")
        },
    ]);
    let eocd = archive.len() - 22;
    archive[eocd + 12..eocd + 16].copy_from_slice(&3u32.to_le_bytes());
    // Its local header does not say so: only the central one does.
    let local = archive
        .windows(9)
        .position(|w| w == b"PK\x03\x04\x14\x00\x01\x00\x00")
        .unwrap();
    archive[local + 6] = 0;
    let record = archive[eocd..].to_vec();
    let mut other = record.clone();
    other[4..6].copy_from_slice(&1u16.to_le_bytes());
    let after = [archive.clone(), other.clone()].concat();
    let before = [archive[..eocd].to_vec(), other, record].concat();
    for bytes in [after, before] {
        assert_eq!(scan_one("a.zip", &bytes, &strict()), locked("a.zip"));
    }
}

#[test]
fn a_directory_is_followed_header_by_header_from_its_offset() {
    // The end record's size is wrong: readers start at its offset and read
    // one central header after the other, so the second lists its entry
    // (encrypted, refused under blockEncrypted).
    let mut archive = zip(&[
        file("a.txt", b"a"),
        Z {
            flags: 1,
            ..file("b.txt", b"secret")
        },
    ]);
    let eocd = archive.len() - 22;
    archive[eocd + 12..eocd + 16].copy_from_slice(&3u32.to_le_bytes());
    // Its local header does not say so: only the central one does.
    let local = archive
        .windows(9)
        .position(|w| w == b"PK\x03\x04\x14\x00\x01\x00\x00")
        .unwrap();
    archive[local + 6] = 0;
    assert_eq!(scan_one("a.zip", &archive, &strict()), locked("a.zip"));
    // A central header walked to that is for an entry on another disk
    // lists nothing in this piece; its password still counts (rule 2:
    // what no reader follows adds, never takes away).
    let second = archive
        .windows(4)
        .rposition(|w| w == b"PK\x01\x02")
        .unwrap();
    archive[second + 34..second + 36].copy_from_slice(&1u16.to_le_bytes());
    assert_eq!(scan_one("a.zip", &archive, &strict()), locked("a.zip"));
}

#[test]
fn an_appledouble_entry_is_swept_as_far_as_its_stream_goes() {
    // Its deflate stream has no final block: what inflated still counts.
    let inner = zip(&[file("run.exe", b"MZ")]);
    let archive = zip(&[
        file("a.txt", b"a"),
        Z {
            method: Some(8),
            ..file("__MACOSX/._a.zip", &sync_flushed(&inner))
        },
    ]);
    assert_eq!(
        scan_one("a.zip", &archive, &Policy::builtin()).map(|r| r.0),
        Some(RefusalKind::Type)
    );
}

#[test]
fn a_long_run_inflates_whole() {
    // Output that comes without new input (a long run) is not taken for a
    // stream that stopped.
    let data = vec![0u8; 8 << 20];
    let (out, _, ended) = zip::inflate_in_steps(&deflated(&data), usize::MAX, 64 << 10);
    assert!(ended);
    assert_eq!(out.len(), data.len());
    // A byte of room at a time: most calls only finish a match.
    let data = vec![0u8; 20_000];
    let (out, _, ended) = zip::inflate_in_steps(&deflated(&data), usize::MAX, 1);
    assert!(ended);
    assert_eq!(out.len(), data.len());
}

/// An extra field: a Unicode path record naming `path`, then `cut` bytes
/// of a record whose stated length runs past the end.
fn unicode_then_cut(path: &str) -> Vec<u8> {
    let mut extra = 0x7075u16.to_le_bytes().to_vec();
    extra.extend_from_slice(&((5 + path.len()) as u16).to_le_bytes());
    extra.push(1);
    extra.extend_from_slice(&[0; 4]);
    extra.extend_from_slice(path.as_bytes());
    extra
}

#[test]
fn a_unicode_path_before_an_extra_field_cut_by_the_end_is_read() {
    let p = Policy::builtin();
    // Local: a streamed header whose extra field says 40 more bytes than
    // there are.
    let extra = unicode_then_cut("run.exe");
    let mut local = b"PK\x03\x04\x14\x00\x00\x00\x00\x00".to_vec();
    local.extend_from_slice(&[0; 16]);
    local.extend_from_slice(&5u16.to_le_bytes());
    local.extend_from_slice(&((extra.len() + 40) as u16).to_le_bytes());
    local.extend_from_slice(b"a.txt");
    local.extend_from_slice(&extra);
    assert_eq!(
        scan_one("a.zip", &local, &p),
        blocked("a.zip (contains run.exe)")
    );
    // Central: the directory's last header, its extra field past the end.
    let mut archive = zip(&[file("a.txt", b"a")]);
    let central = archive.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    archive.truncate(central + 46 + 5);
    archive[central + 30..central + 32].copy_from_slice(&((extra.len() + 40) as u16).to_le_bytes());
    archive.extend_from_slice(&extra);
    assert_eq!(
        scan_one("a.zip", &archive, &p),
        blocked("a.zip (contains run.exe)")
    );
}

#[test]
fn the_walk_index_holds_each_central_header_at_most_twice() {
    // A directory of 100 headers, found only by its offset, and 300 end
    // records each on a disk of its own.
    let names: Vec<String> = (0..100).map(|i| format!("{i}.txt")).collect();
    let entries: Vec<Z<'_>> = names.iter().map(|n| file(n, b"")).collect();
    let mut archive = zip(&entries);
    let eocd = archive.len() - 22;
    archive[eocd + 12..eocd + 16].copy_from_slice(&3u32.to_le_bytes());
    let record = archive[eocd..].to_vec();
    for disk in 1..300u16 {
        let mut other = record.clone();
        other[4..6].copy_from_slice(&disk.to_le_bytes());
        archive.extend_from_slice(&other);
    }
    assert!(zip::walk_index_len(&archive) <= 2 * 100);
}

/// An end record of disk `disk` whose directory starts at `offset`, with
/// a size that lists nothing (3): only a walk from the offset finds it.
fn walked_record(disk: u16, offset: u32) -> Vec<u8> {
    let mut out = b"PK\x05\x06".to_vec();
    out.extend_from_slice(&disk.to_le_bytes());
    out.extend_from_slice(&[0; 6]);
    out.extend_from_slice(&3u32.to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn a_shorter_walk_does_not_stop_a_longer_one() {
    // a.txt at 0; its central header c1 at 37, whose comment holds an end
    // record R1 (disk 0, offset 37) that walks c1 only; c2, the same entry
    // with the encrypted flag; the last end record R4 (disk 0, offset 37)
    // walks c1 and c2.
    let base = zip(&[file("a.txt", b"hi")]);
    let central = base[37..37 + 51].to_vec();
    let mut c1 = central.clone();
    c1[32..34].copy_from_slice(&22u16.to_le_bytes());
    c1.extend(walked_record(0, 37));
    let mut c2 = central;
    c2[8..10].copy_from_slice(&1u16.to_le_bytes());
    let archive = [base[..37].to_vec(), c1, c2, walked_record(0, 37)].concat();
    assert_eq!(scan_one("a.zip", &archive, &strict()), locked("a.zip"));
}

#[test]
fn what_walks_list_does_not_depend_on_the_order_of_the_records() {
    // Six central headers, each with room in its comment for an end
    // record; four records (two disks, offsets into the chain) put in
    // random places: each central header is listed for a disk exactly
    // when the walks would list it one by one.
    let base = zip(&[file("a.txt", b"hi")]);
    let central = base[37..37 + 51].to_vec();
    let mut rng = 0x9E37_79B9_7F4A_7C15u64;
    let mut next = |n: u64| {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng % n
    };
    for _ in 0..300 {
        let records: Vec<(u16, usize)> =
            (0..4).map(|_| (next(2) as u16, next(6) as usize)).collect();
        // Which comment (0..6) or the end (6) each record goes in.
        let places: Vec<usize> = (0..4).map(|_| next(7) as usize).collect();
        // Lay the chain out first to know where each header is.
        let mut starts = Vec::new();
        let mut at = 37;
        for slot in 0..6 {
            starts.push(at);
            let inside = places.iter().filter(|p| **p == slot).count();
            at += 51 + 22 * inside;
        }
        let mut archive = base[..37].to_vec();
        for slot in 0..6 {
            let mut c = central.clone();
            let inside: Vec<usize> = (0..4).filter(|i| places[*i] == slot).collect();
            c[32..34].copy_from_slice(&((22 * inside.len()) as u16).to_le_bytes());
            for i in inside {
                c.extend(walked_record(records[i].0, starts[records[i].1] as u32));
            }
            archive.extend(c);
        }
        for i in (0..4).filter(|i| places[*i] == 6) {
            archive.extend(walked_record(records[i].0, starts[records[i].1] as u32));
        }
        // Each record walked on its own, to where it is.
        let mut disks: Vec<std::collections::BTreeSet<u32>> = vec![Default::default(); 6];
        for w in archive
            .windows(4)
            .enumerate()
            .filter(|(_, w)| *w == b"PK\x05\x06")
            .map(|(p, _)| p)
        {
            let disk = u32::from(u16::from_le_bytes([archive[w + 4], archive[w + 5]]));
            let offset = u32::from_le_bytes(archive[w + 16..w + 20].try_into().unwrap()) as usize;
            let mut at = offset;
            while at < w {
                let Some(slot) = starts.iter().position(|s| *s == at) else {
                    break;
                };
                disks[slot].insert(disk);
                at +=
                    46 + 5 + usize::from(u16::from_le_bytes([archive[at + 32], archive[at + 33]]));
            }
        }
        for (slot, &start) in starts.iter().enumerate() {
            for disk in 0..3u32 {
                let want = disks[slot].len() >= 2 || disks[slot].iter().eq([disk].iter());
                assert_eq!(
                    zip::listed_by_ends(&archive, start, disk),
                    want,
                    "slot {slot} disk {disk}: {records:?} {places:?}"
                );
            }
        }
    }
}

#[test]
fn a_directory_is_walked_once_however_many_records_give_it() {
    let names: Vec<String> = (0..100).map(|i| format!("{i}.txt")).collect();
    let entries: Vec<Z<'_>> = names.iter().map(|n| file(n, b"")).collect();
    let archive = zip(&entries);
    let record = archive[archive.len() - 22..].to_vec();
    let mut many = archive.clone();
    for _ in 0..200 {
        many.extend_from_slice(&record);
    }
    let (mut one, mut all) = (fresh(), fresh());
    read_zip(&archive, &mut one).unwrap();
    read_zip(&many, &mut all).unwrap();
    // Each more record costs its own bytes and a probe or two, not a walk
    // of the hundred headers again; but its directory, of a shift of its
    // own, is around the headers it reaches, and is looked at for each of
    // them: each is a reading of them.
    let more = all.searched - one.searched - (many.len() - archive.len());
    let start = archive.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    let headers: Vec<usize> = archive
        .windows(4)
        .enumerate()
        .filter_map(|(i, w)| (w == b"PK\x01\x02").then_some(i))
        .collect();
    let looks: usize = (1..=200)
        .map(|i| headers.iter().filter(|&&at| at >= start + 22 * i).count())
        .sum();
    assert_eq!(headers.len(), 100);
    assert!(
        more <= 200 * 64 + looks * zip::DIRECTORY_LOOK,
        "{more} {looks}"
    );
}

#[test]
fn chance_bytes_do_not_make_an_entry_encrypted() {
    // Flag bit 0 on a method ZIP does not define.
    let archive = zip(&[Z {
        flags: 1,
        method: Some(0x1234),
        ..file("a.txt", b"x")
    }]);
    assert_eq!(scan_one("a.zip", &archive, &strict()), None);
}

#[test]
fn a_stored_copy_stays_within_the_input_budget() {
    let archive = zip(&[file("a.bin", &[7; 100])]);
    let read = read_zip(&archive, &mut fresh()).unwrap();
    let mut nearly = Budget {
        input: MAX_INPUT_TOTAL - 10,
        ..Budget::default()
    };
    assert_eq!(
        read.extract(&read.entries[0], None, &mut nearly),
        Err(Fail::Limit)
    );
    assert_eq!(nearly.input, MAX_INPUT_TOTAL - 10);
}

// --- The fourth review: every reading of names, kinds and structure -------

/// The review's messages in `fixtures/review/<dir>`, by file name.
fn review(dir: &str) -> Vec<(String, Vec<u8>)> {
    let path = format!(
        "{}/src/attachments/fixtures/review/{dir}",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut files: Vec<(String, Vec<u8>)> = std::fs::read_dir(&path)
        .unwrap()
        .map(|e| e.unwrap().path())
        .map(|p| {
            (
                p.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read(&p).unwrap(),
            )
        })
        .collect();
    files.sort();
    files
}

#[test]
fn every_name_a_header_block_can_give_is_read() {
    // Each message carries evil.exe in a form some reader takes as the
    // attachment's name: RFC 2231 in any order or with gaps, encoded words
    // anywhere, folds inside a value, fields split by a bare CR, a missing
    // `;`, parameters in either field or after a comma, Content-Name,
    // X-Sun-Data-Name, Content-Location.
    let p = Policy::builtin();
    let not_names = [
        // Prose, which no reader saves a file under.
        "description.eml",
        // `na me=` is no parameter, and a message that starts with a blank
        // line has no header at all: every reader shows text.
        "19_ct_param_ws_name.eml",
        "45_leading_blank_line.eml",
    ];
    let files = review("names");
    assert!(files.len() > 70);
    for (name, raw) in files {
        let refusal = scan(&raw, &p);
        if not_names.contains(&name.as_str()) {
            assert_eq!(refusal, None, "{name}");
        } else {
            assert_eq!(refusal.map(|r| r.kind), Some(RefusalKind::Type), "{name}");
        }
    }
}

#[test]
fn a_part_whose_end_depends_on_the_reader_cannot_be_checked() {
    // A delimiter in the middle of a line (quoted-printable, and base64
    // with a boundary of characters base64 ignores): mail-parser ends the
    // part there, an RFC 2046 reader at the end of the message.
    for (name, raw) in review("structure") {
        assert_eq!(
            kind_name(scan(&raw, &Policy::builtin())),
            unchecked("the message"),
            "{name}"
        );
    }
    // A missing close delimiter where the last part runs to the end is
    // read the same by everyone.
    let raw = eml(
        "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b0\n\n\
         --b0\nContent-Type: text/plain\n\nhello\n",
    );
    assert_eq!(scan(&raw, &Policy::builtin()), None);
}

#[test]
fn an_archive_is_known_by_its_bytes_not_its_name() {
    // A ZIP after junk, sent as .rar, .7z, .tar, .tgz, .gz, .zipx and .bin:
    // unzip and bsdtar list evil.exe in each.
    for (name, raw) in review("kinds") {
        let refusal = scan(&raw, &Policy::builtin()).expect(&name);
        assert_eq!(refusal.kind, RefusalKind::Type, "{name}");
        assert!(
            refusal.name.ends_with("(contains evil.exe)"),
            "{name}: {}",
            refusal.name
        );
    }
}

#[test]
fn ordinary_mail_is_clean() {
    // Office documents (ZIPs with ZIPs inside), ZIPs of ZIPs, PDFs, images,
    // forwarded messages, invitations, newsletters.
    let files = review("clean");
    assert!(files.len() >= 10);
    for (name, raw) in files {
        assert_eq!(scan(&raw, &Policy::builtin()), None, "{name}");
        assert_eq!(scan(&raw, &strict()), None, "{name}");
    }
}

// --- Boundaries, guards and paths (the fourth review) -----------------------

#[test]
fn a_long_boundary_cannot_be_checked_and_costs_nothing() {
    // 4 MiB of dashes under a boundary of 200 000: a quadratic search of
    // it took seconds; a boundary over 70 characters is refused unread.
    let boundary = "-".repeat(200_000);
    let raw = format!(
        "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"{boundary}\"\r\n\r\n{}\r\n",
        "-".repeat(4 << 20)
    );
    let (refusal, work) = scan_counted(raw.as_bytes(), &[Policy::builtin()]);
    assert_eq!(kind_name(refusal), unchecked("the message"));
    // The 200 kB header block is read a few times by the name sweep; the
    // 4 MiB body is not searched.
    assert!(work.searched < 2 << 20, "{work:?}");
    // 70 characters are fine, 71 are not.
    for (len, sound) in [(70, true), (71, false)] {
        let b = "b".repeat(len);
        let raw = format!(
            "MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"{b}\"\r\n\r\n\
             --{b}\r\nContent-Type: text/plain\r\n\r\nhi\r\n--{b}--\r\n"
        );
        assert_eq!(
            scan(raw.as_bytes(), &Policy::builtin()).is_none(),
            sound,
            "{len}"
        );
    }
}

#[test]
fn the_boundary_search_stops_at_the_search_bound() {
    let raw = b"Content-Type: multipart/mixed; boundary=b\r\n\r\npreamble preamble\r\n--b\r\n\r\nx\r\n--b--\r\n";
    let meta = crate::parse(raw);
    let mut nearly = Budget {
        searched: MAX_SEARCHED - 5,
        ..Budget::default()
    };
    assert_eq!(
        sound_multipart(raw, &meta.body, &mut nearly),
        Err(Fail::Limit)
    );
    assert!(nearly.searched <= MAX_SEARCHED);
    assert_eq!(sound_multipart(raw, &meta.body, &mut fresh()), Ok(true));
}

#[test]
fn a_named_text_part_in_an_unknown_encoding_cannot_be_checked() {
    let raw = "Content-Type: multipart/mixed; boundary=o\r\n\r\n--o\r\n\
               Content-Type: text/plain; name=\"notes.txt\"\r\nContent-Transfer-Encoding: x-uuencode\r\n\r\n\
               begin 644 notes.txt\r\n`\r\nend\r\n--o--\r\n";
    assert_eq!(
        kind_name(scan(raw.as_bytes(), &Policy::builtin())),
        unchecked("notes.txt")
    );
}

#[test]
fn an_earlier_end_record_still_gives_its_offsets() {
    // After a stub, the inner ZIP is found only through the end record's
    // offsets; a broken end record in the comment comes last.
    let inner = zip(&[file("run.exe", b"MZ")]);
    let archive = zip_after(
        &[b'M'; 777],
        &[Z {
            deflate: true,
            local_size: Some(0),
            ..file("inner.zip", &inner)
        }],
    );
    let archive = with_comment(
        archive,
        b"PK\x05\x06\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff",
    );
    assert_eq!(
        scan_one("a.zip", &archive, &Policy::builtin()),
        blocked("a.zip (contains inner.zip (contains run.exe))")
    );
}

#[test]
fn a_zip64_extra_field_gives_the_local_header_offset() {
    let inner = zip(&[file("run.exe", b"MZ")]);
    let mut extra = 1u16.to_le_bytes().to_vec();
    extra.extend_from_slice(&8u16.to_le_bytes());
    extra.extend_from_slice(&0u64.to_le_bytes());
    let archive = zip_after(
        &[b'M'; 50],
        &[Z {
            deflate: true,
            local_size: Some(0),
            central_local: Some(u32::MAX),
            extra,
            ..file("inner.zip", &inner)
        }],
    );
    assert_eq!(
        scan_one("a.zip", &archive, &Policy::builtin()),
        blocked("a.zip (contains inner.zip (contains run.exe))")
    );
}

#[test]
fn rar5_headers_are_counted() {
    let mut budget = fresh();
    assert_eq!(rar::encrypted(&rar5(false, false), &mut budget), Ok(false));
    assert_eq!(budget.entries, 3);
}

#[test]
fn a_rar5_extra_area_is_charged_before_it_is_walked() {
    // A file header whose extra area is 10,000 small records: walking it
    // is a search of its bytes, charged before (review of #42: headers at
    // many signatures can share one extra area as long as the file).
    let mut out = b"Rar!\x1a\x07\x01\x00".to_vec();
    let records: Vec<(u64, &[u8])> = vec![(3, &[][..]); 10_000];
    out.extend(rar5_header(2, &[0, 0, 0, 0, 0, 0], &records, &[]));
    let mut budget = fresh();
    assert_eq!(rar::encrypted(&out, &mut budget), Ok(false));
    assert!(budget.searched >= 2 * 10_000, "{budget:?}");
    // With less left than the area, it is not walked: a limit.
    let mut budget = Budget {
        searched: MAX_SEARCHED - 100,
        ..fresh()
    };
    assert_eq!(rar::encrypted(&out, &mut budget), Err(Fail::Limit));
}

#[test]
fn an_unpacked_7z_header_is_charged_before_it_is_read() {
    // A header stored in a packed stream of 5,000 bytes: the encoded
    // header and the header it unpacks to are each searched once read.
    let mut plain = vec![0x01, 0x00];
    plain.resize(5000, 0);
    let mut encoded = vec![0x17, 0x06, 0x00, 0x01, 0x09];
    encoded.extend_from_slice(&[0x80 | (5000u16 >> 8) as u8, (5000u16 & 0xFF) as u8]);
    encoded.extend_from_slice(&[0x00, 0x07, 0x0B, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0C]);
    encoded.extend_from_slice(&[0x80 | (5000u16 >> 8) as u8, (5000u16 & 0xFF) as u8]);
    encoded.extend_from_slice(&[0x00, 0x00]);
    let mut archive = b"7z\xbc\xaf\x27\x1c\x00\x04\0\0\0\0".to_vec();
    archive.extend_from_slice(&(plain.len() as u64).to_le_bytes());
    archive.extend_from_slice(&(encoded.len() as u64).to_le_bytes());
    archive.extend_from_slice(&[0; 4]);
    archive.extend_from_slice(&plain);
    archive.extend_from_slice(&encoded);
    let mut budget = fresh();
    assert_eq!(sevenz::encrypted(&archive, &mut budget), Ok(false));
    assert!(budget.searched >= encoded.len() + plain.len(), "{budget:?}");
}

#[test]
fn a_deflate_header_that_errors_after_its_size_is_unreadable() {
    let mut plain = vec![0x01, 0x04];
    plain.extend_from_slice(&streams_with(&[0x01, 0x04, 0x06, 0xF1, 0x07, 0x01], 1));
    plain.push(0x00);
    let mut compress = flate2::Compress::new(flate2::Compression::default(), false);
    let mut packed = Vec::with_capacity(plain.len() + 64);
    compress
        .compress_vec(&plain, &mut packed, flate2::FlushCompress::Sync)
        .unwrap();
    packed.push(0x07); // a block of the reserved type
    let (p, n) = (packed.len() as u8, plain.len() as u8);
    let encoded = [
        &[
            0x17, 0x06, 0x00, 0x01, 0x09, p, 0x00, 0x07, 0x0B, 0x01, 0x00,
        ][..],
        &[0x01, 0x03, 0x04, 0x01, 0x08],
        &[0x0C, n, 0x00, 0x00],
    ]
    .concat();
    let mut archive = b"7z\xbc\xaf\x27\x1c\x00\x04\0\0\0\0".to_vec();
    archive.extend_from_slice(&(packed.len() as u64).to_le_bytes());
    archive.extend_from_slice(&(encoded.len() as u64).to_le_bytes());
    archive.extend_from_slice(&[0; 4]);
    archive.extend_from_slice(&packed);
    archive.extend_from_slice(&encoded);
    assert_eq!(
        sevenz::encrypted(&archive, &mut fresh()),
        Err(Fail::Unreadable)
    );
}

#[test]
fn a_refusal_carries_the_path_as_found() {
    let inner = zip(&[file("run\u{7}.exe", b"MZ")]);
    let outer = zip(&[Z {
        deflate: true,
        ..file("inner.zip", &inner)
    }]);
    let refusal = scan(
        &message(&[(&named("outer.zip"), &outer)]),
        &Policy::builtin(),
    )
    .unwrap();
    assert_eq!(refusal.path, ["outer.zip", "inner.zip", "run.exe"]);
    assert_eq!(refusal.kind.as_str(), "type");
    // A part without a name is "" in the path, "unnamed attachment" for
    // people; the message itself is no path at all.
    let raw = message(&[(
        "Content-Type: application/octet-stream",
        &zip(&[file("a.js", b"x")]),
    )]);
    let refusal = scan(&raw, &Policy::builtin()).unwrap();
    assert_eq!(refusal.path, ["", "a.js"]);
    assert_eq!(refusal.name, "unnamed attachment (contains a.js)");
    let raw = fixture("dup_boundary.eml");
    let refusal = scan(&raw, &Policy::builtin()).unwrap();
    assert_eq!(
        (refusal.kind.as_str(), refusal.path.len()),
        ("unchecked", 0)
    );
}

// --- The header sweep, feature by feature, and its superset ---------------

#[test]
fn the_header_sweep_reads_each_form() {
    let names = |h: &str| header::names(h.as_bytes(), &mut fresh()).unwrap();
    let has = |h: &str, n: &str| {
        let got = names(h);
        assert!(got.iter().any(|g| g == n), "{h:?}: {got:?}");
    };
    // A field split by a bare CR is a field.
    has("X-Foo: a\rContent-Name: evil.exe\r\n", "evil.exe");
    // A fold inside a value, kept and removed.
    has("Content-Name: evil.\r\n exe\r\n", "evil.exe");
    // Content-Description is prose, parameters in it too.
    assert!(names("Content-Description: name=evil.exe\r\n").is_empty());
    has("X-Sun-Data-Name: evil.exe\r\n", "evil.exe");
    assert_eq!(
        names("Content-Location: http://h/a/evil.exe\r\n"),
        ["evil.exe"]
    );
    // Only in the part's MIME fields, as a whole parameter name only: a
    // subject or another field names no file.
    for h in [
        "X-Attachment: name=evil.exe\r\n",
        "Subject: Re: name=backup.zip\r\n",
        "Subject: see name=www.example.com\r\n",
    ] {
        assert!(names(h).is_empty(), "{h:?}");
    }
    has(
        "Content-Disposition: attachment; name=evil.exe\r\n",
        "evil.exe",
    );
    for h in [
        "Content-Type: a/b; xname=evil.exe\r\n",
        "Content-Type: a/b; x-name=e.exe\r\n",
        "Content-Type: a/b; x_name=e.exe\r\n",
    ] {
        assert!(names(h).is_empty(), "{h:?}");
    }
    // RFC 2231 sections joined in order, extended values decoded, with the
    // first section's charset.
    assert_eq!(
        names("Content-Type: a/b; name*1=\"il.exe\"; name*0=\"ev\"\r\n"),
        ["evil.exe"]
    );
    assert_eq!(
        names("Content-Type: a/b; name*=utf-8''evil%2Eexe\r\n"),
        ["evil.exe"]
    );
    assert_eq!(
        names("Content-Type: a/b; name*0*=utf-8''ev%69l; name*1*=%2Eexe\r\n"),
        ["evil.exe"]
    );
    assert_eq!(
        names("Content-Type: a/b; name*=iso-8859-1''%E9vil.exe\r\n"),
        ["\u{e9}vil.exe"]
    );
    assert_eq!(
        names("Content-Type: a/b; name*=utf-16le''e%00v%00i%00l%00.%00e%00x%00e%00\r\n"),
        ["evil.exe"]
    );
    // Quoted, with a `;` inside; unquoted, also cut at white space and at
    // a comma.
    assert_eq!(
        names("Content-Type: a/b; name=\"a;b.exe\"\r\n"),
        ["a;b.exe"]
    );
    let got = names("Content-Type: a/b; name=evil.exe, other=1\r\n");
    assert_eq!(got, ["evil.exe,", "evil.exe", "evil.exe, other=1"]);
    let got = names("Content-Type: a/b; name=evil.exe (a.txt)\r\n");
    assert_eq!(got, ["evil.exe", "evil.exe (a.txt)"]);
    // A section given twice: the first and the last.
    let got = names("Content-Type: a/b; name*0=\"evil.exe\"; name*0=\"a.txt\"\r\n");
    assert!(
        got.iter().any(|n| n == "evil.exe") && got.iter().any(|n| n == "a.txt"),
        "{got:?}"
    );
    // Encoded words, wherever they are.
    assert_eq!(
        names("Content-Type: a/b; name=\"=?utf-8?q?evil.exe?=\"\r\n"),
        ["evil.exe"]
    );
    // The space between two encoded words dropped, and kept.
    let got = names("Content-Type: a/b; name=\"=?utf-8?q?evil.e?= =?utf-8?q?xe?=\"\r\n");
    assert_eq!(got, ["evil.exe", "evil.e xe"]);
    // A `%` that starts no escape kept, and dropped, in a single value and
    // in sections.
    let got = names("Content-Type: a/b; name*=utf-8''evil.exe%\r\n");
    assert_eq!(got, ["evil.exe%", "evil.exe"]);
    let got = names("Content-Type: a/b; name*0*=utf-8''evil.ex; name*1*=e%\r\n");
    assert!(got.iter().any(|n| n == "evil.exe"), "{got:?}");
    assert!(got.iter().any(|n| n == "evil.exe%"), "{got:?}");
}

/// Every part of a message, with the bytes its offsets count in.
fn parts_of(raw: &[u8]) -> Vec<(Vec<u8>, BodyNode)> {
    fn walk(raw: &[u8], node: &BodyNode, out: &mut Vec<(Vec<u8>, BodyNode)>) {
        out.push((raw.to_vec(), node.clone()));
        for child in &node.children {
            walk(raw, child, out);
        }
        if let Some(nested) = &node.nested {
            let source = crate::nested_source(raw, node);
            walk(&source, &nested.body, out);
        }
    }
    let meta = crate::parse(raw);
    let mut out = Vec::new();
    walk(raw, &meta.body, &mut out);
    out
}

#[test]
fn the_sweep_reads_every_name_mail_parser_reads() {
    let mut messages: Vec<Vec<u8>> = ["names", "kinds", "clean", "structure"]
        .iter()
        .flat_map(|d| review(d).into_iter().map(|(_, raw)| raw))
        .collect();
    messages.push(message(&[(
        "Content-Type: application/octet-stream; name=\"=?UTF-8?B?ZmFjdHVyYS5leGU=?=\"\r\n\
         Content-Disposition: attachment; filename*0=\"fact\"; filename*1=\"ura.e\"; filename*2=\"xe\"",
        b"MZ",
    )]));
    let mut checked = 0;
    for raw in messages {
        for (source, node) in parts_of(&raw) {
            let header = &source[node.offset_header as usize..node.offset_body as usize];
            let swept = header::names(header, &mut fresh()).unwrap();
            for name in part_names(&node) {
                let found = swept.iter().any(|s| s == name || s.trim() == name.trim());
                assert!(found, "{name:?} not in {swept:?}");
                checked += 1;
            }
        }
    }
    assert!(checked > 100, "{checked}");
}

// --- Kinds, searches, structure and chance bytes (fourth seeded-bug run) --

#[test]
fn what_a_type_or_name_claims_and_cannot_be_read_cannot_be_checked() {
    for kind in [
        "application/zip",
        "application/x-zip",
        "application/x-zip-compressed",
    ] {
        let headers = format!("Content-Type: {kind}");
        let raw = message(&[(&headers, b"junk")]);
        assert_eq!(
            kind_name(scan(&raw, &Policy::builtin())),
            unchecked("unnamed attachment"),
            "{kind}"
        );
    }
    for kind in [
        "application/vnd.rar",
        "application/x-rar",
        "application/x-rar-compressed",
        "application/x-7z-compressed",
    ] {
        let headers = format!("Content-Type: {kind}");
        let raw = message(&[(&headers, b"junk")]);
        assert_eq!(
            kind_name(scan(&raw, &strict())),
            unchecked("unnamed attachment"),
            "{kind}"
        );
        assert_eq!(scan(&raw, &Policy::builtin()), None, "{kind}");
    }
    // Only application/ types claim.
    for kind in ["text/zip", "image/zip", "image/x-7z-compressed"] {
        let headers = format!("Content-Type: {kind}");
        let raw = message(&[(&headers, b"junk")]);
        assert_eq!(scan(&raw, &strict()), None, "{kind}");
    }
    assert_eq!(scan_one("a.7z", b"junk", &strict()), unchecked("a.7z"));
}

#[test]
fn an_entry_is_opened_when_its_first_bytes_say_rar_or_7z() {
    for (name, data) in [
        ("data.bin", rar5(true, false)),
        ("data.bin", fixture("aes-plain.7z")),
    ] {
        let outer = zip(&[file(name, &data)]);
        assert_eq!(
            scan_one("a.zip", &outer, &strict()),
            locked("a.zip (contains data.bin)")
        );
    }
}

#[test]
fn the_rar_and_7z_signature_searches_are_charged() {
    let data = [vec![b'M'; 5000], rar5(false, false)].concat();
    let raw = message(&[(&named("a.bin"), &data)]);
    let (_, strict_work) = scan_counted(&raw, &[strict()]);
    let (_, plain_work) = scan_counted(&raw, &[Policy::builtin()]);
    assert!(
        strict_work.searched >= plain_work.searched + 2 * 5000,
        "{strict_work:?} {plain_work:?}"
    );
}

#[test]
fn a_field_twice_across_a_bare_cr_cannot_be_checked() {
    let raw = b"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b0\r\n\r\n\
        --b0\r\nContent-Type: text/plain\r\n\r\nhi\r\n\
        --b0\r\nContent-Type: application/pdf\rContent-Type: application/octet-stream\r\n\
        Content-Disposition: attachment; filename=\"a.pdf\"\r\n\r\nx\r\n--b0--\r\n";
    assert_eq!(
        scan(raw, &Policy::builtin()).map(|r| r.kind),
        Some(RefusalKind::Unchecked)
    );
}

#[test]
fn an_unterminated_inner_multipart_cut_by_the_outer_one_cannot_be_checked() {
    let raw = eml(
        "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b0\n\n\
         --b0\nContent-Type: multipart/mixed; boundary=b1\n\n\
         --b1\nContent-Type: text/plain\n\nhello\n\
         --b0\nContent-Type: text/plain\n\nafter\n--b0--\n",
    );
    assert_eq!(
        kind_name(scan(&raw, &Policy::builtin())),
        unchecked("the message")
    );
}

/// A local header no central header lists, whose data runs past the end.
fn lone_local(name: &str) -> Vec<u8> {
    let mut out = b"PK\x03\x04\x14\x00\x00\x00\x00\x00".to_vec();
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&0x00FF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&0x00FF_FFFFu32.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(b"short");
    out
}

#[test]
fn chance_bytes_that_look_like_a_header_are_not_unchecked() {
    let p = Policy::builtin();
    // In an image: chance.
    let image = [
        b"\xff\xd8\xff\xe0".to_vec(),
        lone_local("x7"),
        vec![0x11; 64],
    ]
    .concat();
    assert_eq!(scan_one("photo.jpg", &image, &p), None);
    // Named as an archive, still chance: no reader follows a local header
    // after other bytes without a directory that lists it, so its name is
    // checked and nothing more.
    let named_zip = [b"\xff\xd8".to_vec(), lone_local("inner.zip")].concat();
    assert_eq!(scan_one("photo.jpg", &named_zip, &p), None);
    let named_exe = [b"\xff\xd8".to_vec(), lone_local("inner.exe")].concat();
    assert_eq!(
        scan_one("photo.jpg", &named_exe, &p),
        blocked("photo.jpg (contains inner.exe)")
    );
    // At the start of the bytes a streaming reader follows it. Its data
    // runs past the end: cut short, not missing, but what is there must
    // still read as the archive its name claims (rule 4).
    assert_eq!(
        scan_one("a.zip", &lone_local("inner.zip"), &p),
        unchecked("a.zip (contains inner.zip)")
    );
    assert_eq!(scan_one("a.zip", &lone_local("inner.txt"), &p), None);
    assert_eq!(
        scan_one("a.zip", &lone_local("inner.exe"), &p),
        blocked("a.zip (contains inner.exe)")
    );
    // Listed by a central header whose size does not fit either.
    let mut archive = zip(&[file("notes.bin", b"data")]);
    let central = archive.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    archive[central + 20..central + 24].copy_from_slice(&0x00FF_FFFFu32.to_le_bytes());
    archive[18..22].copy_from_slice(&0x00FF_FFFFu32.to_le_bytes());
    assert_eq!(
        scan_one("a.zip", &archive, &p),
        unchecked("a.zip (contains notes.bin)")
    );
}

/// A message whose one attachment has `headers` and the body `encoded`,
/// written as is under `cte`.
fn encoded_part(headers: &str, cte: &str, encoded: &str) -> Vec<u8> {
    format!(
        "From: a@example.org\r\nTo: b@example.org\r\nSubject: s\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=b0\r\n\r\n--b0\r\nContent-Type: text/plain\r\n\r\n\
         hello\r\n--b0\r\n{headers}\r\nContent-Transfer-Encoding: {cte}\r\n\r\n{encoded}\r\n--b0--\r\n"
    )
    .into_bytes()
}

/// Quoted-printable of `data`: letters and digits as they are, every other
/// byte as `=XX`, soft line breaks between escapes.
fn qp_encoded(data: &[u8]) -> String {
    let mut out = String::new();
    let mut line = 0;
    for &byte in data {
        let token = if byte.is_ascii_alphanumeric() {
            char::from(byte).to_string()
        } else {
            format!("={byte:02X}")
        };
        if line + token.len() > 72 {
            out.push_str("=\r\n");
            line = 0;
        }
        line += token.len();
        out.push_str(&token);
    }
    out
}

#[test]
fn base64_that_readers_decode_differently_cannot_be_checked() {
    // The review's: one stray `=` and mail-parser realigns where Python's
    // email, unzip, bsdtar and ditto find a ZIP with evil.exe.
    let files = review("transfer");
    assert_eq!(files.len(), 2);
    for (name, raw) in files {
        let refusal = scan(&raw, &Policy::builtin());
        assert_eq!(
            refusal.map(|r| r.kind),
            Some(RefusalKind::Unchecked),
            "{name}"
        );
    }
    let headers = named("a.bin");
    // Canonical: white space and line breaks anywhere, padding at the end.
    for encoded in [
        "aGVsbG8gd29ybGQh",
        "aGVs bG8g\r\nd29y\tbGQh",
        "aGk=",
        "aA==",
        "",
    ] {
        let raw = encoded_part(&headers, "base64", encoded);
        assert_eq!(scan(&raw, &strict()), None, "{encoded:?}");
    }
    for encoded in [
        "aGVsbG8=gd29ybGQh",
        "aGVsbG8gd29ybGQh!",
        "aGVsbG8gd29ybGQ",
        "aGk",
        "aGk==",
        "aGk=aGk=",
        "aGk=\r\naGk=",
        "a===",
        "aGVs\x0cbG8g",
        "aGVs-bG8g",
        // Outside the alphabet in a length that is a multiple of 4.
        "aGVsbG8gd29ybG!h",
        "aGVs-G8g",
        "aGVs_G8g",
    ] {
        let raw = encoded_part(&headers, "base64", encoded);
        assert_eq!(
            kind_name(scan(&raw, &Policy::builtin())),
            unchecked("a.bin"),
            "{encoded:?}"
        );
    }
    // What the parser's reading holds still refuses for itself.
    let archive = STANDARD.encode(zip(&[file("evil.exe", b"MZ")])) + "!";
    let raw = encoded_part(&headers, "base64", &archive);
    assert_eq!(
        kind_name(scan(&raw, &Policy::builtin())),
        blocked("a.bin (contains evil.exe)")
    );
    let raw = encoded_part(
        "Content-Type: application/octet-stream; name=\"run.exe\"",
        "base64",
        "TVo=TVo=",
    );
    assert_eq!(
        kind_name(scan(&raw, &Policy::builtin())),
        blocked("run.exe")
    );
    // A text body is not swept, so its base64 is not either.
    let raw = encoded_part("Content-Type: text/plain", "base64", "aGk=aGk=");
    assert_eq!(scan(&raw, &Policy::builtin()), None);
}

#[test]
fn quoted_printable_is_read_each_way_readers_read_it() {
    let archive = zip(&[file("evil.exe", b"MZ")]);
    let encoded = qp_encoded(&archive);
    assert!(encoded.contains("PK=03=04"));
    let headers = named("a.bin");
    // Plain quoted-printable: one reading.
    let raw = encoded_part(&headers, "quoted-printable", &encoded);
    assert_eq!(
        kind_name(scan(&raw, &Policy::builtin())),
        blocked("a.bin (contains evil.exe)")
    );
    // An `=` that starts no escape, inside every signature: a reader that
    // drops it finds the ZIP.
    let stray = encoded.replace("PK=", "P=K=");
    // `=` with trailing blanks before a line break: a reader that takes it
    // for a soft line break finds the ZIP.
    let blanks = encoded.replace("PK=", "P= \t\r\nK=");
    // A bare CR after the `=`.
    let bare_cr = encoded.replace("PK=", "P=\rK=");
    for (what, body) in [("stray", stray), ("blanks", blanks), ("bare CR", bare_cr)] {
        let raw = encoded_part(&headers, "quoted-printable", &body);
        assert_eq!(
            kind_name(scan(&raw, &Policy::builtin())),
            blocked("a.bin (contains evil.exe)"),
            "{what}"
        );
    }
    // Only one reading finds the file. A name the encoding changes in
    // length shifts what follows it, so its extension is lost in the
    // readings that change it.
    let archive = zip(&[file("a=b.exe", b"MZ")]);
    let only_kept_and_loose = qp_encoded(&archive)
        .replace("a=3Db", "a=b")
        .replace("PK=", "P= \r\nK=");
    let archive = zip(&[file("ab \r\n.exe", b"MZ")]);
    let only_dropped_and_strict = qp_encoded(&archive).replace("=20=0D=0A", "= \r\n");
    let archive = zip(&[file("ab= \r\n.exe", b"MZ")]);
    let only_kept_and_strict = qp_encoded(&archive).replace("=3D=20=0D=0A", "= \r\n");
    for (what, body) in [
        ("kept, loose", only_kept_and_loose),
        ("dropped, strict", only_dropped_and_strict),
        ("kept, strict", only_kept_and_strict),
    ] {
        let raw = encoded_part(&headers, "quoted-printable", &body);
        assert_eq!(
            scan(&raw, &Policy::builtin()).map(|r| r.kind),
            Some(RefusalKind::Type),
            "{what}"
        );
    }
    // Each reading on its own.
    let body = b"a=K=4Ab= \r\nc=\rd=";
    assert_eq!(
        transfer::quoted_printable(body, true, true),
        b"a=KJbcd=".to_vec()
    );
    assert_eq!(
        transfer::quoted_printable(body, true, false),
        b"a=KJb= \r\nc=\rd=".to_vec()
    );
    assert_eq!(
        transfer::quoted_printable(body, false, true),
        b"aKJbcd".to_vec()
    );
    assert_eq!(
        transfer::quoted_printable(body, false, false),
        b"aKJb \r\nc\rd".to_vec()
    );
    assert!(!transfer::ambiguous_qp(b"a=\r\nb=4A=4a\nc=\nd"));
    for body in [&b"a=K"[..], b"a= \r\n", b"a=\rb", b"a="] {
        assert!(transfer::ambiguous_qp(body), "{body:?}");
    }
    // Readings past the parser's are charged: with room for the parser's
    // decoding and the check, and less than one more pass, the first of
    // them stops.
    let raw = encoded_part(
        &headers,
        "quoted-printable",
        &encoded.replace("PK=", "P=K="),
    );
    let meta = crate::parse(&raw);
    let part = &meta.body.children[1];
    let body = crate::decode::body(&raw, part).len();
    let mut budget = Budget {
        searched: MAX_SEARCHED - 2 * body - body / 2,
        ..fresh()
    };
    assert!(matches!(
        transfer::readings(&raw, part, &mut budget),
        Err(Fail::Limit)
    ));
    assert_eq!(budget.searched, MAX_SEARCHED - body / 2);
}

#[test]
fn a_message_part_readers_decode_differently_cannot_be_checked() {
    let inner = "From: a@example.org\r\nSubject: in\r\n\r\nhello\r\n";
    let canonical = STANDARD.encode(inner);
    let raw = encoded_part("Content-Type: message/rfc822", "base64", &canonical);
    assert_eq!(scan(&raw, &Policy::builtin()), None);
    let stray = format!("{}={}", &canonical[..5], &canonical[5..]);
    let raw = encoded_part("Content-Type: message/rfc822", "base64", &stray);
    assert_eq!(
        scan(&raw, &Policy::builtin()).map(|r| r.kind),
        Some(RefusalKind::Unchecked)
    );
    let raw = encoded_part(
        "Content-Type: message/rfc822",
        "quoted-printable",
        "From: a@example.org\r\nSubject: in=K\r\n\r\nhello",
    );
    assert_eq!(
        scan(&raw, &Policy::builtin()).map(|r| r.kind),
        Some(RefusalKind::Unchecked)
    );
}

#[test]
fn the_names_the_review_found_untested_are_read() {
    let p = Policy::builtin();
    // A fold right before the extension's last letters: only the reading
    // with folds removed has `.exe`.
    let raw = eml(
        "MIME-Version: 1.0\nContent-Type: application/octet-stream\n\
         Content-Disposition: attachment; filename=\"evil.e\n xe\"\n\nx\n",
    );
    assert_eq!(scan(&raw, &p).map(|r| r.kind), Some(RefusalKind::Type));
    // An unquoted value cut at a comma.
    let raw = eml(
        "MIME-Version: 1.0\nContent-Type: application/octet-stream\n\
         Content-Disposition: attachment; filename=run.js,safe.txt\n\nx\n",
    );
    assert_eq!(kind_name(scan(&raw, &p)), blocked("run.js"));
    // The Info-ZIP Unicode path, in the central and the local header,
    // where the plain name says safe.txt.
    let (_, raw) = review("names")
        .into_iter()
        .find(|(name, _)| name == "upath.eml")
        .unwrap();
    assert_eq!(
        kind_name(scan(&raw, &p)),
        blocked("a.zip (contains evil.exe)")
    );
}

#[test]
fn a_header_block_without_its_blank_line_cannot_be_checked() {
    let part = |rest: &str| {
        eml(&format!(
            "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b0\n\n--b0\n\
             Content-Type: application/octet-stream; name=a.bin\n{rest}"
        ))
    };
    // A line that is no field: a reader that ends the header there reads
    // it as the body (mail-parser reads it as header and gives no body).
    for rest in [
        "UEsDBBQ\nmore\n--b0--\n",
        "UEsDBBQ\n",
        "X-A: b\rUEsDBBQ\n--b0--\n",
        ": no name\n--b0--\n",
    ] {
        assert_eq!(
            kind_name(scan(&part(rest), &Policy::builtin())),
            unchecked("a.bin"),
            "{rest:?}"
        );
    }
    // Only fields and folds: no reader finds a body, so nothing differs.
    for rest in [
        "X-A: b\n c\n--b0--\n",
        "X-A: b\n--b0--\n",
        "\nhello\n--b0--\n",
    ] {
        assert_eq!(scan(&part(rest), &Policy::builtin()), None, "{rest:?}");
    }
}

#[test]
fn a_name_is_also_read_without_its_ntfs_stream() {
    let p = Policy::builtin();
    for name in [
        "evil.exe::$DATA",
        "evil.exe:$DATA",
        "dir/evil.exe::$data",
        "evil.exe::$DATA\0.txt",
    ] {
        assert!(
            matches!(scan_one(name, b"x", &p), Some((RefusalKind::Type, _))),
            "{name}"
        );
    }
    // A colon is otherwise part of the name: a forwarded message named by
    // its subject, a stream other than the data.
    for name in [
        "Amazon.com: Your order has shipped.eml",
        "notes.txt:x",
        "evil.exe:x",
        "a:b.exe.txt",
        "notes.txt::$DATA",
    ] {
        assert_eq!(scan_one(name, b"x", &p), None, "{name}");
    }
    let raw = eml(
        "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b0\n\n--b0\n\
         Content-Type: message/rfc822; name=\"Amazon.com: Your order has shipped.eml\"\n\
         Content-Disposition: attachment; filename=\"Amazon.com: Your order has shipped.eml\"\n\n\
         From: x@amazon.com\nSubject: Amazon.com: Your order has shipped\n\nhi\n--b0--\n",
    );
    assert_eq!(scan(&raw, &p), None);
}

#[test]
fn the_names_kept_are_charged_and_capped() {
    // ZIP headers every 30 bytes naming the same 600 kB: each name is read
    // and kept anew, so the names budget runs out and the scan stops.
    let name_len = 60_000usize;
    let mut data = Vec::new();
    while data.len() < 600_000 {
        let mut header = vec![0u8; 30];
        header[..4].copy_from_slice(b"PK\x03\x04");
        header[26..28].copy_from_slice(&(name_len as u16).to_le_bytes());
        data.extend_from_slice(&header);
    }
    data.resize(data.len() + name_len, b'A');
    let (refusal, work) = scan_counted(&message(&[(&named("a.bin"), &data)]), &[strict()]);
    assert_eq!(kind_name(refusal), unchecked("a.bin"));
    assert!(work.names <= MAX_NAME_BYTES, "{work:?}");
    // It stopped there: far fewer headers than the sweep found.
    assert!(work.entries < 1_000, "{work:?}");
}

#[test]
fn encoded_words_are_read_in_linear_work_and_charged() {
    // No `?=` after them: nothing past the last one is looked at again.
    let value = "=?a?q?x".repeat(30_000);
    let raw = message(&[(
        &format!("Content-Type: application/octet-stream; name=\"{value}\""),
        b"hi",
    )]);
    cost::take_work();
    let (refusal, work) = scan_counted(&raw, &[Policy::builtin()]);
    assert_eq!(refusal, None);
    assert!(cost::take_work() < 64 * raw.len() as u64);
    assert!(work.searched < 64 * raw.len(), "{work:?}");
    // Words that fail after a far `?=`: each is charged up to it, so the
    // search budget stops the scan instead of a quadratic search.
    let value = "=?a?b?!!!".repeat(30_000) + "?=";
    let raw = message(&[(
        &format!("Content-Type: application/octet-stream; name=\"{value}\""),
        b"hi",
    )]);
    let (refusal, work) = scan_counted(&raw, &[Policy::builtin()]);
    assert_eq!(refusal.map(|r| r.kind), Some(RefusalKind::Unchecked));
    assert!(work.searched <= MAX_SEARCHED, "{work:?}");
}

#[test]
fn the_names_a_parameter_list_makes_are_charged_as_they_are_made() {
    // Short values, more than the names they may make: the limit stops
    // making them, not only keeping them.
    let value = "filename=a;".repeat(MAX_NAMES / 2 + 1);
    let mut budget = fresh();
    assert_eq!(header::parameters(&value, &mut budget), Err(Fail::Limit));
    assert_eq!(budget.name_count, MAX_NAMES);
}

#[test]
fn many_names_are_kept_once_each() {
    let value: String = (0..20_000).map(|i| format!("name=n{i}.txt;")).collect();
    let header = format!("Content-Type: application/octet-stream; {value}\r\n");
    cost::take_work();
    let names = header::names(header.as_bytes(), &mut fresh()).unwrap();
    assert_eq!(names.len(), 20_000);
    assert!(cost::take_work() < 64 * header.len() as u64);
}

/// Headers that take every path of the sweep.
const SWEPT_HEADERS: &[&str] = &[
    "Content-Type: application/octet-stream; name=\"a.exe\"\r\n\r\n",
    "Content-Type: a/b; name*0*=utf-8''ev%69l; name*1*=%2Eexe%; name*2=x\r\n",
    "Content-Type: a/b; name*=iso-8859-1''%E9vil.exe%\r\n",
    "Content-Disposition: attachment; filename=\"=?utf-8?q?a?= =?utf-8?b?LmV4ZQ==?=\"\r\n",
    "Content-Disposition: attachment; filename=run.js,safe.txt\r\n",
    "Content-Name: evil.\r\n exe\rX-Sun-Data-Name: b.exe\r\nContent-Location: http://h/a/c.exe\r\n",
    "Content-Description: name=a.exe\r\nX-A: =?a?q?x=?a?b?!!?=\r\n",
    "Content-Type: a/b; name=\"x?=y=?u?q?z\"\r\nUEsDBBQ\r\n",
];

#[test]
fn every_pass_of_the_name_sweep_is_counted_and_charged_alike() {
    // Each pass charges what it reads and counts the same: the work the
    // sweep does is exactly what it charged (searched, and names kept).
    for header in SWEPT_HEADERS {
        cost::take_work();
        let mut budget = fresh();
        header::names(header.as_bytes(), &mut budget).unwrap();
        let work = cost::take_work() as usize;
        assert_eq!(work, budget.searched + budget.names, "{header:?}");
        assert!(budget.searched >= 2 * header.len(), "{header:?}");
        // The checks of the structure too.
        for check in [doubled_field, header_without_end] {
            let mut budget = fresh();
            check(header.as_bytes(), &mut budget).unwrap();
            assert_eq!(cost::take_work() as usize, budget.searched, "{header:?}");
        }
    }
    // A header that ends with its blank line is not searched for its end.
    let mut budget = fresh();
    assert!(!header_without_end(SWEPT_HEADERS[0].as_bytes(), &mut budget).unwrap());
    assert_eq!(budget.searched, 0);
}

#[test]
fn every_pass_of_the_zip_sweep_is_counted_and_charged_alike() {
    let mut extra = 0x7075u16.to_le_bytes().to_vec();
    extra.extend_from_slice(&12u16.to_le_bytes());
    extra.extend_from_slice(b"\x01\0\0\0\0run.lnk");
    let archives = [
        zip(&[file("a.txt", b"x"), file("b.exe", b"MZ")]),
        zip(&[Z {
            extra,
            ..file("run.txt", b"x")
        }]),
        zip64(&[file("a", b"b")]),
        fixture("local-upath.zip"),
        fixture("fake-eocd-comment.zip"),
        fixture("no-cd.zip"),
    ];
    for archive in archives {
        cost::take_work();
        let mut budget = fresh();
        let _ = read_zip(&archive, &mut budget);
        let work = cost::take_work() as usize;
        assert_eq!(work, budget.searched + budget.names);
        assert!(budget.searched > archive.len());
    }
    // Each header's name is searched as it is read: nine more bytes in
    // both headers' names cost the sweep 18 bytes and the names 18 more.
    let short = zip(&[file("a.txt", b"x")]);
    let long = zip(&[file("aaaaaaaaaa.txt", b"x")]);
    let (mut s, mut l) = (fresh(), fresh());
    read_zip(&short, &mut s).unwrap();
    read_zip(&long, &mut l).unwrap();
    assert_eq!(long.len() - short.len(), 18);
    assert_eq!(l.searched - s.searched, 36, "{s:?} {l:?}");
}

#[test]
fn words_after_the_last_close_are_not_looked_at_again() {
    let value = format!("?={}", "=?a?q?x".repeat(30_000));
    let raw = message(&[(
        &format!("Content-Type: application/octet-stream; name=\"{value}\""),
        b"hi",
    )]);
    cost::take_work();
    let (refusal, work) = scan_counted(&raw, &[Policy::builtin()]);
    assert_eq!(refusal, None);
    assert!(cost::take_work() < 64 * raw.len() as u64);
    assert!(work.searched < 64 * raw.len(), "{work:?}");
}

/// A ZIP read on its own, as the only buffer of its message.
fn read_zip<'a>(data: &'a [u8], budget: &mut Budget) -> Result<zip::Archive<'a>, Fail> {
    let mut ledger = zip::Ledger::default();
    let origin = ledger.buffer();
    zip::Archive::read(data, budget, &mut ledger, origin)
}

// --- Ordinary mail is clean (the seventh review) -----------------------------

/// Ordinary files of many makers (Office, LibreOffice, bsdtar, Info-ZIP,
/// Python, macOS ditto and Archive Utility, 7-Zip formats), each sent as
/// an attachment named as it is: clean under both policies.
#[test]
fn an_ordinary_corpus_scans_clean() {
    let dir = format!(
        "{}/src/attachments/fixtures/corpus",
        env!("CARGO_MANIFEST_DIR")
    );
    let mut files: Vec<_> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    files.sort();
    assert!(files.len() >= 30);
    for path in files {
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        let data = std::fs::read(&path).unwrap();
        for policy in [Policy::builtin(), strict()] {
            assert_eq!(scan_one(&name, &data, &policy), None, "{name}");
        }
    }
}

/// A chance `PK\x01\x02` in other bytes is listed by no directory: its
/// name is checked, and nothing else is claimed.
#[test]
fn a_chance_central_header_only_adds_a_name() {
    let mut state = 0x2545_f491_4f6c_dd1du64;
    let mut random: Vec<u8> = (0..200_000)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 24) as u8
        })
        .collect();
    let mut central = b"PK\x01\x02".to_vec();
    central.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    central.extend_from_slice(&[0; 4]);
    central.extend_from_slice(&[0xff; 8]);
    central.extend_from_slice(&5u16.to_le_bytes());
    central.extend_from_slice(&[0; 12]);
    central.extend_from_slice(&0x00ff_0000u32.to_le_bytes());
    central.extend_from_slice(b"x.zip");
    random[100_000..100_000 + central.len()].copy_from_slice(&central);
    for policy in [Policy::builtin(), strict()] {
        assert_eq!(scan_one("video.mp4", &random, &policy), None);
    }
    // Inside the directory an end record gives, the same header lists an
    // entry whose data is missing, and its name claims an archive.
    let mut listed = central.clone();
    let size = listed.len() as u32;
    listed.extend_from_slice(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
    listed.extend_from_slice(&size.to_le_bytes());
    listed.extend_from_slice(&0u32.to_le_bytes());
    listed.extend_from_slice(&0u16.to_le_bytes());
    assert_eq!(
        scan_one("a.zip", &listed, &Policy::builtin()),
        unchecked("a.zip (contains x.zip)")
    );
}

/// AppleDouble files (`._name`, `__MACOSX/`, or bytes `00 05 16 07`) are
/// metadata: their names are checked, they never claim an archive.
#[test]
fn apple_double_files_claim_no_archive() {
    for name in ["files2-ditto-zip-in-zip.zip", "files2-ditto-7z-in-zip.zip"] {
        let data = fixture(&format!("../fixtures/corpus/{name}"));
        for policy in [Policy::builtin(), strict()] {
            assert_eq!(scan_one("Downloads.zip", &data, &policy), None, "{name}");
        }
    }
    let fork = [&b"\x00\x05\x16\x07\x00\x02\x00\x00"[..], &[0; 40][..]].concat();
    let archive = zip(&[
        file("__MACOSX/a/._inner.zip", &fork),
        file("a/._other.zip", &fork),
        file("a/fork.zip", &fork),
    ]);
    assert_eq!(scan_one("a.zip", &archive, &Policy::builtin()), None);
    let archive = zip(&[file("__MACOSX/._run.exe", &fork)]);
    assert_eq!(
        scan_one("a.zip", &archive, &Policy::builtin()),
        blocked("a.zip (contains __MACOSX/._run.exe)")
    );
    // An ordinary entry named as an archive that is not one still is.
    let archive = zip(&[file("a/inner.zip", b"not a zip")]);
    assert_eq!(
        scan_one("a.zip", &archive, &Policy::builtin()),
        unchecked("a.zip (contains a/inner.zip)")
    );
}

#[test]
fn a_quoted_name_keeps_its_commas() {
    for name in [
        "Salesforce.com, inc. - Order Form.pdf",
        "Example.com, LLC - Invoice 123.pdf",
    ] {
        let raw = message(&[(
            &format!("Content-Type: application/pdf; name=\"{name}\""),
            b"%PDF",
        )]);
        assert_eq!(scan(&raw, &Policy::builtin()), None, "{name}");
    }
    // Unquoted, a reader may stop at the comma.
    let raw = message(&[(
        "Content-Type: application/octet-stream; name=run.js,notes.txt",
        b"x",
    )]);
    assert_eq!(kind_name(scan(&raw, &Policy::builtin())), blocked("run.js"));
}

#[test]
fn a_bundle_of_many_zips_and_a_stored_zip_of_many_entries_are_clean() {
    let data = fixture("../fixtures/corpus/files2-infozip-70zips.zip");
    for policy in [Policy::builtin(), strict()] {
        assert_eq!(scan_one("bundle.zip", &data, &policy), None);
    }
    // 6000 entries in a ZIP stored in another: swept with the outer one
    // and read again when opened, its headers count once.
    let names: Vec<String> = (0..6000).map(|i| format!("{i:05}.txt")).collect();
    let entries: Vec<Z<'_>> = names.iter().map(|s| file(s, b"")).collect();
    let inner = zip(&entries);
    let outer = zip(&[file("inner.zip", &inner)]);
    let (refusal, work) = scan_counted(&message(&[(&named("a.zip"), &outer)]), &[strict()]);
    assert_eq!(refusal, None);
    assert!(work.entries < 2 * 6000 + 10, "{work:?}");
}

#[test]
fn a_content_location_names_a_file_only_by_its_path() {
    let names = |h: &str| header::names(h.as_bytes(), &mut fresh()).unwrap();
    assert!(names("Content-Location: https://www.example.com\r\n").is_empty());
    assert!(names("Content-Location: https://www.example.com/\r\n").is_empty());
    assert_eq!(
        names("Content-Location: https://x/y/run.exe?a=b#c\r\n"),
        ["run.exe"]
    );
    assert_eq!(names("Content-Location: run.exe\r\n"), ["run.exe"]);
    let raw = eml("MIME-Version: 1.0\nContent-Type: text/html\n\
         Content-Location: https://www.example.com\n\n<p>hi</p>\n");
    assert_eq!(scan(&raw, &Policy::builtin()), None);
}

#[test]
fn a_message_in_pieces_cannot_be_checked() {
    let raw = eml(
        "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b0\n\n--b0\n\
         Content-Type: message/partial; id=\"x@y\"; number=1; total=2\n\n\
         Content-Type: application/zip\n\nPK\n--b0--\n",
    );
    assert_eq!(
        scan(&raw, &Policy::builtin()).map(|r| r.kind),
        Some(RefusalKind::Unchecked)
    );
}

#[test]
fn a_name_behind_a_nul_claims_an_archive() {
    // The name cut at its NUL says ZIP: what is not one is not checked.
    assert_eq!(
        scan_one("photo.jpg\0.zip", b"junk", &Policy::builtin()).map(|r| r.0),
        Some(RefusalKind::Unchecked)
    );
    assert_eq!(
        scan_one("inner.zip\0.txt", b"junk", &Policy::builtin()).map(|r| r.0),
        Some(RefusalKind::Unchecked)
    );
}

#[test]
fn a_central_header_takes_its_own_directorys_shift_first() {
    // A ZIP stored in a ZIP: each central header goes with the local
    // header its own directory's end record leads to, though shift 0 (or
    // a decoy end record's) would take the inner one to the outer local
    // header.
    let archive = zip(&[file("inner.zip", &zip(&[file("run.exe", b"MZ")]))]);
    let inner_local = 30 + "inner.zip".len();
    let mut decoy = archive.clone();
    let at = decoy.len();
    decoy.extend_from_slice(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
    decoy.extend_from_slice(&0u32.to_le_bytes());
    decoy.extend_from_slice(&((at - inner_local) as u32).to_le_bytes());
    decoy.extend_from_slice(&0u16.to_le_bytes());
    for bytes in [&archive, &decoy] {
        let read = read_zip(bytes, &mut fresh()).unwrap();
        let mut names: Vec<Vec<String>> = read.entries.iter().map(|e| e.names.clone()).collect();
        names.sort();
        assert_eq!(names, [["inner.zip", "inner.zip"], ["run.exe", "run.exe"]],);
    }
}

#[test]
fn limits_in_a_message_part_and_in_the_name_sweep_stop_the_scan() {
    // A limit while the readings of an attached message are compared.
    let inner = "From: a@example.org\r\nSubject: in=K\r\n\r\nhello";
    let raw = encoded_part("Content-Type: message/rfc822", "quoted-printable", inner);
    let meta = crate::parse(&raw);
    let part = &meta.body.children[1];
    let mut budget = Budget {
        searched: MAX_SEARCHED - 4,
        ..fresh()
    };
    let parsed = crate::decode::decoded_message(&raw, part);
    assert!(matches!(
        transfer::consistent(&raw, part, parsed.as_deref(), &mut budget),
        Err(Fail::Limit)
    ));
    // A limit in the middle of the header sweep.
    let mut budget = Budget {
        searched: MAX_SEARCHED - 10,
        ..fresh()
    };
    assert!(matches!(
        header::names(b"Content-Type: a/b; name=\"x.exe\"\r\n", &mut budget),
        Err(Fail::Limit)
    ));
}

/// A local header with its data, as one could be found by chance.
fn local_with(name: &str, flags: u16, method: u16, data: &[u8]) -> Vec<u8> {
    let mut out = b"PK\x03\x04\x14\x00".to_vec();
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(data);
    out
}

#[test]
fn what_no_reader_follows_claims_nothing() {
    let photo = |inner: Vec<u8>| [b"\xff\xd8\xff\xe0".to_vec(), inner, vec![0x11; 32]].concat();
    for policy in [Policy::builtin(), strict()] {
        // Its bytes start like a ZIP and are none.
        let fake = photo(local_with("x", 0, 0, b"PK\x03\x04\x01\x02junk"));
        assert_eq!(scan_one("photo.jpg", &fake, &policy), None);
        // Named as an archive, packed with a method the scan does not
        // inflate.
        let packed = photo(local_with("inner.zip", 0, 12, b"BZh9junk"));
        assert_eq!(scan_one("photo.jpg", &packed, &policy), None);
    }
    // An encrypted local header claims no archive, but its password
    // counts wherever it is (rule 2: what no reader follows adds, never
    // takes away).
    let encrypted = photo(local_with("x", 1, 0, b"data"));
    assert_eq!(scan_one("photo.jpg", &encrypted, &Policy::builtin()), None);
    assert_eq!(
        scan_one("photo.jpg", &encrypted, &strict()),
        locked("photo.jpg")
    );
    // A record in front that would lead a reader that does not start at
    // the beginning to a header named as an archive, whose data is not
    // there.
    let mut front = vec![0u8; 30];
    front[..4].copy_from_slice(b"\x00\x00\x00\x00");
    front[18..22].copy_from_slice(&2u32.to_le_bytes());
    let stray = [front, vec![0, 0], lone_local("inner.zip")].concat();
    assert_eq!(scan_one("a.bin", &stray, &Policy::builtin()), None);
    // A central header after the directory an end record gives.
    let mut archive = zip(&[file("a.txt", b"x")]);
    let mut central = b"PK\x01\x02".to_vec();
    central.extend_from_slice(&[20, 0, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    central.extend_from_slice(&[0; 4]);
    central.extend_from_slice(&[0xff; 8]);
    central.extend_from_slice(&9u16.to_le_bytes());
    central.extend_from_slice(&[0; 12]);
    central.extend_from_slice(&0x00ff_0000u32.to_le_bytes());
    central.extend_from_slice(b"inner.zip");
    archive.extend_from_slice(&central);
    assert_eq!(scan_one("a.zip", &archive, &Policy::builtin()), None);
}

#[test]
fn what_no_reader_follows_still_counts_its_passwords() {
    // A ZIP whose directory lists `a.txt`, and after it a local header no
    // walk of this scan's reaches, holding a ZIP (deflated: its own headers
    // are not in the outer bytes) with an encrypted entry. Real readers
    // reach such entries (review of #42: ditto, libarchive reading a
    // stream), so its password counts; its names too.
    let deflated = |data: &[u8]| {
        let mut deflater =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        deflater.write_all(data).unwrap();
        deflater.finish().unwrap()
    };
    let holding = |name: &str| {
        let inner = zip(&[Z {
            flags: 1,
            ..file(name, b"secret")
        }]);
        [
            zip(&[file("a.txt", b"x")]),
            local_with("inner.zip", 0, 8, &deflated(&inner)),
        ]
        .concat()
    };
    assert_eq!(
        scan_one("a.zip", &holding("b.txt"), &strict()),
        locked("a.zip (contains inner.zip)")
    );
    assert_eq!(
        scan_one("a.zip", &holding("run.exe"), &strict()),
        Some((
            RefusalKind::Type,
            "a.zip (contains inner.zip (contains run.exe))".to_owned()
        ))
    );
    // So with a RAR whose file is encrypted, deflated in such an entry.
    let rar = [
        zip(&[file("a.txt", b"x")]),
        local_with("inner.rar", 0, 8, &deflated(&rar5(false, true))),
    ]
    .concat();
    assert_eq!(
        scan_one("a.zip", &rar, &strict()),
        locked("a.zip (contains inner.rar)")
    );
}

#[test]
fn the_entries_real_extractors_reach_count() {
    // Review of #42, each built around a real `zip -P` archive: an
    // encrypted entry or a ZIP holding one, after 64 bytes of junk (A:
    // libarchive reading a stream skips them), after an entry whose deflate
    // stream holds a fake end record signature (B: ditto -x -k reads the
    // stream to its end), with or without a directory, and a directory a
    // ZIP64 end record with extensible data gives, behind a prefix (C).
    for name in [
        "A1-nested-deflated",
        "A2-nested-stored",
        "A3-direct",
        "B1-nested-deflated",
        "B1-nested-deflated-nocd",
        "B2-nested-stored",
        "B2-nested-stored-nocd",
        "B3-direct",
        "B3-direct-nocd",
        "C1-zip64ext-prefix",
        "C2-zip64ext",
        "C3-abs-zip64ext-prefix",
    ] {
        let archive = fixture(&format!("review/rvs5/rvs5-{name}.zip"));
        let refusal = scan_one("a.zip", &archive, &strict());
        assert_eq!(
            refusal.map(|(kind, _)| kind),
            Some(RefusalKind::Encrypted),
            "{name}"
        );
    }
}

#[test]
fn a_zip64_end_record_is_found_from_its_locator_as_readers_find_it() {
    // A ZIP64 end record with extensible data does not sit right before
    // its locator: behind a prefix, with the locator's offset counted in
    // the archive (C1: the record ends at the locator) or in the file
    // (C3: Info-ZIP unzip reads it there), and without a prefix (C2).
    // Each lists both central headers of its directory (review of #42).
    for name in [
        "C1-zip64ext-prefix",
        "C2-zip64ext",
        "C3-abs-zip64ext-prefix",
    ] {
        let archive = fixture(&format!("review/rvs5/rvs5-{name}.zip"));
        let centrals: Vec<usize> = archive
            .windows(4)
            .enumerate()
            .filter(|(_, w)| *w == b"PK\x01\x02")
            .map(|(i, _)| i)
            .collect();
        assert_eq!(centrals.len(), 2, "{name}");
        for at in centrals {
            assert!(zip::listed_by_ends(&archive, at, 0), "{name} at {at}");
        }
    }
    // Bytes between the record and its locator: only the offset the
    // locator gives finds it, as Info-ZIP unzip does.
    let mut archive = fixture("review/rvs5/rvs5-C2-zip64ext.zip");
    let locator = archive
        .windows(4)
        .rposition(|w| w == b"PK\x06\x07")
        .unwrap();
    archive.splice(locator..locator, [0u8; 16]);
    let first = archive.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    assert!(zip::listed_by_ends(&archive, first, 0));
}

/// A small random number generator for the class test, seeded.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        // xorshift64*
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) % n
    }
}

#[test]
fn a_password_anywhere_a_reader_may_reach_refuses() {
    // The class of review of #42: structure no reader this scan models
    // follows may add a password, never take one away. An encrypted ZIP,
    // RAR or 7z, as it is or wrapped in a local header (stored or
    // deflated, named as an archive or not), is put where no walk of this
    // scan's goes: after junk, after a data descriptor, behind a fake end
    // record inside a deflate stream, in the comment, with or without a
    // directory. Under blockEncrypted every one is refused as encrypted.
    let seed = std::env::var("PASSWORD_ANYWHERE_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos() as u64
                | 1
        });
    let mut rng = Rng(seed);
    let deflated = |data: &[u8]| {
        let mut deflater =
            flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
        deflater.write_all(data).unwrap();
        deflater.finish().unwrap()
    };
    // An encrypted entry alone: a real archive's local header and data,
    // without its directory.
    let real = fixture("info-zip-password.zip");
    let entry = real[..real.windows(4).position(|w| w == b"PK\x01\x02").unwrap()].to_vec();
    let inners: [(&str, Vec<u8>); 5] = [
        ("zip", entry),
        ("zip", real.clone()),
        (
            "zip",
            zip(&[Z {
                flags: 1,
                ..file("b.txt", b"secret")
            }]),
        ),
        ("rar", rar5(false, true)),
        ("7z", fixture("aes-plain.7z")),
    ];
    for step in 0..300 {
        let (kind, inner) = &inners[rng.below(inners.len() as u64) as usize];
        // The payload: the archive itself, or an entry holding it.
        let wrap = rng.below(3);
        let name = if rng.below(2) == 0 {
            format!("inner.{kind}")
        } else {
            "data.bin".to_owned()
        };
        let payload = match wrap {
            0 => inner.clone(),
            1 => local_with(&name, 0, 0, inner),
            _ => local_with(&name, 0, 8, &deflated(inner)),
        };
        // Where it goes.
        let place = rng.below(4);
        let junk = vec![0x11u8; 1 + rng.below(64) as usize];
        let listed = local_with("a.txt", 0, 0, b"hello");
        let before = match place {
            // After junk.
            0 => [listed.clone(), junk].concat(),
            // After an entry streamed with a data descriptor.
            1 => {
                let mut entry = local_with("a.txt", 8, 0, b"hello");
                entry[14..26].fill(0);
                entry.extend_from_slice(b"PK\x07\x08");
                entry.extend_from_slice(&[0; 12]);
                entry
            }
            // Behind a fake end record inside a deflate stream.
            2 => {
                let fake = [&b"PK\x05\x06"[..], &[0u8; 40]].concat();
                let mut stream = vec![0x00];
                stream.extend_from_slice(&(fake.len() as u16).to_le_bytes());
                stream.extend_from_slice(&(!(fake.len() as u16)).to_le_bytes());
                stream.extend_from_slice(&fake);
                stream.extend_from_slice(&[0x03, 0x00]);
                let mut entry = local_with("a.txt", 8, 8, &stream);
                entry[14..26].fill(0);
                entry.extend_from_slice(b"PK\x07\x08");
                entry.extend_from_slice(&[0; 12]);
                entry
            }
            // In the comment, after the end record.
            _ => Vec::new(),
        };
        let archive = if place == 3 {
            let mut archive = zip(&[file("a.txt", b"hello")]);
            let len = archive.len();
            archive[len - 2..].copy_from_slice(&(payload.len() as u16).to_le_bytes());
            archive.extend_from_slice(&payload);
            archive
        } else {
            let body = [before, payload].concat();
            if rng.below(2) == 0 {
                body
            } else {
                // A directory that lists only `a.txt`.
                let mut central = b"PK\x01\x02\x14\x00\x14\x00\x00\x00\x00\x00".to_vec();
                central.extend_from_slice(&[0; 16]);
                central.extend_from_slice(&5u16.to_le_bytes());
                central.extend_from_slice(&[0; 16]);
                central.extend_from_slice(b"a.txt");
                let mut end = b"PK\x05\x06\0\0\0\0\x01\0\x01\0".to_vec();
                end.extend_from_slice(&(central.len() as u32).to_le_bytes());
                end.extend_from_slice(&(body.len() as u32).to_le_bytes());
                end.extend_from_slice(&0u16.to_le_bytes());
                [body, central, end].concat()
            }
        };
        let refusal = scan_one("a.zip", &archive, &strict());
        assert_eq!(
            refusal.as_ref().map(|(kind, _)| *kind),
            Some(RefusalKind::Encrypted),
            "seed {seed} (PASSWORD_ANYWHERE_SEED), step {step}: {kind} wrapped {wrap} \
             as {name}, placed {place}: {refusal:?}"
        );
    }
}

#[test]
fn what_a_reader_follows_claims() {
    // After a self-extractor's code, the directory lists the entry: its
    // password counts, though no stream from the start reaches it.
    let archive = zip(&[Z {
        flags: 1,
        ..file("a.txt", b"x")
    }]);
    let sfx = [vec![0x4d, 0x5a], vec![0x90; 100], archive].concat();
    assert_eq!(scan_one("setup.bin", &sfx, &strict()), locked("setup.bin"));
    // Bytes that start like a RAR are opened as one.
    let rar = [b"Rar!\x1a\x07\x00".to_vec(), vec![0xEE; 3]].concat();
    assert_eq!(scan_one("a.bin", &rar, &strict()), unchecked("a.bin"));
    // An AppleDouble name claims nothing, whatever the bytes.
    for name in ["a/._inner.zip", "__MACOSX/a/inner.zip"] {
        let archive = zip(&[file(name, b"not a zip")]);
        assert_eq!(
            scan_one("a.zip", &archive, &Policy::builtin()),
            None,
            "{name}"
        );
    }
    // A message part read in place though its field says base64 is not
    // what readers that decode it read.
    let raw = eml(
        "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b0\n\n--b0\n\
         Content-Type: message/rfc822\nContent-Transfer-Encoding: =?us-ascii?q?base64?=\n\n\
         From: a@example.org\nSubject: in\n\nhello\n--b0--\n",
    );
    assert_eq!(
        scan(&raw, &Policy::builtin()).map(|r| r.kind),
        Some(RefusalKind::Unchecked)
    );
}

#[test]
fn each_charge_is_made() {
    // Every limit lets its last unit through and refuses the next.
    let mut b = Budget {
        output: MAX_INFLATED_TOTAL - 5,
        input: MAX_INPUT_TOTAL - 5,
        entries: MAX_ENTRIES - 1,
        ..fresh()
    };
    assert_eq!(b.output(5), Ok(()));
    assert_eq!(b.output(1), Err(Fail::Limit));
    assert_eq!(b.input(5), Ok(()));
    assert_eq!(b.input(1), Err(Fail::Limit));
    assert_eq!(b.entries(1), Ok(()));
    assert_eq!(b.entries(1), Err(Fail::Limit));
    // The name sweep: each pass over the value, each decoding, each name.
    let long = "y".repeat(1000);
    let charged = |header: &str| {
        let mut budget = fresh();
        header::names(header.as_bytes(), &mut budget).unwrap();
        budget
    };
    // A value without names: two line splits, and each value (two
    // splits by two fold readings) searched for parameters.
    let header = format!("Content-Type: {long}\r\n");
    let b = charged(&header);
    assert!(b.searched >= 2 * header.len() + 4 * long.len(), "{b:?}");
    // A plain name: each found also decoded twice.
    let header = format!("Content-Type: name={long}\r\n");
    let b = charged(&header);
    assert!(
        b.searched >= 2 * header.len() + 4 * long.len() + 8 * long.len(),
        "{b:?}"
    );
    assert!(b.names >= 4 * long.len(), "{b:?}");
    // Sections: joined four times per reading (first and last value of a
    // section given twice, each strict and lenient), each join decoded
    // twice.
    let header = format!("Content-Type: name*0={long}; name*1=b\r\n");
    let b = charged(&header);
    assert!(
        b.searched >= 2 * header.len() + 4 * long.len() + 46 * long.len(),
        "{b:?}"
    );
    // An extended value: percent-decoded twice per reading.
    let header = format!("Content-Type: name*=utf-8''{long}\r\n");
    let b = charged(&header);
    assert!(
        b.searched >= 2 * header.len() + 4 * long.len() + 8 * long.len(),
        "{b:?}"
    );
    // The end of a header block without its blank line.
    let header = format!("X-A: {long}\r\n");
    let mut b = fresh();
    header_without_end(header.as_bytes(), &mut b).unwrap();
    assert_eq!(b.searched, 2 * header.len());
    // ZIP64: the place of its end record is probed, and charged.
    let archive = zip64(&[file("a", b"b")]);
    let mut broken = archive.clone();
    let locator = broken.windows(4).rposition(|w| w == b"PK\x06\x07").unwrap();
    broken[locator] = b'Q';
    let (mut a, mut c) = (fresh(), fresh());
    read_zip(&archive, &mut a).unwrap();
    read_zip(&broken, &mut c).unwrap();
    // Each entry counted also charges its fixed fields; the record is
    // probed right before the locator and at the offset it gives (4 bytes
    // each), the directory the record gives is also walked, one central
    // header (4 bytes probed), and looked at for it.
    assert_eq!(
        a.searched - a.entries * ENTRY_BYTES,
        c.searched - c.entries * ENTRY_BYTES + 4 + 4 + 4 + zip::DIRECTORY_LOOK,
        "{a:?} {c:?}"
    );
}

// --- The eighth review --------------------------------------------------------

/// A message whose one attachment has `headers` and the body `x`.
fn named_by(headers: &str) -> Vec<u8> {
    message(&[(headers, b"x")])
}

#[test]
fn every_name_some_reader_reads_is_checked() {
    for headers in [
        // The value ends at white space for some readers: a comment or
        // another parameter after it.
        "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=evil.exe (a.txt)",
        "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=evil.exe name=a.txt",
        "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=evil.exe a.txt",
        // A section given twice: the first and the last.
        "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename*0=\"evil.exe\"; filename*0=\"a.txt\"",
        "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"evil.exe\"(a.txt)",
        // A comment before the value: mail-parser drops it.
        "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=(c)evil.exe",
        // Charsets and encoded words mail-parser decodes its own way.
        "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename*=utf-7''evil+AC4-exe",
        "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"=?utf-7?Q?evil+AC4-exe?=\"",
        "Content-Type: application/octet-stream; name=\"=?utf-7?B?ZXZpbCtBQzQtZXhl?=\"",
        "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename*=utf-16''%FF%FEe%00v%00i%00l%00.%00e%00x%00e%00",
        "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"=?utf-8?B?ZXZp.bC5leGU=?=\"",
        "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"=?utf-8?B?ZXY=aWwuZXhl?=\"",
    ] {
        assert_eq!(
            scan(&named_by(headers), &Policy::builtin()).map(|r| r.kind),
            Some(RefusalKind::Type),
            "{headers}"
        );
    }
}

#[test]
fn only_the_parts_own_fields_name_a_file() {
    for headers in [
        "Content-Type: text/plain\r\nSubject: Re: your name=backup.zip",
        "Content-Type: application/pdf; name=\"a.pdf\"\r\nX-Note: name=www.example.com",
    ] {
        assert_eq!(
            scan(&named_by(headers), &Policy::builtin()),
            None,
            "{headers}"
        );
    }
    let raw =
        eml("MIME-Version: 1.0\nSubject: Re: name=backup.zip\nContent-Type: text/plain\n\nhi\n");
    assert_eq!(scan(&raw, &Policy::builtin()), None);
    // A saved web page: its script is named by its URL, and is no
    // attachment.
    let raw = eml(
        "MIME-Version: 1.0\nContent-Type: multipart/related; type=\"text/html\"; boundary=b0\n\n\
         --b0\nContent-Type: text/html\nContent-Location: https://example.com/\n\n<p>hi</p>\n\
         --b0\nContent-Type: text/javascript\nContent-Location: https://example.com/app.js\n\n\
         var a = 1;\n--b0--\n",
    );
    assert_eq!(scan(&raw, &Policy::builtin()), None);
    // Sent as an attachment, it is one, though its location claims no
    // archive.
    let raw = named_by(
        "Content-Type: application/octet-stream\r\nContent-Location: https://example.com/app.js",
    );
    assert_eq!(kind_name(scan(&raw, &Policy::builtin())), blocked("app.js"));
    let raw = named_by(
        "Content-Type: application/octet-stream\r\nContent-Location: https://example.com/a.zip",
    );
    assert_eq!(scan(&raw, &Policy::builtin()), None);
}

#[test]
fn what_an_apple_double_file_holds_is_swept() {
    let inner = zip(&[file("run.exe", b"MZ")]);
    let fork = [
        &b"\x00\x05\x16\x07\x00\x02\x00\x00"[..],
        &[0; 56][..],
        &inner[..],
    ]
    .concat();
    // Deflated, so that only opening them finds what they hold.
    let packed = |name, data| Z {
        deflate: true,
        ..file(name, data)
    };
    for archive in [
        zip(&[
            file("docs/a.pdf", b"%PDF-1.4"),
            packed("__MACOSX/payload.zip", &inner),
        ]),
        zip(&[
            file("docs/a.pdf", b"%PDF-1.4"),
            packed("docs/._payload.zip", &inner),
        ]),
        zip(&[packed("docs/payload.zip", &fork)]),
    ] {
        for policy in [Policy::builtin(), strict()] {
            assert_eq!(
                scan_one("fotos.zip", &archive, &policy).map(|r| r.0),
                Some(RefusalKind::Type)
            );
        }
    }
}

#[test]
fn every_rar_or_7z_signature_in_the_stub_is_tried() {
    let aes = fixture("aes-plain.7z");
    // A damaged 7z signature header first, then the real archive, after
    // a self-extractor's 100 kB.
    let mut fake = aes[..32].to_vec();
    fake[12..20].copy_from_slice(&u64::MAX.to_le_bytes());
    let sfx = [vec![0x4d, 0x5a], vec![0; 100_000], fake, aes.clone()].concat();
    assert_eq!(scan_one("datos.bin", &sfx, &strict()), locked("datos.bin"));
    // Past the first MiB, no extractor looks.
    let far = [vec![0x4d, 0x5a], vec![0; MAX_STUB + 10], aes].concat();
    assert_eq!(scan_one("datos.bin", &far, &strict()), None);
}

#[test]
fn a_stream_after_a_spanning_marker_claims_what_it_names() {
    // A claim only the walk makes (passwords count wherever they are): a
    // local header named as an archive whose data is none, with no
    // directory. Reached by a stream from the start of a piece (after its
    // marker), it could not be checked; reached by none, it claims
    // nothing.
    let entry = local_with("inner.zip", 0, 0, b"not a zip at all");
    for marker in [&b"PK\x07\x08"[..], b"PK00", b""] {
        let data = [marker, &entry].concat();
        assert_eq!(
            scan_one("a.bin", &data, &Policy::builtin()),
            unchecked("a.bin (contains inner.zip)"),
            "{marker:?}"
        );
    }
    let data = [&b"XXXX"[..], &entry].concat();
    assert_eq!(scan_one("a.bin", &data, &Policy::builtin()), None);
}

#[test]
fn round_six_gaps_are_closed() {
    let not_a_zip = local_with("inner.zip", 0, 0, b"not a zip at all");
    // A stream reaches a local header after the data descriptor of an
    // entry that states its size: a claim only that walk makes (no
    // directory lists it).
    let mut first = local_with("a.txt", 8, 0, b"hello");
    first.extend_from_slice(b"PK\x07\x08");
    first.extend_from_slice(&[0; 12]);
    let data = [first, not_a_zip.clone()].concat();
    assert_eq!(
        scan_one("a.bin", &data, &Policy::builtin()),
        unchecked("a.bin (contains inner.zip)")
    );
    // A ZIP64 field gives a value for a saturated local size only: a size
    // that is not saturated stays as stated (libarchive).
    let inner = zip(&[file("a.txt", b"x")]);
    let mut local = b"PK\x03\x04\x14\x00\x00\x00\x00\x00".to_vec();
    local.extend_from_slice(&[0; 8]);
    local.extend_from_slice(&(inner.len() as u32).to_le_bytes());
    local.extend_from_slice(&(inner.len() as u32).to_le_bytes());
    local.extend_from_slice(&9u16.to_le_bytes());
    local.extend_from_slice(&20u16.to_le_bytes());
    local.extend_from_slice(b"inner.zip");
    local.extend_from_slice(&[0x01, 0x00, 16, 0x00]);
    local.extend_from_slice(&3u64.to_le_bytes());
    local.extend_from_slice(&3u64.to_le_bytes());
    local.extend_from_slice(&inner);
    assert_eq!(scan_one("a.bin", &local, &Policy::builtin()), None);
    // A deflate stream's output is held as it grows, also when it is
    // given up at the limit.
    let mut deflater = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::best());
    deflater.write_all(&vec![0u8; 1 << 20]).unwrap();
    let bomb = deflater.finish().unwrap();
    cost::take_peak_held();
    let (out, _, _) = zip::inflate_in_steps(&bomb, 512 << 10, 64 << 10);
    let peak = cost::take_peak_held();
    assert_eq!(out.len(), 512 << 10);
    assert!(peak >= 512 << 10, "{peak}");
    // A 7z property list that ends before the id it waits for is no
    // header 7-Zip reads (WaitId: kEnd is incorrect): pack info without
    // its sizes, before an AES folder.
    let aes = [0x01, 0x04, 0x06, 0xF1, 0x07, 0x01];
    let mut streams = vec![0x06, 0x00, 0x01, 0x00, 16, 0x00, 0x07, 0x0B, 0x01, 0x00];
    streams.extend_from_slice(&aes);
    streams.extend_from_slice(&[0x0C, 16, 0x00, 0x00]);
    assert_eq!(
        sevenz::encrypted(&plain_7z(&streams), &mut fresh()),
        Err(Fail::Unreadable)
    );
    // Each ZIP64 end record signature found is charged when its size is
    // read.
    let base = zip(&[file("a.txt", b"x")]);
    let with = |signature: &[u8]| {
        let mut data = base.clone();
        for _ in 0..100 {
            data.extend_from_slice(signature);
            data.extend_from_slice(&[0; 8]);
        }
        let mut budget = fresh();
        let _ = read_zip(&data, &mut budget);
        budget.searched
    };
    assert_eq!(with(b"PK\x06\x06"), with(b"PK\x06\x08") + 100 * 12);
}

/// A central header for `name`, its data `size` bytes, its local header at
/// `offset` in the archive's own numbering.
fn central_for(name: &str, size: u32, offset: u32) -> Vec<u8> {
    let mut out = b"PK\x01\x02\x14\x00\x14\x00\x00\x00\x00\x00".to_vec();
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&[0; 12]);
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out
}

/// An end record of a directory of `count` headers, `size` bytes from
/// `offset` in the archive's own numbering.
fn end_record(count: u16, size: u32, offset: u32) -> Vec<u8> {
    let mut out = b"PK\x05\x06\0\0\0\0".to_vec();
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&size.to_le_bytes());
    out.extend_from_slice(&offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn a_central_header_is_read_with_the_shift_of_every_directory_around_it() {
    // An archive behind 400 bytes of other data, so its offsets need that
    // shift. Its directory lists `a.txt`, `b.txt` and `inner.zip`; a
    // second directory, of `b.txt` alone, starts after the first and
    // ends before `inner.zip`. Where the shift-less offset of
    // `inner.zip` points, in the data in front, is a decoy `inner.zip`
    // that is a clean ZIP. Readers of the big directory read the real
    // one, whose data is no ZIP: it could not be checked (review of #42:
    // only the nearest directory's shift was tried, then none, and the
    // decoy was read).
    let clean = zip(&[file("c.txt", b"x")]);
    let local_a = local_with("a.txt", 0, 0, b"hello");
    let local_inner = local_with("inner.zip", 0, 0, &vec![b'N'; clean.len()]);
    let k = local_a.len();
    let mut front = vec![0x11u8; 400];
    let decoy = local_with("inner.zip", 0, 0, &clean);
    front[k..k + decoy.len()].copy_from_slice(&decoy);
    let directory = (k + local_inner.len()) as u32;
    let central_a = central_for("a.txt", 5, 0);
    let central_b = central_for("b.txt", 0, 0);
    let central_inner = central_for("inner.zip", clean.len() as u32, k as u32);
    let small = end_record(
        1,
        central_b.len() as u32,
        directory + central_a.len() as u32,
    );
    let size = central_a.len() + central_b.len() + small.len() + central_inner.len();
    let archive = [
        front,
        local_a,
        local_inner,
        central_a,
        central_b,
        small,
        central_inner,
        end_record(3, size as u32, directory),
    ]
    .concat();
    assert_eq!(
        scan_one("a.zip", &archive, &Policy::builtin()),
        unchecked("a.zip (contains inner.zip)")
    );
}

#[test]
fn a_stream_starts_after_a_spanning_marker() {
    let archive = zip(&[Z {
        flags: 1,
        ..file("a.txt", b"x")
    }]);
    // Without its directory: only a stream from the start reaches it.
    let local_end = archive.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    let local = &archive[..local_end];
    for marker in [&b"PK\x07\x08"[..], b"PK00", b""] {
        let data = [marker, local].concat();
        assert_eq!(
            scan_one("a.zip", &data, &strict()),
            locked("a.zip"),
            "{marker:?}"
        );
    }
    // After anything else no walk of this scan's reaches it, and its
    // password counts anyway (rule 2).
    let data = [&b"XXXX"[..], local].concat();
    assert_eq!(scan_one("a.zip", &data, &strict()), locked("a.zip"));
}

#[test]
fn the_pieces_of_a_split_archive_are_clean() {
    for name in ["proyecto.zip", "proyecto.z01"] {
        let data = fixture(&format!("../fixtures/split/{name}"));
        assert_eq!(scan_one(name, &data, &Policy::builtin()), None, "{name}");
    }
    // A listed directory entry has no data to miss.
    let mut archive = zip(&[file("folder/", b"")]);
    let local_end = archive.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    archive.drain(..local_end);
    let at = archive.windows(4).position(|w| w == b"PK\x05\x06").unwrap();
    archive[at + 16..at + 20].copy_from_slice(&0u32.to_le_bytes());
    assert_eq!(scan_one("a.zip", &archive, &Policy::builtin()), None);
}

#[test]
fn names_are_charged_by_count_as_well_as_bytes() {
    let mut budget = fresh();
    for _ in 0..10 {
        budget.names(0).unwrap();
    }
    assert_eq!((budget.names, budget.name_count), (10 * NAME_OVERHEAD, 10));
    let mut full = Budget {
        name_count: MAX_NAMES,
        ..fresh()
    };
    assert_eq!(full.names(0), Err(Fail::Limit));
}

/// Local headers whose extra fields overlap one stream of empty Info-ZIP
/// Unicode path records: each record is a name of 0 bytes.
pub(crate) fn empty_names_zip(headers: usize, spacing_records: usize) -> Vec<u8> {
    let mut d = vec![0u8];
    let u = [0x75u8, 0x70, 5, 0, 1, 0, 0, 0, 0];
    for _ in 0..headers {
        d.extend_from_slice(&[0, 0, 34, 0]);
        d.extend_from_slice(b"PK\x03\x04");
        d.extend_from_slice(&[
            20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]);
        d.extend_from_slice(&0u16.to_le_bytes());
        d.extend_from_slice(&0xffffu16.to_le_bytes());
        d.extend_from_slice(&[0, 0, 0, 0]);
        for _ in 0..spacing_records {
            d.extend_from_slice(&u);
        }
    }
    for _ in 0..(70_000 / 9) {
        d.extend_from_slice(&u);
    }
    d
}

#[test]
fn empty_names_cost_their_place() {
    // 0.85 MB and 2.1 MB of local headers whose extra fields share a run
    // of empty Unicode path records.
    for headers in [2000, 5000] {
        let data = empty_names_zip(headers, 38);
        cost::take_peak_held();
        let (_, work) = scan_counted(&message(&[(&named("photos.bin"), &data)]), &[strict()]);
        let held = cost::take_peak_held();
        assert!(
            work.names <= MAX_NAME_BYTES && work.name_count <= MAX_NAMES,
            "{work:?}"
        );
        assert!(held <= 2 * MAX_NAME_BYTES, "{held}");
    }
}

#[test]
fn a_text_attachment_takes_its_name_from_its_location() {
    let raw = named_by(
        "Content-Type: text/plain\r\nContent-Disposition: attachment\r\n\
         Content-Location: https://example.com/app.js",
    );
    assert_eq!(kind_name(scan(&raw, &Policy::builtin())), blocked("app.js"));
}

#[test]
fn a_limit_in_a_rar_stops_the_scan() {
    // More headers than the entry limit allows, after a self-extractor's
    // code (so that no first bytes claim the archive).
    let mut rar = b"MZ\0\0Rar!\x1a\x07\x00".to_vec();
    rar.extend(rar4_block(0x73, 0, &[0; 6]));
    for _ in 0..MAX_ENTRIES {
        rar.extend(rar4_block(0x7a, 0, &[]));
    }
    assert_eq!(
        scan_one("a.bin", &rar, &strict()).map(|r| r.0),
        Some(RefusalKind::Unchecked)
    );
    // A 7z header is charged as it is read.
    let mut spent = Budget {
        searched: MAX_SEARCHED - 1,
        ..fresh()
    };
    assert_eq!(
        sevenz::encrypted(&fixture("aes-plain.7z"), &mut spent),
        Err(Fail::Limit)
    );
}

// --- The ninth review ---------------------------------------------------------

/// An Office-like document: `parts` deflated entries.
fn document(parts: usize, seed: usize) -> Vec<u8> {
    let names: Vec<String> = (0..parts).map(|i| format!("word/part{i}.xml")).collect();
    let bodies: Vec<Vec<u8>> = (0..parts)
        .map(|i| format!("<xml n='{seed}-{i}'/>").into_bytes())
        .collect();
    let entries: Vec<Z<'_>> = names
        .iter()
        .zip(&bodies)
        .map(|(name, body)| Z {
            deflate: true,
            ..file(name, body)
        })
        .collect();
    zip(&entries)
}

/// A ZIP of `count` documents of `parts` entries each, stored.
fn folder_of_documents(count: usize, parts: usize) -> Vec<u8> {
    let names: Vec<String> = (0..count)
        .map(|i| format!("cartas/carta_{i:04}.docx"))
        .collect();
    let docs: Vec<Vec<u8>> = (0..count).map(|i| document(parts, i)).collect();
    let entries: Vec<Z<'_>> = names.iter().zip(&docs).map(|(n, d)| file(n, d)).collect();
    zip(&entries)
}

#[test]
fn a_zip_of_many_documents_is_ordinary() {
    // 760 documents of 13 parts (Word's), and 1300 of 8 (textutil's): each
    // one's headers are swept with the folder and read again when opened.
    for (count, parts) in [(760, 13), (1300, 8)] {
        let folder = folder_of_documents(count, parts);
        for p in [Policy::builtin(), strict()] {
            assert_eq!(
                scan_one("cartas.zip", &folder, &p),
                None,
                "{count} x {parts}"
            );
        }
    }
}

#[test]
fn each_entry_counted_costs_its_fixed_fields() {
    let archive = zip(&[file("a.txt", b"a"), file("b.txt", b"b")]);
    let mut b = fresh();
    read_zip(&archive, &mut b).unwrap();
    let mut names_only = fresh();
    // What the same archive costs without the per-entry charge: the sweep,
    // the end record and the names.
    names_only.search(archive.len()).unwrap();
    assert_eq!(b.entries, 2);
    assert!(b.searched >= archive.len() + 2 * ENTRY_BYTES, "{b:?}");
    let mut b = fresh();
    assert_eq!(b.entries(3), Ok(()));
    assert_eq!(b.searched, 3 * ENTRY_BYTES);
    let _ = names_only;
}

#[test]
fn a_document_cut_short_without_its_directory_is_clean() {
    // The returned copy of a bounce keeps the first lines of the original:
    // whole base64 lines, 57 bytes each. Its last streamed entry runs past
    // the end: cut short, not missing.
    let doc = document(13, 1);
    for lines in 1..doc.len() / 57 {
        let cut = &doc[..lines * 57];
        assert_eq!(
            scan_one("Informe.docx", cut, &Policy::builtin()),
            None,
            "{lines}"
        );
    }
    // An entry a central header lists still misses its data.
    let mut archive = zip(&[file("notes.bin", b"data")]);
    let central = archive.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    archive[central + 20..central + 24].copy_from_slice(&0x00FF_FFFFu32.to_le_bytes());
    archive[18..22].copy_from_slice(&0x00FF_FFFFu32.to_le_bytes());
    assert_eq!(
        scan_one("a.zip", &archive, &Policy::builtin()),
        unchecked("a.zip (contains notes.bin)")
    );
}

/// One local header, no directory: `name` holding `packed` (`method`),
/// with a stated compressed size `extra` bytes past what is there.
fn streamed(name: &str, method: u16, packed: &[u8], extra: u32) -> Vec<u8> {
    let mut out = b"PK\x03\x04\x14\x00\x00\x00".to_vec();
    out.extend_from_slice(&method.to_le_bytes());
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&(packed.len() as u32 + extra).to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(packed);
    out
}

#[test]
fn a_streamed_entry_past_the_end_is_read_as_far_as_it_goes() {
    let p = Policy::builtin();
    let inner = zip(&[file("evil.exe", b"MZ")]);
    // Its deflate stream is whole, though the stated size is one byte
    // more: Archive Utility extracts it, and so is it read.
    let whole = streamed("a.zip", 8, &deflated(&inner), 1);
    let refused = scan(&message(&[(&named("outer.zip"), &whole)]), &p).unwrap();
    assert_eq!(refused.kind, RefusalKind::Type);
    assert!(refused.name.contains("evil.exe"), "{}", refused.name);
    // Stored, cut short: what is there is read for its names.
    let stored = streamed("a.zip", 0, &inner[..inner.len() - 10], 10);
    assert_eq!(
        scan_one("outer.zip", &stored, &p).map(|r| r.0),
        Some(RefusalKind::Type)
    );
    // A stream that stops short: what inflated is read for its names...
    let big = zip(&[file("evil.exe", b"MZ"), file("notes.txt", &[7u8; 20_000])]);
    let packed = deflated(&big);
    let half = streamed("a.zip", 8, &packed[..packed.len() / 2], 1000);
    assert_eq!(
        scan_one("outer.zip", &half, &p).map(|r| r.0),
        Some(RefusalKind::Type)
    );
    // ... and what it gave still reads as the archive it is named: clean
    // when it does, nothing in it being named.
    let quiet = zip(&[file("a.txt", &[7u8; 20_000]), file("b.txt", b"x")]);
    let packed = deflated(&quiet);
    let cut = streamed("a.zip", 8, &packed[..packed.len() / 2], 1000);
    assert_eq!(scan_one("outer.zip", &cut, &p), None);
    // Whole, the same archive with damaged contents is unchecked.
    let damaged = streamed("a.zip", 8, &deflated(b"PK\x03\x04 damaged"), 1);
    assert_eq!(
        scan_one("outer.zip", &damaged, &p).map(|r| r.0),
        Some(RefusalKind::Unchecked)
    );
    // Cut short, an entry named as an archive whose bytes read as none
    // cannot be checked, stored or deflated: the sender chooses the size
    // (rule 4).
    let stored = streamed("a.zip", 0, b"PK\x03\x04 damaged", 10);
    assert_eq!(
        scan_one("outer.zip", &stored, &p),
        unchecked("outer.zip (contains a.zip)")
    );
    let mut noise = Vec::new();
    let mut x: u32 = 1;
    for _ in 0..4000 {
        x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
        noise.push((x >> 16) as u8);
    }
    let packed = deflated(&noise);
    let cut = streamed("a.zip", 8, &packed[..packed.len() / 2], 1000);
    assert_eq!(
        scan_one("outer.zip", &cut, &p),
        unchecked("outer.zip (contains a.zip)")
    );
    // An entry that claims nothing, cut short, is read for its names only.
    let cut = streamed("noise.bin", 8, &packed[..packed.len() / 2], 1000);
    assert_eq!(scan_one("outer.zip", &cut, &p), None);
}

/// Raw deflate of `data` flushed at a block boundary, without its final
/// block: every byte is there, the stream never ends.
fn sync_flushed(data: &[u8]) -> Vec<u8> {
    let mut d = flate2::Compress::new(flate2::Compression::default(), false);
    let mut out = Vec::with_capacity(data.len() + 1024);
    d.compress_vec(data, &mut out, flate2::FlushCompress::Sync)
        .unwrap();
    out
}

#[test]
fn an_archive_that_cannot_be_read_is_unchecked_however_its_size_is_stated() {
    // A 7z whose header the scan cannot unpack, under blockEncrypted.
    let seven = fixture("aes-bzip2.7z");
    let p = strict();
    let exact = streamed("a.7z", 0, &seven, 0);
    assert_eq!(
        scan_one("outer.zip", &exact, &p),
        unchecked("outer.zip (contains a.7z)")
    );
    // Stated one byte past the end: cut short, still unchecked.
    let cut = streamed("a.7z", 0, &seven, 1);
    assert_eq!(
        scan_one("outer.zip", &cut, &p),
        unchecked("outer.zip (contains a.7z)")
    );
    // Deflated without its final block, at the exact size and past it.
    let flushed = sync_flushed(&seven);
    for extra in [0, 1] {
        let entry = streamed("a.7z", 8, &flushed, extra);
        assert_eq!(
            scan_one("outer.zip", &entry, &p),
            unchecked("outer.zip (contains a.7z)"),
            "{extra}"
        );
    }
    // A ZIP deflated without its final block, at the exact size: the
    // stream never ends, so the entry is unreadable, and claimed.
    let inner = zip(&[file("notes.txt", b"hello")]);
    let entry = streamed("a.zip", 8, &sync_flushed(&inner), 0);
    assert_eq!(
        scan_one("outer.zip", &entry, &Policy::builtin()),
        unchecked("outer.zip (contains a.zip)")
    );
}

#[test]
fn a_header_whose_sizes_cannot_be_read_keeps_its_names() {
    // The second local header's ZIP64 field holds only the size that is
    // saturated: libarchive reads it and extracts evil.exe.
    let mut stream = local_zip64("a.txt", 0, b"hello");
    stream.truncate(stream.len() - b"hello".len() - 16);
    stream.extend_from_slice(&5u64.to_le_bytes());
    stream.extend_from_slice(&5u64.to_le_bytes());
    stream.extend_from_slice(b"hello");
    let mut evil = b"PK\x03\x04\x2d\x00\x00\x00\x00\x00".to_vec();
    evil.extend_from_slice(&[0; 8]);
    evil.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
    evil.extend_from_slice(&2u32.to_le_bytes());
    evil.extend_from_slice(&8u16.to_le_bytes());
    evil.extend_from_slice(&12u16.to_le_bytes());
    evil.extend_from_slice(b"evil.exe");
    evil.extend_from_slice(&[1, 0, 8, 0]);
    evil.extend_from_slice(&2u64.to_le_bytes());
    evil.extend_from_slice(b"MZ");
    stream.extend_from_slice(&evil);
    assert_eq!(
        scan_one("a.zip", &stream, &Policy::builtin()),
        blocked("a.zip (contains evil.exe)")
    );
    // The one value is the compressed size: the stream is followed past
    // it to the next entry.
    let mut walked = evil.clone();
    walked[30..38].copy_from_slice(b"note.txt");
    walked.extend(local_zip64("b.txt", 0x0001, b"secret"));
    assert_eq!(scan_one("a.zip", &walked, &strict()), locked("a.zip"));
    // With an empty ZIP64 field, or one cut by the end, the name stays.
    for tail in [&[1u8, 0, 0, 0][..], &[1, 0, 8, 0, 2][..]] {
        let mut evil = evil[..30 + 8].to_vec();
        evil[28..30].copy_from_slice(&(tail.len() as u16 + 4).to_le_bytes());
        evil.extend_from_slice(tail);
        assert_eq!(
            scan_one("a.zip", &evil, &Policy::builtin()),
            blocked("a.zip (contains evil.exe)"),
            "{tail:?}"
        );
    }
    // A central header whose extra field runs past the end keeps its name.
    let mut archive = zip(&[file("evil.exe", b"MZ")]);
    let central = archive.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    archive.truncate(central + 46 + 8);
    archive[central + 30..central + 32].copy_from_slice(&40u16.to_le_bytes());
    // Its local header is renamed: only the central one names evil.exe.
    archive[30..38].copy_from_slice(b"evil.txt");
    assert_eq!(
        scan_one("a.zip", &archive, &Policy::builtin()),
        blocked("a.zip (contains evil.exe)")
    );
}

/// A local header whose sizes are in its ZIP64 extra field.
fn local_zip64(name: &str, flags: u16, data: &[u8]) -> Vec<u8> {
    let mut out = b"PK\x03\x04\x2d\x00".to_vec();
    out.extend_from_slice(&flags.to_le_bytes());
    out.extend_from_slice(&[0; 10]);
    out.extend_from_slice(&[0xFF; 8]);
    out.extend_from_slice(&(name.len() as u16).to_le_bytes());
    out.extend_from_slice(&20u16.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(&(data.len() as u64).to_le_bytes());
    out.extend_from_slice(&(data.len() as u64).to_le_bytes());
    out.extend_from_slice(data);
    out
}

#[test]
fn a_streamed_entry_takes_its_size_from_its_zip64_field() {
    // Stored, without a directory: the size in its ZIP64 field says where
    // it ends, and the next entry is followed from there.
    let mut stream = local_zip64("a.txt", 0, b"hello");
    stream.extend(local_zip64("b.txt", 0x0001, b"secret"));
    assert_eq!(scan_one("a.zip", &stream, &strict()), locked("a.zip"));
    // Whole, an entry named as an archive that is none cannot be checked.
    let junk = local_zip64("inner.zip", 0, b"not an archive");
    assert_eq!(
        scan_one("a.zip", &junk, &Policy::builtin()),
        unchecked("a.zip (contains inner.zip)")
    );
}

#[test]
fn a_directory_that_gives_the_right_size_makes_an_entry_whole() {
    // The local header's size runs past the end; the listed central
    // header's fits: the entry is whole, and what it claims counts.
    let mut archive = zip(&[file("inner.zip", b"PK\x03\x04 damaged")]);
    archive[18..22].copy_from_slice(&0x00FF_FFFFu32.to_le_bytes());
    assert_eq!(
        scan_one("a.zip", &archive, &Policy::builtin()),
        unchecked("a.zip (contains inner.zip)")
    );
    // Whole, a deflate stream without its final block is damaged, even
    // when what it gave reads as a ZIP: not whole as far as it goes, as an
    // entry cut short is. (After a stub, so that no streaming reader
    // reaches the local header and reads it cut short.)
    let read = |name: &str, stub: usize| {
        let flushed = sync_flushed(&zip(&[file(name, b"MZ")]));
        let mut archive = zip_after(
            &vec![b'S'; stub],
            &[Z {
                method: Some(8),
                ..file("inner.bin", &flushed)
            }],
        );
        archive[stub + 18..stub + 22].copy_from_slice(&0x00FF_FFFFu32.to_le_bytes());
        scan_one("a.zip", &archive, &Policy::builtin())
    };
    assert_eq!(
        read("notes.txt", 16),
        unchecked("a.zip (contains inner.bin)")
    );
    // What it holds counts, damaged there or cut short for a streaming
    // reader that reaches it.
    for stub in [16, 0] {
        assert_eq!(
            read("evil.exe", stub),
            blocked("a.zip (contains inner.bin (contains evil.exe))"),
            "{stub}"
        );
    }
}

#[test]
fn an_empty_file_named_as_an_archive_holds_nothing() {
    let p = Policy::builtin();
    let folder = zip(&[
        file("proyecto/README.txt", b"hola"),
        file("proyecto/backup.zip", b""),
    ]);
    assert_eq!(scan_one("proyecto.zip", &folder, &p), None);
    let deflated_empty = zip(&[Z {
        deflate: true,
        ..file("backup.zip", b"")
    }]);
    assert_eq!(scan_one("proyecto.zip", &deflated_empty, &p), None);
    assert_eq!(scan_one("vacio.zip", b"", &p), None);
    // One byte is something, and not an archive.
    assert_eq!(scan_one("uno.zip", b"x", &p), unchecked("uno.zip"));
}

/// Apple Mail's multipart/appledouble (RFC 1740): the Finder data under
/// the file's name, then the file.
fn appledouble(header_type: &str, finder: &[u8], file: &[u8]) -> Vec<u8> {
    let b64 = |data: &[u8]| {
        STANDARD
            .encode(data)
            .as_bytes()
            .chunks(76)
            .map(|l| format!("{}\r\n", std::str::from_utf8(l).unwrap()))
            .collect::<String>()
    };
    format!(
        "From: a@example.org\r\nTo: b@example.net\r\nSubject: fotos\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\nContent-Type: text/plain\r\n\r\nfotos\r\n\
         --B\r\nContent-Type: multipart/appledouble; boundary=A\r\nContent-Disposition: attachment\r\n\r\n\
         --A\r\nContent-Type: {header_type}; name=\"Fotos.zip\"\r\n\
         Content-Disposition: attachment; filename=\"Fotos.zip\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\
         --A\r\nContent-Type: application/zip; name=\"Fotos.zip\"\r\n\
         Content-Disposition: attachment; filename=\"Fotos.zip\"\r\nContent-Transfer-Encoding: base64\r\n\r\n{}\
         --A--\r\n--B--\r\n",
        b64(finder),
        b64(file)
    )
    .into_bytes()
}

#[test]
fn an_appledouble_part_claims_no_archive() {
    let photos = zip(&[file("IMG_0001.JPG", b"jpeg data")]);
    let mut finder = APPLE_DOUBLE.to_vec();
    finder.extend_from_slice(&[0, 2, 0, 0]);
    finder.extend_from_slice(&[0; 16]);
    finder.extend_from_slice(&1u16.to_be_bytes());
    finder.extend_from_slice(&9u32.to_be_bytes());
    finder.extend_from_slice(&38u32.to_be_bytes());
    finder.extend_from_slice(&32u32.to_be_bytes());
    finder.extend_from_slice(b"ZIP SITx");
    finder.extend_from_slice(&[0; 24]);
    for p in [Policy::builtin(), strict()] {
        // By its type, and by its bytes under another type.
        let raw = appledouble("application/applefile", &finder, &photos);
        assert_eq!(kind_name(scan(&raw, &p)), None);
        let raw = appledouble("application/octet-stream", &finder, &photos);
        assert_eq!(kind_name(scan(&raw, &p)), None);
        // By its type, whatever its bytes.
        let raw = appledouble("application/applefile", b"Finder data", &photos);
        assert_eq!(kind_name(scan(&raw, &p)), None);
        // Other bytes under another type are what the name says.
        let raw = appledouble("application/octet-stream", b"Finder data", &photos);
        assert_eq!(kind_name(scan(&raw, &p)), unchecked("Fotos.zip"));
    }
    // Its names still count.
    let program = zip(&[file("run.exe", b"MZ")]);
    let raw = appledouble("application/applefile", &program, &photos);
    assert_eq!(
        kind_name(scan(&raw, &Policy::builtin())),
        blocked("Fotos.zip (contains run.exe)")
    );
}

/// A message with one attachment `name` holding `body`, in base64.
fn mail_with(name: &str, body: &[u8]) -> Vec<u8> {
    message(&[(&named(name), body)])
}

#[test]
fn a_message_sent_as_a_file_is_read_for_its_names() {
    let p = Policy::builtin();
    let inner = mail_with("factura.exe", b"MZ\x90\x00 not really");
    // Named .eml, as Outlook and webmails send a dragged message.
    assert_eq!(
        kind_name(scan(&mail_with("Reenvio.eml", &inner), &p)),
        blocked("factura.exe")
    );
    // Under another name, by its MIME structure.
    assert_eq!(
        kind_name(scan(&mail_with("Reenvio.bin", &inner), &p)),
        blocked("factura.exe")
    );
    // A file that starts like a header and has no MIME structure is a file.
    let note = b"Subject: notes\r\n\r\nrun.exe is a program\r\n";
    assert_eq!(kind_name(scan(&mail_with("notes.txt", note), &p)), None);
    // Even one whose lines read as a part with a name: no MIME structure,
    // no message.
    let single = b"Note: x\r\nContent-Type: application/octet-stream; name=\"run.exe\"\r\n\r\nMZ";
    assert_eq!(kind_name(scan(&mail_with("notes.txt", single), &p)), None);
    // Named .eml, a message without structure is read: its names count.
    let single =
        b"Subject: x\r\nContent-Type: application/octet-stream; name=\"run.exe\"\r\n\r\nMZ";
    assert_eq!(
        kind_name(scan(&mail_with("a.eml", single), &p)),
        blocked("run.exe")
    );
    // A superset reading notes nothing unchecked: a damaged ZIP in it.
    let damaged = mail_with("fotos.zip", b"PK\x03\x04 damaged");
    assert_eq!(
        kind_name(scan(&mail_with("Reenvio.eml", &damaged), &p)),
        None
    );
    // ... though read as an attached message it would be.
    let attached = message(&[("Content-Type: message/rfc822", &damaged)]);
    assert_eq!(
        kind_name(scan(&attached, &p)).map(|r| r.0),
        Some(RefusalKind::Unchecked)
    );
    // A limit inside it still refuses: the rest was not read.
    let parts: Vec<(String, Vec<u8>)> = (0..MAX_PARTS)
        .map(|i| (named(&format!("{i}.txt")), b"x".to_vec()))
        .collect();
    let refs: Vec<(&str, &[u8])> = parts
        .iter()
        .map(|(h, b)| (h.as_str(), b.as_slice()))
        .collect();
    let many = message(&refs);
    assert_eq!(
        kind_name(scan(&mail_with("many.eml", &many), &p)).map(|r| r.0),
        Some(RefusalKind::Unchecked)
    );
}

#[test]
fn every_reading_of_a_message_file_is_read() {
    // Quoted-printable with an `=` that is no escape: the reading that
    // drops it names run.exe.
    let raw = eml(
        "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b0\n\n\
         --b0\nContent-Type: application/octet-stream; name=\"a.eml\"\n\
         Content-Transfer-Encoding: quoted-printable\n\n\
         Subject: x\nContent-Type: multipart/mixed; boundary=3Df\n\n\
         --f\nContent-Type: application/octet-stream; name=3D\"run.e=xe\"\n\nMZ\n--f--\n\
         --b0--\n",
    );
    assert_eq!(
        kind_name(scan(&raw, &Policy::builtin())),
        blocked("run.exe")
    );
}

#[test]
fn the_first_thing_unchecked_is_named_past_a_limit() {
    let mut headers = String::from("Content-Type: application/octet-stream");
    for i in 0..MAX_NAMES / 2 {
        headers.push_str(&format!("\r\nX-Sun-Data-Name: n{i}"));
    }
    let raw = message(&[
        (&named("a.zip"), b"PK\x03\x04 damaged"),
        (&headers, b"hello"),
    ]);
    assert_eq!(
        kind_name(scan(&raw, &Policy::builtin())),
        unchecked("a.zip")
    );
}

#[test]
fn a_message_in_a_file_is_read_only_so_deep() {
    let p = Policy::builtin();
    let mut inner = mail_with("factura.exe", b"MZ");
    for _ in 0..MAX_NESTING {
        inner = mail_with("Reenvio.eml", &inner);
    }
    // MAX_NESTING levels are read; the next is a file.
    assert_eq!(kind_name(scan(&inner, &p)), blocked("factura.exe"));
    let deeper = mail_with("Reenvio.eml", &inner);
    assert_eq!(kind_name(scan(&deeper, &p)), None);
}

#[test]
fn all_work_is_charged() {
    // Every unit of work the scan counts goes through the budget: what it
    // counted is exactly what it charged.
    let attached = message(&[("Content-Type: message/rfc822", &mail_with("a.txt", b"hi"))]);
    let qp = eml(
        "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b0\n\n\
         --b0\nContent-Type: application/octet-stream; name=\"a.bin\"\n\
         Content-Transfer-Encoding: quoted-printable\n\na=3Db=\nc=ZZ\n--b0--\n",
    );
    let samples = [
        mail_with("a.zip", &zip(&[file("notes.txt", b"hello")])),
        mail_with("Reenvio.eml", &mail_with("a.txt", b"hi")),
        attached,
        qp,
        folder_of_documents(3, 4),
    ];
    for raw in samples {
        cost::take_work();
        let (_, b) = scan_counted(&raw, &[strict()]);
        let work = cost::take_work() as usize;
        assert_eq!(work, b.searched + b.names + b.output + b.input, "{b:?}");
    }
}

#[test]
fn a_file_read_as_a_message_is_charged_for_its_parse() {
    // No header field first, so only its name makes it a message.
    let mut data = b"\r\n".to_vec();
    data.extend(vec![b'a'; 3000]);
    let (_, text) = scan_counted(&mail_with("a.txt", &data), &[Policy::builtin()]);
    let (_, eml) = scan_counted(&mail_with("a.eml", &data), &[Policy::builtin()]);
    assert!(
        eml.searched >= text.searched + data.len(),
        "{eml:?} {text:?}"
    );
}

#[test]
fn the_parsers_decoding_is_charged() {
    // A part's body decoded, and an attached message's: each read once
    // more, charged as searched.
    let body = vec![b'a'; 3000];
    let raw = mail_with("a.txt", &body);
    let (_, b) = scan_counted(&raw, &[Policy::builtin()]);
    let encoded = STANDARD.encode(&body).len();
    assert!(b.searched >= encoded + body.len(), "{b:?}");
    let attached = message(&[("Content-Type: message/rfc822", &mail_with("a.txt", &body))]);
    let (_, nested) = scan_counted(&attached, &[Policy::builtin()]);
    let outer = STANDARD.encode(mail_with("a.txt", &body)).len();
    // Decoded once and checked once.
    assert!(
        nested.searched >= b.searched + 2 * outer,
        "{nested:?} {b:?}"
    );
}

// --- Guards no test missed (the ninth review's seeded bugs) --------------------

#[test]
fn an_appledouble_entry_listed_without_its_data_is_not_missing() {
    let archive = zip(&[
        file("a.txt", b"a"),
        Z {
            central_local: Some(9999),
            ..file("__MACOSX/._fotos.zip", b"finder")
        },
    ]);
    assert_eq!(scan_one("a.zip", &archive, &Policy::builtin()), None);
    // Another name is missing.
    let archive = zip(&[
        file("a.txt", b"a"),
        Z {
            central_local: Some(9999),
            ..file("fotos.zip", b"finder")
        },
    ]);
    assert_eq!(
        scan_one("a.zip", &archive, &Policy::builtin()),
        unchecked("a.zip (contains fotos.zip)")
    );
}

#[test]
fn in_a_piece_of_a_split_archive_an_entry_may_go_on() {
    // A deflated entry named as an archive whose stream stops early: its
    // first bytes inflate, the rest is in the next piece.
    let mut stream = deflated(&[b"PK\x03\x04".as_slice(), &[7u8; 4000]].concat());
    stream.truncate(stream.len() / 2);
    let entry = Z {
        method: Some(8),
        ..file("inner.zip", &stream)
    };
    let piece = zip_after(b"PK\x07\x08", std::slice::from_ref(&entry));
    assert_eq!(scan_one("a.z01", &piece, &Policy::builtin()), None);
    // Whole, it is damaged.
    let whole = zip(&[entry]);
    assert_eq!(
        scan_one("a.zip", &whole, &Policy::builtin()),
        unchecked("a.zip (contains inner.zip)")
    );
}

#[test]
fn a_header_line_that_is_no_field_ends_the_header_for_some_readers() {
    let mut b = fresh();
    let ends = |text: &str, b: &mut Budget| header_without_end(text.as_bytes(), b).unwrap();
    assert!(!ends("Content-Type: a/b\r\nX-A: 1\r\n", &mut b));
    assert!(!ends("Content-Type: a/b\r\n folded\r\n", &mut b));
    assert!(ends("Content-Type: a/b\r\nnot a field: 1\r\n", &mut b));
    assert!(ends("Content-Type: a/b\r\nX\x01Y: 1\r\n", &mut b));
    assert!(ends("Content-Type: a/b\r\n: 1\r\n", &mut b));
    assert!(ends("Content-Type: a/b\r\nno colon\r\n", &mut b));
}

#[test]
fn a_header_sweep_past_its_limit_cannot_be_checked() {
    // Names only the sweep reads (mail-parser does not read this field),
    // past the name limit.
    let mut headers = String::from("Content-Type: application/octet-stream");
    for i in 0..MAX_NAMES / 2 {
        headers.push_str(&format!("\r\nX-Sun-Data-Name: n{i}"));
    }
    let raw = message(&[(&headers, b"hello")]);
    assert_eq!(
        kind_name(scan(&raw, &Policy::builtin())).map(|r| r.0),
        Some(RefusalKind::Unchecked)
    );
}

#[test]
fn a_streamed_entry_after_a_data_descriptor_is_followed() {
    // Two local headers, no directory; the first has its descriptor.
    let local = |name: &str, flags: u16, data: &[u8]| {
        let mut out = b"PK\x03\x04\x14\x00".to_vec();
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&[0; 10]);
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        out
    };
    let mut stream = local("a.txt", 0x0008, b"hello");
    stream.extend_from_slice(b"PK\x07\x08");
    stream.extend_from_slice(&[0; 12]);
    stream.extend(local("b.txt", 0x0001, b"secret"));
    assert_eq!(scan_one("a.zip", &stream, &strict()), locked("a.zip"));
}

#[test]
fn a_stream_is_walked_only_from_a_local_header_at_the_start() {
    // Zeros read as a header would say its data ends where an encrypted
    // entry starts: this scan's walk does not start there, but a reader
    // that skips what is no header (libarchive reading a stream) reaches
    // the entry, and its password counts anyway (rule 2).
    let mut data = vec![0u8; 30];
    data.extend_from_slice(b"PK\x03\x04\x14\x00\x01\x00");
    data.extend_from_slice(&[0; 10]);
    data.extend_from_slice(&6u32.to_le_bytes());
    data.extend_from_slice(&6u32.to_le_bytes());
    data.extend_from_slice(&5u16.to_le_bytes());
    data.extend_from_slice(&0u16.to_le_bytes());
    data.extend_from_slice(b"b.txt");
    data.extend_from_slice(b"secret");
    assert_eq!(scan_one("photo.bin", &data, &strict()), locked("photo.bin"));
    // At the start, it is followed.
    assert_eq!(
        scan_one("photo.bin", &data[30..], &strict()),
        locked("photo.bin")
    );
}

#[test]
fn a_part_that_stops_at_its_last_line_break_is_whole() {
    // No closing delimiter: the last part runs to the end but for its
    // final line break.
    let raw = eml(
        "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b0\n\n\
         --b0\nContent-Type: text/plain\n\nhello\n\
         --b0\nContent-Type: application/octet-stream; name=\"a.txt\"\n\nhi\n",
    );
    assert_eq!(kind_name(scan(&raw, &Policy::builtin())), None);
}

#[test]
fn only_unlisted_central_headers_leave_their_local_header_counted() {
    // Without its end record no central header is listed: the local
    // header it points at counts on its own.
    let mut archive = zip(&[file("a.txt", b"a")]);
    archive.truncate(archive.len() - 22);
    let mut b = fresh();
    read_zip(&archive, &mut b).unwrap();
    assert_eq!(b.entries, 2);
    let mut b = fresh();
    read_zip(&zip(&[file("a.txt", b"a")]), &mut b).unwrap();
    assert_eq!(b.entries, 1);
}

#[test]
fn an_empty_name_is_no_name() {
    // The refusal names the part by its first name that is one.
    let raw = message(&[(
        "Content-Disposition: attachment; filename=\"\"\r\n\
         Content-Type: application/zip; name=\"a.zip\"",
        b"PK\x03\x04 damaged",
    )]);
    assert_eq!(
        kind_name(scan(&raw, &Policy::builtin())),
        unchecked("a.zip")
    );
}

#[test]
fn encoded_words_in_fields_only_the_sweep_reads() {
    let p = Policy::builtin();
    for value in [
        // `_` is a space in Q encoding, and a trailing space is trimmed.
        "=?utf-8?q?run.exe_?=",
        // RFC 2231 section 5: a language after the charset.
        "=?utf-8*en?q?run.exe?=",
        "=?utf-16le*en?b?cgB1AG4ALgBlAHgAZQA=?=",
    ] {
        let raw = message(&[(
            &format!("Content-Type: application/octet-stream\r\nX-Sun-Data-Name: {value}"),
            b"MZ",
        )]);
        assert_eq!(
            kind_name(scan(&raw, &p)).map(|r| r.0),
            Some(RefusalKind::Type),
            "{value}"
        );
    }
    // A fold after a bare CR elsewhere in the field: the reading at CRLF
    // and LF joins it; the bare CR reading is split by the stray CR.
    let raw = message(&[(
        "Content-Disposition: attachment; x=\"\r\"; filename=\"evil.\r\n exe\"",
        b"MZ",
    )]);
    assert_eq!(
        kind_name(scan(&raw, &p)).map(|r| r.0),
        Some(RefusalKind::Type)
    );
    let mut b = fresh();
    let names = header::names(
        b"Content-Disposition: attachment; x=\"\r\"; filename=\"evil.\r\n exe\"\r\n\r\n",
        &mut b,
    )
    .unwrap();
    assert!(names.iter().any(|n| n == "evil.exe"), "{names:?}");
    // A name split by a fold: one reading joins it.
    let raw = message(&[(
        "Content-Type: application/octet-stream\r\nX-Sun-Data-Name: run.e\r\n xe",
        b"MZ",
    )]);
    assert_eq!(
        kind_name(scan(&raw, &p)).map(|r| r.0),
        Some(RefusalKind::Type)
    );
}

/// A ZIP of one stored entry holding `data`, named by its local header and
/// by a central header for each other name, in that order.
fn entry_named(names: &[&str], data: &[u8]) -> Vec<u8> {
    let mut out = local_with(names[0], 0, 0, data);
    let directory = out.len();
    for name in names {
        out.extend(central_for(name, data.len() as u32, 0));
    }
    let size = (out.len() - directory) as u32;
    out.extend(end_record(names.len() as u16, size, directory as u32));
    out
}

#[test]
fn each_name_of_an_entry_claims_whatever_their_order() {
    // Review of #42: the first name that gave a kind decided it, so a
    // `.rar`, which only counts under blockEncrypted, hid the `.zip`.
    let both = [["x.zip", "x.rar"], ["x.rar", "x.zip"]];
    for names in both {
        let archive = entry_named(&names, b"not an archive");
        for policy in [Policy::builtin(), strict()] {
            assert_eq!(
                scan_one("a.zip", &archive, &policy).map(|(kind, _)| kind),
                Some(RefusalKind::Unchecked),
                "{names:?}"
            );
        }
        // A real ZIP is one, and is no RAR: that claim fails only where
        // passwords matter.
        let archive = entry_named(&names, &zip(&[file("a.txt", b"x")]));
        assert_eq!(scan_one("a.zip", &archive, &Policy::builtin()), None);
        assert_eq!(
            scan_one("a.zip", &archive, &strict()).map(|(kind, _)| kind),
            Some(RefusalKind::Unchecked),
            "{names:?}"
        );
        // Nested deeper than rule 2 opens, where the claim alone decides.
        let mut deep = entry_named(&names, b"not an archive");
        for _ in 0..MAX_NESTING - 2 {
            deep = zip(&[file("in.zip", &deep)]);
        }
        assert_eq!(
            scan_one("a.zip", &deep, &Policy::builtin()).map(|(kind, _)| kind),
            Some(RefusalKind::Unchecked),
            "{names:?}"
        );
    }
}

#[test]
fn a_reading_at_the_raw_offset_claims_whatever_its_place() {
    // Review of 7899eee: one central header reaches the local header at 0
    // only as it is, a later one by the shift of a directory around it
    // alone, and an entry only at its raw offset makes the first a
    // reading. Whichever of the two is the `.zip`, its data is none.
    let mut inner = local_with("i.txt", 0, 0, b"hi");
    let directory = inner.len();
    inner.extend(central_for("i.txt", 2, 0));
    let size = (inner.len() - directory) as u32;
    inner.extend(end_record(1, size, directory as u32));
    let len = inner.len() as u32;
    for [by_raw, by_shift] in [["x.zip", "x.rar"], ["x.rar", "x.zip"]] {
        let mut data = local_with("a", 0, 0, &vec![b'j'; inner.len()]);
        let shift = data.len();
        data.extend(local_with("b", 0, 0, &inner));
        let only_raw = data.len();
        data.extend(local_with("t.txt", 0, 0, b"hi"));
        let directory = data.len();
        data.extend(central_for("t.txt", 2, only_raw as u32));
        data.extend(central_for(by_raw, len, 0));
        let second = data.len();
        data.extend(central_for(by_shift, len, 0));
        let size = (data.len() - directory) as u32;
        data.extend(end_record(3, size, (directory - shift) as u32));
        let size = (data.len() - second) as u32;
        data.extend(end_record(1, size, second as u32));
        assert_eq!(
            scan_one("a.bin", &data, &Policy::builtin()).map(|(kind, _)| kind),
            Some(RefusalKind::Unchecked),
            "{by_raw} at its raw offset"
        );
    }
}

#[test]
fn no_source_of_a_claim_takes_anothers_place() {
    let kind = |refusal: Option<(RefusalKind, String)>| refusal.map(|(kind, _)| kind);
    let unchecked = Some(RefusalKind::Unchecked);
    let p = Policy::builtin();
    // A name read whole and cut at its NUL (rule 1): each reading claims.
    for name in ["x.rar\0.zip", "x.zip\0.rar"] {
        let archive = entry_named(&[name], b"not an archive");
        assert_eq!(kind(scan_one("a.zip", &archive, &p)), unchecked, "{name:?}");
    }
    // An entry's first bytes do not answer for its name.
    let archive = entry_named(&["x.zip"], b"Rar!\x1a\x07\x00 and no ZIP");
    assert_eq!(kind(scan_one("a.zip", &archive, &p)), unchecked);
    // An AppleDouble name claims nothing, for itself only: the entry's
    // other name does, also that its data is there.
    for names in [["._x.zip", "x.zip"], ["x.zip", "._x.zip"]] {
        let archive = entry_named(&names, b"not an archive");
        assert_eq!(
            kind(scan_one("a.zip", &archive, &p)),
            unchecked,
            "{names:?}"
        );
    }
    for names in [["._x.zip", "__MACOSX/x.zip"], ["._x.zip", "x.txt"]] {
        let archive = entry_named(&names, b"not an archive");
        assert_eq!(scan_one("a.zip", &archive, &p), None, "{names:?}");
    }
    for (name, other) in [("._x.txt", "x.txt"), ("x.txt", "._x.txt")] {
        let mut missing = central_for(name, 5, 1_000_000);
        let mut field = vec![0x75, 0x70, 5 + other.len() as u8, 0, 1, 0, 0, 0, 0];
        field.extend_from_slice(other.as_bytes());
        missing[30..32].copy_from_slice(&(field.len() as u16).to_le_bytes());
        missing.extend(field);
        let mut archive = local_with("a.txt", 0, 0, b"x");
        let directory = archive.len() as u32;
        archive.extend(&missing);
        archive.extend(end_record(1, missing.len() as u32, directory));
        assert_eq!(kind(scan_one("a.zip", &archive, &p)), unchecked, "{name}");
    }
    // A part's names, its type and its first bytes.
    let part = |fields: &str, body: &str| {
        let raw = eml(&format!(
            "MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary=b0\n\n--b0\n\
             {fields}\n\n{body}\n--b0--\n"
        ));
        kind(kind_name(scan(&raw, &p)))
    };
    for [first, second] in [["x.zip", "x.rar"], ["x.rar", "x.zip"]] {
        let fields = format!(
            "Content-Type: application/octet-stream; name=\"{first}\"\n\
             Content-Disposition: attachment; filename=\"{second}\""
        );
        assert_eq!(part(&fields, "not an archive"), unchecked, "{fields}");
    }
    let typed = "Content-Type: application/zip; name=\"x.rar\"";
    assert_eq!(part(typed, "not an archive"), unchecked);
    let rar = "Content-Type: application/octet-stream; name=\"x.rar\"";
    assert_eq!(part(rar, "PK\u{3}\u{4}"), unchecked);
    assert_eq!(part(rar, "not an archive"), None);
}

/// [`entry_named`], the data deflated: `data` is the stream.
fn deflated_entry_named(names: &[&str], data: &[u8]) -> Vec<u8> {
    let mut out = entry_named(names, data);
    for i in 0..out.len() - 4 {
        match &out[i..i + 4] {
            b"PK\x03\x04" if i == 0 => out[8] = 8,
            b"PK\x01\x02" => out[i + 10] = 8,
            _ => {}
        }
    }
    out
}

/// A message with one attachment, with these header fields and this body.
fn part_of(fields: &str, body: &[u8]) -> Vec<u8> {
    let mut out = format!(
        "From: a@example.org\r\nMIME-Version: 1.0\r\n\
         Content-Type: multipart/mixed; boundary=p0\r\n\r\n--p0\r\n{fields}\r\n\r\n"
    )
    .into_bytes();
    out.extend_from_slice(body);
    out.extend_from_slice(b"\r\n--p0--\r\n");
    out
}

/// What `policy` refuses in a message, and in the same message sent as a
/// file, where nothing is noted as unchecked.
fn both_ways(raw: &[u8], policy: &Policy) -> [Option<RefusalKind>; 2] {
    let kind = |refusal: Option<(RefusalKind, String)>| refusal.map(|(kind, _)| kind);
    [
        kind(kind_name(scan(raw, policy))),
        kind(scan_one("m.eml", raw, policy)),
    ]
}

#[test]
fn a_claim_that_fails_takes_away_nothing_the_bytes_hold() {
    // Review of 5b8922b: an entry that claims a ZIP, whose deflate stream
    // stops before its final block. It could not be checked, and what it
    // gave is swept all the same: in a message sent as a file nothing is
    // noted as unchecked, and that alone refuses.
    let evil = sync_flushed(&zip(&[file("evil.exe", b"MZ")]));
    let secret = sync_flushed(&zip(&[Z {
        flags: 1,
        ..file("a.txt", b"secret")
    }]));
    let clean = sync_flushed(&zip(&[file("a.txt", b"x")]));
    let (kind, locked) = (Some(RefusalKind::Type), Some(RefusalKind::Encrypted));
    for names in [
        &["x.zip", "._x.zip"][..],
        &["._x.zip", "x.zip"],
        &["x.zip", "x.zip"],
        &["x.zip"],
        &["x.rar"],
    ] {
        let verdicts = |stream: &[u8], policy: &Policy| {
            let archive = deflated_entry_named(names, stream);
            both_ways(&message(&[(&named("a.zip"), &archive)]), policy)
        };
        assert_eq!(verdicts(&evil, &Policy::builtin()), [kind; 2], "{names:?}");
        assert_eq!(verdicts(&secret, &strict()), [locked; 2], "{names:?}");
        // Holding nothing refused, it could not be checked, where that is
        // noted: what it gave does not answer for the whole.
        let unchecked = Some(RefusalKind::Unchecked);
        assert_eq!(verdicts(&clean, &strict()), [unchecked, None], "{names:?}");
    }
    // In one piece of a split archive, whose data may go on in the next.
    let piece = |stream: &[u8]| {
        let archive = deflated_entry_named(&["x.zip"], stream);
        let piece = [&b"PK\x07\x08"[..], &archive].concat();
        both_ways(&message(&[(&named("a.z01"), &piece)]), &Policy::builtin())
    };
    assert_eq!(piece(&evil), [kind; 2]);
    assert_eq!(piece(&clean), [None; 2]);
    // There, what it gave claims nothing either: the rest may follow.
    assert_eq!(piece(&sync_flushed(b"not an archive")), [None; 2]);
    // An entry that claims nothing is no damaged archive.
    let archive = deflated_entry_named(&["._x.zip"], &clean);
    let raw = message(&[(&named("a.zip"), &archive)]);
    assert_eq!(both_ways(&raw, &strict()), [None; 2]);
}

#[test]
fn a_damaged_entry_is_read_once_and_within_the_limits() {
    // What it gives is charged once, claimed or not.
    let inner = zip(&[file("a.txt", b"x")]);
    let stream = sync_flushed(&inner);
    let work = |name: &str| {
        let archive = deflated_entry_named(&[name], &stream);
        let raw = message(&[(&named("a.zip"), &archive)]);
        let (_, budget) = scan_counted(&raw, &[Policy::builtin()]);
        (budget.input, budget.output)
    };
    let (input, output) = work("x.bin");
    // Its first bytes, all it gave, and the byte `a.txt` in it holds.
    assert_eq!(output, MAGIC_LEN + 1 + inner.len() + 1);
    assert!(input <= 2 * stream.len(), "{input}");
    assert_eq!(work("x.zip"), (input, output));
    // Past what is left, a limit, whether or not the stream is whole.
    let archive = deflated_entry_named(&["x.zip"], &stream);
    let archive = read_zip(&archive, &mut fresh()).unwrap();
    let entry = &archive.entries[0];
    for nearly in [
        Budget {
            output: MAX_INFLATED_TOTAL - inner.len() + 1,
            ..fresh()
        },
        Budget {
            input: MAX_INPUT_TOTAL - stream.len() / 2,
            ..fresh()
        },
    ] {
        let mut budget = nearly;
        assert_eq!(
            archive.extract_as_far(entry, &mut budget),
            Err(Fail::Limit),
            "{budget:?}"
        );
    }
    // Each level of damaged entries is a limit's worth at most: a bomb cut
    // short refuses, also in a message sent as a file.
    let bomb = sync_flushed(&vec![0u8; MAX_INFLATED + 1]);
    let archive = deflated_entry_named(&["x.zip"], &bomb);
    let raw = message(&[(&named("a.zip"), &archive)]);
    let unchecked = Some(RefusalKind::Unchecked);
    assert_eq!(both_ways(&raw, &Policy::builtin()), [unchecked; 2]);
}

#[test]
fn a_body_in_an_unknown_encoding_is_swept_as_it_is() {
    // It could not be checked; what its bytes hold as they are counts, as
    // above.
    let evil = zip(&[file("evil.exe", b"MZ")]);
    let encoding = "Content-Type: application/octet-stream; name=\"x.bin\"\r\n\
                    Content-Transfer-Encoding: x-none";
    let raw = part_of(encoding, &evil);
    let (kind, unchecked) = (Some(RefusalKind::Type), Some(RefusalKind::Unchecked));
    assert_eq!(both_ways(&raw, &Policy::builtin()), [kind; 2]);
    // A message sent as a file in one too.
    let encoding = encoding.replace("x.bin", "in.eml");
    let inner = part_of("Content-Type: text/plain; name=\"evil.exe\"", b"MZ");
    let raw = part_of(&encoding, &inner);
    assert_eq!(both_ways(&raw, &Policy::builtin()), [kind; 2]);
    let raw = part_of(&encoding, b"nothing");
    assert_eq!(both_ways(&raw, &Policy::builtin()), [unchecked, None]);
}

#[test]
fn each_reading_of_a_name_is_judged_alone() {
    // Review of 5b8922b: `x.zip` NUL `/._y` is `x.zip` to a reader that
    // cuts at the NUL, whatever the whole looks like.
    let p = Policy::builtin();
    let kind = |refusal: Option<(RefusalKind, String)>| refusal.map(|(kind, _)| kind);
    let unchecked = Some(RefusalKind::Unchecked);
    for name in ["x.zip\0/._y", "x.zip", "__MACOSX/\0.zip\0"] {
        let archive = entry_named(&[name], b"not an archive");
        let want = (name != "__MACOSX/\0.zip\0").then_some(RefusalKind::Unchecked);
        assert_eq!(kind(scan_one("a.zip", &archive, &p)), want, "{name:?}");
    }
    // So for data that is not there: only a directory, or only an
    // AppleDouble file, misses nothing.
    for (name, want) in [
        ("x.zip\0/._y", unchecked),
        ("x.zip\0/", unchecked),
        ("x/", None),
        ("x/\0/", None),
        ("._x", None),
    ] {
        let mut archive = local_with("a.txt", 0, 0, b"x");
        let directory = archive.len() as u32;
        let missing = central_for(name, 5, 1_000_000);
        archive.extend(&missing);
        archive.extend(end_record(1, missing.len() as u32, directory));
        assert_eq!(kind(scan_one("a.zip", &archive, &p)), want, "{name:?}");
    }
}

#[test]
fn a_type_adds_no_claim_to_a_name_and_bytes_that_agree() {
    // Review of 5b8922b: mail programs send a RAR or a 7z as
    // `application/zip`. Only that narrow.
    let (rar, seven, zipped) = (rar5(false, false), fixture("plain-header.7z"), {
        zip(&[file("a.txt", b"x")])
    });
    let verdict = |mime: &str, name: Option<&str>, data: &[u8], policy: &Policy| {
        let name = name.map_or(String::new(), |n| format!("; name=\"{n}\""));
        let fields = format!("Content-Type: application/{mime}{name}");
        kind_name(scan(&message(&[(&fields, data)]), policy)).map(|(kind, _)| kind)
    };
    let p = Policy::builtin();
    let unchecked = Some(RefusalKind::Unchecked);
    for mime in ["zip", "x-zip", "x-zip-compressed"] {
        for policy in [&p, &strict()] {
            assert_eq!(verdict(mime, Some("x.rar"), &rar, policy), None, "{mime}");
            assert_eq!(verdict(mime, Some("x.7z"), &seven, policy), None, "{mime}");
        }
        // No name, a name of no kind, or one that disagrees with the
        // bytes, or bytes of no kind: the type claims.
        assert_eq!(verdict(mime, None, &rar, &p), unchecked, "{mime}");
        assert_eq!(verdict(mime, Some("x.bin"), &rar, &p), unchecked, "{mime}");
        assert_eq!(verdict(mime, Some("x.7z"), &rar, &p), unchecked, "{mime}");
        assert_eq!(
            verdict(mime, Some("x.rar"), b"junk", &p),
            unchecked,
            "{mime}"
        );
    }
    // A ZIP sent as a RAR, where passwords matter.
    assert_eq!(verdict("x-rar", Some("x.zip"), &zipped, &strict()), None);
    assert_eq!(verdict("x-rar", None, &zipped, &strict()), unchecked);
    // Two names, of which one disagrees.
    let fields = "Content-Type: application/zip; name=\"x.rar\"\r\n\
                  Content-Disposition: attachment; filename=\"x.7z\"";
    let raw = message(&[(fields, &rar)]);
    assert_eq!(both_ways(&raw, &p)[0], unchecked);
    // A broken `x.zip` that starts as a RAR claims a ZIP by its name.
    let broken = b"Rar!\x1a\x07\x00 and no ZIP";
    for mime in ["octet-stream", "zip", "x-rar"] {
        assert_eq!(
            verdict(mime, Some("x.zip"), broken, &p),
            unchecked,
            "{mime}"
        );
    }
}

#[test]
fn a_verdict_does_not_depend_on_the_order_of_the_names() {
    // For random names and data, under both policies: every order of the
    // names gives one verdict, and it is a refusal exactly when one of the
    // names alone is refused.
    let seed = std::env::var("NAME_ORDER_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| {
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
            now.unwrap().as_nanos() as u64 | 1
        });
    let mut rng = Rng(seed);
    let pool = [
        "x.zip",
        "x.rar",
        "x.7z",
        "x.txt",
        "x",
        "._x.zip",
        "__MACOSX/x.rar",
        "d/",
        "x.zip\0.rar",
        "x.7z::$DATA",
        "x.exe",
    ];
    let contents: Vec<Vec<u8>> = vec![
        b"not an archive".to_vec(),
        b"PK\x03\x04 and no more".to_vec(),
        b"Rar!\x1a\x07\x00 and no more".to_vec(),
        b"\x00\x05\x16\x07 Finder data".to_vec(),
        zip(&[file("a.txt", b"x")]),
        rar5(false, false),
        rar5(false, true),
        fixture("plain-header.7z"),
        fixture("aes-plain.7z"),
    ];
    let mime = |names: &[&str], data: &[u8]| {
        let fields = [
            ("Content-Type: application/octet-stream; name=", "\r\n"),
            ("Content-Disposition: attachment; filename=", "\r\n"),
            ("Content-Name: ", "\r\n"),
        ];
        let mut out = b"MIME-Version: 1.0\r\n\
            Content-Type: multipart/mixed; boundary=b0\r\n\r\n--b0\r\n"
            .to_vec();
        for ((field, end), name) in fields.iter().zip(names) {
            out.extend(format!("{field}\"{name}\"{end}").into_bytes());
        }
        out.extend(b"Content-Transfer-Encoding: base64\r\n\r\n");
        out.extend(STANDARD.encode(data).into_bytes());
        out.extend(b"\r\n--b0--\r\n");
        out
    };
    for step in 0..600 {
        let count = 2 + rng.below(2) as usize;
        let mut names: Vec<&str> = (0..count)
            .map(|_| pool[rng.below(pool.len() as u64) as usize])
            .collect();
        let data = &contents[rng.below(contents.len() as u64) as usize];
        let policy = [Policy::builtin(), strict()][rng.below(2) as usize].clone();
        let in_zip = rng.below(2) == 0;
        let verdict = |names: &[&str]| {
            let refusal = if in_zip {
                scan_one("a.zip", &entry_named(names, data), &policy)
            } else {
                kind_name(scan(&mime(names, data), &policy))
            };
            refusal.map(|(kind, _)| kind)
        };
        let alone: Vec<_> = names.iter().map(|n| verdict(&[n])).collect();
        let first = verdict(&names);
        let trace = format!(
            "seed {seed} (NAME_ORDER_SEED), step {step}: {names:?} in a ZIP {in_zip}, \
             {:?}..., {policy:?}",
            &data[..8]
        );
        assert_eq!(
            first.is_some(),
            alone.iter().any(Option::is_some),
            "{trace}: {first:?}, alone {alone:?}"
        );
        for _ in 0..count {
            names.rotate_left(1);
            assert_eq!(verdict(&names), first, "{trace}: now {names:?}");
            names.swap(0, 1);
            assert_eq!(verdict(&names), first, "{trace}: now {names:?}");
        }
    }
}

/// `locals` empty local headers, then central headers named `names`, all
/// at offset 0, then an end record for each of `shifts`, of a directory
/// around all the central headers that moves them by it.
fn crossed(locals: usize, names: &[&str], shifts: &[usize]) -> Vec<u8> {
    let mut data = Vec::new();
    for _ in 0..locals {
        data.extend(local_with("", 0, 0, b""));
    }
    let directory = data.len();
    for name in names {
        data.extend(central_for(name, 0, 0));
    }
    for shift in shifts {
        let size = (data.len() - directory) as u32;
        data.extend(end_record(1, size, (directory - shift) as u32));
    }
    data
}

#[test]
fn every_directory_reads_every_central_header_or_a_limit_is_reached() {
    // Review of #42 (a list of local headers was kept for every central
    // header: 421 MB for a message of 1.1 MB): 20 directories, each with
    // the shift of another local header, around 10 central headers. Each
    // local header is read by all 10.
    let names: Vec<String> = (0..10).map(|i| format!("c{i}.txt")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    let shifts: Vec<usize> = (0..20).map(|i| 30 * i).collect();
    let archive = crossed(20, &names, &shifts);
    let mut budget = fresh();
    let read = read_zip(&archive, &mut budget).unwrap();
    assert_eq!(read.entries.len(), 20);
    for entry in &read.entries {
        for name in &names {
            assert!(entry.names.iter().any(|n| n == name), "{name} {entry:?}");
        }
    }
    // Each reading is charged, the ten headers' own and the 190 copies,
    // and the 20 local names: with one name less than that left, no
    // reading is dropped, the archive reaches a limit.
    assert_eq!(budget.name_count, 10 + 190 + 20);
    let left = |names: usize| Budget {
        name_count: MAX_NAMES - names,
        ..fresh()
    };
    assert!(read_zip(&archive, &mut left(220)).is_ok());
    assert!(matches!(
        read_zip(&archive, &mut left(219)),
        Err(Fail::Limit)
    ));
    // The limit is reached as the copies are made, before any local header
    // is read.
    let mut short = left(100);
    assert!(matches!(read_zip(&archive, &mut short), Err(Fail::Limit)));
    assert_eq!(short.name_count, MAX_NAMES);
}

#[test]
fn a_local_header_is_read_once_for_each_central_header_that_reaches_it() {
    // What the names charged count: each central header's own, a copy for
    // each reading past its first, and each local header's.
    let named = |archive: &[u8]| {
        let mut budget = fresh();
        read_zip(archive, &mut budget).unwrap();
        budget.name_count
    };
    // Two directories of one shift: one reading.
    assert_eq!(named(&crossed(1, &["b.txt"], &[0, 0])), 1 + 1);
    // `a.txt` is only at its raw offset (its directory's shift, 30, leads
    // to no local header), so every entry is also read there. `b.txt` is
    // at 30 by that directory and at 0 by a smaller one around it alone,
    // which is its raw offset too: two readings, not three.
    let locals = local_with("", 0, 0, b"").repeat(2);
    let a = central_for("a.txt", 0, 30);
    let b = central_for("b.txt", 0, 0);
    let mut data = [locals.clone(), a.clone(), b.clone()].concat();
    let all = (a.len() + b.len()) as u32;
    data.extend(end_record(2, all, 60 - 30));
    data.extend(end_record(1, b.len() as u32 + 22, 60 + a.len() as u32));
    assert_eq!(named(&data), 2 + 1 + 2);
    // A central header no directory lists, only at its raw offset, moves
    // no other entry there: no reader reads it as one.
    let mut data = [locals, b.clone(), b.clone()].concat();
    let directory = (60 + b.len() - 30) as u32;
    data.extend(end_record(1, b.len() as u32, directory));
    assert_eq!(named(&data), 2 + 2);
}

#[test]
fn each_reading_of_a_central_header_is_held() {
    let peak_of = |archive: &[u8]| {
        cost::take_peak_held();
        drop(read_zip(archive, &mut fresh()).unwrap());
        cost::take_peak_held()
    };
    // Central headers alone: what the sweep noted of each, and the header
    // with its name, in the list of them and as an entry.
    let names = vec!["a.txt"; 500];
    let alone = crossed(0, &names, &[]);
    let each = 2 * 16 + NAME_OVERHEAD + 5 + zip::HEADER_BYTES + zip::CENTRAL_BYTES;
    assert_eq!(peak_of(&alone), 500 * each);
    // One more directory around a central header, whose shift leads to
    // another local header or, one byte off, to none: one more reading,
    // with a copy of the header and its name.
    let name = "n".repeat(1000);
    let two = peak_of(&crossed(2, &[&name], &[0, 30]));
    let one = peak_of(&crossed(2, &[&name], &[0, 29]));
    let copy =
        NAME_OVERHEAD + name.len() + zip::HEADER_BYTES + zip::CENTRAL_BYTES + zip::READING_BYTES;
    assert_eq!(two, one + copy);
}

#[test]
fn a_nearer_directory_of_another_disk_hides_no_reading() {
    // As in rv_nearest_directory_decoy_hides_the_real_local, with the
    // nested end record on disk 1: it lists nothing of disk 0, and its
    // shift is still a reading; the big directory's is another.
    let clean = zip(&[file("c.txt", b"x")]);
    let local_a = local_with("a.txt", 0, 0, b"hello");
    let local_inner = local_with("inner.zip", 0, 0, &vec![b'N'; clean.len()]);
    let k = local_a.len();
    let mut front = vec![0x11u8; 400];
    let decoy = local_with("inner.zip", 0, 0, &clean);
    front[k..k + decoy.len()].copy_from_slice(&decoy);
    let d = 400 + k + local_inner.len();
    let central_a = central_for("a.txt", 5, 0);
    let central_inner = central_for("inner.zip", clean.len() as u32, k as u32);
    let small_start = d + central_a.len();
    let mut small = end_record(1, central_inner.len() as u32, small_start as u32);
    small[4..6].copy_from_slice(&1u16.to_le_bytes());
    let size = central_a.len() + central_inner.len() + small.len();
    let archive = [
        front,
        local_a,
        local_inner,
        central_a,
        central_inner,
        small,
        end_record(2, size as u32, (d - 400) as u32),
    ]
    .concat();
    assert_eq!(
        scan_one("a.zip", &archive, &Policy::builtin()),
        unchecked("a.zip (contains inner.zip)")
    );
}

#[test]
fn rv_nearest_directory_decoy_hides_the_real_local() {
    // Big directory (last end record, what common readers read): shift 400,
    // reads inner.zip at 400+k (not a ZIP). A nested one-header directory
    // starting nearer, shift 0, reads it at k: a clean decoy.
    let clean = zip(&[file("c.txt", b"x")]);
    let local_a = local_with("a.txt", 0, 0, b"hello");
    let local_inner = local_with("inner.zip", 0, 0, &vec![b'N'; clean.len()]);
    let k = local_a.len();
    let mut front = vec![0x11u8; 400];
    let decoy = local_with("inner.zip", 0, 0, &clean);
    front[k..k + decoy.len()].copy_from_slice(&decoy);
    let d = 400 + k + local_inner.len();
    let central_a = central_for("a.txt", 5, 0);
    let central_inner = central_for("inner.zip", clean.len() as u32, k as u32);
    let small_start = d + central_a.len();
    let small = end_record(1, central_inner.len() as u32, small_start as u32);
    let size = central_a.len() + central_inner.len() + small.len();
    let archive = [
        front,
        local_a,
        local_inner,
        central_a,
        central_inner.clone(),
        small,
        end_record(2, size as u32, (d - 400) as u32),
    ]
    .concat();
    // Sanity: without the nested directory, the real one is read.
    let mut plain = archive.clone();
    let s = small_start + central_inner.len();
    plain[s..s + 4].copy_from_slice(b"XXXX");
    assert_eq!(
        scan_one("a.zip", &plain, &Policy::builtin()),
        unchecked("a.zip (contains inner.zip)"),
        "control"
    );
    assert_eq!(
        scan_one("a.zip", &archive, &Policy::builtin()),
        unchecked("a.zip (contains inner.zip)")
    );
}

#[test]
fn rv_shift_decoy_hides_the_raw_offset_local() {
    // One directory, shift S. a.txt's local is only at its raw offset 0
    // (none at S), so Info-ZIP unzip drops the shift for the whole archive
    // and reads inner.zip at its raw offset (not a ZIP). At offset+S sits
    // a clean decoy.
    let clean = zip(&[file("c.txt", b"x")]);
    let local_a = local_with("a.txt", 0, 0, b"hello");
    let gap = vec![0x11u8; 40];
    let k2 = local_a.len() + gap.len();
    let local_inner = local_with("inner.zip", 0, 0, &vec![b'N'; clean.len()]);
    let s = local_inner.len() + 50;
    let pad = vec![0x11u8; 50];
    let decoy = local_with("inner.zip", 0, 0, &clean);
    assert_eq!(k2 + s, k2 + local_inner.len() + pad.len());
    let d = k2 + s + decoy.len();
    let central_a = central_for("a.txt", 5, 0);
    let central_inner = central_for("inner.zip", clean.len() as u32, k2 as u32);
    let size = central_a.len() + central_inner.len();
    let archive = [
        local_a,
        gap,
        local_inner,
        pad,
        decoy,
        central_a,
        central_inner,
        end_record(2, size as u32, (d - s) as u32),
    ]
    .concat();
    assert_ne!(&archive[s..s + 4], b"PK\x03\x04");
    assert_eq!(
        scan_one("a.zip", &archive, &Policy::builtin()),
        unchecked("a.zip (contains inner.zip)")
    );
}
