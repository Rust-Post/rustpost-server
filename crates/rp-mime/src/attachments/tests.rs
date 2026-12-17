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
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&[0; 8]); // time, date, crc
        out.extend_from_slice(&(packed.len() as u32).to_le_bytes());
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
        central.extend_from_slice(&local.to_le_bytes());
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
    let mut out = zip(entries);
    let eocd = out.len() - 22;
    let size = u32::from_le_bytes(out[eocd + 12..eocd + 16].try_into().unwrap()) as u64;
    let offset = u32::from_le_bytes(out[eocd + 16..eocd + 20].try_into().unwrap()) as u64;
    out.truncate(eocd);
    let record = out.len() as u64;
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
        ("folder.d/run", None),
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
    let r = Refusal {
        kind: RefusalKind::Type,
        name: "a.exe".into(),
    };
    assert_eq!(r.text(), "attachment type not allowed: a.exe");
    let r = Refusal {
        kind: RefusalKind::Encrypted,
        name: "a.zip".into(),
    };
    assert_eq!(r.text(), "password-protected archive not allowed: a.zip");
    let long = format!("{}.exe", "x".repeat(100));
    let got = scan_one(&long, b"MZ", &Policy::builtin()).unwrap().1;
    assert_eq!(got.chars().count(), 64);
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
    for deflate in [false, true] {
        let outer = zip(&[Z {
            deflate,
            ..file("inner.zip", &inner)
        }]);
        assert_eq!(
            scan_one("outer.zip", &outer, &p),
            blocked("outer.zip (contains inner.zip (contains run.exe))"),
            "deflate {deflate}"
        );
    }
    // Recognised by its bytes inside, too.
    let outer = zip(&[file("data.bin", &inner)]);
    assert_eq!(
        scan_one("outer.zip", &outer, &p),
        blocked("outer.zip (contains data.bin (contains run.exe))")
    );
    // A third level is not opened.
    let middle = zip(&[file("inner.zip", &inner)]);
    let outer = zip(&[file("middle.zip", &middle)]);
    assert_eq!(scan_one("outer.zip", &outer, &p), None);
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
    let outer = zip(&[file("inner.zip", &inner)]);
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

// --- Rule 4: what cannot be read ---------------------------------------------

#[test]
fn an_unreadable_archive_is_not_refused_but_its_name_is_checked() {
    let p = strict();
    let archive = zip(&[file("run.exe", b"MZ")]);
    let truncated = &archive[..archive.len() - 10];
    assert_eq!(scan_one("a.zip", truncated, &p), None);
    assert_eq!(scan_one("a.zip", b"not a zip at all", &p), None);
    assert_eq!(scan_one("a.rar", b"Rar!\x1a\x07\x01\x00\xff", &p), None);
    assert_eq!(scan_one("a.7z", b"7z\xbc\xaf\x27\x1c\0\x04", &p), None);
    let mut seven = fixture("lzma-header-aes.7z");
    seven.truncate(seven.len() - 30);
    assert_eq!(scan_one("a.7z", &seven, &p), None);
    // The outer name is still a file name.
    assert_eq!(scan_one("a.exe", truncated, &p), blocked("a.exe"));
}

#[test]
fn the_part_limit_stops_the_scan() {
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
    assert!(scan(&build(MAX_PARTS - 3), &p).is_some());
    assert!(scan(&build(MAX_PARTS - 2), &p).is_none());
}

#[test]
fn the_entry_limit_stops_reading_an_archive() {
    let p = Policy::builtin();
    let names: Vec<String> = (0..MAX_ENTRIES).map(|i| format!("{i}.txt")).collect();
    let build = |before: usize| {
        let mut entries: Vec<Z<'_>> = names[..before].iter().map(|n| file(n, b"")).collect();
        entries.push(file("run.exe", b"MZ"));
        let mut archive = zip(&entries);
        // The classic record counts 16 bits; the reader does not use it.
        let at = archive.len() - 12;
        archive[at..at + 2].copy_from_slice(&[0xFF, 0xFF]);
        archive
    };
    assert!(scan_one("a.zip", &build(MAX_ENTRIES - 1), &p).is_some());
    assert!(scan_one("a.zip", &build(MAX_ENTRIES), &p).is_none());
}

#[test]
fn a_nested_zip_past_the_size_limit_is_not_opened() {
    let p = Policy::builtin();
    let inner = zip(&[
        Z {
            deflate: true,
            ..file("zeros.txt", &vec![0; MAX_INFLATED])
        },
        file("run.exe", b"MZ"),
    ]);
    // Stored: the inner archive is over the limit as it is.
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
    assert_eq!(scan_one("outer.zip", &outer, &p), None);
}

#[test]
fn an_archive_past_the_size_limit_is_not_read_even_from_its_start() {
    // A RAR's headers come first: cut at the limit it would still read.
    let big = [rar5(true, false), vec![0; MAX_INFLATED]].concat();
    let outer = zip(&[Z {
        deflate: true,
        ..file("big.rar", &big)
    }]);
    assert_eq!(scan_one("outer.zip", &outer, &strict()), None);
    let small = zip(&[file("small.rar", &rar5(true, false))]);
    assert_eq!(
        scan_one("outer.zip", &small, &strict()),
        locked("outer.zip (contains small.rar)")
    );
}

#[test]
fn entries_of_a_self_extractor_are_extracted_where_they_are() {
    let inner = zip(&[file("run.exe", b"MZ")]);
    let archive = zip_after(&[b'M'; 300], &[file("inner.zip", &inner)]);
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
    let outer = zip(&[bomb(), file("last.zip", &last)]);
    assert!(outer.len() < 100_000);
    assert_eq!(
        scan_one("outer.zip", &outer, &p),
        blocked("outer.zip (contains last.zip (contains run.exe))")
    );
    // As many as the total allows do not.
    let mut entries: Vec<Z<'_>> = (0..MAX_INFLATED_TOTAL / MAX_INFLATED)
        .map(|_| bomb())
        .collect();
    entries.push(file("last.zip", &last));
    assert_eq!(scan_one("outer.zip", &zip(&entries), &p), None);
}

// --- The decoders ------------------------------------------------------------

#[test]
fn lzma_and_lzma2_streams_of_liblzma_decode() {
    let plain = fixture("text.bin");
    let packed = fixture("text.lzma");
    let props = [0x5D, 0, 0, 1, 0];
    assert_eq!(
        lzma::lzma(&props, &packed, plain.len()).as_deref(),
        Some(&plain[..])
    );
    assert_eq!(
        lzma::lzma(&props, &packed[..packed.len() / 2], plain.len()),
        None
    );
    assert_eq!(lzma::lzma(&props, &packed, plain.len() + 1), None);
    assert_eq!(lzma::lzma(&[0xFF, 0, 0, 1, 0], &packed, plain.len()), None);

    let packed = fixture("text.lzma2");
    assert_eq!(
        lzma::lzma2(&packed, plain.len()).as_deref(),
        Some(&plain[..])
    );
    assert_eq!(lzma::lzma2(&packed, plain.len() - 1), None);
    assert_eq!(lzma::lzma2(&packed[..packed.len() / 2], plain.len()), None);
}

#[test]
fn decoders_survive_garbage() {
    // Every prefix and a few corruptions of every fixture: no panic.
    let mut inputs: Vec<Vec<u8>> = [
        "lzma-header-aes.7z",
        "lzma2-header-aes.7z",
        "encrypted-header.7z",
        "info-zip-password.zip",
    ]
    .iter()
    .map(|n| fixture(n))
    .collect();
    inputs.push(rar4(0, 0));
    inputs.push(rar5(false, true));
    inputs.push(zip(&[file("a.zip", &zip(&[file("b", b"c")]))]));
    for input in inputs {
        for end in 0..input.len() {
            let cut = &input[..end];
            let _ = rar::encrypted(cut);
            let _ = sevenz::encrypted(cut, MAX_INFLATED);
            let _ = scan_one("a.zip", cut, &strict());
        }
        for at in 0..input.len() {
            let mut bad = input.clone();
            bad[at] ^= 0x5A;
            let _ = rar::encrypted(&bad);
            let _ = sevenz::encrypted(&bad, MAX_INFLATED);
            let _ = scan_one("a.zip", &bad, &strict());
        }
    }
    let packed = fixture("text.lzma");
    for at in 0..packed.len() {
        let mut bad = packed.clone();
        bad[at] ^= 0xA5;
        let _ = lzma::lzma(&[0x5D, 0, 0, 1, 0], &bad, 8002);
        let _ = lzma::lzma2(&bad, 8002);
    }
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
fn an_encrypted_entry_is_not_opened() {
    // The test's "encryption" leaves the bytes readable; a real one would
    // not, and the scanner must not try.
    let inner = zip(&[file("run.exe", b"MZ")]);
    let outer = zip(&[Z {
        flags: 1,
        ..file("inner.zip", &inner)
    }]);
    assert_eq!(scan_one("outer.zip", &outer, &Policy::builtin()), None);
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
    assert_eq!(scan_one("a.bin", &rar, &p), None);
    let seven = [stub, fixture("lzma-header-aes.7z")].concat();
    assert_eq!(scan_one("a.7z", &seven, &p), locked("a.7z"));
    assert_eq!(scan_one("a.bin", &seven, &p), None);
    // Past the stub's limit it is not looked for.
    let far = [vec![0; MAX_STUB + 1], rar5(true, false)].concat();
    assert_eq!(scan_one("a.rar", &far, &p), None);
}

#[test]
fn rar_blocks_past_the_end_or_out_of_shape_are_not_read() {
    // A main header 2 bytes long: read on from there, the bytes would make
    // up an encrypted file header.
    let mut bad = b"Rar!\x1a\x07\x00".to_vec();
    bad.extend_from_slice(&[0, 0, 0x73, 0, 0, 2, 0]);
    bad.extend_from_slice(&[7, 0]);
    bad.extend_from_slice(&[0, 0, 0x74, 0x04, 0x80, 0x20, 0, 0, 0, 0, 0]);
    bad.extend_from_slice(&[0; 40]);
    assert!(!rar::encrypted(&bad));
    // After the end block, nothing belongs to the archive.
    let after = [rar4(0, 0), rar4_block(0x73, 0x0080, &[0; 6])].concat();
    assert!(!rar::encrypted(&after));
    let mut after = rar5(false, false);
    after.extend(rar5_header(4, &[0, 0, 15], &[], &[]));
    assert!(!rar::encrypted(&after));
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
    // An encoded header whose packed stream is itself, stored: read once.
    let header = [
        0x17, 0x06, 0x00, 0x01, 0x09, 18, 0x00, 0x07, 0x0B, 0x01, 0x00, 0x01, 0x01, 0x00, 0x0C, 18,
        0x00, 0x00,
    ];
    assert_eq!(header.len(), 18);
    assert_eq!(
        sevenz::encrypted(&seven_z(&header), MAX_INFLATED),
        (false, 0)
    );
    // A header that does not fit the budget is not unpacked.
    let archive = fixture("lzma-header-aes.7z");
    assert_eq!(sevenz::encrypted(&archive, 10), (false, 0));
    let (found, spent) = sevenz::encrypted(&archive, MAX_INFLATED);
    assert!(found && spent > 10, "{spent}");
}

#[test]
fn aes_in_additional_7z_streams_counts() {
    // kHeader, kAdditionalStreamsInfo: one pack stream, one folder of one
    // AES coder.
    let mut header = vec![0x01, 0x03];
    header.extend_from_slice(&[0x06, 0x00, 0x01, 0x09, 16, 0x00]);
    header.extend_from_slice(&[0x07, 0x0B, 0x01, 0x00, 0x01, 0x04, 0x06, 0xF1, 0x07, 0x01]);
    header.extend_from_slice(&[0x0C, 16, 0x00, 0x00, 0x00]);
    assert_eq!(
        sevenz::encrypted(&seven_z(&header), MAX_INFLATED),
        (true, 0)
    );
    header[1] = 0x04; // the same as main streams
    assert_eq!(
        sevenz::encrypted(&seven_z(&header), MAX_INFLATED),
        (true, 0)
    );
    header[8 + 7] = 0x02; // not AES
    assert!(!sevenz::encrypted(&seven_z(&header), MAX_INFLATED).0);
}
