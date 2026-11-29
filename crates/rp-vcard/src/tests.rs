//! The corpus is written by hand from RFC 2426, RFC 6350 and the client
//! documentation named in docs/contacts.md, in the style of each target
//! client. No client's or server's code or test data was used.

use super::*;
use base64::Engine;

const APPLE: &str = "BEGIN:VCARD\r
VERSION:3.0\r
PRODID:-//Apple Inc.//macOS 15.1//EN\r
N:García;Ana;María;Dr.;\r
FN:Ana María García\r
ORG:Example Ltd.;Sales;\r
TITLE:Account manager\r
item1.EMAIL;type=INTERNET;type=WORK;type=pref:ana@example.org\r
item2.EMAIL;type=INTERNET:ana.garcia@else.net\r
item2.X-ABLabel:_$!<Other>!$_\r
TEL;type=CELL;type=VOICE;type=pref:+34 600 000 000\r
TEL;type=WORK;type=VOICE:+34910000000\r
item3.ADR;type=HOME;type=pref:;;Calle Mayor 1;Madrid;;28013;Spain\r
item3.X-ABADR:es\r
item4.URL;type=pref:https\\://example.org/ana\r
item4.X-ABLabel:_$!<HomePage>!$_\r
BDAY;X-APPLE-OMIT-YEAR=1604:1604-03-15\r
NOTE:Met at the fair\\, 2025.\\nCall in spring.\r
X-ABRELATEDNAMES;type=pref:Luis\r
UID:5B2C9A1E-7D4F-4C1B-9E3A-0F6D2B8C1A11\r
X-ABUID:5B2C9A1E-7D4F-4C1B-9E3A-0F6D2B8C1A11:ABPerson\r
REV:2026-11-20T10:00:00Z\r
END:VCARD\r
";

const APPLE_GROUP: &str = "BEGIN:VCARD\r
VERSION:3.0\r
PRODID:-//Apple Inc.//macOS 15.1//EN\r
N:Friends\r
FN:Friends\r
X-ADDRESSBOOKSERVER-KIND:group\r
X-ADDRESSBOOKSERVER-MEMBER:urn:uuid:5B2C9A1E-7D4F-4C1B-9E3A-0F6D2B8C1A11\r
X-ADDRESSBOOKSERVER-MEMBER:urn:uuid:0C1D2E3F-1111-2222-3333-444455556666\r
REV:2026-11-20T10:05:00Z\r
UID:9A8B7C6D-0000-4000-8000-000000000001\r
END:VCARD\r
";

const THUNDERBIRD: &str = "BEGIN:VCARD\r
VERSION:4.0\r
EMAIL;PREF=1:bo@example.net\r
EMAIL;TYPE=work:bo.lind@work.example\r
FN:Bo Lind\r
N:Lind;Bo;;;\r
TEL;TYPE=cell;VALUE=TEXT:+46 70 123 45 67\r
TEL;VALUE=uri;TYPE=work:tel:+46-8-123-456\r
ADR;TYPE=home:;;Storgatan 2;Stockholm;;11122;Sweden\r
NOTE:A note with ümlauts and a long text that will certainly need to be fol\r
 ded somewhere along the way.\r
BDAY;VALUE=DATE:19850315\r
URL;VALUE=URL:https://bo.example\r
UID:b7c4f6e2-2f0c-4c5a-9a55-6f1d2e3c4b5a\r
END:VCARD\r
";

const DAVX5_GROUP: &str = "BEGIN:VCARD\r
VERSION:4.0\r
UID:2f6e9d1c-5b4a-4c3d-8e2f-1a0b9c8d7e6f\r
PRODID:DAVx5/4.4.3-ose ez-vcard/0.12.1\r
KIND:group\r
FN:Climbing\r
MEMBER:urn:uuid:b7c4f6e2-2f0c-4c5a-9a55-6f1d2e3c4b5a\r
MEMBER:urn:uuid:5B2C9A1E-7D4F-4C1B-9E3A-0F6D2B8C1A11\r
REV:20261120T100000Z\r
END:VCARD\r
";

const OUTLOOK: &str = "BEGIN:VCARD\r
VERSION:3.0\r
UID:0f3c4ad2-8d7e-4c1b-a2b3-1234567890ab\r
N:Smith;John;;Mr.;\r
FN:John Smith\r
EMAIL;TYPE=INTERNET,WORK,PREF:john@example.com\r
TEL;TYPE=WORK,VOICE:+1 555 0100\r
TEL;TYPE=CELL:+15550101\r
ADR;TYPE=WORK:;;1 Main St;Springfield;IL;62701;USA\r
X-AIM:johnsmith\r
X-MS-OL-DEFAULT-POSTAL-ADDRESS:2\r
X-MS-IMADDRESS:john@im.example\r
LABEL;TYPE=WORK:1 Main St\\nSpringfield\\, IL 62701\r
CLASS:PUBLIC\r
END:VCARD\r
";

const OUTLOOK_LIST: &str = "BEGIN:VCARD\r
VERSION:3.0\r
UID:7d1e2f3a-4b5c-4d6e-8f70-112233445566\r
N:Project team\r
FN:Project team\r
X-ADDRESSBOOKSERVER-KIND:group\r
X-ADDRESSBOOKSERVER-MEMBER:mailto:john@example.com\r
X-ADDRESSBOOKSERVER-MEMBER:mailto:jane@example.com\r
END:VCARD\r
";

const GOOGLE: &str = "BEGIN:VCARD\r
VERSION:3.0\r
FN:Carla Ruiz\r
N:Ruiz;Carla;;;\r
EMAIL;TYPE=INTERNET;TYPE=HOME:carla@mail.example\r
TEL;TYPE=CELL:600 111 222\r
item1.ORG:Acme\r
item1.X-ABLabel:\r
CATEGORIES:myContacts,Friends\r
END:VCARD\r
";

const V21: &str = "BEGIN:VCARD\r
VERSION:2.1\r
N;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:M=C3=BCller;J=C3=BCrgen;;;\r
FN;CHARSET=UTF-8;ENCODING=QUOTED-PRINTABLE:J=C3=BCrgen M=C3=BCller\r
TEL;WORK;VOICE:+49 30 1234\r
EMAIL;PREF;INTERNET:juergen@example.de\r
NOTE;ENCODING=QUOTED-PRINTABLE:Line one=0D=0ALine two, with a comma and a soft=\r
 break\r
ADR;HOME:;;Hauptstr. 5;Berlin;;10115;Germany\r
END:VCARD\r
";

fn corpus() -> Vec<(&'static str, String)> {
    vec![
        ("apple", APPLE.to_owned()),
        ("apple-photo", apple_with_photo(20_000)),
        ("apple-group", APPLE_GROUP.to_owned()),
        ("thunderbird", THUNDERBIRD.to_owned()),
        ("davx5-group", DAVX5_GROUP.to_owned()),
        ("outlook", OUTLOOK.to_owned()),
        ("outlook-list", OUTLOOK_LIST.to_owned()),
        ("google", GOOGLE.to_owned()),
        ("thunderbird-photo", thunderbird_with_photo(3_000)),
    ]
}

fn jpeg(size: usize) -> Vec<u8> {
    let mut bytes = vec![0xff, 0xd8, 0xff, 0xe0];
    let mut seed = 7u32;
    while bytes.len() < size {
        seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
        bytes.push((seed >> 16) as u8);
    }
    bytes
}

/// Folds like Apple: 74 characters, then a space.
fn fold_74(line: &str) -> String {
    let mut out = String::new();
    let chars: Vec<char> = line.chars().collect();
    for (i, chunk) in chars.chunks(74).enumerate() {
        if i > 0 {
            out.push_str("\r\n ");
        }
        out.extend(chunk);
    }
    out
}

fn apple_with_photo(size: usize) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(jpeg(size));
    let photo = fold_74(&format!("PHOTO;ENCODING=b;TYPE=JPEG:{b64}"));
    APPLE.replace("UID:", &format!("{photo}\r\nUID:"))
}

fn thunderbird_with_photo(size: usize) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(jpeg(size));
    let photo = fold_74(&format!("PHOTO:data:image/jpeg;base64,{b64}"));
    THUNDERBIRD.replace("UID:", &format!("{photo}\r\nUID:"))
}

fn p(text: &str) -> Card {
    parse(text, &Limits::STORED).unwrap_or_else(|_| panic!("invalid test vCard"))
}

#[test]
fn round_trip_is_byte_identical() {
    for (name, text) in corpus() {
        let card = p(&text);
        assert_eq!(card.to_text(), text, "{name}");
        card.validate_stored()
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn line_ends_are_normalised() {
    let lf = APPLE.replace("\r\n", "\n");
    assert_eq!(p(&lf).to_text(), APPLE);
    let no_final = APPLE.trim_end();
    assert_eq!(p(no_final).to_text(), APPLE);
    let bom = format!("\u{feff}{APPLE}");
    assert_eq!(p(&bom).to_text(), APPLE);
}

#[test]
fn conversion_and_back_equals_the_original() {
    for (name, text) in corpus() {
        let card = p(&text);
        let other = match card.version() {
            Version::V3 => Version::V4,
            Version::V4 => Version::V3,
        };
        let converted = card.converted(other);
        assert_eq!(converted.version(), other, "{name}");
        let reparsed = p(&converted.to_text());
        let back = reparsed.converted(card.version());
        assert_eq!(back, card, "{name}:\n{}", converted.to_text());
        // In memory too, without a text round trip.
        assert_eq!(converted.converted(card.version()), card, "{name}");
    }
}

#[test]
fn conversion_keeps_lines_that_mean_the_same() {
    let card = p(APPLE);
    let v4 = card.converted(Version::V4).to_text();
    for kept in [
        "N:García;Ana;María;Dr.;\r\n",
        "item2.X-ABLabel:_$!<Other>!$_\r\n",
        "NOTE:Met at the fair\\, 2025.\\nCall in spring.\r\n",
    ] {
        assert!(v4.contains(kept), "{kept} in\n{v4}");
    }
    assert!(v4.starts_with("BEGIN:VCARD\r\nVERSION:4.0\r\n"));
    assert!(v4.contains("item1.EMAIL;TYPE=INTERNET;TYPE=WORK;PREF=1:ana@example.org\r\n"));
    assert!(v4.contains("X-ABRELATEDNAMES;PREF=1:Luis\r\n"));
    assert!(v4.contains("BDAY:--0315\r\n"), "{v4}");
    assert!(v4.contains("TEL;VALUE=uri;TYPE=WORK;TYPE=VOICE:tel:+34910000000\r\n"));
    // Spaces are not allowed in a tel: URI, so this one stays text.
    assert!(v4.contains("TEL;TYPE=CELL;TYPE=VOICE;PREF=1:+34 600 000 000\r\n"));

    let group = p(APPLE_GROUP).converted(Version::V4).to_text();
    assert!(group.contains("\r\nKIND:group\r\n"));
    assert!(group.contains("\r\nMEMBER:urn:uuid:5B2C9A1E"));
    let davx = p(DAVX5_GROUP).converted(Version::V3).to_text();
    assert!(davx.contains("\r\nX-ADDRESSBOOKSERVER-KIND:group\r\n"));
    assert!(davx.contains("\r\nX-ADDRESSBOOKSERVER-MEMBER:urn:uuid:b7c4"));

    let outlook = p(OUTLOOK).converted(Version::V4).to_text();
    assert!(outlook.contains("X-RUSTPOST-V3-LABEL;TYPE=WORK:1 Main St"));
    assert!(outlook.contains("X-RUSTPOST-V3-CLASS:PUBLIC"));

    let tb = p(THUNDERBIRD).converted(Version::V3).to_text();
    assert!(tb.contains("EMAIL;TYPE=pref:bo@example.net\r\n"), "{tb}");
    assert!(tb.contains("TEL;TYPE=work:+46-8-123-456\r\n"), "{tb}");

    let photo = p(&apple_with_photo(2000)).converted(Version::V4);
    let line = photo.prop("PHOTO").expect("photo");
    assert!(line.value.starts_with("data:image/jpeg;base64,/9j/"));
    assert!(line.params.is_empty());
    let back = photo.converted(Version::V3);
    assert!(
        back.prop("PHOTO")
            .expect("photo")
            .written()
            .starts_with("PHOTO;ENCODING=b;TYPE=JPEG:/9j/")
    );
}

#[test]
fn placeholders_round_trip_byte_for_byte() {
    for (name, text) in corpus() {
        let mut card = p(&text);
        let blobs = card.extract_binaries(BLOB_THRESHOLD);
        let stored = card.to_text();
        assert_eq!(placeholder_count(&stored), blobs.len(), "{name}");
        assert_eq!(Card::expand_binaries(&stored, &blobs), text, "{name}");
    }
    let mut card = p(&apple_with_photo(20_000));
    let blobs = card.extract_binaries(BLOB_THRESHOLD);
    assert_eq!(blobs.len(), 1);
    assert!(card.to_text().contains("\r\nX-RUSTPOST-BLOB:0\r\n"));
    assert!(blobs[0].starts_with(b"PHOTO;ENCODING=b;TYPE=JPEG:"));
    assert!(blobs[0].len() > BLOB_THRESHOLD);
    // Small photos stay inline.
    let mut small = p(&thunderbird_with_photo(3000));
    assert!(small.extract_binaries(BLOB_THRESHOLD).is_empty());
}

#[test]
fn a_client_may_not_send_a_placeholder() {
    let text = APPLE.replace("UID:", "X-RUSTPOST-BLOB:0\r\nUID:");
    assert_eq!(p(&text).validate_stored(), Err(VCardError::Reserved));
}

#[test]
fn limits_and_shapes() {
    let big = format!(
        "BEGIN:VCARD\r\nVERSION:3.0\r\nNOTE:{}\r\nEND:VCARD\r\n",
        "x".repeat(2_000_000)
    );
    assert_eq!(parse(&big, &Limits::STORED), Err(VCardError::TooLarge));
    let mut many = String::from("BEGIN:VCARD\r\nVERSION:3.0\r\n");
    for i in 0..5000 {
        many.push_str(&format!("NOTE:{i}\r\n"));
    }
    many.push_str("END:VCARD\r\n");
    assert_eq!(parse(&many, &Limits::STORED), Err(VCardError::TooManyLines));
    let mut members = String::from("BEGIN:VCARD\r\nVERSION:4.0\r\nKIND:group\r\n");
    for i in 0..5001 {
        members.push_str(&format!("MEMBER:urn:uuid:{i}\r\n"));
    }
    members.push_str("END:VCARD\r\n");
    let limits = Limits {
        max_lines: 10_000,
        ..Limits::STORED
    };
    assert_eq!(parse(&members, &limits), Err(VCardError::TooManyMembers));
    let two = format!("{APPLE}{APPLE}");
    assert_eq!(parse(&two, &Limits::STORED), Err(VCardError::NotOneCard));
    assert_eq!(
        parse("BEGIN:VCARD\r\nFN:x\r\nEND:VCARD\r\n", &Limits::STORED),
        Err(VCardError::MissingVersion)
    );
    assert_eq!(
        parse(V21, &Limits::STORED),
        Err(VCardError::UnsupportedVersion("2.1".to_owned()))
    );
    assert_eq!(
        parse("BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n", &Limits::STORED),
        Err(VCardError::NotOneCard)
    );
    assert!(matches!(
        parse(
            "BEGIN:VCARD\r\nVERSION:3.0\r\nno colon\r\nEND:VCARD\r\n",
            &Limits::STORED
        ),
        Err(VCardError::Syntax { .. })
    ));
    assert_eq!(
        parse("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:x\r\n", &Limits::STORED),
        Err(VCardError::NotOneCard)
    );
    assert_eq!(VCardError::TooLarge.precondition(), "max-resource-size");
    assert_eq!(
        VCardError::UnsupportedVersion("2.1".into()).precondition(),
        "supported-address-data"
    );
    assert_eq!(VCardError::Reserved.precondition(), "valid-address-data");
    let bad_uid = APPLE.replace(
        "UID:5B2C9A1E-7D4F-4C1B-9E3A-0F6D2B8C1A11\r",
        &format!("UID:{}\r", "u".repeat(600)),
    );
    assert!(matches!(
        p(&bad_uid).validate_stored(),
        Err(VCardError::Invalid(_))
    ));
}

#[test]
fn tolerant_parsing() {
    // Missing FN and N, QUOTED-PRINTABLE in 3.0, CHARSET, an unknown KIND,
    // bare parameters, a quoted parameter with a colon.
    let text = "BEGIN:VCARD\r
VERSION:3.0\r
ORG:Acme\r
X-ABShowAs:COMPANY\r
NOTE;ENCODING=QUOTED-PRINTABLE;CHARSET=UTF-8:caf=C3=A9 and=\r
 more\r
TEL;WORK;FAX:+1 555 0199\r
X-SOCIALPROFILE;type=twitter;x-user=\"a:b\":https://social.example/a\r
KIND:location\r
END:VCARD\r
";
    let card = p(text);
    assert_eq!(card.to_text(), text);
    assert_eq!(card.kind(), Kind::Other("location".into()));
    let phone = &card.phones()[0];
    assert!(phone.features.fax && phone.contexts.work);
    let line = card.prop("X-SOCIALPROFILE").expect("line");
    assert_eq!(line.param("X-USER"), Some("a:b"));
}

#[test]
fn accessors_read_each_client_style() {
    let apple = p(APPLE);
    let name = apple.name();
    assert_eq!(name.full.as_deref(), Some("Ana María García"));
    assert_eq!(name.of(NameKind::Given), ["Ana"]);
    assert_eq!(name.of(NameKind::Given2), ["María"]);
    assert_eq!(name.of(NameKind::Surname), ["García"]);
    assert_eq!(name.of(NameKind::Title), ["Dr."]);
    let emails = apple.emails();
    assert_eq!(emails.len(), 2);
    assert_eq!(emails[0].address, "ana@example.org");
    assert!(emails[0].contexts.work);
    assert_eq!(emails[0].pref, Some(1));
    assert_eq!(emails[1].label.as_deref(), Some("Other"));
    let phones = apple.phones();
    assert!(phones[0].features.mobile && phones[0].features.voice);
    assert_eq!(phones[0].number, "+34 600 000 000");
    let adr = &apple.addresses()[0];
    assert_eq!(adr.street, "Calle Mayor 1");
    assert_eq!(adr.country_code.as_deref(), Some("es"));
    assert!(adr.contexts.private);
    assert_eq!(apple.urls(), ["https://example.org/ana"]);
    assert_eq!(
        apple.birthday(),
        Some(PartialDate {
            year: None,
            month: Some(3),
            day: Some(15)
        })
    );
    assert_eq!(
        apple.note().as_deref(),
        Some("Met at the fair, 2025.\nCall in spring.")
    );
    assert_eq!(
        apple.organization(),
        Some(Org {
            name: "Example Ltd.".into(),
            units: vec!["Sales".into()]
        })
    );
    assert_eq!(apple.title().as_deref(), Some("Account manager"));
    assert_eq!(apple.kind(), Kind::Individual);

    let tb = p(THUNDERBIRD);
    assert_eq!(tb.emails()[0].pref, Some(1));
    assert_eq!(tb.phones()[1].number, "+46-8-123-456");
    assert_eq!(
        tb.birthday(),
        Some(PartialDate {
            year: Some(1985),
            month: Some(3),
            day: Some(15)
        })
    );
    assert!(tb.note().expect("note").contains("folded somewhere"));

    let group = p(APPLE_GROUP);
    assert_eq!(group.kind(), Kind::Group);
    assert_eq!(group.members().len(), 2);
    let davx = p(DAVX5_GROUP);
    assert_eq!(davx.kind(), Kind::Group);
    assert_eq!(
        davx.members()[0],
        "urn:uuid:b7c4f6e2-2f0c-4c5a-9a55-6f1d2e3c4b5a"
    );
    assert_eq!(p(OUTLOOK_LIST).members()[1], "mailto:jane@example.com");
    assert_eq!(p(GOOGLE).categories(), ["myContacts", "Friends"]);

    let photo = p(&apple_with_photo(5000)).photo().expect("photo");
    assert_eq!(photo.media_type.as_deref(), Some("image/jpeg"));
    assert_eq!(photo.data, BinaryData::Inline(jpeg(5000)));
    let photo = p(&thunderbird_with_photo(100)).photo().expect("photo");
    assert_eq!(photo.data, BinaryData::Inline(jpeg(100)));
}

#[test]
fn keys_are_read_with_their_media_type() {
    let pgp = base64::engine::general_purpose::STANDARD.encode([0x99u8, 0x01, 0x0d, 0x04]);
    let text = format!(
        "BEGIN:VCARD\r\nVERSION:3.0\r\nFN:K\r\nKEY;ENCODING=b;TYPE=PGP-KEYS:{pgp}\r\nKEY;TYPE=X509;ENCODING=b:MIIB\r\nEND:VCARD\r\n"
    );
    let keys = p(&text).keys();
    assert_eq!(keys[0].media_type.as_deref(), Some("application/pgp-keys"));
    assert_eq!(
        keys[0].data,
        BinaryData::Inline(vec![0x99, 0x01, 0x0d, 0x04])
    );
    assert_eq!(keys[1].media_type.as_deref(), Some("application/pkix-cert"));
    let v4 = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:K\r\nKEY:data:application/pgp-keys;base64,mQ==\r\nKEY;MEDIATYPE=application/pgp-keys:https://keys.example/k.asc\r\nEND:VCARD\r\n";
    let keys = p(v4).keys();
    assert_eq!(keys[0].data, BinaryData::Inline(vec![0x99]));
    assert_eq!(
        keys[1].data,
        BinaryData::Uri("https://keys.example/k.asc".into())
    );
    assert_eq!(keys[1].media_type.as_deref(), Some("application/pgp-keys"));
}

/// Lines of `after` that are not in `before`, and the other way round.
fn diff(before: &str, after: &str) -> (Vec<String>, Vec<String>) {
    let split = |t: &str| -> Vec<String> {
        t.replace("\r\n ", "\u{0}")
            .split("\r\n")
            .map(str::to_owned)
            .collect()
    };
    let (b, a) = (split(before), split(after));
    let added = a.iter().filter(|l| !b.contains(l)).cloned().collect();
    let removed = b.iter().filter(|l| !a.contains(l)).cloned().collect();
    (added, removed)
}

#[test]
fn editors_with_the_same_values_change_nothing() {
    for (name, text) in corpus() {
        let mut card = p(&text);
        card.set_name(&card.name());
        card.set_emails(&card.emails());
        card.set_phones(&card.phones());
        card.set_addresses(&card.addresses());
        card.set_organization(card.organization().as_ref());
        card.set_title(card.title().as_deref());
        card.set_nickname(card.nickname().as_deref());
        card.set_birthday(card.birthday());
        card.set_note(card.note().as_deref());
        card.set_urls(&card.urls());
        card.set_categories(&card.categories());
        card.set_photo(card.photo());
        card.set_members(&card.members());
        card.set_kind(&card.kind());
        assert_eq!(card.to_text(), text, "{name}");
    }
}

#[test]
fn editors_touch_only_their_lines() {
    let mut card = p(APPLE);
    let mut emails = card.emails();
    emails[1].address = "ana@new.example".into();
    card.set_emails(&emails);
    let (added, removed) = diff(APPLE, &card.to_text());
    // A changed line is written from its fields: parameter names uppercase.
    assert_eq!(added, ["item2.EMAIL;TYPE=INTERNET:ana@new.example"]);
    assert_eq!(removed, ["item2.EMAIL;type=INTERNET:ana.garcia@else.net"]);

    // Removing an entry removes its group's label.
    let mut card = p(APPLE);
    let emails = card.emails();
    card.set_emails(&emails[..1]);
    let (added, removed) = diff(APPLE, &card.to_text());
    assert!(added.is_empty());
    assert_eq!(
        removed,
        [
            "item2.EMAIL;type=INTERNET:ana.garcia@else.net",
            "item2.X-ABLabel:_$!<Other>!$_"
        ]
    );

    // A new labelled entry in 3.0 gets a group of its own.
    let mut card = p(APPLE);
    let mut emails = card.emails();
    emails.push(Email {
        address: "x@y.example".into(),
        contexts: Contexts {
            private: true,
            ..Contexts::default()
        },
        label: Some("Club".into()),
        ..Email::default()
    });
    card.set_emails(&emails);
    let (added, removed) = diff(APPLE, &card.to_text());
    assert!(removed.is_empty());
    assert_eq!(
        added,
        [
            "item5.EMAIL;TYPE=INTERNET,HOME:x@y.example",
            "item5.X-ABLABEL:Club"
        ]
    );

    // Changing a label edits the group's label line only.
    let mut card = p(APPLE);
    let mut emails = card.emails();
    emails[1].label = Some("Private".into());
    card.set_emails(&emails);
    let (added, removed) = diff(APPLE, &card.to_text());
    assert_eq!(added, ["item2.X-ABLabel:Private"]);
    assert_eq!(removed, ["item2.X-ABLabel:_$!<Other>!$_"]);

    // 4.0: labels go to the LABEL parameter, pref to PREF.
    let mut card = p(THUNDERBIRD);
    let mut emails = card.emails();
    emails[1].label = Some("Office".into());
    emails[1].pref = Some(2);
    card.set_emails(&emails);
    let (added, removed) = diff(THUNDERBIRD, &card.to_text());
    assert_eq!(
        added,
        ["EMAIL;TYPE=work;PREF=2;LABEL=Office:bo.lind@work.example"]
    );
    assert_eq!(removed, ["EMAIL;TYPE=work:bo.lind@work.example"]);

    // Phones keep unknown parameters; 4.0 numbers that are tel URIs stay so.
    let mut card = p(THUNDERBIRD);
    let mut phones = card.phones();
    phones[1].number = "+46-8-999".into();
    card.set_phones(&phones);
    let (added, _) = diff(THUNDERBIRD, &card.to_text());
    assert_eq!(added, ["TEL;VALUE=uri;TYPE=work:tel:+46-8-999"]);

    let mut card = p(OUTLOOK);
    let mut phones = card.phones();
    phones.push(Phone {
        number: "+1 555 0199".into(),
        features: Features {
            fax: true,
            ..Features::default()
        },
        contexts: Contexts {
            work: true,
            ..Contexts::default()
        },
        ..Phone::default()
    });
    card.set_phones(&phones);
    let (added, removed) = diff(OUTLOOK, &card.to_text());
    assert!(removed.is_empty());
    assert_eq!(added, ["TEL;TYPE=FAX,WORK:+1 555 0199"]);

    // Single-value editors.
    let mut card = p(APPLE);
    card.set_title(Some("Director"));
    card.set_note(None);
    card.set_birthday(Some(PartialDate {
        year: Some(1990),
        month: Some(1),
        day: Some(2),
    }));
    card.set_organization(Some(&Org {
        name: "Other Ltd.".into(),
        units: vec![],
    }));
    card.set_categories(&["VIP".to_owned()]);
    let (added, removed) = diff(APPLE, &card.to_text());
    assert_eq!(
        added,
        [
            "ORG:Other Ltd.",
            "TITLE:Director",
            "BDAY:1990-01-02",
            "CATEGORIES:VIP"
        ]
    );
    assert_eq!(removed.len(), 4);

    // Birthdays without a year in each version.
    let mut card = p(THUNDERBIRD);
    card.set_birthday(Some(PartialDate {
        year: None,
        month: Some(12),
        day: Some(24),
    }));
    assert_eq!(card.value("BDAY"), Some("--1224"));
    let mut card = p(GOOGLE);
    card.set_birthday(Some(PartialDate {
        year: None,
        month: Some(12),
        day: Some(24),
    }));
    assert!(
        card.to_text()
            .contains("BDAY;X-APPLE-OMIT-YEAR=1604:1604-12-24\r\n")
    );
    assert_eq!(card.birthday().and_then(|d| d.month), Some(12));

    // Names.
    let mut card = p(APPLE);
    let mut name = card.name();
    name.components.retain(|c| c.kind != NameKind::Title);
    card.set_name(&name);
    let (added, removed) = diff(APPLE, &card.to_text());
    assert_eq!(added, ["N:García;Ana;María;;"]);
    assert_eq!(removed, ["N:García;Ana;María;Dr.;"]);
}

#[test]
fn groups_are_edited_in_their_own_form() {
    let mut apple = p(APPLE_GROUP);
    let mut members = apple.members();
    members.remove(0);
    members.push("urn:uuid:new".into());
    apple.set_members(&members);
    let (added, removed) = diff(APPLE_GROUP, &apple.to_text());
    assert_eq!(added, ["X-ADDRESSBOOKSERVER-MEMBER:urn:uuid:new"]);
    assert_eq!(removed.len(), 1);
    let mut davx = p(DAVX5_GROUP);
    davx.set_members(&["mailto:a@b.example".to_owned()]);
    assert_eq!(davx.members(), ["mailto:a@b.example"]);
    assert!(davx.to_text().contains("\r\nMEMBER:mailto:a@b.example\r\n"));

    let mut new = Card::new(Version::V3);
    new.set_kind(&Kind::Group);
    new.set_members(&["urn:uuid:1".to_owned()]);
    let text = new.to_text();
    assert!(text.contains("X-ADDRESSBOOKSERVER-KIND:group\r\n"));
    assert!(text.contains("X-ADDRESSBOOKSERVER-MEMBER:urn:uuid:1\r\n"));
    assert_eq!(p(&text).kind(), Kind::Group);
}

#[test]
fn new_cards_are_written_by_the_editors() {
    let mut card = Card::new(Version::V3);
    card.set_uid("urn:uuid:9b1c");
    card.set_name(&Name {
        full: None,
        components: vec![
            NameComponent {
                kind: NameKind::Given,
                value: "Bo".into(),
            },
            NameComponent {
                kind: NameKind::Surname,
                value: "Lind".into(),
            },
        ],
    });
    card.set_emails(&[Email {
        address: "bo@example.net".into(),
        pref: Some(1),
        ..Email::default()
    }]);
    card.set_photo(Some(Binary {
        media_type: Some("image/jpeg".into()),
        data: BinaryData::Inline(jpeg(10)),
    }));
    card.touch(1_795_860_000);
    let text = card.to_text();
    let again = p(&text);
    again.validate_stored().expect("valid");
    assert_eq!(again.uid(), Some("urn:uuid:9b1c"));
    assert_eq!(again.name().full.as_deref(), Some("Bo Lind"));
    assert_eq!(again.value("N"), Some("Lind;Bo;;;"));
    assert_eq!(again.emails()[0].pref, Some(1));
    assert!(text.contains("EMAIL;TYPE=INTERNET,pref:bo@example.net\r\n"));
    assert!(text.contains("PHOTO;ENCODING=b;TYPE=JPEG:"));
    assert_eq!(again.value("REV"), Some("20261128T100000Z"));
    assert_eq!(again.value("PRODID"), Some(PRODID));
}

#[test]
fn index_extracts_the_columns() {
    let index = p(APPLE).index();
    assert_eq!(
        index.uid.as_deref(),
        Some("5B2C9A1E-7D4F-4C1B-9E3A-0F6D2B8C1A11")
    );
    assert_eq!(index.display_name, "Ana María García");
    assert_eq!(index.sort_given, "ana garcia");
    assert_eq!(index.sort_surname, "garcia ana");
    assert_eq!(index.organization.as_deref(), Some("Example Ltd."));
    assert_eq!(index.emails, ["ana@example.org", "ana.garcia@else.net"]);
    for t in [
        "ana",
        "maria",
        "garcia",
        "example",
        "ltd",
        "sales",
        "ana@example.org",
        "34600000000",
    ] {
        assert!(
            index.tokens.contains(&t.to_owned()),
            "{t}: {:?}",
            index.tokens
        );
    }
    assert!(index.tokens.contains(&format!("{START}ana")));
    assert!(index.tokens.contains(&format!("{START}garcia")));
    assert!(!index.has_photo);
    assert!(index.members.is_empty());

    let group = p(APPLE_GROUP).index();
    assert_eq!(group.kind, Kind::Group);
    assert_eq!(group.sort_given, "friends");
    assert_eq!(group.members.len(), 2);

    // The preferred address comes first.
    let tb = "BEGIN:VCARD\r\nVERSION:4.0\r\nEMAIL:b@x.example\r\nEMAIL;PREF=1:A@X.example\r\nEND:VCARD\r\n";
    let index = p(tb).index();
    assert_eq!(index.emails, ["a@x.example", "b@x.example"]);
    // No FN: built from N, then ORG, then the address.
    assert_eq!(index.display_name, "a@x.example");
    let org = "BEGIN:VCARD\r\nVERSION:3.0\r\nORG:Acme\r\nX-ABShowAs:COMPANY\r\nEND:VCARD\r\n";
    let index = p(org).index();
    assert_eq!(index.display_name, "Acme");
    assert_eq!(index.kind, Kind::Org);
    let ja = "BEGIN:VCARD\r\nVERSION:4.0\r\nN;LANGUAGE=ja:山田;太郎;;;\r\nEND:VCARD\r\n";
    assert_eq!(p(ja).index().display_name, "山田 太郎");
    assert!(p(&apple_with_photo(10)).index().has_photo);
}

#[test]
fn folding_and_tokens() {
    assert_eq!(fold("García"), "garcia");
    assert_eq!(fold("GARCIA"), "garcia");
    assert_eq!(fold("Straße"), "strasse");
    assert_eq!(fold("STRAẞE"), "strasse");
    assert_eq!(fold("Ångström"), "angstrom");
    assert_eq!(fold("ﬁle"), "file");
    // Arabic: the vowel marks go.
    assert_eq!(fold("مُحَمَّد"), "محمد");
    assert_eq!(fold("東京"), "東京");
    assert_eq!(
        tokens(&["Jean-Luc O'Brien", "a.b, c"]),
        ["jean", "luc", "o", "brien", "a", "b", "c"]
    );

    let mut t = Tokens::new();
    t.display_name("山田太郎");
    t.email("Ana.Maria+news@Example.org");
    t.phone("+34 (600) 00-00");
    let list = t.finish();
    assert!(list.contains(&"山田太郎".to_owned()));
    assert!(list.contains(&"ana.maria+news@example.org".to_owned()));
    assert!(list.contains(&"ana.maria+news".to_owned()));
    assert!(list.contains(&"maria".to_owned()));
    assert!(list.contains(&"news".to_owned()));
    assert!(list.contains(&"346000000".to_owned()));

    let long = "x".repeat(100);
    let mut t = Tokens::new();
    t.words(&long, false);
    assert_eq!(t.finish()[0].chars().count(), MAX_TOKEN);
    let mut t = Tokens::new();
    for i in 0..300 {
        t.words(&format!("w{i}"), false);
    }
    assert_eq!(t.finish().len(), MAX_TOKENS);

    assert_eq!(query_terms("Gar"), ["gar"]);
    assert_eq!(query_terms("a"), [format!("{START}a")]);
    assert_eq!(query_terms("ana g"), ["ana", "g"]);
    assert_eq!(
        sort_keys(Some("Ana"), Some("García"), "x"),
        ("ana garcia".to_owned(), "garcia ana".to_owned())
    );
    assert_eq!(
        sort_keys(None, None, "Ćuk"),
        ("cuk".to_owned(), "cuk".to_owned())
    );
}

#[test]
fn image_types_by_magic() {
    assert_eq!(image_type(&jpeg(10)), Some("image/jpeg"));
    assert_eq!(image_type(b"\x89PNG\r\n\x1a\nxxxx"), Some("image/png"));
    assert_eq!(image_type(b"GIF89a...."), Some("image/gif"));
    assert_eq!(image_type(b"RIFF\0\0\0\0WEBPVP8 "), Some("image/webp"));
    assert_eq!(image_type(b"<svg xmlns"), None);
    assert_eq!(image_type(b""), None);
}

#[test]
fn imports_convert_vcard_21() {
    let file = format!("{V21}\r\n{APPLE}junk between cards\r\n{THUNDERBIRD}");
    let cards = parse_many(file.as_bytes(), &Limits::STORED, 10).expect("file");
    assert_eq!(cards.len(), 3);
    let first = cards[0].as_ref().expect("2.1 card");
    assert_eq!(first.version(), Version::V3);
    first.validate_stored().expect("valid");
    assert_eq!(first.name().full.as_deref(), Some("Jürgen Müller"));
    assert_eq!(first.name().of(NameKind::Surname), ["Müller"]);
    assert_eq!(
        first.note().as_deref(),
        Some("Line one\nLine two, with a comma and a soft break")
    );
    let phone = &first.phones()[0];
    assert!(phone.contexts.work && phone.features.voice);
    assert_eq!(first.emails()[0].pref, Some(1));
    assert_eq!(first.addresses()[0].locality, "Berlin");
    // The converted text parses as 3.0.
    let text = first.to_text();
    assert!(text.contains("VERSION:3.0\r\n"));
    assert!(text.contains("NOTE:Line one\\nLine two\\, with a comma and a soft break\r\n"));
    p(&text);
    assert_eq!(cards[1].as_ref().expect("apple").to_text(), APPLE);
    assert_eq!(cards[2].as_ref().expect("tb").to_text(), THUNDERBIRD);

    assert_eq!(
        parse_many(file.as_bytes(), &Limits::STORED, 2),
        Err(VCardError::TooManyCards)
    );
    // A broken card does not fail the others.
    let file = format!(
        "BEGIN:VCARD\r\nVERSION:3.0\r\nbroken\r\nEND:VCARD\r\n{APPLE}BEGIN:VCARD\r\nVERSION:3.0\r\nFN:cut"
    );
    let cards = parse_many(file.as_bytes(), &Limits::STORED, 10).expect("file");
    assert_eq!(cards.len(), 3);
    assert!(cards[0].is_err());
    assert!(cards[1].is_ok());
    assert_eq!(cards[2], Err(VCardError::NotOneCard));
    // Latin-1 files.
    let latin = b"BEGIN:VCARD\r\nVERSION:3.0\r\nFN:Jos\xe9\r\nEND:VCARD\r\n";
    let cards = parse_many(latin, &Limits::STORED, 10).expect("file");
    assert_eq!(
        cards[0].as_ref().expect("card").name().full.as_deref(),
        Some("José")
    );
    // 2.1 nested AGENT cards are dropped.
    let agent = "BEGIN:VCARD\r\nVERSION:2.1\r\nFN:Boss\r\nAGENT:\r\nBEGIN:VCARD\r\nVERSION:2.1\r\nFN:Assistant\r\nEND:VCARD\r\nEMAIL:boss@x.example\r\nEND:VCARD\r\n";
    let cards = parse_many(agent.as_bytes(), &Limits::STORED, 10).expect("file");
    assert_eq!(cards.len(), 1);
    let card = cards[0].as_ref().expect("card");
    assert_eq!(card.name().full.as_deref(), Some("Boss"));
    assert_eq!(card.emails()[0].address, "boss@x.example");
    assert!(
        parse_many(b"", &Limits::STORED, 10)
            .expect("empty")
            .is_empty()
    );
}

#[test]
fn only_keeps_the_asked_properties() {
    let card = p(APPLE).only(&["EMAIL".to_owned(), "tel".to_owned()]);
    let names: Vec<&str> = card.lines.iter().map(|l| l.name.as_str()).collect();
    assert_eq!(
        names,
        ["VERSION", "FN", "EMAIL", "EMAIL", "TEL", "TEL", "UID"]
    );
}

#[test]
fn parse_survives_mutations() {
    let started = std::time::Instant::now();
    let mut seed = 0x2545_f491_4f6c_dd1du64;
    let mut next = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        (seed % n as u64) as usize
    };
    let junk = [
        ";",
        ":",
        "\"",
        "\r\n",
        "\r\n ",
        "BEGIN:VCARD\r\n",
        "END:VCARD\r\n",
        "=",
        ",",
        "^",
        "\\",
        "item1.",
        "X-RUSTPOST-BLOB:0\r\n",
        "VERSION:2.1\r\n",
        "data:",
        "ENCODING=b;",
        "ñ",
        "=C3",
    ];
    let corpus: Vec<String> = corpus()
        .into_iter()
        .map(|(_, t)| t)
        .chain([V21.to_owned()])
        .collect();
    for round in 0..3000 {
        let mut text = corpus[round % corpus.len()].clone();
        for _ in 0..1 + next(6) {
            let mut at = next(text.len() + 1);
            while !text.is_char_boundary(at) {
                at -= 1;
            }
            match next(3) {
                0 => text.insert_str(at, junk[next(junk.len())]),
                1 => {
                    let mut end = (at + 1 + next(20)).min(text.len());
                    while !text.is_char_boundary(end) {
                        end -= 1;
                    }
                    text.replace_range(at..end, "");
                }
                _ => text.truncate(at),
            }
        }
        if let Ok(card) = parse(&text, &Limits::STORED) {
            let _ = card.validate_stored();
            let _ = card.index();
            let _ = card.emails();
            let _ = card.phones();
            let _ = card.addresses();
            let _ = card.photo();
            let _ = card.keys();
            let _ = card.birthday();
            let written = card.to_text();
            let again = parse(&written, &Limits::STORED).expect("written text parses");
            assert_eq!(again, card);
            let other = card.converted(match card.version() {
                Version::V3 => Version::V4,
                Version::V4 => Version::V3,
            });
            parse(&other.to_text(), &Limits::STORED).expect("converted text parses");
            // Stored cards never hold a client's placeholder line.
            if card.validate_stored().is_ok() {
                let mut stored = card.clone();
                let blobs = stored.extract_binaries(64);
                assert_eq!(Card::expand_binaries(&stored.to_text(), &blobs), written);
            }
        }
        let _ = parse_many(text.as_bytes(), &Limits::STORED, 10);
    }
    assert!(started.elapsed().as_secs() < 60);
}
