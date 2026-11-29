//! The JSContact projection of section 5.3 in both directions, on cards in
//! the style of each target client (written by hand from RFC 6350, RFC 2426
//! and the clients' documentation).

use super::*;
use rp_vcard::Limits;

const APPLE: &str = "BEGIN:VCARD\r\n\
VERSION:3.0\r\n\
PRODID:-//Apple Inc.//macOS 15.1//EN\r\n\
N:García;Ana;María;Dr.;\r\n\
FN:Ana García\r\n\
ORG:Example;Sales\r\n\
TITLE:Account manager\r\n\
item1.EMAIL;type=INTERNET;type=pref:ana@example.org\r\n\
item1.X-ABLabel:_$!<Other>!$_\r\n\
EMAIL;type=INTERNET;type=HOME:ana@home.example\r\n\
TEL;type=CELL;type=VOICE;type=pref:+34 600 000 000\r\n\
item2.ADR;type=WORK;type=pref:;;Gran Vía 1;Madrid;;28013;Spain\r\n\
item2.X-ABADR:es\r\n\
BDAY;X-APPLE-OMIT-YEAR=1604:1604-03-15\r\n\
NOTE:Met at the fair\\, 2026\r\n\
item3.URL;type=pref:https://example.org\r\n\
item3.X-ABLabel:_$!<HomePage>!$_\r\n\
CATEGORIES:clients,vip\r\n\
X-ABShowAs:PERSON\r\n\
X-SOCIALPROFILE;type=twitter:x-apple:ana\r\n\
UID:5B2F0C4E-1111-4A2B-9C3D-000000000001\r\n\
REV:2026-11-28T10:00:00Z\r\n\
END:VCARD\r\n";

const THUNDERBIRD: &str = "BEGIN:VCARD\r\n\
VERSION:4.0\r\n\
EMAIL;PREF=1;TYPE=work;PROP-ID=mail1:bo@example.net\r\n\
EMAIL;PROP-ID=mail2:bo@private.example\r\n\
FN:Bo Lind\r\n\
N:Lind;Bo;;;\r\n\
TEL;VALUE=TEXT;TYPE=home:+46 70 123 45 67\r\n\
BDAY;VALUE=DATE:--0315\r\n\
UID:0a2b9a3c-2222-4c1e-8f1a-000000000002\r\n\
X-MOZILLA-HTML:FALSE\r\n\
END:VCARD\r\n";

const DAVX5_GROUP: &str = "BEGIN:VCARD\r\n\
VERSION:4.0\r\n\
KIND:group\r\n\
FN:Analytics team\r\n\
MEMBER:urn:uuid:0a2b9a3c-2222-4c1e-8f1a-000000000002\r\n\
MEMBER:mailto:eva@example.org\r\n\
UID:9f9e0000-3333-4444-5555-000000000003\r\n\
PRODID:ez-vcard 0.12.1\r\n\
END:VCARD\r\n";

const APPLE_GROUP: &str = "BEGIN:VCARD\r\n\
VERSION:3.0\r\n\
PRODID:-//Apple Inc.//macOS 15.1//EN\r\n\
N:Friends\r\n\
FN:Friends\r\n\
X-ADDRESSBOOKSERVER-KIND:group\r\n\
X-ADDRESSBOOKSERVER-MEMBER:urn:uuid:5B2F0C4E-1111-4A2B-9C3D-000000000001\r\n\
UID:A1B2C3D4-4444-4444-4444-000000000004\r\n\
END:VCARD\r\n";

const OUTLOOK: &str = "BEGIN:VCARD\r\n\
VERSION:3.0\r\n\
UID:outlook-0005\r\n\
N:Ruiz;Carlos;;;\r\n\
FN:Carlos Ruiz\r\n\
EMAIL;TYPE=INTERNET,WORK:carlos@example.com\r\n\
TEL;TYPE=WORK,VOICE:+1 555 0100\r\n\
TEL;TYPE=FAX:+1 555 0101\r\n\
X-AIM:carlos.aim\r\n\
X-MS-OL-DESIGN;CHARSET=utf-8:<card/>\r\n\
END:VCARD\r\n";

fn parse(text: &str) -> Card {
    rp_vcard::parse(text, &Limits::STORED).unwrap()
}

fn facts(uid: &str) -> Facts<'_> {
    Facts {
        id: "N7".into(),
        book: "A1".into(),
        uid,
        created: Some(1_764_324_000),
        updated: 1_764_324_000,
        photo_blob: Some("Y7".into()),
    }
}

fn project(text: &str) -> Map<String, Value> {
    let card = parse(text);
    let uid = card.uid().unwrap_or("x").to_owned();
    to_json(&card, &facts(&uid))
}

/// Applies a JMAP patch the way `ContactCard/set` does and returns the text.
fn patched(text: &str, patch: Value) -> String {
    let mut card = parse(text);
    let changes = parse_changes(&patch, false).unwrap();
    apply(&mut card, &changes, None);
    card.to_text()
}

/// The lines of `after` that are not byte-identical lines of `before`.
fn changed_lines(before: &str, after: &str) -> Vec<String> {
    let old: Vec<&str> = before.split("\r\n").collect();
    after
        .split("\r\n")
        .filter(|l| !old.contains(l))
        .map(str::to_owned)
        .collect()
}

fn removed_lines(before: &str, after: &str) -> Vec<String> {
    changed_lines(after, before)
}

#[test]
fn an_apple_card_projects_every_property() {
    let c = project(APPLE);
    assert_eq!(c["@type"], "Card");
    assert_eq!(c["kind"], "individual");
    assert_eq!(c["uid"], "5B2F0C4E-1111-4A2B-9C3D-000000000001");
    assert_eq!(c["addressBookIds"], json!({ "A1": true }));
    assert_eq!(c["created"], "2025-11-28T10:00:00Z");
    assert_eq!(
        c["name"],
        json!({ "components": [
            { "kind": "title", "value": "Dr." }, { "kind": "given", "value": "Ana" },
            { "kind": "given2", "value": "María" }, { "kind": "surname", "value": "García" } ],
            "full": "Ana García", "isOrdered": false })
    );
    assert_eq!(
        c["organizations"],
        json!({ "o1": { "name": "Example", "units": [{ "name": "Sales" }] } })
    );
    assert_eq!(
        c["titles"],
        json!({ "t1": { "name": "Account manager", "kind": "title" } })
    );
    assert_eq!(
        c["emails"],
        json!({
            "e1": { "address": "ana@example.org", "pref": 1, "label": "Other" },
            "e2": { "address": "ana@home.example", "contexts": { "private": true } },
        })
    );
    assert_eq!(
        c["phones"],
        json!({ "p1": { "number": "+34 600 000 000",
            "features": { "mobile": true, "voice": true }, "pref": 1 } })
    );
    assert_eq!(
        c["addresses"]["a1"]["components"],
        json!([{ "kind": "name", "value": "Gran Vía 1" }, { "kind": "locality", "value": "Madrid" },
               { "kind": "postcode", "value": "28013" }, { "kind": "country", "value": "Spain" }])
    );
    assert_eq!(c["addresses"]["a1"]["countryCode"], "es");
    assert_eq!(c["addresses"]["a1"]["contexts"], json!({ "work": true }));
    assert_eq!(
        c["anniversaries"]["birth"]["date"],
        json!({ "@type": "PartialDate", "month": 3, "day": 15 })
    );
    assert_eq!(
        c["notes"],
        json!({ "n1": { "note": "Met at the fair, 2026" } })
    );
    assert_eq!(
        c["links"],
        json!({ "l1": { "uri": "https://example.org" } })
    );
    assert_eq!(c["keywords"], json!({ "clients": true, "vip": true }));
    assert_eq!(c["media"], Value::Null);
    assert_eq!(c["members"], Value::Null);
    assert_eq!(c["rustpost:hasKey"], false);
}

#[test]
fn map_keys_are_prop_ids_when_lines_have_them() {
    let c = project(THUNDERBIRD);
    let keys: Vec<&String> = c["emails"].as_object().unwrap().keys().collect();
    assert_eq!(keys, ["mail1", "mail2"]);
    assert_eq!(
        c["emails"]["mail1"],
        json!({ "address": "bo@example.net", "contexts": { "work": true }, "pref": 1 })
    );
    assert_eq!(c["phones"]["p1"]["contexts"], json!({ "private": true }));
    // A 4.0 birthday without a year.
    assert_eq!(
        c["anniversaries"]["birth"]["date"],
        json!({ "@type": "PartialDate", "month": 3, "day": 15 })
    );
}

#[test]
fn groups_show_members_in_either_form() {
    let g = project(DAVX5_GROUP);
    assert_eq!(g["kind"], "group");
    assert_eq!(
        g["members"],
        json!({ "urn:uuid:0a2b9a3c-2222-4c1e-8f1a-000000000002": true, "mailto:eva@example.org": true })
    );
    let a = project(APPLE_GROUP);
    assert_eq!(a["kind"], "group");
    assert_eq!(
        a["members"],
        json!({ "urn:uuid:5B2F0C4E-1111-4A2B-9C3D-000000000001": true })
    );
    assert_eq!(a["name"]["full"], "Friends");
}

#[test]
fn full_name_is_built_when_fn_is_missing() {
    let card =
        parse("BEGIN:VCARD\r\nVERSION:4.0\r\nN:Kovács;Anna;;;\r\nLANGUAGE:hu\r\nEND:VCARD\r\n");
    assert_eq!(full_name(&card, &card.name()), "Kovács Anna");
    let card = parse("BEGIN:VCARD\r\nVERSION:3.0\r\nN:Lind;Bo;;;\r\nEND:VCARD\r\n");
    assert_eq!(full_name(&card, &card.name()), "Bo Lind");
    let card = parse("BEGIN:VCARD\r\nVERSION:3.0\r\nORG:Acme;\r\nEND:VCARD\r\n");
    assert_eq!(full_name(&card, &card.name()), "Acme");
    let card = parse("BEGIN:VCARD\r\nVERSION:3.0\r\nEMAIL:x@y.test\r\nEND:VCARD\r\n");
    assert_eq!(full_name(&card, &card.name()), "x@y.test");
}

/// Every property of section 5.3, written and read back, in both versions.
#[test]
fn every_property_round_trips_through_both_versions() {
    let object = json!({
        "name": { "components": [{ "kind": "given", "value": "Bo" }, { "kind": "surname", "value": "Lind" },
                                 { "kind": "credential", "value": "PhD" }], "full": "Bo Lind" },
        "nicknames": { "k1": { "name": "Bobo" } },
        "organizations": { "o1": { "name": "Acme", "units": [{ "name": "Labs" }] } },
        "titles": { "t1": { "name": "Engineer", "kind": "title" } },
        "emails": {
            "e1": { "address": "bo@example.net", "contexts": { "work": true }, "pref": 1 },
            "e2": { "address": "bo@home.example", "contexts": { "private": true }, "label": "Old" },
        },
        "phones": { "p1": { "number": "+46 70 123 45 67", "features": { "mobile": true } },
                    "p2": { "number": "+46 8 000 00 00", "features": { "fax": true }, "contexts": { "work": true } } },
        "addresses": { "a1": { "components": [
            { "kind": "name", "value": "Storgatan 1" }, { "kind": "locality", "value": "Stockholm" },
            { "kind": "postcode", "value": "111 22" }, { "kind": "country", "value": "Sweden" }],
            "contexts": { "private": true } } },
        "anniversaries": { "birth": { "kind": "birth", "date": { "@type": "PartialDate", "year": 1990, "month": 3, "day": 15 } } },
        "notes": { "n1": { "note": "Line one\nline two; with, punctuation" } },
        "links": { "l1": { "uri": "https://lind.example" } },
        "keywords": { "friends": true, "work": true },
    });
    for version in [Version::V3, Version::V4] {
        let changes = parse_changes(&object, true).unwrap();
        let mut card = Card::new(version);
        card.set_uid("urn:uuid:1");
        apply(&mut card, &changes, None);
        let text = card.to_text();
        let reread = parse(&text);
        let json = to_json(&reread, &facts("urn:uuid:1"));
        for key in [
            "nicknames",
            "organizations",
            "titles",
            "emails",
            "phones",
            "notes",
            "links",
            "keywords",
        ] {
            assert_eq!(json[key], object[key], "{key} in {version}:\n{text}");
        }
        assert_eq!(json["name"]["full"], "Bo Lind");
        assert_eq!(
            json["name"]["components"], object["name"]["components"],
            "{text}"
        );
        assert_eq!(
            json["addresses"]["a1"]["components"],
            object["addresses"]["a1"]["components"]
        );
        assert_eq!(
            json["anniversaries"]["birth"]["date"],
            json!({ "@type": "PartialDate", "year": 1990, "month": 3, "day": 15 })
        );
        // Writing the same values again changes nothing.
        let mut again = reread.clone();
        apply(&mut again, &parse_changes(&object, true).unwrap(), None);
        assert_eq!(again.to_text(), text, "{version}");
    }
}

#[test]
fn a_birthday_without_a_year_in_each_version() {
    let patch = json!({ "anniversaries": { "birth": { "kind": "birth",
        "date": { "@type": "PartialDate", "month": 12, "day": 24 } } } });
    let v3 = patched(OUTLOOK, patch.clone());
    assert!(
        v3.contains("BDAY;X-APPLE-OMIT-YEAR=1604:1604-12-24\r\n"),
        "{v3}"
    );
    let v4 = patched(THUNDERBIRD, patch);
    assert!(v4.contains("BDAY:--1224\r\n"), "{v4}");
    for text in [v3, v4] {
        assert_eq!(
            project(&text)["anniversaries"]["birth"]["date"],
            json!({ "@type": "PartialDate", "month": 12, "day": 24 })
        );
    }
}

/// The projection rule: an update of one property rewrites only the lines
/// behind it, on cards in each client's style.
#[test]
fn an_update_leaves_every_other_line_byte_identical() {
    let cases: Vec<(&str, Value, &[&str])> = vec![
        (
            APPLE,
            json!({ "titles": { "t1": { "name": "Director" } } }),
            &["TITLE:Director"],
        ),
        (APPLE, json!({ "notes": null }), &[]),
        (
            THUNDERBIRD,
            json!({ "nicknames": { "k": { "name": "Bobbo" } } }),
            &["NICKNAME:Bobbo"],
        ),
        (
            OUTLOOK,
            json!({ "organizations": { "o": { "name": "Contoso" } } }),
            &["ORG:Contoso"],
        ),
        (
            DAVX5_GROUP,
            json!({ "keywords": { "team": true } }),
            &["CATEGORIES:team"],
        ),
    ];
    for (text, patch, added) in cases {
        let after = patched(text, patch.clone());
        let changed = changed_lines(text, &after);
        let expected: Vec<String> = added
            .iter()
            .map(|s| s.to_string())
            .chain([String::new()])
            .collect();
        let changed: Vec<String> = changed.into_iter().chain([String::new()]).collect();
        assert_eq!(
            &changed[..changed.len() - 1],
            &expected[..expected.len() - 1],
            "{patch}\n{after}"
        );
        for line in removed_lines(text, &after) {
            let top = patch.as_object().unwrap().keys().next().unwrap().as_str();
            let behind = match top {
                "titles" => "TITLE",
                "notes" => "NOTE",
                _ => "",
            };
            assert!(
                !behind.is_empty() && line.starts_with(behind),
                "{patch} removed {line:?}"
            );
        }
    }
}

#[test]
fn editing_one_email_keeps_the_other_and_its_apple_label() {
    // The webmail writes the map whole: the first entry unchanged, the
    // second edited.
    let patch = json!({ "emails": {
        "e1": { "address": "ana@example.org", "pref": 1, "label": "Other" },
        "e2": { "address": "ana@new.example", "contexts": { "private": true } },
    } });
    let after = patched(APPLE, patch);
    assert!(
        after.contains("\r\nitem1.EMAIL;type=INTERNET;type=pref:ana@example.org\r\n"),
        "{after}"
    );
    assert!(
        after.contains("\r\nitem1.X-ABLabel:_$!<Other>!$_\r\n"),
        "{after}"
    );
    assert!(!after.contains("ana@home.example"));
    let emails = project(&after)["emails"].clone();
    assert_eq!(emails["e2"]["address"], "ana@new.example");
    assert_eq!(emails["e2"]["contexts"], json!({ "private": true }));
    // Nothing outside EMAIL moved.
    for line in removed_lines(APPLE, &after) {
        assert!(line.starts_with("EMAIL"), "{line}");
    }
}

#[test]
fn members_and_keywords_take_patches() {
    let after = patched(
        APPLE_GROUP,
        json!({ "members/urn:uuid:new": true,
                "members/urn:uuid:5B2F0C4E-1111-4A2B-9C3D-000000000001": null }),
    );
    assert!(
        after.contains("X-ADDRESSBOOKSERVER-MEMBER:urn:uuid:new\r\n"),
        "{after}"
    );
    assert!(!after.contains("5B2F0C4E"));
    assert!(after.contains("X-ADDRESSBOOKSERVER-KIND:group\r\n"));
    assert!(!after.contains("\r\nMEMBER") && !after.contains("\r\nKIND"));
    let after = patched(
        DAVX5_GROUP,
        json!({ "members/mailto:carl@example.org": true }),
    );
    assert!(
        after.contains("MEMBER:mailto:carl@example.org\r\n"),
        "{after}"
    );
    let after = patched(APPLE, json!({ "keywords/vip": null, "keywords/new": true }));
    assert!(after.contains("CATEGORIES:clients,new\r\n"), "{after}");
}

#[test]
fn photos_are_written_inline_and_shown_by_blob() {
    let jpeg = [
        0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10, b'J', b'F', b'I', b'F', 0, 1,
    ];
    let photo = Binary {
        media_type: Some("image/jpeg".into()),
        data: BinaryData::Inline(jpeg.to_vec()),
    };
    let changes = parse_changes(&json!({ "media": { "photo": { "kind": "photo", "blobId": format!("U{}", "a".repeat(64)) } } }), false).unwrap();
    assert_eq!(
        changes.photo,
        Some(PhotoChange::Upload(format!("U{}", "a".repeat(64))))
    );
    for text in [OUTLOOK, THUNDERBIRD] {
        let mut card = parse(text);
        apply(&mut card, &changes, Some(Some(photo.clone())));
        let out = card.to_text();
        let json = project(&out);
        assert_eq!(
            json["media"],
            json!({ "photo": { "@type": "Media", "kind": "photo", "blobId": "Y7", "mediaType": "image/jpeg" } }),
            "{out}"
        );
        let mut card = parse(&out);
        apply(
            &mut card,
            &parse_changes(&json!({ "media": null }), false).unwrap(),
            Some(None),
        );
        assert!(!card.to_text().contains("PHOTO"));
    }
    // A remote photo is not shown.
    let remote = "BEGIN:VCARD\r\nVERSION:4.0\r\nFN:R\r\nPHOTO:https://tracker.example/p.jpg\r\nEND:VCARD\r\n";
    assert_eq!(project(remote)["media"], Value::Null);
}

#[test]
fn a_new_card_is_vcard_3_with_fn_and_n() {
    let changes = parse_changes(
        &json!({ "addressBookIds": { "A1": true }, "uid": "urn:uuid:abc",
                 "emails": { "x": { "address": "solo@example.net" } } }),
        true,
    )
    .unwrap();
    assert_eq!(changes.books, Some(SetChange::Replace(vec!["A1".into()])));
    let card = new_card("urn:uuid:abc", &changes, None, 1_764_324_000);
    let text = card.to_text();
    assert!(text.starts_with("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:urn:uuid:abc\r\nFN:solo@example.net\r\nN:;;;;\r\nPRODID:-//RustPost//Contacts//EN\r\n"), "{text}");
    assert!(text.contains("REV:20251128T100000Z\r\n"), "{text}");
    let group = parse_changes(
        &json!({ "kind": "group", "name": { "full": "Team" } }),
        true,
    )
    .unwrap();
    let text = new_card("g", &group, None, 0).to_text();
    assert!(
        text.contains("X-ADDRESSBOOKSERVER-KIND:group\r\n") && text.contains("FN:Team\r\n"),
        "{text}"
    );
}

#[test]
fn invalid_changes_name_the_property() {
    let property = |v: Value, creating: bool| {
        let error = parse_changes(&v, creating).unwrap_err();
        (
            error["type"].as_str().unwrap().to_owned(),
            error["properties"][0].as_str().map(str::to_owned),
        )
    };
    let invalid = |p: &str| ("invalidProperties".to_owned(), Some(p.to_owned()));
    assert_eq!(property(json!({ "uid": "x" }), false), invalid("uid"));
    assert_eq!(property(json!({ "kind": "group" }), false), invalid("kind"));
    assert_eq!(property(json!({ "kind": "org" }), true), invalid("kind"));
    assert_eq!(
        property(json!({ "created": "x" }), true),
        invalid("created")
    );
    assert_eq!(
        property(json!({ "cryptoKeys": {} }), true),
        invalid("cryptoKeys")
    );
    assert_eq!(
        property(
            json!({ "links": { "l": { "uri": "javascript:alert(1)" } } }),
            true
        ),
        invalid("links")
    );
    assert_eq!(
        property(
            json!({ "emails": { "e": { "contexts": { "work": true } } } }),
            true
        ),
        invalid("emails")
    );
    assert_eq!(
        property(
            json!({ "phones": { "p": { "number": "1", "features": { "telex": true } } } }),
            true
        ),
        invalid("phones")
    );
    assert_eq!(
        property(
            json!({ "anniversaries": { "w": { "kind": "wedding", "date": {} } } }),
            true
        ),
        invalid("anniversaries")
    );
    assert_eq!(
        property(
            json!({ "media": { "p": { "kind": "logo", "blobId": "U1" } } }),
            true
        ),
        invalid("media")
    );
    let many: Map<String, Value> = (0..21)
        .map(|n| (format!("e{n}"), json!({ "address": format!("{n}@x.test") })))
        .collect();
    assert_eq!(property(json!({ "emails": many }), true), invalid("emails"));
    let patch = |v: Value| property(v, false).0;
    assert_eq!(
        patch(json!({ "emails/e1": { "address": "a@b" } })),
        "invalidPatch"
    );
    assert_eq!(
        patch(json!({ "members": {}, "members/x": true })),
        "invalidPatch"
    );
    assert_eq!(patch(json!({ "keywords/x": false })), "invalidPatch");
}

#[test]
fn written_entries_follow_natural_key_order() {
    let emails: Map<String, Value> = (1..=12)
        .map(|n| (format!("e{n}"), json!({ "address": format!("{n}@x.test") })))
        .collect();
    let changes = parse_changes(&json!({ "emails": emails }), true).unwrap();
    let order: Vec<String> = changes
        .emails
        .unwrap()
        .into_iter()
        .map(|e| e.address)
        .collect();
    let expected: Vec<String> = (1..=12).map(|n| format!("{n}@x.test")).collect();
    assert_eq!(order, expected);
}
