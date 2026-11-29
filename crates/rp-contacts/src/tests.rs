use super::*;
use crate::access::{Operation, check};
use rp_store::Store;
use rp_store_postgres::PostgresStore;

struct World {
    _dir: tempfile::TempDir,
    store: Arc<PostgresStore>,
    contacts: Contacts,
    ana: Account,
    bo: Account,
    cy: Account,
    /// In another organization.
    eve: Account,
}

async fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let org = store.create_org("example.org").await.unwrap();
    store.add_domain(org, "example.org").await.unwrap();
    let other = store.create_org("else.net").await.unwrap();
    store.add_domain(other, "else.net").await.unwrap();
    let ana = store
        .create_account(org, "ana@example.org", "Ana García")
        .await
        .unwrap();
    let bo = store
        .create_account(org, "bo@example.org", "Bo Lind")
        .await
        .unwrap();
    let cy = store
        .create_account(org, "cy@example.org", "Cy Twombly")
        .await
        .unwrap();
    let eve = store
        .create_account(other, "eve@else.net", "Eve Ruiz")
        .await
        .unwrap();
    let contacts = Contacts::new(
        store.clone() as Arc<dyn ContactStore>,
        Arc::new(rp_blob::FsBlobStore::new(dir.path())),
        Arc::new(rp_bus::LocalBus::new()),
        Config::default(),
    );
    World {
        _dir: dir,
        store,
        contacts,
        ana,
        bo,
        cy,
        eve,
    }
}

fn card(text: &str) -> Card {
    rp_vcard::parse(text, &rp_vcard::Limits::STORED).unwrap()
}

fn person(uid: &str, name: &str, email: &str) -> Card {
    card(&format!(
        "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:{uid}\r\nFN:{name}\r\nN:;{name};;;\r\nEMAIL;TYPE=INTERNET:{email}\r\nEND:VCARD\r\n"
    ))
}

async fn default_book(w: &World, account: &Account) -> BookView {
    let actor = Actor::new(account);
    w.contacts
        .books(&actor)
        .await
        .unwrap()
        .into_iter()
        .find(|b| b.is_default && b.owner == account.id)
        .unwrap()
}

#[test]
fn the_permission_table() {
    use Operation::*;
    let ok = |a: Option<Access>, op| check(a, op).is_ok();
    let forbidden = |a: Option<Access>, op| matches!(check(a, op), Err(ContactsError::Forbidden));
    let hidden = |a: Option<Access>, op| matches!(check(a, op), Err(ContactsError::NotFound));
    // (operation, owner, write sharee, read sharee) as in section 3.4.
    let table: [(Operation, bool, bool, bool); 5] = [
        (Read, true, true, true),
        (WriteCards, true, true, false),
        (ChangeOwnView, true, true, true),
        (ManageBook, true, false, false),
        (SetMeCard, true, false, false),
    ];
    for (op, owner, write, read) in table {
        assert_eq!(ok(Some(Access::Owner), op), owner, "{op:?} owner");
        assert_eq!(ok(Some(Access::Write), op), write, "{op:?} write");
        assert_eq!(ok(Some(Access::Read), op), read, "{op:?} read");
        if !write {
            assert!(forbidden(Some(Access::Write), op));
        }
        if !read {
            assert!(forbidden(Some(Access::Read), op));
        }
        assert!(hidden(None, op), "{op:?} stranger");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn sharing_applies_the_permissions() {
    let w = world().await;
    let (ana, bo, cy) = (Actor::new(&w.ana), Actor::new(&w.bo), Actor::new(&w.cy));
    let book = default_book(&w, &w.ana).await;
    w.contacts
        .put(
            &ana,
            w.ana.id,
            book.id,
            "a.vcf",
            person("a", "Ann", "ann@x.example"),
            Precondition::IfNoneMatch,
        )
        .await
        .unwrap();
    // A stranger sees nothing.
    assert!(matches!(
        w.contacts.book(&bo, w.ana.id, book.id).await,
        Err(ContactsError::NotFound)
    ));
    assert!(matches!(
        w.contacts.list(&bo, w.ana.id, book.id).await,
        Err(ContactsError::NotFound)
    ));
    w.contacts
        .share(&ana, book.id, w.bo.id, ShareAccess::Read)
        .await
        .unwrap();
    w.contacts
        .share(&ana, book.id, w.cy.id, ShareAccess::Write)
        .await
        .unwrap();
    assert!(matches!(
        w.contacts
            .share(&ana, book.id, w.ana.id, ShareAccess::Read)
            .await,
        Err(ContactsError::Refused(Refusal::ShareWithSelf))
    ));
    assert_eq!(
        w.contacts.list(&bo, w.ana.id, book.id).await.unwrap().len(),
        1
    );
    assert!(matches!(
        w.contacts
            .put(
                &bo,
                w.ana.id,
                book.id,
                "b.vcf",
                person("b", "B", "b@x.example"),
                Precondition::None
            )
            .await,
        Err(ContactsError::Forbidden)
    ));
    w.contacts
        .put(
            &cy,
            w.ana.id,
            book.id,
            "c.vcf",
            person("c", "C", "c@x.example"),
            Precondition::None,
        )
        .await
        .unwrap();
    // Ids are per account: Cy can only name a book of his own, here his
    // default book, which has the same id.
    assert!(matches!(
        w.contacts.destroy_book(&cy, book.id, true).await,
        Err(ContactsError::Refused(Refusal::DefaultBook))
    ));
    assert!(w.contacts.book(&ana, w.ana.id, book.id).await.is_ok());
    // A sharee renames its own copy; the owner's name stays.
    let renamed = w
        .contacts
        .update_book(
            &bo,
            w.ana.id,
            book.id,
            BookChange {
                name: Some(Some("Ana's".into())),
                ..BookChange::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(renamed.name, "Ana's");
    assert_eq!(
        w.contacts.book(&ana, w.ana.id, book.id).await.unwrap().name,
        "Contacts"
    );
    assert!(matches!(
        w.contacts
            .update_book(
                &bo,
                w.ana.id,
                book.id,
                BookChange {
                    description: Some(Some("x".into())),
                    ..BookChange::default()
                }
            )
            .await,
        Err(ContactsError::Forbidden)
    ));
    let owner_view = w.contacts.book(&ana, w.ana.id, book.id).await.unwrap();
    assert_eq!(owner_view.shares.len(), 2);
    assert_eq!(w.contacts.sharers(&bo).await.unwrap()[0].id, w.ana.id);
    // The me card is own books only.
    let c = w
        .contacts
        .card_by_name(&cy, w.ana.id, book.id, "c.vcf")
        .await
        .unwrap();
    assert!(w.contacts.set_me_card(&cy, Some(c.meta.id)).await.is_err());
    w.contacts.set_me_card(&ana, Some(c.meta.id)).await.unwrap();
    assert_eq!(
        w.contacts.me_card(&ana).await.unwrap().unwrap().id,
        c.meta.id
    );
    // Revoked: gone at once.
    w.contacts.unshare(&ana, book.id, w.bo.id).await.unwrap();
    assert!(matches!(
        w.contacts.list(&bo, w.ana.id, book.id).await,
        Err(ContactsError::NotFound)
    ));
}

#[tokio::test(flavor = "multi_thread")]
async fn cards_put_create_uid_rules_and_photos() {
    let w = world().await;
    let ana = Actor::new(&w.ana);
    let book = default_book(&w, &w.ana).await;
    let other = w
        .contacts
        .create_book(&ana, NewBook::named("Work"))
        .await
        .unwrap();
    assert_eq!(other.slug.len(), 36);
    let put = w
        .contacts
        .put(
            &ana,
            w.ana.id,
            book.id,
            "x.vcf",
            person("urn:uuid:1", "Ana", "ANA@x.example"),
            Precondition::IfNoneMatch,
        )
        .await
        .unwrap();
    assert!(put.created);
    assert_eq!(put.meta.primary_email.as_deref(), Some("ana@x.example"));
    match w
        .contacts
        .put(
            &ana,
            w.ana.id,
            other.id,
            "y.vcf",
            person("urn:uuid:1", "Dup", "d@x.example"),
            Precondition::None,
        )
        .await
    {
        Err(ContactsError::Refused(Refusal::UidConflict { existing })) => {
            assert_eq!(existing, put.meta.id.to_string())
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        w.contacts
            .put(
                &ana,
                w.ana.id,
                book.id,
                "x.vcf",
                person("urn:uuid:1", "Ana", "a@x.example"),
                Precondition::IfMatch("\"1-1\"".into())
            )
            .await,
        Err(ContactsError::PreconditionFailed)
    ));
    w.contacts
        .put(
            &ana,
            w.ana.id,
            book.id,
            "x.vcf",
            person("urn:uuid:1", "Ana", "a@x.example"),
            Precondition::IfMatch(put.meta.etag()),
        )
        .await
        .unwrap();
    // A card without a UID gets one from its name, not written into it.
    let no_uid = card("BEGIN:VCARD\r\nVERSION:3.0\r\nFN:No Uid\r\nEND:VCARD\r\n");
    let put = w
        .contacts
        .put(
            &ana,
            w.ana.id,
            book.id,
            "noid.vcf",
            no_uid.clone(),
            Precondition::None,
        )
        .await
        .unwrap();
    assert_eq!(put.meta.uid, "noid");
    let stored = w.contacts.card(&ana, w.ana.id, put.meta.id).await.unwrap();
    assert_eq!(stored.card.to_text(), no_uid.to_text());
    // JMAP create: a new UID and its resource name; a taken name gets -2.
    let mut fresh = Card::new(Version::V3);
    fresh.set_uid("urn:uuid:noid");
    let created = w
        .contacts
        .create(&ana, w.ana.id, book.id, fresh.clone())
        .await
        .unwrap();
    assert_eq!(created.meta.resource_name, "noid-2.vcf");
    let created = w
        .contacts
        .create(&ana, w.ana.id, book.id, Card::new(Version::V3))
        .await
        .unwrap();
    assert!(created.meta.uid.starts_with("urn:uuid:"));
    // A large photo goes to the blob store and comes back byte for byte.
    use base64::Engine;
    let photo: Vec<u8> = std::iter::once(0xffu8)
        .chain([0xd8, 0xff])
        .chain((0..30_000u32).map(|i| (i * 7) as u8))
        .collect();
    let b64 = base64::engine::general_purpose::STANDARD.encode(&photo);
    let mut folded = String::new();
    let line = format!("PHOTO;ENCODING=b;TYPE=JPEG:{b64}");
    for (i, chunk) in line.as_bytes().chunks(74).enumerate() {
        if i > 0 {
            folded.push_str("\r\n ");
        }
        folded.push_str(std::str::from_utf8(chunk).unwrap());
    }
    let text =
        format!("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:p\r\nFN:Pic\r\n{folded}\r\nEND:VCARD\r\n");
    let put = w
        .contacts
        .put(
            &ana,
            w.ana.id,
            book.id,
            "p.vcf",
            card(&text),
            Precondition::None,
        )
        .await
        .unwrap();
    assert!(put.meta.has_photo);
    assert_eq!(put.meta.size, text.len() as u64);
    let raw = w
        .store
        .card_by_name(w.ana.id, book.id, "p.vcf")
        .await
        .unwrap()
        .unwrap();
    assert!(raw.vcard.contains("X-RUSTPOST-BLOB:0"));
    assert_eq!(raw.blobs.len(), 1);
    let back = w.contacts.card(&ana, w.ana.id, put.meta.id).await.unwrap();
    assert_eq!(back.card.to_text(), text);
    assert!(matches!(
        w.contacts
            .put(
                &ana,
                w.ana.id,
                book.id,
                "r.vcf",
                card("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:r\r\nX-RUSTPOST-BLOB:0\r\nEND:VCARD\r\n"),
                Precondition::None
            )
            .await,
        Err(ContactsError::Invalid(VCardError::Reserved))
    ));
    // Export and import.
    let file = w.contacts.export(&ana, w.ana.id, book.id).await.unwrap();
    let report = w
        .contacts
        .import(&ana, w.ana.id, other.id, &file, OnDuplicate::Skip)
        .await
        .unwrap();
    let in_book = w
        .contacts
        .list(&ana, w.ana.id, book.id)
        .await
        .unwrap()
        .len();
    // The card without a UID gets a new one, so it is not a duplicate.
    assert_eq!(report.created.len(), 1);
    assert_eq!(report.skipped.len(), in_book - 1);
    let report = w
        .contacts
        .import(&ana, w.ana.id, other.id, &file, OnDuplicate::Copy)
        .await
        .unwrap();
    assert_eq!(report.created.len(), in_book);
    assert!(report.new_state > report.old_state);
    let report = w
        .contacts
        .import(&ana, w.ana.id, book.id, b"BEGIN:VCARD\r\nVERSION:2.1\r\nUID:p\r\nFN:Replaced\r\nEND:VCARD\r\nBEGIN:VCARD\r\nVERSION:9.9\r\nEND:VCARD\r\n", OnDuplicate::Replace)
        .await
        .unwrap();
    assert_eq!(report.created.len(), 1);
    assert_eq!(report.not_created.len(), 1);
    let replaced = w
        .contacts
        .card_by_name(&ana, w.ana.id, book.id, "p.vcf")
        .await
        .unwrap();
    assert_eq!(replaced.meta.display_name, "Replaced");
    // Moves stay within the owner.
    let moved = w
        .contacts
        .move_card(
            &ana,
            w.ana.id,
            book.id,
            "p.vcf",
            other.id,
            "moved.vcf",
            Precondition::None,
        )
        .await
        .unwrap();
    assert_eq!(moved.meta.book, other.id);
}

#[tokio::test(flavor = "multi_thread")]
async fn groups_resolve_their_members() {
    let w = world().await;
    let ana = Actor::new(&w.ana);
    let book = default_book(&w, &w.ana).await;
    let other = w
        .contacts
        .create_book(&ana, NewBook::named("Other"))
        .await
        .unwrap();
    let put = |book: AddressBookId, name: &str, c: Card| {
        let contacts = w.contacts.clone();
        let account = w.ana.clone();
        let name = name.to_owned();
        async move {
            contacts
                .put(
                    &Actor::new(&account),
                    account.id,
                    book,
                    &name,
                    c,
                    Precondition::None,
                )
                .await
                .unwrap()
        }
    };
    put(
        book.id,
        "a.vcf",
        person("urn:uuid:a", "Ann", "ann@x.example"),
    )
    .await;
    put(other.id, "b.vcf", person("b", "Ben", "ben@x.example")).await;
    put(
        book.id,
        "n.vcf",
        card("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:urn:uuid:n\r\nFN:No address\r\nEND:VCARD\r\n"),
    )
    .await;
    put(book.id, "g2.vcf", card("BEGIN:VCARD\r\nVERSION:4.0\r\nUID:urn:uuid:g2\r\nKIND:group\r\nFN:Inner\r\nEND:VCARD\r\n")).await;
    put(
        book.id,
        "carla.vcf",
        person("c", "Carla", "carla@x.example"),
    )
    .await;
    let group = card(
        "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:g\r\nFN:Team\r\nX-ADDRESSBOOKSERVER-KIND:group\r\n\
         X-ADDRESSBOOKSERVER-MEMBER:urn:uuid:a\r\nX-ADDRESSBOOKSERVER-MEMBER:urn:uuid:b\r\n\
         X-ADDRESSBOOKSERVER-MEMBER:urn:uuid:n\r\nX-ADDRESSBOOKSERVER-MEMBER:urn:uuid:g2\r\n\
         X-ADDRESSBOOKSERVER-MEMBER:urn:uuid:missing\r\nX-ADDRESSBOOKSERVER-MEMBER:mailto:Carla@x.example\r\n\
         X-ADDRESSBOOKSERVER-MEMBER:mailto:new@y.example\r\nX-ADDRESSBOOKSERVER-MEMBER:http://x\r\nEND:VCARD\r\n",
    );
    let g = put(book.id, "g.vcf", group).await;
    let expansion = w
        .contacts
        .expand_group(&ana, w.ana.id, g.meta.id)
        .await
        .unwrap();
    let emails: Vec<&str> = expansion.members.iter().map(|m| m.email.as_str()).collect();
    assert_eq!(
        emails,
        [
            "ann@x.example",
            "ben@x.example",
            "carla@x.example",
            "new@y.example"
        ]
    );
    assert_eq!(expansion.members[2].name.as_deref(), Some("Carla"));
    assert_eq!(expansion.members[3].card, None);
    // No address, a nested group, a missing UID and an unknown URI.
    assert_eq!(expansion.unresolved, 4);
    let a = w
        .contacts
        .card_by_name(&ana, w.ana.id, book.id, "a.vcf")
        .await
        .unwrap();
    assert!(matches!(
        w.contacts.expand_group(&ana, w.ana.id, a.meta.id).await,
        Err(ContactsError::Refused(Refusal::NotAGroup))
    ));
    // hasMember, the kind filter and the letter index.
    let page = w
        .contacts
        .query(
            &ana,
            w.ana.id,
            &CardQuery {
                filter: Some(CardFilter::HasMember("urn:uuid:a".into())),
                ..CardQuery::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(page.ids, [g.meta.id]);
    let letters = w
        .contacts
        .letters(&ana, w.ana.id, &[book.id, other.id], SortBy::Given)
        .await
        .unwrap();
    let names: Vec<&str> = letters.iter().map(|(l, _)| l.as_str()).collect();
    assert_eq!(names, ["A", "B", "C", "I", "N", "T"]);
    assert_eq!(letters[2], ("C".into(), 2));
}

/// A deterministic random source for the search test.
struct Rng(u64);

impl Rng {
    fn next(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn search_matches_a_naive_scan() {
    let w = world().await;
    let ana = Actor::new(&w.ana);
    let book = default_book(&w, &w.ana).await;
    let given = [
        "Ana", "Ángel", "Bea", "Björn", "Chloé", "Dmitri", "Élodie", "Fátima", "Jürgen", "Søren",
    ];
    let family = [
        "García", "Gómez", "Lind", "Müller", "O'Brien", "Petrov", "Smith", "Straße", "Núñez",
        "Van Dyke",
    ];
    let orgs = ["Acme", "Globex Corp", "Initech", "Umbrella"];
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let mut cards: Vec<(CardId, String, String, String)> = Vec::new();
    for i in 0..60 {
        let g = given[rng.next(given.len())];
        let f = family[rng.next(family.len())];
        let o = orgs[rng.next(orgs.len())];
        let email = format!(
            "{}.{}{i}@mail.example",
            rp_vcard::fold(g),
            rp_vcard::fold(f).replace([' ', '\''], "")
        );
        let text = format!(
            "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:u{i}\r\nFN:{g} {f}\r\nN:{f};{g};;;\r\nORG:{o}\r\nEMAIL:{email}\r\nEND:VCARD\r\n"
        );
        let put = w
            .contacts
            .put(
                &ana,
                w.ana.id,
                book.id,
                &format!("{i}.vcf"),
                card(&text),
                Precondition::None,
            )
            .await
            .unwrap();
        cards.push((put.meta.id, format!("{g} {f}"), o.to_owned(), email));
    }
    let words = |text: &str| rp_vcard::tokens(&[text]);
    let queries = [
        "gar",
        "GARCIA",
        "ana g",
        "bjorn",
        "strasse",
        "o'b",
        "van d",
        "jurgen mul",
        "acme",
        "globex",
        "petrov.",
        "an",
        "z",
        "mail.example",
        "fatima nunez",
    ];
    for q in queries {
        let page = w
            .contacts
            .query(
                &ana,
                w.ana.id,
                &CardQuery {
                    filter: Some(CardFilter::Text(q.into())),
                    limit: 500,
                    ..CardQuery::default()
                },
            )
            .await
            .unwrap();
        let mut got = page.ids.clone();
        got.sort();
        // The naive scan: every query word starts a word of the name,
        // organization or address pieces; one or two characters only match
        // the start of the name, the given name, the surname or an address.
        let short = rp_vcard::fold(q).trim().chars().count() <= 2;
        let mut want: Vec<CardId> = cards
            .iter()
            .filter(|(_, name, org, email)| {
                let (g, f) = name.split_once(' ').unwrap();
                let mut candidates: Vec<String> = Vec::new();
                if short {
                    candidates.extend(words(g).into_iter().take(1));
                    candidates.extend(words(f).into_iter().take(1));
                    candidates.extend(words(name).into_iter().take(1));
                    candidates.push(email.clone());
                    candidates.push(rp_vcard::fold(name));
                } else {
                    candidates.extend(words(name));
                    candidates.extend(words(org));
                    candidates.push(rp_vcard::fold(name));
                    candidates.push(email.clone());
                    let local = email.split('@').next().unwrap().to_owned();
                    candidates.extend(local.split(['.', '_', '-', '+']).map(str::to_owned));
                    candidates.push(local);
                }
                words(q)
                    .iter()
                    .all(|w| candidates.iter().any(|c| c.starts_with(w.as_str())))
            })
            .map(|(id, ..)| *id)
            .collect();
        want.sort();
        assert_eq!(got, want, "query {q:?}");
    }
    // Field-restricted filters.
    let only = |filter: CardFilter| {
        let contacts = w.contacts.clone();
        let account = w.ana.clone();
        async move {
            contacts
                .query(
                    &Actor::new(&account),
                    account.id,
                    &CardQuery {
                        filter: Some(filter),
                        limit: 500,
                        calculate_total: true,
                        ..CardQuery::default()
                    },
                )
                .await
                .unwrap()
                .total
                .unwrap()
        }
    };
    let acme = cards.iter().filter(|c| c.2 == "Acme").count() as u64;
    assert_eq!(only(CardFilter::Organization("acme".into())).await, acme);
    assert_eq!(only(CardFilter::Name("acme".into())).await, 0);
    let first = &cards[0].3;
    assert_eq!(only(CardFilter::Email(first.to_uppercase())).await, 1);
    assert_eq!(only(CardFilter::Email("zzz".into())).await, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn directory_visibility() {
    let w = world().await;
    let (ana, eve) = (Actor::new(&w.ana), Actor::new(&w.eve));
    assert_eq!(w.contacts.index_directory(500).await.unwrap(), 4);
    assert_eq!(
        w.contacts.index_directory(500).await.unwrap(),
        0,
        "idempotent"
    );
    let view = w.contacts.directory_view(&ana);
    let dir = w.contacts.directory();
    let text = |t: &str| Query {
        filter: Filter::Text(t.into()),
        sort: SortBy::Given,
        after: None,
    };
    let found = dir.search(&view, &text("bo"), 50).await.unwrap();
    assert_eq!(found.entries.len(), 1);
    assert_eq!(found.entries[0].emails, ["bo@example.org"]);
    assert_eq!(found.entries[0].organization, "example.org");
    // Another organization's users never appear.
    assert!(
        dir.search(&view, &text("eve"), 50)
            .await
            .unwrap()
            .entries
            .is_empty()
    );
    let eve_view = w.contacts.directory_view(&eve);
    assert_eq!(
        dir.search(&eve_view, &text("eve"), 50)
            .await
            .unwrap()
            .entries
            .len(),
        1
    );
    assert!(dir.entry_of(&eve_view, w.bo.id).await.unwrap().is_none());
    // Hidden and disabled entries disappear at once.
    let (token, _) = dir.state(w.ana.org_id).await.unwrap();
    w.store
        .update_account(
            w.bo.id,
            rp_store::AccountUpdate {
                directory: Some(rp_store::DirectoryUpdate {
                    hidden: Some(true),
                    ..Default::default()
                }),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    w.store
        .update_account(
            w.cy.id,
            rp_store::AccountUpdate {
                disabled: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    w.contacts.index_directory(500).await.unwrap();
    assert!(
        dir.search(&view, &text("bo"), 50)
            .await
            .unwrap()
            .entries
            .is_empty()
    );
    assert!(
        dir.search(&view, &text("cy"), 50)
            .await
            .unwrap()
            .entries
            .is_empty()
    );
    let (entries, total) = dir.window(&view, SortBy::Given, 0, 10).await.unwrap();
    assert_eq!((entries.len(), total), (1, 1));
    let changes = dir.changes(&view, Some(token), 100).await.unwrap();
    let mut removed = changes.removed.clone();
    removed.sort();
    let mut want = vec![format!("{}.vcf", w.bo.id), format!("{}.vcf", w.cy.id)];
    want.sort();
    assert_eq!(removed, want);
    // Filters: exact address, prefix, contains and an unindexable one (a
    // small directory scans everything).
    let q = |filter: Filter| Query {
        filter,
        sort: SortBy::Surname,
        after: None,
    };
    let by_email = dir
        .search(
            &view,
            &q(Filter::Equals(Field::Email, "ANA@example.org".into())),
            5,
        )
        .await
        .unwrap();
    assert_eq!(by_email.entries.len(), 1);
    let contains = dir
        .search(&view, &q(Filter::Contains(Field::Name, "arc".into())), 5)
        .await
        .unwrap();
    assert_eq!(contains.entries.len(), 1);
    let not = dir
        .search(
            &view,
            &q(Filter::Not(Box::new(Filter::Present(Field::Title)))),
            5,
        )
        .await
        .unwrap();
    assert_eq!(not.entries.len(), 1);
    // The anonymous view only takes an exact address.
    let public = View::PublicRestricted { org: w.ana.org_id };
    assert!(matches!(
        dir.search(&public, &text("ana"), 5).await,
        Err(ContactsError::Forbidden)
    ));
    assert_eq!(
        dir.search(
            &public,
            &q(Filter::Equals(Field::Email, "ana@example.org".into())),
            5
        )
        .await
        .unwrap()
        .entries
        .len(),
        1
    );
    // Generated cards and published keys.
    w.contacts
        .publish_directory_keys(
            &ana,
            vec![NewDirectoryKey {
                media_type: "application/pgp-keys".into(),
                data: vec![1, 2, 3],
            }],
        )
        .await
        .unwrap();
    let entry = dir.entry_of(&view, w.ana.id).await.unwrap().unwrap();
    let keys = dir.keys(w.ana.org_id, entry.id).await.unwrap();
    let v3 = dir.card(&entry, &keys, Version::V3).to_text();
    assert!(v3.contains("\r\nUID:urn:uuid:"));
    assert!(v3.contains("\r\nFN:Ana García\r\nN:;Ana García;;;\r\n"));
    assert!(v3.contains("\r\nEMAIL;TYPE=INTERNET,WORK,pref:ana@example.org\r\n"));
    assert!(v3.contains("\r\nKEY;ENCODING=b;TYPE=PGP-KEYS:AQID\r\n"));
    assert_eq!(
        dir.card(&entry, &keys, Version::V3).to_text(),
        v3,
        "deterministic"
    );
    let v4 = dir.card(&entry, &keys, Version::V4).to_text();
    assert!(v4.contains("\r\nKIND:individual\r\n"));
    assert!(v4.contains("\r\nEMAIL;TYPE=work;PREF=1:ana@example.org\r\n"));
    assert!(v4.contains("\r\nKEY:data:application/pgp-keys;base64,AQID\r\n"));
    rp_vcard::parse(&v3, &rp_vcard::Limits::STORED).unwrap();
    rp_vcard::parse(&v4, &rp_vcard::Limits::STORED).unwrap();
    // keys_for: a personal card's KEY, then the directory's.
    let book = default_book(&w, &w.ana).await;
    let with_key = card(
        "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:k\r\nFN:K\r\nEMAIL:ana@example.org\r\nKEY;ENCODING=b;TYPE=PGP-KEYS:mQ==\r\nEND:VCARD\r\n",
    );
    w.contacts
        .put(
            &ana,
            w.ana.id,
            book.id,
            "k.vcf",
            with_key,
            Precondition::None,
        )
        .await
        .unwrap();
    let found = w
        .contacts
        .keys_for(&ana, &["Ana@example.org".into(), "none@x.example".into()])
        .await
        .unwrap();
    assert_eq!(found[0].address, "ana@example.org");
    assert_eq!(found[0].keys.len(), 2);
    assert!(matches!(
        found[0].keys[0].source,
        KeySource::Personal { .. }
    ));
    assert_eq!(found[0].keys[0].data, BinaryData::Inline(vec![0x99]));
    assert_eq!(
        found[0].keys[1].source,
        KeySource::Directory { entry: entry.id }
    );
    assert!(found[1].keys.is_empty());
    // Eve, in another organization, finds no directory key for Ana.
    assert!(
        w.contacts
            .keys_for(&eve, &["ana@example.org".into()])
            .await
            .unwrap()[0]
            .keys
            .is_empty()
    );
}
