//! Conformance of [`ContactStore`] on PostgreSQL (docs/contacts.md 9.1).

use super::*;
use crate::testing;
use rp_store::{AccountUpdate, Store};
use std::sync::Arc;

async fn setup() -> (Arc<PostgresStore>, OrgId, AccountId, AccountId) {
    let store = Arc::new(testing::store().await);
    let org = store.create_org("example.org").await.unwrap();
    store.add_domain(org, "example.org").await.unwrap();
    let ana = store
        .create_account(org, "ana@example.org", "Ana García")
        .await
        .unwrap();
    let bo = store
        .create_account(org, "bo@example.org", "Bo Lind")
        .await
        .unwrap();
    (store, org, ana.id, bo.id)
}

fn new_card(book: AddressBookId, name: &str, uid: &str) -> NewCard {
    NewCard {
        book_id: book,
        resource_name: name.into(),
        uid: uid.into(),
        version: "3.0".into(),
        vcard: format!("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:{uid}\r\nEND:VCARD\r\n"),
        size: 50,
        kind: "individual".into(),
        display_name: format!("Card {uid}"),
        sort_given: format!("card {uid}"),
        sort_surname: format!("card {uid}"),
        organization: None,
        emails: vec![format!("{uid}@x.example")],
        tokens: vec!["card".into(), uid.to_owned()],
        members: vec![],
        has_photo: false,
        has_key: false,
        blobs: vec![],
        now: 100,
    }
}

fn refusal<T: std::fmt::Debug>(result: ContactResult<T>) -> ContactRefusal {
    match result {
        Err(ContactStoreError::Refused(why)) => why,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

async fn default_book(store: &PostgresStore, owner: AccountId) -> AddressBookRecord {
    let all = store.books(owner).await.unwrap();
    assert!(all[0].is_default, "the default book is listed first");
    all.into_iter().next().unwrap()
}

async fn count(store: &PostgresStore, sql: &str, bind: &str) -> i64 {
    sqlx::query_scalar(sqlx::AssertSqlSafe(sql.to_owned()))
        .bind(bind.to_owned())
        .fetch_one(&store.pool)
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn new_accounts_get_a_book_and_a_directory_entry() {
    let (store, org, ana, _) = setup().await;
    let book = default_book(&store, ana).await;
    assert_eq!(
        (book.slug.as_str(), book.name.as_str()),
        ("default", "Contacts")
    );
    assert_eq!(store.state(ana, KIND_ADDRESS_BOOK).await.unwrap(), book.id);
    let states = store.contact_states(ana).await.unwrap();
    assert_eq!((states.address_book, states.contact_card), (book.id, 0));
    let entry = store
        .directory_entry_by_account(ana)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(entry.uid, format!("urn:uuid:{ana}"));
    assert_eq!(entry.emails, ["ana@example.org"]);
    assert!(entry.visible() && !entry.indexed);
    assert_eq!(entry.resource_name(), format!("{ana}.vcf"));
    let (seq, floor) = store.directory_state(org).await.unwrap().unwrap();
    assert_eq!((seq, floor), (2, 0));
    assert_eq!(store.directory_count(org).await.unwrap(), 2);
    assert_eq!(
        store.contact_account_addresses(ana).await.unwrap(),
        ["ana@example.org"]
    );
    assert_eq!(
        store.org_name(org).await.unwrap().as_deref(),
        Some("example.org")
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn books_lifecycle_and_limits() {
    let (store, _, ana, _) = setup().await;
    let new = |slug: &str| NewAddressBook {
        slug: slug.into(),
        name: slug.into(),
        description: Some("d".into()),
        sort_order: 1,
        now: 5,
    };
    let work = store.create_book(ana, new("work")).await.unwrap();
    assert_eq!(
        refusal(store.create_book(ana, new("work")).await),
        ContactRefusal::SlugTaken
    );
    let changed = store
        .update_book(
            ana,
            work.id,
            AddressBookUpdate {
                name: Some("Work".into()),
                description: Some(None),
                sort_order: Some(3),
            },
        )
        .await
        .unwrap();
    assert_eq!(changed.name, "Work");
    assert_eq!(changed.description, None);
    assert!(changed.modseq > work.modseq);
    assert_eq!(
        store.book_by_slug(ana, "work").await.unwrap().unwrap().name,
        "Work"
    );
    let home = default_book(&store, ana).await;
    assert_eq!(
        refusal(store.destroy_book(ana, home.id, true).await),
        ContactRefusal::DefaultBook
    );
    store
        .put_card(ana, new_card(work.id, "a.vcf", "a"), Expect::Absent)
        .await
        .unwrap();
    assert_eq!(
        refusal(store.destroy_book(ana, work.id, false).await),
        ContactRefusal::BookHasCards
    );
    store.set_default_book(ana, work.id).await.unwrap();
    assert_eq!(default_book(&store, ana).await.id, work.id);
    store.set_default_book(ana, home.id).await.unwrap();
    store.destroy_book(ana, work.id, true).await.unwrap();
    assert!(store.book(ana, work.id).await.unwrap().is_none());
    assert_eq!(
        count(
            &store,
            "SELECT COUNT(*) FROM contact_email WHERE account_id = $1",
            &ana.to_string()
        )
        .await,
        0
    );
    for i in 1..MAX_BOOKS {
        store.create_book(ana, new(&format!("b{i}"))).await.unwrap();
    }
    assert_eq!(
        refusal(store.create_book(ana, new("one-more")).await),
        ContactRefusal::TooManyBooks
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn cards_preconditions_and_uid_rules() {
    let (store, _, ana, _) = setup().await;
    let home = default_book(&store, ana).await;
    let other = store
        .create_book(
            ana,
            NewAddressBook {
                slug: "other".into(),
                name: "Other".into(),
                description: None,
                sort_order: 0,
                now: 1,
            },
        )
        .await
        .unwrap();
    let put = store
        .put_card(ana, new_card(home.id, "a.vcf", "a"), Expect::Absent)
        .await
        .unwrap();
    assert!(put.created);
    assert_eq!(put.meta.primary_email.as_deref(), Some("a@x.example"));
    assert_eq!(
        refusal(
            store
                .put_card(ana, new_card(home.id, "a.vcf", "a"), Expect::Absent)
                .await
        ),
        ContactRefusal::PreconditionFailed
    );
    // The same UID elsewhere in the account, in this book or another.
    for book in [home.id, other.id] {
        match refusal(
            store
                .put_card(ana, new_card(book, "dup.vcf", "a"), Expect::Any)
                .await,
        ) {
            ContactRefusal::UidConflict {
                id,
                book: b,
                resource_name,
            } => {
                assert_eq!(
                    (id, b, resource_name.as_str()),
                    (put.meta.id, home.id, "a.vcf")
                );
            }
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(
        refusal(
            store
                .put_card(ana, new_card(home.id, "a.vcf", "b"), Expect::Any)
                .await
        ),
        ContactRefusal::UidChanged
    );
    let expect = Expect::Version {
        id: put.meta.id,
        modseq: put.meta.modseq,
    };
    let mut changed = new_card(home.id, "a.vcf", "a");
    changed.emails = vec!["new@x.example".into(), "second@x.example".into()];
    let again = store.put_card(ana, changed, expect).await.unwrap();
    assert!(!again.created && again.meta.modseq > put.meta.modseq);
    assert_eq!(
        refusal(
            store
                .put_card(ana, new_card(home.id, "a.vcf", "a"), expect)
                .await
        ),
        ContactRefusal::PreconditionFailed
    );
    assert_eq!(
        store.card_emails(ana, &[put.meta.id]).await.unwrap(),
        [
            (put.meta.id, "new@x.example".to_owned()),
            (put.meta.id, "second@x.example".to_owned())
        ]
    );
    assert_eq!(
        store
            .cards_with_email(ana, &[home.id], "SECOND@x.example")
            .await
            .unwrap()
            .len(),
        1
    );
    assert!(
        store
            .cards_with_email(ana, &[other.id], "second@x.example")
            .await
            .unwrap()
            .is_empty()
    );
    let record = store
        .card_by_name(ana, home.id, "a.vcf")
        .await
        .unwrap()
        .unwrap();
    assert!(record.vcard.contains("UID:a"));
    assert_eq!(
        store
            .cards_by_names(ana, home.id, &["a.vcf".into(), "zz".into()])
            .await
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        store.cards_by_uids(ana, &["a".into()]).await.unwrap().len(),
        1
    );
    assert_eq!(
        store.cards_by_ids(ana, &[put.meta.id]).await.unwrap().len(),
        1
    );
    // Move keeps the id and the UID, and leaves a tombstone.
    let moved = store
        .move_card(ana, home.id, "a.vcf", other.id, "moved.vcf", Expect::Any, 7)
        .await
        .unwrap();
    assert_eq!((moved.id, moved.book_id), (put.meta.id, other.id));
    let changes = store
        .card_changes(ana, home.id, again.meta.modseq, 100)
        .await
        .unwrap();
    assert_eq!(changes.removed, ["a.vcf"]);
    store
        .put_card(ana, new_card(home.id, "taken.vcf", "t"), Expect::Absent)
        .await
        .unwrap();
    assert_eq!(
        refusal(
            store
                .move_card(
                    ana,
                    other.id,
                    "moved.vcf",
                    home.id,
                    "taken.vcf",
                    Expect::Any,
                    8
                )
                .await
        ),
        ContactRefusal::DestinationExists
    );
    // The me card.
    store.set_me_card(ana, Some(moved.id)).await.unwrap();
    assert_eq!(store.me_card(ana).await.unwrap().unwrap().id, moved.id);
    store.set_me_card(ana, None).await.unwrap();
    assert!(store.me_card(ana).await.unwrap().is_none());
    assert!(store.set_me_card(ana, Some(99_999)).await.is_err());
    store
        .delete_card(ana, other.id, "moved.vcf", Expect::Any, 9)
        .await
        .unwrap();
    assert!(store.card(ana, moved.id).await.unwrap().is_none());
    assert_eq!(count(&store, "SELECT COUNT(*) FROM contact_token WHERE account_id = $1 AND card_id IN (SELECT id FROM contact_card WHERE FALSE)", &ana.to_string()).await, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_if_match_puts_have_one_winner() {
    let (store, _, ana, _) = setup().await;
    let home = default_book(&store, ana).await;
    let meta = store
        .put_card(ana, new_card(home.id, "a.vcf", "a"), Expect::Absent)
        .await
        .unwrap()
        .meta;
    for _ in 0..5 {
        let current = store
            .card_by_name(ana, home.id, "a.vcf")
            .await
            .unwrap()
            .unwrap()
            .meta;
        let expect = Expect::Version {
            id: meta.id,
            modseq: current.modseq,
        };
        let tasks: Vec<_> = (0..3)
            .map(|i| {
                let store = store.clone();
                tokio::spawn(async move {
                    let mut card = new_card(home.id, "a.vcf", "a");
                    card.vcard = format!("writer {i}");
                    store.put_card(ana, card, expect).await
                })
            })
            .collect();
        let mut wins = 0;
        for task in tasks {
            match task.await.unwrap() {
                Ok(_) => wins += 1,
                Err(ContactStoreError::Refused(ContactRefusal::PreconditionFailed)) => {}
                Err(other) => panic!("{other:?}"),
            }
        }
        assert_eq!(wins, 1);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_puts_of_one_uid_create_one_card() {
    let (store, _, ana, _) = setup().await;
    let home = default_book(&store, ana).await;
    let tasks: Vec<_> = (0..6)
        .map(|i| {
            let store = store.clone();
            tokio::spawn(async move {
                store
                    .put_card(
                        ana,
                        new_card(home.id, &format!("{i}.vcf"), "same"),
                        Expect::Absent,
                    )
                    .await
            })
        })
        .collect();
    let mut created = 0;
    for task in tasks {
        match task.await.unwrap() {
            Ok(_) => created += 1,
            Err(ContactStoreError::Refused(ContactRefusal::UidConflict { .. })) => {}
            Err(other) => panic!("{other:?}"),
        }
    }
    assert_eq!(created, 1);
    assert_eq!(store.cards(ana, home.id).await.unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn changes_tombstones_and_floor() {
    let (store, _, ana, _) = setup().await;
    let home = default_book(&store, ana).await;
    for i in 0..5 {
        store
            .put_card(
                ana,
                new_card(home.id, &format!("{i}.vcf"), &format!("u{i}")),
                Expect::Absent,
            )
            .await
            .unwrap();
    }
    let all = store.card_changes(ana, home.id, 0, 100).await.unwrap();
    assert_eq!(all.changed.len(), 5);
    assert!(!all.more);
    let page = store.card_changes(ana, home.id, 0, 2).await.unwrap();
    assert!(page.more);
    assert_eq!(page.changed.len(), 2);
    let rest = store
        .card_changes(ana, home.id, page.token, 100)
        .await
        .unwrap();
    assert_eq!(rest.changed.len(), 3);
    let token = all.token;
    store
        .delete_card(ana, home.id, "1.vcf", Expect::Any, 1_000)
        .await
        .unwrap();
    store
        .delete_card(ana, home.id, "2.vcf", Expect::Any, 5_000)
        .await
        .unwrap();
    let after = store.card_changes(ana, home.id, token, 100).await.unwrap();
    assert_eq!(after.removed, ["1.vcf", "2.vcf"]);
    assert!(after.changed.is_empty());
    // A recreated name drops its tombstone.
    store
        .put_card(ana, new_card(home.id, "2.vcf", "again"), Expect::Absent)
        .await
        .unwrap();
    let after = store.card_changes(ana, home.id, token, 100).await.unwrap();
    assert_eq!(after.removed, ["1.vcf"]);
    assert_eq!(after.changed.len(), 1);
    assert_eq!(store.purge_contacts(2_000, 0).await.unwrap(), 1);
    let book = store.book(ana, home.id).await.unwrap().unwrap();
    assert!(book.tombstone_floor > token);
}

#[tokio::test(flavor = "multi_thread")]
async fn blob_references_count_up_and_down() {
    let (store, org, ana, _) = setup().await;
    let home = default_book(&store, ana).await;
    let blob = |hash: &str| NewCardBlob {
        hash: BlobHash(hash.into()),
        size: 9_000,
    };
    let refs = |hash: &'static str| {
        let store = store.clone();
        async move {
            let n: Option<i64> =
                sqlx::query_scalar("SELECT refs FROM blob WHERE org_id = $1 AND hash = $2")
                    .bind(org.to_string())
                    .bind(hash)
                    .fetch_optional(&store.pool)
                    .await
                    .unwrap();
            n.unwrap_or(0)
        }
    };
    let mut card = new_card(home.id, "a.vcf", "a");
    card.vcard = "BEGIN:VCARD\r\nX-RUSTPOST-BLOB:0\r\nEND:VCARD\r\n".into();
    card.blobs = vec![blob("h1")];
    store
        .put_card(ana, card.clone(), Expect::Absent)
        .await
        .unwrap();
    let mut second = new_card(home.id, "b.vcf", "b");
    second.vcard = card.vcard.clone();
    second.blobs = vec![blob("h1")];
    store.put_card(ana, second, Expect::Absent).await.unwrap();
    assert_eq!(refs("h1").await, 2);
    let record = store
        .card_by_name(ana, home.id, "a.vcf")
        .await
        .unwrap()
        .unwrap();
    assert_eq!(record.blobs, [BlobHash("h1".into())]);
    // Replacing swaps the reference.
    card.blobs = vec![blob("h2")];
    store.put_card(ana, card, Expect::Any).await.unwrap();
    assert_eq!((refs("h1").await, refs("h2").await), (1, 1));
    store
        .delete_card(ana, home.id, "b.vcf", Expect::Any, 1)
        .await
        .unwrap();
    assert_eq!(refs("h1").await, 0);
    let gc: Option<i64> =
        sqlx::query_scalar("SELECT gc_after FROM blob WHERE org_id = $1 AND hash = 'h1'")
            .bind(org.to_string())
            .fetch_one(&store.pool)
            .await
            .unwrap();
    assert!(gc.is_some(), "an unused blob is marked for collection");
    store.delete_account(ana).await.unwrap();
    assert_eq!(refs("h2").await, 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn queries_filters_sorts_and_initials() {
    let (store, _, ana, _) = setup().await;
    let home = default_book(&store, ana).await;
    let names = ["zoe", "ana", "bea", "1st", "ana2"];
    for (i, n) in names.iter().enumerate() {
        let mut card = new_card(home.id, &format!("{n}.vcf"), n);
        card.sort_given = (*n).into();
        card.sort_surname = format!("s{n}");
        card.tokens = vec![(*n).into(), format!("{}{n}", rp_tokens_start())];
        if i == 2 {
            card.kind = "group".into();
            card.members = vec!["urn:uuid:zoe".into()];
        }
        store.put_card(ana, card, Expect::Absent).await.unwrap();
    }
    let query = |filter: CardFilter, sort: CardSort, ascending: bool| CardQueryRecord {
        filter,
        sort,
        ascending,
        position: 0,
        limit: 100,
        calculate_total: true,
    };
    let ids_of = |page: CardQueryPage| page.ids;
    let all = ids_of(
        store
            .query_cards(
                ana,
                &query(CardFilter::InBook(home.id), CardSort::Given, true),
            )
            .await
            .unwrap(),
    );
    let metas = store.cards(ana, home.id).await.unwrap();
    let name_of = |id: CardId| metas.iter().find(|m| m.id == id).unwrap().uid.clone();
    let order: Vec<String> = all.iter().map(|&i| name_of(i)).collect();
    assert_eq!(order, ["1st", "ana", "ana2", "bea", "zoe"]);
    let page = store
        .query_cards(
            ana,
            &CardQueryRecord {
                position: 1,
                limit: 2,
                ..query(CardFilter::All(vec![]), CardSort::Given, false)
            },
        )
        .await
        .unwrap();
    assert_eq!(page.total, Some(5));
    assert_eq!(
        page.ids.iter().map(|&i| name_of(i)).collect::<Vec<_>>(),
        ["bea", "ana2"]
    );
    let text = store
        .query_cards(
            ana,
            &query(CardFilter::Tokens(vec!["an".into()]), CardSort::Given, true),
        )
        .await
        .unwrap();
    assert_eq!(text.total, Some(2));
    let filter = CardFilter::All(vec![
        CardFilter::Not(Box::new(CardFilter::Kind("group".into()))),
        CardFilter::Any(vec![
            CardFilter::Uid("zoe".into()),
            CardFilter::Email("bea@x.example".into()),
            CardFilter::EmailPrefix("1s".into()),
        ]),
    ]);
    let found = store
        .query_cards(ana, &query(filter, CardSort::Surname, true))
        .await
        .unwrap();
    assert_eq!(
        found.ids.iter().map(|&i| name_of(i)).collect::<Vec<_>>(),
        ["1st", "zoe"]
    );
    let members = store
        .query_cards(
            ana,
            &query(
                CardFilter::HasMember("urn:uuid:zoe".into()),
                CardSort::Created,
                true,
            ),
        )
        .await
        .unwrap();
    assert_eq!(
        members.ids.iter().map(|&i| name_of(i)).collect::<Vec<_>>(),
        ["bea"]
    );
    let initials = store
        .card_initials(ana, &[home.id], CardSort::Given)
        .await
        .unwrap();
    assert_eq!(
        initials,
        [
            ("1".into(), 1),
            ("a".into(), 2),
            ("b".into(), 1),
            ("z".into(), 1)
        ]
    );
}

fn rp_tokens_start() -> char {
    '\u{1}'
}

#[tokio::test(flavor = "multi_thread")]
async fn sharing_and_the_sharees_view() {
    let (store, _, ana, bo) = setup().await;
    let home = default_book(&store, ana).await;
    let before = store.state(bo, KIND_ADDRESS_BOOK_SHARE).await.unwrap();
    store
        .share_book(ana, home.id, bo, ACCESS_READ, 1)
        .await
        .unwrap();
    assert!(store.state(bo, KIND_ADDRESS_BOOK_SHARE).await.unwrap() > before);
    let shared = store.books_shared_with(bo).await.unwrap();
    assert_eq!(shared.len(), 1);
    assert_eq!(shared[0].owner.account.id, ana);
    assert_eq!(shared[0].share.access, ACCESS_READ);
    store
        .share_book(ana, home.id, bo, ACCESS_WRITE, 2)
        .await
        .unwrap();
    let shares = store.book_shares_by_owner(ana).await.unwrap();
    assert_eq!(shares.len(), 1);
    assert_eq!(shares[0].access, ACCESS_WRITE);
    assert_eq!(shares[0].grantee_login, "bo@example.org");
    let ctag = store.book(ana, home.id).await.unwrap().unwrap().modseq;
    store
        .update_book_share_view(
            ana,
            home.id,
            bo,
            BookShareViewUpdate {
                name: Some(Some("Ana's".into())),
                sort_order: Some(4),
                is_subscribed: Some(false),
            },
        )
        .await
        .unwrap();
    let view = &store.books_shared_with(bo).await.unwrap()[0].share;
    assert_eq!(
        (view.name.as_deref(), view.sort_order, view.is_subscribed),
        (Some("Ana's"), 4, false)
    );
    assert!(store.book(ana, home.id).await.unwrap().unwrap().modseq > ctag);
    assert!(store.unshare_book(ana, home.id, bo).await.unwrap());
    assert!(!store.unshare_book(ana, home.id, bo).await.unwrap());
    assert!(store.books_shared_with(bo).await.unwrap().is_empty());
    assert!(
        store
            .update_book_share_view(ana, home.id, bo, BookShareViewUpdate::default())
            .await
            .is_err()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn crossed_shares_do_not_deadlock() {
    let (store, _, ana, bo) = setup().await;
    let ana_home = default_book(&store, ana).await.id;
    let bo_home = default_book(&store, bo).await.id;
    let mut tasks = Vec::new();
    for i in 0..20 {
        let store = store.clone();
        tasks.push(tokio::spawn(async move {
            let access = if i % 4 < 2 { ACCESS_READ } else { ACCESS_WRITE };
            if i % 2 == 0 {
                store.share_book(ana, ana_home, bo, access, 1).await
            } else {
                store.share_book(bo, bo_home, ana, access, 1).await
            }
        }));
    }
    for task in tasks {
        task.await.unwrap().unwrap();
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn recent_recipients_are_counted_and_bounded() {
    let (store, _, ana, _) = setup().await;
    store
        .record_recipients(
            ana,
            &[
                ("Ivo@else.net".into(), Some("Ivo Petrov".into())),
                ("x@else.net".into(), None),
            ],
            10,
        )
        .await
        .unwrap();
    store
        .record_recipients(ana, &[("ivo@else.net".into(), None)], 20)
        .await
        .unwrap();
    let ivo = store
        .recent_by_addresses(ana, &["IVO@else.net".into()])
        .await
        .unwrap();
    assert_eq!(ivo.len(), 1);
    assert_eq!(
        (ivo[0].send_count, ivo[0].first_sent_at, ivo[0].last_sent_at),
        (2, 10, 20)
    );
    assert_eq!(ivo[0].name.as_deref(), Some("Ivo Petrov"));
    assert_eq!(
        store.recent_recipients(ana, "pet", 10).await.unwrap().len(),
        1
    );
    assert_eq!(
        store.recent_recipients(ana, "iv", 10).await.unwrap().len(),
        1
    );
    assert_eq!(store.recent_recipients(ana, "", 10).await.unwrap().len(), 2);
    let many: Vec<(String, Option<String>)> = (0..MAX_RECENT + 10)
        .map(|i| (format!("r{i}@else.net"), None))
        .collect();
    store.record_recipients(ana, &many, 30).await.unwrap();
    assert_eq!(
        store.recent_recipients(ana, "", 1_000).await.unwrap().len() as i64,
        MAX_RECENT
    );
    assert_eq!(
        store
            .forget_recent(ana, Some(&["r1@else.net".into()]))
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        store.forget_recent(ana, None).await.unwrap() as i64,
        MAX_RECENT - 1
    );
    store
        .record_recipients(ana, &[("old@else.net".into(), None)], 5)
        .await
        .unwrap();
    assert_eq!(store.purge_contacts(0, 6).await.unwrap(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_directory_follows_the_accounts() {
    let (store, org, ana, bo) = setup().await;
    let (start, _) = store.directory_state(org).await.unwrap().unwrap();
    store.add_address(ana, "sales@example.org").await.unwrap();
    store
        .update_account(
            ana,
            AccountUpdate {
                display_name: Some("Ana G.".into()),
                directory: Some(DirectoryUpdate {
                    title: Some(Some("Manager".into())),
                    surname: Some(Some("García".into())),
                    ..DirectoryUpdate::default()
                }),
                ..AccountUpdate::default()
            },
        )
        .await
        .unwrap();
    let entry = store
        .directory_entry_by_account(ana)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(entry.emails, ["ana@example.org", "sales@example.org"]);
    assert_eq!(entry.display_name, "Ana G.");
    assert_eq!(entry.fields.title.as_deref(), Some("Manager"));
    let info = store.account_info(ana).await.unwrap().unwrap();
    assert_eq!(info.directory.surname.as_deref(), Some("García"));
    let page = store.directory_changes(org, start, 100).await.unwrap();
    assert_eq!(page.changed.len(), 1);
    assert_eq!(page.token, start + 2);
    // Hidden and disabled entries look deleted to a syncing client.
    store
        .update_account(
            bo,
            AccountUpdate {
                disabled: Some(true),
                ..AccountUpdate::default()
            },
        )
        .await
        .unwrap();
    store
        .update_account(
            ana,
            AccountUpdate {
                directory: Some(DirectoryUpdate {
                    hidden: Some(true),
                    ..DirectoryUpdate::default()
                }),
                ..AccountUpdate::default()
            },
        )
        .await
        .unwrap();
    let page = store.directory_changes(org, start + 2, 100).await.unwrap();
    assert!(page.changed.is_empty());
    assert_eq!(page.removed.len(), 2);
    assert_eq!(store.directory_count(org).await.unwrap(), 0);
    store.delete_alias("sales@example.org").await.unwrap();
    assert_eq!(
        store
            .directory_entry_by_account(ana)
            .await
            .unwrap()
            .unwrap()
            .emails,
        ["ana@example.org"]
    );
    store
        .update_account(
            ana,
            AccountUpdate {
                directory: Some(DirectoryUpdate {
                    hidden: Some(false),
                    ..DirectoryUpdate::default()
                }),
                ..AccountUpdate::default()
            },
        )
        .await
        .unwrap();
    // The token job.
    let pending = store.unindexed_directory_entries(100).await.unwrap();
    assert_eq!(pending.len(), 2);
    let updates: Vec<DirectoryIndexUpdate> = pending
        .iter()
        .map(|e| DirectoryIndexUpdate {
            org_id: e.org_id,
            id: e.id,
            modseq: e.modseq,
            tokens: vec![e.display_name.to_lowercase()],
            sort_given: e.display_name.to_lowercase(),
            sort_surname: e.display_name.to_lowercase(),
        })
        .collect();
    assert_eq!(
        store
            .index_directory_entries(updates.clone())
            .await
            .unwrap(),
        2
    );
    assert!(
        store
            .unindexed_directory_entries(100)
            .await
            .unwrap()
            .is_empty()
    );
    let found = store
        .directory_token_search(org, &["ana".into()], 10)
        .await
        .unwrap();
    assert_eq!(found, [entry.id]);
    assert!(
        store
            .directory_token_search(org, &["bo".into()], 10)
            .await
            .unwrap()
            .is_empty(),
        "disabled"
    );
    assert_eq!(
        store
            .directory_by_email(org, "ANA@example.org")
            .await
            .unwrap(),
        [entry.id]
    );
    let (window, total) = store
        .directory_window(org, DirectorySort::Given, 0, 10)
        .await
        .unwrap();
    assert_eq!((window.len(), total), (1, 1));
    assert_eq!(
        store
            .directory_initials(org, DirectorySort::Surname)
            .await
            .unwrap(),
        [("a".into(), 1)]
    );
    // A stale index update is not written.
    let mut stale = updates[0].clone();
    stale.modseq -= 1;
    assert_eq!(store.index_directory_entries(vec![stale]).await.unwrap(), 0);
    // Keys.
    assert_eq!(
        refusal(
            store
                .set_directory_keys(
                    ana,
                    vec![("application/pgp-keys".into(), vec![0; 70_000])],
                    1
                )
                .await
        ),
        ContactRefusal::KeyTooLarge
    );
    assert_eq!(
        refusal(
            store
                .set_directory_keys(ana, vec![("a".into(), vec![1]); 5], 1)
                .await
        ),
        ContactRefusal::TooManyKeys
    );
    let before = store
        .directory_entry_by_account(ana)
        .await
        .unwrap()
        .unwrap()
        .modseq;
    store
        .set_directory_keys(ana, vec![("application/pgp-keys".into(), vec![1, 2, 3])], 1)
        .await
        .unwrap();
    let entry = store
        .directory_entry_by_account(ana)
        .await
        .unwrap()
        .unwrap();
    assert!(entry.has_keys && entry.modseq > before);
    assert_eq!(
        store.directory_keys(org, entry.id).await.unwrap()[0].data,
        [1, 2, 3]
    );
    assert_eq!(
        store
            .directory_entry_by_uid(org, &format!("urn:uuid:{ana}"))
            .await
            .unwrap()
            .unwrap()
            .id,
        entry.id
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn directory_changes_under_concurrency_are_never_lost() {
    let (store, org, ana, bo) = setup().await;
    let (start, _) = store.directory_state(org).await.unwrap().unwrap();
    let mut tasks = Vec::new();
    for i in 0..20 {
        let store = store.clone();
        let who = if i % 2 == 0 { ana } else { bo };
        tasks.push(tokio::spawn(async move {
            store
                .update_account(
                    who,
                    AccountUpdate {
                        display_name: Some(format!("name {i}")),
                        ..AccountUpdate::default()
                    },
                )
                .await
        }));
    }
    for task in tasks {
        task.await.unwrap().unwrap();
    }
    let (end, _) = store.directory_state(org).await.unwrap().unwrap();
    assert_eq!(end, start + 20);
    let entries = store
        .directory_entries(
            org,
            &[
                store
                    .directory_entry_by_account(ana)
                    .await
                    .unwrap()
                    .unwrap()
                    .id,
                store
                    .directory_entry_by_account(bo)
                    .await
                    .unwrap()
                    .unwrap()
                    .id,
            ],
        )
        .await
        .unwrap();
    let mut modseqs: Vec<Seq> = entries.iter().map(|e| e.modseq).collect();
    modseqs.sort();
    assert_eq!(modseqs.last(), Some(&end));
    assert!(modseqs[0] < modseqs[1], "strictly increasing");
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_an_account_leaves_no_contact_rows() {
    let (store, org, ana, bo) = setup().await;
    let home = default_book(&store, ana).await;
    let bo_home = default_book(&store, bo).await;
    let mut card = new_card(home.id, "a.vcf", "a");
    card.members = vec!["urn:uuid:b".into()];
    store.put_card(ana, card, Expect::Absent).await.unwrap();
    store
        .put_card(ana, new_card(home.id, "b.vcf", "b"), Expect::Absent)
        .await
        .unwrap();
    store
        .delete_card(ana, home.id, "b.vcf", Expect::Any, 1)
        .await
        .unwrap();
    store
        .share_book(ana, home.id, bo, ACCESS_READ, 1)
        .await
        .unwrap();
    store
        .share_book(bo, bo_home.id, ana, ACCESS_WRITE, 1)
        .await
        .unwrap();
    store
        .record_recipients(ana, &[("x@else.net".into(), None)], 1)
        .await
        .unwrap();
    store
        .set_directory_keys(ana, vec![("application/pgp-keys".into(), vec![1])], 1)
        .await
        .unwrap();
    let entry = store
        .directory_entry_by_account(ana)
        .await
        .unwrap()
        .unwrap();
    let bo_ctag = store.book(bo, bo_home.id).await.unwrap().unwrap().modseq;
    let bo_share_state = store.state(bo, KIND_ADDRESS_BOOK_SHARE).await.unwrap();
    let (seq, _) = store.directory_state(org).await.unwrap().unwrap();

    store.delete_account(ana).await.unwrap();
    for table in [
        "address_book",
        "contact_card",
        "contact_email",
        "contact_token",
        "contact_member",
        "contact_blob",
        "contact_tombstone",
        "recent_recipient",
    ] {
        let n = count(
            &store,
            &format!("SELECT COUNT(*) FROM {table} WHERE account_id = $1"),
            &ana.to_string(),
        )
        .await;
        assert_eq!(n, 0, "{table}");
    }
    let shares = count(
        &store,
        "SELECT COUNT(*) FROM address_book_share WHERE account_id = $1 OR grantee_id = $1",
        &ana.to_string(),
    )
    .await;
    assert_eq!(shares, 0);
    assert!(store.book(bo, bo_home.id).await.unwrap().unwrap().modseq > bo_ctag);
    assert!(store.state(bo, KIND_ADDRESS_BOOK_SHARE).await.unwrap() > bo_share_state);
    assert!(
        store
            .directory_entry_by_account(ana)
            .await
            .unwrap()
            .is_none()
    );
    for table in ["directory_key", "directory_token"] {
        let n: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT COUNT(*) FROM {table} WHERE org_id = $1 AND entry_id = $2"
        )))
        .bind(org.to_string())
        .bind(entry.id)
        .fetch_one(&store.pool)
        .await
        .unwrap();
        assert_eq!(n, 0, "{table}");
    }
    let page = store.directory_changes(org, seq, 100).await.unwrap();
    assert_eq!(page.removed, [format!("{ana}.vcf")]);
    assert_eq!(page.token, seq + 1);
}
