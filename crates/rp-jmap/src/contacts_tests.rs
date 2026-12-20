//! The JMAP contacts methods of docs/contacts.md section 5, end to end
//! through `api_in`.

use super::*;
use rp_blob::FsBlobStore;
use std::sync::Arc;

const USING: &[&str] = &[CORE, MAIL, CONTACTS, PRINCIPALS, RUSTPOST_CONTACTS];

struct Env {
    _dir: tempfile::TempDir,
    mail: Mail,
    contacts: rp_contacts::Contacts,
    ana: Account,
    eva: Account,
    bob: Account,
    /// In another organization.
    zoe: Account,
}

impl Env {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(rp_store_postgres::testing::store().await);
        let blobs: Arc<dyn rp_blob::BlobStore> =
            Arc::new(FsBlobStore::new(dir.path().join("blobs")));
        let bus: Arc<dyn rp_bus::Bus> = Arc::new(rp_bus::LocalBus::new());
        let contacts = rp_contacts::Contacts::new(
            store.clone() as Arc<dyn rp_store::ContactStore>,
            blobs.clone(),
            bus.clone(),
            rp_contacts::Config::default(),
        );
        let mail = Mail::with_bus(store.clone(), blobs, bus)
            .with_submit_observer(Arc::new(contacts.clone()));
        let org = mail.create_org("o").await.unwrap();
        mail.add_domain(org, "example.org").await.unwrap();
        let other = mail.create_org("p").await.unwrap();
        mail.add_domain(other, "other.test").await.unwrap();
        let user = |org, login: &'static str, name: &'static str| {
            let mail = mail.clone();
            async move {
                mail.create_user(org, login, name, rp_core::AccountId::generate().to_string())
                    .await
                    .unwrap()
            }
        };
        let ana = user(org, "ana@example.org", "Ana García").await;
        let eva = user(org, "eva@example.org", "Eva Ruiz").await;
        let bob = user(org, "bob@example.org", "Bob Lind").await;
        let zoe = user(other, "zoe@other.test", "Zoe Other").await;
        contacts.index_directory(500).await.unwrap();
        Self {
            _dir: dir,
            mail,
            contacts,
            ana,
            eva,
            bob,
            zoe,
        }
    }

    /// Hides or shows a user in the directory, as an administrator does,
    /// and lets the index job catch up.
    async fn set_hidden(&self, account: &Account, hidden: bool) {
        let update = rp_mail::admin::UserUpdate {
            directory: Some(rp_mail::admin::DirectoryUpdate {
                hidden: Some(hidden),
                ..Default::default()
            }),
            ..Default::default()
        };
        self.mail
            .update_user(None, account.id, update)
            .await
            .unwrap();
        self.contacts.index_directory(500).await.unwrap();
    }

    /// What a send records: the observer `submit_from` calls.
    async fn sent(&self, account: &Account, address: &str, name: Option<&str>) {
        use rp_mail::SubmitObserver;
        let recipient = rp_mail::SentRecipient {
            address: address.to_owned(),
            name: name.map(str::to_owned),
        };
        self.contacts.submitted(account, vec![recipient]).await;
    }

    fn domains(&self) -> Domains<'_> {
        Domains {
            crypto: None,
            calendars: None,
            contacts: Some(&self.contacts),
        }
    }

    async fn api(&self, account: &Account, calls: Value) -> Vec<Value> {
        let response = api_in(
            &self.mail,
            self.domains(),
            account,
            json!({ "using": USING, "methodCalls": calls }),
        )
        .await
        .unwrap();
        response["methodResponses"].as_array().unwrap().clone()
    }

    async fn call(&self, account: &Account, name: &str, mut args: Value) -> Value {
        if args.get("accountId").is_none() {
            args["accountId"] = json!(account.id.to_string());
        }
        let r = self.api(account, json!([[name, args, "c"]])).await;
        assert!(r[0][0] == name || r[0][0] == "error", "{}", r[0]);
        r[0][1].clone()
    }

    async fn default_book(&self, account: &Account) -> String {
        let r = self.call(account, "AddressBook/get", json!({})).await;
        r["list"]
            .as_array()
            .unwrap()
            .iter()
            .find(|b| b["isDefault"] == true)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn create(&self, account: &Account, card: Value) -> Value {
        let r = self
            .call(
                account,
                "ContactCard/set",
                json!({ "create": { "c": card } }),
            )
            .await;
        assert!(r["notCreated"].is_null(), "{r}");
        r["created"]["c"].clone()
    }

    async fn create_error(&self, account: &Account, args: Value) -> Value {
        let r = self.call(account, "ContactCard/set", args).await;
        assert!(r["created"].is_null() && r["updated"].is_null(), "{r}");
        let errors = r["notCreated"]
            .as_object()
            .or(r["notUpdated"].as_object())
            .or(r["notDestroyed"].as_object())
            .unwrap_or_else(|| panic!("{r}"));
        errors.values().next().unwrap().clone()
    }

    async fn query(&self, account: &Account, args: Value) -> Vec<String> {
        let r = self.call(account, "ContactCard/query", args).await;
        r["ids"]
            .as_array()
            .unwrap_or_else(|| panic!("{r}"))
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect()
    }

    async fn upload(&self, account: &Account, bytes: &[u8], media_type: &str) -> String {
        let mut writer = self.mail.upload_writer(account.org_id).await.unwrap();
        writer.write(bytes).await.unwrap();
        let (hash, size) = writer.finish().await.unwrap();
        let answer = upload(&self.mail, account, hash, media_type, size)
            .await
            .unwrap();
        answer["blobId"].as_str().unwrap().to_owned()
    }

    async fn put_vcard(&self, owner: &Account, text: &str) {
        let card = rp_vcard::parse(text, &rp_vcard::Limits::STORED).unwrap();
        let actor = rp_contacts::Actor { account: owner };
        let books = self.contacts.books_of(&actor, owner.id).await.unwrap();
        let book = books.iter().find(|b| b.is_default).unwrap().id;
        self.contacts
            .create(&actor, owner.id, book, card)
            .await
            .unwrap();
    }
}

fn person(book: &str, given: &str, surname: &str, email: &str) -> Value {
    json!({
        "addressBookIds": { book: true },
        "name": { "components": [{ "kind": "given", "value": given }, { "kind": "surname", "value": surname }] },
        "emails": { "e": { "address": email } },
    })
}

#[tokio::test(flavor = "multi_thread")]
async fn the_session_announces_contacts_the_directory_and_shared_accounts() {
    let env = Env::new().await;
    let s = session_in(&env.mail, env.domains(), &env.ana).await;
    let id = env.ana.id.to_string();
    for capability in [CONTACTS, RUSTPOST_CONTACTS, PRINCIPALS] {
        assert!(s["capabilities"][capability].is_object(), "{capability}");
        assert_eq!(s["primaryAccounts"][capability], id);
    }
    assert!(s["capabilities"].get(CALENDARS).is_none());
    let caps = &s["accounts"][&id]["accountCapabilities"];
    assert_eq!(
        caps[CONTACTS],
        json!({ "maxAddressBooksPerCard": 1, "mayCreateAddressBook": true })
    );
    let directory = format!("dir-{}", env.ana.org_id);
    assert_eq!(
        caps[RUSTPOST_CONTACTS],
        json!({ "directoryAccountId": directory, "maxPhotoSize": 262144, "maxImportSize": 5242880,
                "maxImportCards": 5000, "maxSuggestions": 20, "maxKeyAddresses": 100, "davUrl": "/dav/" })
    );
    assert_eq!(
        s["accounts"][&directory],
        json!({ "name": "Directory", "isPersonal": false, "isReadOnly": true,
                "accountCapabilities": { CONTACTS: { "maxAddressBooksPerCard": 1, "mayCreateAddressBook": false } } })
    );
    let before = s["state"].as_str().unwrap().to_owned();
    // Version, calendar shares, address book shares, attachment policies.
    assert_eq!(before.split('-').count(), 4, "{before}");

    // Eva shares her book with Ana, read only.
    let book = env.default_book(&env.eva).await;
    let r = env
        .call(
            &env.eva,
            "AddressBook/set",
            json!({ "update": { &book: {
            format!("shareWith/P{id}"): { "mayRead": true } } } }),
        )
        .await;
    assert_eq!(
        r["updated"][&book]["shareWith"][format!("P{id}")],
        json!({ "mayRead": true, "mayWrite": false, "mayShare": false, "mayDelete": false })
    );
    let s = session_in(&env.mail, env.domains(), &env.ana).await;
    assert_ne!(s["state"], before);
    let eva = env.eva.id.to_string();
    let shared = &s["accounts"][&eva];
    assert_eq!(shared["isPersonal"], false);
    assert_eq!(shared["isReadOnly"], true);
    assert_eq!(
        shared["accountCapabilities"][CONTACTS]["mayCreateAddressBook"],
        false
    );
    assert_eq!(
        shared["accountCapabilities"][PRINCIPALS_OWNER],
        json!({ "accountIdForPrincipal": eva, "principalId": format!("P{eva}") })
    );
    // Without contacts nothing of this exists.
    let plain = session(&env.mail, &env.ana).await;
    assert!(plain["capabilities"].get(CONTACTS).is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn methods_need_their_capability_and_accounts_are_checked() {
    let env = Env::new().await;
    let id = env.ana.id.to_string();
    let r = api_in(
        &env.mail,
        env.domains(),
        &env.ana,
        json!({ "using": [CORE, CONTACTS], "methodCalls": [
            ["Recipient/suggest", { "accountId": id, "text": "a" }, "0"],
            ["AddressBook/get", { "accountId": id }, "1"],
            ["Principal/query", { "accountId": id, "filter": { "text": "eva" } }, "2"],
        ] }),
    )
    .await
    .unwrap();
    let r = r["methodResponses"].as_array().unwrap();
    assert_eq!(r[0][1]["type"], "unknownMethod");
    assert_eq!(r[1][0], "AddressBook/get");
    assert_eq!(r[2][1]["type"], "unknownMethod");
    // Principals exist with contacts alone.
    let p = env
        .call(
            &env.ana,
            "Principal/query",
            json!({ "filter": { "text": "eva" } }),
        )
        .await;
    assert_eq!(p["ids"], json!([format!("P{}", env.eva.id)]));
    let p = env
        .call(
            &env.ana,
            "Principal/get",
            json!({ "ids": [format!("P{}", env.eva.id)] }),
        )
        .await;
    assert!(p["list"][0]["capabilities"][CONTACTS].is_object());
    // Another organization's directory does not exist for Ana; her own
    // answers only the read methods; a stranger's account is not found.
    let other = format!("dir-{}", env.zoe.org_id);
    let own_dir = format!("dir-{}", env.ana.org_id);
    let e = env
        .call(&env.ana, "ContactCard/query", json!({ "accountId": other }))
        .await;
    assert_eq!(e["type"], "accountNotFound");
    let e = env
        .call(
            &env.ana,
            "ContactGroup/expand",
            json!({ "accountId": own_dir, "id": "G1" }),
        )
        .await;
    assert_eq!(e["type"], "accountNotSupportedByMethod");
    let e = env
        .call(&env.ana, "Mailbox/get", json!({ "accountId": own_dir }))
        .await;
    assert_eq!(e["type"], "accountNotSupportedByMethod");
    let e = env
        .call(
            &env.ana,
            "AddressBook/get",
            json!({ "accountId": env.eva.id.to_string() }),
        )
        .await;
    assert_eq!(e["type"], "accountNotFound");
    for name in [
        "AddressBook/changes",
        "ContactCard/changes",
        "ContactCard/queryChanges",
    ] {
        let e = env.call(&env.ana, name, json!({ "sinceState": "1" })).await;
        assert_eq!(e["type"], "cannotCalculateChanges", "{name}");
    }
    let e = env.call(&env.ana, "ContactCard/copy", json!({})).await;
    assert_eq!(e["type"], "unknownMethod");
}

#[tokio::test(flavor = "multi_thread")]
async fn address_books_are_created_shared_and_destroyed() {
    let env = Env::new().await;
    let ana = env.ana.id.to_string();
    let eva_principal = format!("P{}", env.eva.id);
    let r = env
        .call(&env.ana, "AddressBook/set", json!({
            "create": { "b": { "name": "Suppliers", "shareWith": { &eva_principal: { "mayRead": true, "mayWrite": true } } },
                        "bad": { "name": "" }, "noname": {} },
        }))
        .await;
    let created = &r["created"]["b"];
    let book = created["id"].as_str().unwrap().to_owned();
    assert_eq!(created["isDefault"], false);
    assert_eq!(
        created["myRights"],
        json!({ "mayRead": true, "mayWrite": true, "mayShare": true, "mayDelete": true })
    );
    assert_eq!(r["notCreated"]["bad"]["type"], "invalidProperties");
    assert_eq!(r["notCreated"]["noname"]["properties"], json!(["name"]));
    assert_ne!(r["oldState"], r["newState"]);

    // Eva, a write sharee, sees it in Ana's account with her rights.
    let got = env
        .call(&env.eva, "AddressBook/get", json!({ "accountId": &ana }))
        .await;
    let shared = &got["list"][0];
    assert_eq!(shared["id"], book);
    assert_eq!(shared["shareWith"], Value::Null);
    assert_eq!(
        shared["myRights"],
        json!({ "mayRead": true, "mayWrite": true, "mayShare": false, "mayDelete": false })
    );
    // She renames her own copy and may not touch the description.
    let r = env
        .call(
            &env.eva,
            "AddressBook/set",
            json!({ "accountId": &ana,
            "update": { &book: { "name": "Ana's suppliers" } } }),
        )
        .await;
    assert!(r["updated"].as_object().unwrap().contains_key(&book), "{r}");
    let r = env
        .call(
            &env.eva,
            "AddressBook/set",
            json!({ "accountId": &ana,
            "update": { &book: { "description": "x" } }, "destroy": [&book] }),
        )
        .await;
    assert_eq!(r["notUpdated"][&book]["type"], "forbidden");
    assert_eq!(r["notDestroyed"][&book]["type"], "forbidden");
    let got = env
        .call(
            &env.eva,
            "AddressBook/get",
            json!({ "accountId": &ana, "ids": [&book] }),
        )
        .await;
    assert_eq!(got["list"][0]["name"], "Ana's suppliers");
    let got = env
        .call(
            &env.ana,
            "AddressBook/get",
            json!({ "ids": [&book, "A999"] }),
        )
        .await;
    assert_eq!(got["list"][0]["name"], "Suppliers");
    assert_eq!(got["notFound"], json!(["A999"]));
    assert_eq!(
        got["list"][0]["shareWith"],
        json!({ &eva_principal: { "mayRead": true, "mayWrite": true, "mayShare": false, "mayDelete": false } })
    );

    // Bad rights and sharing with oneself.
    let r = env
        .call(
            &env.ana,
            "AddressBook/set",
            json!({ "update": { &book: {
            format!("shareWith/P{ana}"): { "mayRead": true } } } }),
        )
        .await;
    assert_eq!(r["notUpdated"][&book]["properties"], json!(["shareWith"]));
    let r = env
        .call(
            &env.ana,
            "AddressBook/set",
            json!({ "update": { &book: {
            format!("shareWith/{eva_principal}"): { "mayRead": true, "mayShare": true } } } }),
        )
        .await;
    assert_eq!(r["notUpdated"][&book]["type"], "invalidProperties");

    // A book with a card is not destroyed without onDestroyRemoveContents.
    env.create(
        &env.ana,
        person(&book, "Sam", "Supplier", "sam@supply.test"),
    )
    .await;
    let default = env.default_book(&env.ana).await;
    let r = env
        .call(
            &env.ana,
            "AddressBook/set",
            json!({ "destroy": [&book, &default] }),
        )
        .await;
    assert_eq!(r["notDestroyed"][&book]["type"], "addressBookHasContents");
    assert_eq!(r["notDestroyed"][&default]["type"], "forbidden");
    let r = env
        .call(
            &env.ana,
            "AddressBook/set",
            json!({ "destroy": [&book], "onDestroyRemoveContents": true }),
        )
        .await;
    assert_eq!(r["destroyed"], json!([&book]));
    // ifInState.
    let e = env
        .call(
            &env.ana,
            "AddressBook/set",
            json!({ "ifInState": "nope", "create": {} }),
        )
        .await;
    assert_eq!(e["type"], "stateMismatch");
    // onSuccessSetIsDefault.
    let r = env
        .call(
            &env.ana,
            "AddressBook/set",
            json!({ "create": { "n": { "name": "New" } }, "onSuccessSetIsDefault": "#n" }),
        )
        .await;
    let new = r["created"]["n"]["id"].as_str().unwrap().to_owned();
    assert_eq!(env.default_book(&env.ana).await, new);
}

#[tokio::test(flavor = "multi_thread")]
async fn cards_are_created_read_updated_moved_and_destroyed() {
    let env = Env::new().await;
    let book = env.default_book(&env.ana).await;
    let jpeg = [
        0xFF, 0xD8, 0xFF, 0xE0, 0, 0x10, b'J', b'F', b'I', b'F', 0, 1, 2, 3,
    ];
    let photo = env.upload(&env.ana, &jpeg, "image/jpeg").await;
    let created = env
        .create(&env.ana, json!({
            "addressBookIds": { &book: true },
            "name": { "components": [{ "kind": "given", "value": "Bo" }, { "kind": "surname", "value": "Lind" }], "full": "Bo Lind" },
            "emails": { "x": { "address": "bo@example.net", "contexts": { "private": true } } },
            "phones": { "y": { "number": "+46 70 123 45 67", "features": { "mobile": true } } },
            "anniversaries": { "birth": { "kind": "birth", "date": { "@type": "PartialDate", "month": 3, "day": 15 } } },
            "media": { "photo": { "kind": "photo", "blobId": photo, "mediaType": "image/jpeg" } },
        }))
        .await;
    let id = created["id"].as_str().unwrap().to_owned();
    assert!(created["uid"].as_str().unwrap().starts_with("urn:uuid:"));
    assert_eq!(
        created["emails"],
        json!({ "e1": { "address": "bo@example.net", "contexts": { "private": true } } })
    );
    assert_eq!(
        created["phones"],
        json!({ "p1": { "number": "+46 70 123 45 67", "features": { "mobile": true } } })
    );
    assert_eq!(created["addresses"], json!({}));
    assert_eq!(created["links"], json!({}));
    let number = &id[1..];
    assert_eq!(
        created["media"],
        json!({ "photo": { "@type": "Media", "kind": "photo", "blobId": format!("Y{number}"), "mediaType": "image/jpeg" } })
    );
    // The photo downloads as it was uploaded; the card as vCard 3.0.
    let ana = env.ana.id.to_string();
    let blob = download_in(
        &env.mail,
        env.domains(),
        &env.ana,
        &ana,
        &format!("Y{number}"),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        (blob.bytes.as_slice(), blob.content_type.as_str()),
        (&jpeg[..], "image/jpeg")
    );
    let vcf = download_in(
        &env.mail,
        env.domains(),
        &env.ana,
        &ana,
        &format!("X{number}"),
    )
    .await
    .unwrap()
    .unwrap();
    let text = String::from_utf8(vcf.bytes).unwrap();
    assert!(
        text.starts_with("BEGIN:VCARD\r\nVERSION:3.0\r\n") && text.contains("FN:Bo Lind\r\n"),
        "{text}"
    );
    assert_eq!(vcf.content_type, "text/vcard; charset=utf-8");
    let book_number = &book[1..];
    let all = download_in(
        &env.mail,
        env.domains(),
        &env.ana,
        &ana,
        &format!("XA{book_number}"),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(String::from_utf8(all.bytes).unwrap().contains("FN:Bo Lind"));
    // Other users get nothing.
    assert!(
        download_in(
            &env.mail,
            env.domains(),
            &env.eva,
            &ana,
            &format!("X{number}")
        )
        .await
        .unwrap()
        .is_none()
    );

    let got = env
        .call(
            &env.ana,
            "ContactCard/get",
            json!({ "ids": [&id, "N1"], "properties": ["name", "anniversaries"] }),
        )
        .await;
    let card = &got["list"][0];
    assert_eq!(card["id"], id);
    assert_eq!(card["name"]["full"], "Bo Lind");
    assert_eq!(
        card["anniversaries"]["birth"]["date"],
        json!({ "@type": "PartialDate", "month": 3, "day": 15 })
    );
    assert!(card.get("emails").is_none());
    assert_eq!(got["notFound"], json!(["N1"]));
    let e = env
        .call(
            &env.ana,
            "ContactCard/get",
            json!({ "properties": ["cryptoKeys"] }),
        )
        .await;
    assert_eq!(e["type"], "invalidArguments");

    // Update, then move to another book of the account.
    let r = env
        .call(
            &env.ana,
            "AddressBook/set",
            json!({ "create": { "b": { "name": "Work" } } }),
        )
        .await;
    let work = r["created"]["b"]["id"].as_str().unwrap().to_owned();
    let r = env
        .call(
            &env.ana,
            "ContactCard/set",
            json!({ "update": { &id: {
            "titles": { "t": { "name": "Engineer" } },
            format!("addressBookIds/{book}"): null, format!("addressBookIds/{work}"): true,
            "keywords/friends": true } } }),
        )
        .await;
    assert!(r["updated"][&id]["updated"].is_string(), "{r}");
    let card = &env
        .call(&env.ana, "ContactCard/get", json!({ "ids": [&id] }))
        .await["list"][0];
    assert_eq!(card["addressBookIds"], json!({ &work: true }));
    assert_eq!(card["titles"]["t1"]["name"], "Engineer");
    assert_eq!(card["keywords"], json!({ "friends": true }));
    assert_eq!(card["emails"]["e1"]["address"], "bo@example.net");
    // Remove the photo; destroy.
    env.call(
        &env.ana,
        "ContactCard/set",
        json!({ "update": { &id: { "media": null } } }),
    )
    .await;
    let card = &env
        .call(&env.ana, "ContactCard/get", json!({ "ids": [&id] }))
        .await["list"][0];
    assert_eq!(card["media"], Value::Null);
    let r = env
        .call(
            &env.ana,
            "ContactCard/set",
            json!({ "destroy": [&id, "N424242"] }),
        )
        .await;
    assert_eq!(r["destroyed"], json!([&id]));
    assert_eq!(r["notDestroyed"]["N424242"]["type"], "notFound");
}

#[tokio::test(flavor = "multi_thread")]
async fn every_set_error() {
    let env = Env::new().await;
    let book = env.default_book(&env.ana).await;
    let one = env
        .create(
            &env.ana,
            json!({ "addressBookIds": { &book: true }, "uid": "fixed-uid",
        "name": { "full": "One" } }),
        )
        .await;
    let one = one["id"].as_str().unwrap().to_owned();
    // alreadyExists with existingId.
    let e = env
        .create_error(&env.ana, json!({ "create": { "c": { "addressBookIds": { &book: true }, "uid": "fixed-uid", "name": { "full": "Two" } } } }))
        .await;
    assert_eq!(
        (e["type"].as_str(), e["existingId"].as_str()),
        (Some("alreadyExists"), Some(one.as_str()))
    );
    // invalidProperties: nothing that names the card; two books; a group without a name.
    let e = env
        .create_error(
            &env.ana,
            json!({ "create": { "c": { "addressBookIds": { &book: true } } } }),
        )
        .await;
    assert_eq!(e["type"], "invalidProperties");
    let e = env.create_error(&env.ana, json!({ "create": { "c": { "addressBookIds": { &book: true, "A2": true }, "name": { "full": "x" } } } })).await;
    assert_eq!(e["properties"], json!(["addressBookIds"]));
    let e = env
        .create_error(
            &env.ana,
            json!({ "create": { "c": { "addressBookIds": { &book: true }, "kind": "group" } } }),
        )
        .await;
    assert_eq!(e["type"], "invalidProperties");
    // invalidProperties on immutables; invalidPatch on deep paths.
    let e = env
        .create_error(&env.ana, json!({ "update": { &one: { "uid": "other" } } }))
        .await;
    assert_eq!(e["properties"], json!(["uid"]));
    let e = env
        .create_error(
            &env.ana,
            json!({ "update": { &one: { "name/full": "x" } } }),
        )
        .await;
    assert_eq!(e["type"], "invalidPatch");
    // Members only on groups, and only cards of the same book.
    let e = env
        .create_error(
            &env.ana,
            json!({ "update": { &one: { "members/fixed-uid": true } } }),
        )
        .await;
    assert_eq!(e["properties"], json!(["members"]));
    let group = env
        .create(
            &env.ana,
            json!({ "addressBookIds": { &book: true }, "kind": "group", "name": { "full": "Team" },
        "members": { "fixed-uid": true, "mailto:x@y.test": true } }),
        )
        .await;
    let group = group["id"].as_str().unwrap().to_owned();
    let e = env
        .create_error(
            &env.ana,
            json!({ "update": { &group: { "members/nobody": true } } }),
        )
        .await;
    assert_eq!(e["properties"], json!(["members"]));
    // tooLarge and invalidProperties photos.
    let big = env
        .upload(&env.ana, &vec![0xFF; 300 * 1024], "image/jpeg")
        .await;
    let e = env
        .create_error(
            &env.ana,
            json!({ "update": { &one: { "media": { "p": { "kind": "photo", "blobId": big } } } } }),
        )
        .await;
    assert_eq!(e["type"], "tooLarge");
    let svg = env
        .upload(
            &env.ana,
            b"<svg xmlns='http://www.w3.org/2000/svg'/>",
            "image/svg+xml",
        )
        .await;
    let e = env
        .create_error(
            &env.ana,
            json!({ "update": { &one: { "media": { "p": { "kind": "photo", "blobId": svg } } } } }),
        )
        .await;
    assert_eq!(e["properties"], json!(["media"]));
    // notFound.
    let e = env
        .create_error(
            &env.ana,
            json!({ "update": { "N999999": { "notes": null } } }),
        )
        .await;
    assert_eq!(e["type"], "notFound");
    // forbidden: a read-only share, and the directory.
    let ana_principal = format!("P{}", env.ana.id);
    let eva_book = env.default_book(&env.eva).await;
    env.call(&env.eva, "AddressBook/set", json!({ "update": { &eva_book: { format!("shareWith/{ana_principal}"): { "mayRead": true } } } })).await;
    let eva = env.eva.id.to_string();
    let e = env.create_error(&env.ana, json!({ "accountId": &eva, "create": { "c": person(&eva_book, "X", "Y", "x@y.test") } })).await;
    assert_eq!(e["type"], "forbidden");
    let dir = format!("dir-{}", env.ana.org_id);
    let e = env
        .create_error(
            &env.ana,
            json!({ "accountId": &dir, "create": { "c": person("AD", "X", "Y", "x@y.test") } }),
        )
        .await;
    assert_eq!(e["type"], "forbidden");
    let r = env
        .call(
            &env.ana,
            "AddressBook/set",
            json!({ "accountId": &dir, "destroy": ["AD"] }),
        )
        .await;
    assert_eq!(r["notDestroyed"]["AD"]["type"], "forbidden");
    // stateMismatch.
    let e = env
        .call(
            &env.ana,
            "ContactCard/set",
            json!({ "ifInState": "0", "destroy": [&one] }),
        )
        .await;
    assert_eq!(e["type"], "stateMismatch");
}

#[tokio::test(flavor = "multi_thread")]
async fn queries_filter_sort_page_and_index() {
    let env = Env::new().await;
    let book = env.default_book(&env.ana).await;
    let people = [
        ("Ana", "Zubiri", "ana@zubiri.test"),
        ("Bea", "Álvarez", "bea@alvarez.test"),
        ("carlos", "Mendez", "carlos.mendez@example.net"),
        ("Ángel", "Ruiz", "angel@ruiz.test"),
        ("Dora", "Bueno", "dora@bueno.test"),
    ];
    let mut ids = Vec::new();
    for (given, surname, email) in people {
        let c = env
            .create(&env.ana, person(&book, given, surname, email))
            .await;
        ids.push(c["id"].as_str().unwrap().to_owned());
    }
    env.call(&env.ana, "ContactCard/set", json!({ "update": { &ids[4]: {
        "organizations": { "o": { "name": "Bueno Labs" } }, "phones": { "p": { "number": "+34 600 11 22 33" } } } } })).await;
    let group = env
        .create(
            &env.ana,
            json!({ "addressBookIds": { &book: true }, "kind": "group",
        "name": { "full": "Zeta team" }, "members": { "mailto:dora@bueno.test": true } }),
        )
        .await;
    let group = group["id"].as_str().unwrap().to_owned();

    // Sorted by given name (folded: accents and case do not matter).
    let by_given = env
        .query(&env.ana, json!({ "filter": { "kind": "individual" } }))
        .await;
    assert_eq!(
        by_given,
        [ids[0].as_str(), &ids[3], &ids[1], &ids[2], &ids[4]]
    );
    let by_surname = env
        .query(
            &env.ana,
            json!({ "filter": { "kind": "individual" },
        "sort": [{ "property": "name/surname", "isAscending": true }] }),
        )
        .await;
    assert_eq!(
        by_surname,
        [ids[1].as_str(), &ids[4], &ids[2], &ids[3], &ids[0]]
    );
    let newest = env
        .query(
            &env.ana,
            json!({ "sort": [{ "property": "created", "isAscending": false }] }),
        )
        .await;
    assert_eq!(newest[0], group);
    let e = env
        .call(
            &env.ana,
            "ContactCard/query",
            json!({ "sort": [{ "property": "name/full" }] }),
        )
        .await;
    assert_eq!(e["type"], "unsupportedSort");
    let e = env
        .call(&env.ana, "ContactCard/query", json!({ "anchor": "N1" }))
        .await;
    assert_eq!(e["type"], "invalidArguments");
    let e = env
        .call(
            &env.ana,
            "ContactCard/query",
            json!({ "filter": { "hasPhoto": true } }),
        )
        .await;
    assert_eq!(e["type"], "unsupportedFilter");

    // Every condition.
    let cases: Vec<(Value, Vec<&String>)> = vec![
        (
            json!({ "inAddressBook": &book, "text": "ALV" }),
            vec![&ids[1]],
        ),
        (json!({ "text": "angel ruiz" }), vec![&ids[3]]),
        (json!({ "name": "mend" }), vec![&ids[2]]),
        (json!({ "organization": "labs" }), vec![&ids[4]]),
        (
            json!({ "email": "Carlos.Mendez@example.net" }),
            vec![&ids[2]],
        ),
        (json!({ "email": "carlos.men" }), vec![&ids[2]]),
        (json!({ "phone": "3460011" }), vec![&ids[4]]),
        (json!({ "kind": "group" }), vec![&group]),
        (
            json!({ "hasMember": "mailto:dora@bueno.test" }),
            vec![&group],
        ),
        (json!({ "inAddressBook": "A1" }), vec![]),
        (
            json!({ "operator": "OR", "conditions": [{ "text": "ana" }, { "text": "dora" }] }),
            vec![&ids[0], &ids[4]],
        ),
        (
            json!({ "operator": "NOT", "conditions": [{ "kind": "individual" }] }),
            vec![&group],
        ),
        (
            json!({ "operator": "AND", "conditions": [{ "text": "a" }, { "operator": "NOT", "conditions": [{ "name": "ana" }] }] }),
            vec![&ids[3], &ids[1]],
        ),
    ];
    for (filter, expected) in cases {
        let found = env
            .query(
                &env.ana,
                json!({ "filter": filter.clone(), "sort": [{ "property": "name/given" }] }),
            )
            .await;
        let expected: Vec<String> = expected.into_iter().cloned().collect();
        let mut found_sorted = found.clone();
        found_sorted.retain(|id| *id != group || expected.contains(&group));
        assert_eq!(found_sorted, expected, "{filter}");
    }
    let deep = json!({ "operator": "AND", "conditions": [{ "operator": "AND", "conditions": [{ "operator": "AND", "conditions": [{ "operator": "AND", "conditions": [] }] }] }] });
    let e = env
        .call(&env.ana, "ContactCard/query", json!({ "filter": deep }))
        .await;
    assert_eq!(e["type"], "unsupportedFilter");

    // Paging, and the index's positions are the query's.
    let r = env.call(&env.ana, "ContactCard/query", json!({ "filter": { "kind": "individual" }, "position": 2, "limit": 2, "calculateTotal": true })).await;
    assert_eq!(
        (r["position"].clone(), r["total"].clone()),
        (json!(2), json!(5))
    );
    assert_eq!(r["ids"], json!([&ids[1], &ids[2]]));
    assert_eq!(r["canCalculateChanges"], false);
    let by_book = json!({ "operator": "OR", "conditions": [{ "inAddressBook": &book }] });
    let index = env
        .call(
            &env.ana,
            "ContactIndex/get",
            json!({ "filter": by_book.clone(), "sort": "name/given" }),
        )
        .await;
    assert_eq!(index["total"], 6, "{index}");
    assert_eq!(
        index["letters"],
        json!([{ "letter": "A", "position": 0, "count": 2 }, { "letter": "B", "position": 2, "count": 1 },
               { "letter": "C", "position": 3, "count": 1 }, { "letter": "D", "position": 4, "count": 1 },
               { "letter": "Z", "position": 5, "count": 1 }])
    );
    for letter in index["letters"].as_array().unwrap() {
        let at = env
            .query(
                &env.ana,
                json!({ "filter": by_book.clone(), "position": letter["position"], "limit": 1 }),
            )
            .await;
        let got = env
            .call(
                &env.ana,
                "ContactCard/get",
                json!({ "ids": at, "properties": ["name"] }),
            )
            .await;
        let full = got["list"][0]["name"]["full"].as_str().unwrap().to_owned();
        let first = rp_vcard::fold(&full)
            .chars()
            .next()
            .unwrap()
            .to_uppercase()
            .to_string();
        assert_eq!(first, letter["letter"].as_str().unwrap());
    }
    let e = env
        .call(
            &env.ana,
            "ContactIndex/get",
            json!({ "filter": { "kind": "individual" } }),
        )
        .await;
    assert_eq!(e["type"], "unsupportedFilter");
    let e = env
        .call(&env.ana, "ContactIndex/get", json!({ "sort": "created" }))
        .await;
    assert_eq!(e["type"], "unsupportedSort");
}

#[tokio::test(flavor = "multi_thread")]
async fn the_directory_account_is_read_only_and_hides_hidden_users() {
    let env = Env::new().await;
    let dir = format!("dir-{}", env.ana.org_id);
    let books = env
        .call(&env.ana, "AddressBook/get", json!({ "accountId": &dir }))
        .await;
    assert_eq!(
        books["list"],
        json!([{ "id": "AD", "name": "Directory", "description": null, "sortOrder": 0, "isDefault": false,
                 "isSubscribed": true, "shareWith": null,
                 "myRights": { "mayRead": true, "mayWrite": false, "mayShare": false, "mayDelete": false } }])
    );
    let state = books["state"].clone();
    let all = env
        .query(
            &env.ana,
            json!({ "accountId": &dir, "filter": { "inAddressBook": "AD" } }),
        )
        .await;
    assert_eq!(all.len(), 3, "ana, eva and bob; not zoe");
    let bob = env
        .query(
            &env.ana,
            json!({ "accountId": &dir, "filter": { "email": "BOB@example.org" } }),
        )
        .await;
    assert_eq!(bob.len(), 1);
    let card = &env
        .call(
            &env.ana,
            "ContactCard/get",
            json!({ "accountId": &dir, "ids": &bob }),
        )
        .await["list"][0];
    assert_eq!(card["uid"], format!("urn:uuid:{}", env.bob.id));
    assert_eq!(card["kind"], "individual");
    assert_eq!(card["addressBookIds"], json!({ "AD": true }));
    assert_eq!(card["name"]["full"], "Bob Lind");
    assert_eq!(
        card["emails"]["e1"],
        json!({ "address": "bob@example.org", "contexts": { "work": true }, "pref": 1 })
    );
    assert_eq!(card["media"], Value::Null);
    assert_eq!(card["members"], Value::Null);
    // The same answer for every user of the organization.
    let for_eva = env
        .call(
            &env.eva,
            "ContactCard/get",
            json!({ "accountId": &dir, "ids": &bob }),
        )
        .await;
    assert_eq!(for_eva["list"][0], *card);
    let vcf = download_in(
        &env.mail,
        env.domains(),
        &env.ana,
        &dir,
        &format!("X{}", bob[0]),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(
        String::from_utf8(vcf.bytes)
            .unwrap()
            .contains("bob@example.org\r\n")
    );
    assert!(
        download_in(
            &env.mail,
            env.domains(),
            &env.zoe,
            &dir,
            &format!("X{}", bob[0])
        )
        .await
        .unwrap()
        .is_none()
    );
    // Unsupported conditions and sorts.
    let e = env
        .call(
            &env.ana,
            "ContactCard/query",
            json!({ "accountId": &dir, "filter": { "hasMember": "x" } }),
        )
        .await;
    assert_eq!(e["type"], "unsupportedFilter");
    let e = env
        .call(
            &env.ana,
            "ContactCard/query",
            json!({ "accountId": &dir, "sort": [{ "property": "created" }] }),
        )
        .await;
    assert_eq!(e["type"], "unsupportedSort");
    let index = env
        .call(&env.ana, "ContactIndex/get", json!({ "accountId": &dir }))
        .await;
    assert_eq!(index["total"], 3);
    assert_eq!(index["letters"].as_array().unwrap().len(), 3, "{index}");

    // Hidden: gone from queries, gets and suggestions, and the state moves.
    env.set_hidden(&env.bob, true).await;
    assert!(
        env.query(
            &env.ana,
            json!({ "accountId": &dir, "filter": { "text": "bob" } })
        )
        .await
        .is_empty()
    );
    let got = env
        .call(
            &env.ana,
            "ContactCard/get",
            json!({ "accountId": &dir, "ids": &bob }),
        )
        .await;
    assert_eq!(got["notFound"], json!(bob));
    assert_ne!(got["state"], state);
    let s = env
        .call(&env.ana, "Recipient/suggest", json!({ "text": "bob" }))
        .await;
    assert_eq!(s["list"], json!([]));
}

#[tokio::test(flavor = "multi_thread")]
async fn suggestions_rank_merge_and_are_rate_limited() {
    let env = Env::new().await;
    let book = env.default_book(&env.ana).await;
    // Eva is in Ana's book, in the directory, and Ana writes to her.
    let eva_card = env
        .create(
            &env.ana,
            person(&book, "Eva", "Ruiz (mine)", "eva@example.org"),
        )
        .await;
    let team = env.create(&env.ana, json!({ "addressBookIds": { &book: true }, "kind": "group",
        "name": { "full": "Evaluation team" }, "members": { "mailto:a@b.test": true, "mailto:c@d.test": true } })).await;
    env.sent(&env.ana, "evan@else.test", Some("Evan Else"))
        .await;
    env.sent(&env.ana, "eva@example.org", None).await;
    let s = env
        .call(
            &env.ana,
            "Recipient/suggest",
            json!({ "text": "eva", "limit": 20 }),
        )
        .await;
    let list = s["list"].as_array().unwrap();
    assert_eq!(list.len(), 3, "{s}");
    assert_eq!(
        list[0],
        json!({ "name": "Eva Ruiz (mine)", "email": "eva@example.org", "source": "personal",
                "accountId": env.ana.id.to_string(), "contactId": eva_card["id"], "isGroup": false, "memberCount": null })
    );
    assert_eq!(
        list[1],
        json!({ "name": "Evan Else", "email": "evan@else.test", "source": "recent",
                "accountId": null, "contactId": null, "isGroup": false, "memberCount": null })
    );
    assert_eq!(
        list[2],
        json!({ "name": "Evaluation team", "email": null, "source": "personal",
                "accountId": env.ana.id.to_string(), "contactId": team["id"], "isGroup": true, "memberCount": 2 })
    );
    // The directory is a source too.
    let s = env
        .call(&env.ana, "Recipient/suggest", json!({ "text": "bob" }))
        .await;
    assert_eq!(s["list"][0]["source"], "directory");
    assert_eq!(s["list"][0]["accountId"], format!("dir-{}", env.ana.org_id));
    // Group expansion.
    let x = env
        .call(&env.ana, "ContactGroup/expand", json!({ "id": team["id"] }))
        .await;
    assert_eq!(
        x["members"],
        json!([{ "name": null, "email": "a@b.test", "contactId": null },
                                    { "name": null, "email": "c@d.test", "contactId": null }])
    );
    let e = env
        .call(
            &env.ana,
            "ContactGroup/expand",
            json!({ "id": eva_card["id"] }),
        )
        .await;
    assert_eq!(e["type"], "invalidArguments");
    // Forget one, then all.
    let f = env
        .call(
            &env.ana,
            "Recipient/forget",
            json!({ "addresses": ["EVAN@else.test"] }),
        )
        .await;
    assert_eq!(f["forgotten"], 1);
    let f = env
        .call(&env.ana, "Recipient/forget", json!({ "addresses": null }))
        .await;
    assert_eq!(f["forgotten"], 1);
    assert!(
        env.query(&env.ana, json!({ "filter": { "email": "evan@else.test" } }))
            .await
            .is_empty()
    );
    // Arguments, then the rate limit.
    for bad in [json!({ "text": "" }), json!({ "text": "x", "limit": 21 })] {
        assert_eq!(
            env.call(&env.ana, "Recipient/suggest", bad).await["type"],
            "invalidArguments"
        );
    }
    let mut limited = false;
    for _ in 0..200 {
        let r = env
            .call(&env.eva, "Recipient/suggest", json!({ "text": "a" }))
            .await;
        if r["type"] == "rateLimit" {
            limited = true;
            break;
        }
    }
    assert!(limited, "120 calls a minute per user");
    let r = env
        .call(&env.bob, "Recipient/suggest", json!({ "text": "a" }))
        .await;
    assert!(r["list"].is_array(), "other users are not limited: {r}");
}

#[tokio::test(flavor = "multi_thread")]
async fn imports_skip_replace_or_copy_duplicates() {
    let env = Env::new().await;
    let book = env.default_book(&env.ana).await;
    let first = env
        .create(
            &env.ana,
            json!({ "addressBookIds": { &book: true }, "uid": "dup", "name": { "full": "Old" } }),
        )
        .await;
    let file = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:new-1\r\nFN:New One\r\nEND:VCARD\r\n\
                BEGIN:VCARD\r\nVERSION:3.0\r\nUID:dup\r\nFN:Duplicate\r\nEND:VCARD\r\n\
                BEGIN:VCARD\r\nVERSION:9.9\r\nFN:Broken\r\nEND:VCARD\r\n";
    let blob = env.upload(&env.ana, file.as_bytes(), "text/vcard").await;
    let r = env
        .call(
            &env.ana,
            "ContactCard/import",
            json!({ "addressBookId": &book, "blobId": &blob }),
        )
        .await;
    assert_eq!(
        r["created"].as_object().unwrap().keys().collect::<Vec<_>>(),
        ["0"],
        "{r}"
    );
    assert_eq!(
        r["skipped"],
        json!([{ "index": 1, "uid": "dup", "existingId": first["id"] }])
    );
    assert_eq!(r["notCreated"]["2"]["type"], "invalidProperties");
    assert_ne!(r["oldState"], r["newState"]);
    let r = env
        .call(
            &env.ana,
            "ContactCard/import",
            json!({ "addressBookId": &book, "blobId": &blob, "onDuplicate": "replace" }),
        )
        .await;
    assert!(r["created"].as_object().unwrap().contains_key("1"), "{r}");
    let card = &env
        .call(&env.ana, "ContactCard/get", json!({ "ids": [first["id"]] }))
        .await["list"][0];
    assert_eq!(card["name"]["full"], "Duplicate");
    let r = env
        .call(
            &env.ana,
            "ContactCard/import",
            json!({ "addressBookId": &book, "blobId": &blob, "onDuplicate": "copy" }),
        )
        .await;
    assert_eq!(r["created"].as_object().unwrap().len(), 2, "{r}");
    let e = env
        .call(
            &env.ana,
            "ContactCard/import",
            json!({ "addressBookId": &book, "blobId": "Unope" }),
        )
        .await;
    assert_eq!(e["type"], "invalidArguments");
}

#[tokio::test(flavor = "multi_thread")]
async fn contact_keys_come_from_cards_and_the_directory() {
    let env = Env::new().await;
    env.put_vcard(&env.ana, "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:k1\r\nFN:Bob\r\nEMAIL:bob@example.org\r\n\
        KEY;ENCODING=b;TYPE=PGP-KEYS:a2V5IGJ5dGVz\r\nKEY;VALUE=uri:https://keys.example/bob.asc\r\nEND:VCARD\r\n").await;
    let bob = rp_contacts::Actor { account: &env.bob };
    env.contacts
        .publish_directory_keys(
            &bob,
            vec![rp_contacts::NewDirectoryKey {
                media_type: "application/pgp-keys".into(),
                data: b"published".to_vec(),
            }],
        )
        .await
        .unwrap();
    let r = env
        .call(
            &env.ana,
            "ContactKey/get",
            json!({ "addresses": ["Bob@Example.org", "none@x.test"] }),
        )
        .await;
    let keys = r["list"]["bob@example.org"].as_array().unwrap();
    assert_eq!(keys.len(), 3, "{r}");
    assert_eq!(keys[0]["source"], "personal");
    assert_eq!(keys[0]["data"], "a2V5IGJ5dGVz");
    assert_eq!(keys[0]["mediaType"], "application/pgp-keys");
    assert_eq!(keys[1]["uri"], "https://keys.example/bob.asc");
    assert_eq!(keys[1]["data"], Value::Null);
    assert_eq!(keys[2]["source"], "directory");
    assert_eq!(keys[2]["accountId"], format!("dir-{}", env.ana.org_id));
    assert_eq!(keys[2]["data"], "cHVibGlzaGVk");
    assert_eq!(r["list"]["none@x.test"], json!([]));
    let e = env
        .call(&env.ana, "ContactKey/get", json!({ "addresses": [] }))
        .await;
    assert_eq!(e["type"], "invalidArguments");
    // The directory card says it has a key.
    let dir = format!("dir-{}", env.ana.org_id);
    let ids = env
        .query(
            &env.ana,
            json!({ "accountId": &dir, "filter": { "email": "bob@example.org" } }),
        )
        .await;
    let card = &env
        .call(
            &env.ana,
            "ContactCard/get",
            json!({ "accountId": &dir, "ids": ids }),
        )
        .await["list"][0];
    assert_eq!(card["rustpost:hasKey"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_write_sharee_edits_and_uploads_into_the_shared_account() {
    let env = Env::new().await;
    let book = env.default_book(&env.eva).await;
    let ana_principal = format!("P{}", env.ana.id);
    env.call(&env.eva, "AddressBook/set", json!({ "update": { &book: { format!("shareWith/{ana_principal}"): { "mayRead": true, "mayWrite": true } } } })).await;
    let eva = env.eva.id.to_string();
    assert!(may_upload(env.domains(), &env.ana, &eva).await);
    assert!(!may_upload(env.domains(), &env.bob, &eva).await);
    let png = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 0, 0, 0, 0];
    let blob = env.upload(&env.ana, &png, "image/png").await;
    let r = env
        .call(
            &env.ana,
            "ContactCard/set",
            json!({ "accountId": &eva, "create": { "c": {
        "addressBookIds": { &book: true }, "name": { "full": "Shared Sam" },
        "media": { "photo": { "kind": "photo", "blobId": blob } } } } }),
        )
        .await;
    let id = r["created"]["c"]["id"]
        .as_str()
        .unwrap_or_else(|| panic!("{r}"))
        .to_owned();
    // Eva sees it in her own account; Ana downloads its photo through hers.
    let mine = env
        .query(&env.eva, json!({ "filter": { "text": "sam" } }))
        .await;
    assert_eq!(mine, std::slice::from_ref(&id));
    let photo = download_in(
        &env.mail,
        env.domains(),
        &env.ana,
        &eva,
        &format!("Y{}", &id[1..]),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(
        (photo.bytes.as_slice(), photo.content_type.as_str()),
        (&png[..], "image/png")
    );
    // Unsubscribing removes the account from the session's sharers' list of
    // suggestions but keeps the share.
    env.call(
        &env.ana,
        "AddressBook/set",
        json!({ "accountId": &eva, "update": { &book: { "isSubscribed": false } } }),
    )
    .await;
    let got = env
        .call(&env.ana, "AddressBook/get", json!({ "accountId": &eva }))
        .await;
    assert_eq!(got["list"][0]["isSubscribed"], false);
    let s = env
        .call(&env.ana, "Recipient/suggest", json!({ "text": "shared" }))
        .await;
    assert_eq!(s["list"], json!([]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_send_makes_its_recipients_recent_suggestions_with_their_names() {
    let env = Env::new().await;
    let raw = b"From: Ana <ana@example.org>\r\nTo: Zed Stranger <zed@remote.test>\r\n\
        Cc: Eva <eva@example.org>, ana@example.org\r\nSubject: x\r\n\r\nhi\r\n";
    let envelope = rp_mail::SubmitEnvelope {
        mail_from: "ana@example.org".into(),
        rcpt_to: vec![
            "zed@remote.test".into(),
            "eva@example.org".into(),
            "ana@example.org".into(),
            "bcc@remote.test".into(),
        ],
    };
    env.mail
        .submit(&env.ana, envelope, Arc::new(raw.to_vec()))
        .await
        .unwrap();
    let s = env
        .call(&env.ana, "Recipient/suggest", json!({ "text": "zed" }))
        .await;
    assert_eq!(
        s["list"],
        json!([{ "name": "Zed Stranger", "email": "zed@remote.test", "source": "recent",
                 "accountId": null, "contactId": null, "isGroup": false, "memberCount": null }])
    );
    let s = env
        .call(&env.ana, "Recipient/suggest", json!({ "text": "bcc" }))
        .await;
    assert_eq!(s["list"][0]["name"], Value::Null);
    // Eva is in the directory too: one suggestion, with the directory's
    // source name, raised by the send.
    let s = env
        .call(&env.ana, "Recipient/suggest", json!({ "text": "eva" }))
        .await;
    let list = s["list"].as_array().unwrap();
    assert_eq!(list.len(), 1, "{s}");
    assert_eq!(list[0]["email"], "eva@example.org");
    assert_eq!(list[0]["name"], "Eva Ruiz");
    // The sender's own address is not recorded, and recent rows are not cards.
    let s = env
        .call(&env.ana, "Recipient/suggest", json!({ "text": "ana@" }))
        .await;
    assert!(
        s["list"]
            .as_array()
            .unwrap()
            .iter()
            .all(|x| x["source"] != "recent"),
        "{s}"
    );
    assert!(
        env.query(
            &env.ana,
            json!({ "filter": { "email": "zed@remote.test" } })
        )
        .await
        .is_empty()
    );
}
