//! Contacts through both doors on one account: random operations over
//! CardDAV and JMAP, then both read the same cards (docs/contacts.md 9.2,
//! the cross-protocol model test). Also the contacts blobs and uploads in
//! shared accounts through the HTTP layer.

use super::*;
use axum::body::Body;
use axum::http::{Request as HttpRequest, StatusCode};
use base64::Engine;
use http_body_util::BodyExt;
use rp_blob::FsBlobStore;
use serde_json::{Value, json};
use std::collections::BTreeMap;

const HOST: &str = "mail.example.org";
const USER: &str = "ana@example.org";
fn test_password() -> &'static str {
    static PASSWORD: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| rp_core::AccountId::generate().to_string());
    PASSWORD.as_str()
}
const USING: &[&str] = &[
    "urn:ietf:params:jmap:core",
    "urn:ietf:params:jmap:contacts",
    "https://rustpost.org/ns/jmap/contacts",
];

struct Env {
    _dir: tempfile::TempDir,
    router: Router,
    cookie: String,
    account: String,
    book: String,
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Reply {
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }
}

async fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let blobs: Arc<dyn rp_blob::BlobStore> = Arc::new(FsBlobStore::new(dir.path().join("blobs")));
    let bus: Arc<dyn rp_bus::Bus> = Arc::new(rp_bus::LocalBus::new());
    let contacts = rp_contacts::Contacts::new(
        store.clone() as Arc<dyn rp_store::ContactStore>,
        blobs.clone(),
        bus.clone(),
        rp_contacts::Config::default(),
    );
    let mail = Mail::with_bus(store as Arc<dyn rp_store::Store>, blobs, bus)
        .with_submit_observer(Arc::new(contacts.clone()));
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();
    let ana = mail
        .create_user(org, USER, "Ana", test_password().into())
        .await
        .unwrap();
    mail.create_user(org, "eva@example.org", "Eva", test_password().into())
        .await
        .unwrap();
    contacts.index_directory(500).await.unwrap();
    let mut config = Config::new();
    config.allow_insecure_http = true;
    config.contacts = Some(contacts);
    let router = router(mail, &config).unwrap();
    let mut env = Env {
        _dir: dir,
        router,
        cookie: String::new(),
        account: ana.id.to_string(),
        book: String::new(),
    };
    env.cookie = env.login(USER).await;
    let books = env
        .jmap(
            &env.cookie,
            "AddressBook/get",
            json!({ "accountId": env.account }),
        )
        .await;
    env.book = books["list"][0]["id"].as_str().unwrap().to_owned();
    env
}

fn basic(user: &str) -> String {
    let encoded =
        base64::engine::general_purpose::STANDARD.encode(format!("{user}:{}", test_password()));
    format!("Basic {encoded}")
}

impl Env {
    async fn send(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: Vec<u8>,
    ) -> Reply {
        let mut request = HttpRequest::builder()
            .method(method)
            .uri(path)
            .header("host", HOST);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let mut request = request.body(Body::from(body)).unwrap();
        request
            .extensions_mut()
            .insert(Peer("192.0.2.7:50000".parse().unwrap()));
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        Reply {
            status,
            headers,
            body,
        }
    }

    async fn login(&self, user: &str) -> String {
        let body = json!({ "username": user, "password": test_password() }).to_string();
        let reply = self
            .send(
                "POST",
                "/api/auth/login",
                &[
                    ("content-type", "application/json"),
                    ("x-rustpost-request", "1"),
                ],
                body.into_bytes(),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
        let set = reply.headers["set-cookie"].to_str().unwrap();
        set.split(';').next().unwrap().to_owned()
    }

    async fn jmap(&self, cookie: &str, name: &str, args: Value) -> Value {
        let body = json!({ "using": USING, "methodCalls": [[name, args, "c"]] }).to_string();
        let reply = self
            .send(
                "POST",
                "/jmap/api",
                &[
                    ("content-type", "application/json"),
                    ("x-rustpost-request", "1"),
                    ("cookie", cookie),
                ],
                body.into_bytes(),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.text());
        let value: Value = serde_json::from_slice(&reply.body).unwrap();
        let answer = &value["methodResponses"][0];
        assert_eq!(answer[0], name, "{answer}");
        answer[1].clone()
    }

    async fn dav(&self, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> Reply {
        let auth = basic(USER);
        let mut all = vec![("authorization", auth.as_str())];
        all.extend_from_slice(headers);
        self.send(method, path, &all, body.as_bytes().to_vec())
            .await
    }

    fn home(&self) -> String {
        format!("/dav/addressbooks/{}/default/", self.account)
    }

    /// What CardDAV shows: UID → (FN, emails), from a listing and a GET of
    /// every card.
    async fn over_dav(&self) -> BTreeMap<String, (String, Vec<String>)> {
        let propfind = "<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\"><D:prop><D:getetag/></D:prop></D:propfind>";
        let listing = self
            .dav(
                "PROPFIND",
                &self.home(),
                &[("depth", "1"), ("content-type", "application/xml")],
                propfind,
            )
            .await;
        assert_eq!(
            listing.status,
            StatusCode::MULTI_STATUS,
            "{}",
            listing.text()
        );
        let text = listing.text();
        let mut out = BTreeMap::new();
        for href in text
            .split("href>")
            .skip(1)
            .filter_map(|s| s.split('<').next())
        {
            if !href.ends_with(".vcf") {
                continue;
            }
            let got = self.dav("GET", href, &[], "").await;
            assert_eq!(got.status, StatusCode::OK, "{href}");
            let card = rp_vcard::parse(&got.text(), &rp_vcard::Limits::STORED).unwrap();
            let emails = card.emails().into_iter().map(|e| e.address).collect();
            out.insert(
                card.uid().unwrap().to_owned(),
                (card.name().full.unwrap_or_default(), emails),
            );
        }
        out
    }

    /// What JMAP shows, the same way.
    async fn over_jmap(&self) -> BTreeMap<String, (String, Vec<String>)> {
        let got = self
            .jmap(
                &self.cookie,
                "ContactCard/get",
                json!({ "accountId": self.account, "ids": null }),
            )
            .await;
        let mut out = BTreeMap::new();
        for card in got["list"].as_array().unwrap() {
            let emails = card["emails"]
                .as_object()
                .unwrap()
                .values()
                .map(|e| e["address"].as_str().unwrap().to_owned())
                .collect();
            out.insert(
                card["uid"].as_str().unwrap().to_owned(),
                (card["name"]["full"].as_str().unwrap().to_owned(), emails),
            );
        }
        out
    }

    async fn jmap_id(&self, uid: &str) -> String {
        let r = self
            .jmap(
                &self.cookie,
                "ContactCard/query",
                json!({ "accountId": self.account, "filter": { "uid": uid } }),
            )
            .await;
        r["ids"][0].as_str().unwrap().to_owned()
    }

    /// The href of the card with this UID, from a listing.
    async fn href_of(&self, uid: &str) -> String {
        let propfind =
            "<?xml version=\"1.0\"?><D:propfind xmlns:D=\"DAV:\"><D:allprop/></D:propfind>";
        let listing = self
            .dav("PROPFIND", &self.home(), &[("depth", "1")], propfind)
            .await;
        for href in listing
            .text()
            .split("href>")
            .skip(1)
            .filter_map(|s| s.split('<').next())
        {
            if href.ends_with(".vcf") {
                let got = self.dav("GET", href, &[], "").await;
                if got.text().contains(&format!("UID:{uid}\r\n")) {
                    return href.to_owned();
                }
            }
        }
        panic!("no card found");
    }
}

/// A small deterministic generator: the run is the same every time.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self, n: u64) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 33) % n
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn carddav_and_jmap_read_the_same_cards_after_random_operations() {
    let env = env().await;
    let mut rng = Lcg(0x5eed);
    // UID → (FN, emails): what both doors must show.
    let mut model: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    for step in 0..40 {
        let existing: Vec<String> = model.keys().cloned().collect();
        let pick = |rng: &mut Lcg| existing[rng.next(existing.len() as u64) as usize].clone();
        let name = format!("Person {step}");
        let email = format!("p{step}@example.net");
        match rng.next(6) {
            // CardDAV: a new card, in 3.0 or 4.0.
            0 | 1 => {
                let uid = format!("dav-{step}");
                let version = if rng.next(2) == 0 { "3.0" } else { "4.0" };
                let text = format!(
                    "BEGIN:VCARD\r\nVERSION:{version}\r\nUID:{uid}\r\nFN:{name}\r\nN:;{name};;;\r\nEMAIL:{email}\r\nX-CLIENT:kept\r\nEND:VCARD\r\n"
                );
                let path = format!("{}{uid}.vcf", env.home());
                let put = env
                    .dav(
                        "PUT",
                        &path,
                        &[("content-type", "text/vcard"), ("if-none-match", "*")],
                        &text,
                    )
                    .await;
                assert_eq!(put.status, StatusCode::CREATED, "{step}: {}", put.text());
                model.insert(uid, (name, vec![email]));
            }
            // JMAP: a new card.
            2 => {
                let r = env
                    .jmap(
                        &env.cookie,
                        "ContactCard/set",
                        json!({ "accountId": env.account, "create": { "c": {
                        "addressBookIds": { &env.book: true }, "name": { "full": &name },
                        "emails": { "e": { "address": &email } } } } }),
                    )
                    .await;
                let uid = r["created"]["c"]["uid"]
                    .as_str()
                    .unwrap_or_else(|| panic!("{r}"))
                    .to_owned();
                model.insert(uid, (name, vec![email]));
            }
            // JMAP: rename a card, whoever wrote it.
            3 if !existing.is_empty() => {
                let uid = pick(&mut rng);
                let id = env.jmap_id(&uid).await;
                let r = env
                    .jmap(
                        &env.cookie,
                        "ContactCard/set",
                        json!({ "accountId": env.account,
                        "update": { &id: { "name": { "full": &name } } } }),
                    )
                    .await;
                assert!(r["notUpdated"].is_null(), "{step}: {r}");
                model.get_mut(&uid).unwrap().0 = name;
            }
            // CardDAV: change the email of a card, whoever wrote it.
            4 if !existing.is_empty() => {
                let uid = pick(&mut rng);
                let href = env.href_of(&uid).await;
                let got = env.dav("GET", &href, &[], "").await;
                let etag = got.headers["etag"].to_str().unwrap().to_owned();
                let mut card = rp_vcard::parse(&got.text(), &rp_vcard::Limits::STORED).unwrap();
                let mut emails = card.emails();
                emails[0].address = email.clone();
                card.set_emails(&emails);
                let put = env
                    .dav(
                        "PUT",
                        &href,
                        &[("content-type", "text/vcard"), ("if-match", &etag)],
                        &card.to_text(),
                    )
                    .await;
                assert_eq!(put.status, StatusCode::NO_CONTENT, "{step}: {}", put.text());
                model.get_mut(&uid).unwrap().1 = vec![email];
            }
            // Delete through one door or the other.
            5 if !existing.is_empty() => {
                let uid = pick(&mut rng);
                if rng.next(2) == 0 {
                    let href = env.href_of(&uid).await;
                    let deleted = env.dav("DELETE", &href, &[], "").await;
                    assert_eq!(deleted.status, StatusCode::NO_CONTENT, "{step}");
                } else {
                    let id = env.jmap_id(&uid).await;
                    let r = env
                        .jmap(
                            &env.cookie,
                            "ContactCard/set",
                            json!({ "accountId": env.account, "destroy": [id] }),
                        )
                        .await;
                    assert!(r["notDestroyed"].is_null(), "{step}: {r}");
                }
                model.remove(&uid);
            }
            _ => {}
        }
    }
    assert!(model.len() > 5, "the run should leave cards behind");
    assert_eq!(env.over_jmap().await, model);
    assert_eq!(env.over_dav().await, model);
    // A JMAP rename kept what the CardDAV client stored.
    for (uid, _) in model.iter().filter(|(uid, _)| uid.starts_with("dav-")) {
        let got = env.dav("GET", &env.href_of(uid).await, &[], "").await;
        assert!(got.text().contains("X-CLIENT:kept\r\n"));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn blobs_and_uploads_of_shared_and_directory_accounts() {
    let env = env().await;
    let eva = env.login("eva@example.org").await;
    let session = env
        .send("GET", "/jmap/session", &[("cookie", &eva)], Vec::new())
        .await;
    let session: Value = serde_json::from_slice(&session.body).unwrap();
    let eva_id = session["primaryAccounts"]["urn:ietf:params:jmap:contacts"]
        .as_str()
        .unwrap()
        .to_owned();
    let directory = session["accounts"][&eva_id]["accountCapabilities"]["https://rustpost.org/ns/jmap/contacts"]
        ["directoryAccountId"]
        .as_str()
        .unwrap()
        .to_owned();
    // Ana shares her book with Eva, who may write it.
    let principal = format!("P{eva_id}");
    env.jmap(&env.cookie, "AddressBook/set", json!({ "accountId": env.account,
        "update": { &env.book: { format!("shareWith/{principal}"): { "mayRead": true, "mayWrite": true } } } }))
        .await;
    // Eva uploads a photo into Ana's account and creates a card with it.
    let png = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A, 1, 2, 3, 4];
    let upload = env
        .send(
            "POST",
            &format!("/jmap/upload/{}/", env.account),
            &[
                ("cookie", &eva),
                ("content-type", "image/png"),
                ("x-rustpost-request", "1"),
            ],
            png.to_vec(),
        )
        .await;
    assert_eq!(upload.status, StatusCode::CREATED, "{}", upload.text());
    let upload: Value = serde_json::from_slice(&upload.body).unwrap();
    assert_eq!(upload["accountId"], env.account);
    let r = env
        .jmap(
            &eva,
            "ContactCard/set",
            json!({ "accountId": env.account, "create": { "c": {
            "addressBookIds": { &env.book: true }, "name": { "full": "With photo" },
            "media": { "p": { "kind": "photo", "blobId": upload["blobId"] } } } } }),
        )
        .await;
    let photo = r["created"]["c"]["media"]["photo"]["blobId"]
        .as_str()
        .unwrap_or_else(|| panic!("{r}"))
        .to_owned();
    let get = env
        .send(
            "GET",
            &format!("/jmap/download/{}/{photo}/p.png", env.account),
            &[("cookie", &eva)],
            Vec::new(),
        )
        .await;
    assert_eq!(get.status, StatusCode::OK);
    assert_eq!(get.body, png);
    assert_eq!(get.headers["content-type"], "image/png");
    assert_eq!(get.headers["content-security-policy"], "sandbox");
    // The book as .vcf, for both.
    let book = format!("XA{}", &env.book[1..]);
    let vcf = env
        .send(
            "GET",
            &format!("/jmap/download/{}/{book}/book.vcf", env.account),
            &[("cookie", &eva)],
            Vec::new(),
        )
        .await;
    assert_eq!(vcf.status, StatusCode::OK);
    assert!(vcf.text().contains("FN:With photo\r\n"));
    // A directory card under the directory account's id.
    let ids = env
        .jmap(
            &eva,
            "ContactCard/query",
            json!({ "accountId": &directory, "filter": { "email": USER } }),
        )
        .await;
    let card = ids["ids"][0].as_str().unwrap_or_else(|| panic!("{ids}"));
    let dir = env
        .send(
            "GET",
            &format!("/jmap/download/{directory}/X{card}/ana.vcf"),
            &[("cookie", &eva)],
            Vec::new(),
        )
        .await;
    assert_eq!(dir.status, StatusCode::OK);
    assert!(dir.text().contains(USER));
    // An account nobody shared: 404 for both doors.
    let other = env
        .send(
            "POST",
            &format!("/jmap/upload/{eva_id}/"),
            &[("cookie", &env.cookie), ("x-rustpost-request", "1")],
            b"x".to_vec(),
        )
        .await;
    assert_eq!(other.status, StatusCode::NOT_FOUND);
    let other = env
        .send(
            "GET",
            &format!("/jmap/download/{eva_id}/{photo}/p.png"),
            &[("cookie", &env.cookie)],
            Vec::new(),
        )
        .await;
    assert_eq!(other.status, StatusCode::NOT_FOUND);
}
