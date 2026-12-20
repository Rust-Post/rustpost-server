//! Composing and sending, end to end: uploads, `Email/set` `create`,
//! identities and `EmailSubmission/set`, on a disposable PostgreSQL store.

use super::*;
use request::into_map;
use rp_blob::FsBlobStore;
use rp_store::Store;
use std::sync::Arc;

const ALL: [&str; 3] = [CORE, MAIL, SUBMISSION];

struct Env {
    _dir: tempfile::TempDir,
    store: Arc<rp_store_postgres::PostgresStore>,
    mail: Mail,
    ana: Account,
    eva: Account,
    luis: Account,
}

impl Env {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = Arc::new(rp_store_postgres::testing::store().await);
        let blobs = FsBlobStore::new(dir.path().join("blobs"));
        let mail = Mail::new(store.clone(), Arc::new(blobs));
        let org = mail.create_org("o").await.unwrap();
        mail.add_domain(org, "example.org").await.unwrap();
        let user = |address: &'static str, name: &'static str| {
            let mail = mail.clone();
            async move {
                mail.create_user(
                    org,
                    address,
                    name,
                    rp_core::AccountId::generate().to_string(),
                )
                .await
                .unwrap()
            }
        };
        let ana = user("ana@example.org", "Ana Ruiz").await;
        let eva = user("eva@example.org", "Eva").await;
        let luis = user("luis@example.org", "Luis").await;
        Self {
            _dir: dir,
            store,
            mail,
            ana,
            eva,
            luis,
        }
    }

    fn id(&self) -> String {
        self.ana.id.to_string()
    }

    async fn request(&self, account: &Account, using: &[&str], calls: Value) -> Value {
        api(
            &self.mail,
            account,
            json!({ "using": using, "methodCalls": calls }),
        )
        .await
        .unwrap()
    }

    /// Ana's method responses.
    async fn calls(&self, calls: Value) -> Vec<Value> {
        let r = self.request(&self.ana, &ALL, calls).await;
        r["methodResponses"].as_array().unwrap().clone()
    }

    async fn call(&self, name: &str, args: Value) -> Value {
        self.calls(json!([[name, args, "c"]])).await.remove(0)
    }

    async fn mailbox(&self, account: &Account, role: &str) -> String {
        let r = self
            .request(
                account,
                &ALL,
                json!([["Mailbox/get", { "accountId": account.id.to_string() }, "m"]]),
            )
            .await;
        r["methodResponses"][0][1]["list"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["role"] == role)
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn identity(&self) -> String {
        let r = self
            .call("Identity/get", json!({ "accountId": self.id() }))
            .await;
        r[1]["list"][0]["id"].as_str().unwrap().to_owned()
    }

    /// Creates one email in Ana's drafts and returns the `Email/set` reply.
    async fn create(&self, email: Value) -> Value {
        let drafts = self.mailbox(&self.ana, "drafts").await;
        let mut email = email;
        if email.get("mailboxIds").is_none() {
            email["mailboxIds"] = json!({ drafts: true });
        }
        self.call(
            "Email/set",
            json!({ "accountId": self.id(), "create": { "d1": email } }),
        )
        .await
    }

    async fn upload(&self, bytes: &[u8], content_type: &str) -> Value {
        let mut writer = self.mail.upload_writer(self.ana.org_id).await.unwrap();
        writer.write(bytes).await.unwrap();
        let (hash, size) = writer.finish().await.unwrap();
        upload(&self.mail, &self.ana, hash, content_type, size)
            .await
            .unwrap()
    }

    async fn raw(&self, account: &Account, blob_id: &str) -> Vec<u8> {
        download(&self.mail, account, blob_id)
            .await
            .unwrap()
            .unwrap()
            .bytes
    }

    async fn get(&self, id: &str) -> Value {
        let r = self
            .call(
                "Email/get",
                json!({ "accountId": self.id(), "ids": [id], "fetchAllBodyValues": true }),
            )
            .await;
        r[1]["list"][0].clone()
    }

    /// The raw messages in `account`'s INBOX, oldest first.
    /// The account's INBOX once the outbound queue has delivered whatever
    /// was submitted: local recipients go through the queue too.
    async fn inbox(&self, account: &Account) -> Vec<Vec<u8>> {
        let resolver = Arc::new(rp_queue::StaticResolver::default());
        let config = rp_queue::Config::new("mail.example.org", resolver);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        rp_queue::Queue::new(self.mail.clone(), config)
            .run_once(now)
            .await
            .unwrap();
        let inbox = self
            .mail
            .mailbox(account.id, "INBOX")
            .await
            .unwrap()
            .unwrap();
        let mut out = Vec::new();
        for row in self.mail.messages(account.id, inbox.id).await.unwrap() {
            out.push(self.mail.raw(account.org_id, &row).await.unwrap());
        }
        out
    }
}

fn address(name: Option<&str>, email: &str) -> Value {
    json!({ "name": name, "email": email })
}

fn has_header(raw: &[u8], name: &str) -> bool {
    let meta = rp_mime::parse(raw);
    let block = rp_mime::header_block(raw, &meta);
    let prefix = format!("{}:", name.to_ascii_lowercase());
    String::from_utf8_lossy(&block)
        .lines()
        .any(|line| line.to_ascii_lowercase().starts_with(&prefix))
}

#[tokio::test(flavor = "multi_thread")]
async fn session_advertises_submission() {
    let env = Env::new().await;
    let s = session(&env.mail, &env.ana).await;
    let id = env.id();
    assert_eq!(s["capabilities"][SUBMISSION], json!({}));
    assert_eq!(
        s["accounts"][&id]["accountCapabilities"][SUBMISSION]["maxDelayedSend"],
        0
    );
    assert_eq!(s["primaryAccounts"][SUBMISSION], json!(id));
}

#[tokio::test(flavor = "multi_thread")]
async fn identities_and_submissions_need_the_submission_capability() {
    let env = Env::new().await;
    let id = env.id();
    let r = env
        .request(
            &env.ana,
            &[CORE, MAIL],
            json!([
                ["Identity/get", { "accountId": id }, "a"],
                ["Identity/set", { "accountId": id }, "b"],
                ["EmailSubmission/get", { "accountId": id }, "c"],
                ["EmailSubmission/set", { "accountId": id }, "d"],
            ]),
        )
        .await;
    for response in r["methodResponses"].as_array().unwrap() {
        assert_eq!(response[1]["type"], "unknownMethod", "{response}");
    }
    // The submission capability alone is enough for them.
    let r = env
        .request(
            &env.ana,
            &[CORE, SUBMISSION],
            json!([["Identity/get", { "accountId": id }, "a"]]),
        )
        .await;
    assert_eq!(r["methodResponses"][0][0], "Identity/get");
}

#[tokio::test(flavor = "multi_thread")]
async fn identities_follow_addresses_and_keep_their_changes() {
    let env = Env::new().await;
    env.store
        .add_address(env.ana.id, "a.ruiz@example.org")
        .await
        .unwrap();
    let r = env
        .call("Identity/get", json!({ "accountId": env.id() }))
        .await;
    let list = r[1]["list"].as_array().unwrap().clone();
    let emails: Vec<&str> = list.iter().map(|i| i["email"].as_str().unwrap()).collect();
    assert_eq!(emails, ["ana@example.org", "a.ruiz@example.org"]);
    assert_eq!(list[0]["name"], "Ana Ruiz");
    assert_eq!(list[0]["mayDelete"], false);
    assert_eq!(list[0]["textSignature"], "");
    let (primary, alias) = (
        list[0]["id"].as_str().unwrap().to_owned(),
        list[1]["id"].as_str().unwrap().to_owned(),
    );
    assert_ne!(primary, alias);
    let old_state = r[1]["state"].clone();

    let r = env
        .call(
            "Identity/set",
            json!({
                "accountId": env.id(),
                "ifInState": old_state,
                "update": {
                    alias.clone(): { "name": "Ana (ventas)", "textSignature": "-- \nAna",
                                     "htmlSignature": "<p>Ana</p>" },
                    primary.clone(): { "email": "eva@example.org" },
                    "Inope": { "name": "x" },
                },
                "create": { "n": { "email": "new@example.org" } },
                "destroy": [primary.clone()],
            }),
        )
        .await;
    assert_eq!(r[0], "Identity/set", "{r}");
    assert_eq!(r[1]["updated"], json!({ alias.clone(): null }));
    assert_eq!(r[1]["notUpdated"][&primary]["properties"], json!(["email"]));
    assert_eq!(r[1]["notUpdated"]["Inope"]["type"], "notFound");
    assert_eq!(r[1]["notCreated"]["n"]["type"], "forbidden");
    assert_eq!(r[1]["notDestroyed"][&primary]["type"], "forbidden");
    assert_ne!(r[1]["newState"], old_state);

    // Persisted: a new request (and a new Mail) sees the change.
    let r = env
        .call(
            "Identity/get",
            json!({ "accountId": env.id(), "ids": [alias.clone(), "Inope"],
                    "properties": ["name", "textSignature", "htmlSignature"] }),
        )
        .await;
    assert_eq!(
        r[1]["list"][0],
        json!({ "id": alias, "name": "Ana (ventas)", "textSignature": "-- \nAna",
                "htmlSignature": "<p>Ana</p>" })
    );
    assert_eq!(r[1]["notFound"], json!(["Inope"]));
    let stale = env
        .call(
            "Identity/set",
            json!({ "accountId": env.id(), "ifInState": old_state, "update": {} }),
        )
        .await;
    assert_eq!(stale[1]["type"], "stateMismatch");
}

#[tokio::test(flavor = "multi_thread")]
async fn drafts_build_parseable_mime_for_each_body_combination() {
    let env = Env::new().await;
    let logo: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00binary\xff\xfe";
    let report: Vec<u8> = (0..=255u8).cycle().take(70_000).collect();
    let logo_blob = env.upload(logo, "image/png").await["blobId"].clone();
    let report_blob = env.upload(&report, "application/pdf").await["blobId"].clone();

    let text = json!([{ "partId": "t", "type": "text/plain" }]);
    let html = json!([{ "partId": "h", "type": "text/html" }]);
    let values = json!({
        "t": { "value": "Hola, ¿qué tal?\nSegunda línea." },
        "h": { "value": "<p>Hola, <b>¿qué tal?</b> <img src=\"cid:logo@ana\"></p>" },
    });
    let inline = json!({ "blobId": logo_blob, "type": "image/png", "name": "logo.png",
                          "disposition": "inline", "cid": "logo@ana" });
    let attachment = json!({ "blobId": report_blob, "type": "application/pdf",
                              "name": "informe año 2026.pdf", "disposition": "attachment" });
    let cases = [
        (json!({ "textBody": text }), "text/plain", 1, 0, 0),
        (json!({ "htmlBody": html }), "text/html", 0, 1, 0),
        (
            json!({ "textBody": text, "htmlBody": html }),
            "multipart/alternative",
            1,
            1,
            0,
        ),
        (
            json!({ "htmlBody": html, "attachments": [inline] }),
            "multipart/related",
            0,
            1,
            1,
        ),
        (
            json!({ "textBody": text, "attachments": [attachment] }),
            "multipart/mixed",
            1,
            0,
            1,
        ),
        (
            json!({ "textBody": text, "htmlBody": html, "attachments": [inline, attachment] }),
            "multipart/mixed",
            1,
            1,
            2,
        ),
    ];
    for (bodies, root, texts, htmls, attachments) in cases {
        let mut email = json!({
            "keywords": { "$draft": true, "$seen": true },
            "from": [address(Some("Ana Ruiz"), "ana@example.org")],
            "to": [address(Some("Eva Núñez"), "eva@example.org")],
            "subject": "Informe del año",
            "bodyValues": values,
        });
        email.as_object_mut().unwrap().extend(into_map(bodies));
        let r = env.create(email).await;
        let created = &r[1]["created"]["d1"];
        assert!(created["id"].is_string(), "{r}");
        let raw = env.raw(&env.ana, created["blobId"].as_str().unwrap()).await;
        assert_eq!(created["size"], raw.len());
        let meta = rp_mime::parse(&raw);
        let media = format!("{}/{}", meta.body.media_type, meta.body.media_subtype);
        assert_eq!(media, root);

        // What Email/get makes of it is what was asked for.
        let email = env.get(created["id"].as_str().unwrap()).await;
        assert_eq!(email["subject"], "Informe del año");
        assert_eq!(email["keywords"], json!({ "$draft": true, "$seen": true }));
        let count = |key: &str| email[key].as_array().unwrap().len();
        if texts == 1 {
            let text_parts = email["textBody"].as_array().unwrap();
            assert!(
                text_parts.iter().all(|p| p["type"] == "text/plain"),
                "{email}"
            );
        }
        assert_eq!(
            email["htmlBody"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|p| p["type"] == "text/html")
                .count(),
            htmls
        );
        assert_eq!(count("attachments"), attachments);
        if texts == 1 {
            let part = &email["textBody"][0]["partId"];
            let value = &email["bodyValues"][part.as_str().unwrap()]["value"];
            assert_eq!(
                value.as_str().unwrap().trim_end(),
                "Hola, ¿qué tal?\r\nSegunda línea."
            );
        }
        // Attachments come back byte for byte.
        for part in email["attachments"].as_array().unwrap() {
            let bytes = env.raw(&env.ana, part["blobId"].as_str().unwrap()).await;
            match part["type"].as_str().unwrap() {
                "image/png" => {
                    assert_eq!(bytes, logo);
                    assert_eq!(part["cid"], "logo@ana");
                    assert_eq!(part["disposition"], "inline");
                }
                "application/pdf" => {
                    assert_eq!(bytes, report);
                    assert_eq!(part["name"], "informe año 2026.pdf");
                }
                other => panic!("unexpected {other}"),
            }
        }
        assert_eq!(
            email["hasAttachment"],
            json!(attachments == 2 || root == "multipart/mixed")
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn drafts_encode_headers_and_set_ids() {
    let env = Env::new().await;
    let r = env
        .create(json!({
            "from": [address(Some("Ana Ruiz Pérez"), "ana@example.org")],
            "to": [address(Some("Eva \"la jefa\" Núñez"), "eva@example.org"),
                   address(None, "luis@example.org")],
            "cc": [address(Some("日本 太郎"), "taro@example.net")],
            "bcc": [address(None, "secret@example.net")],
            "replyTo": [address(None, "ventas@example.org")],
            "subject": "Reunión: ¿mañana a las 10? — confirmad, por favor, que es importante",
            "sentAt": "2026-11-06T10:00:00+01:00",
            "receivedAt": "2026-11-06T09:00:05Z",
            "inReplyTo": ["orig@example.net"],
            "references": ["root@example.net", "orig@example.net"],
            "textBody": [{ "partId": "1" }],
            "bodyValues": { "1": { "value": "x" } },
        }))
        .await;
    let created = &r[1]["created"]["d1"];
    let id = created["id"].as_str().unwrap();
    let raw = env.raw(&env.ana, created["blobId"].as_str().unwrap()).await;
    for line in raw.split(|&b| b == b'\n') {
        assert!(line.is_ascii() && line.len() <= 78, "{line:?}");
    }
    let email = env.get(id).await;
    assert_eq!(
        email["subject"],
        "Reunión: ¿mañana a las 10? — confirmad, por favor, que es importante"
    );
    assert_eq!(
        email["from"],
        json!([address(Some("Ana Ruiz Pérez"), "ana@example.org")])
    );
    assert_eq!(
        email["to"],
        json!([
            address(Some("Eva \"la jefa\" Núñez"), "eva@example.org"),
            address(None, "luis@example.org")
        ])
    );
    assert_eq!(email["cc"][0]["name"], "日本 太郎");
    assert_eq!(email["bcc"], json!([address(None, "secret@example.net")]));
    assert_eq!(email["replyTo"][0]["email"], "ventas@example.org");
    assert_eq!(email["sentAt"], "2026-11-06T10:00:00+01:00");
    assert_eq!(email["receivedAt"], "2026-11-06T09:00:05Z");
    assert_eq!(email["inReplyTo"], json!(["orig@example.net"]));
    assert_eq!(
        email["references"],
        json!(["root@example.net", "orig@example.net"])
    );
    assert_eq!(email["threadId"], created["threadId"]);
    let message_id = email["messageId"][0].as_str().unwrap();
    assert!(message_id.ends_with("@example.org"), "{message_id}");
    assert!(has_header(&raw, "Date") && has_header(&raw, "MIME-Version"));
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_drafts_are_refused_with_the_right_error() {
    let env = Env::new().await;
    let kind = |r: &Value| {
        r[1]["notCreated"]["d1"]["type"]
            .as_str()
            .unwrap()
            .to_owned()
    };

    let foreign = env
        .create(json!({ "from": [address(None, "eva@example.org")] }))
        .await;
    assert_eq!(kind(&foreign), "forbidden");
    assert_eq!(
        foreign[1]["notCreated"]["d1"]["properties"],
        json!(["from"])
    );

    for (email, property) in [
        (json!({ "id": "E1" }), "id"),
        (json!({ "headers": [] }), "headers"),
        (json!({ "mailboxIds": { "M999": true } }), "mailboxIds"),
        (json!({ "mailboxIds": {} }), "mailboxIds"),
        (json!({ "keywords": { "a b": true } }), "keywords"),
        (json!({ "to": [{ "email": "not an address" }] }), "to"),
        (json!({ "sentAt": "yesterday" }), "sentAt"),
        (json!({ "messageId": ["a b"] }), "messageId"),
        (json!({ "textBody": [{ "partId": "missing" }] }), "textBody"),
        (
            json!({ "htmlBody": [{ "partId": "h", "type": "text/plain" }],
                 "bodyValues": { "h": { "value": "x" } } }),
            "htmlBody",
        ),
        (
            json!({ "attachments": [{ "type": "image/png" }] }),
            "attachments",
        ),
    ] {
        let r = env.create(email.clone()).await;
        assert_eq!(kind(&r), "invalidProperties", "{email}");
        assert_eq!(
            r[1]["notCreated"]["d1"]["properties"],
            json!([property]),
            "{email}"
        );
    }

    let missing = env
        .create(json!({ "attachments": [{ "blobId": format!("U{}", "0".repeat(64)) }] }))
        .await;
    assert_eq!(kind(&missing), "blobNotFound");
    // Another account's uploads and emails are not blobs of Ana's.
    let mut writer = env.mail.upload_writer(env.eva.org_id).await.unwrap();
    writer.write(b"eva's").await.unwrap();
    let (hash, size) = writer.finish().await.unwrap();
    let evas = upload(&env.mail, &env.eva, hash, "text/plain", size)
        .await
        .unwrap();
    let r = env
        .create(json!({ "attachments": [{ "blobId": evas["blobId"] }] }))
        .await;
    assert_eq!(kind(&r), "blobNotFound");
    assert!(
        download(&env.mail, &env.ana, evas["blobId"].as_str().unwrap())
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn drafts_take_any_keyword_and_several_mailboxes() {
    let env = Env::new().await;
    let inbox = env.mailbox(&env.ana, "inbox").await;
    let drafts = env.mailbox(&env.ana, "drafts").await;
    let r = env
        .create(json!({
            "mailboxIds": { drafts.clone(): true, inbox.clone(): true },
            "keywords": { "$draft": true, "$Junk": true, "work": true },
            "subject": "x",
        }))
        .await;
    let id = r[1]["created"]["d1"]["id"].as_str().unwrap().to_owned();
    let email = env.get(&id).await;
    assert_eq!(
        email["mailboxIds"],
        json!({ drafts.clone(): true, inbox.clone(): true })
    );
    assert_eq!(
        email["keywords"],
        json!({ "$draft": true, "$junk": true, "work": true })
    );
    // All of it stored with the message, in one transaction, rather than
    // changed into it afterwards: the email's only change is its creation.
    let changes = env.mail.changes_since(env.ana.id, 0, 1_000).await.unwrap();
    let email_id = ids::parse_email(&id).unwrap();
    let of_email: Vec<&str> = changes
        .iter()
        .filter(|c| c.kind == "email" && c.object_id == email_id)
        .map(|c| c.op.as_str())
        .collect();
    assert_eq!(of_email, ["c"]);
}

#[tokio::test(flavor = "multi_thread")]
async fn uploads_download_and_attach() {
    let env = Env::new().await;
    let bytes = b"col1,col2\n\xc3\xb1,2\n";
    let r = env.upload(bytes, "text/csv").await;
    assert_eq!(r["accountId"], env.id());
    assert_eq!(r["type"], "text/csv");
    assert_eq!(r["size"], bytes.len());
    let blob = r["blobId"].as_str().unwrap();
    let got = download(&env.mail, &env.ana, blob).await.unwrap().unwrap();
    assert_eq!(
        (got.bytes.as_slice(), got.content_type.as_str()),
        (&bytes[..], "text/csv")
    );

    // The type of the upload is the fallback for the attachment.
    let r = env
        .create(json!({ "attachments": [{ "blobId": blob, "name": "datos.csv" }] }))
        .await;
    let id = r[1]["created"]["d1"]["id"].as_str().unwrap().to_owned();
    let email = env.get(&id).await;
    assert_eq!(email["attachments"][0]["type"], "text/csv");
    // The email keeps the upload alive past its expiry.
    let hash = ids::parse_upload_blob(blob).unwrap();
    let upload = env.mail.upload(env.ana.id, &hash).await.unwrap().unwrap();
    assert_eq!(upload.email_id, ids::parse_email(&id));
}

#[tokio::test(flavor = "multi_thread")]
async fn one_request_creates_sends_and_files_a_draft() {
    let env = Env::new().await;
    let drafts = env.mailbox(&env.ana, "drafts").await;
    let identity = env.identity().await;
    let report: Vec<u8> = (0..200u8).collect();
    let report_blob = env.upload(&report, "application/octet-stream").await["blobId"].clone();

    let r = api(
        &env.mail,
        &env.ana,
        json!({
            "using": ALL,
            "createdIds": {},
            "methodCalls": [
                ["Email/set", {
                    "accountId": env.id(),
                    "create": { "d1": {
                        "mailboxIds": { drafts.clone(): true },
                        "keywords": { "$draft": true, "$seen": true },
                        "from": [address(Some("Ana Ruiz"), "ana@example.org")],
                        "to": [address(Some("Eva"), "eva@example.org")],
                        "bcc": [address(None, "luis@example.org")],
                        "subject": "Envío con copia oculta",
                        "textBody": [{ "partId": "t" }],
                        "bodyValues": { "t": { "value": "Hola Eva." } },
                        "attachments": [{ "blobId": report_blob, "name": "datos.bin" }],
                    } },
                }, "c1"],
                ["EmailSubmission/set", {
                    "accountId": env.id(),
                    "create": { "s1": { "identityId": identity, "emailId": "#d1" } },
                    "onSuccessUpdateEmail": { "#s1": { "keywords/$draft": null } },
                }, "c2"],
                // The name picks the implicit Email/set among c2's answers.
                ["Core/echo", {
                    "#implicit": { "resultOf": "c2", "name": "Email/set", "path": "/updated" },
                }, "c3"],
                ["EmailSubmission/get", { "accountId": env.id(), "ids": null }, "c4"],
            ],
        }),
    )
    .await
    .unwrap();
    let responses = r["methodResponses"].as_array().unwrap();
    let names: Vec<&str> = responses.iter().map(|r| r[0].as_str().unwrap()).collect();
    assert_eq!(
        names,
        [
            "Email/set",
            "EmailSubmission/set",
            "Email/set",
            "Core/echo",
            "EmailSubmission/get"
        ],
        "{r}"
    );
    let email_id = responses[0][1]["created"]["d1"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let submission = &responses[1][1]["created"]["s1"];
    let submission_id = submission["id"].as_str().unwrap().to_owned();
    assert_eq!(submission["undoStatus"], "final");
    // The implicit Email/set, under the same call id.
    assert_eq!(responses[2][2], "c2");
    assert_eq!(
        responses[2][1]["updated"],
        json!({ email_id.clone(): null })
    );
    assert_eq!(
        r["createdIds"],
        json!({ "d1": email_id.clone(), "s1": submission_id.clone() })
    );

    assert_eq!(
        responses[3][1],
        json!({ "implicit": { email_id.clone(): null } })
    );
    let got = &responses[4][1]["list"][0];
    assert_eq!(got["id"], submission_id);
    assert_eq!(got["emailId"], email_id);
    assert_eq!(got["identityId"], identity);
    assert_eq!(got["undoStatus"], "final");
    assert_eq!(
        got["envelope"],
        json!({
            "mailFrom": { "email": "ana@example.org", "parameters": null },
            "rcptTo": [
                { "email": "eva@example.org", "parameters": null },
                { "email": "luis@example.org", "parameters": null },
            ],
        })
    );
    assert_eq!(
        got["deliveryStatus"]["eva@example.org"]["delivered"],
        "queued"
    );

    // Eva and Luis got it, without the Bcc header; Ana's copy keeps it.
    for account in [&env.eva, &env.luis] {
        let inbox = env.inbox(account).await;
        assert_eq!(inbox.len(), 1);
        let raw = &inbox[0];
        assert!(!has_header(raw, "Bcc"));
        assert!(!String::from_utf8_lossy(raw).contains("luis@example.org>"));
        let meta = rp_mime::parse(raw);
        assert_eq!(
            meta.envelope.subject.as_deref(),
            Some("Envío con copia oculta")
        );
        let attachment = meta.part(&[2]).unwrap();
        assert_eq!(rp_mime::part_bytes(raw, attachment), report);
    }
    let sent = env.get(&email_id).await;
    assert_eq!(sent["bcc"], json!([address(None, "luis@example.org")]));
    assert_eq!(sent["keywords"], json!({ "$seen": true }));

    let all = env
        .call(
            "EmailSubmission/get",
            json!({ "accountId": env.id(), "ids": null }),
        )
        .await;
    assert_eq!(all[1]["list"].as_array().unwrap().len(), 1);
    let r = env
        .call(
            "EmailSubmission/set",
            json!({ "accountId": env.id(),
                    "update": { submission_id.clone(): { "undoStatus": "canceled" } },
                    "destroy": [submission_id.clone(), "S999"] }),
        )
        .await;
    assert_eq!(r[1]["notUpdated"][&submission_id]["type"], "cannotUnsend");
    assert_eq!(r[1]["notDestroyed"][&submission_id]["type"], "forbidden");
    assert_eq!(r[1]["notDestroyed"]["S999"]["type"], "notFound");
}

#[tokio::test(flavor = "multi_thread")]
async fn creation_references_reach_later_email_set_calls() {
    let env = Env::new().await;
    let drafts = env.mailbox(&env.ana, "drafts").await;
    let r = env
        .calls(json!([
            ["Email/set", { "accountId": env.id(),
                "create": { "d1": { "mailboxIds": { drafts: true }, "subject": "v1" } } }, "a"],
            ["Email/set", { "accountId": env.id(),
                "update": { "#d1": { "keywords/$flagged": true } },
                "destroy": ["#nope"] }, "b"],
        ]))
        .await;
    let id = r[0][1]["created"]["d1"]["id"].as_str().unwrap().to_owned();
    assert_eq!(r[1][1]["updated"], json!({ id.clone(): null }), "{r:?}");
    assert!(r[1][1]["notDestroyed"]["#nope"].is_object());
    assert_eq!(env.get(&id).await["keywords"], json!({ "$flagged": true }));
}

#[tokio::test(flavor = "multi_thread")]
async fn submissions_are_refused_with_the_right_error() {
    let env = Env::new().await;
    let identity = env.identity().await;
    let submit = |email: Value| {
        let env = &env;
        let identity = identity.clone();
        async move {
            let r = env.create(email).await;
            let id = r[1]["created"]["d1"]["id"].as_str().unwrap().to_owned();
            let r = env
                .call(
                    "EmailSubmission/set",
                    json!({ "accountId": env.id(),
                            "create": { "s": { "identityId": identity, "emailId": id } } }),
                )
                .await;
            r[1]["notCreated"]["s"].clone()
        }
    };
    let from = json!([address(None, "ana@example.org")]);

    let error = submit(json!({ "from": from })).await;
    assert_eq!(error["type"], "noRecipients");

    let many: Vec<Value> = (0..101)
        .map(|i| address(None, &format!("r{i}@example.org")))
        .collect();
    let error = submit(json!({ "from": from, "to": many })).await;
    assert_eq!(error["type"], "tooManyRecipients");
    assert_eq!(error["maxRecipients"], 100);

    let error = submit(json!({ "to": [address(None, "eva@example.org")] })).await;
    assert_eq!(error["type"], "invalidEmail");

    // Mail that arrived from someone else cannot be sent as Ana's.
    let inbox = env
        .mail
        .mailbox(env.ana.id, "INBOX")
        .await
        .unwrap()
        .unwrap();
    let delivered = env
        .mail
        .append(
            &env.ana,
            inbox.id,
            Arc::new(b"From: eva@example.org\r\nTo: luis@example.org\r\n\r\nhi\r\n".to_vec()),
            0,
            None,
        )
        .await
        .unwrap();
    let r = env
        .call(
            "EmailSubmission/set",
            json!({ "accountId": env.id(), "create": {
                "a": { "identityId": identity, "emailId": ids::email(delivered.email_id) },
                "b": { "identityId": "Inope", "emailId": ids::email(delivered.email_id) },
                "c": { "identityId": identity, "emailId": "#unknown" },
                "d": { "identityId": identity, "emailId": "E1", "sendAt": "now" },
            } }),
        )
        .await;
    let errors = &r[1]["notCreated"];
    assert_eq!(errors["a"]["type"], "forbiddenFrom");
    assert_eq!(errors["b"]["properties"], json!(["identityId"]));
    assert_eq!(errors["c"]["properties"], json!(["emailId"]));
    assert_eq!(errors["d"]["properties"], json!(["sendAt"]));
    assert_eq!(r[1]["created"], Value::Null);
    assert!(env.inbox(&env.luis).await.is_empty());

    // An explicit envelope must be from Ana too.
    let r = env
        .create(json!({ "from": from, "to": [address(None, "eva@example.org")] }))
        .await;
    let id = r[1]["created"]["d1"]["id"].as_str().unwrap().to_owned();
    let r = env
        .call(
            "EmailSubmission/set",
            json!({ "accountId": env.id(), "create": { "s": {
                "identityId": identity, "emailId": id,
                "envelope": { "mailFrom": { "email": "eva@example.org" },
                              "rcptTo": [{ "email": "luis@example.org" }] } } } }),
        )
        .await;
    assert_eq!(r[1]["notCreated"]["s"]["type"], "forbiddenMailFrom");
    let r = env
        .call(
            "EmailSubmission/set",
            json!({ "accountId": env.id(), "create": { "s": {
                "identityId": identity, "emailId": id,
                "envelope": { "mailFrom": { "email": "ana@example.org" },
                              "rcptTo": [{ "email": "luis@example.org" }] } } } }),
        )
        .await;
    assert!(r[1]["created"]["s"]["id"].is_string(), "{r}");
    // The envelope decides: Luis got it, Eva did not.
    assert_eq!(env.inbox(&env.luis).await.len(), 1);
    assert!(env.inbox(&env.eva).await.is_empty());
}

/// A send marks the email (`Mail::begin_sending`) before it reads it and
/// holds the mark until its submission is recorded: the triggers fail the
/// queueing and the record of any send without one. Without the mark,
/// `Mail::destroy_unsent_email` could remove the email between the two,
/// and a message would leave with no email and no Sent copy. The mark ends
/// with the send, whether it was recorded or refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_send_marks_its_email_until_the_submission_is_recorded() {
    let env = Env::new().await;
    env.store
        .execute_sql(
            "CREATE FUNCTION unmarked_send() RETURNS trigger LANGUAGE plpgsql \
             AS $$ BEGIN \
             IF NOT EXISTS (SELECT 1 FROM email_sending WHERE account_id = NEW.account_id) \
             THEN RAISE EXCEPTION 'a send without a mark'; END IF; \
             RETURN NEW; END $$; \
             CREATE TRIGGER unmarked_queue BEFORE INSERT ON queue_message \
             FOR EACH ROW EXECUTE FUNCTION unmarked_send(); \
             CREATE TRIGGER unmarked_record BEFORE INSERT ON email_submission \
             FOR EACH ROW EXECUTE FUNCTION unmarked_send();",
        )
        .await;
    let identity = env.identity().await;
    let drafts = env.mailbox(&env.ana, "drafts").await;
    let expected = rp_mail::UnsentEmail {
        mailboxes: vec![ids::parse_mailbox(&drafts).unwrap()],
        keywords: rp_mail::KeywordSet::default(),
    };
    let from = json!([address(None, "ana@example.org")]);
    let many: Vec<Value> = (0..101)
        .map(|i| address(None, &format!("r{i}@example.org")))
        .collect();
    for (to, sent) in [
        (json!([address(None, "eva@example.org")]), true),
        (json!(many), false),
    ] {
        let r = env.create(json!({ "from": from, "to": to })).await;
        let id = r[1]["created"]["d1"]["id"].as_str().unwrap().to_owned();
        let r = env
            .call(
                "EmailSubmission/set",
                json!({ "accountId": env.id(),
                        "create": { "s": { "identityId": identity, "emailId": id } } }),
            )
            .await;
        assert_eq!(r[1]["created"]["s"]["id"].is_string(), sent, "{r}");
        // The send ended: only what it did keeps the email now.
        let outcome = env
            .mail
            .destroy_unsent_email(env.ana.id, ids::parse_email(&id).unwrap(), expected.clone())
            .await
            .unwrap();
        let wanted = if sent {
            rp_mail::UnsentDestroy::Submitted
        } else {
            rp_mail::UnsentDestroy::Destroyed
        };
        assert_eq!(outcome, wanted, "{r}");
    }
    assert_eq!(env.inbox(&env.eva).await.len(), 1);
}

/// A send that fails after the queue took its message (its submission
/// cannot be recorded) keeps its mark: the message leaves with nothing
/// recorded, so the mark is all that keeps `Mail::destroy_unsent_email`
/// from destroying the email, unchanged in Drafts, of a message that went
/// out. The mark stops nothing else: the user destroys the email as any
/// other.
#[tokio::test(flavor = "multi_thread")]
async fn a_send_whose_outcome_is_unknown_keeps_its_mark() {
    let env = Env::new().await;
    env.store
        .execute_sql(
            "CREATE FUNCTION refuse_submission() RETURNS trigger LANGUAGE plpgsql \
             AS $$ BEGIN RAISE EXCEPTION 'injected failure'; END $$; \
             CREATE TRIGGER refuse_submission BEFORE INSERT ON email_submission \
             FOR EACH ROW EXECUTE FUNCTION refuse_submission();",
        )
        .await;
    let identity = env.identity().await;
    let drafts = env.mailbox(&env.ana, "drafts").await;
    let expected = rp_mail::UnsentEmail {
        mailboxes: vec![ids::parse_mailbox(&drafts).unwrap()],
        keywords: rp_mail::KeywordSet::default(),
    };
    let r = env
        .create(json!({ "from": [address(None, "ana@example.org")],
                        "to": [address(None, "eva@example.org")] }))
        .await;
    let id = r[1]["created"]["d1"]["id"].as_str().unwrap().to_owned();
    let r = env
        .call(
            "EmailSubmission/set",
            json!({ "accountId": env.id(),
                    "create": { "s": { "identityId": identity, "emailId": id } } }),
        )
        .await;
    // The method failed as a whole, and the message was queued.
    assert_eq!(r[0], "error", "{r}");
    assert_eq!(env.inbox(&env.eva).await.len(), 1);
    let email = ids::parse_email(&id).unwrap();
    let outcome = env
        .mail
        .destroy_unsent_email(env.ana.id, email, expected.clone())
        .await
        .unwrap();
    assert_eq!(outcome, rp_mail::UnsentDestroy::Sending);
    assert!(env.mail.email(env.ana.id, email).await.unwrap().is_some());
    // Not yet old enough to go with the cleanup.
    assert_eq!(env.mail.purge_sending_marks().await.unwrap(), 0);
    let r = env
        .call(
            "Email/set",
            json!({ "accountId": env.id(), "destroy": [id] }),
        )
        .await;
    assert_eq!(r[1]["destroyed"], json!([id]), "{r}");
}

/// docs/attachments.md rule 6: a send whose attachment the sender's domain
/// blocks is refused with `forbiddenToSend` and the reason, and nothing
/// is queued; section 7: the session tells the composer the list.
#[tokio::test(flavor = "multi_thread")]
async fn a_blocked_attachment_is_forbidden_to_send() {
    use rp_mail::attachments::AttachmentPolicyChange;
    let env = Env::new().await;
    let identity = env.identity().await;
    let blob = env.upload(b"MZ", "application/octet-stream").await["blobId"].clone();
    let r = env
        .create(json!({
            "from": [address(None, "ana@example.org")],
            "to": [address(None, "eva@example.org")],
            "subject": "Tool",
            "attachments": [{ "blobId": blob, "name": "Factura.PDF.exe" }],
        }))
        .await;
    let draft = r[1]["created"]["d1"]["id"].as_str().unwrap().to_owned();
    let r = env
        .call(
            "EmailSubmission/set",
            json!({
                "accountId": env.id(),
                "create": { "s1": { "identityId": identity, "emailId": draft } },
            }),
        )
        .await;
    assert_eq!(
        r[1]["notCreated"]["s1"],
        json!({
            "type": "forbiddenToSend",
            "description": "attachment type not allowed: Factura.PDF.exe",
            "attachmentRefusal": { "reason": "type", "path": ["Factura.PDF.exe"] },
        }),
        "{r}"
    );
    assert!(env.mail.submissions(env.ana.id).await.unwrap().is_empty());

    let s = session(&env.mail, &env.ana).await;
    let id = env.id();
    assert_eq!(s["capabilities"][RUSTPOST_ATTACHMENTS], json!({}));
    assert_eq!(s["primaryAccounts"][RUSTPOST_ATTACHMENTS], json!(id));
    let own = &s["accounts"][&id]["accountCapabilities"][RUSTPOST_ATTACHMENTS];
    let builtin: Vec<&str> = rp_mime::attachments::DEFAULT_BLOCKED.to_vec();
    assert_eq!(
        own,
        &json!({ "policies": { "example.org": {
            "blockedExtensions": builtin, "blockEncrypted": false } } })
    );

    // Disabled: no longer in the session, and the send goes.
    env.mail
        .update_attachment_policy(
            "example.org",
            AttachmentPolicyChange {
                enabled: false,
                use_defaults: true,
                extensions: Vec::new(),
                block_encrypted: false,
                expected_revision: 0,
                save_id: None,
            },
        )
        .await
        .unwrap();
    let s = session(&env.mail, &env.ana).await;
    assert_eq!(
        s["accounts"][&id]["accountCapabilities"][RUSTPOST_ATTACHMENTS],
        json!({ "policies": {} })
    );
    let r = env
        .call(
            "EmailSubmission/set",
            json!({
                "accountId": env.id(),
                "create": { "s1": { "identityId": identity, "emailId": draft } },
            }),
        )
        .await;
    assert!(r[1]["created"]["s1"].is_object(), "{r}");
    // A client may name the capability in `using`.
    let r = env
        .request(&env.ana, &[CORE, MAIL, RUSTPOST_ATTACHMENTS], json!([]))
        .await;
    assert!(r["methodResponses"].is_array(), "{r}");
}

/// docs/attachments.md 7: the capability gives blockEncrypted as stored,
/// and the session state moves when a policy of the account's domains is
/// saved.
#[tokio::test(flavor = "multi_thread")]
async fn the_session_follows_the_attachment_policies() {
    use rp_mail::attachments::AttachmentPolicyChange;
    let env = Env::new().await;
    let id = env.id();
    let before = session(&env.mail, &env.ana).await["state"].clone();
    let save = |revision: i64| AttachmentPolicyChange {
        enabled: true,
        use_defaults: false,
        extensions: vec!["exe".into()],
        block_encrypted: true,
        expected_revision: revision,
        save_id: None,
    };
    let saved = env
        .mail
        .update_attachment_policy("example.org", save(0))
        .await
        .unwrap();
    let s = session(&env.mail, &env.ana).await;
    assert_ne!(s["state"], before);
    // Every save moves it, one that changes nothing too: the state follows
    // the revision.
    env.mail
        .update_attachment_policy("example.org", save(saved.revision))
        .await
        .unwrap();
    let later = session(&env.mail, &env.ana).await;
    assert_ne!(later["state"], s["state"]);
    let s = later;
    assert_eq!(
        s["accounts"][&id]["accountCapabilities"][RUSTPOST_ATTACHMENTS],
        json!({ "policies": { "example.org": {
            "blockedExtensions": ["exe"], "blockEncrypted": true } } })
    );
    // The same state while nothing changes, in the session and in answers.
    let again = session(&env.mail, &env.ana).await;
    assert_eq!(again["state"], s["state"]);
    let r = env.request(&env.ana, &[CORE, MAIL], json!([])).await;
    assert_eq!(r["sessionState"], s["state"]);
}

/// A ZIP with one stored entry; `flags` 1 marks it encrypted.
fn stored_zip(name: &str, data: &[u8], flags: u16) -> Vec<u8> {
    let (name_len, size) = (name.len() as u16, data.len() as u32);
    let mut out = b"PK\x03\x04".to_vec();
    for v in [20u16, flags, 0, 0, 0] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    for v in [0u32, size, size] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&name_len.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(data);
    let central_at = out.len() as u32;
    out.extend_from_slice(b"PK\x01\x02");
    for v in [20u16, 20, flags, 0, 0, 0] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    for v in [0u32, size, size] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    for v in [name_len, 0, 0, 0, 0] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    let central_len = out.len() as u32 - central_at;
    out.extend_from_slice(b"PK\x05\x06");
    for v in [0u16, 0, 1, 1] {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out.extend_from_slice(&central_len.to_le_bytes());
    out.extend_from_slice(&central_at.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// docs/attachments.md 3: the refusal as data for each reason, the path
/// into archives, the description in Unicode (the SMTP reply is the one in
/// US-ASCII), and the send's mark ended by the refusal.
#[tokio::test(flavor = "multi_thread")]
async fn each_attachment_refusal_is_given_as_data() {
    use rp_mail::attachments::AttachmentPolicyChange;
    let env = Env::new().await;
    env.mail
        .update_attachment_policy(
            "example.org",
            AttachmentPolicyChange {
                enabled: true,
                use_defaults: true,
                extensions: Vec::new(),
                block_encrypted: true,
                expected_revision: 0,
                save_id: None,
            },
        )
        .await
        .unwrap();
    let identity = env.identity().await;
    let drafts = env.mailbox(&env.ana, "drafts").await;
    let expected = rp_mail::UnsentEmail {
        mailboxes: vec![ids::parse_mailbox(&drafts).unwrap()],
        keywords: rp_mail::KeywordSet::default(),
    };
    let cases = [
        (
            "photos.zip",
            stored_zip("run.js", b"x", 0),
            "attachment type not allowed: photos.zip (contains run.js)",
            json!({ "reason": "type", "path": ["photos.zip", "run.js"] }),
        ),
        (
            "R\u{e9}sum\u{e9}.exe",
            b"MZ".to_vec(),
            "attachment type not allowed: R\u{e9}sum\u{e9}.exe",
            json!({ "reason": "type", "path": ["R\u{e9}sum\u{e9}.exe"] }),
        ),
        (
            "secret.zip",
            stored_zip("a.txt", b"x", 1),
            "password-protected archive not allowed: secret.zip",
            json!({ "reason": "encrypted", "path": ["secret.zip"] }),
        ),
        (
            "a.zip",
            b"not a zip".to_vec(),
            "attachment could not be checked: a.zip",
            json!({ "reason": "unchecked", "path": ["a.zip"] }),
        ),
    ];
    for (name, bytes, description, refusal) in cases {
        let blob = env.upload(&bytes, "application/octet-stream").await["blobId"].clone();
        let r = env
            .create(json!({
                "from": [address(None, "ana@example.org")],
                "to": [address(None, "eva@example.org")],
                "attachments": [{ "blobId": blob, "name": name }],
            }))
            .await;
        let draft = r[1]["created"]["d1"]["id"].as_str().unwrap().to_owned();
        let r = env
            .call(
                "EmailSubmission/set",
                json!({
                    "accountId": env.id(),
                    "create": { "s1": { "identityId": identity, "emailId": draft } },
                }),
            )
            .await;
        assert_eq!(
            r[1]["notCreated"]["s1"],
            json!({
                "type": "forbiddenToSend",
                "description": description,
                "attachmentRefusal": refusal,
            }),
            "{name}: {r}"
        );
        // The send ended with its refusal: nothing keeps the draft.
        let outcome = env
            .mail
            .destroy_unsent_email(
                env.ana.id,
                ids::parse_email(&draft).unwrap(),
                expected.clone(),
            )
            .await
            .unwrap();
        assert_eq!(outcome, rp_mail::UnsentDestroy::Destroyed, "{name}");
    }
    assert!(env.mail.submissions(env.ana.id).await.unwrap().is_empty());
}

/// docs/attachments.md 7: the capability and the state come from one
/// read. When the policies cannot be read the session gives none and a
/// state that says so, so a client fetches it again once they can be.
#[tokio::test(flavor = "multi_thread")]
async fn a_session_without_its_attachment_policies_says_so_in_its_state() {
    let env = Env::new().await;
    let id = env.id();
    let s = session(&env.mail, &env.ana).await;
    let state = s["state"].as_str().unwrap().to_owned();
    assert!(!state.ends_with("-x"), "{state}");
    env.store
        .execute_sql("ALTER TABLE attachment_policy RENAME TO attachment_policy_away")
        .await;
    let broken = session(&env.mail, &env.ana).await;
    assert_eq!(
        broken["accounts"][&id]["accountCapabilities"][RUSTPOST_ATTACHMENTS],
        json!({ "policies": {} })
    );
    assert!(
        broken["state"].as_str().unwrap().ends_with("-x"),
        "{broken}"
    );
    let r = env.request(&env.ana, &[CORE, MAIL], json!([])).await;
    assert_eq!(r["sessionState"], broken["state"]);
    env.store
        .execute_sql("ALTER TABLE attachment_policy_away RENAME TO attachment_policy")
        .await;
    let again = session(&env.mail, &env.ana).await;
    assert_eq!(again["state"], json!(state));
}

/// docs/attachments.md 7: the capability and the state come from one read.
/// A view gives each read of the policy another revision, and the list
/// tells which read it was (even revisions block `exe`, odd ones `js`):
/// the state's revision must be the one of the list the capability shows.
#[tokio::test(flavor = "multi_thread")]
async fn the_attachment_capability_and_state_come_from_one_read() {
    use rp_mail::attachments::AttachmentPolicyChange;
    let env = Env::new().await;
    env.mail
        .update_attachment_policy(
            "example.org",
            AttachmentPolicyChange {
                enabled: true,
                use_defaults: false,
                extensions: vec!["exe".into()],
                block_encrypted: false,
                expected_revision: 0,
                save_id: None,
            },
        )
        .await
        .unwrap();
    env.store
        .execute_sql(
            "ALTER TABLE attachment_policy RENAME TO attachment_policy_real; \
             CREATE SEQUENCE flip; \
             CREATE VIEW attachment_policy AS SELECT domain, enabled, \
             CASE WHEN n % 2 = 0 THEN '[\"exe\"]' ELSE '[\"js\"]' END AS extensions, \
             block_encrypted, n AS revision, updated_at, save_id \
             FROM (SELECT p.*, nextval('flip') AS n FROM attachment_policy_real p) t;",
        )
        .await;
    let fingerprint = |revision: i64| {
        let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
        for byte in format!("example.org:{revision};").bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
        format!("{hash:016x}")
    };
    let id = env.id();
    for _ in 0..4 {
        let s = session(&env.mail, &env.ana).await;
        let state = s["state"].as_str().unwrap();
        let segment = state.rsplit('-').next().unwrap();
        let revision = (1..=64)
            .find(|&r| fingerprint(r) == segment)
            .unwrap_or_else(|| panic!("no revision gives {state}"));
        let list = &s["accounts"][&id]["accountCapabilities"][RUSTPOST_ATTACHMENTS]["policies"]["example.org"]
            ["blockedExtensions"];
        let expected = if revision % 2 == 0 { "exe" } else { "js" };
        assert_eq!(list, &json!([expected]), "revision {revision}");
    }
}

/// Blocked attachments and the quota together (docs/attachments.md 7,
/// docs/quota.md 3 and 4): the session announces both; a draft that fits
/// with a blocked attachment is created, and its send is
/// `forbiddenToSend`; a draft that does not fit is `overQuota`, so a send
/// that names it never reaches the attachment check, and nothing is queued
/// either way.
#[tokio::test(flavor = "multi_thread")]
async fn a_blocked_attachment_and_a_full_mailbox_each_have_their_set_error() {
    let env = Env::new().await;
    let s = session(&env.mail, &env.ana).await;
    let id = env.id();
    for capability in [RUSTPOST_ATTACHMENTS, QUOTA] {
        assert_eq!(s["capabilities"][capability], json!({}), "{capability}");
        assert_eq!(s["primaryAccounts"][capability], json!(id), "{capability}");
        assert!(s["accounts"][&id]["accountCapabilities"][capability].is_object());
    }
    let identity = env.identity().await;
    let drafts = env.mailbox(&env.ana, "drafts").await;
    let blob = env.upload(b"MZ", "application/octet-stream").await["blobId"].clone();
    let email = |subject: &str| {
        json!({
            "mailboxIds": { &drafts: true },
            "from": [address(None, "ana@example.org")],
            "to": [address(None, "eva@example.org")],
            "subject": subject,
            "attachments": [{ "blobId": blob, "name": "run.exe" }],
        })
    };
    let send = |create: &str| {
        json!({ "accountId": env.id(),
            "create": { "s": { "identityId": identity, "emailId": format!("#{create}") } } })
    };
    // It fits: created, then refused for its attachment.
    let r = env
        .calls(json!([
            ["Email/set", { "accountId": env.id(), "create": { "d": email("fits") } }, "0"],
            ["EmailSubmission/set", send("d"), "1"],
        ]))
        .await;
    assert!(r[0][1]["created"]["d"]["id"].is_string(), "{r:?}");
    assert_eq!(
        r[1][1]["notCreated"]["s"]["type"], "forbiddenToSend",
        "{r:?}"
    );
    // No room: the draft is overQuota, and its send is not checked.
    let used = env.mail.quota(env.ana.id).await.unwrap().used;
    let update = rp_mail::admin::UserUpdate {
        quota_bytes: Some(Some(used)),
        ..Default::default()
    };
    env.mail
        .update_user(None, env.ana.id, update)
        .await
        .unwrap();
    let r = env
        .calls(json!([
            ["Email/set", { "accountId": env.id(), "create": { "d": email("full") } }, "0"],
            ["EmailSubmission/set", send("d"), "1"],
        ]))
        .await;
    assert_eq!(r[0][1]["notCreated"]["d"]["type"], "overQuota", "{r:?}");
    assert_ne!(
        r[1][1]["notCreated"]["s"]["type"], "forbiddenToSend",
        "{r:?}"
    );
    assert!(env.mail.submissions(env.ana.id).await.unwrap().is_empty());
}
