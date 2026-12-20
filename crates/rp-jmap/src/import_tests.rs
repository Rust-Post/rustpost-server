//! `Email/import` and sending what it stored, end to end on a disposable
//! PostgreSQL store (docs/crypto.md sections 5.2 and 5.6).

use super::*;
use rp_blob::FsBlobStore;
use sha2::{Digest, Sha256};
use std::sync::Arc;

const ALL: [&str; 3] = [CORE, MAIL, SUBMISSION];

/// A PGP/MIME signed message as the webmail writes it (section 4.4 (a)).
pub(crate) const SIGNED: &[u8] = b"From: Ana Ruiz <ana@example.org>\r\n\
    To: Eva <eva@example.org>\r\n\
    Subject: Contract draft\r\n\
    Date: Sat, 28 Nov 2026 10:00:00 +0000\r\n\
    Message-ID: <0193c1f0a1b27c3d9e8f@example.org>\r\n\
    MIME-Version: 1.0\r\n\
    Content-Type: multipart/signed; boundary=\"rp-s-5f2c0a1b2c3d4e5f\";\r\n \
    micalg=\"pgp-sha512\"; protocol=\"application/pgp-signature\"\r\n\
    \r\n\
    This is an OpenPGP/MIME signed message (RFC 3156 and RFC 9788).\r\n\
    --rp-s-5f2c0a1b2c3d4e5f\r\n\
    Content-Type: multipart/mixed; boundary=\"rp-m-91ab0c1d2e3f4a5b\"; hp=\"clear\"\r\n\
    From: Ana Ruiz <ana@example.org>\r\n\
    To: Eva <eva@example.org>\r\n\
    Subject: Contract draft\r\n\
    \r\n\
    --rp-m-91ab0c1d2e3f4a5b\r\n\
    Content-Type: text/plain; charset=utf-8\r\n\
    Content-Transfer-Encoding: quoted-printable\r\n\
    \r\n\
    Hola Eva, aqu=C3=AD va el borrador.\r\n\
    --rp-m-91ab0c1d2e3f4a5b\r\n\
    Content-Type: application/pdf; name=\"contract.pdf\"\r\n\
    Content-Disposition: attachment; filename=\"contract.pdf\"\r\n\
    Content-Transfer-Encoding: base64\r\n\
    \r\n\
    JVBERi0xLjcKJeLjz9MK\r\n\
    --rp-m-91ab0c1d2e3f4a5b--\r\n\
    \r\n\
    --rp-s-5f2c0a1b2c3d4e5f\r\n\
    Content-Type: application/pgp-signature; name=\"OpenPGP_signature.asc\"\r\n\
    Content-Disposition: attachment; filename=\"OpenPGP_signature.asc\"\r\n\
    Content-Description: OpenPGP digital signature\r\n\
    \r\n\
    -----BEGIN PGP SIGNATURE-----\r\n\
    \r\n\
    wnUEARYKAB0WIQ\r\n\
    -----END PGP SIGNATURE-----\r\n\
    \r\n\
    --rp-s-5f2c0a1b2c3d4e5f--\r\n";

/// A PGP/MIME encrypted message (section 4.4 (b)) from Ana to `to`, with
/// `extra` header fields such as `Bcc`.
pub(crate) fn encrypted(to: &str, extra: &str, id: &str) -> Vec<u8> {
    format!(
        "From: Ana Ruiz <ana@example.org>\r\n\
         To: {to}\r\n\
         {extra}\
         Subject: [...]\r\n\
         Date: Sat, 28 Nov 2026 10:00:00 +0000\r\n\
         Message-ID: <{id}@example.org>\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: multipart/encrypted; boundary=\"rp-e-0c4d1a2b3c4d5e6f\";\r\n \
         protocol=\"application/pgp-encrypted\"\r\n\
         \r\n\
         This is an OpenPGP/MIME encrypted message (RFC 3156 and RFC 9788).\r\n\
         --rp-e-0c4d1a2b3c4d5e6f\r\n\
         Content-Type: application/pgp-encrypted\r\n\
         Content-Description: PGP/MIME version identification\r\n\
         \r\n\
         Version: 1\r\n\
         \r\n\
         --rp-e-0c4d1a2b3c4d5e6f\r\n\
         Content-Type: application/octet-stream; name=\"encrypted.asc\"\r\n\
         Content-Disposition: inline; filename=\"encrypted.asc\"\r\n\
         Content-Description: OpenPGP encrypted message\r\n\
         \r\n\
         -----BEGIN PGP MESSAGE-----\r\n\
         \r\n\
         wV4DR2b2udXyHrYSAQdAO8nAmJ0lU9W8tC1k+{id}\r\n\
         -----END PGP MESSAGE-----\r\n\
         \r\n\
         --rp-e-0c4d1a2b3c4d5e6f--\r\n"
    )
    .into_bytes()
}

/// The bytes after the top-level header block: what no server may change.
pub(crate) fn after_header(raw: &[u8]) -> &[u8] {
    let meta = rp_mime::parse(raw);
    &raw[meta.body.offset_body as usize..]
}

fn sha256(bytes: &[u8]) -> Vec<u8> {
    Sha256::digest(bytes).to_vec()
}

pub(crate) struct Env {
    _dir: tempfile::TempDir,
    pub mail: Mail,
    pub ana: Account,
    pub eva: Account,
    pub luis: Account,
    /// The store under `mail`, to make its policies unreadable.
    pub pg: Arc<rp_store_postgres::PostgresStore>,
}

impl Env {
    pub async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let pg = Arc::new(rp_store_postgres::testing::store().await);
        let blobs = FsBlobStore::new(dir.path().join("blobs"));
        let mail = Mail::new(pg.clone(), Arc::new(blobs));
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
            mail,
            ana,
            eva,
            pg,
            luis,
        }
    }

    pub fn id(&self) -> String {
        self.ana.id.to_string()
    }

    pub async fn request(&self, account: &Account, body: Value) -> Value {
        api(&self.mail, account, body).await.unwrap()
    }

    /// A request with the crypto domain `crypto` enabled.
    pub async fn request_with(
        &self,
        crypto: &dyn CryptoApi,
        account: &Account,
        body: Value,
    ) -> Value {
        let services = Services {
            contacts: None,
            calendars: None,
            crypto: Some(crypto),
            origin: crate::Origin::Internal,
        };
        api_for(&self.mail, services, account, body).await.unwrap()
    }

    pub async fn calls(&self, calls: Value) -> Vec<Value> {
        let r = self
            .request(&self.ana, json!({ "using": ALL, "methodCalls": calls }))
            .await;
        r["methodResponses"].as_array().unwrap().clone()
    }

    pub async fn call(&self, name: &str, args: Value) -> Value {
        self.calls(json!([[name, args, "c"]])).await.remove(0)
    }

    pub async fn mailbox(&self, account: &Account, role: &str) -> String {
        let r = self
            .request(
                account,
                json!({ "using": ALL, "methodCalls":
                    [["Mailbox/get", { "accountId": account.id.to_string() }, "m"]] }),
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

    pub async fn identity(&self) -> String {
        let r = self
            .call("Identity/get", json!({ "accountId": self.id() }))
            .await;
        r[1]["list"][0]["id"].as_str().unwrap().to_owned()
    }

    pub async fn upload_as(&self, account: &Account, bytes: &[u8], size: Option<u64>) -> String {
        let mut writer = self.mail.upload_writer(account.org_id).await.unwrap();
        writer.write(bytes).await.unwrap();
        let (hash, real) = writer.finish().await.unwrap();
        let r = upload(
            &self.mail,
            account,
            hash,
            "message/rfc822",
            size.unwrap_or(real),
        )
        .await
        .unwrap();
        r["blobId"].as_str().unwrap().to_owned()
    }

    pub async fn upload(&self, bytes: &[u8]) -> String {
        self.upload_as(&self.ana, bytes, None).await
    }

    pub async fn raw(&self, blob_id: &str) -> Vec<u8> {
        download(&self.mail, &self.ana, blob_id)
            .await
            .unwrap()
            .unwrap()
            .bytes
    }

    pub async fn get(&self, id: &str, properties: Value) -> Value {
        let r = self
            .call(
                "Email/get",
                json!({ "accountId": self.id(), "ids": [id], "properties": properties }),
            )
            .await;
        r[1]["list"][0].clone()
    }

    /// The account's INBOX once the outbound queue has run.
    pub async fn inbox(&self, account: &Account) -> Vec<Vec<u8>> {
        let resolver = Arc::new(rp_queue::StaticResolver::default());
        let config = rp_queue::Config::new("mail.example.org", resolver);
        let now = request::unix_now();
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

#[tokio::test(flavor = "multi_thread")]
async fn imported_bytes_are_the_uploaded_bytes() {
    let env = Env::new().await;
    let drafts = env.mailbox(&env.ana, "drafts").await;
    let inbox = env.mailbox(&env.ana, "inbox").await;
    // CRLF, LF-only and 8-bit bytes all stay as they are.
    let lf_only = b"From: ana@example.org\nSubject: caf\xe9\n\nline one  \nline two\n".to_vec();
    let messages = [
        SIGNED.to_vec(),
        encrypted("eva@example.org", "", "a1"),
        lf_only,
    ];
    let mut blobs = Vec::new();
    for raw in &messages {
        blobs.push(env.upload(raw).await);
    }
    let r = env
        .request(
            &env.ana,
            json!({ "using": ALL, "createdIds": {}, "methodCalls": [
                ["Email/import", { "accountId": env.id(), "emails": {
                    "e0": { "blobId": blobs[0], "mailboxIds": { drafts.clone(): true },
                            "keywords": { "$draft": true, "$seen": true } },
                    "e1": { "blobId": blobs[1], "mailboxIds": { drafts.clone(): true, inbox.clone(): true },
                            "keywords": { "$seen": true, "work": true },
                            "receivedAt": "2026-11-28T10:00:00Z" },
                    "e2": { "blobId": blobs[2], "mailboxIds": { inbox.clone(): true } },
                } }, "0"],
            ] }),
        )
        .await;
    let responses = r["methodResponses"].as_array().unwrap();
    let import = &responses[0][1];
    assert_eq!(import["notCreated"], Value::Null, "{r}");
    assert_ne!(import["oldState"], import["newState"]);
    for (i, raw) in messages.iter().enumerate() {
        let created = &import["created"][format!("e{i}")];
        let id = created["id"].as_str().unwrap();
        assert_eq!(r["createdIds"][format!("e{i}")], id);
        assert_eq!(created["size"], raw.len());
        assert_eq!(created["threadId"], format!("T{}", &id[1..]));
        let stored = env.raw(created["blobId"].as_str().unwrap()).await;
        assert_eq!(sha256(&stored), sha256(raw), "e{i}");
        // The upload belongs to the email now, so it does not expire.
        let hash = ids::parse_upload_blob(&blobs[i]).unwrap();
        let upload = env.mail.upload(env.ana.id, &hash).await.unwrap().unwrap();
        assert_eq!(upload.email_id, ids::parse_email(id));
    }
    let ids: Vec<&Value> = (0..3)
        .map(|i| &import["created"][format!("e{i}")]["id"])
        .collect();
    let got = env
        .call(
            "Email/get",
            json!({ "accountId": env.id(), "ids": ids,
                    "properties": ["mailboxIds", "keywords", "receivedAt"] }),
        )
        .await;
    let list = got[1]["list"].as_array().unwrap();
    assert_eq!(list.len(), 3);
    let e1 = list
        .iter()
        .find(|e| e["id"] == import["created"]["e1"]["id"])
        .unwrap();
    assert_eq!(
        e1["mailboxIds"],
        json!({ drafts.clone(): true, inbox.clone(): true })
    );
    assert_eq!(e1["keywords"], json!({ "$seen": true, "work": true }));
    assert_eq!(e1["receivedAt"], "2026-11-28T10:00:00Z");
    let e0 = list
        .iter()
        .find(|e| e["id"] == import["created"]["e0"]["id"])
        .unwrap();
    assert_eq!(e0["keywords"], json!({ "$draft": true, "$seen": true }));

    // ifInState is the email state.
    let state = import["newState"].as_str().unwrap();
    let again = env.upload(SIGNED).await;
    let r = env
        .call(
            "Email/import",
            json!({ "accountId": env.id(), "ifInState": "1",
                    "emails": { "x": { "blobId": again, "mailboxIds": { drafts.clone(): true } } } }),
        )
        .await;
    assert_eq!(r[0], "error");
    assert_eq!(r[1]["type"], "stateMismatch");
    let r = env
        .call(
            "Email/import",
            json!({ "accountId": env.id(), "ifInState": state,
                    "emails": { "x": { "blobId": again, "mailboxIds": { drafts: true } } } }),
        )
        .await;
    assert!(r[1]["created"]["x"]["id"].is_string(), "{r}");
}

#[tokio::test(flavor = "multi_thread")]
async fn import_set_errors() {
    let env = Env::new().await;
    let drafts = env.mailbox(&env.ana, "drafts").await;
    let good = env.upload(SIGNED).await;
    // Upload ids are content hashes: Eva's own bytes, which Ana never sent.
    let theirs = env
        .upload_as(&env.eva, b"From: eva@example.org\r\n\r\nmine\r\n", None)
        .await;
    let huge = env
        .upload_as(
            &env.ana,
            b"Subject: x\r\n\r\ny\r\n",
            Some(MAX_SIZE_UPLOAD + 1),
        )
        .await;
    let not_mail = env.upload(b"%PDF-1.4\n").await;
    let stored = env
        .call(
            "Email/import",
            json!({ "accountId": env.id(),
                    "emails": { "s": { "blobId": good, "mailboxIds": { drafts.clone(): true } } } }),
        )
        .await;
    let stored_blob = stored[1]["created"]["s"]["blobId"].clone();
    let mb = json!({ drafts.clone(): true });
    let many: Map<String, Value> = (0..=rp_mail::keyword::MAX_KEYWORDS)
        .map(|i| (format!("k{i}"), Value::Bool(true)))
        .collect();
    let r = env
        .call(
            "Email/import",
            json!({ "accountId": env.id(), "emails": {
                "unknownBlob": { "blobId": format!("U{}", "0".repeat(64)), "mailboxIds": mb },
                "otherAccount": { "blobId": theirs, "mailboxIds": mb },
                "storedMessage": { "blobId": stored_blob, "mailboxIds": mb },
                "noBlob": { "mailboxIds": mb },
                "noMailbox": { "blobId": good },
                "emptyMailboxes": { "blobId": good, "mailboxIds": {} },
                "badMailbox": { "blobId": good, "mailboxIds": { "M999": true } },
                "falseMailbox": { "blobId": good, "mailboxIds": { drafts.clone(): false } },
                "badKeyword": { "blobId": good, "mailboxIds": mb, "keywords": { "a b": true } },
                "manyKeywords": { "blobId": good, "mailboxIds": mb, "keywords": many },
                "badDate": { "blobId": good, "mailboxIds": mb, "receivedAt": "yesterday" },
                "unknownProperty": { "blobId": good, "mailboxIds": mb, "subject": "x" },
                "tooLarge": { "blobId": huge, "mailboxIds": mb },
                "notMail": { "blobId": not_mail, "mailboxIds": mb },
                "notObject": "x",
            } }),
        )
        .await;
    assert_eq!(r[1]["created"], Value::Null, "{r}");
    let errors = &r[1]["notCreated"];
    let kind = |name: &str| {
        (
            errors[name]["type"].clone(),
            errors[name]["properties"].clone(),
        )
    };
    for name in ["unknownBlob", "otherAccount", "storedMessage"] {
        assert_eq!(
            kind(name),
            (json!("blobNotFound"), json!(["blobId"])),
            "{name}"
        );
    }
    assert_eq!(errors["otherAccount"]["notFound"], json!([theirs]));
    for (name, property) in [
        ("noBlob", "blobId"),
        ("noMailbox", "mailboxIds"),
        ("emptyMailboxes", "mailboxIds"),
        ("badMailbox", "mailboxIds"),
        ("falseMailbox", "mailboxIds"),
        ("badKeyword", "keywords"),
        ("badDate", "receivedAt"),
        ("unknownProperty", "subject"),
    ] {
        assert_eq!(
            kind(name),
            (json!("invalidProperties"), json!([property])),
            "{name}"
        );
    }
    assert_eq!(kind("manyKeywords").0, "tooManyKeywords");
    assert_eq!(kind("tooLarge"), (json!("tooLarge"), json!(["blobId"])));
    assert_eq!(kind("notMail"), (json!("invalidEmail"), json!(["blobId"])));
    assert_eq!(kind("notObject").0, "invalidProperties");

    // Method errors.
    let r = env
        .call("Email/import", json!({ "accountId": env.id() }))
        .await;
    assert_eq!(
        (r[0].clone(), r[1]["type"].clone()),
        (json!("error"), json!("invalidArguments"))
    );
    let r = env
        .call(
            "Email/import",
            json!({ "accountId": env.eva.id.to_string(), "emails": {} }),
        )
        .await;
    assert_eq!(r[1]["type"], "accountNotFound");
    let r = env
        .request(
            &env.ana,
            json!({ "using": [CORE], "methodCalls": [
                ["Email/import", { "accountId": env.id(), "emails": {} }, "0"]] }),
        )
        .await;
    assert_eq!(r["methodResponses"][0][1]["type"], "unknownMethod");
}

#[tokio::test(flavor = "multi_thread")]
async fn imported_messages_are_sent_untouched_with_explicit_envelopes() {
    let env = Env::new().await;
    let drafts = env.mailbox(&env.ana, "drafts").await;
    let sent = env.mailbox(&env.ana, "sent").await;
    let identity = env.identity().await;
    // The previous autosaved draft, destroyed in the same request.
    let old = env
        .upload(&encrypted("Eva <eva@example.org>", "", "old"))
        .await;
    let r = env
        .call(
            "Email/import",
            json!({ "accountId": env.id(), "emails": {
                "o": { "blobId": old, "mailboxIds": { drafts.clone(): true },
                       "keywords": { "$draft": true } } } }),
        )
        .await;
    let old_id = r[1]["created"]["o"]["id"].as_str().unwrap().to_owned();

    // The main message keeps Bcc in its stored outer header block; the
    // Bcc recipient gets a copy of their own.
    let main = encrypted("Eva <eva@example.org>", "Bcc: luis@example.org\r\n", "main");
    let copy = encrypted("Eva <eva@example.org>", "", "copy");
    let (d1, b1) = (env.upload(&main).await, env.upload(&copy).await);
    let envelope = |rcpt: &str| {
        json!({ "mailFrom": { "email": "ana@example.org", "parameters": null },
                "rcptTo": [{ "email": rcpt, "parameters": null }] })
    };
    let r = env
        .calls(json!([
            ["Email/import", { "accountId": env.id(), "emails": {
                "d1": { "blobId": d1, "mailboxIds": { drafts.clone(): true },
                        "keywords": { "$draft": true, "$seen": true } },
                "b1": { "blobId": b1, "mailboxIds": { drafts.clone(): true },
                        "keywords": { "$draft": true, "$seen": true } } } }, "0"],
            ["EmailSubmission/set", { "accountId": env.id(),
                "create": {
                    "s1": { "identityId": identity, "emailId": "#d1",
                            "envelope": envelope("eva@example.org") },
                    "s2": { "identityId": identity, "emailId": "#b1",
                            "envelope": envelope("luis@example.org") } },
                "onSuccessUpdateEmail": { "#s1": { format!("mailboxIds/{drafts}"): null,
                                                   format!("mailboxIds/{sent}"): true,
                                                   "keywords/$draft": null } },
                "onSuccessDestroyEmail": ["#s2"] }, "1"],
            ["Email/set", { "accountId": env.id(), "destroy": [old_id.clone()] }, "2"],
        ]))
        .await;
    let names: Vec<&str> = r.iter().map(|r| r[0].as_str().unwrap()).collect();
    assert_eq!(
        names,
        [
            "Email/import",
            "EmailSubmission/set",
            "Email/set",
            "Email/set"
        ],
        "{r:?}"
    );
    let main_id = r[0][1]["created"]["d1"]["id"].as_str().unwrap().to_owned();
    let copy_id = r[0][1]["created"]["b1"]["id"].as_str().unwrap().to_owned();
    assert!(r[1][1]["created"]["s1"]["id"].is_string(), "{:?}", r[1]);
    assert!(r[1][1]["created"]["s2"]["id"].is_string());
    assert_eq!(r[2][1]["updated"], json!({ main_id.clone(): null }));
    assert_eq!(r[2][1]["destroyed"], json!([copy_id.clone()]));
    assert_eq!(r[3][1]["destroyed"], json!([old_id]));

    // Eva got the main message, Luis only his copy; nobody saw Bcc; every
    // byte below the top-level header block is the one the webmail built.
    let eva = env.inbox(&env.eva).await;
    let luis = env.inbox(&env.luis).await;
    assert_eq!((eva.len(), luis.len()), (1, 1));
    assert_eq!(after_header(&eva[0]), after_header(&main));
    assert_eq!(after_header(&luis[0]), after_header(&copy));
    for raw in [&eva[0], &luis[0]] {
        let meta = rp_mime::parse(raw);
        assert!(meta.envelope.bcc.is_empty());
        // A Bcc field, not the letters, which a signature's base64 can spell.
        let header = String::from_utf8_lossy(&rp_mime::header_block(raw, &meta)).into_owned();
        assert!(
            !header.lines().any(|line| line
                .get(..4)
                .is_some_and(|n| n.eq_ignore_ascii_case("bcc:"))),
            "{header}"
        );
        assert_eq!(meta.protection, rp_mime::Protection::PgpEncrypted);
    }
    // The Sent copy remembers who was Bcc'd, byte for byte.
    let kept = env
        .get(&main_id, json!(["mailboxIds", "keywords", "bcc", "blobId"]))
        .await;
    assert_eq!(kept["mailboxIds"], json!({ sent: true }));
    assert_eq!(kept["keywords"], json!({ "$seen": true }));
    assert_eq!(
        kept["bcc"],
        json!([{ "name": null, "email": "luis@example.org" }])
    );
    assert_eq!(env.raw(kept["blobId"].as_str().unwrap()).await, main);
    let gone = env
        .call(
            "Email/get",
            json!({ "accountId": env.id(), "ids": [copy_id], "properties": ["id"] }),
        )
        .await;
    assert_eq!(gone[1]["notFound"].as_array().unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn imported_mail_gets_the_usual_submission_checks() {
    let env = Env::new().await;
    let drafts = env.mailbox(&env.ana, "drafts").await;
    let identity = env.identity().await;
    let forged = env
        .upload(b"From: eva@example.org\r\nTo: luis@example.org\r\n\r\nhi\r\n")
        .await;
    let sender = env
        .upload(b"From: ana@example.org\r\nSender: eva@example.org\r\nTo: luis@example.org\r\n\r\nhi\r\n")
        .await;
    let r = env
        .calls(json!([
            ["Email/import", { "accountId": env.id(), "emails": {
                "f": { "blobId": forged, "mailboxIds": { drafts.clone(): true } },
                "s": { "blobId": sender, "mailboxIds": { drafts.clone(): true } } } }, "0"],
            ["EmailSubmission/set", { "accountId": env.id(), "create": {
                "a": { "identityId": identity, "emailId": "#f" },
                "b": { "identityId": identity, "emailId": "#s" },
                "c": { "identityId": identity, "emailId": "#s",
                       "envelope": { "mailFrom": { "email": "eva@example.org" },
                                     "rcptTo": [{ "email": "luis@example.org" }] } } } }, "1"],
        ]))
        .await;
    let errors = &r[1][1]["notCreated"];
    assert_eq!(errors["a"]["type"], "forbiddenFrom");
    assert_eq!(errors["b"]["type"], "forbiddenFrom");
    assert_eq!(errors["c"]["type"], "forbiddenFrom");
    assert!(env.inbox(&env.luis).await.is_empty());
}

fn smime(content_type: &str, body: &str) -> Vec<u8> {
    format!(
        "From: Ana Ruiz <ana@example.org>\r\n\
         To: eva@example.org\r\n\
         Subject: S/MIME\r\n\
         MIME-Version: 1.0\r\n\
         Content-Type: {content_type}\r\n\
         {body}"
    )
    .into_bytes()
}

#[tokio::test(flavor = "multi_thread")]
async fn security_preview_and_attachments_follow_protection() {
    let env = Env::new().await;
    let inbox = env.mailbox(&env.ana, "inbox").await;
    let smime_signed = smime(
        "multipart/signed; boundary=s; micalg=sha-256; protocol=\"application/pkcs7-signature\"",
        "\r\n--s\r\nContent-Type: text/plain\r\n\r\nFirmado.\r\n\
         --s\r\nContent-Type: application/pkcs7-signature; name=smime.p7s\r\n\
         Content-Disposition: attachment; filename=smime.p7s\r\n\
         Content-Transfer-Encoding: base64\r\n\r\nMIIKPwYJ\r\n--s--\r\n",
    );
    let enveloped = smime(
        "application/pkcs7-mime; smime-type=enveloped-data; name=\"smime.p7m\"",
        "Content-Disposition: attachment; filename=\"smime.p7m\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\nMIAGCSqGSIb3DQEHA6CAMIACAQAx\r\n",
    );
    let opaque = smime(
        "application/pkcs7-mime; smime-type=signed-data; name=\"smime.p7m\"",
        "Content-Disposition: attachment; filename=\"smime.p7m\"\r\n\
         Content-Transfer-Encoding: base64\r\n\r\nMIAGCSqGSIb3DQEHAqCAMIACAQEx\r\n",
    );
    let inline_encrypted =
        b"From: ana@example.org\r\nSubject: x\r\n\r\n-----BEGIN PGP MESSAGE-----\r\n\r\nhQEMA\r\n-----END PGP MESSAGE-----\r\n"
            .to_vec();
    let inline_signed =
        b"From: ana@example.org\r\nSubject: x\r\n\r\n-----BEGIN PGP SIGNED MESSAGE-----\r\nHash: SHA256\r\n\r\nHola\r\n"
            .to_vec();
    let plain = b"From: ana@example.org\r\nSubject: x\r\n\r\nHola, sin -----BEGIN PGP MESSAGE----- nada\r\n"
        .to_vec();
    // (bytes, security, preview, hasAttachment, number of attachments)
    let cases: Vec<(Vec<u8>, Value, &str, bool, usize)> = vec![
        (
            SIGNED.to_vec(),
            json!("pgp-signed"),
            "Hola Eva, aquí va el borrador.",
            true,
            2,
        ),
        (
            encrypted("eva@example.org", "", "p"),
            json!("pgp-encrypted"),
            "",
            false,
            2,
        ),
        (smime_signed, json!("smime-signed"), "Firmado.", false, 1),
        (enveloped, json!("smime-encrypted"), "", false, 1),
        (opaque, json!("smime-signed-opaque"), "", false, 1),
        (
            inline_encrypted,
            json!("pgp-inline-encrypted"),
            "",
            false,
            0,
        ),
        (
            inline_signed,
            json!("pgp-inline-signed"),
            "-----BEGIN PGP SIGNED MESSAGE----- Hash: SHA256 Hola",
            false,
            0,
        ),
        (
            plain,
            Value::Null,
            "Hola, sin -----BEGIN PGP MESSAGE----- nada",
            false,
            0,
        ),
    ];
    let mut emails = Map::new();
    for (i, (raw, ..)) in cases.iter().enumerate() {
        let blob = env.upload(raw).await;
        emails.insert(
            format!("m{i}"),
            json!({ "blobId": blob, "mailboxIds": { inbox.clone(): true } }),
        );
    }
    let r = env
        .call(
            "Email/import",
            json!({ "accountId": env.id(), "emails": emails }),
        )
        .await;
    let crypto = [CORE, MAIL, RUSTPOST_CRYPTO];
    let double = crate::crypto_double::Double::new();
    let properties = json!(["security", "preview", "hasAttachment", "attachments"]);
    for (i, (_, security, preview, has_attachment, attachments)) in cases.iter().enumerate() {
        let id = r[1]["created"][format!("m{i}")]["id"].clone();
        let got = env
            .request_with(
                &double,
                &env.ana,
                json!({ "using": crypto, "methodCalls": [["Email/get",
                    { "accountId": env.id(), "ids": [id], "properties": properties }, "0"]] }),
            )
            .await;
        let email = &got["methodResponses"][0][1]["list"][0];
        assert_eq!(&email["security"], security, "case {i}: {got}");
        assert_eq!(email["preview"], *preview, "case {i}");
        assert_eq!(email["hasAttachment"], *has_attachment, "case {i}");
        assert_eq!(
            email["attachments"].as_array().unwrap().len(),
            *attachments,
            "case {i}"
        );
    }

    // Without the capability, or with it on a server without crypto,
    // `security` is unknown; the preview rules stay.
    let id = r[1]["created"]["m1"]["id"].clone();
    let got = env
        .request(
            &env.ana,
            json!({ "using": crypto, "methodCalls": [["Email/get",
                { "accountId": env.id(), "ids": [id.clone()], "properties": ["security"] }, "0"]] }),
        )
        .await;
    assert_eq!(got["methodResponses"][0][1]["type"], "invalidArguments");
    let got = env
        .call(
            "Email/get",
            json!({ "accountId": env.id(), "ids": [id.clone()], "properties": ["security"] }),
        )
        .await;
    assert_eq!(
        (got[0].clone(), got[1]["type"].clone()),
        (json!("error"), json!("invalidArguments"))
    );
    let got = env
        .call("Email/get", json!({ "accountId": env.id(), "ids": [id] }))
        .await;
    let email = &got[1]["list"][0];
    assert!(email.get("security").is_none());
    assert_eq!(email["preview"], "");
    assert_eq!(email["hasAttachment"], false);
    assert_eq!(email["subject"], "[...]");
}

/// docs/attachments.md rule 12: what is checked is what is sent. A bare CR
/// before a delimiter hides a part from a reader of the bytes as stored;
/// the bytes queued have it as a line end, and the part is there.
#[tokio::test(flavor = "multi_thread")]
async fn an_attachment_is_checked_in_the_bytes_that_are_sent() {
    let env = Env::new().await;
    let drafts = env.mailbox(&env.ana, "drafts").await;
    let identity = env.identity().await;
    let raw = env
        .upload(
            b"From: ana@example.org\r\nTo: eva@example.org\r\nSubject: s\r\n\
              MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n\
              --b\r\nContent-Type: text/plain\r\n\r\nhi\r--b\r\n\
              Content-Type: application/octet-stream; name=\"x.exe\"\r\n\r\nMZ\r\n--b--\r\n",
        )
        .await;
    let r = env
        .calls(json!([
            ["Email/import", { "accountId": env.id(), "emails": {
                "d": { "blobId": raw, "mailboxIds": { drafts.clone(): true },
                       "keywords": { "$draft": true } } } }, "0"],
            ["EmailSubmission/set", { "accountId": env.id(), "create": {
                "s": { "identityId": identity, "emailId": "#d" } } }, "1"],
        ]))
        .await;
    assert_eq!(
        r[1][1]["notCreated"]["s"]["attachmentRefusal"],
        json!({ "reason": "type", "path": ["x.exe"] }),
        "{r:?}"
    );
    assert!(env.inbox(&env.eva).await.is_empty());
}

/// A send that fails before anything is queued (here, its policy cannot
/// be read) says that nothing was sent, as a SetError, and ends its mark.
#[tokio::test(flavor = "multi_thread")]
async fn an_attachment_check_that_fails_before_the_queue_sends_nothing() {
    let env = Env::new().await;
    let drafts = env.mailbox(&env.ana, "drafts").await;
    let identity = env.identity().await;
    let raw = env
        .upload(b"From: ana@example.org\r\nTo: eva@example.org\r\nSubject: s\r\n\r\nhi\r\n")
        .await;
    let r = env
        .call(
            "Email/import",
            json!({ "accountId": env.id(), "emails": {
                "d": { "blobId": raw, "mailboxIds": { drafts.clone(): true } } } }),
        )
        .await;
    let id = r[1]["created"]["d"]["id"].as_str().unwrap().to_owned();
    env.pg.break_attachment_policies().await;
    let r = env
        .call(
            "EmailSubmission/set",
            json!({ "accountId": env.id(), "create": {
                "s": { "identityId": identity, "emailId": id } } }),
        )
        .await;
    assert_eq!(r[1]["notCreated"]["s"]["type"], "serverFail", "{r:?}");
    assert!(env.inbox(&env.eva).await.is_empty());
    let expected = rp_mail::UnsentEmail {
        mailboxes: vec![ids::parse_mailbox(&drafts).unwrap()],
        keywords: rp_mail::KeywordSet::default(),
    };
    let outcome = env
        .mail
        .destroy_unsent_email(env.ana.id, ids::parse_email(&id).unwrap(), expected)
        .await
        .unwrap();
    assert_eq!(outcome, rp_mail::UnsentDestroy::Destroyed);
}
