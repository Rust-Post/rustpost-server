//! End-to-end tests: real `Mail` on a temporary SQLite store, driven only
//! through the public functions the HTTP layer calls.

use super::*;
use rm_blob::FsBlobStore;
use rm_store_sqlite::SqliteStore;
use std::sync::Arc;

const SIMPLE: &[u8] = b"From: =?utf-8?Q?Jos=C3=A9?= <jose@example.org>\r\n\
    To: Ana <ana@example.org>\r\n\
    Cc: bob@example.net\r\n\
    Subject: Hola\r\n\
    Date: Fri, 6 Nov 2026 10:00:00 +0100\r\n\
    Message-ID: <1@example.org>\r\n\
    In-Reply-To: <0@example.org>\r\n\
    References: <00@example.org> <0@example.org>\r\n\
    \r\n\
    Cuerpo del mensaje\r\n";

/// Latin-1 quoted-printable text and base64 UTF-8 HTML.
const ALTERNATIVE: &[u8] = b"From: Eva <eva@example.net>\r\n\
    To: ana@example.org\r\n\
    Subject: Reunion\r\n\
    Content-Type: multipart/alternative; boundary=\"a\"\r\n\
    \r\n\
    --a\r\n\
    Content-Type: text/plain; charset=iso-8859-1\r\n\
    Content-Transfer-Encoding: quoted-printable\r\n\
    \r\n\
    Ma=F1ana a las diez, en la sala =\r\ngrande.\r\n\
    --a\r\n\
    Content-Type: text/html; charset=utf-8\r\n\
    Content-Transfer-Encoding: base64\r\n\
    \r\n\
    PHA+TWHDsWFuYSA8Yj5hIGxhcyBkaWV6PC9iPjwvcD4=\r\n\
    --a--\r\n";

const PDF: &[u8] = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n1 0 obj\n<<>>\nendobj\n";

fn with_attachment() -> Vec<u8> {
    let encoded = base64_encode(PDF);
    format!(
        "From: Luis <luis@example.com>\r\n\
         To: ana@example.org\r\n\
         Subject: Factura\r\n\
         Content-Type: multipart/mixed; boundary=\"m\"\r\n\
         \r\n\
         --m\r\n\
         Content-Type: text/plain; charset=utf-8\r\n\
         \r\n\
         Adjunto la factura.\r\n\
         --m\r\n\
         Content-Type: application/pdf; name=\"factura.pdf\"\r\n\
         Content-Disposition: attachment; filename=\"factura.pdf\"\r\n\
         Content-Transfer-Encoding: base64\r\n\
         \r\n\
         {encoded}\r\n\
         --m--\r\n"
    )
    .into_bytes()
}

/// Enough base64 for a fixture, so the tests need no extra dependency.
fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

struct Env {
    _dir: tempfile::TempDir,
    mail: Mail,
    ana: Account,
    eva: Account,
}

impl Env {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = SqliteStore::open(&dir.path().join("t.db")).await.unwrap();
        let blobs = FsBlobStore::new(dir.path().join("blobs"));
        let mail = Mail::new(Arc::new(store), Arc::new(blobs));
        let org = mail.create_org("o").await.unwrap();
        mail.add_domain(org, "example.org").await.unwrap();
        let ana = mail
            .create_user(org, "ana@example.org", "Ana", "x".into())
            .await
            .unwrap();
        let eva = mail
            .create_user(org, "eva@example.org", "Eva", "x".into())
            .await
            .unwrap();
        Self {
            _dir: dir,
            mail,
            ana,
            eva,
        }
    }

    async fn deliver(&self, raw: &[u8], date: i64) {
        let inbox = self
            .mail
            .mailbox(self.ana.id, "INBOX")
            .await
            .unwrap()
            .unwrap();
        self.mail
            .append(&self.ana, inbox.id, Arc::new(raw.to_vec()), 0, Some(date))
            .await
            .unwrap();
    }

    fn id(&self) -> String {
        self.ana.id.to_string()
    }

    async fn api_as(&self, account: &Account, calls: Value) -> Value {
        api(
            &self.mail,
            account,
            json!({ "using": [CORE, MAIL, SUBMISSION], "methodCalls": calls }),
        )
        .await
        .unwrap()
    }

    async fn call(&self, name: &str, args: Value) -> Value {
        let response = self.api_as(&self.ana, json!([[name, args, "c"]])).await;
        response["methodResponses"][0].clone()
    }

    /// Ana's inbox, newest first.
    async fn inbox_ids(&self) -> Vec<String> {
        let inbox = self.inbox().await;
        let r = self
            .call(
                "Email/query",
                json!({ "accountId": self.id(), "filter": { "inMailbox": inbox } }),
            )
            .await;
        serde_json::from_value(r[1]["ids"].clone()).unwrap()
    }

    async fn inbox(&self) -> String {
        let r = self
            .call("Mailbox/get", json!({ "accountId": self.id() }))
            .await;
        r[1]["list"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["role"] == "inbox")
            .unwrap()["id"]
            .as_str()
            .unwrap()
            .to_owned()
    }

    async fn get_one(&self, id: &str, extra: Value) -> Value {
        let mut args = json!({ "accountId": self.id(), "ids": [id] });
        if let (Value::Object(args), Value::Object(extra)) = (&mut args, extra) {
            args.extend(extra);
        }
        let r = self.call("Email/get", args).await;
        assert_eq!(r[0], "Email/get", "{r}");
        r[1]["list"][0].clone()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn session_describes_the_account() {
    let env = Env::new().await;
    let s = session(&env.mail, &env.ana).await;
    let id = env.id();
    assert_eq!(s["apiUrl"], "/jmap/api");
    assert_eq!(
        s["downloadUrl"],
        "/jmap/download/{accountId}/{blobId}/{name}?type={type}"
    );
    assert_eq!(s["uploadUrl"], "/jmap/upload/{accountId}/");
    assert!(
        s["eventSourceUrl"]
            .as_str()
            .unwrap()
            .starts_with("/jmap/eventsource?")
    );
    assert_eq!(s["username"], "ana@example.org");
    assert_eq!(s["primaryAccounts"][MAIL], id);
    assert_eq!(s["accounts"][&id]["isPersonal"], true);
    assert!(s["accounts"][&id]["accountCapabilities"][MAIL].is_object());
    let core = &s["capabilities"][CORE];
    for limit in [
        "maxSizeUpload",
        "maxConcurrentUpload",
        "maxSizeRequest",
        "maxConcurrentRequests",
        "maxCallsInRequest",
        "maxObjectsInGet",
        "maxObjectsInSet",
    ] {
        assert!(core[limit].as_u64().unwrap() > 0, "{limit}");
    }
    assert!(core["collationAlgorithms"].is_array());
    assert!(s["capabilities"][MAIL].is_object());
    assert!(s["state"].is_string());
}

#[tokio::test(flavor = "multi_thread")]
async fn mailbox_get_counts_and_filters() {
    let env = Env::new().await;
    env.deliver(SIMPLE, 1_000).await;
    env.deliver(ALTERNATIVE, 2_000).await;

    let r = env
        .call("Mailbox/get", json!({ "accountId": env.id(), "ids": null }))
        .await;
    let list = r[1]["list"].as_array().unwrap();
    assert_eq!(list.len(), 6);
    let inbox = list.iter().find(|m| m["role"] == "inbox").unwrap();
    assert_eq!(inbox["totalEmails"], 2);
    assert_eq!(inbox["unreadEmails"], 2);
    assert_eq!(inbox["totalThreads"], 2);
    assert_eq!(inbox["parentId"], Value::Null);
    assert_eq!(inbox["myRights"]["mayDelete"], true);
    assert_eq!(inbox["isSubscribed"], true);
    let trash = list.iter().find(|m| m["role"] == "trash").unwrap();
    assert_eq!(trash["totalEmails"], 0);
    assert!(inbox["sortOrder"].as_u64() < trash["sortOrder"].as_u64());

    let r = env
        .call(
            "Mailbox/get",
            json!({
                "accountId": env.id(),
                "ids": [inbox["id"], "M999999", "nonsense"],
                "properties": ["name"],
            }),
        )
        .await;
    assert_eq!(
        r[1]["list"],
        json!([{ "id": inbox["id"], "name": "INBOX" }])
    );
    assert_eq!(r[1]["notFound"], json!(["M999999", "nonsense"]));

    let r = env
        .call(
            "Mailbox/get",
            json!({ "accountId": env.id(), "properties": ["bogus"] }),
        )
        .await;
    assert_eq!(r[0], "error");
    assert_eq!(r[1]["type"], "invalidArguments");
}

#[tokio::test(flavor = "multi_thread")]
async fn query_feeds_get_through_a_result_reference() {
    let env = Env::new().await;
    env.deliver(SIMPLE, 1_000).await;
    env.deliver(ALTERNATIVE, 2_000).await;
    let inbox = env.inbox().await;

    let r = env
        .api_as(
            &env.ana,
            json!([
                ["Email/query", { "accountId": env.id(), "filter": { "inMailbox": inbox },
                  "sort": [{ "property": "receivedAt", "isAscending": false }] }, "q"],
                ["Email/get", { "accountId": env.id(), "properties": ["subject", "from"],
                  "#ids": { "resultOf": "q", "name": "Email/query", "path": "/ids" } }, "g"],
                ["Thread/get", { "accountId": env.id(),
                  "#ids": { "resultOf": "g", "name": "Email/get", "path": "/list/*/id" } }, "t"],
            ]),
        )
        .await;
    let responses = r["methodResponses"].as_array().unwrap();
    assert_eq!(responses[0][0], "Email/query");
    assert_eq!(responses[0][2], "q");
    assert_eq!(responses[0][1]["canCalculateChanges"], false);
    assert!(responses[0][1]["queryState"].is_string());
    let list = responses[1][1]["list"].as_array().unwrap();
    assert_eq!(list.len(), 2);
    // Newest first.
    assert_eq!(list[0]["subject"], "Reunion");
    assert_eq!(list[1]["subject"], "Hola");
    assert_eq!(
        list[1]["from"],
        json!([{ "name": "José", "email": "jose@example.org" }])
    );
    assert_eq!(list[0].as_object().unwrap().len(), 3);
    // Email ids are not thread ids, so Thread/get finds none of them.
    assert_eq!(responses[2][0], "Thread/get");
    assert_eq!(responses[2][1]["notFound"].as_array().unwrap().len(), 2);
    assert_eq!(r["sessionState"], SESSION_STATE);
}

#[tokio::test(flavor = "multi_thread")]
async fn email_get_reads_headers_and_threads() {
    let env = Env::new().await;
    env.deliver(SIMPLE, 1_700_000_000).await;
    let id = env.inbox_ids().await.remove(0);

    let email = env.get_one(&id, json!({})).await;
    assert_eq!(email["subject"], "Hola");
    assert_eq!(email["messageId"], json!(["1@example.org"]));
    assert_eq!(email["inReplyTo"], json!(["0@example.org"]));
    assert_eq!(
        email["references"],
        json!(["00@example.org", "0@example.org"])
    );
    assert_eq!(email["sentAt"], "2026-11-06T10:00:00+01:00");
    assert_eq!(email["receivedAt"], "2023-11-14T22:13:20Z");
    assert_eq!(email["size"], SIMPLE.len());
    assert_eq!(
        email["cc"],
        json!([{ "name": null, "email": "bob@example.net" }])
    );
    assert_eq!(email["bcc"], Value::Null);
    assert_eq!(email["keywords"], json!({}));
    let inbox = env.inbox().await;
    assert_eq!(email["mailboxIds"], json!({ inbox: true }));
    assert_eq!(email["hasAttachment"], false);
    assert_eq!(email["preview"], "Cuerpo del mensaje");
    assert_eq!(email["textBody"][0]["partId"], "1");
    assert_eq!(email["textBody"][0]["charset"], "us-ascii");
    assert_eq!(email["bodyValues"], json!({}));

    let thread = email["threadId"].as_str().unwrap();
    let r = env
        .call(
            "Thread/get",
            json!({ "accountId": env.id(), "ids": [thread] }),
        )
        .await;
    assert_eq!(r[1]["list"], json!([{ "id": thread, "emailIds": [id] }]));

    let r = env
        .call("Identity/get", json!({ "accountId": env.id() }))
        .await;
    assert_eq!(r[1]["list"][0]["email"], "ana@example.org");
    assert_eq!(r[1]["list"][0]["name"], "Ana");
}

#[tokio::test(flavor = "multi_thread")]
async fn text_filter_matches_subject_and_people() {
    let env = Env::new().await;
    env.deliver(SIMPLE, 1_000).await;
    env.deliver(ALTERNATIVE, 2_000).await;
    env.deliver(&with_attachment(), 3_000).await;
    let inbox = env.inbox().await;

    let mut results = Vec::new();
    for text in ["JOSÉ", "eva@EXAMPLE", "factura", "bob@", "nadie", "ana"] {
        let r = env
            .call(
                "Email/query",
                json!({ "accountId": env.id(), "calculateTotal": true,
                        "filter": { "inMailbox": inbox, "text": text } }),
            )
            .await;
        results.push(r[1]["total"].as_u64().unwrap());
    }
    assert_eq!(results, [1, 1, 1, 1, 0, 3]);

    let r = env
        .call(
            "Email/query",
            json!({ "accountId": env.id(),
                    "filter": { "inMailbox": inbox, "hasKeyword": "$seen" } }),
        )
        .await;
    assert_eq!(r[1]["type"], "unsupportedFilter");
    let r = env
        .call(
            "Email/query",
            json!({ "accountId": env.id(), "filter": { "text": "x" } }),
        )
        .await;
    assert_eq!(r[1]["type"], "unsupportedFilter");
    let r = env
        .call(
            "Email/query",
            json!({ "accountId": env.id(), "filter": { "inMailbox": inbox },
                    "sort": [{ "property": "subject" }] }),
        )
        .await;
    assert_eq!(r[1]["type"], "unsupportedSort");
}

#[tokio::test(flavor = "multi_thread")]
async fn query_pages_and_counts() {
    let env = Env::new().await;
    for i in 0..5 {
        let raw = format!("Subject: m{i}\r\n\r\nx\r\n");
        env.deliver(raw.as_bytes(), 1_000 + i).await;
    }
    let inbox = env.inbox().await;
    let all = env.inbox_ids().await;
    assert_eq!(all.len(), 5);

    let query = |extra: Value| {
        let mut args = json!({ "accountId": env.id(), "filter": { "inMailbox": inbox } });
        if let (Value::Object(args), Value::Object(extra)) = (&mut args, extra) {
            args.extend(extra);
        }
        env.call("Email/query", args)
    };
    let r = query(json!({ "position": 2, "limit": 2, "calculateTotal": true })).await;
    assert_eq!(r[1]["ids"], json!(all[2..4]));
    assert_eq!(
        (r[1]["position"].clone(), r[1]["total"].clone()),
        (json!(2), json!(5))
    );
    assert!(r[1].get("limit").is_none());

    let r = query(json!({ "position": -1 })).await;
    assert_eq!(r[1]["ids"], json!(all[4..]));
    assert_eq!(r[1]["position"], 4);
    assert!(r[1].get("total").is_none());
    assert_eq!(r[1]["limit"], MAX_QUERY_LIMIT);

    let r = query(json!({ "position": 10 })).await;
    assert_eq!(r[1]["ids"], json!([]));

    let r = query(json!({ "limit": 1000 })).await;
    assert_eq!(r[1]["limit"], MAX_QUERY_LIMIT);

    let r = query(json!({ "anchor": all[1], "anchorOffset": 1, "limit": 2 })).await;
    assert_eq!(r[1]["ids"], json!(all[2..4]));
    let r = query(json!({ "anchor": "E999999" })).await;
    assert_eq!(r[1]["type"], "anchorNotFound");

    let r = query(json!({ "limit": -1 })).await;
    assert_eq!(r[1]["type"], "invalidArguments");
}

#[tokio::test(flavor = "multi_thread")]
async fn body_values_decode_encodings_and_charsets() {
    let env = Env::new().await;
    env.deliver(ALTERNATIVE, 1_000).await;
    let id = env.inbox_ids().await.remove(0);

    let email = env
        .get_one(
            &id,
            json!({ "fetchTextBodyValues": true, "fetchHTMLBodyValues": true }),
        )
        .await;
    assert_eq!(email["textBody"][0]["partId"], "1");
    assert_eq!(email["textBody"][0]["type"], "text/plain");
    assert_eq!(email["textBody"][0]["charset"], "iso-8859-1");
    assert_eq!(email["htmlBody"][0]["partId"], "2");
    let text = &email["bodyValues"]["1"];
    assert_eq!(
        text["value"].as_str().unwrap().trim_end(),
        "Mañana a las diez, en la sala grande."
    );
    assert_eq!(text["isEncodingProblem"], false);
    assert_eq!(text["isTruncated"], false);
    assert_eq!(
        email["bodyValues"]["2"]["value"].as_str().unwrap(),
        "<p>Mañana <b>a las diez</b></p>"
    );
    assert_eq!(email["preview"], "Mañana a las diez, en la sala grande.");
    assert_eq!(email["attachments"], json!([]));

    // An HTML-only message previews its text, not its markup.
    let html_only = b"Subject: h\r\nContent-Type: text/html\r\n\r\n<p>Hola <b>mundo</b></p>\r\n";
    env.deliver(html_only, 2_000).await;
    let id = env.inbox_ids().await.remove(0);
    let email = env.get_one(&id, json!({ "properties": ["preview"] })).await;
    assert_eq!(email["preview"], "Hola mundo");
}

#[tokio::test(flavor = "multi_thread")]
async fn body_values_truncate_on_a_character_boundary() {
    let env = Env::new().await;
    env.deliver(ALTERNATIVE, 1_000).await;
    let id = env.inbox_ids().await.remove(0);

    // "Ma" is 2 bytes and "ñ" 2 more: a cut at 3 must not split it.
    let email = env
        .get_one(
            &id,
            json!({ "properties": ["bodyValues"], "fetchAllBodyValues": true,
                    "maxBodyValueBytes": 3 }),
        )
        .await;
    assert_eq!(email["bodyValues"]["1"]["value"], "Ma");
    assert_eq!(email["bodyValues"]["1"]["isTruncated"], true);
    assert_eq!(email["bodyValues"]["2"]["value"], "<p>");

    let email = env
        .get_one(
            &id,
            json!({ "properties": ["bodyValues"], "fetchTextBodyValues": true,
                    "maxBodyValueBytes": 4 }),
        )
        .await;
    assert_eq!(email["bodyValues"]["1"]["value"], "Mañ");
    assert!(email["bodyValues"].get("2").is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn attachments_download_as_their_decoded_bytes() {
    let env = Env::new().await;
    let raw = with_attachment();
    env.deliver(&raw, 1_000).await;
    let id = env.inbox_ids().await.remove(0);

    let email = env.get_one(&id, json!({})).await;
    assert_eq!(email["hasAttachment"], true);
    let attachments = email["attachments"].as_array().unwrap();
    assert_eq!(attachments.len(), 1);
    let pdf = &attachments[0];
    assert_eq!(pdf["name"], "factura.pdf");
    assert_eq!(pdf["type"], "application/pdf");
    assert_eq!(pdf["disposition"], "attachment");
    assert_eq!(pdf["charset"], Value::Null);
    assert_eq!(pdf["size"], PDF.len());
    assert_eq!(email["textBody"][0]["partId"], "1");
    assert_eq!(email["preview"], "Adjunto la factura.");

    let blob = pdf["blobId"].as_str().unwrap();
    let file = download_of(&env, blob).await;
    assert_eq!(file.bytes, PDF);
    assert_eq!(file.content_type, "application/pdf");

    let text_blob = email["textBody"][0]["blobId"].as_str().unwrap();
    let text = download_of(&env, text_blob).await;
    assert_eq!(text.content_type, "text/plain; charset=utf-8");
    assert!(text.bytes.starts_with(b"Adjunto la factura."));

    let whole = download_of(&env, email["blobId"].as_str().unwrap()).await;
    assert_eq!(whole.bytes, raw);
    assert_eq!(whole.content_type, "message/rfc822");

    for bad in ["", "B", "B1-", "nonsense", "B999999", "B999999-1"] {
        assert!(
            download(&env.mail, &env.ana, bad).await.unwrap().is_none(),
            "{bad}"
        );
    }
    let missing_part = format!("{}-9", email["blobId"].as_str().unwrap());
    assert!(
        download(&env.mail, &env.ana, &missing_part)
            .await
            .unwrap()
            .is_none()
    );
}

async fn download_of(env: &Env, blob: &str) -> Download {
    download(&env.mail, &env.ana, blob).await.unwrap().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn keyword_patch_marks_seen_and_moves_states() {
    let env = Env::new().await;
    env.deliver(SIMPLE, 1_000).await;
    let id = env.inbox_ids().await.remove(0);
    let inbox_of = |r: &Value| {
        r[1]["list"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["role"] == "inbox")
            .unwrap()
            .clone()
    };
    let before = env
        .call("Mailbox/get", json!({ "accountId": env.id() }))
        .await;
    assert_eq!(inbox_of(&before)["unreadEmails"], 1);
    let query_before = env
        .call(
            "Email/query",
            json!({ "accountId": env.id(), "filter": { "inMailbox": env.inbox().await } }),
        )
        .await;

    let r = env
        .call(
            "Email/set",
            json!({ "accountId": env.id(), "update": {
                id.clone(): { "keywords/$seen": true, "keywords/$flagged": true },
            } }),
        )
        .await;
    assert_eq!(r[0], "Email/set", "{r}");
    assert_eq!(r[1]["updated"], json!({ id.clone(): null }));
    assert_ne!(r[1]["oldState"], r[1]["newState"]);

    let after = env
        .call("Mailbox/get", json!({ "accountId": env.id() }))
        .await;
    assert_eq!(inbox_of(&after)["unreadEmails"], 0);
    assert_eq!(inbox_of(&after)["totalEmails"], 1);
    assert_ne!(before[1]["state"], after[1]["state"]);
    let query_after = env
        .call(
            "Email/query",
            json!({ "accountId": env.id(), "filter": { "inMailbox": env.inbox().await } }),
        )
        .await;
    assert_ne!(query_before[1]["queryState"], query_after[1]["queryState"]);

    let email = env
        .get_one(&id, json!({ "properties": ["keywords"] }))
        .await;
    assert_eq!(
        email["keywords"],
        json!({ "$seen": true, "$flagged": true })
    );

    // A whole-object update replaces every keyword.
    env.call(
        "Email/set",
        json!({ "accountId": env.id(), "update": { id.clone(): { "keywords": { "$answered": true } } } }),
    )
    .await;
    let email = env
        .get_one(&id, json!({ "properties": ["keywords"] }))
        .await;
    assert_eq!(email["keywords"], json!({ "$answered": true }));
    let after = env
        .call("Mailbox/get", json!({ "accountId": env.id() }))
        .await;
    assert_eq!(inbox_of(&after)["unreadEmails"], 1);

    let r = env
        .call(
            "Email/set",
            json!({
                "accountId": env.id(),
                "create": { "k1": { "subject": "x" } },
                "destroy": [id.clone()],
                "update": {
                    id.clone(): { "mailboxIds": {} },
                    "E999999": { "keywords/$seen": true },
                },
            }),
        )
        .await;
    // A new email needs a mailbox (compose_tests.rs covers creation).
    assert_eq!(r[1]["notCreated"]["k1"]["type"], "invalidProperties");
    assert_eq!(
        r[1]["notCreated"]["k1"]["properties"],
        json!(["mailboxIds"])
    );
    assert_eq!(r[1]["notDestroyed"][&id]["type"], "forbidden");
    assert_eq!(r[1]["notUpdated"][&id]["type"], "forbidden");
    assert_eq!(r[1]["notUpdated"]["E999999"]["type"], "notFound");
    assert_eq!(r[1]["updated"], Value::Null);

    let r = env
        .call(
            "Email/set",
            json!({ "accountId": env.id(), "ifInState": "stale", "update": {} }),
        )
        .await;
    assert_eq!(r[1]["type"], "stateMismatch");
}

#[tokio::test(flavor = "multi_thread")]
async fn other_accounts_see_nothing() {
    let env = Env::new().await;
    env.deliver(&with_attachment(), 1_000).await;
    let id = env.inbox_ids().await.remove(0);
    let email = env
        .get_one(&id, json!({ "properties": ["blobId", "threadId"] }))
        .await;
    let eva = &env.eva;

    // Eva naming Ana's account.
    let r = env
        .api_as(
            eva,
            json!([
                ["Mailbox/get", { "accountId": env.id() }, "a"],
                ["Email/get", { "accountId": env.id(), "ids": [id] }, "b"],
                ["Email/set", { "accountId": env.id(), "update": { id.clone(): { "keywords/$seen": true } } }, "c"],
            ]),
        )
        .await;
    for response in r["methodResponses"].as_array().unwrap() {
        assert_eq!(response[0], "error");
        assert_eq!(response[1]["type"], "accountNotFound");
    }

    // Eva using Ana's ids in her own account.
    let own = eva.id.to_string();
    let r = env
        .api_as(
            eva,
            json!([
                ["Email/get", { "accountId": own, "ids": [id] }, "a"],
                ["Thread/get", { "accountId": own, "ids": [email["threadId"]] }, "b"],
                ["Email/set", { "accountId": own, "update": { id.clone(): { "keywords/$seen": true } } }, "c"],
            ]),
        )
        .await;
    let responses = &r["methodResponses"];
    assert_eq!(responses[0][1]["notFound"], json!([id]));
    assert_eq!(responses[1][1]["notFound"], json!([email["threadId"]]));
    assert_eq!(responses[2][1]["notUpdated"][&id]["type"], "notFound");
    let blob = email["blobId"].as_str().unwrap();
    assert!(download(&env.mail, eva, blob).await.unwrap().is_none());
    assert!(
        download(&env.mail, eva, &format!("{blob}-2"))
            .await
            .unwrap()
            .is_none()
    );

    // Ana's mail is untouched.
    let email = env
        .get_one(&id, json!({ "properties": ["keywords"] }))
        .await;
    assert_eq!(email["keywords"], json!({}));
}

#[tokio::test(flavor = "multi_thread")]
async fn malformed_requests_are_request_errors() {
    let env = Env::new().await;
    let request = |value: Value| api(&env.mail, &env.ana, value);

    for bad in [
        json!([]),
        json!({ "methodCalls": [] }),
        json!({ "using": [CORE], "methodCalls": {} }),
        json!({ "using": [CORE], "methodCalls": [["Core/echo", {}]] }),
        json!({ "using": [CORE], "methodCalls": [["Core/echo", [], "c"]] }),
        json!({ "using": [1], "methodCalls": [] }),
        json!({ "using": [CORE], "methodCalls": [], "createdIds": [] }),
    ] {
        let error = request(bad.clone()).await.unwrap_err();
        assert_eq!((error.status, error.kind), (400, NOT_REQUEST), "{bad}");
    }

    let error = request(json!({ "using": ["urn:x"], "methodCalls": [] }))
        .await
        .unwrap_err();
    assert_eq!(error.kind, UNKNOWN_CAPABILITY);

    let calls: Vec<Value> = (0..=MAX_CALLS_IN_REQUEST)
        .map(|i| json!(["Core/echo", {}, i.to_string()]))
        .collect();
    let error = request(json!({ "using": [CORE], "methodCalls": calls }))
        .await
        .unwrap_err();
    assert_eq!(error.kind, LIMIT);
    assert_eq!(error.to_problem()["limit"], "maxCallsInRequest");
    assert_eq!(RequestError::not_json("x").to_problem()["type"], NOT_JSON);
}

#[tokio::test(flavor = "multi_thread")]
async fn method_errors_stay_inside_their_call() {
    let env = Env::new().await;
    let id = env.id();
    let r = api(
        &env.mail,
        &env.ana,
        json!({
            "using": [CORE, MAIL],
            "createdIds": { "k": "E1" },
            "methodCalls": [
                ["Core/echo", { "hello": [1, 2] }, "0"],
                ["Nope/get", {}, "1"],
                ["Mailbox/get", {}, "2"],
                ["Email/get", { "accountId": id,
                    "#ids": { "resultOf": "missing", "name": "Email/query", "path": "/ids" } }, "3"],
                ["Email/get", { "accountId": id,
                    "#ids": { "resultOf": "0", "name": "Email/query", "path": "/ids" } }, "4"],
                ["Email/get", { "accountId": id, "ids": [], "#ids": {} }, "5"],
                ["Mailbox/changes", { "accountId": id, "sinceState": "1" }, "6"],
                ["Email/changes", { "accountId": id, "sinceState": "1" }, "7"],
                ["Email/queryChanges", { "accountId": id, "sinceQueryState": "1" }, "8"],
                ["Email/get", { "accountId": id, "ids": null }, "9"],
                ["Email/get", { "accountId": id, "ids": [], "properties": ["header:X"] }, "10"],
                ["Email/get", { "accountId": id, "ids": ["E1", "E1"] }, "11"],
            ],
        }),
    )
    .await
    .unwrap();
    let responses = r["methodResponses"].as_array().unwrap();
    assert_eq!(responses.len(), 12);
    assert_eq!(responses[0], json!(["Core/echo", { "hello": [1, 2] }, "0"]));
    let kinds: Vec<&str> = responses[1..]
        .iter()
        .map(|r| {
            if r[0] == "error" {
                r[1]["type"].as_str().unwrap()
            } else {
                "ok"
            }
        })
        .collect();
    assert_eq!(
        kinds,
        [
            "unknownMethod",
            "invalidArguments",
            "invalidResultReference",
            "invalidResultReference",
            "invalidArguments",
            "cannotCalculateChanges",
            "cannotCalculateChanges",
            "cannotCalculateChanges",
            "invalidArguments",
            "invalidArguments",
            "ok",
        ]
    );
    assert_eq!(responses[11][1]["notFound"], json!(["E1"]));
    assert_eq!(r["createdIds"], json!({ "k": "E1" }));

    // Mail methods do not exist without the mail capability.
    let r = api(
        &env.mail,
        &env.ana,
        json!({ "using": [CORE], "methodCalls": [["Mailbox/get", { "accountId": id }, "0"]] }),
    )
    .await
    .unwrap();
    assert_eq!(r["methodResponses"][0][1]["type"], "unknownMethod");

    let ids: Vec<String> = (1..=MAX_OBJECTS_IN_GET + 1)
        .map(|i| format!("E{i}"))
        .collect();
    let r = env
        .call("Email/get", json!({ "accountId": id, "ids": ids }))
        .await;
    assert_eq!(r[1]["type"], "requestTooLarge");
}
