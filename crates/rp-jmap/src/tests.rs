//! End-to-end tests: real `Mail` on a disposable PostgreSQL store, driven only
//! through the public functions the HTTP layer calls.

use super::*;
use rp_blob::FsBlobStore;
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
    /// The store under `mail`, to set up what only an older server made.
    store: Arc<dyn rp_store::Store>,
    /// The same store, to stop another session's change at the account's
    /// lock.
    pg: Arc<rp_store_postgres::PostgresStore>,
    mail: Mail,
    ana: Account,
    eva: Account,
}

impl Env {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let pg = Arc::new(rp_store_postgres::testing::store().await);
        let store: Arc<dyn rp_store::Store> = pg.clone();
        let blobs = FsBlobStore::new(dir.path().join("blobs"));
        let mail = Mail::new(store.clone(), Arc::new(blobs));
        let org = mail.create_org("o").await.unwrap();
        mail.add_domain(org, "example.org").await.unwrap();
        let ana = mail
            .create_user(
                org,
                "ana@example.org",
                "Ana",
                rp_core::AccountId::generate().to_string(),
            )
            .await
            .unwrap();
        let eva = mail
            .create_user(
                org,
                "eva@example.org",
                "Eva",
                rp_core::AccountId::generate().to_string(),
            )
            .await
            .unwrap();
        Self {
            _dir: dir,
            store,
            pg,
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
    // Role mailboxes cannot be renamed or destroyed.
    assert_eq!(inbox["myRights"]["mayDelete"], false);
    assert_eq!(inbox["myRights"]["mayRename"], false);
    assert_eq!(inbox["myRights"]["mayAddItems"], true);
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
    let state = r["sessionState"].as_str().unwrap();
    assert!(state.starts_with(&format!("{SESSION_STATE}-")), "{state}");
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

/// An invitation as calendar clients send it: the iCalendar object is an
/// alternative of the body (docs/calendar.md sections 5.8 and 10, #13).
const INVITATION: &[u8] = b"From: Eva <eva@example.net>\r\n\
    To: ana@example.org\r\n\
    Subject: Invitation: Planning\r\n\
    Content-Type: multipart/alternative; boundary=\"a\"\r\n\
    \r\n\
    --a\r\n\
    Content-Type: text/plain; charset=utf-8\r\n\
    \r\n\
    Planning, Tuesday at ten.\r\n\
    --a\r\n\
    Content-Type: text/html; charset=utf-8\r\n\
    \r\n\
    <p>Planning, Tuesday at ten.</p>\r\n\
    --a\r\n\
    Content-Type: text/calendar; charset=utf-8; method=REQUEST\r\n\
    \r\n\
    BEGIN:VCALENDAR\r\n\
    METHOD:REQUEST\r\n\
    BEGIN:VEVENT\r\n\
    UID:planning@example.net\r\n\
    END:VEVENT\r\n\
    END:VCALENDAR\r\n\
    --a--\r\n";

#[tokio::test(flavor = "multi_thread")]
async fn a_calendar_alternative_is_listed_in_attachments() {
    let env = Env::new().await;
    env.deliver(INVITATION, 1_000).await;
    let id = env.inbox_ids().await.remove(0);
    let email = env.get_one(&id, json!({})).await;
    let attachments = email["attachments"].as_array().unwrap();
    let calendar: Vec<&Value> = attachments
        .iter()
        .filter(|part| part["type"] == "text/calendar")
        .collect();
    assert_eq!(calendar.len(), 1, "{email}");
    assert_eq!(calendar[0]["partId"], "3");
    assert_eq!(email["textBody"][0]["type"], "text/plain");
    assert_eq!(email["htmlBody"][0]["type"], "text/html");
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
                    // Patches refused for what they say, to emails that do
                    // not exist: notFound comes first.
                    "E999998": { "keywords/$seen": 5 },
                    "E999997": { "mailboxIds": {} },
                    "E999996": { "keywords/a b": true },
                },
            }),
        )
        .await;
    // A new email needs a mailbox (compose_tests.rs covers creation); an
    // email cannot leave every mailbox; the destroy runs after the failed
    // update.
    assert_eq!(r[1]["notCreated"]["k1"]["type"], "invalidProperties");
    assert_eq!(
        r[1]["notCreated"]["k1"]["properties"],
        json!(["mailboxIds"])
    );
    assert_eq!(r[1]["notUpdated"][&id]["type"], "invalidProperties");
    assert_eq!(r[1]["notUpdated"][&id]["properties"], json!(["mailboxIds"]));
    for missing in ["E999999", "E999998", "E999997", "E999996"] {
        assert_eq!(r[1]["notUpdated"][missing]["type"], "notFound", "{missing}");
    }
    assert_eq!(r[1]["updated"], Value::Null);
    assert_eq!(r[1]["destroyed"], json!([id]));

    let r = env
        .call(
            "Email/set",
            json!({ "accountId": env.id(), "ifInState": "stale", "update": {} }),
        )
        .await;
    assert_eq!(r[1]["type"], "stateMismatch");
}

impl Env {
    /// Mailbox ids by role, or by name for mailboxes without one.
    async fn mailbox_ids(&self) -> std::collections::HashMap<String, String> {
        let r = self
            .call("Mailbox/get", json!({ "accountId": self.id() }))
            .await;
        r[1]["list"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| {
                let key = m["role"].as_str().or(m["name"].as_str()).unwrap();
                (key.to_owned(), m["id"].as_str().unwrap().to_owned())
            })
            .collect()
    }

    async fn mailbox(&self, id: &str) -> Value {
        let r = self
            .call(
                "Mailbox/get",
                json!({ "accountId": self.id(), "ids": [id] }),
            )
            .await;
        r[1]["list"][0].clone()
    }

    async fn email_set(&self, args: Value) -> Value {
        let mut all = json!({ "accountId": self.id() });
        if let (Value::Object(all), Value::Object(args)) = (&mut all, args) {
            all.extend(args);
        }
        let r = self.call("Email/set", all).await;
        assert_eq!(r[0], "Email/set", "{r}");
        r[1].clone()
    }

    async fn mailbox_set(&self, args: Value) -> Value {
        let mut all = json!({ "accountId": self.id() });
        if let (Value::Object(all), Value::Object(args)) = (&mut all, args) {
            all.extend(args);
        }
        let r = self.call("Mailbox/set", all).await;
        assert_eq!(r[0], "Mailbox/set", "{r}");
        r[1].clone()
    }

    async fn state(&self, method: &str) -> Value {
        let r = self
            .call(method, json!({ "accountId": self.id(), "ids": [] }))
            .await;
        r[1]["state"].clone()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn moving_by_mailbox_ids_patch() {
    let env = Env::new().await;
    env.deliver(SIMPLE, 1_000).await;
    let id = env.inbox_ids().await.remove(0);
    let boxes = env.mailbox_ids().await;
    let (inbox, trash, archive) = (&boxes["inbox"], &boxes["trash"], &boxes["archive"]);
    let email_state = env.state("Email/get").await;
    let mailbox_state = env.state("Mailbox/get").await;
    let query = |mailbox: String| {
        env.call(
            "Email/query",
            json!({ "accountId": env.id(), "filter": { "inMailbox": mailbox } }),
        )
    };
    let query_before = query(inbox.clone()).await;

    // "Delete" in the webmail: move to the trash role mailbox.
    let r = env
        .email_set(json!({ "update": { id.clone(): {
            format!("mailboxIds/{trash}"): true,
            format!("mailboxIds/{inbox}"): null,
        } } }))
        .await;
    assert_eq!(r["updated"], json!({ id.clone(): null }), "{r}");
    assert_ne!(r["oldState"], r["newState"]);
    let email = env
        .get_one(&id, json!({ "properties": ["mailboxIds"] }))
        .await;
    assert_eq!(email["mailboxIds"], json!({ trash.clone(): true }));
    assert_eq!(env.mailbox(inbox).await["totalEmails"], 0);
    assert_eq!(env.mailbox(trash).await["totalEmails"], 1);
    assert_eq!(env.mailbox(trash).await["unreadEmails"], 1);
    assert_ne!(env.state("Email/get").await, email_state);
    assert_ne!(env.state("Mailbox/get").await, mailbox_state);
    let query_after = query(inbox.clone()).await;
    assert_eq!(query_after[1]["ids"], json!([]));
    assert_ne!(query_before[1]["queryState"], query_after[1]["queryState"]);
    assert_eq!(query(trash.clone()).await[1]["ids"], json!([id]));

    // IMAP sees the same move: a new UID in the trash, the same email.
    let trash_n = ids::parse_mailbox(trash).unwrap();
    let rows = env.mail.messages(env.ana.id, trash_n).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(ids::email(rows[0].email_id), id);

    // A whole object replaces the set.
    let r = env
        .email_set(json!({ "update": { id.clone(): {
            "mailboxIds": { archive.clone(): true, inbox.clone(): true },
        } } }))
        .await;
    assert!(r["updated"].is_object(), "{r}");
    let email = env
        .get_one(&id, json!({ "properties": ["mailboxIds"] }))
        .await;
    assert_eq!(
        email["mailboxIds"],
        json!({ archive.clone(): true, inbox.clone(): true })
    );

    for (patch, property) in [
        (json!({ "mailboxIds": {} }), "mailboxIds"),
        (json!({ "mailboxIds/M999999": true }), "mailboxIds"),
        (json!({ "mailboxIds": { "nonsense": true } }), "mailboxIds"),
        (json!({ "subject": "changed" }), "subject"),
    ] {
        let r = env
            .email_set(json!({ "update": { id.clone(): patch.clone() } }))
            .await;
        let error = &r["notUpdated"][&id];
        assert_eq!(error["type"], "invalidProperties", "{patch}: {r}");
        assert_eq!(error["properties"], json!([property]), "{patch}");
    }
    // Patching and replacing the same property at once is not a patch.
    let r = env
        .email_set(json!({ "update": { id.clone(): {
            "mailboxIds": { inbox.clone(): true },
            format!("mailboxIds/{trash}"): true,
        } } }))
        .await;
    assert_eq!(r["notUpdated"][&id]["type"], "invalidPatch");
}

#[tokio::test(flavor = "multi_thread")]
async fn any_keyword_can_be_set() {
    let env = Env::new().await;
    env.deliver(SIMPLE, 1_000).await;
    let id = env.inbox_ids().await.remove(0);
    async fn keywords(env: &Env, id: String) -> Value {
        env.get_one(&id, json!({ "properties": ["keywords"] }))
            .await["keywords"]
            .clone()
    }

    let r = env
        .email_set(json!({ "update": { id.clone(): {
            "keywords/$Junk": true, "keywords/Work": true, "keywords/$seen": true,
        } } }))
        .await;
    assert!(r["updated"].is_object(), "{r}");
    assert_eq!(
        keywords(&env, id.clone()).await,
        json!({ "$seen": true, "$junk": true, "work": true })
    );
    // IMAP sees the same keywords on the message.
    let inbox = ids::parse_mailbox(&env.inbox().await).unwrap();
    let rows = env.mail.messages(env.ana.id, inbox).await.unwrap();
    assert_eq!(rows[0].keywords, vec!["$junk", "work"]);

    env.email_set(json!({ "update": { id.clone(): {
        "keywords": { "$notjunk": true, "$flagged": true },
    } } }))
    .await;
    assert_eq!(
        keywords(&env, id.clone()).await,
        json!({ "$flagged": true, "$notjunk": true })
    );

    let many: serde_json::Map<String, Value> = (0..=rp_mail::MAX_KEYWORDS)
        .map(|i| (format!("k{i}"), Value::Bool(true)))
        .collect();
    for (patch, kind) in [
        (json!({ "keywords/a b": true }), "invalidProperties"),
        (json!({ "keywords": { "(x)": true } }), "invalidProperties"),
        (json!({ "keywords": many }), "tooManyKeywords"),
    ] {
        let r = env
            .email_set(json!({ "update": { id.clone(): patch.clone() } }))
            .await;
        assert_eq!(r["notUpdated"][&id]["type"], kind, "{patch}: {r}");
    }
    assert_eq!(
        keywords(&env, id.clone()).await,
        json!({ "$flagged": true, "$notjunk": true })
    );
}

/// Two sessions change different keywords, and different mailboxes, of
/// one email at the same time: this patch, and a change that another
/// session makes after the patch began and before it writes. Each changes
/// only what it names, so both survive: a patch applies to the email as
/// it is when the store writes it, not as it was when the request began.
#[tokio::test(flavor = "multi_thread")]
async fn a_patch_keeps_what_another_session_changed_meanwhile() {
    let env = Env::new().await;
    env.deliver(SIMPLE, 1_000).await;
    let id = env.inbox_ids().await.remove(0);
    let email = ids::parse_email(&id).unwrap();
    let boxes = env.mailbox_ids().await;
    let (inbox, archive, trash) = (&boxes["inbox"], &boxes["archive"], &boxes["trash"]);
    env.email_set(json!({ "update": { id.clone(): { "keywords/work": true } } }))
        .await;

    let held = env.pg.hold_account(env.ana.id).await;
    let patch = env.email_set(json!({ "update": { id.clone(): {
        "keywords/$seen": true,
        format!("mailboxIds/{archive}"): true,
    } } }));
    let meanwhile = async move {
        let mut held = held;
        held.wait_for_waiter().await;
        let change = rp_mail::EmailChange {
            add_keywords: rp_mail::KeywordSet {
                sys_flags: rp_core::flags::FLAGGED,
                keywords: Vec::new(),
            },
            remove_keywords: rp_mail::KeywordSet {
                sys_flags: 0,
                keywords: vec!["work".into()],
            },
            add_mailboxes: vec![ids::parse_mailbox(trash).unwrap()],
            ..rp_mail::EmailChange::default()
        };
        held.update_email(email, change).await;
    };
    let (r, ()) = tokio::join!(patch, meanwhile);
    assert!(r["updated"].is_object(), "{r}");
    let email = env
        .get_one(&id, json!({ "properties": ["keywords", "mailboxIds"] }))
        .await;
    assert_eq!(
        email["keywords"],
        json!({ "$seen": true, "$flagged": true })
    );
    assert_eq!(
        email["mailboxIds"],
        json!({ inbox.clone(): true, archive.clone(): true, trash.clone(): true })
    );
    // The last mailbox cannot be patched away, even when the patch alone
    // does not show that it is the last one.
    env.email_set(json!({ "update": { id.clone(): { "mailboxIds": { inbox.clone(): true } } } }))
        .await;
    let r = env
        .email_set(json!({ "update": { id.clone(): { format!("mailboxIds/{inbox}"): null } } }))
        .await;
    assert_eq!(r["notUpdated"][&id]["type"], "invalidProperties", "{r}");
    assert_eq!(r["notUpdated"][&id]["properties"], json!(["mailboxIds"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn destroy_removes_the_email_everywhere() {
    let env = Env::new().await;
    env.deliver(SIMPLE, 1_000).await;
    env.deliver(ALTERNATIVE, 2_000).await;
    let ids_in_inbox = env.inbox_ids().await;
    let (id, kept) = (&ids_in_inbox[0], &ids_in_inbox[1]);
    let boxes = env.mailbox_ids().await;
    env.email_set(json!({ "update": { id.clone(): {
        format!("mailboxIds/{}", boxes["trash"]): true,
    } } }))
    .await;
    let state = env.state("Email/get").await;

    let r = env
        .email_set(json!({ "destroy": [id, "E999999", "nonsense"] }))
        .await;
    assert_eq!(r["destroyed"], json!([id]), "{r}");
    assert_eq!(r["notDestroyed"]["E999999"]["type"], "notFound");
    assert_eq!(r["notDestroyed"]["nonsense"]["type"], "notFound");
    assert_ne!(env.state("Email/get").await, state);
    let r = env
        .call(
            "Email/get",
            json!({ "accountId": env.id(), "ids": [id], "properties": ["id"] }),
        )
        .await;
    assert_eq!(r[1]["notFound"], json!([id]));
    assert_eq!(env.mailbox(&boxes["trash"]).await["totalEmails"], 0);
    assert_eq!(env.mailbox(&boxes["inbox"]).await["totalEmails"], 1);
    assert_eq!(env.inbox_ids().await, vec![kept.clone()]);
    let blob = format!("B{}", &id[1..]);
    assert!(
        download(&env.mail, &env.ana, &blob)
            .await
            .unwrap()
            .is_none()
    );

    let r = env.email_set(json!({ "destroy": [id] })).await;
    assert_eq!(r["notDestroyed"][id]["type"], "notFound");
}

#[tokio::test(flavor = "multi_thread")]
async fn mailboxes_are_created_renamed_moved_and_destroyed() {
    let env = Env::new().await;
    let state = env.state("Mailbox/get").await;

    // The child refers to a parent created in the same call, listed after it.
    let r = env
        .mailbox_set(json!({ "create": {
            "a-child": { "name": "2026", "parentId": "#z-parent" },
            "z-parent": { "name": "Work", "parentId": null, "isSubscribed": false },
        } }))
        .await;
    let parent = r["created"]["z-parent"]["id"].as_str().unwrap().to_owned();
    let child = r["created"]["a-child"]["id"].as_str().unwrap().to_owned();
    assert_eq!(r["created"]["a-child"]["totalEmails"], 0);
    assert_eq!(r["created"]["a-child"]["myRights"]["mayDelete"], true);
    assert_ne!(r["oldState"], r["newState"]);
    assert_ne!(env.state("Mailbox/get").await, state);
    let got = env.mailbox(&child).await;
    assert_eq!(
        (got["name"].clone(), got["parentId"].clone()),
        (json!("2026"), json!(parent))
    );
    assert_eq!(got["isSubscribed"], true);
    assert_eq!(got["role"], Value::Null);
    assert_eq!(env.mailbox(&parent).await["isSubscribed"], false);
    // IMAP sees the path.
    let imap = env.mail.mailbox(env.ana.id, "Work/2026").await.unwrap();
    assert_eq!(imap.map(|m| ids::mailbox(m.id)), Some(child.clone()));

    let boxes = env.mailbox_ids().await;
    let r = env
        .mailbox_set(json!({ "create": {
            "same": { "name": "2026", "parentId": parent },
            "slash": { "name": "a/b" },
            "empty": { "name": "" },
            "orphan": { "name": "x", "parentId": "M999999" },
            "ghost": { "name": "x", "parentId": "#nobody" },
            "nameless": { "parentId": null },
            "role": { "name": "x", "role": "trash" },
            "inbox": { "name": "Inbox" },
        } }))
        .await;
    let failed = &r["notCreated"];
    for (key, property) in [
        ("same", "name"),
        ("slash", "name"),
        ("empty", "name"),
        ("orphan", "parentId"),
        ("ghost", "parentId"),
        ("nameless", "name"),
        ("role", "role"),
        ("inbox", "name"),
    ] {
        assert_eq!(failed[key]["type"], "invalidProperties", "{key}: {r}");
        assert_eq!(failed[key]["properties"], json!([property]), "{key}");
    }
    assert_eq!(r["created"], Value::Null);

    // Rename and move; the rules hold.
    let r = env
        .mailbox_set(json!({ "update": {
            parent.clone(): { "name": "Job" },
            child.clone(): { "parentId": null, "isSubscribed": false },
            boxes["inbox"].clone(): { "name": "Mail" },
            boxes["trash"].clone(): { "isSubscribed": false },
            "M999999": { "name": "x" },
        } }))
        .await;
    assert!(r["updated"][&parent].is_null(), "{r}");
    assert!(r["updated"][&child].is_null(), "{r}");
    assert!(r["updated"][&boxes["trash"]].is_null(), "{r}");
    assert_eq!(r["notUpdated"][&boxes["inbox"]]["type"], "forbidden");
    assert_eq!(r["notUpdated"]["M999999"]["type"], "notFound");
    assert_eq!(env.mailbox(&parent).await["name"], "Job");
    assert_eq!(env.mailbox(&child).await["parentId"], Value::Null);
    assert_eq!(env.mailbox(&boxes["trash"]).await["isSubscribed"], false);

    let r = env
        .mailbox_set(json!({ "update": {
            child.clone(): { "parentId": parent },
        } }))
        .await;
    assert!(r["updated"].is_object(), "{r}");
    let r = env
        .mailbox_set(json!({ "update": {
            parent.clone(): { "parentId": child },
        } }))
        .await;
    assert_eq!(r["notUpdated"][&parent]["type"], "invalidProperties");
    assert_eq!(r["notUpdated"][&parent]["properties"], json!(["parentId"]));
    let r = env
        .mailbox_set(json!({ "update": { child.clone(): { "totalEmails": 3 } } }))
        .await;
    assert_eq!(r["notUpdated"][&child]["type"], "invalidProperties");

    // Destroy: children first, email only on request.
    env.deliver(SIMPLE, 1_000).await;
    let id = env.inbox_ids().await.remove(0);
    env.email_set(json!({ "update": { id.clone(): { "mailboxIds": { child.clone(): true } } } }))
        .await;
    let r = env
        .mailbox_set(json!({ "destroy": [parent, child, boxes["trash"], "M999999"] }))
        .await;
    assert_eq!(r["notDestroyed"][&parent]["type"], "mailboxHasChild", "{r}");
    assert_eq!(r["notDestroyed"][&child]["type"], "mailboxHasEmail");
    assert_eq!(r["notDestroyed"][&boxes["trash"]]["type"], "forbidden");
    assert_eq!(r["notDestroyed"]["M999999"]["type"], "notFound");
    assert_eq!(r["destroyed"], Value::Null);

    let email_state = env.state("Email/get").await;
    let r = env
        .mailbox_set(json!({ "destroy": [child, parent], "onDestroyRemoveEmails": true }))
        .await;
    assert_eq!(r["destroyed"], json!([child, parent]), "{r}");
    assert_ne!(env.state("Email/get").await, email_state);
    let r = env
        .call(
            "Email/get",
            json!({ "accountId": env.id(), "ids": [id], "properties": ["id"] }),
        )
        .await;
    assert_eq!(
        r[1]["notFound"],
        json!([id]),
        "an email in no mailbox is gone"
    );
    assert_eq!(env.mailbox_ids().await.len(), 6);

    let r = env
        .call(
            "Mailbox/set",
            json!({ "accountId": env.id(), "ifInState": "stale", "create": {} }),
        )
        .await;
    assert_eq!(r[1]["type"], "stateMismatch");
}

/// RFC 8621 2: a Mailbox name is Net-Unicode (RFC 5198), the rule IMAP
/// CREATE and RENAME follow too. Creates and renames are held to it.
#[tokio::test(flavor = "multi_thread")]
async fn mailbox_names_must_be_net_unicode() {
    let env = Env::new().await;
    let r = env
        .mailbox_set(json!({ "create": {
            // "é" as "e" and a combining acute accent, and a Hangul
            // syllable as its letters: neither is in NFC.
            "nfd": { "name": "Cafe\u{301}" },
            "jamo": { "name": "\u{1112}\u{1161}\u{11ab}" },
            "c0": { "name": "x\u{1}" },
            "del": { "name": "x\u{7f}" },
            "c1": { "name": "x\u{85}" },
            "bom": { "name": "\u{feff}x" },
            // The line and paragraph separators, a code point not assigned
            // yet and a noncharacter.
            "ls": { "name": "x\u{2028}" },
            "ps": { "name": "x\u{2029}" },
            "unassigned": { "name": "u\u{378}" },
            "nonchar": { "name": "y\u{ffff}" },
            "nfc": { "name": "Caf\u{e9}" },
            "private": { "name": "\u{e000}x" },
        } }))
        .await;
    for key in [
        "nfd",
        "jamo",
        "c0",
        "del",
        "c1",
        "bom",
        "ls",
        "ps",
        "unassigned",
        "nonchar",
    ] {
        assert_eq!(
            r["notCreated"][key]["type"], "invalidProperties",
            "{key}: {r}"
        );
        assert_eq!(r["notCreated"][key]["properties"], json!(["name"]), "{key}");
    }
    assert!(r["created"]["private"]["id"].is_string(), "{r}");
    let id = r["created"]["nfc"]["id"].as_str().unwrap().to_owned();
    assert_eq!(env.mailbox(&id).await["name"], "Caf\u{e9}");
    let imap = env.mail.mailbox(env.ana.id, "Caf\u{e9}").await.unwrap();
    assert_eq!(imap.map(|m| ids::mailbox(m.id)), Some(id.clone()));

    let r = env
        .mailbox_set(json!({ "update": { id.clone(): { "name": "Cafe\u{301}" } } }))
        .await;
    assert_eq!(r["notUpdated"][&id]["type"], "invalidProperties", "{r}");
    assert_eq!(r["notUpdated"][&id]["properties"], json!(["name"]));
    let r = env
        .mailbox_set(json!({ "update": { id.clone(): { "name": "Gr\u{f6}\u{df}e" } } }))
        .await;
    assert_eq!(r["updated"], json!({ id.clone(): null }), "{r}");
    assert_eq!(env.mailbox(&id).await["name"], "Gr\u{f6}\u{df}e");
}

/// A name stored before the rule is no new name: an update that sends it
/// back as it is, with a move or a subscription change, is applied as if
/// it had left `name` out. RFC 8620 5.3 lets a client send the whole object
/// or just what changed, and "the server processes it the same either
/// way". Any other name is still held to the rule.
#[tokio::test(flavor = "multi_thread")]
async fn an_update_may_repeat_a_name_from_before_the_rule() {
    let env = Env::new().await;
    let nfd = "Cafe\u{301}";
    // Straight into the store, as Mailbox/set could make it before.
    let old = env
        .store
        .create_mailbox_path(env.ana.id, vec![nfd.into()], true)
        .await
        .unwrap();
    let old = ids::mailbox(old.id);
    let r = env
        .mailbox_set(json!({ "create": { "work": { "name": "Work" } } }))
        .await;
    let work = r["created"]["work"]["id"].as_str().unwrap().to_owned();

    let r = env
        .mailbox_set(json!({ "update": { old.clone(): { "name": nfd, "parentId": work } } }))
        .await;
    assert_eq!(r["updated"], json!({ old.clone(): null }), "{r}");
    let r = env
        .mailbox_set(json!({ "update": { old.clone(): { "name": nfd, "isSubscribed": false } } }))
        .await;
    assert_eq!(r["updated"], json!({ old.clone(): null }), "{r}");
    let moved = env.mailbox(&old).await;
    assert_eq!(moved["name"], nfd, "{moved}");
    assert_eq!(moved["parentId"], work.as_str(), "{moved}");
    assert_eq!(moved["isSubscribed"], false, "{moved}");
    // IMAP finds it under its new parent, by the name it always had.
    let path = format!("Work/{nfd}");
    assert!(env.mail.mailbox(env.ana.id, &path).await.unwrap().is_some());

    // Another name that is not in NFC is a new name, and so is the old
    // name given to another mailbox.
    let r = env
        .mailbox_set(json!({ "update": { old.clone(): { "name": "Cafe\u{300}" } } }))
        .await;
    assert_eq!(r["notUpdated"][&old]["type"], "invalidProperties", "{r}");
    let r = env
        .mailbox_set(json!({ "update": { work.clone(): { "name": nfd } } }))
        .await;
    assert_eq!(r["notUpdated"][&work]["type"], "invalidProperties", "{r}");
    assert_eq!(env.mailbox(&work).await["name"], "Work");
}

#[tokio::test(flavor = "multi_thread")]
async fn session_allows_folder_trees() {
    let env = Env::new().await;
    let s = session(&env.mail, &env.ana).await;
    let mail = &s["accounts"][env.id()]["accountCapabilities"][MAIL];
    assert_eq!(mail["mayCreateTopLevelMailbox"], true);
    assert_eq!(mail["maxMailboxDepth"], Value::Null);
    assert_eq!(mail["maxSizeMailboxName"], 255);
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
                ["Mailbox/changes", { "accountId": id, "sinceState": "x" }, "6"],
                ["Email/changes", { "accountId": id, "sinceState": "99999999999" }, "7"],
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

#[tokio::test(flavor = "multi_thread")]
async fn changes_say_what_happened_since_a_state() {
    let env = Env::new().await;
    env.deliver(SIMPLE, 1_000).await;
    env.deliver(SIMPLE, 2_000).await;
    let ids = env.inbox_ids().await;
    let (newer, older) = (ids[0].clone(), ids[1].clone());
    let email_state = env.state("Email/get").await;
    let mailbox_state = env.state("Mailbox/get").await;

    // Nothing since now.
    let r = env.changes("Email/changes", &email_state, None).await;
    assert_eq!(r["newState"], email_state, "{r}");
    assert_eq!(r["created"], json!([]));
    assert_eq!(r["hasMoreChanges"], false);

    // One changed, one created then changed, one created then destroyed.
    env.email_set(json!({ "update": { older.clone(): { "keywords/$flagged": true } } }))
        .await;
    env.deliver(SIMPLE, 3_000).await;
    let third = env.inbox_ids().await[0].clone();
    env.email_set(json!({ "update": { third.clone(): { "keywords/$seen": true } } }))
        .await;
    env.deliver(SIMPLE, 4_000).await;
    let gone = env.inbox_ids().await[0].clone();
    env.email_set(json!({ "destroy": [gone.clone(), newer.clone()] }))
        .await;

    let r = env.changes("Email/changes", &email_state, None).await;
    assert_eq!(r["oldState"], email_state);
    assert_eq!(r["newState"], env.state("Email/get").await);
    assert_eq!(r["created"], json!([third]), "{r}");
    assert_eq!(r["updated"], json!([older]), "{r}");
    assert_eq!(r["destroyed"], json!([newer]), "{r}");

    // maxChanges pages through the same answer.
    let mut seen = Vec::new();
    let mut state = email_state.clone();
    for _ in 0..10 {
        let r = env.changes("Email/changes", &state, Some(1)).await;
        for key in ["created", "updated", "destroyed"] {
            seen.extend(r[key].as_array().unwrap().iter().cloned());
        }
        let total = ["created", "updated", "destroyed"]
            .iter()
            .map(|k| r[*k].as_array().unwrap().len())
            .sum::<usize>();
        assert!(total <= 1, "{r}");
        state = r["newState"].clone();
        if r["hasMoreChanges"] == false {
            break;
        }
    }
    assert_eq!(state, env.state("Email/get").await);
    assert!(seen.len() >= 3, "{seen:?}");

    // The inbox's counts moved.
    let boxes = env.mailbox_ids().await;
    let r = env.changes("Mailbox/changes", &mailbox_state, None).await;
    assert!(
        r["updated"]
            .as_array()
            .unwrap()
            .contains(&json!(boxes["inbox"])),
        "{r}"
    );
    // A new mailbox is created, and a rename is not just counts.
    let created = env
        .mailbox_set(json!({ "create": { "n": { "name": "Proyectos" } } }))
        .await["created"]["n"]["id"]
        .clone();
    let r = env.changes("Mailbox/changes", &mailbox_state, None).await;
    assert!(r["created"].as_array().unwrap().contains(&created), "{r}");
    env.mailbox_set(
        json!({ "update": { created.as_str().unwrap(): { "name": "Proyectos 2026" } } }),
    )
    .await;
    let r = env.changes("Mailbox/changes", &mailbox_state, None).await;
    assert_eq!(r["updatedProperties"], Value::Null, "{r}");

    // States from the future, or that are not states, cannot be answered.
    let r = env
        .call(
            "Email/changes",
            json!({ "accountId": env.id(), "sinceState": "99999999999" }),
        )
        .await;
    assert_eq!(r[1]["type"], "cannotCalculateChanges", "{r}");
    let r = env
        .call(
            "Email/changes",
            json!({ "accountId": env.id(), "sinceState": "0", "maxChanges": 0 }),
        )
        .await;
    assert_eq!(r[1]["type"], "invalidArguments", "{r}");
}

impl Env {
    async fn changes(&self, method: &str, since: &Value, max: Option<u64>) -> Value {
        let mut args = json!({ "accountId": self.id(), "sinceState": since });
        if let Some(max) = max {
            args["maxChanges"] = json!(max);
        }
        self.call(method, args).await[1].clone()
    }
}

/// The notes folder over JMAP (docs/virtual-folders.md 7): it takes no
/// email and no child, says what it is with `isNotes`, and its notes are
/// read with `Note/get` and `Note/query` under their own capability.
#[tokio::test]
async fn the_notes_folder_over_jmap() {
    let env = Env::new().await;
    env.pg
        .insert_grant(env.ana.id, "https://c.example/c.json", "Claude", "g")
        .await;
    let mut written = Vec::new();
    for (kind, key) in [("brief", None), ("tasks", Some("today")), ("brief", None)] {
        let author = rp_mail::note::NoteAuthor {
            grant_id: "g",
            client_id: "https://c.example/c.json",
            client_name: "Claude",
        };
        let input = rp_mail::note::NoteInput {
            kind: kind.into(),
            title: "t".into(),
            body: "b".into(),
            key: key.map(str::to_owned),
            ..Default::default()
        };
        match env
            .mail
            .write_note(&env.ana, author, input, 1_796_000_000)
            .await
            .unwrap()
        {
            rp_mail::note::NoteWritten::Written {
                email_id,
                mailbox_id,
                ..
            } => {
                written.push((format!("E{email_id}"), format!("M{mailbox_id}")));
            }
            other => panic!("{other:?}"),
        }
    }
    let folder = written[0].1.clone();

    // No email goes in, whole or in part.
    let create = env
        .call(
            "Email/set",
            json!({ "accountId": env.id(), "create": { "a": {
                "mailboxIds": { &folder: true },
                "subject": "x",
                "bodyValues": { "1": { "value": "x" } },
                "textBody": [{ "partId": "1", "type": "text/plain" }],
            } } }),
        )
        .await;
    assert_eq!(create[0], "Email/set", "{create}");
    assert_eq!(
        create[1]["notCreated"]["a"]["type"], "invalidProperties",
        "{create}"
    );
    assert_eq!(
        create[1]["notCreated"]["a"]["description"],
        "the notes folder takes only notes an assistant writes"
    );
    env.deliver(b"From: a@b.test\r\nSubject: s\r\n\r\nx\r\n", 1_796_000_000)
        .await;
    let inbox = env.inbox_ids().await;
    let update = env
        .call(
            "Email/set",
            json!({ "accountId": env.id(), "update": { &inbox[0]: { format!("mailboxIds/{folder}"): true } } }),
        )
        .await;
    assert_eq!(
        update[1]["notUpdated"][&inbox[0]]["description"],
        "the notes folder takes only notes an assistant writes",
        "{update}"
    );

    // No child, no rename; it may go.
    let mailboxes = env
        .call(
            "Mailbox/set",
            json!({ "accountId": env.id(),
                    "create": { "c": { "name": "Sub", "parentId": &folder } },
                    "update": { &folder: { "name": "Other" } } }),
        )
        .await;
    assert_eq!(
        mailboxes[1]["notCreated"]["c"]["type"], "forbidden",
        "{mailboxes}"
    );
    assert_eq!(
        mailboxes[1]["notUpdated"][&folder]["type"], "forbidden",
        "{mailboxes}"
    );

    // Note/* need the capability.
    let without = env
        .call(
            "Note/get",
            json!({ "accountId": env.id(), "ids": [written[0].0] }),
        )
        .await;
    assert_eq!(without[1]["type"], "unknownMethod", "{without}");
    let notes = |calls: Value| {
        api(
            &env.mail,
            &env.ana,
            json!({ "using": [CORE, MAIL, crate::RUSTPOST_NOTES], "methodCalls": calls }),
        )
    };
    let answers = notes(json!([
        ["Note/query", { "accountId": env.id(), "filter": { "kind": "brief" } }, "q"],
        ["Note/get", { "accountId": env.id(), "#ids": { "resultOf": "q", "name": "Note/query", "path": "/ids" } }, "g"],
        ["Note/query", { "accountId": env.id(), "filter": { "subject": "x" } }, "bad"],
        ["Note/query", { "accountId": env.id(), "limit": 1, "position": 1 }, "page"],
    ]))
    .await
    .unwrap();
    let r = &answers["methodResponses"];
    assert_eq!(r[0][1]["ids"], json!([written[2].0, written[0].0]), "{r}");
    assert_eq!(r[0][1]["total"], 2);
    assert_eq!(r[1][1]["list"][0]["kind"], "brief");
    assert_eq!(r[1][1]["list"][0]["clientName"], "Claude");
    assert_eq!(r[2][1]["type"], "unsupportedFilter");
    assert_eq!(r[3][1]["ids"], json!([written[1].0]));
    assert_eq!(r[3][1]["total"], 3);
    assert_eq!(r[3][1]["limit"], 1);

    // A note moved out is still a note, and an undo brings it back.
    let put = async |from: &str, to: &str| {
        let moved = env
            .call(
                "Email/set",
                json!({ "accountId": env.id(), "update": { &written[0].0: {
                    format!("mailboxIds/{from}"): null, format!("mailboxIds/{to}"): true } } }),
            )
            .await;
        assert!(moved[1]["updated"].get(&written[0].0).is_some(), "{moved}");
    };
    let query = async |filter: Value| {
        let answers = notes(json!([["Note/query",
            { "accountId": env.id(), "filter": filter, "limit": 1000 }, "q"]]))
        .await
        .unwrap();
        answers["methodResponses"][0][1].clone()
    };
    let inbox_id = env.inbox().await;
    put(&folder, &inbox_id).await;
    let out = query(json!({ "inNotesFolder": false })).await;
    assert_eq!(out["ids"], json!([written[0].0]), "{out}");
    assert_eq!(out["limit"], 256, "no more than a page");
    let inside = query(json!({ "inNotesFolder": true, "kind": "brief" })).await;
    assert_eq!(inside["ids"], json!([written[2].0]), "{inside}");
    put(&inbox_id, &folder).await;
    assert_eq!(query(json!({ "inNotesFolder": true })).await["total"], 3);

    for (filter, total) in [
        (json!({ "clientId": "https://c.example/c.json" }), 3),
        (json!({ "clientId": "https://other.example/" }), 0),
        (json!({ "about": inbox[0] }), 0),
        (json!({ "about": "nonsense" }), 0),
    ] {
        assert_eq!(query(filter.clone()).await["total"], total, "{filter}");
    }
    let unknown = query(json!({ "kind": "poem" })).await;
    assert_eq!(unknown["type"], "unsupportedFilter", "{unknown}");
    assert_eq!(
        unknown["description"],
        "kind is one of brief, summary, note, tasks"
    );

    let gone = env
        .call(
            "Mailbox/set",
            json!({ "accountId": env.id(), "destroy": [&folder], "onDestroyRemoveEmails": true }),
        )
        .await;
    assert_eq!(gone[1]["destroyed"], json!([folder]), "{gone}");
}

impl Env {
    /// `Email/set` as the user's own client sends it (the JMAP endpoint).
    async fn client_email_set(&self, args: Value) -> Value {
        let mut all = json!({ "accountId": self.id() });
        if let (Value::Object(all), Value::Object(args)) = (&mut all, args) {
            all.extend(args);
        }
        let domains = Domains {
            origin: Origin::Client,
            ..Domains::default()
        };
        let response = api_in(
            &self.mail,
            domains,
            &self.ana,
            json!({ "using": [CORE, MAIL], "methodCalls": [["Email/set", all, "c"]] }),
        )
        .await
        .unwrap();
        let r = response["methodResponses"][0].clone();
        assert_eq!(r[0], "Email/set", "{r}");
        r[1].clone()
    }

    /// The feedback rows queued so far: email, label, role it came from.
    async fn feedback_rows(&self) -> Vec<(i64, String, Option<String>)> {
        self.store
            .spam()
            .open_spam_feedback(100)
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.email, r.label, r.mailbox_role))
            .collect()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn moving_into_and_out_of_junk_queues_spam_feedback() {
    let env = Env::new().await;
    env.mail.enable_spam_learning();
    env.deliver(SIMPLE, 1_000).await;
    env.deliver(SIMPLE, 2_000).await;
    let ids = env.inbox_ids().await;
    let boxes = env.mailbox_ids().await;
    let (inbox, junk, trash, archive) = (
        &boxes["inbox"],
        &boxes["junk"],
        &boxes["trash"],
        &boxes["archive"],
    );
    let email = |id: &str| ids::parse_email(id).unwrap();

    // Keywords alone teach nothing.
    let r = env
        .client_email_set(json!({ "update": { ids[0].clone(): { "keywords/$junk": true } } }))
        .await;
    assert!(r["updated"].is_object(), "{r}");
    assert!(env.feedback_rows().await.is_empty());

    // The webmail's "Spam" button: into Junk, with $junk.
    let r = env
        .client_email_set(json!({ "update": { ids[0].clone(): {
            format!("mailboxIds/{junk}"): true,
            format!("mailboxIds/{inbox}"): null,
            "keywords/$junk": true,
        } } }))
        .await;
    assert!(r["updated"].is_object(), "{r}");
    assert_eq!(
        env.feedback_rows().await,
        [(email(&ids[0]), "spam".to_owned(), Some("inbox".to_owned()))]
    );

    // "Not spam": out of Junk into the INBOX, as a whole object.
    let r = env
        .client_email_set(json!({ "update": { ids[0].clone(): {
            "mailboxIds": { inbox.clone(): true },
            "keywords/$notjunk": true,
        } } }))
        .await;
    assert!(r["updated"].is_object(), "{r}");
    let all = env.feedback_rows().await;
    assert_eq!(all.len(), 2);
    assert_eq!(
        all[1],
        (email(&ids[0]), "ham".to_owned(), Some("junk".to_owned()))
    );

    // Junk to Trash, Trash to Junk, and moves elsewhere: nothing.
    env.client_email_set(
        json!({ "update": { ids[1].clone(): { "mailboxIds": { junk.clone(): true } } } }),
    )
    .await;
    assert_eq!(env.feedback_rows().await.len(), 3);
    for patch in [
        json!({ "mailboxIds": { trash.clone(): true } }),
        json!({ "mailboxIds": { junk.clone(): true } }),
        json!({ "mailboxIds": { archive.clone(): true, junk.clone(): true } }),
    ] {
        let r = env
            .client_email_set(json!({ "update": { ids[1].clone(): patch.clone() } }))
            .await;
        assert!(r["updated"].is_object(), "{patch}: {r}");
    }
    assert_eq!(env.feedback_rows().await.len(), 3);
    // A failed patch teaches nothing either.
    let r = env
        .client_email_set(json!({ "update": { ids[1].clone(): { "mailboxIds": {} } } }))
        .await;
    assert!(r["notUpdated"].is_object(), "{r}");
    assert_eq!(env.feedback_rows().await.len(), 3);
}

/// Review finding: MCP moves mail through the same `Email/set`; only the
/// user's own client may teach the classifiers (docs/spam-engine.md rule
/// 5).
#[tokio::test(flavor = "multi_thread")]
async fn moves_by_the_server_itself_or_while_learning_is_off_queue_nothing() {
    let env = Env::new().await;
    env.deliver(SIMPLE, 1_000).await;
    let id = env.inbox_ids().await.remove(0);
    let boxes = env.mailbox_ids().await;
    let (inbox, junk) = (&boxes["inbox"], &boxes["junk"]);
    let into_junk = json!({ "update": { id.clone(): { "mailboxIds": { junk.clone(): true } } } });
    let out_of_junk =
        json!({ "update": { id.clone(): { "mailboxIds": { inbox.clone(): true } } } });
    // No worker runs: even the user's client queues nothing.
    env.client_email_set(into_junk.clone()).await;
    env.client_email_set(out_of_junk.clone()).await;
    assert!(env.feedback_rows().await.is_empty());
    // A worker runs, but an internal caller (MCP) moves the mail.
    env.mail.enable_spam_learning();
    assert!(env.email_set(into_junk.clone()).await["updated"].is_object());
    assert!(env.email_set(out_of_junk).await["updated"].is_object());
    assert!(env.feedback_rows().await.is_empty());
    // The user's client does teach.
    env.client_email_set(into_junk).await;
    assert_eq!(env.feedback_rows().await.len(), 1);
}
