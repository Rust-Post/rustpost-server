//! Tests of docs/sieve.md section 5: `SieveScript/*`, `VacationResponse/*`,
//! `SieveRun/*`, their capabilities, and `header:List-Id:asText`. Real
//! `Mail` on a disposable PostgreSQL store.

use super::*;
use rp_blob::FsBlobStore;
use std::sync::Arc;

struct Env {
    _dir: tempfile::TempDir,
    mail: Mail,
    ana: Account,
}

impl Env {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let store = rp_store_postgres::testing::store().await;
        let blobs = FsBlobStore::new(dir.path().join("blobs"));
        let mail = Mail::new(Arc::new(store), Arc::new(blobs));
        let org = mail.create_org("o").await.unwrap();
        mail.add_domain(org, "example.org").await.unwrap();
        let ana = mail
            .create_user(org, "ana@example.org", "Ana", "x".into())
            .await
            .unwrap();
        Self {
            _dir: dir,
            mail,
            ana,
        }
    }

    fn id(&self) -> String {
        self.ana.id.to_string()
    }

    async fn api_using(&self, using: &[&str], calls: Value) -> Value {
        api(
            &self.mail,
            &self.ana,
            json!({ "using": using, "methodCalls": calls }),
        )
        .await
        .unwrap()
    }

    async fn mail_call(&self, name: &str, args: Value) -> Value {
        let r = self
            .api_using(&[CORE, MAIL], json!([[name, args, "c"]]))
            .await;
        r["methodResponses"][0].clone()
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn email_get_answers_header_list_id_as_text() {
    let env = Env::new().await;
    let inbox = env
        .mail
        .mailbox(env.ana.id, "INBOX")
        .await
        .unwrap()
        .unwrap();
    for raw in [
        &b"From: a@example.net\r\nList-Id: Old <old.example.org>\r\n\
           List-Id: =?utf-8?Q?Bolet=C3=ADn?= <news.example.org>\r\nSubject: n\r\n\r\nx\r\n"[..],
        b"From: a@example.net\r\nSubject: plain\r\n\r\nx\r\n",
    ] {
        env.mail
            .append(&env.ana, inbox.id, Arc::new(raw.to_vec()), 0, Some(1))
            .await
            .unwrap();
    }
    let r = env
        .mail_call(
            "Email/query",
            json!({ "accountId": env.id(), "filter": { "inMailbox": format!("M{}", inbox.id) } }),
        )
        .await;
    let ids = r[1]["ids"].clone();
    assert_eq!(ids.as_array().map(Vec::len), Some(2), "{r}");
    let r = env
        .mail_call(
            "Email/get",
            json!({ "accountId": env.id(), "ids": ids,
                    "properties": ["subject", "header:List-Id:asText"] }),
        )
        .await;
    let list = r[1]["list"]
        .as_array()
        .unwrap_or_else(|| panic!("{r} {ids}"));
    let by_subject = |s: &str| list.iter().find(|e| e["subject"] == s).unwrap().clone();
    assert_eq!(
        by_subject("n")["header:List-Id:asText"],
        "Boletín <news.example.org>",
        "the last instance, decoded"
    );
    assert_eq!(by_subject("plain")["header:List-Id:asText"], Value::Null);

    // The header name is case-insensitive and answered as asked.
    let r = env
        .mail_call(
            "Email/get",
            json!({ "accountId": env.id(), "ids": ids, "properties": ["header:list-id:asText"] }),
        )
        .await;
    assert!(
        r[1]["list"][0].get("header:list-id:asText").is_some(),
        "{r}"
    );

    for other in [
        "header:Subject:asText",
        "header:List-Id",
        "header:List-Id:asRaw",
    ] {
        let r = env
            .mail_call(
                "Email/get",
                json!({ "accountId": env.id(), "ids": ids, "properties": [other] }),
            )
            .await;
        assert_eq!(r[0], "error", "{other}");
        assert_eq!(r[1]["type"], "invalidArguments", "{other}");
    }
}
