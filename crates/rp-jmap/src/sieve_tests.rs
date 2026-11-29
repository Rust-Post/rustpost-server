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
            .create_user(
                org,
                "ana@example.org",
                "Ana",
                rp_core::AccountId::generate().to_string(),
            )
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

const ALL: &[&str] = &[CORE, MAIL, SIEVE, VACATION_RESPONSE, RUSTPOST_SIEVE];
const STANDARD: &[&str] = &[CORE, SIEVE, VACATION_RESPONSE];

impl Env {
    /// One call with every filter capability in `using`.
    async fn call(&self, name: &str, args: Value) -> Value {
        self.call_using(ALL, name, args).await
    }

    async fn call_using(&self, using: &[&str], name: &str, mut args: Value) -> Value {
        if args.get("accountId").is_none() {
            args["accountId"] = json!(self.id());
        }
        let r = self.api_using(using, json!([[name, args, "c"]])).await;
        r["methodResponses"][0].clone()
    }

    async fn upload(&self, text: &str) -> String {
        self.upload_bytes(text.as_bytes()).await
    }

    async fn upload_bytes(&self, bytes: &[u8]) -> String {
        let mut writer = self.mail.upload_writer(self.ana.org_id).await.unwrap();
        writer.write(bytes).await.unwrap();
        let (hash, size) = writer.finish().await.unwrap();
        let r = crate::upload(&self.mail, &self.ana, hash, "application/sieve", size)
            .await
            .unwrap();
        r["blobId"].as_str().unwrap().to_owned()
    }

    async fn state(&self) -> String {
        let r = self.call("SieveScript/get", json!({ "ids": [] })).await;
        r[1]["state"].as_str().unwrap().to_owned()
    }

    /// Creates a script and returns its id.
    async fn create(&self, name: &str, text: &str) -> String {
        let blob = self.upload(text).await;
        let r = self
            .call(
                "SieveScript/set",
                json!({ "create": { "s": { "name": name, "blobId": blob } } }),
            )
            .await;
        r[1]["created"]["s"]["id"]
            .as_str()
            .unwrap_or_else(|| panic!("{r}"))
            .to_owned()
    }

    async fn scripts(&self) -> Vec<Value> {
        let r = self.call("SieveScript/get", json!({ "ids": null })).await;
        r[1]["list"].as_array().unwrap().clone()
    }
}

const KEEP: &str = "keep;\r\n";

#[tokio::test(flavor = "multi_thread")]
async fn session_has_the_filter_capabilities() {
    let env = Env::new().await;
    let s = session(&env.mail, &env.ana).await;
    let id = env.id();
    assert_eq!(
        s["capabilities"][SIEVE],
        json!({ "implementation": "RustPost" })
    );
    assert_eq!(s["capabilities"][VACATION_RESPONSE], json!({}));
    assert_eq!(s["capabilities"][RUSTPOST_SIEVE], json!({}));
    let own = &s["accounts"][&id]["accountCapabilities"];
    assert_eq!(own[SIEVE]["maxSizeScriptName"], 512);
    assert_eq!(own[SIEVE]["maxSizeScript"], 65536);
    assert_eq!(own[SIEVE]["maxNumberScripts"], 20);
    assert_eq!(own[SIEVE]["maxNumberRedirects"], 4);
    assert_eq!(own[SIEVE]["notificationMethods"], Value::Null);
    assert_eq!(own[SIEVE]["externalLists"], Value::Null);
    let extensions: Vec<String> = rp_sieve::Extensions::ALL
        .names()
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert_eq!(own[SIEVE]["sieveExtensions"], json!(extensions));
    assert_eq!(own[VACATION_RESPONSE], json!({}));
    assert_eq!(
        own[RUSTPOST_SIEVE],
        json!({
            "redirect": "any",
            "maxRedirectsPerDay": 100,
            "suspended": false,
            "suspendReason": null,
            "minReplyIntervalDays": 1,
            "maxReplyIntervalDays": 30,
            "maxRunMessages": 50000,
        })
    );
    for capability in [SIEVE, VACATION_RESPONSE, RUSTPOST_SIEVE] {
        assert_eq!(s["primaryAccounts"][capability], json!(id), "{capability}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn methods_need_their_capability_in_using() {
    let env = Env::new().await;
    for (using, name) in [
        (&[CORE, MAIL][..], "SieveScript/get"),
        (&[CORE, SIEVE][..], "VacationResponse/get"),
        (&[CORE, SIEVE, VACATION_RESPONSE][..], "SieveRun/get"),
    ] {
        let r = env.call_using(using, name, json!({})).await;
        assert_eq!(r[1]["type"], "unknownMethod", "{name}: {r}");
    }
    let r = env
        .call("SieveScript/get", json!({ "accountId": "nobody" }))
        .await;
    assert_eq!(r[1]["type"], "accountNotFound");
}

#[tokio::test(flavor = "multi_thread")]
async fn create_get_download_and_extra_properties() {
    let env = Env::new().await;
    let text = "require \"fileinto\";\r\n# a comment kept as is\r\nkeep;\r\n";
    let id = env.create("mine", text).await;
    assert!(id.starts_with('F'), "{id}");

    let r = env
        .call_using(STANDARD, "SieveScript/get", json!({ "ids": [id, "F999"] }))
        .await;
    let script = &r[1]["list"][0];
    assert_eq!(script["name"], "mine");
    assert_eq!(script["isActive"], false);
    assert!(script.get("size").is_none(), "extras need our capability");
    assert_eq!(r[1]["notFound"], json!(["F999"]));
    let blob = script["blobId"].as_str().unwrap().to_owned();
    assert!(blob.starts_with('H'), "{blob}");
    let download = crate::download(&env.mail, &env.ana, &blob)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(download.bytes, text.as_bytes(), "byte for byte");
    assert_eq!(download.content_type, "application/sieve");

    let r = env.call("SieveScript/get", json!({ "ids": [id] })).await;
    let script = &r[1]["list"][0];
    assert_eq!(script["size"], text.len());
    assert_eq!(script["isGenerated"], false);
    assert_eq!(script["errorCount"], 0);
    assert_eq!(script["lastError"], Value::Null);
    assert_eq!(script["lastErrorAt"], Value::Null);
    assert!(script["updatedAt"].as_str().unwrap().ends_with('Z'));

    let r = env
        .call_using(
            STANDARD,
            "SieveScript/get",
            json!({ "ids": [id], "properties": ["name", "size"] }),
        )
        .await;
    assert_eq!(r[1]["type"], "invalidArguments", "{r}");
    let r = env
        .call(
            "SieveScript/get",
            json!({ "ids": [id], "properties": ["name", "size"] }),
        )
        .await;
    assert_eq!(
        r[1]["list"][0],
        json!({ "id": id, "name": "mine", "size": text.len() })
    );

    // A new content gets a new blob id; the old one is gone.
    let blob2 = env.upload("discard;\r\n").await;
    let r = env
        .call(
            "SieveScript/set",
            json!({ "update": { &id: { "blobId": blob2 } } }),
        )
        .await;
    let new_blob = r[1]["updated"][&id]["blobId"].as_str().unwrap().to_owned();
    assert_ne!(new_blob, blob);
    assert!(
        crate::download(&env.mail, &env.ana, &blob)
            .await
            .unwrap()
            .is_none()
    );
    let download = crate::download(&env.mail, &env.ana, &new_blob)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(download.bytes, b"discard;\r\n");

    // A script blob can seed another script.
    let r = env
        .call(
            "SieveScript/set",
            json!({ "create": { "c": { "name": "copy", "blobId": new_blob } } }),
        )
        .await;
    assert!(r[1]["created"]["c"]["id"].is_string(), "{r}");
}

#[tokio::test(flavor = "multi_thread")]
async fn default_name_and_set_errors() {
    let env = Env::new().await;
    let blob = env.upload(KEEP).await;
    let r = env
        .call(
            "SieveScript/set",
            json!({ "create": { "a": { "blobId": blob } } }),
        )
        .await;
    let id = r[1]["created"]["a"]["id"].as_str().unwrap().to_owned();
    let scripts = env.scripts().await;
    let n = id.trim_start_matches('F');
    assert_eq!(scripts[0]["name"], format!("script-{n}"));

    let taken = scripts[0]["name"].clone();
    let not_utf8 = env.upload_bytes(b"\xff\xfe").await;
    let big = env.upload(&"#".repeat(65537)).await;
    let r = env
        .call(
            "SieveScript/set",
            json!({ "create": {
                "taken": { "name": taken, "blobId": blob },
                "noBlob": { "name": "x" },
                "badBlob": { "name": "y", "blobId": "Unope" },
                "utf8": { "name": "z", "blobId": not_utf8 },
                "control": { "name": "a\u{2028}b", "blobId": blob },
                "long": { "name": "n".repeat(513), "blobId": blob },
                "active": { "name": "w", "blobId": blob, "isActive": true },
                "big": { "name": "big", "blobId": big },
            } }),
        )
        .await;
    let errors = &r[1]["notCreated"];
    assert_eq!(errors["taken"]["type"], "alreadyExists");
    assert_eq!(errors["taken"]["existingId"], json!(id));
    for key in ["noBlob", "badBlob", "utf8", "control", "long", "active"] {
        assert_eq!(errors[key]["type"], "invalidProperties", "{key}: {r}");
    }
    assert_eq!(errors["noBlob"]["properties"], json!(["blobId"]));
    assert_eq!(errors["control"]["properties"], json!(["name"]));
    assert_eq!(errors["active"]["properties"], json!(["isActive"]));
    assert_eq!(errors["big"]["type"], "tooLarge", "{r}");

    let r = env
        .call(
            "SieveScript/set",
            json!({ "update": { "F999": { "name": "x" } }, "destroy": ["F998", "nope"] }),
        )
        .await;
    assert_eq!(r[1]["notUpdated"]["F999"]["type"], "notFound");
    assert_eq!(r[1]["notDestroyed"]["F998"]["type"], "notFound");
    assert_eq!(r[1]["notDestroyed"]["nope"]["type"], "notFound");
}

#[tokio::test(flavor = "multi_thread")]
async fn over_quota_at_the_script_limit() {
    let env = Env::new().await;
    for n in 0..20 {
        env.create(&format!("s{n}"), KEEP).await;
    }
    let blob = env.upload(KEEP).await;
    let r = env
        .call(
            "SieveScript/set",
            json!({ "create": { "x": { "name": "s20", "blobId": blob } } }),
        )
        .await;
    assert_eq!(r[1]["notCreated"]["x"]["type"], "overQuota", "{r}");
}

#[tokio::test(flavor = "multi_thread")]
async fn activation_with_a_creation_id_and_deactivation() {
    let env = Env::new().await;
    let old = env.create("old", KEEP).await;
    let r = env
        .call("SieveScript/set", json!({ "onSuccessActivateScript": old }))
        .await;
    assert_eq!(r[1]["updated"][&old], json!({ "isActive": true }), "{r}");

    let state = env.state().await;
    let blob = env.upload(KEEP).await;
    let r = env
        .call(
            "SieveScript/set",
            json!({ "ifInState": state,
                    "create": { "s1": { "name": "rustpost-rules", "blobId": blob } },
                    "onSuccessActivateScript": "#s1" }),
        )
        .await;
    let created = &r[1]["created"]["s1"];
    assert_eq!(created["isActive"], true, "{r}");
    assert!(created["blobId"].as_str().unwrap().starts_with('H'));
    assert_eq!(r[1]["updated"], json!({ &old: { "isActive": false } }));
    assert_eq!(r[1]["oldState"], json!(state));
    assert_ne!(r[1]["newState"], json!(state));
    let new = created["id"].as_str().unwrap().to_owned();

    // The active script cannot be destroyed.
    let r = env
        .call("SieveScript/set", json!({ "destroy": [new] }))
        .await;
    assert_eq!(r[1]["notDestroyed"][&new]["type"], "sieveIsActive");

    // Deactivation.
    let r = env
        .call(
            "SieveScript/set",
            json!({ "onSuccessDeactivateScript": true }),
        )
        .await;
    assert_eq!(r[1]["updated"], json!({ &new: { "isActive": false } }));
    assert!(env.scripts().await.iter().all(|s| s["isActive"] == false));
    let r = env
        .call("SieveScript/set", json!({ "destroy": [new] }))
        .await;
    assert_eq!(r[1]["destroyed"], json!([new]));

    // Nothing is activated when another part of the call failed.
    let r = env
        .call(
            "SieveScript/set",
            json!({ "update": { "F999": { "name": "x" } }, "onSuccessActivateScript": old }),
        )
        .await;
    assert!(r[1]["updated"].is_null(), "{r}");
    assert!(env.scripts().await.iter().all(|s| s["isActive"] == false));
}

#[tokio::test(flavor = "multi_thread")]
async fn if_in_state_is_honoured() {
    let env = Env::new().await;
    let state = env.state().await;
    env.create("a", KEEP).await;
    let r = env
        .call(
            "SieveScript/set",
            json!({ "ifInState": state, "destroy": ["F1"] }),
        )
        .await;
    assert_eq!(r[0], "error");
    assert_eq!(r[1]["type"], "stateMismatch");
}

#[tokio::test(flavor = "multi_thread")]
async fn rename_keeps_activation() {
    let env = Env::new().await;
    let id = env.create("a", KEEP).await;
    env.call("SieveScript/set", json!({ "onSuccessActivateScript": id }))
        .await;
    let r = env
        .call(
            "SieveScript/set",
            json!({ "update": { &id: { "name": "b" } } }),
        )
        .await;
    assert_eq!(r[1]["updated"], json!({ &id: null }), "{r}");
    let scripts = env.scripts().await;
    assert_eq!(scripts[0]["name"], "b");
    assert_eq!(scripts[0]["isActive"], true);
}

#[tokio::test(flavor = "multi_thread")]
async fn query_filters_and_sorts() {
    let env = Env::new().await;
    let b = env.create("Beta", KEEP).await;
    let a = env.create("alpha", KEEP).await;
    let c = env.create("gamma", KEEP).await;
    env.call("SieveScript/set", json!({ "onSuccessActivateScript": c }))
        .await;
    let r = env
        .call(
            "SieveScript/query",
            json!({ "sort": [{ "property": "name" }], "calculateTotal": true }),
        )
        .await;
    assert_eq!(r[1]["ids"], json!([b, a, c]), "octet order: {r}");
    assert_eq!(r[1]["total"], 3);
    let r = env
        .call(
            "SieveScript/query",
            json!({ "filter": { "name": "A" }, "sort": [{ "property": "name", "isAscending": false }] }),
        )
        .await;
    assert_eq!(r[1]["ids"], json!([c, a, b]), "case-insensitive substring");
    let r = env
        .call(
            "SieveScript/query",
            json!({ "filter": { "isActive": true } }),
        )
        .await;
    assert_eq!(r[1]["ids"], json!([c]));
    let r = env
        .call("SieveScript/query", json!({ "position": 1, "limit": 1 }))
        .await;
    assert_eq!(r[1]["ids"].as_array().unwrap().len(), 1);
    let r = env
        .call("SieveScript/query", json!({ "filter": { "size": 3 } }))
        .await;
    assert_eq!(r[1]["type"], "unsupportedFilter");
    let r = env
        .call(
            "SieveScript/query",
            json!({ "sort": [{ "property": "size" }] }),
        )
        .await;
    assert_eq!(r[1]["type"], "unsupportedSort");
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_sieve_carries_diagnostics() {
    let env = Env::new().await;
    let text = "require \"fileinto\";\r\nif true {\r\n    filein \"Work\";\r\n}\r\n";
    let blob = env.upload(text).await;
    let state = env.state().await;
    let r = env
        .call(
            "SieveScript/set",
            json!({ "ifInState": state,
                    "create": { "s1": { "name": "rustpost-rules", "blobId": blob } },
                    "onSuccessActivateScript": "#s1" }),
        )
        .await;
    assert_eq!(r[1]["newState"], json!(state), "nothing changed");
    let error = &r[1]["notCreated"]["s1"];
    assert_eq!(error["type"], "invalidSieve", "{r}");
    let description = error["description"].as_str().unwrap();
    assert!(
        description.starts_with("line 3, column 5: "),
        "{description}"
    );
    let diagnostic = &error["rustpostDiagnostics"][0];
    assert_eq!(diagnostic["line"], 3);
    assert_eq!(diagnostic["column"], 5);
    assert_eq!(diagnostic["code"], "unknown_command");

    let r = env
        .call("SieveScript/validate", json!({ "blobId": blob }))
        .await;
    assert_eq!(r[1]["error"]["type"], "invalidSieve", "{r}");
    assert_eq!(
        r[1]["error"]["rustpostDiagnostics"][0]["code"],
        "unknown_command"
    );

    let good = env
        .upload("require [\"fileinto\"];\r\nfileinto \"Archiv/2026\";\r\n")
        .await;
    let r = env
        .call("SieveScript/validate", json!({ "blobId": good }))
        .await;
    assert_eq!(r[1]["error"], Value::Null, "{r}");
    assert_eq!(
        r[1]["rustpostWarnings"][0]["code"], "unknown_mailbox",
        "{r}"
    );
    let r = env
        .call_using(STANDARD, "SieveScript/validate", json!({ "blobId": good }))
        .await;
    assert!(r[1].get("rustpostWarnings").is_none(), "{r}");
}

#[tokio::test(flavor = "multi_thread")]
async fn vacation_response_get_and_set() {
    let env = Env::new().await;
    let r = env
        .call_using(STANDARD, "VacationResponse/get", json!({ "ids": null }))
        .await;
    assert_eq!(
        r[1]["list"],
        json!([{ "id": "singleton", "isEnabled": false, "fromDate": null, "toDate": null,
                 "subject": null, "textBody": null, "htmlBody": null }]),
        "{r}"
    );
    let old_state = r[1]["state"].clone();

    let r = env
        .call(
            "VacationResponse/set",
            json!({ "ifInState": old_state, "update": { "singleton": {
                "isEnabled": true,
                "fromDate": "2026-12-20T00:00:00Z", "toDate": "2027-01-04T00:00:00Z",
                "subject": "Away until 4 January",
                "textBody": "I am on holiday.",
                "replyIntervalDays": 3 } } }),
        )
        .await;
    assert_eq!(r[1]["updated"], json!({ "singleton": null }), "{r}");
    assert_eq!(r[1]["oldState"], old_state);
    assert_ne!(r[1]["newState"], old_state);

    let r = env
        .call(
            "VacationResponse/get",
            json!({ "ids": ["singleton", "other"] }),
        )
        .await;
    let vacation = &r[1]["list"][0];
    assert_eq!(vacation["isEnabled"], true);
    assert_eq!(vacation["fromDate"], "2026-12-20T00:00:00Z");
    assert_eq!(vacation["toDate"], "2027-01-04T00:00:00Z");
    assert_eq!(vacation["subject"], "Away until 4 January");
    assert_eq!(vacation["replyIntervalDays"], 3);
    assert_eq!(r[1]["notFound"], json!(["other"]));
    let r = env
        .call_using(
            STANDARD,
            "VacationResponse/get",
            json!({ "properties": ["replyIntervalDays"] }),
        )
        .await;
    assert_eq!(r[1]["type"], "invalidArguments", "gated: {r}");

    // Every rule of section 5.3.
    for (patch, property) in [
        (json!({ "toDate": "2026-12-01T00:00:00Z" }), "toDate"),
        (json!({ "subject": "two\nlines" }), "subject"),
        (json!({ "subject": "s".repeat(256) }), "subject"),
        (json!({ "textBody": "b".repeat(16 * 1024 + 1) }), "textBody"),
        (json!({ "htmlBody": "<p>hi</p>" }), "htmlBody"),
        (json!({ "replyIntervalDays": 0 }), "replyIntervalDays"),
        (json!({ "replyIntervalDays": 31 }), "replyIntervalDays"),
        (
            json!({ "fromDate": "2026-12-20T00:00:00+01:00" }),
            "fromDate",
        ),
        (json!({ "isEnabled": "yes" }), "isEnabled"),
    ] {
        let r = env
            .call(
                "VacationResponse/set",
                json!({ "update": { "singleton": patch } }),
            )
            .await;
        let error = &r[1]["notUpdated"]["singleton"];
        assert_eq!(error["type"], "invalidProperties", "{patch}: {r}");
        assert_eq!(error["properties"], json!([property]), "{patch}");
    }
    let r = env
        .call_using(
            STANDARD,
            "VacationResponse/set",
            json!({ "update": { "singleton": { "replyIntervalDays": 5 } } }),
        )
        .await;
    assert_eq!(
        r[1]["notUpdated"]["singleton"]["type"], "invalidProperties",
        "replyIntervalDays needs our capability"
    );

    let r = env
        .call(
            "VacationResponse/set",
            json!({ "create": { "x": {} }, "destroy": ["singleton"],
                    "update": { "other": { "isEnabled": false } } }),
        )
        .await;
    assert_eq!(r[1]["notCreated"]["x"]["type"], "forbidden");
    assert_eq!(r[1]["notDestroyed"]["singleton"]["type"], "forbidden");
    assert_eq!(r[1]["notUpdated"]["other"]["type"], "notFound");

    // null clears.
    let r = env
        .call(
            "VacationResponse/set",
            json!({ "update": { "singleton": { "subject": null, "fromDate": null } } }),
        )
        .await;
    assert_eq!(r[1]["updated"], json!({ "singleton": null }), "{r}");
    let r = env.call("VacationResponse/get", json!({})).await;
    assert_eq!(r[1]["list"][0]["subject"], Value::Null);
    assert_eq!(r[1]["list"][0]["fromDate"], Value::Null);
    assert_eq!(r[1]["list"][0]["toDate"], "2027-01-04T00:00:00Z");
}

#[tokio::test(flavor = "multi_thread")]
async fn suspension_makes_every_write_forbidden() {
    let env = Env::new().await;
    let id = env.create("a", KEEP).await;
    env.mail
        .suspend_filters(&env.ana, env.ana.id, Some("forwarding loop".into()))
        .await
        .unwrap();
    let s = session(&env.mail, &env.ana).await;
    let own = &s["accounts"][env.id()]["accountCapabilities"][RUSTPOST_SIEVE];
    assert_eq!(own["suspended"], true);
    assert_eq!(own["suspendReason"], "forwarding loop");

    let blob = env.upload(KEEP).await;
    let r = env
        .call(
            "SieveScript/set",
            json!({ "create": { "c": { "blobId": blob } },
                    "update": { &id: { "name": "b" } },
                    "destroy": [id] }),
        )
        .await;
    for (key, item) in [
        ("notCreated", "c"),
        ("notUpdated", id.as_str()),
        ("notDestroyed", id.as_str()),
    ] {
        assert_eq!(r[1][key][item]["type"], "forbidden", "{key}: {r}");
        assert_eq!(r[1][key][item]["description"], "forwarding loop");
    }
    let r = env
        .call("SieveScript/set", json!({ "onSuccessActivateScript": id }))
        .await;
    assert_eq!(r[1]["type"], "forbidden", "{r}");
    let r = env
        .call(
            "VacationResponse/set",
            json!({ "update": { "singleton": { "isEnabled": true } } }),
        )
        .await;
    assert_eq!(r[1]["notUpdated"]["singleton"]["type"], "forbidden");
    let r = env.call("SieveScript/get", json!({})).await;
    assert_eq!(
        r[1]["list"].as_array().unwrap().len(),
        1,
        "reads still work"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn policy_gates_the_account_capabilities() {
    let env = Env::new().await;
    env.mail
        .update_sieve_settings(rp_mail::sieve::SieveSettingsChange {
            vacation: Some(false),
            ..Default::default()
        })
        .await
        .unwrap();
    let s = session(&env.mail, &env.ana).await;
    let own = &s["accounts"][env.id()]["accountCapabilities"];
    assert!(own.get(VACATION_RESPONSE).is_none(), "{own}");
    let extensions = own[SIEVE]["sieveExtensions"].as_array().unwrap();
    assert!(!extensions.contains(&json!("vacation")), "{own}");
    let r = env.call("VacationResponse/get", json!({})).await;
    assert_eq!(r[1]["type"], "accountNotSupportedByMethod");

    env.mail
        .update_sieve_settings(rp_mail::sieve::SieveSettingsChange {
            enabled: Some(false),
            redirect: Some("off".into()),
            ..Default::default()
        })
        .await
        .unwrap();
    let s = session(&env.mail, &env.ana).await;
    let own = &s["accounts"][env.id()]["accountCapabilities"];
    assert!(own.get(SIEVE).is_none(), "{own}");
    assert!(own.get(RUSTPOST_SIEVE).is_none(), "{own}");
    assert!(s["primaryAccounts"].get(SIEVE).is_none());
    assert_eq!(
        s["capabilities"][SIEVE],
        json!({ "implementation": "RustPost" })
    );
    for name in ["SieveScript/get", "SieveRun/get"] {
        let r = env.call(name, json!({})).await;
        assert_eq!(r[1]["type"], "accountNotSupportedByMethod", "{name}");
    }

    env.mail
        .update_sieve_settings(rp_mail::sieve::SieveSettingsChange {
            enabled: Some(true),
            ..Default::default()
        })
        .await
        .unwrap();
    let s = session(&env.mail, &env.ana).await;
    let own = &s["accounts"][env.id()]["accountCapabilities"];
    assert_eq!(own[SIEVE]["maxNumberRedirects"], 0, "redirect off");
    assert_eq!(own[RUSTPOST_SIEVE]["redirect"], "off");
}

#[tokio::test(flavor = "multi_thread")]
async fn sieve_run_create_get_and_cancel() {
    let env = Env::new().await;
    let inbox = env
        .mail
        .mailbox(env.ana.id, "INBOX")
        .await
        .unwrap()
        .unwrap();
    let inbox_id = format!("M{}", inbox.id);
    let script = "require [\"imap4flags\"];\r\nif header :contains \"subject\" \"news\" { addflag \"\\\\Seen\"; }\r\n";
    let r = env
        .call(
            "SieveRun/set",
            json!({ "create": {
                "r1": { "mailboxId": inbox_id, "name": "Newsletters", "script": script },
            } }),
        )
        .await;
    let created = &r[1]["created"]["r1"];
    assert_eq!(created["state"], "queued", "{r}");
    assert_eq!(created["total"], 0);
    let id = created["id"].as_str().unwrap().to_owned();
    assert!(id.starts_with('R'));

    let r = env
        .call(
            "SieveRun/set",
            json!({ "create": {
                "busy": { "mailboxId": inbox_id, "name": "Again", "script": script },
                "redirect": { "mailboxId": inbox_id, "name": "Fwd", "script": "redirect \"a@b.example\";" },
                "bad": { "mailboxId": inbox_id, "name": "Bad", "script": "filein \"x\";" },
                "mailbox": { "mailboxId": "M999", "name": "X", "script": script },
                "noName": { "mailboxId": inbox_id, "script": script },
            } }),
        )
        .await;
    let errors = &r[1]["notCreated"];
    assert_eq!(errors["redirect"]["type"], "invalidSieve", "{r}");
    assert_eq!(
        errors["redirect"]["rustpostDiagnostics"][0]["code"],
        "not_allowed_in_run"
    );
    assert_eq!(errors["bad"]["type"], "invalidSieve");
    assert_eq!(errors["mailbox"]["type"], "invalidProperties");
    assert_eq!(errors["mailbox"]["properties"], json!(["mailboxId"]));
    assert_eq!(errors["noName"]["properties"], json!(["name"]));
    assert_eq!(errors["busy"]["type"], "overQuota", "{r}");

    let r = env.call("SieveRun/get", json!({ "ids": null })).await;
    let run = &r[1]["list"][0];
    assert_eq!(run["id"], json!(id));
    assert_eq!(run["mailboxId"], json!(inbox_id));
    assert_eq!(run["name"], "Newsletters");
    assert_eq!(run["processed"], 0);
    assert_eq!(run["error"], Value::Null);
    assert!(run["createdAt"].as_str().unwrap().ends_with('Z'));
    assert_eq!(run["finishedAt"], Value::Null);

    let r = env
        .call(
            "SieveRun/set",
            json!({ "update": { &id: { "name": "x" } } }),
        )
        .await;
    assert_eq!(r[1]["notUpdated"][&id]["type"], "forbidden");
    let r = env
        .call("SieveRun/set", json!({ "destroy": [id, "R999"] }))
        .await;
    assert_eq!(r[1]["destroyed"], json!([id]), "{r}");
    assert_eq!(r[1]["notDestroyed"]["R999"]["type"], "notFound");
    let r = env.call("SieveRun/get", json!({ "ids": [id] })).await;
    assert_eq!(r[1]["list"][0]["state"], "cancelled", "stays readable: {r}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_run_files_existing_mail() {
    let env = Env::new().await;
    let inbox = env
        .mail
        .mailbox(env.ana.id, "INBOX")
        .await
        .unwrap()
        .unwrap();
    for subject in ["news one", "other", "news two"] {
        let raw = format!("From: a@example.net\r\nSubject: {subject}\r\n\r\nx\r\n");
        env.mail
            .append(&env.ana, inbox.id, Arc::new(raw.into_bytes()), 0, Some(1))
            .await
            .unwrap();
    }
    let script = "require [\"imap4flags\"];\r\nif header :contains \"subject\" \"news\" { addflag \"\\\\Seen\"; }\r\n";
    let r = env
        .call(
            "SieveRun/set",
            json!({ "create": { "r": { "mailboxId": format!("M{}", inbox.id), "name": "N", "script": script } } }),
        )
        .await;
    let id = r[1]["created"]["r"]["id"].as_str().unwrap().to_owned();
    env.mail.run_sieve_jobs("node-test").await.unwrap();
    let r = env.call("SieveRun/get", json!({ "ids": [id] })).await;
    let run = &r[1]["list"][0];
    assert_eq!(run["state"], "done", "{r}");
    assert_eq!(run["total"], 3);
    assert_eq!(run["processed"], 3);
    assert_eq!(run["matched"], 2);
    assert!(run["finishedAt"].is_string());
}
