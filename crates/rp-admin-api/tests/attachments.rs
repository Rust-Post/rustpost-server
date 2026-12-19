//! The blocked attachments section of the admin API (docs/attachments.md
//! 6) through the real web router and a disposable PostgreSQL store.

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use rp_blob::FsBlobStore;
use rp_mail::Mail;
use rp_mail::admin::{Grant, NewUser};
use serde_json::{Value, json};
use std::sync::Arc;
use tempfile::TempDir;
use tower::ServiceExt;

const HOST: &str = "mail.example.net";
fn test_password() -> &'static str {
    static PASSWORD: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| rp_core::AccountId::generate().to_string());
    PASSWORD.as_str()
}

struct Env {
    _dir: TempDir,
    router: Router,
    mail: Mail,
    store: Arc<rp_store_postgres::PostgresStore>,
}

async fn env() -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(store.clone(), Arc::new(blobs));
    mail.create_domain("example.org").await.unwrap();
    mail.create_domain("other.org").await.unwrap();
    for (address, grants) in [
        ("root@example.org", vec![Grant::server_admin()]),
        ("dana@example.org", vec![Grant::domain_admin("example.org")]),
        ("ana@example.org", vec![]),
        ("otto@other.org", vec![]),
    ] {
        mail.add_user(NewUser {
            address: address.into(),
            display_name: address.split('@').next().unwrap().into(),
            password: test_password().into(),
            quota_bytes: None,
            grants,
            directory: None,
        })
        .await
        .unwrap();
    }
    let mut config = rp_http::Config::new();
    config.allow_insecure_http = true;
    config.hostname = HOST.into();
    let router = rp_http::router(mail.clone(), &config).unwrap();
    Env {
        _dir: dir,
        router,
        mail,
        store,
    }
}

impl Env {
    async fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        cookie: &str,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("host", HOST);
        if method != "GET" {
            request = request.header("x-rustpost-request", "1");
        }
        if body.is_some() {
            request = request.header("content-type", "application/json");
        }
        if !cookie.is_empty() {
            request = request.header("cookie", cookie);
        }
        let body = body.map(|b| Body::from(b.to_string())).unwrap_or_default();
        let mut request = request.body(body).unwrap();
        request
            .extensions_mut()
            .insert(rp_http::Peer("192.0.2.1:50000".parse().unwrap()));
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let cookie = response
            .headers()
            .get("set-cookie")
            .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let mut body = if bytes.is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(&bytes).unwrap()
        };
        if let Some(cookie) = cookie {
            body = json!({ "cookie": cookie });
        }
        (status, body)
    }

    async fn login(&self, address: &str) -> String {
        let body = json!({"username": address, "password": test_password()});
        let (status, reply) = self.send("POST", "/api/auth/login", Some(body), "").await;
        assert_eq!(status, StatusCode::OK, "{reply}");
        reply["cookie"].as_str().unwrap().to_owned()
    }
}

fn put(enabled: bool, use_defaults: bool, extensions: Value, block: bool, revision: i64) -> Value {
    json!({ "enabled": enabled, "useDefaults": use_defaults, "extensions": extensions,
        "blockEncrypted": block, "expectedRevision": revision })
}

const PATH: &str = "/api/admin/domains/example.org/attachments";

#[tokio::test(flavor = "multi_thread")]
async fn a_domain_starts_with_the_defaults_and_follows_them() {
    let env = env().await;
    let root = env.login("root@example.org").await;
    let (status, policy) = env.send("GET", PATH, None, &root).await;
    assert_eq!(status, StatusCode::OK, "{policy}");
    let defaults: Vec<&str> = rp_mail::attachments::DEFAULT_BLOCKED.to_vec();
    assert_eq!(
        policy,
        json!({ "domain": "example.org", "enabled": true, "useDefaults": true,
            "extensions": defaults, "blockEncrypted": false, "defaults": defaults,
            "revision": 0, "updatedAt": null, "saveId": null })
    );
    // useDefaults keeps following the built-in list; the list sent is
    // ignored.
    let (status, saved) = env
        .send(
            "PUT",
            PATH,
            Some(put(true, true, json!(["not valid!"]), true, 0)),
            &root,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["extensions"], json!(defaults));
    assert_eq!(saved["useDefaults"], true);
    assert_eq!(saved["blockEncrypted"], true);
    assert_eq!(saved["revision"], 1);
    let updated = saved["updatedAt"].as_str().unwrap();
    assert!(
        updated.starts_with("20") && updated.ends_with('Z'),
        "{updated}"
    );
    // Unknown domain.
    let (status, problem) = env
        .send(
            "GET",
            "/api/admin/domains/nope.test/attachments",
            None,
            &root,
        )
        .await;
    assert_eq!(
        (status, &problem["code"]),
        (StatusCode::NOT_FOUND, &json!("not_found"))
    );
    let (status, _) = env
        .send(
            "PUT",
            "/api/admin/domains/nope.test/attachments",
            Some(put(true, true, json!([]), false, 0)),
            &root,
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_custom_list_is_normalised_and_saved_by_compare_and_set() {
    let env = env().await;
    let root = env.login("root@example.org").await;
    let dana = env.login("dana@example.org").await;
    let body = put(
        true,
        false,
        json!(["exe", " .JS ", "EXE", "appref-ms"]),
        false,
        0,
    );
    let (status, saved) = env.send("PUT", PATH, Some(body), &dana).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["extensions"], json!(["appref-ms", "exe", "js"]));
    assert_eq!(&saved["useDefaults"], &json!(false));
    let first = saved["revision"].as_i64().unwrap();
    assert!(first > 0);
    let (_, read) = env.send("GET", PATH, None, &root).await;
    assert_eq!(read, saved);

    // A second administrator saving from revision 0 is told.
    let (status, problem) = env
        .send(
            "PUT",
            PATH,
            Some(put(false, true, json!([]), false, 0)),
            &root,
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(problem["code"], "attachments.changed");
    let (_, read) = env.send("GET", PATH, None, &root).await;
    assert_eq!(read, saved);
    // From the revision read, it goes through.
    let (status, saved) = env
        .send(
            "PUT",
            PATH,
            Some(put(true, false, json!([]), true, first)),
            &root,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(
        (&saved["extensions"], &saved["blockEncrypted"]),
        (&json!([]), &json!(true))
    );
    assert!(saved["revision"].as_i64().unwrap() > first);
}

#[tokio::test(flavor = "multi_thread")]
async fn bad_lists_are_unprocessable() {
    let env = env().await;
    let root = env.login("root@example.org").await;
    let body = put(true, false, json!(["exe", "e x", "/"]), false, 0);
    let (status, problem) = env.send("PUT", PATH, Some(body), &root).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(problem["code"], "request.invalid");
    assert_eq!(
        problem["errors"],
        json!([{ "field": "extensions[1]", "code": "extension.invalid" }])
    );
    let long = "a".repeat(33);
    let (_, problem) = env
        .send(
            "PUT",
            PATH,
            Some(put(true, false, json!([long]), false, 0)),
            &root,
        )
        .await;
    assert_eq!(
        problem["errors"],
        json!([{ "field": "extensions[0]", "code": "extension.invalid" }])
    );
    let many: Vec<String> = (0..501).map(|i| format!("x{i}")).collect();
    let (status, problem) = env
        .send(
            "PUT",
            PATH,
            Some(put(true, false, json!(many), false, 0)),
            &root,
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        problem["errors"],
        json!([{ "field": "extensions", "code": "value.range" }])
    );
    // Nothing was saved.
    let (_, read) = env.send("GET", PATH, None, &root).await;
    assert_eq!(read["revision"], 0);
    // A field left out is a bad request body.
    let (status, _) = env
        .send("PUT", PATH, Some(json!({ "enabled": true })), &root)
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test(flavor = "multi_thread")]
async fn only_admins_of_the_domain_may_read_or_change_it() {
    let env = env().await;
    let dana = env.login("dana@example.org").await;
    let ana = env.login("ana@example.org").await;
    let other = "/api/admin/domains/other.org/attachments";
    let (status, problem) = env.send("GET", other, None, &dana).await;
    assert_eq!(
        (status, &problem["code"]),
        (StatusCode::FORBIDDEN, &json!("admin.forbidden"))
    );
    let (status, _) = env
        .send(
            "PUT",
            other,
            Some(put(false, true, json!([]), false, 0)),
            &dana,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    // An unknown domain is not hers either: 403, not 404.
    let (status, _) = env
        .send(
            "GET",
            "/api/admin/domains/nope.test/attachments",
            None,
            &dana,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    for cookie in [&ana, ""] {
        let (status, _) = env.send("GET", PATH, None, cookie).await;
        assert!(
            status == StatusCode::FORBIDDEN || status == StatusCode::UNAUTHORIZED,
            "{status}"
        );
    }
    let (_, read) = env
        .send("GET", other, None, &env.login("root@example.org").await)
        .await;
    assert_eq!(read["revision"], 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn deleting_a_domain_deletes_its_policy() {
    let env = env().await;
    let root = env.login("root@example.org").await;
    env.mail.create_domain("empty.org").await.unwrap();
    let path = "/api/admin/domains/empty.org/attachments";
    let (status, _) = env
        .send(
            "PUT",
            path,
            Some(put(false, true, json!([]), false, 0)),
            &root,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = env
        .send("DELETE", "/api/admin/domains/empty.org", None, &root)
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    env.mail.create_domain("empty.org").await.unwrap();
    let (_, read) = env.send("GET", path, None, &root).await;
    assert_eq!(
        (&read["revision"], &read["enabled"]),
        (&json!(0), &json!(true))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_openapi_document_describes_the_section() {
    let env = env().await;
    let (status, doc) = env.send("GET", "/api/admin/openapi.json", None, "").await;
    assert_eq!(status, StatusCode::OK);
    let operations = &doc["paths"]["/api/admin/domains/{name}/attachments"];
    for method in ["get", "put"] {
        assert!(
            operations[method]["responses"]["200"].is_object(),
            "{method}"
        );
    }
    for code in ["403", "404", "409", "422"] {
        assert!(operations["put"]["responses"][code].is_object(), "{code}");
    }
    let schemas = &doc["components"]["schemas"];
    for field in [
        "useDefaults",
        "extensions",
        "defaults",
        "revision",
        "updatedAt",
        "saveId",
    ] {
        assert!(
            schemas["AttachmentPolicy"]["properties"][field].is_object(),
            "{field}"
        );
    }
    for field in ["expectedRevision", "saveId"] {
        assert!(
            schemas["UpdateAttachmentPolicy"]["properties"][field].is_object(),
            "{field}"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_custom_list_must_be_sent_and_be_ascii() {
    let env = env().await;
    let root = env.login("root@example.org").await;
    // Left out, or null, which is the same.
    for extensions in [None, Some(json!(null))] {
        let mut body = json!({ "enabled": true, "useDefaults": false, "blockEncrypted": false,
            "expectedRevision": 0 });
        if let Some(value) = extensions {
            body["extensions"] = value;
        }
        let (status, problem) = env.send("PUT", PATH, Some(body), &root).await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(
            problem["errors"],
            json!([{ "field": "extensions", "code": "value.required" }])
        );
    }
    // The Kelvin sign would lower-case into `k`.
    let (status, problem) = env
        .send(
            "PUT",
            PATH,
            Some(put(true, false, json!(["exe", "lin\u{212A}"]), false, 0)),
            &root,
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        problem["errors"],
        json!([{ "field": "extensions[1]", "code": "extension.invalid" }])
    );
    // A negative revision is not one.
    let (status, _) = env
        .send(
            "PUT",
            PATH,
            Some(put(true, true, json!([]), false, -1)),
            &root,
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revision_past_any_stored_is_stale() {
    let env = env().await;
    let root = env.login("root@example.org").await;
    let body = json!({ "enabled": true, "useDefaults": true, "blockEncrypted": false,
        "expectedRevision": u64::MAX });
    let (status, problem) = env.send("PUT", PATH, Some(body), &root).await;
    assert_eq!(
        (status, &problem["code"]),
        (StatusCode::CONFLICT, &json!("attachments.changed"))
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_domain_with_a_trailing_dot_is_the_same_domain() {
    let env = env().await;
    let dana = env.login("dana@example.org").await;
    let path = "/api/admin/domains/example.org./attachments";
    let (status, read) = env.send("GET", path, None, &dana).await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["domain"], "example.org");
    let (status, _) = env
        .send(
            "PUT",
            path,
            Some(put(true, true, json!([]), false, 0)),
            &dana,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_save_id_says_which_save_gave_the_revision() {
    let env = env().await;
    let root = env.login("root@example.org").await;
    let with = |revision: i64, id: Value| {
        let mut body = put(true, true, json!([]), false, revision);
        body["saveId"] = id;
        body
    };
    let id = "aZ9-_".repeat(13)[..64].to_owned();
    assert_eq!(id.len(), 64);
    let (status, saved) = env.send("PUT", PATH, Some(with(0, json!(id))), &root).await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert_eq!(saved["saveId"], json!(id));
    // A client that lost that answer reads it back.
    let (_, read) = env.send("GET", PATH, None, &root).await;
    assert_eq!(read, saved);
    let first = saved["revision"].as_i64().unwrap();

    // Not one: nothing is saved.
    for bad in [
        json!(""),
        json!("a".repeat(65)),
        json!("a b"),
        json!("caf\u{e9}"),
        json!("a.b"),
        json!("a/b"),
    ] {
        let (status, problem) = env
            .send("PUT", PATH, Some(with(first, bad.clone())), &root)
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{bad}");
        assert_eq!(
            problem["errors"],
            json!([{ "field": "saveId", "code": "value.invalid" }]),
            "{bad}"
        );
    }
    let (_, read) = env.send("GET", PATH, None, &root).await;
    assert_eq!(read, saved);

    // A save without one (absent or null) clears it.
    for id in [None, Some(json!(null))] {
        let revision = read_revision(&env, &root).await;
        let mut body = put(true, true, json!([]), false, revision);
        if let Some(id) = id {
            body["saveId"] = id;
        }
        let (status, saved) = env.send("PUT", PATH, Some(body), &root).await;
        assert_eq!(status, StatusCode::OK, "{saved}");
        assert_eq!(saved["saveId"], json!(null));
        let (_, read) = env.send("GET", PATH, None, &root).await;
        assert_eq!(read["saveId"], json!(null));
        // Set again for the next round.
        let (status, _) = env
            .send(
                "PUT",
                PATH,
                Some(with(saved["revision"].as_i64().unwrap(), json!("again"))),
                &root,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
    }
}

async fn read_revision(env: &Env, cookie: &str) -> i64 {
    let (_, read) = env.send("GET", PATH, None, cookie).await;
    read["revision"].as_i64().unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_ignored_list_must_still_be_a_list_of_strings() {
    let env = env().await;
    let root = env.login("root@example.org").await;
    for (extensions, field) in [(json!([1]), "extensions[0]"), (json!("exe"), "extensions")] {
        let (status, problem) = env
            .send(
                "PUT",
                PATH,
                Some(put(true, true, extensions, false, 0)),
                &root,
            )
            .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{problem}");
        assert_eq!(
            problem["errors"],
            json!([{ "field": field, "code": "value.invalid" }])
        );
    }
    // Absent or null is no list.
    let mut revision = 0;
    for extensions in [None, Some(json!(null))] {
        let mut body = json!({ "enabled": true, "useDefaults": true, "blockEncrypted": false,
            "expectedRevision": revision });
        if let Some(value) = extensions {
            body["extensions"] = value;
        }
        let (status, saved) = env.send("PUT", PATH, Some(body), &root).await;
        assert_eq!(status, StatusCode::OK, "{saved}");
        revision = saved["revision"].as_i64().unwrap();
    }
    // An expectedRevision past u64 is not an integer from 0 to 2^64 - 1.
    let body = r#"{"enabled":true,"useDefaults":true,"blockEncrypted":false,"expectedRevision":18446744073709551616}"#;
    let (status, problem) = env
        .send(
            "PUT",
            PATH,
            Some(serde_json::from_str(body).unwrap()),
            &root,
        )
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{problem}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_domain_deleted_while_its_policy_is_saved_is_not_found() {
    let env = env().await;
    let root = env.login("root@example.org").await;
    env.mail.create_domain("gone.test").await.unwrap();
    let path = "/api/admin/domains/gone.test/attachments";
    let (status, saved) = env
        .send(
            "PUT",
            path,
            Some(put(true, true, json!([]), false, 0)),
            &root,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    let revision = saved["revision"].as_i64().unwrap();
    // The save looks the domain up, then waits for the policy's row; the
    // domain goes meanwhile.
    let mut held = env.store.hold_attachment_policy("gone.test").await;
    let body = put(true, false, json!(["exe"]), false, revision);
    let ((status, problem), ()) = tokio::join!(env.send("PUT", path, Some(body), &root), async {
        held.wait_for_waiter().await;
        held.delete_domain().await;
    });
    assert_eq!(
        (status, &problem["code"]),
        (StatusCode::NOT_FOUND, &json!("not_found"))
    );
    let (status, _) = env.send("GET", path, None, &root).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_domain_is_not_found_whatever_the_body() {
    let env = env().await;
    let root = env.login("root@example.org").await;
    let path = "/api/admin/domains/nope.test/attachments";
    for body in [
        json!({ "enabled": true }),
        json!({ "enabled": "yes", "useDefaults": true, "blockEncrypted": false,
                "expectedRevision": -1 }),
        put(true, false, json!(["not valid!"]), false, 0),
    ] {
        let (status, problem) = env.send("PUT", path, Some(body.clone()), &root).await;
        assert_eq!(
            (status, &problem["code"]),
            (StatusCode::NOT_FOUND, &json!("not_found")),
            "{body}"
        );
    }
    // A domain that exists answers the same bodies with 422.
    let (status, _) = env
        .send("PUT", PATH, Some(json!({ "enabled": true })), &root)
        .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
}
