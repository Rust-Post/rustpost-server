//! The WKD routes through the whole router (docs/crypto.md 4.2).

use super::*;
use axum::body::Body;
use axum::http::{Request as HttpRequest, StatusCode};
use http_body_util::BodyExt;
use rp_blob::FsBlobStore;

const KEY: &[u8] = include_bytes!("../../../interop/fixtures/crypto/gpg-ed25519.asc");

struct Env {
    _dir: tempfile::TempDir,
    router: Router,
    crypto: rp_crypto::Crypto,
}

async fn env(with_crypto: bool) -> Env {
    env_limited(with_crypto, 120).await
}

async fn env_limited(with_crypto: bool, per_minute: u32) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let mail = Mail::new(
        store.clone(),
        Arc::new(FsBlobStore::new(dir.path().join("b"))),
    );
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.test").await.unwrap();
    let ana = mail
        .create_user(
            org,
            "ana@example.test",
            "Ana",
            rp_core::AccountId::generate().to_string(),
        )
        .await
        .unwrap();
    let crypto = rp_crypto::Crypto::with_resolver(
        store,
        mail.clone(),
        rp_crypto::Config::new("mail.example.test"),
        Arc::new(rp_crypto::fetch::StaticResolve::default()),
    )
    .unwrap();
    crypto
        .add_key(
            &ana,
            rp_crypto::NewKey {
                kind: rp_crypto::KeyKind::OpenPgp,
                public: KEY.to_vec(),
                chain: Vec::new(),
                secret: None,
                publish: true,
                is_default: true,
                label: String::new(),
            },
        )
        .await
        .unwrap();
    let mut config = Config::new();
    config.allow_insecure_http = true;
    config.wkd_per_minute = per_minute;
    if with_crypto {
        config.crypto = Some(crypto.clone());
    }
    let router = router(mail, &config).unwrap();
    Env {
        _dir: dir,
        router,
        crypto,
    }
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Env {
    async fn call(&self, method: &str, path: &str, host: &str, ip: &str) -> Reply {
        let mut request = HttpRequest::builder()
            .method(method)
            .uri(path)
            .header("host", host)
            .body(Body::empty())
            .unwrap();
        request
            .extensions_mut()
            .insert(Peer(format!("{ip}:40000").parse().unwrap()));
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        Reply {
            status,
            headers,
            body: body.to_vec(),
        }
    }

    async fn get(&self, path: &str, host: &str) -> Reply {
        self.call("GET", path, host, "198.51.100.7").await
    }
}

fn header<'a>(reply: &'a Reply, name: &str) -> &'a str {
    reply
        .headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

#[tokio::test(flavor = "multi_thread")]
async fn both_methods_policy_head_and_cors() {
    let env = env(true).await;
    let hash = rp_crypto::wkd::hash("ana");
    let expected = rp_crypto::openpgp::for_address(KEY, "ana@example.test").unwrap();

    let advanced = env
        .get(
            &format!("/.well-known/openpgpkey/example.test/hu/{hash}?l=ana"),
            "openpgpkey.example.test",
        )
        .await;
    assert_eq!(advanced.status, StatusCode::OK);
    assert_eq!(advanced.body, expected);
    assert_eq!(
        header(&advanced, "content-type"),
        "application/octet-stream"
    );
    assert_eq!(header(&advanced, "access-control-allow-origin"), "*");
    assert_eq!(header(&advanced, "cache-control"), "public, max-age=3600");
    assert!(header(&advanced, "set-cookie").is_empty());

    // Direct: the domain comes from Host, port and trailing dot removed.
    let direct = env
        .get(
            &format!("/.well-known/openpgpkey/hu/{hash}"),
            "Example.Test.:443",
        )
        .await;
    assert_eq!(direct.body, expected);
    // `l` is informational: the hash wins.
    let other_l = env
        .get(
            &format!("/.well-known/openpgpkey/hu/{hash}?l=eva"),
            "example.test",
        )
        .await;
    assert_eq!(other_l.status, StatusCode::OK);

    let head = env
        .call(
            "HEAD",
            &format!("/.well-known/openpgpkey/hu/{hash}"),
            "example.test",
            "198.51.100.7",
        )
        .await;
    assert_eq!(head.status, StatusCode::OK);
    assert!(head.body.is_empty());
    assert_eq!(header(&head, "content-length"), expected.len().to_string());

    for (path, host) in [
        ("/.well-known/openpgpkey/policy", "example.test"),
        (
            "/.well-known/openpgpkey/example.test/policy",
            "openpgpkey.example.test",
        ),
    ] {
        let policy = env.get(path, host).await;
        assert_eq!(policy.status, StatusCode::OK, "{path}");
        assert!(policy.body.is_empty());
    }

    for (path, host) in [
        // Not a local domain, an unknown hash, a malformed hash.
        ("/.well-known/openpgpkey/policy", "other.test"),
        (
            &*format!("/.well-known/openpgpkey/hu/{}", rp_crypto::wkd::hash("bo")),
            "example.test",
        ),
        ("/.well-known/openpgpkey/hu/short", "example.test"),
        ("/.well-known/openpgpkey/submission-address", "example.test"),
        (
            "/.well-known/openpgpkey/example.test/submission-address",
            "example.test",
        ),
    ] {
        assert_eq!(
            env.get(path, host).await.status,
            StatusCode::NOT_FOUND,
            "{path}"
        );
    }
    let post = env
        .call(
            "POST",
            "/.well-known/openpgpkey/policy",
            "example.test",
            "198.51.100.7",
        )
        .await;
    assert_eq!(post.status, StatusCode::METHOD_NOT_ALLOWED);

    // WKD off for the domain: everything 404, including the policy.
    env.crypto
        .set_domain_wkd("example.test", false)
        .await
        .unwrap();
    assert_eq!(
        env.get("/.well-known/openpgpkey/policy", "example.test")
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        env.get(
            &format!("/.well-known/openpgpkey/hu/{hash}"),
            "example.test"
        )
        .await
        .status,
        StatusCode::NOT_FOUND
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn without_crypto_wkd_is_404() {
    let env = env(false).await;
    let hash = rp_crypto::wkd::hash("ana");
    let reply = env
        .get(
            &format!("/.well-known/openpgpkey/hu/{hash}"),
            "example.test",
        )
        .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_are_limited_per_client_network() {
    let env = env_limited(true, 5).await;
    for _ in 0..5 {
        let reply = env
            .call(
                "GET",
                "/.well-known/openpgpkey/policy",
                "example.test",
                "203.0.113.5",
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK);
    }
    let limited = env
        .call(
            "GET",
            "/.well-known/openpgpkey/policy",
            "example.test",
            "203.0.113.5",
        )
        .await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    let other = env
        .call(
            "GET",
            "/.well-known/openpgpkey/policy",
            "example.test",
            "203.0.113.6",
        )
        .await;
    assert_eq!(other.status, StatusCode::OK);
}
