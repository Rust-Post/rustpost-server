//! The CalDAV door: Basic authentication, the limiter, Origin, no CSRF.

use super::*;
use axum::body::Body;
use axum::http::{Request as HttpRequest, StatusCode};
use base64::Engine;
use http_body_util::BodyExt;
use rp_blob::FsBlobStore;
use rp_net::access::{Access, AccessPolicy};

const HOST: &str = "mail.example.org";
const USER: &str = "ana@example.org";
fn test_password() -> &'static str {
    static PASSWORD: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| rp_core::AccountId::generate().to_string());
    PASSWORD.as_str()
}

struct Env {
    _dir: tempfile::TempDir,
    store: Arc<rp_store_postgres::PostgresStore>,
    router: Router,
}

async fn env(policy: AccessPolicy) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let mail = Mail::new(
        store.clone() as Arc<dyn rp_store::Store>,
        Arc::new(FsBlobStore::new(dir.path().join("blobs"))),
    );
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();
    mail.create_user(org, USER, "Ana", test_password().into())
        .await
        .unwrap();
    let calendars = rp_calendar::Calendars::new(
        store.clone() as Arc<dyn rp_store::CalendarStore>,
        mail.clone(),
        rp_calendar::Config::default(),
    )
    .unwrap();
    let mut config = Config::new();
    config.allow_insecure_http = true;
    config.calendars = Some(calendars);
    config.access = Access::new(policy);
    let router = router(mail, &config).unwrap();
    Env {
        _dir: dir,
        store,
        router,
    }
}

fn basic(user: &str, password: &str) -> String {
    let encoded = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
    format!("Basic {encoded}")
}

impl Env {
    async fn call(
        &self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
    ) -> (StatusCode, HeaderMap, String) {
        let mut request = HttpRequest::builder()
            .method(method)
            .uri(path)
            .header("host", HOST);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let mut request = request.body(Body::empty()).unwrap();
        request
            .extensions_mut()
            .insert(Peer("192.0.2.7:50000".parse().unwrap()));
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, headers, String::from_utf8_lossy(&body).into_owned())
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn basic_auth_gates_dav_and_nothing_else_does() {
    let env = env(AccessPolicy::default()).await;
    let auth = basic(USER, test_password());

    let (status, headers, _) = env.call("PROPFIND", "/.well-known/caldav", &[]).await;
    assert_eq!(status, StatusCode::MOVED_PERMANENTLY);
    assert_eq!(headers["location"], "/dav/");
    let (status, headers, _) = env.call("PROPFIND", "/.well-known/carddav", &[]).await;
    assert_eq!(status, StatusCode::MOVED_PERMANENTLY);
    assert_eq!(headers["location"], "/dav/");
    let (status, headers, _) = env.call("OPTIONS", "/dav/", &[]).await;
    assert_eq!(status, StatusCode::OK);
    // Only calendars are on in this server.
    assert_eq!(headers["dav"], rp_dav::dav_header(true, false));

    let (status, headers, _) = env.call("PROPFIND", "/dav/", &[("depth", "0")]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        headers["www-authenticate"],
        "Basic realm=\"RustPost\", charset=\"UTF-8\""
    );
    let (status, _, _) = env
        .call(
            "PROPFIND",
            "/dav/",
            &[(
                "authorization",
                &basic(USER, &rp_core::AccountId::generate().to_string()),
            )],
        )
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // No CSRF header needed, and a session cookie does not authenticate.
    let (status, _, _) = env
        .call("PROPFIND", "/dav/", &[("cookie", "rp_session=whatever")])
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    let (status, headers, body) = env
        .call(
            "PROPFIND",
            "/dav/",
            &[("authorization", &auth), ("depth", "0")],
        )
        .await;
    assert_eq!(status, StatusCode::MULTI_STATUS, "{body}");
    assert!(body.contains("<D:multistatus"));
    assert_eq!(headers["x-content-type-options"], "nosniff");
    // The second request is answered from the cache.
    let (status, _, _) = env
        .call(
            "PROPFIND",
            "/dav",
            &[("authorization", &auth), ("depth", "0")],
        )
        .await;
    assert_eq!(status, StatusCode::MULTI_STATUS);
    let (status, _, _) = env
        .call(
            "PUT",
            "/dav/calendars/x/y/z.ics",
            &[("authorization", &auth)],
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, _, _) = env
        .call(
            "PROPFIND",
            "/dav/",
            &[("authorization", &auth), ("origin", "https://evil.example")],
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _, _) = env
        .call(
            "PROPFIND",
            "/dav/",
            &[
                ("authorization", &auth),
                ("origin", &format!("http://{HOST}")),
            ],
        )
        .await;
    assert_eq!(status, StatusCode::MULTI_STATUS);

    // Under /dav it is always DAV, never the webmail's page.
    let (status, _, _) = env.call("GET", "/dav/anything/else", &[]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test(flavor = "multi_thread")]
async fn failed_logins_hit_the_limiter() {
    let env = env(AccessPolicy {
        failed_per_user: 3,
        ..AccessPolicy::default()
    })
    .await;
    for _ in 0..3 {
        let (status, _, _) = env
            .call(
                "PROPFIND",
                "/dav/",
                &[(
                    "authorization",
                    &basic(USER, &rp_core::AccountId::generate().to_string()),
                )],
            )
            .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    let (status, headers, _) = env
        .call(
            "PROPFIND",
            "/dav/",
            &[(
                "authorization",
                &basic(USER, &rp_core::AccountId::generate().to_string()),
            )],
        )
        .await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(headers["retry-after"], "60");
    let (status, _, _) = env
        .call(
            "PROPFIND",
            "/dav/",
            &[("authorization", &basic(USER, test_password()))],
        )
        .await;
    assert_eq!(
        status,
        StatusCode::TOO_MANY_REQUESTS,
        "the right password waits too"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn only_wrong_passwords_are_failures() {
    let env = env(AccessPolicy {
        failed_per_user: 3,
        ..AccessPolicy::default()
    })
    .await;
    let right = basic(USER, test_password());
    let wrong = basic(USER, &rp_core::AccountId::generate().to_string());
    let status = async |auth: &str| {
        env.call("PROPFIND", "/dav/", &[("authorization", auth)])
            .await
            .0
    };
    env.store.break_logins(true).await;
    for _ in 0..4 {
        assert_eq!(status(&right).await, StatusCode::INTERNAL_SERVER_ERROR);
    }
    env.store.break_logins(false).await;
    let hang = env.store.hang_logins().await;
    for _ in 0..3 {
        let limit = Duration::from_millis(200);
        assert!(tokio::time::timeout(limit, status(&right)).await.is_err());
    }
    drop(hang);
    for _ in 0..3 {
        assert_eq!(status(&wrong).await, StatusCode::UNAUTHORIZED);
    }
    assert_eq!(status(&wrong).await, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_right_password_forgives_earlier_failures() {
    let env = env(AccessPolicy {
        failed_per_user: 3,
        ..AccessPolicy::default()
    })
    .await;
    let right = basic(USER, test_password());
    let wrong = basic(USER, &rp_core::AccountId::generate().to_string());
    for (auth, expected) in [
        (&wrong, StatusCode::UNAUTHORIZED),
        (&wrong, StatusCode::UNAUTHORIZED),
        (&right, StatusCode::MULTI_STATUS),
        (&wrong, StatusCode::UNAUTHORIZED),
        (&wrong, StatusCode::UNAUTHORIZED),
    ] {
        let (status, _, _) = env
            .call("PROPFIND", "/dav/", &[("authorization", auth.as_str())])
            .await;
        assert_eq!(status, expected);
    }
}
