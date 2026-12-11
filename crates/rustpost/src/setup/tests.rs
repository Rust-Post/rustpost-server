use super::web::Wizard;
use super::*;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use std::sync::{Mutex, OnceLock};
use tower::ServiceExt;

const TOKEN: &str = "test-token-0123456789abcdef";

/// Everything any test in this binary logs, at every level, from every
/// thread: the secrets test reads it.
fn captured() -> &'static Mutex<Vec<u8>> {
    static LOG: OnceLock<&'static Mutex<Vec<u8>>> = OnceLock::new();
    LOG.get_or_init(|| {
        let log: &'static Mutex<Vec<u8>> = Box::leak(Box::new(Mutex::new(Vec::new())));
        struct Writer(&'static Mutex<Vec<u8>>);
        impl std::io::Write for Writer {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(move || Writer(log))
            .finish();
        let _ = tracing::subscriber::set_global_default(subscriber);
        log
    })
}

/// A value generated for this test run, so no password or key is written
/// in the source.
fn generated() -> String {
    rp_core::AccountId::generate().to_string()
}

/// The administrator's password most tests use: long enough to pass.
fn test_password() -> &'static str {
    static PASSWORD: OnceLock<String> = OnceLock::new();
    PASSWORD.get_or_init(generated)
}

/// The database URL of `answers`, with a generated password in it.
fn db_url() -> &'static str {
    static URL: OnceLock<String> = OnceLock::new();
    URL.get_or_init(|| format!("postgres://rustpost:{}@db.example/rustpost", generated()))
}

fn answers(storage: StorageAnswer, password: &str) -> Answers {
    Answers {
        database: DatabaseAnswer {
            url: db_url().into(),
        },
        server: ServerAnswer {
            hostname: "Mail.Example.org.".into(),
            domain: "example.org".into(),
        },
        storage,
        tls: TlsAnswer::SelfSigned,
        admin: AdminAnswer {
            email: "Admin@Example.org".into(),
            password: Secret::new(password),
            name: None,
        },
    }
}

fn fs_storage(path: &Path) -> StorageAnswer {
    StorageAnswer::Fs {
        path: path.to_string_lossy().into_owned(),
    }
}

#[test]
fn passwords_stay_out_of_debug_output() {
    assert_eq!(
        redact_url("postgres://u:p%40ss@h:5432/db?sslmode=require"),
        "postgres://u:<redacted>@h:5432/db?sslmode=require"
    );
    assert_eq!(redact_url("postgres://u@h/db"), "postgres://u@h/db");
    let s3_secret = generated();
    let admin_password = generated();
    let mut a = answers(
        StorageAnswer::S3 {
            bucket: "b".into(),
            region: None,
            endpoint: None,
            prefix: None,
            force_path_style: None,
            access_key_id: Some("AK".into()),
            secret_access_key: Some(Secret::new(&s3_secret)),
            secret_access_key_file: None,
        },
        &admin_password,
    );
    a.tls = TlsAnswer::SelfSigned;
    let text = format!("{a:?} {:?}", plan(&a).unwrap());
    let db_password = db_url()
        .strip_prefix("postgres://rustpost:")
        .and_then(|rest| rest.split_once('@'))
        .map(|(password, _)| password)
        .unwrap();
    // The failure message names the secret's kind, never the text holding it.
    for (kind, secret) in [
        ("database password", db_password),
        ("S3 secret", s3_secret.as_str()),
        ("administrator password", admin_password.as_str()),
    ] {
        assert!(!text.contains(secret), "the {kind} is in the Debug output");
    }
    assert_eq!(
        redact("failed for p4ssw0rd!", &["p4ssw0rd!", ""]),
        "failed for <redacted>"
    );
}

#[test]
fn answers_are_validated_together() {
    let dir = tempfile::tempdir().unwrap();
    let plan = plan(&answers(fs_storage(dir.path()), test_password())).unwrap();
    assert_eq!(plan.hostname, "mail.example.org");
    assert_eq!(plan.admin_email, "admin@example.org");
    assert_eq!(plan.admin_name, "admin@example.org");

    let mut bad = answers(
        StorageAnswer::Fs {
            path: "relative/blobs".into(),
        },
        &test_password()[..5],
    );
    bad.server.hostname = "not a host".into();
    bad.admin.email = "admin@elsewhere.org".into();
    bad.tls = TlsAnswer::Files {
        cert: "".into(),
        key: "/etc/k.pem".into(),
    };
    let failure = super::plan(&bad).unwrap_err();
    assert_eq!(failure.code, "request.invalid");
    let fields: Vec<(&str, &str)> = failure
        .errors
        .iter()
        .map(|e| (e.field.as_str(), e.code.as_str()))
        .collect();
    for expected in [
        ("server.hostname", "hostname.invalid"),
        ("storage.path", "path.relative"),
        ("tls.cert", "value.required"),
        ("admin.email", "address.domain"),
        ("admin.password", "password.weak"),
    ] {
        assert!(fields.contains(&expected), "{expected:?} in {fields:?}");
    }
    let mut url = answers(fs_storage(dir.path()), test_password());
    url.database.url = "mysql://x".into();
    assert_eq!(super::plan(&url).unwrap_err().errors[0].code, "url.invalid");
    // An S3 mistake is explained, not just flagged.
    let s3 = answers(
        StorageAnswer::S3 {
            bucket: "b".into(),
            region: None,
            endpoint: Some("s3.example".into()),
            prefix: None,
            force_path_style: None,
            access_key_id: None,
            secret_access_key: None,
            secret_access_key_file: None,
        },
        test_password(),
    );
    let failure = super::plan(&s3).unwrap_err();
    assert_eq!(failure.code, "storage.invalid");
    assert!(failure.detail.unwrap().contains("https://"));
}

#[test]
fn the_config_file_parses_back_in_both_layouts() {
    let dir = tempfile::tempdir().unwrap();
    for layout in [Layout::Standard, Layout::Container] {
        for storage in [
            fs_storage(dir.path()),
            StorageAnswer::S3 {
                bucket: "mail".into(),
                region: Some("auto".into()),
                endpoint: Some("https://r2.example".into()),
                prefix: None,
                force_path_style: None,
                access_key_id: Some("AK".into()),
                secret_access_key: None,
                secret_access_key_file: Some("/etc/rustpost/s3-secret".into()),
            },
        ] {
            let plan = plan(&answers(storage, test_password())).unwrap();
            let target = Target::new(dir.path().join("rustpost.toml"), layout, None);
            let text = render_config(
                &plan,
                &target,
                &BlobsConfig::new(plan.storage.clone()),
                &TlsLines::Files {
                    cert: "/etc/rustpost/c.pem".into(),
                    key: "/etc/rustpost/k.pem".into(),
                },
            );
            let config: crate::config::Config = toml::from_str(&text).unwrap();
            assert_eq!(config.hostname, "mail.example.org");
            assert_eq!(config.store.url, db_url());
            assert_eq!(config.smtp.listen, layout.listeners().smtp);
            assert_eq!(config.http.unwrap().listen, layout.listeners().http);
            assert_eq!(config.blobs.selected().unwrap(), plan.storage);
            assert!(config.setup.done);
            assert!(text.contains("database password"), "{text}");
        }
    }
}

#[test]
fn files_are_private_and_written_whole() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rustpost.toml");
    write_private(&path, b"one").unwrap();
    write_private(&path, b"two").unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"two");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    let names: Vec<String> = std::fs::read_dir(dir.path())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["rustpost.toml"]);
}

#[test]
fn config_state_reads_the_setup_flag() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("rustpost.toml");
    assert!(matches!(config_state(&path).unwrap(), ConfigState::Missing));
    std::fs::write(
        &path,
        "hostname = \"mx.example.net\"\n[setup]\ndone = false\n[store]\nurl = \"postgres://x@db/y\"\n",
    )
    .unwrap();
    let ConfigState::NotDone(table) = config_state(&path).unwrap() else {
        panic!("not done");
    };
    let defaults = Defaults::new(Layout::Container, Some(&table));
    assert_eq!(defaults.hostname, "mx.example.net");
    assert_eq!(defaults.domain, "example.net");
    assert_eq!(defaults.store_url, "postgres://x@db/y");
    std::fs::write(&path, "hostname = \"x\"\n").unwrap();
    assert!(matches!(config_state(&path).unwrap(), ConfigState::Done));
    std::fs::write(&path, "[setup]\ndone = true\n").unwrap();
    assert!(matches!(config_state(&path).unwrap(), ConfigState::Done));
}

#[test]
fn self_signed_certificates_load() {
    let dir = tempfile::tempdir().unwrap();
    let (cert, key) = self_signed("mail.example.org", 30).unwrap();
    let (c, k) = (dir.path().join("c.pem"), dir.path().join("k.pem"));
    std::fs::write(&c, cert).unwrap();
    std::fs::write(&k, key).unwrap();
    let report = test_tls(
        &TlsPlan::Files {
            cert: c.clone(),
            key: k.clone(),
        },
        "mail.example.org",
    )
    .unwrap();
    assert!(report.covers_hostname && !report.self_signed);
    assert_eq!(report.names, ["mail.example.org"]);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let expires = report.expires_at.unwrap();
    assert!(expires > now + 29 * 86400 && expires < now + 31 * 86400);
    let other = test_tls(&TlsPlan::Files { cert: c, key: k }, "other.example.org").unwrap();
    assert!(!other.covers_hostname);
    // A key that does not belong to the certificate is refused.
    let (_, wrong) = self_signed("mail.example.org", 30).unwrap();
    let w = dir.path().join("w.pem");
    std::fs::write(&w, wrong).unwrap();
    let failure = test_tls(
        &TlsPlan::Files {
            cert: dir.path().join("c.pem"),
            key: w,
        },
        "mail.example.org",
    )
    .unwrap_err();
    assert_eq!(failure.code, "tls.failed");
}

// The wizard's HTTP API.

fn wizard(config: PathBuf) -> Arc<Wizard> {
    let target = Target::new(config, Layout::Standard, Some("0.0.0.0:443".into()));
    Arc::new(Wizard::new(
        TOKEN,
        target,
        Defaults::new(Layout::Standard, None),
    ))
}

struct Answer {
    status: StatusCode,
    headers: axum::http::HeaderMap,
    body: serde_json::Value,
}

async fn call(
    router: &axum::Router,
    method: &str,
    path: &str,
    token: Option<&str>,
    peer: &str,
    body: Option<serde_json::Value>,
) -> Answer {
    let mut request = Request::builder().method(method).uri(path);
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    let mut request = request
        .header("content-type", "application/json")
        .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
        .unwrap();
    request
        .extensions_mut()
        .insert(rp_http::Peer(format!("{peer}:4000").parse().unwrap()));
    let response = router.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null);
    Answer {
        status,
        headers,
        body,
    }
}

#[tokio::test]
async fn an_oversized_body_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let router = web::router(wizard(dir.path().join("rustpost.toml")), None).unwrap();
    let big = serde_json::json!({"hostname": "x".repeat(web::MAX_BODY), "domain": "example.org"});
    let answer = call(
        &router,
        "POST",
        "/api/setup/server",
        Some(TOKEN),
        "192.0.2.1",
        Some(big),
    )
    .await;
    assert_eq!(answer.status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[test]
fn a_body_is_one_json_value_and_errors_do_not_repeat_it() {
    assert_eq!(web::parse::<Vec<u32>>(b" [1, 2]\n").unwrap(), [1, 2]);
    for body in [&b"[1, 2] [3]"[..], b"[1, 2] x", b"[1, 2"] {
        let failure = web::parse::<Vec<u32>>(body).unwrap_err();
        assert_eq!((failure.status, failure.code), (422, "request.invalid"));
    }
    let failure = web::parse::<Vec<u32>>(br#"[1, "hunter2"]"#).unwrap_err();
    let detail = failure.detail.unwrap();
    assert!(detail.contains("(line 1, column"), "{detail}");
    assert!(!detail.contains("hunter2"), "the detail repeats the body");
}

#[tokio::test]
async fn the_api_needs_the_token_and_limits_guessing() {
    let dir = tempfile::tempdir().unwrap();
    let wizard = wizard(dir.path().join("rustpost.toml"));
    let router = web::router(wizard, None).unwrap();

    let home = call(&router, "GET", "/", None, "192.0.2.1", None).await;
    assert_eq!(home.status, StatusCode::SEE_OTHER);
    assert_eq!(home.headers["location"], "/admin/setup");

    let none = call(&router, "GET", "/api/setup/state", None, "192.0.2.1", None).await;
    assert_eq!(none.status, StatusCode::UNAUTHORIZED);
    assert_eq!(none.body["code"], "setup.token");
    let ok = call(
        &router,
        "GET",
        "/api/setup/state",
        Some(TOKEN),
        "192.0.2.1",
        None,
    )
    .await;
    assert_eq!(ok.status, StatusCode::OK);
    assert_eq!(ok.headers["cache-control"], "no-store");
    assert_eq!(ok.body["acme"], true);
    assert_eq!(ok.body["configWritable"], true);
    assert_eq!(ok.body["minPasswordLength"], 10);

    // A step answers with what it normalized, or with field errors.
    let server = serde_json::json!({"hostname": "MAIL.example.org", "domain": "example.org"});
    let step = call(
        &router,
        "POST",
        "/api/setup/server",
        Some(TOKEN),
        "192.0.2.1",
        Some(server),
    )
    .await;
    assert_eq!(step.body["hostname"], "mail.example.org");
    let bad = serde_json::json!({"hostname": "x", "domain": ""});
    let step = call(
        &router,
        "POST",
        "/api/setup/server",
        Some(TOKEN),
        "192.0.2.1",
        Some(bad),
    )
    .await;
    assert_eq!(step.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(step.body["errors"][0]["field"], "server.hostname");
    let storage = serde_json::json!({"backend": "fs", "path": dir.path().join("b")});
    let step = call(
        &router,
        "POST",
        "/api/setup/storage",
        Some(TOKEN),
        "192.0.2.1",
        Some(storage),
    )
    .await;
    assert_eq!(step.status, StatusCode::OK, "{}", step.body);
    assert_eq!(step.body["backend"], "fs");
    let garbage = call(
        &router,
        "POST",
        "/api/setup/admin",
        Some(TOKEN),
        "192.0.2.1",
        Some(serde_json::json!({"password": "do-not-echo-me"})),
    )
    .await;
    assert_eq!(garbage.status, StatusCode::UNPROCESSABLE_ENTITY);
    assert!(!garbage.body.to_string().contains("do-not-echo-me"));

    // Ten wrong tokens from one address, and that address is refused even
    // with the right one; another address is not.
    for n in 0..10 {
        let wrong = format!("wrong-{n}");
        let answer = call(
            &router,
            "GET",
            "/api/setup/state",
            Some(&wrong),
            "198.51.100.9",
            None,
        )
        .await;
        assert_eq!(answer.status, StatusCode::UNAUTHORIZED);
    }
    let locked = call(
        &router,
        "GET",
        "/api/setup/state",
        Some(TOKEN),
        "198.51.100.9",
        None,
    )
    .await;
    assert_eq!(locked.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(locked.headers.contains_key("retry-after"));
    let other = call(
        &router,
        "GET",
        "/api/setup/state",
        Some(TOKEN),
        "192.0.2.1",
        None,
    )
    .await;
    assert_eq!(other.status, StatusCode::OK);
}

#[tokio::test(flavor = "multi_thread")]
async fn finishing_writes_everything_and_logs_no_secret() {
    let log = captured();
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("etc").join("rustpost.toml");
    let (_store, url) = rp_store_postgres::testing::store_and_url().await;
    let password = format!("Admin-pw-{}", uuid::Uuid::now_v7().simple());
    let wizard = wizard(config.clone());
    let mut finished = wizard.subscribe();
    let router = web::router(wizard, None).unwrap();

    let database = serde_json::json!({ "url": url });
    let step = call(
        &router,
        "POST",
        "/api/setup/database",
        Some(TOKEN),
        "192.0.2.1",
        Some(database),
    )
    .await;
    assert_eq!(step.status, StatusCode::OK, "{}", step.body);
    assert_eq!(step.body["domains"], 0);
    let admin = serde_json::json!({
        "domain": "example.org",
        "admin": { "email": "admin@example.org", "password": password }
    });
    let step = call(
        &router,
        "POST",
        "/api/setup/admin",
        Some(TOKEN),
        "192.0.2.1",
        Some(admin),
    )
    .await;
    assert_eq!(step.status, StatusCode::OK, "{}", step.body);
    let tls =
        serde_json::json!({ "hostname": "mail.example.org", "tls": { "mode": "selfSigned" } });
    let step = call(
        &router,
        "POST",
        "/api/setup/tls",
        Some(TOKEN),
        "192.0.2.1",
        Some(tls),
    )
    .await;
    assert_eq!(step.body["selfSigned"], true);

    let all = serde_json::json!({
        "database": { "url": url },
        "server": { "hostname": "mail.example.org", "domain": "example.org" },
        "storage": { "backend": "fs", "path": dir.path().join("blobs") },
        "tls": { "mode": "selfSigned" },
        "admin": { "email": "admin@example.org", "password": password, "name": "Admin" }
    });
    let done = call(
        &router,
        "POST",
        "/api/setup/finish",
        Some(TOKEN),
        "192.0.2.1",
        Some(all.clone()),
    )
    .await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert_eq!(done.body["adminUrl"], "https://mail.example.org/admin/");
    assert_eq!(done.body["adminCreated"], true);
    let kinds: Vec<&str> = done.body["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["purpose"].as_str().unwrap())
        .collect();
    assert!(
        kinds.contains(&"mx") && kinds.contains(&"dkim"),
        "{kinds:?}"
    );
    assert!(!done.body["serverRecords"].as_array().unwrap().is_empty());
    assert!(*finished.borrow_and_update());

    // The file loads as the server will load it, and is private.
    let loaded = crate::config::Config::load(&config).unwrap();
    assert_eq!(loaded.hostname, "mail.example.org");
    let tls = loaded.tls.unwrap();
    assert!(rp_net::load_tls(&tls.cert, &tls.key).is_ok());
    #[cfg(unix)]
    for file in [&config, &tls.key] {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(file).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "{}", file.display());
    }
    // The administrator can log in, and is a server admin.
    let store = PostgresStore::open(&url).await.unwrap();
    let mail = Mail::new(
        Arc::new(store),
        Arc::new(rp_blob::FsBlobStore::new(dir.path().join("blobs"))),
    );
    let account = mail
        .authenticate("admin@example.org", password.clone())
        .await
        .unwrap()
        .expect("the administrator logs in");
    let grants = mail.grants(account.id).await.unwrap();
    assert!(grants.contains(&rp_mail::admin::Grant::server_admin()));

    // Done is done: the same wizard, and a new one on the same file.
    let again = call(
        &router,
        "POST",
        "/api/setup/finish",
        Some(TOKEN),
        "192.0.2.1",
        Some(all.clone()),
    )
    .await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    assert_eq!(again.body["code"], "setup.done");
    let fresh = web::router(self::wizard(config.clone()), None).unwrap();
    let again = call(
        &fresh,
        "POST",
        "/api/setup/finish",
        Some(TOKEN),
        "192.0.2.1",
        Some(all),
    )
    .await;
    assert_eq!(again.body["code"], "setup.done");

    let text = String::from_utf8_lossy(&log.lock().unwrap()).into_owned();
    assert!(text.contains("setup finished"), "the capture works");
    assert!(
        !text.contains(&password),
        "the admin password reached the log"
    );
    // The test database's password may be a common word ("rustpost"), so
    // look for it as part of a URL.
    if let Some(db_password) = super::password_of(&url) {
        let in_url = format!(":{db_password}@");
        assert!(
            !text.contains(&in_url),
            "the database password reached the log"
        );
    }
}

/// A finish that failed after the administrator was made (say, writing
/// the file) is retried by the same process: the account it made is
/// reused. Any other existing account is refused rather than taken over.
#[tokio::test(flavor = "multi_thread")]
async fn a_retry_reuses_only_its_own_administrator() {
    let dir = tempfile::tempdir().unwrap();
    let (_store, url) = rp_store_postgres::testing::store_and_url().await;
    let mut a = answers(fs_storage(&dir.path().join("blobs")), test_password());
    a.database.url = url;
    let plan = plan(&a).unwrap();

    let first = Target::new(dir.path().join("a/rustpost.toml"), Layout::Standard, None);
    let mut ours = None;
    let done = apply(&plan, &first, &mut ours).await.unwrap();
    assert!(done.admin_created);
    assert_eq!(ours.as_deref(), Some("admin@example.org"));

    let second = Target::new(dir.path().join("b/rustpost.toml"), Layout::Standard, None);
    let failure = apply(&plan, &second, &mut None).await.unwrap_err();
    assert_eq!(failure.errors[0].code, "address.taken", "{failure}");
    assert!(!second.config.exists(), "nothing written when refused");
    let done = apply(&plan, &second, &mut ours).await.unwrap();
    assert!(!done.admin_created);
    assert!(second.config.is_file());
    // And a file that exists stops it.
    let failure = apply(&plan, &second, &mut ours).await.unwrap_err();
    assert_eq!(failure.code, "setup.done");
}

#[test]
fn the_acme_choice_is_checked_like_the_others() {
    let mut a = answers(
        fs_storage(Path::new("/var/lib/rustpost/blobs")),
        test_password(),
    );
    a.tls = TlsAnswer::Acme {
        contact: Some(" Postmaster@Example.org ".into()),
        agree_terms: true,
        directory: None,
    };
    assert_eq!(
        plan(&a).unwrap().tls,
        TlsPlan::Acme {
            directory: LETS_ENCRYPT.into(),
            contact: Some("mailto:postmaster@example.org".into()),
        }
    );
    a.tls = TlsAnswer::Acme {
        contact: None,
        agree_terms: true,
        directory: Some(LETS_ENCRYPT_STAGING.into()),
    };
    assert_eq!(
        plan(&a).unwrap().tls,
        TlsPlan::Acme {
            directory: LETS_ENCRYPT_STAGING.into(),
            contact: None,
        }
    );
    a.tls = TlsAnswer::Acme {
        contact: Some("nobody".into()),
        agree_terms: false,
        directory: Some("http://acme.example/directory".into()),
    };
    let failure = plan(&a).unwrap_err();
    let fields: Vec<(&str, &str)> = failure
        .errors
        .iter()
        .map(|e| (e.field.as_str(), e.code.as_str()))
        .collect();
    assert_eq!(
        fields,
        [
            ("tls.directory", "url.invalid"),
            ("tls.contact", "address.invalid"),
            ("tls.agreeTerms", "acme.terms"),
        ]
    );
    // As the wizard posts it.
    let posted: TlsAnswer = serde_json::from_value(serde_json::json!(
        {"mode": "acme", "contact": "a@example.org", "agreeTerms": true}
    ))
    .unwrap();
    assert!(matches!(
        posted,
        TlsAnswer::Acme {
            agree_terms: true,
            directory: None,
            ..
        }
    ));
}

/// Finishing with ACME writes `[tls] managed = true` and the settings in
/// the database, and no certificate file.
#[tokio::test(flavor = "multi_thread")]
async fn finishing_with_acme_leaves_the_certificate_to_the_server() {
    use rp_store::Store;
    let dir = tempfile::tempdir().unwrap();
    let (store, url) = rp_store_postgres::testing::store_and_url().await;
    let mut a = answers(fs_storage(&dir.path().join("blobs")), test_password());
    a.database.url = url;
    a.tls = TlsAnswer::Acme {
        contact: Some("postmaster@example.org".into()),
        agree_terms: true,
        directory: None,
    };
    let plan = plan(&a).unwrap();
    let target = Target::new(dir.path().join("etc/rustpost.toml"), Layout::Standard, None);
    let done = apply(&plan, &target, &mut None).await.unwrap();
    assert!(done.server_records.is_empty());
    let loaded = crate::config::Config::load(&target.config).unwrap();
    assert!(loaded.tls_managed);
    assert!(loaded.tls.is_none());
    let names: Vec<_> = std::fs::read_dir(dir.path().join("etc"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, ["rustpost.toml"]);
    let settings = store.tls().tls_settings().await.unwrap().unwrap();
    assert_eq!(settings.source, rp_store::tls::CertSource::Acme);
    assert_eq!(settings.directory_url.as_deref(), Some(LETS_ENCRYPT));
    assert_eq!(
        settings.contact.as_deref(),
        Some("mailto:postmaster@example.org")
    );
    assert!(settings.names.is_empty());
    assert_eq!(settings.epoch, 1);
}
