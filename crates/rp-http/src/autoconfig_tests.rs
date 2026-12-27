//! The autoconfiguration routes through the whole router
//! (docs/autoconfig.md).

use super::*;
use axum::body::Body;
use axum::http::{Request as HttpRequest, StatusCode};
use http_body_util::BodyExt;
use rp_blob::FsBlobStore;

const OUTLOOK: &str = "http://schemas.microsoft.com/exchange/autodiscover/outlook";

struct Env {
    _dir: tempfile::TempDir,
    router: Router,
}

fn announced() -> Autoconfig {
    let mut auto = Autoconfig::new();
    auto.imap = vec![
        Endpoint {
            port: 993,
            security: Security::Tls,
        },
        Endpoint {
            port: 143,
            security: Security::StartTls,
        },
    ];
    auto.smtp = vec![
        Endpoint {
            port: 465,
            security: Security::Tls,
        },
        Endpoint {
            port: 587,
            security: Security::StartTls,
        },
    ];
    auto
}

fn test_password() -> &'static str {
    static PASSWORD: std::sync::LazyLock<String> =
        std::sync::LazyLock::new(|| rp_core::AccountId::generate().to_string());
    PASSWORD.as_str()
}

async fn env_with(autoconfig: Option<Autoconfig>, per_minute: u32) -> Env {
    let names = ["mail.rustpost.org".to_owned(), "*.example.test".to_owned()];
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let certificates = rp_net::CertStore::self_signed(&names, now, 30).unwrap();
    env_serving(autoconfig, per_minute, certificates).await
}

async fn env_serving(
    autoconfig: Option<Autoconfig>,
    per_minute: u32,
    certificates: rp_net::CertStore,
) -> Env {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let mail = Mail::new(store, Arc::new(FsBlobStore::new(dir.path().join("b"))));
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "rustpost.org").await.unwrap();
    mail.add_domain(org, "example.test").await.unwrap();
    mail.create_user(
        org,
        "jorge@rustpost.org",
        "Jorge",
        test_password().to_owned(),
    )
    .await
    .unwrap();
    let mut config = Config::new();
    config.allow_insecure_http = true;
    config.hostname = "mail.rustpost.org".into();
    config.certificates = Some(Arc::new(certificates));
    config.autoconfig = autoconfig;
    config.autoconfig_per_minute = per_minute;
    let router = router(mail, &config).unwrap();
    Env { _dir: dir, router }
}

async fn env() -> Env {
    env_with(Some(announced()), 1000).await
}

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Reply {
    fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
    }

    fn json(&self) -> serde_json::Value {
        serde_json::from_str(&self.body).unwrap()
    }

    fn error_code(&self) -> String {
        let root = rp_dav::xml::parse(&self.body).unwrap();
        let error = &root.children[0].children[0];
        assert_eq!(error.name, "Error", "{}", self.body);
        error.children[0].text().to_owned()
    }
}

impl Env {
    async fn call(&self, method: &str, path: &str, host: &str, ip: &str, body: &str) -> Reply {
        let mut request = HttpRequest::builder()
            .method(method)
            .uri(path)
            .header("host", host)
            .header("content-type", "text/xml")
            .body(Body::from(body.to_owned()))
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
            body: String::from_utf8(body.to_vec()).unwrap(),
        }
    }

    async fn get(&self, path: &str, host: &str) -> Reply {
        self.call("GET", path, host, "198.51.100.7", "").await
    }

    async fn pox(&self, path: &str, email: &str) -> Reply {
        let body = pox_body(email, &format!("{OUTLOOK}/responseschema/2006a"));
        self.call(
            "POST",
            path,
            "autodiscover.rustpost.org",
            "198.51.100.7",
            &body,
        )
        .await
    }
}

fn pox_body(email: &str, schema: &str) -> String {
    format!(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <Autodiscover xmlns=\"{OUTLOOK}/requestschema/2006\">\n  <Request>\n    \
         <EMailAddress>{email}</EMailAddress>\n    \
         <AcceptableResponseSchema>{schema}</AcceptableResponseSchema>\n  \
         </Request>\n</Autodiscover>\n"
    )
}

#[tokio::test(flavor = "multi_thread")]
async fn pox_answers_settings_on_any_case() {
    let env = env().await;
    let reply = env
        .pox("/Autodiscover/Autodiscover.xml", "Jorge@RustPost.org")
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.header("content-type"), "text/xml; charset=utf-8");
    assert_eq!(reply.header("cache-control"), "no-store");
    assert_eq!(reply.header("x-content-type-options"), "nosniff");
    assert!(reply.header("set-cookie").is_empty());
    assert!(reply.header("access-control-allow-origin").is_empty());
    let expected = "<?xml version=\"1.0\" encoding=\"utf-8\"?>
<Autodiscover xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/responseschema/2006\">
  <Response xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a\">
    <User>
      <DisplayName>jorge@rustpost.org</DisplayName>
      <AutoDiscoverSMTPAddress>jorge@rustpost.org</AutoDiscoverSMTPAddress>
    </User>
    <Account>
      <AccountType>email</AccountType>
      <Action>settings</Action>
      <MicrosoftOnline>False</MicrosoftOnline>
      <ConsumerMailbox>False</ConsumerMailbox>
      <Protocol>
        <Type>IMAP</Type>
        <Server>mail.rustpost.org</Server>
        <Port>993</Port>
        <DomainRequired>off</DomainRequired>
        <LoginName>jorge@rustpost.org</LoginName>
        <SPA>off</SPA>
        <SSL>on</SSL>
        <Encryption>SSL</Encryption>
        <AuthRequired>on</AuthRequired>
      </Protocol>
      <Protocol>
        <Type>SMTP</Type>
        <Server>mail.rustpost.org</Server>
        <Port>465</Port>
        <DomainRequired>off</DomainRequired>
        <LoginName>jorge@rustpost.org</LoginName>
        <SPA>off</SPA>
        <SSL>on</SSL>
        <Encryption>SSL</Encryption>
        <AuthRequired>on</AuthRequired>
      </Protocol>
    </Account>
  </Response>
</Autodiscover>
";
    assert_eq!(reply.body, expected);
    for path in [
        "/autodiscover/autodiscover.xml",
        "/AUTODISCOVER/AUTODISCOVER.XML",
    ] {
        let reply = env.pox(path, "jorge@rustpost.org").await;
        assert_eq!(reply.body, expected, "{path}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pox_hides_mailboxes_and_refuses_foreign_domains() {
    let env = env().await;
    // No such mailbox, hosted domain: the same settings, no enumeration.
    let nobody = env
        .pox("/autodiscover/autodiscover.xml", "nobody@rustpost.org")
        .await;
    assert_eq!(nobody.status, StatusCode::OK);
    assert!(
        nobody
            .body
            .contains("<LoginName>nobody@rustpost.org</LoginName>")
    );
    let other = env
        .pox("/autodiscover/autodiscover.xml", "ana@example.test")
        .await;
    assert!(
        other
            .body
            .contains("<LoginName>ana@example.test</LoginName>")
    );

    let foreign = env
        .pox("/autodiscover/autodiscover.xml", "ana@gmail.com")
        .await;
    assert_eq!(foreign.status, StatusCode::OK);
    assert_eq!(foreign.error_code(), "500");
    assert!(foreign.body.contains("The email address cannot be found."));
    assert!(!foreign.body.contains("gmail"));
    assert!(foreign.body.contains(&format!(
        "Id=\"{}\"",
        autoconfig::error_id("mail.rustpost.org")
    )));
}

#[tokio::test(flavor = "multi_thread")]
async fn pox_errors() {
    let env = env().await;
    let path = "/autodiscover/autodiscover.xml";
    let ip = "198.51.100.7";
    let host = "mail.rustpost.org";

    let get = env.get("/Autodiscover/Autodiscover.xml", host).await;
    assert_eq!(
        (get.status, get.error_code()),
        (StatusCode::OK, "600".into())
    );

    for body in [
        "".to_owned(),
        "garbage".to_owned(),
        "<?xml version=\"1.0\"?><!DOCTYPE x [<!ENTITY a \"b\">]><x/>".to_owned(),
        pox_body("not-an-address", &format!("{OUTLOOK}/responseschema/2006a")),
        pox_body(
            "<b>@rustpost.org",
            &format!("{OUTLOOK}/responseschema/2006a"),
        ),
        pox_body("", &format!("{OUTLOOK}/responseschema/2006a")),
    ] {
        let reply = env.call("POST", path, host, ip, &body).await;
        assert_eq!(reply.status, StatusCode::OK, "{body}");
        assert_eq!(reply.error_code(), "600", "{body}");
        assert!(!reply.body.contains("not-an-address"));
    }

    let other_schema = pox_body("jorge@rustpost.org", "http://example.org/schema");
    let reply = env.call("POST", path, host, ip, &other_schema).await;
    assert_eq!(reply.error_code(), "601");

    let mobilesync = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
        <Autodiscover xmlns=\"http://schemas.microsoft.com/exchange/autodiscover/mobilesync/requestschema/2006\">\
        <Request><EMailAddress>jorge@rustpost.org</EMailAddress>\
        <AcceptableResponseSchema>http://schemas.microsoft.com/exchange/autodiscover/mobilesync/responseschema/2006</AcceptableResponseSchema>\
        </Request></Autodiscover>";
    let reply = env.call("POST", path, host, ip, mobilesync).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.error_code(), "601");
    let root = rp_dav::xml::parse(&reply.body).unwrap();
    assert_eq!(
        root.children[0].ns,
        "http://schemas.microsoft.com/exchange/autodiscover/mobilesync/responseschema/2006"
    );

    let legacy = format!(
        "<Autodiscover xmlns=\"{OUTLOOK}/requestschema/2006\"><Request>\
         <LegacyDN>/o=x/cn=y</LegacyDN>\
         <AcceptableResponseSchema>{OUTLOOK}/responseschema/2006a</AcceptableResponseSchema>\
         </Request></Autodiscover>"
    );
    let reply = env.call("POST", path, host, ip, &legacy).await;
    assert_eq!(reply.error_code(), "500");

    let big = format!("<!--{}-->", "x".repeat(autoconfig::MAX_BODY));
    let reply = env.call("POST", path, host, ip, &big).await;
    assert_eq!(reply.status, StatusCode::PAYLOAD_TOO_LARGE);

    let put = env.call("PUT", path, host, ip, "").await;
    assert_eq!(put.status, StatusCode::METHOD_NOT_ALLOWED);
    assert_eq!(put.header("allow"), "POST, GET");
}

#[tokio::test(flavor = "multi_thread")]
async fn json_points_at_pox() {
    let env = env().await;
    let host = "autodiscover.rustpost.org";
    let expected = serde_json::json!({
        "Protocol": "AutodiscoverV1",
        "Url": "https://mail.rustpost.org/autodiscover/autodiscover.xml",
    });
    for path in [
        "/autodiscover/autodiscover.json?Email=jorge%40rustpost.org&Protocol=AutodiscoverV1",
        "/Autodiscover/Autodiscover.json?email=Jorge@RustPost.org&protocol=autodiscoverv1",
        "/autodiscover/autodiscover.json/v1.0/jorge@rustpost.org?Protocol=AutodiscoverV1",
        "/AutoDiscover/AutoDiscover.json/V1.0/jorge%40rustpost.org?Protocol=AutodiscoverV1&RedirectCount=1",
    ] {
        let reply = env.get(path, host).await;
        assert_eq!(reply.status, StatusCode::OK, "{path}");
        assert_eq!(
            reply.header("content-type"),
            "application/json; charset=utf-8"
        );
        assert_eq!(reply.json(), expected, "{path}");
    }
    assert_eq!(
        env.get(
            "/autodiscover/autodiscover.json/v1.0/jorge@rustpost.org?Protocol=AutodiscoverV1",
            host
        )
        .await
        .body,
        "{\"Protocol\":\"AutodiscoverV1\",\"Url\":\"https://mail.rustpost.org/autodiscover/autodiscover.xml\"}"
    );
    // The certificate names *.example.test, so autodiscover.example.test.
    let wildcard = env
        .get(
            "/autodiscover/autodiscover.json/v1.0/ana@example.test?Protocol=AutodiscoverV1",
            host,
        )
        .await;
    assert_eq!(
        wildcard.json()["Url"],
        "https://autodiscover.example.test/autodiscover/autodiscover.xml"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn json_errors() {
    let env = env().await;
    let host = "mail.rustpost.org";
    let base = "/autodiscover/autodiscover.json/v1.0";
    for (path, status, code) in [
        (
            format!("{base}/jorge@rustpost.org?Protocol=ActiveSync"),
            StatusCode::NOT_FOUND,
            "ProtocolNotSupported",
        ),
        (
            format!("{base}/jorge@rustpost.org?Protocol=Ews"),
            StatusCode::NOT_FOUND,
            "ProtocolNotSupported",
        ),
        (
            format!("{base}/jorge@rustpost.org?Protocol=Rest"),
            StatusCode::NOT_FOUND,
            "ProtocolNotSupported",
        ),
        (
            format!("{base}/jorge@rustpost.org"),
            StatusCode::BAD_REQUEST,
            "InvalidProtocol",
        ),
        (
            format!("{base}/%3Cscript%3E?Protocol=AutodiscoverV1"),
            StatusCode::BAD_REQUEST,
            "InvalidUser",
        ),
        (
            "/autodiscover/autodiscover.json?Protocol=AutodiscoverV1".to_owned(),
            StatusCode::BAD_REQUEST,
            "InvalidUser",
        ),
        (
            format!("{base}/ana@gmail.com?Protocol=AutodiscoverV1"),
            StatusCode::NOT_FOUND,
            "UserNotFound",
        ),
    ] {
        let reply = env.get(&path, host).await;
        assert_eq!(reply.status, status, "{path}");
        let body = reply.json();
        assert_eq!(body["ErrorCode"], code, "{path}");
        assert!(body["ErrorMessage"].is_string());
        assert!(!reply.body.contains("script") && !reply.body.contains("gmail"));
    }
    let post = env
        .call(
            "POST",
            &format!("{base}/jorge@rustpost.org?Protocol=AutodiscoverV1"),
            host,
            "198.51.100.7",
            "",
        )
        .await;
    assert_eq!(post.status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test(flavor = "multi_thread")]
async fn mozilla_by_address_and_by_host() {
    let env = env().await;
    let by_address = env
        .get(
            "/mail/config-v1.1.xml?emailaddress=jorge%40rustpost.org",
            "autoconfig.rustpost.org",
        )
        .await;
    assert_eq!(by_address.status, StatusCode::OK);
    assert_eq!(by_address.header("content-type"), "text/xml; charset=utf-8");
    let expected = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>
<clientConfig version=\"1.1\">
  <emailProvider id=\"rustpost.org\">
    <domain>rustpost.org</domain>
    <displayName>rustpost.org</displayName>
    <displayShortName>rustpost.org</displayShortName>
    <incomingServer type=\"imap\">
      <hostname>mail.rustpost.org</hostname>
      <port>993</port>
      <socketType>SSL</socketType>
      <username>%EMAILADDRESS%</username>
      <authentication>password-cleartext</authentication>
    </incomingServer>
    <incomingServer type=\"imap\">
      <hostname>mail.rustpost.org</hostname>
      <port>143</port>
      <socketType>STARTTLS</socketType>
      <username>%EMAILADDRESS%</username>
      <authentication>password-cleartext</authentication>
    </incomingServer>
    <outgoingServer type=\"smtp\">
      <hostname>mail.rustpost.org</hostname>
      <port>465</port>
      <socketType>SSL</socketType>
      <username>%EMAILADDRESS%</username>
      <authentication>password-cleartext</authentication>
    </outgoingServer>
    <outgoingServer type=\"smtp\">
      <hostname>mail.rustpost.org</hostname>
      <port>587</port>
      <socketType>STARTTLS</socketType>
      <username>%EMAILADDRESS%</username>
      <authentication>password-cleartext</authentication>
    </outgoingServer>
  </emailProvider>
</clientConfig>
";
    assert_eq!(by_address.body, expected);
    assert!(!by_address.body.contains("jorge"));

    // The domain from Host: the autoconfig name, the bare domain, and the
    // draft's well-known URL.
    for (path, host) in [
        ("/mail/config-v1.1.xml", "autoconfig.rustpost.org"),
        ("/mail/config-v1.1.xml", "Autoconfig.RustPost.org:443"),
        (
            "/.well-known/autoconfig/mail/config-v1.1.xml",
            "rustpost.org",
        ),
        (
            "/.well-known/client-autoconfig.xml?emailaddress=jorge@rustpost.org",
            "autoconfig.rustpost.org",
        ),
        ("/Mail/Config-v1.1.xml", "autodiscover.rustpost.org"),
    ] {
        let reply = env.get(path, host).await;
        assert_eq!(reply.status, StatusCode::OK, "{path} {host}");
        assert_eq!(reply.body, expected, "{path} {host}");
    }
    let other = env
        .get("/mail/config-v1.1.xml", "autoconfig.example.test")
        .await;
    assert!(other.body.contains("<emailProvider id=\"example.test\">"));

    let head = env
        .call(
            "HEAD",
            "/mail/config-v1.1.xml",
            "autoconfig.rustpost.org",
            "198.51.100.7",
            "",
        )
        .await;
    assert_eq!(head.status, StatusCode::OK);
    assert!(head.body.is_empty());
    assert_eq!(head.header("content-length"), expected.len().to_string());
}

#[tokio::test(flavor = "multi_thread")]
async fn mozilla_errors() {
    let env = env().await;
    // The mail host itself is not a mail domain here.
    let reply = env.get("/mail/config-v1.1.xml", "mail.rustpost.org").await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    let reply = env
        .get(
            "/mail/config-v1.1.xml?emailaddress=ana@gmail.com",
            "autoconfig.rustpost.org",
        )
        .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    let reply = env
        .get(
            "/mail/config-v1.1.xml?emailaddress=%3Cx%3E",
            "autoconfig.rustpost.org",
        )
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    let reply = env.get("/mail/config-v1.1.xml", "127.0.0.1:443").await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
    let post = env
        .call(
            "POST",
            "/mail/config-v1.1.xml",
            "autoconfig.rustpost.org",
            "198.51.100.7",
            "",
        )
        .await;
    assert_eq!(post.status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test(flavor = "multi_thread")]
async fn limited_per_network() {
    let env = env_with(Some(announced()), 2).await;
    let path = "/mail/config-v1.1.xml";
    let host = "autoconfig.rustpost.org";
    for _ in 0..2 {
        let reply = env.call("GET", path, host, "203.0.113.5", "").await;
        assert_eq!(reply.status, StatusCode::OK);
    }
    let limited = env.call("GET", path, host, "203.0.113.5", "").await;
    assert_eq!(limited.status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(limited.header("retry-after"), "60");
    // The same /64, another address: still limited. Another network: not.
    let v6 = |n| format!("[2001:db8::{n}]");
    for n in 1..=2 {
        let reply = env.call("GET", path, host, &v6(n), "").await;
        assert_eq!(reply.status, StatusCode::OK);
    }
    let same_net = env.call("GET", path, host, &v6(9), "").await;
    assert_eq!(same_net.status, StatusCode::TOO_MANY_REQUESTS);
    let other = env.call("GET", path, host, "203.0.113.6", "").await;
    assert_eq!(other.status, StatusCode::OK);
    // Requests elsewhere are not counted.
    let login = env
        .call("GET", "/api/auth/me", host, "203.0.113.5", "")
        .await;
    assert_ne!(login.status, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test(flavor = "multi_thread")]
async fn off_means_ordinary_paths() {
    let env = env_with(None, 1000).await;
    let reply = env
        .pox("/autodiscover/autodiscover.xml", "jorge@rustpost.org")
        .await;
    assert!(!reply.body.contains("Autodiscover"));
    let reply = env
        .get("/mail/config-v1.1.xml", "autoconfig.rustpost.org")
        .await;
    assert_eq!(reply.status, StatusCode::NOT_FOUND);
}

#[tokio::test(flavor = "multi_thread")]
async fn apple_profile_needs_a_session() {
    let env = env().await;
    let host = "mail.rustpost.org";
    let anonymous = env.get("/api/autoconfig/apple.mobileconfig", host).await;
    assert_eq!(anonymous.status, StatusCode::UNAUTHORIZED);

    let mut login = HttpRequest::builder()
        .method("POST")
        .uri("/api/auth/login")
        .header("host", host)
        .header("content-type", "application/json")
        .header("x-rustpost-request", "1")
        .body(Body::from(
            serde_json::json!({"username": "jorge@rustpost.org", "password": test_password()})
                .to_string(),
        ))
        .unwrap();
    login
        .extensions_mut()
        .insert(Peer("198.51.100.7:40000".parse().unwrap()));
    let response = env.router.clone().oneshot(login).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let cookie = response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    let mut request = HttpRequest::builder()
        .uri("/api/autoconfig/apple.mobileconfig")
        .header("host", host)
        .header("cookie", cookie)
        .body(Body::empty())
        .unwrap();
    request
        .extensions_mut()
        .insert(Peer("198.51.100.7:40000".parse().unwrap()));
    let response = env.router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let headers = response.headers().clone();
    assert_eq!(headers["content-type"], "application/x-apple-aspen-config");
    assert_eq!(headers["cache-control"], "no-store");
    assert!(
        headers["content-disposition"]
            .to_str()
            .unwrap()
            .starts_with("attachment; filename=\"rustpost.org.mobileconfig\"")
    );
    let body = response.into_body().collect().await.unwrap().to_bytes();
    let body = String::from_utf8(body.to_vec()).unwrap();
    assert!(body.contains("<string>com.apple.mail.managed</string>"));
    assert!(body.contains("<string>jorge@rustpost.org</string>"));
    assert!(body.contains("<integer>993</integer>"));
    // Calendars and contacts are off in this router: mail only.
    assert!(!body.contains("caldav") && !body.contains("carddav"));
    assert!(!body.contains("Password</key>\n      <string>"));
}

/// The link of the webmail's QR code: `Me` announces it, and it answers a
/// phone that has no session with the signed-in user's profile.
#[tokio::test(flavor = "multi_thread")]
async fn apple_profile_by_link() {
    let env = env().await;
    let host = "mail.rustpost.org";
    let me = sign_in(&env).await;
    let url = me["appleProfileUrl"].as_str().unwrap();
    let path = url.strip_prefix("https://mail.rustpost.org").unwrap();
    assert_eq!(
        path,
        "/mail/apple.mobileconfig?emailaddress=jorge%40rustpost%2Eorg&name=Jorge"
    );
    let reply = env.get(path, host).await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(
        reply.header("content-type"),
        "application/x-apple-aspen-config"
    );
    assert_eq!(reply.header("cache-control"), "no-store");
    for value in ["jorge@rustpost.org", "Jorge", "com.apple.mail.managed"] {
        assert!(reply.body.contains(&format!("<string>{value}</string>")));
    }
    let head = env.call("HEAD", path, host, "198.51.100.7", "").await;
    assert_eq!(head.status, StatusCode::OK);
    assert_eq!(head.body, "");
    // Its size is not known without signing: not 0, which axum would say.
    assert_eq!(head.header("content-length"), "");
    assert_eq!(reply.header("content-length"), reply.body.len().to_string());
    // The test's certificate is self-signed: the profile is not signed.
    assert_eq!(me["appleProfileSigned"], false);
}

#[tokio::test(flavor = "multi_thread")]
async fn apple_profile_by_link_tells_nothing_about_accounts() {
    let env = env().await;
    let host = "mail.rustpost.org";
    let path = "/mail/apple.mobileconfig";
    // No account has this address; without a name the profile has an empty one.
    let nobody = env
        .get(&format!("{path}?emailaddress=nobody@rustpost.org"), host)
        .await;
    assert_eq!(nobody.status, StatusCode::OK);
    // An account's own name is not filled in.
    let jorge = env
        .get(&format!("{path}?emailaddress=jorge@rustpost.org"), host)
        .await;
    assert_eq!(jorge.status, StatusCode::OK);
    assert!(!jorge.body.contains("Jorge"));
    // The name is cleaned and escaped.
    let hostile = env
        .get(
            &format!("{path}?emailaddress=a@rustpost.org&name=%00A%0A%3C/string%3E%26"),
            host,
        )
        .await;
    assert!(
        hostile
            .body
            .contains("<string>A&lt;/string&gt;&amp;</string>")
    );
    for (query, status) in [
        ("", StatusCode::BAD_REQUEST),
        ("?emailaddress=%3Cx%3E", StatusCode::BAD_REQUEST),
        ("?emailaddress=ana@gmail.com", StatusCode::NOT_FOUND),
    ] {
        let reply = env.get(&format!("{path}{query}"), host).await;
        assert_eq!(reply.status, status, "{query}");
    }
    let post = env.call("POST", path, host, "198.51.100.7", "").await;
    assert_eq!(post.status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test(flavor = "multi_thread")]
async fn no_apple_link_when_off() {
    let env = env_with(None, 1000).await;
    let me = sign_in(&env).await;
    assert_eq!(me["username"], "jorge@rustpost.org");
    assert!(me.get("appleProfileUrl").is_none());
    assert!(me.get("appleProfileSigned").is_none());
}

/// With a certificate from an authority, the profile comes inside a CMS
/// signature (whose validity rp-net's tests check with openssl).
#[tokio::test(flavor = "multi_thread")]
async fn apple_profile_is_signed() {
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let mut ca = rcgen::CertificateParams::new(Vec::new()).unwrap();
    ca.distinguished_name
        .push(rcgen::DnType::CommonName, "Test CA");
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let issuer = rcgen::Issuer::new(ca, ca_key);
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec!["mail.rustpost.org".to_owned()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    let certificates = rp_net::CertStore::new(
        0,
        vec![cert.der().clone()],
        rustls_pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
    )
    .unwrap();
    let env = env_serving(Some(announced()), 1000, certificates).await;
    let me = sign_in(&env).await;
    assert_eq!(me["appleProfileSigned"], true);
    let url = me["appleProfileUrl"].as_str().unwrap();
    let request = HttpRequest::builder()
        .uri(url.strip_prefix("https://mail.rustpost.org").unwrap())
        .header("host", "mail.rustpost.org")
        .body(Body::empty())
        .unwrap();
    let response = env.router.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers()["content-type"],
        "application/x-apple-aspen-config"
    );
    let body = response.into_body().collect().await.unwrap().to_bytes();
    // A DER SEQUENCE that holds id-signedData, the profile and the certificate.
    assert_eq!(body[0], 0x30);
    let holds = |part: &[u8]| body.windows(part.len()).any(|window| window == part);
    assert!(holds(b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"));
    assert!(holds(b"<string>jorge@rustpost.org</string>"));
    assert!(holds(cert.der()));
}

/// The `Me` document a sign-in answers.
async fn sign_in(env: &Env) -> serde_json::Value {
    let mut login = HttpRequest::builder()
        .method("POST")
        .uri("/api/auth/login")
        .header("host", "mail.rustpost.org")
        .header("content-type", "application/json")
        .header("x-rustpost-request", "1")
        .body(Body::from(
            serde_json::json!({"username": "jorge@rustpost.org", "password": test_password()})
                .to_string(),
        ))
        .unwrap();
    login
        .extensions_mut()
        .insert(Peer("198.51.100.7:40000".parse().unwrap()));
    let response = env.router.clone().oneshot(login).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&body).unwrap()
}
