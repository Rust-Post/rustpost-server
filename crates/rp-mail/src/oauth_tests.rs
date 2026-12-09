//! The pure rules of the authorization server, the client document cache,
//! and the invariants under random operations of docs/mcp.md 9: a seeded
//! sequence of approvals, redemptions, refreshes, replays, revocations and
//! account changes, checked after every step against a model.

use super::*;
use crate::admin::UserUpdate;
use rp_blob::FsBlobStore;
use serde_json::json;
use std::collections::HashMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};

const ISSUER: &str = "https://mail.example.org";
const SCOPES: [&str; 3] = ["mail:read", "mail:write", "mail:send"];

fn server() -> AuthServer {
    AuthServer::new(ISSUER, &SCOPES, "mail:read")
}

#[test]
fn redirect_uris_are_https_loopback_or_private_use() {
    for good in [
        "https://app.example/callback",
        "https://app.example:8443/cb?x=1",
        "https://203.0.113.5/cb",
        "https://[2001:db8::1]:444/cb",
        "https://app.example",
        "http://localhost/cb",
        "http://localhost:8080/cb",
        "http://127.0.0.1:1/",
        "http://[::1]:5000/callback",
        "com.example.app:/callback",
        "com.example.app://callback/x",
    ] {
        assert!(valid_redirect_uri(good), "{good}");
    }
    let long = format!("https://app.example/{}", "a".repeat(MAX_URI));
    for bad in [
        "",
        "/callback",
        "app.example/callback",
        "https://app.example/cb#fragment",
        "https://app.example/cb#",
        "https:///cb",
        "https://user@app.example/cb",
        "https://user:pw@app.example/cb",
        "https://app.example:port/cb",
        "https://app.example:/cb",
        "https://app_example/cb",
        "HTTPS://app.example/cb",
        "https://app.example/a b",
        "https://app.example/\r\nSet-Cookie: x",
        "https://app.example/\"><script>",
        "https://app.exämple/cb",
        "http://app.example/cb",
        "http://localhost.evil.example/cb",
        "http://localhost@evil.example/cb",
        "http://127.0.0.2/cb",
        "http://127.0.0.1.evil.example/cb",
        "http://[::2]/cb",
        "http://0.0.0.0/cb",
        "javascript:alert(1)",
        "data:text/html,x",
        "file:///etc/passwd",
        "myapp:/callback",
        "ftp://files.example/x",
        ".com.example:/cb",
        "com.example.app:/cb#x",
        long.as_str(),
    ] {
        assert!(!valid_redirect_uri(bad), "{bad:?}");
    }
}

#[test]
fn redirect_matching_is_exact_but_for_the_loopback_port() {
    let matches = [
        ("https://app.example/cb", "https://app.example/cb"),
        ("http://127.0.0.1/cb", "http://127.0.0.1:51004/cb"),
        ("http://127.0.0.1:8080/cb", "http://127.0.0.1:9/cb"),
        ("http://localhost:1/cb?a=b", "http://localhost/cb?a=b"),
        ("http://[::1]/cb", "http://[::1]:7777/cb"),
        ("com.example.app:/cb", "com.example.app:/cb"),
    ];
    for (registered, presented) in matches {
        assert!(redirect_matches(registered, presented), "{presented}");
    }
    let differs = [
        ("https://app.example/cb", "https://app.example/cb/"),
        ("https://app.example/cb", "https://app.example/cb?x=1"),
        ("https://app.example/cb", "https://app.example:8443/cb"),
        ("https://app.example/cb", "https://APP.example/cb"),
        ("https://app.example/cb", "https://app.example.evil.test/cb"),
        ("https://app.example/cb", "http://app.example/cb"),
        ("http://127.0.0.1/cb", "http://127.0.0.1:5/other"),
        ("http://127.0.0.1/cb", "http://localhost:5/cb"),
        ("http://127.0.0.1/cb", "http://127.0.0.1:5/cb#frag"),
        ("http://127.0.0.1/cb", "http://127.0.0.1:5@evil.example/cb"),
        ("http://127.0.0.1/cb", "http://127.0.0.1.evil.example/cb"),
        ("http://127.0.0.1/cb", "https://127.0.0.1:5/cb"),
        ("com.example.app:/cb", "com.example.app:/cb2"),
        ("com.example.app:/cb", "com.example.other:/cb"),
    ];
    for (registered, presented) in differs {
        assert!(!redirect_matches(registered, presented), "{presented}");
    }
}

#[test]
fn the_consent_page_is_told_where_the_answer_goes() {
    let host = |uri| redirect_target(uri);
    assert_eq!(
        host("https://claude.ai/api/cb"),
        ("claude.ai".into(), false)
    );
    assert_eq!(
        host("https://app.example:8443/cb"),
        ("app.example:8443".into(), false)
    );
    assert_eq!(
        host("https://app.example:443/cb"),
        ("app.example".into(), false)
    );
    assert_eq!(host("http://localhost:80/cb"), ("localhost".into(), true));
    assert_eq!(host("http://localhost/cb"), ("localhost".into(), true));
    assert_eq!(host("http://127.0.0.1:5/cb"), ("127.0.0.1:5".into(), true));
    assert_eq!(host("http://[::1]/cb"), ("[::1]".into(), true));
    assert_eq!(
        host("com.example.app:/cb"),
        ("com.example.app:".into(), true)
    );
}

#[test]
fn client_id_urls() {
    for good in [
        "https://claude.ai/oauth/client.json",
        "https://app.example/c",
        "https://app.example:443/a/b/c.json",
        "https://app.example/.well-known/client",
    ] {
        assert!(valid_client_id_url(good), "{good}");
    }
    for bad in [
        "https://app.example",
        "https://app.example/",
        "http://app.example/client.json",
        "https://user@app.example/client.json",
        "https://app.example/client.json#x",
        "https://app.example/client.json?v=1",
        "https://app.example/a/../client.json",
        "https://app.example/./client.json",
        "https://app.example/a/..",
        "https://app.example/a/%2e%2E/client.json",
        "https://app.example/a/%2e/client.json",
        "https:///client.json",
        "https://app.example/cli ent.json",
        "app.example/client.json",
        "random-registered-id",
    ] {
        assert!(!valid_client_id_url(bad), "{bad}");
    }
}

#[test]
fn scopes_are_known_names_each_once() {
    let server = server();
    let parse = |scope| parse_scopes(&server, scope);
    assert_eq!(parse(None), Some(vec!["mail:read".to_owned()]));
    assert_eq!(
        parse(Some("mail:send mail:read mail:send")),
        Some(vec!["mail:send".to_owned(), "mail:read".to_owned()])
    );
    for bad in [
        "",
        " ",
        "mail:read  mail:write",
        "mail:read,mail:write",
        "mail:delete",
        "MAIL:READ",
        "mail:read\tmail:write",
        "folders:write",
        "*",
    ] {
        assert_eq!(parse(Some(bad)), None, "{bad:?}");
    }
}

#[test]
fn pkce_is_s256_of_a_well_formed_verifier() {
    // RFC 7636, appendix B.
    let verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    assert_eq!(pkce_challenge(verifier).as_deref(), Some(challenge));
    assert!(valid_pkce_value(challenge));
    assert!(valid_pkce_value(&"a".repeat(128)));
    assert!(valid_pkce_value(
        "abcdefghijklmnopqrstuvwxyz0123456789-._~ABCDEF"
    ));
    for bad in [
        "a".repeat(42),
        "a".repeat(129),
        format!("{}=", "a".repeat(43)),
        format!("{} ", "a".repeat(43)),
        format!("{}+", "a".repeat(43)),
        String::new(),
    ] {
        assert!(!valid_pkce_value(&bad), "{bad:?}");
        assert_eq!(pkce_challenge(&bad), None);
    }
    assert_ne!(pkce_challenge(&"a".repeat(43)).as_deref(), Some(challenge));
}

#[test]
fn secrets_are_compared_whole() {
    assert!(same("abc", "abc"));
    assert!(!same("abc", "abd"));
    assert!(!same("abc", "ab"));
    assert!(!same("", "a"));
    assert!(same("", ""));
}

fn client_with(auth_method: &str, secret: Option<&str>) -> OauthClient {
    OauthClient {
        id: "c".into(),
        kind: OAUTH_CLIENT_REGISTERED.into(),
        name: "App".into(),
        uri: None,
        redirect_uris: vec!["https://app.example/cb".into()],
        auth_method: auth_method.into(),
        secret_hash: secret.map(token_hash),
        created_at: 0,
        fetched_at: None,
        last_used_at: None,
        version: 0,
    }
}

#[test]
fn a_client_authenticates_the_way_it_registered() {
    let public = client_with(AUTH_NONE, None);
    assert!(client_authenticates(&public, ClientAuth::None));
    assert!(!client_authenticates(&public, ClientAuth::Post("anything")));
    assert!(!client_authenticates(
        &public,
        ClientAuth::Basic("anything")
    ));
    assert!(!client_authenticates(&public, ClientAuth::Post("")));

    let post = client_with(AUTH_SECRET_POST, Some("s3cret"));
    assert!(client_authenticates(&post, ClientAuth::Post("s3cret")));
    assert!(!client_authenticates(&post, ClientAuth::Post("s3cres")));
    assert!(!client_authenticates(&post, ClientAuth::Post("")));
    assert!(!client_authenticates(&post, ClientAuth::None));
    assert!(!client_authenticates(&post, ClientAuth::Basic("s3cret")));
    // The stored hash is not the secret.
    assert!(!client_authenticates(
        &post,
        ClientAuth::Post(&token_hash("s3cret"))
    ));

    let basic = client_with(AUTH_SECRET_BASIC, Some("s3cret"));
    assert!(client_authenticates(&basic, ClientAuth::Basic("s3cret")));
    assert!(!client_authenticates(&basic, ClientAuth::Post("s3cret")));
    assert!(!client_authenticates(&basic, ClientAuth::None));

    // Rows that should not exist authenticate nobody.
    let broken = client_with(AUTH_SECRET_POST, None);
    assert!(!client_authenticates(&broken, ClientAuth::Post("")));
    assert!(!client_authenticates(&broken, ClientAuth::None));
    let odd = client_with(AUTH_NONE, Some("s"));
    assert!(!client_authenticates(&odd, ClientAuth::None));
    let unknown = client_with("private_key_jwt", Some("s"));
    assert!(!client_authenticates(&unknown, ClientAuth::Post("s")));
}

#[test]
fn redirects_keep_the_uri_and_encode_what_they_add() {
    let server = server();
    assert_eq!(
        with_query(
            "https://a.example/cb",
            &[("code", "x y"), ("state", "a&b=c#d")]
        ),
        "https://a.example/cb?code=x%20y&state=a%26b%3Dc%23d"
    );
    assert_eq!(
        with_query("https://a.example/cb?k=v", &[("code", "c")]),
        "https://a.example/cb?k=v&code=c"
    );
    assert_eq!(
        with_query("https://a.example/cb?", &[("code", "c")]),
        "https://a.example/cb?code=c"
    );
    // A `&` that ends a query separates; one in a path does not.
    assert_eq!(
        with_query("https://a.example/cb?k=v&", &[("code", "c")]),
        "https://a.example/cb?k=v&code=c"
    );
    assert!(valid_redirect_uri("https://a.example/cb&"));
    assert_eq!(
        with_query("https://a.example/cb&", &[("code", "c"), ("iss", "i")]),
        "https://a.example/cb&?code=c&iss=i"
    );
    assert_eq!(
        error_redirect(&server, "https://a.example/cb&", None, "access_denied", "x"),
        "https://a.example/cb&?error=access_denied&error_description=x&iss=https%3A%2F%2Fmail.example.org"
    );
    assert_eq!(
        with_query("com.example.app:/cb", &[("code", "c")]),
        "com.example.app:/cb?code=c"
    );
    // The query begins at the first `?`: one inside a value ends nothing,
    // so what is added is a parameter of its own, not part of that value.
    assert!(valid_redirect_uri("https://a.example/cb?next=?"));
    assert_eq!(
        with_query(
            "https://a.example/cb?next=?",
            &[("code", "c"), ("iss", "i")]
        ),
        "https://a.example/cb?next=?&code=c&iss=i"
    );
    assert_eq!(
        with_query("https://a.example/cb?a=b&next=/x?", &[("code", "c")]),
        "https://a.example/cb?a=b&next=/x?&code=c"
    );
    assert_eq!(
        with_query("https://a.example/cb??", &[("code", "c")]),
        "https://a.example/cb??&code=c"
    );
    assert_eq!(
        error_redirect(
            &server,
            "https://a.example/cb?next=?",
            None,
            "access_denied",
            "x"
        ),
        "https://a.example/cb?next=?&error=access_denied&error_description=x\
         &iss=https%3A%2F%2Fmail.example.org"
    );
    assert_eq!(
        error_redirect(
            &server,
            "https://a.example/cb",
            Some("st\r\nate"),
            "invalid_scope",
            "no such scope"
        ),
        "https://a.example/cb?error=invalid_scope&error_description=no%20such%20scope\
         &state=st%0D%0Aate&iss=https%3A%2F%2Fmail.example.org"
    );
    assert_eq!(
        error_redirect(&server, "https://a.example/cb", None, "access_denied", "x"),
        "https://a.example/cb?error=access_denied&error_description=x&iss=https%3A%2F%2Fmail.example.org"
    );
}

fn params(pairs: &[(&str, &str)]) -> Params {
    pairs
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
        .collect()
}

const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const REDIRECT: &str = "https://app.example/cb";

fn valid_params() -> Params {
    params(&[
        ("response_type", "code"),
        ("client_id", "c"),
        ("redirect_uri", REDIRECT),
        ("code_challenge", CHALLENGE),
        ("code_challenge_method", "S256"),
        ("scope", "mail:read mail:write"),
        ("state", "xyz"),
        ("resource", "https://mail.example.org/mcp"),
    ])
}

fn error_of(checked: Checked) -> (String, Option<String>) {
    let Checked::Redirect(redirect) = checked else {
        panic!("the request was accepted");
    };
    let (base, query) = redirect.split_once('?').unwrap();
    assert_eq!(
        base, REDIRECT,
        "an error only ever goes to the verified URI"
    );
    let pairs: HashMap<&str, &str> = query
        .split('&')
        .map(|p| p.split_once('=').unwrap())
        .collect();
    assert_eq!(pairs["iss"], "https%3A%2F%2Fmail.example.org");
    assert!(pairs.contains_key("error_description"));
    (
        pairs["error"].to_owned(),
        pairs.get("state").map(|s| (*s).to_owned()),
    )
}

#[test]
fn every_rejection_of_an_authorization_request_is_reported_to_the_client() {
    let server = server();
    let client = client_with(AUTH_NONE, None);
    let check = |params: &Params| validate_request(&server, client.clone(), REDIRECT, params);

    let Checked::Consent(consent) = check(&valid_params()) else {
        panic!("a valid request was refused");
    };
    assert_eq!(consent.scopes, ["mail:read", "mail:write"]);
    assert_eq!(consent.resource, "https://mail.example.org/mcp");
    assert_eq!(consent.redirect_uri, REDIRECT);
    assert_eq!(consent.state.as_deref(), Some("xyz"));

    // Absent scope, resource and state take their defaults.
    let mut minimal = valid_params();
    for name in ["scope", "resource", "state"] {
        minimal.remove(name);
    }
    let Checked::Consent(consent) = check(&minimal) else {
        panic!("a minimal request was refused");
    };
    assert_eq!(consent.scopes, ["mail:read"]);
    assert_eq!(consent.resource, "https://mail.example.org/mcp");
    assert_eq!(consent.state, None);

    type Change = (&'static str, Option<&'static str>, &'static str);
    let cases: [Change; 17] = [
        ("response_type", None, "unsupported_response_type"),
        ("response_type", Some("token"), "unsupported_response_type"),
        (
            "response_type",
            Some("code token"),
            "unsupported_response_type",
        ),
        (
            "response_type",
            Some("id_token"),
            "unsupported_response_type",
        ),
        ("code_challenge", None, "invalid_request"),
        ("code_challenge", Some("short"), "invalid_request"),
        (
            "code_challenge",
            Some("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw+cM"),
            "invalid_request",
        ),
        ("code_challenge_method", None, "invalid_request"),
        ("code_challenge_method", Some("plain"), "invalid_request"),
        ("code_challenge_method", Some("s256"), "invalid_request"),
        (
            "resource",
            Some("https://mail.example.org/"),
            "invalid_target",
        ),
        (
            "resource",
            Some("https://mail.example.org/mcp/"),
            "invalid_target",
        ),
        (
            "resource",
            Some("https://other.example/mcp"),
            "invalid_target",
        ),
        ("resource", Some(""), "invalid_target"),
        ("scope", Some("mail:read mail:admin"), "invalid_scope"),
        ("scope", Some(""), "invalid_scope"),
        ("scope", Some("openid"), "invalid_scope"),
    ];
    for (name, value, error) in cases {
        let mut request = valid_params();
        match value {
            Some(value) => request.insert(name.to_owned(), value.to_owned()),
            None => request.remove(name),
        };
        let (found, state) = error_of(check(&request));
        assert_eq!(found, error, "{name}={value:?}");
        assert_eq!(state.as_deref(), Some("xyz"), "state comes back as given");
    }

    // A state too long is refused and not echoed.
    let mut request = valid_params();
    request.insert("state".into(), "s".repeat(MAX_STATE + 1));
    assert_eq!(
        error_of(check(&request)),
        ("invalid_request".to_owned(), None)
    );
    request.insert("state".into(), "s".repeat(MAX_STATE));
    assert!(matches!(check(&request), Checked::Consent(_)));
}

#[test]
fn client_metadata_is_checked_field_by_field() {
    let server = server();
    let fields = |value: Value| client_fields(&server, &value);
    let full = fields(json!({
        "redirect_uris": ["https://app.example/cb", "http://127.0.0.1/cb"],
        "client_name": "  My App ",
        "client_uri": "https://app.example",
        "token_endpoint_auth_method": "client_secret_basic",
        "grant_types": ["authorization_code", "refresh_token"],
        "response_types": ["code"],
        "scope": "mail:read mail:send",
        "software_id": "ignored",
    }))
    .unwrap();
    assert_eq!(full.name.as_deref(), Some("My App"));
    assert_eq!(full.uri.as_deref(), Some("https://app.example"));
    assert_eq!(full.redirect_uris.len(), 2);
    assert_eq!(full.auth_method, AUTH_SECRET_BASIC);
    let minimal = fields(json!({"redirect_uris": ["com.example.app:/cb"]})).unwrap();
    assert_eq!(
        (minimal.name, minimal.auth_method.as_str()),
        (None, AUTH_NONE)
    );

    let eleven: Vec<String> = (0..11)
        .map(|i| format!("https://app.example/{i}"))
        .collect();
    let redirect_errors = [
        json!({}),
        json!({"redirect_uris": []}),
        json!({"redirect_uris": "https://app.example/cb"}),
        json!({"redirect_uris": ["https://app.example/cb", 7]}),
        json!({"redirect_uris": ["https://app.example/cb", "http://app.example/cb"]}),
        json!({"redirect_uris": ["https://app.example/cb#f"]}),
        json!({"redirect_uris": ["javascript:alert(1)"]}),
        json!({"redirect_uris": eleven}),
        json!({"redirect_uris": [format!("https://app.example/{}", "a".repeat(2000))]}),
    ];
    for bad in redirect_errors {
        let error = fields(bad.clone()).unwrap_err();
        assert!(
            matches!(error, RegisterError::InvalidRedirectUri(_)),
            "{bad}"
        );
    }
    let base = |extra: Value| {
        let mut value = json!({"redirect_uris": ["https://app.example/cb"]});
        for (key, field) in extra.as_object().unwrap() {
            value[key] = field.clone();
        }
        value
    };
    let metadata_errors = [
        json!([]),
        json!("text"),
        base(json!({"client_name": 5})),
        base(json!({"client_name": ""})),
        base(json!({"client_name": "   "})),
        base(json!({"client_name": "a".repeat(201)})),
        base(json!({"client_name": "line\nbreak"})),
        base(json!({"client_name": "Claude\u{202e}evil"})),
        base(json!({"client_name": "Cl\u{200b}aude"})),
        base(json!({"token_endpoint_auth_method": "private_key_jwt"})),
        base(json!({"token_endpoint_auth_method": "client_secret_jwt"})),
        base(json!({"token_endpoint_auth_method": 1})),
        base(json!({"grant_types": ["implicit"]})),
        base(json!({"grant_types": ["refresh_token"]})),
        base(json!({"grant_types": "authorization_code"})),
        base(json!({"response_types": ["token"]})),
        base(json!({"scope": "mail:read admin"})),
        base(json!({"scope": 3})),
    ];
    for bad in metadata_errors {
        let error = fields(bad.clone()).unwrap_err();
        assert!(matches!(error, RegisterError::InvalidMetadata(_)), "{bad}");
    }
    // 200 characters, not bytes.
    assert!(fields(base(json!({"client_name": "ñ".repeat(200)}))).is_ok());
}

#[test]
fn a_client_uri_is_kept_only_on_a_host_the_client_answers_from() {
    let hosts = ["app.example".to_owned(), "[2001:db8::1]".to_owned()];
    let keep = |uri: &str| vouched_uri(Some(uri.to_owned()), &hosts);
    for good in [
        "https://app.example",
        "https://app.example/about?x=1",
        "https://APP.Example:8443/",
        "https://[2001:db8::1]/",
    ] {
        assert_eq!(keep(good).as_deref(), Some(good));
    }
    let long = format!("https://app.example/{}", "a".repeat(2000));
    for bad in [
        "https://claude.ai",
        "https://www.app.example",
        "https://app.example.evil.test",
        "https://evil.test/app.example",
        "https://app.example@evil.test/",
        "https://user@app.example/",
        "http://app.example",
        "javascript:alert(1)",
        "//app.example",
        "app.example",
        "",
        long.as_str(),
    ] {
        assert_eq!(keep(bad), None, "{bad}");
    }
    assert_eq!(vouched_uri(None, &hosts), None);
    assert_eq!(vouched_uri(Some("https://app.example".into()), &[]), None);
}

#[test]
fn a_client_document_must_describe_its_own_url() {
    let server = server();
    let url = "https://app.example/client.json";
    let document = |value: Value| document_client(&server, url, value.to_string().as_bytes(), 500);
    let good = json!({
        "client_id": url,
        "client_name": "App",
        "client_uri": "https://app.example",
        "redirect_uris": ["https://app.example/cb"],
        "grant_types": ["authorization_code"],
        "token_endpoint_auth_method": "none",
    });
    let client = document(good.clone()).unwrap();
    assert_eq!(client.id, url);
    assert_eq!(
        (client.kind.as_str(), client.auth_method.as_str()),
        (OAUTH_CLIENT_METADATA, AUTH_NONE)
    );
    assert_eq!(client.secret_hash, None);
    assert_eq!((client.created_at, client.fetched_at), (500, Some(500)));
    // Its website is believed on its own host only, whatever its
    // redirect URIs are.
    assert_eq!(client.uri.as_deref(), Some("https://app.example"));
    for elsewhere in [
        "https://claude.ai",
        "https://www.app.example",
        "http://app.example",
    ] {
        let mut claims = good.clone();
        claims["client_uri"] = json!(elsewhere);
        claims["redirect_uris"] = json!(["https://claude.ai/cb"]);
        assert_eq!(document(claims).unwrap().uri, None, "{elsewhere}");
    }

    let change = |key: &str, value: Value| {
        let mut changed = good.clone();
        changed[key] = value;
        changed
    };
    let bad = [
        change("client_id", json!("https://app.example/Client.json")),
        change("client_id", json!("https://app.example/client.json/")),
        change("client_id", json!("https://evil.example/client.json")),
        change("client_id", Value::Null),
        change("client_name", Value::Null),
        change("redirect_uris", json!([])),
        change("redirect_uris", Value::Null),
        change("redirect_uris", json!(["http://app.example/cb"])),
        change("token_endpoint_auth_method", json!("client_secret_post")),
        change("token_endpoint_auth_method", json!("private_key_jwt")),
        change("grant_types", json!(["client_credentials"])),
        change("response_types", json!(["token"])),
    ];
    for value in bad {
        assert!(document(value.clone()).is_err(), "{value}");
    }
    assert!(document_client(&server, url, b"<html>", 500).is_err());
    assert!(document_client(&server, url, b"", 500).is_err());
}

#[test]
fn only_our_own_shapes_reach_the_database() {
    let random = "A".repeat(43);
    assert!(well_formed(&format!("rpat_{random}"), ACCESS_TOKEN_PREFIX));
    assert!(well_formed(&random, ""));
    assert!(!well_formed(&format!("rprt_{random}"), ACCESS_TOKEN_PREFIX));
    assert!(!well_formed(
        &format!("rpat_{random}"),
        REFRESH_TOKEN_PREFIX
    ));
    assert!(!well_formed(
        &format!("rpat_{random}x"),
        ACCESS_TOKEN_PREFIX
    ));
    assert!(!well_formed(
        &format!("rpat_{}", "A".repeat(42)),
        ACCESS_TOKEN_PREFIX
    ));
    assert!(!well_formed(
        &format!("rpat_{}", "+".repeat(43)),
        ACCESS_TOKEN_PREFIX
    ));
    assert!(!well_formed("", ACCESS_TOKEN_PREFIX));
}

// ---------------------------------------------------------------------
// Against the database.

#[derive(Default)]
struct Docs {
    pages: Mutex<HashMap<String, std::result::Result<Vec<u8>, DocumentError>>>,
    fetches: AtomicUsize,
}

impl Docs {
    fn serve(&self, url: &str, document: Value) {
        let body = document.to_string().into_bytes();
        self.pages.lock().unwrap().insert(url.to_owned(), Ok(body));
    }

    fn fail(&self, url: &str) {
        let failure = Err(DocumentError::Failed("connection refused".into()));
        self.pages.lock().unwrap().insert(url.to_owned(), failure);
    }

    fn fetches(&self) -> usize {
        self.fetches.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl ClientDocuments for Docs {
    async fn fetch(&self, url: &str) -> std::result::Result<Vec<u8>, DocumentError> {
        self.fetches.fetch_add(1, Ordering::SeqCst);
        let pages = self.pages.lock().unwrap();
        pages
            .get(url)
            .cloned()
            .unwrap_or(Err(DocumentError::Failed("no such host".into())))
    }
}

struct World {
    _dir: tempfile::TempDir,
    mail: Mail,
    /// The store under `mail`, for tests that hold one of its rows.
    store: Arc<rp_store_postgres::PostgresStore>,
    server: AuthServer,
    clock: Arc<AtomicI64>,
    docs: Docs,
    org: rp_core::OrgId,
}

const START: i64 = 1_800_000_000;

async fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(rp_store_postgres::testing::store().await);
    let blobs = FsBlobStore::new(dir.path().join("blobs"));
    let mail = Mail::new(store.clone(), Arc::new(blobs));
    let org = mail.create_org("o").await.unwrap();
    mail.add_domain(org, "example.org").await.unwrap();
    let clock = Arc::new(AtomicI64::new(START));
    let time = clock.clone();
    World {
        _dir: dir,
        mail,
        store,
        server: server().with_clock(Arc::new(move || time.load(Ordering::SeqCst))),
        clock,
        docs: Docs::default(),
        org,
    }
}

impl World {
    fn now(&self) -> i64 {
        self.clock.load(Ordering::SeqCst)
    }

    fn advance(&self, seconds: i64) {
        self.clock.fetch_add(seconds, Ordering::SeqCst);
    }

    async fn user(&self, name: &str) -> Account {
        let password = rp_core::AccountId::generate().to_string();
        let address = format!("{name}@example.org");
        self.mail
            .create_user(self.org, &address, name, password)
            .await
            .unwrap()
    }

    async fn session(&self, account: &Account) -> String {
        let day = std::time::Duration::from_secs(86_400);
        self.mail.open_web_session(account, day).await.unwrap()
    }

    async fn register(&self, auth_method: &str) -> (OauthClient, Option<String>) {
        let metadata = json!({
            "redirect_uris": [REDIRECT],
            "client_name": "App",
            "token_endpoint_auth_method": auth_method,
        });
        let registered = self
            .mail
            .oauth_register(&self.server, &metadata)
            .await
            .unwrap();
        (registered.client, registered.secret)
    }

    async fn check(&self, params: &Params) -> std::result::Result<Checked, AuthorizeError> {
        self.mail
            .oauth_check(&self.server, &self.docs, params)
            .await
    }

    /// Approves and returns the code of the redirect.
    async fn approve(
        &self,
        account: &Account,
        session: &str,
        params: &Params,
        scopes: &[&str],
    ) -> std::result::Result<String, AuthorizeError> {
        let approved = scopes.iter().map(|s| (*s).to_owned()).collect();
        let redirect = self
            .mail
            .oauth_decide(
                &self.server,
                &self.docs,
                account,
                session,
                params,
                Decision::Approve(approved),
            )
            .await?;
        let query = redirect
            .strip_prefix(&format!("{REDIRECT}?"))
            .expect("redirect to the client");
        let code = query.split('&').find_map(|pair| pair.strip_prefix("code="));
        Ok(code.expect("a code in the redirect").to_owned())
    }
}

fn request_for(client: &str, verifier: &str, scope: &str) -> Params {
    let challenge = pkce_challenge(verifier).unwrap();
    params(&[
        ("response_type", "code"),
        ("client_id", client),
        ("redirect_uri", REDIRECT),
        ("code_challenge", &challenge),
        ("code_challenge_method", "S256"),
        ("scope", scope),
    ])
}

fn document(url: &str, name: &str, redirect: &str) -> Value {
    json!({"client_id": url, "client_name": name, "redirect_uris": [redirect]})
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_document_is_fetched_once_an_hour_and_failures_are_not_kept() {
    let w = world().await;
    let url = "https://app.example/client.json";
    let request = request_for(url, &"v".repeat(43), "mail:read");

    // Unreachable, then not a client document: neither is remembered.
    assert!(matches!(
        w.check(&request).await,
        Err(AuthorizeError::ClientUnreachable)
    ));
    w.docs.fail(url);
    assert!(matches!(
        w.check(&request).await,
        Err(AuthorizeError::ClientUnreachable)
    ));
    w.docs.serve(url, json!({"client_id": "https://evil.example/c", "client_name": "X", "redirect_uris": [REDIRECT]}));
    assert!(matches!(
        w.check(&request).await,
        Err(AuthorizeError::InvalidClient)
    ));
    assert_eq!(w.docs.fetches(), 3);
    assert!(w.mail.oauth_client(url).await.unwrap().is_none());

    w.docs.serve(url, document(url, "First", REDIRECT));
    let Ok(Checked::Consent(consent)) = w.check(&request).await else {
        panic!("the client was refused");
    };
    assert_eq!(consent.client.name, "First");
    assert_eq!(consent.client.kind, OAUTH_CLIENT_METADATA);
    assert_eq!(w.docs.fetches(), 4);

    // Reused for an hour, whatever the host says meanwhile.
    w.docs
        .serve(url, document(url, "Second", "https://app.example/other"));
    w.advance(CLIENT_DOCUMENT_TTL - 1);
    let Ok(Checked::Consent(consent)) = w.check(&request).await else {
        panic!("the stored client was refused");
    };
    assert_eq!(consent.client.name, "First");
    assert_eq!(w.docs.fetches(), 4);

    // Then fetched again, and new redirect URIs hold at once.
    w.advance(1);
    assert!(matches!(
        w.check(&request).await,
        Err(AuthorizeError::InvalidRedirectUri)
    ));
    assert_eq!(w.docs.fetches(), 5);
    let stored = w.mail.oauth_client(url).await.unwrap().unwrap();
    assert_eq!(stored.name, "Second");
    assert_eq!(stored.redirect_uris, ["https://app.example/other"]);
    assert_eq!(stored.created_at, START, "the same client row");

    // A stale copy is not used when the host stops answering.
    w.advance(CLIENT_DOCUMENT_TTL);
    w.docs.fail(url);
    assert!(matches!(
        w.check(&request).await,
        Err(AuthorizeError::ClientUnreachable)
    ));

    // A fetch refused for its rate says so, and is not "unreachable".
    let limited = Err(DocumentError::RateLimited);
    w.docs.pages.lock().unwrap().insert(url.to_owned(), limited);
    assert!(matches!(
        w.check(&request).await,
        Err(AuthorizeError::RateLimited)
    ));

    // The fetcher's own allowance for the host, which all accounts share,
    // ran out: the stored copy serves, however old. A client never seen
    // has none, and waits.
    let busy = Err(DocumentError::Busy);
    w.docs
        .pages
        .lock()
        .unwrap()
        .insert(url.to_owned(), busy.clone());
    // (The stored copy no longer has this request's redirect URI, which
    // is how its use shows.)
    assert!(matches!(
        w.check(&request).await,
        Err(AuthorizeError::InvalidRedirectUri)
    ));
    let unseen = "https://app.example/unseen.json";
    w.docs.pages.lock().unwrap().insert(unseen.to_owned(), busy);
    let unseen = request_for(unseen, &"v".repeat(43), "mail:read");
    assert!(matches!(
        w.check(&unseen).await,
        Err(AuthorizeError::RateLimited)
    ));

    // A document on the issuer's own host is nobody's client.
    let before = w.docs.fetches();
    for own in [
        "https://mail.example.org/client.json",
        "https://MAIL.example.org/client.json",
        "https://mail.example.org:8443/client.json",
    ] {
        w.docs.serve(own, document(own, "Own", REDIRECT));
        let request = request_for(own, &"v".repeat(43), "mail:read");
        assert!(
            matches!(w.check(&request).await, Err(AuthorizeError::InvalidClient)),
            "{own}"
        );
    }
    assert_eq!(w.docs.fetches(), before);

    // Ids that are not document URLs are never fetched.
    let before = w.docs.fetches();
    for id in [
        "https://app.example/a/../client.json",
        "https://app.example/",
        "http://app.example/c",
        "unknown",
    ] {
        let request = request_for(id, &"v".repeat(43), "mail:read");
        assert!(
            matches!(w.check(&request).await, Err(AuthorizeError::InvalidClient)),
            "{id}"
        );
    }
    assert_eq!(w.docs.fetches(), before);
}

/// Serves one document, once told to: a fetch that is slow. Any later
/// fetch gets `later` at once, if there is one.
struct SlowDocs {
    body: Vec<u8>,
    later: Option<Vec<u8>>,
    fetches: AtomicUsize,
    started: tokio::sync::Notify,
    finish: tokio::sync::Notify,
}

impl SlowDocs {
    fn new(body: &Value, later: Option<&Value>) -> Arc<Self> {
        Arc::new(Self {
            body: body.to_string().into_bytes(),
            later: later.map(|later| later.to_string().into_bytes()),
            fetches: AtomicUsize::new(0),
            started: tokio::sync::Notify::new(),
            finish: tokio::sync::Notify::new(),
        })
    }
}

#[async_trait]
impl ClientDocuments for SlowDocs {
    async fn fetch(&self, _url: &str) -> std::result::Result<Vec<u8>, DocumentError> {
        if self.fetches.fetch_add(1, Ordering::SeqCst) > 0 {
            let failed = DocumentError::Failed("fetched again".into());
            return self.later.clone().ok_or(failed);
        }
        self.started.notify_one();
        self.finish.notified().await;
        Ok(self.body.clone())
    }
}

/// What `task` returns, failing instead of hanging if it takes more than
/// ten seconds.
async fn finished<T>(task: tokio::task::JoinHandle<T>, what: &str) -> T {
    tokio::time::timeout(std::time::Duration::from_secs(10), task)
        .await
        .unwrap_or_else(|_| panic!("waited ten seconds for {what} to end"))
        .unwrap()
}

/// Returns once `started` is notified. Fails instead of hanging if `task`
/// ends first (it returned without getting that far) or if nothing
/// happens for ten seconds.
async fn wait_for_start<T: std::fmt::Debug>(
    started: &tokio::sync::Notify,
    task: &mut tokio::task::JoinHandle<T>,
    what: &str,
) {
    tokio::select! {
        () = started.notified() => {}
        ended = &mut *task => panic!("ended before {what}: {ended:?}"),
        () = tokio::time::sleep(std::time::Duration::from_secs(10)) => {
            panic!("waited ten seconds for {what}")
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_slow_fetch_does_not_bring_back_a_withdrawn_redirect_uri() {
    let w = world().await;
    let url = "https://app.example/client.json";
    let withdrawn = "https://app.example/withdrawn";
    let both =
        json!({"client_id": url, "client_name": "App", "redirect_uris": [REDIRECT, withdrawn]});
    w.docs.serve(url, both.clone());
    let request = request_for(url, &"v".repeat(43), "mail:read");
    assert!(matches!(w.check(&request).await, Ok(Checked::Consent(_))));

    // When the copy is due, a fetch starts and gets the old document...
    w.advance(CLIENT_DOCUMENT_TTL);
    let slow = SlowDocs::new(&both, None);
    let mut task = {
        let (mail, server, slow) = (w.mail.clone(), w.server.clone(), slow.clone());
        let request = request.clone();
        tokio::spawn(async move { mail.oauth_check(&server, &*slow, &request).await })
    };
    wait_for_start(&slow.started, &mut task, "the slow fetch started").await;
    // ...a later one sees the redirect URI withdrawn and saves first...
    w.docs.serve(url, document(url, "App", REDIRECT));
    w.advance(1);
    assert!(matches!(w.check(&request).await, Ok(Checked::Consent(_))));
    // ...and the slow one, ending last, saves nothing and uses that copy.
    slow.finish.notify_one();
    let Ok(Checked::Consent(consent)) = finished(task, "the slow check").await else {
        panic!("the slow fetch was refused");
    };
    assert_eq!(consent.client.redirect_uris, [REDIRECT]);
    let stored = w.mail.oauth_client(url).await.unwrap().unwrap();
    assert_eq!(stored.redirect_uris, [REDIRECT]);
    assert_eq!(stored.fetched_at, Some(START + CLIENT_DOCUMENT_TTL + 1));
    assert_eq!(stored.created_at, START);

    // The fresh copy refuses the withdrawn URI without fetching again.
    let fetches = w.docs.fetches();
    let mut old = request.clone();
    old.insert("redirect_uri".into(), withdrawn.into());
    assert!(matches!(
        w.check(&old).await,
        Err(AuthorizeError::InvalidRedirectUri)
    ));
    assert_eq!(w.docs.fetches(), fetches);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_slow_fetch_whose_copy_was_cleaned_up_fetches_again() {
    let w = world().await;
    let url = "https://app.example/client.json";
    let withdrawn = "https://app.example/withdrawn";
    let both =
        json!({"client_id": url, "client_name": "App", "redirect_uris": [REDIRECT, withdrawn]});
    let only = document(url, "App", REDIRECT);
    w.docs.serve(url, both.clone());
    let request = request_for(url, &"v".repeat(43), "mail:read");
    assert!(matches!(w.check(&request).await, Ok(Checked::Consent(_))));

    // When the copy is due, a fetch for the old redirect URI starts and
    // gets the old document...
    w.advance(CLIENT_DOCUMENT_TTL);
    let slow = SlowDocs::new(&both, Some(&only));
    let mut old = request.clone();
    old.insert("redirect_uri".into(), withdrawn.into());
    let mut task = {
        let (mail, server, slow) = (w.mail.clone(), w.server.clone(), slow.clone());
        let old = old.clone();
        tokio::spawn(async move { mail.oauth_check(&server, &*slow, &old).await })
    };
    wait_for_start(&slow.started, &mut task, "the slow fetch started").await;
    // ...a later one saves the document without it, and nobody uses the
    // client before the cleanup takes the row...
    w.docs.serve(url, only);
    assert!(matches!(w.check(&request).await, Ok(Checked::Consent(_))));
    w.advance(UNUSED_CLIENT_TTL);
    w.mail.oauth_purge(&w.server).await.unwrap();
    assert!(w.mail.oauth_client(url).await.unwrap().is_none());
    // ...so the slow one, ending last, does not put its old document back
    // as a new row: it fetches again, and the redirect URI stays gone.
    slow.finish.notify_one();
    let ended = finished(task, "the slow check").await;
    assert!(
        matches!(ended, Err(AuthorizeError::InvalidRedirectUri)),
        "{ended:?}"
    );
    assert_eq!(slow.fetches.load(Ordering::SeqCst), 2);
    let stored = w.mail.oauth_client(url).await.unwrap().unwrap();
    assert_eq!(stored.redirect_uris, [REDIRECT]);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_code_goes_only_where_the_client_stored_at_the_grant_allows() {
    let w = world().await;
    let ana = w.user("ana").await;
    let session = w.session(&ana).await;
    let url = "https://app.example/client.json";
    let other = "https://app.example/other";
    w.docs.serve(
        url,
        json!({"client_id": url, "client_name": "App", "redirect_uris": [REDIRECT, other]}),
    );
    let request = request_for(url, &"v".repeat(43), "mail:read");
    assert!(matches!(w.check(&request).await, Ok(Checked::Consent(_))));
    // The decision runs on a task of its own, and is checked against the
    // stored copy, which is fresh: it fetches nothing.
    let decide = || {
        let (mail, server) = (w.mail.clone(), w.server.clone());
        let (ana, session, request) = (ana.clone(), session.clone(), request.clone());
        tokio::spawn(async move {
            let approve = Decision::Approve(vec!["mail:read".into()]);
            let docs = Docs::default();
            mail.oauth_decide(&server, &docs, &ana, &session, &request, approve)
                .await
        })
    };

    // A refresh is saved while the approval is under way, and keeps the
    // redirect URI: the approval checks again against it, and is made.
    let stored = w.mail.oauth_client(url).await.unwrap().unwrap();
    let mut held = w.store.hold_oauth_client(url).await;
    let task = decide();
    held.wait_for_waiter().await;
    let renamed = OauthClient {
        name: "Renamed".into(),
        ..stored
    };
    held.save(renamed).await;
    let redirect = finished(task, "the decision").await;
    assert!(redirect.unwrap().starts_with(&format!("{REDIRECT}?code=")));
    assert_eq!(w.mail.oauth_grants(&ana).await.unwrap().len(), 1);

    // One that withdraws it: the approval checks again, is refused, and
    // records nothing.
    let stored = w.mail.oauth_client(url).await.unwrap().unwrap();
    let mut held = w.store.hold_oauth_client(url).await;
    let task = decide();
    held.wait_for_waiter().await;
    let withdrawn = OauthClient {
        redirect_uris: vec![other.into()],
        ..stored
    };
    held.save(withdrawn).await;
    let refused = finished(task, "the decision").await;
    assert!(
        matches!(refused, Err(AuthorizeError::InvalidRedirectUri)),
        "{refused:?}"
    );
    assert_eq!(w.mail.oauth_grants(&ana).await.unwrap().len(), 1);
}

/// A client the cleanup deletes while a decision is under way (4.2: one
/// no grant refers to, created or fetched over an hour ago, while the
/// user sat on the consent page). Nothing is recorded and the request is
/// validated again against what is stored then, as in 4.4: a registered
/// client is gone for good, and a metadata-document client is fetched
/// again and approved if its document still allows the redirect URI.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_deleted_during_a_decision_is_resolved_again() {
    let w = world().await;
    let ana = w.user("ana").await;
    let session = w.session(&ana).await;
    let decide = |request: Params, docs: Arc<Docs>| {
        let (mail, server) = (w.mail.clone(), w.server.clone());
        let (ana, session) = (ana.clone(), session.clone());
        tokio::spawn(async move {
            let approve = Decision::Approve(vec!["mail:read".into()]);
            mail.oauth_decide(&server, &*docs, &ana, &session, &request, approve)
                .await
        })
    };

    let (client, _) = w.register(AUTH_NONE).await;
    let request = request_for(&client.id, &"v".repeat(43), "mail:read");
    let mut held = w.store.hold_oauth_client(&client.id).await;
    let task = decide(request, Arc::new(Docs::default()));
    held.wait_for_waiter().await;
    held.delete().await;
    let refused = finished(task, "the decision").await;
    assert!(
        matches!(refused, Err(AuthorizeError::InvalidClient)),
        "{refused:?}"
    );
    assert!(w.mail.oauth_grants(&ana).await.unwrap().is_empty());

    let url = "https://app.example/client.json";
    w.docs.serve(url, document(url, "App", REDIRECT));
    let request = request_for(url, &"v".repeat(43), "mail:read");
    assert!(matches!(w.check(&request).await, Ok(Checked::Consent(_))));
    let docs = Arc::new(Docs::default());
    docs.serve(url, document(url, "App", REDIRECT));
    let mut held = w.store.hold_oauth_client(url).await;
    let task = decide(request, docs.clone());
    held.wait_for_waiter().await;
    held.delete().await;
    let redirect = finished(task, "the decision").await;
    assert!(redirect.unwrap().starts_with(&format!("{REDIRECT}?code=")));
    assert_eq!(docs.fetches(), 1, "the deleted copy was fetched again");
    assert_eq!(w.mail.oauth_grants(&ana).await.unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_decision_needs_the_session_that_made_it() {
    let w = world().await;
    let ana = w.user("ana").await;
    let eva = w.user("eva").await;
    let session = w.session(&ana).await;
    let (client, _) = w.register(AUTH_NONE).await;
    let request = request_for(&client.id, &"v".repeat(43), "mail:read mail:write");

    // Scopes: some of the requested ones, never none and never more.
    for scopes in [
        &[][..],
        &["mail:send"],
        &["mail:read", "mail:send"],
        &["nonsense"],
    ] {
        let refused = w.approve(&ana, &session, &request, scopes).await;
        assert!(
            matches!(refused, Err(AuthorizeError::InvalidScopes)),
            "{scopes:?}"
        );
    }
    // Another account's session, and a session that ended.
    let not_hers = w.approve(&eva, &session, &request, &["mail:read"]).await;
    assert!(matches!(not_hers, Err(AuthorizeError::SignedOut)));
    w.mail.close_web_session(&session).await.unwrap();
    let ended = w.approve(&ana, &session, &request, &["mail:read"]).await;
    assert!(matches!(ended, Err(AuthorizeError::SignedOut)));
    assert!(w.mail.oauth_grants(&ana).await.unwrap().is_empty());
    assert!(w.mail.oauth_grants(&eva).await.unwrap().is_empty());

    // A denial creates nothing either.
    let session = w.session(&ana).await;
    let denied = w
        .mail
        .oauth_decide(&w.server, &w.docs, &ana, &session, &request, Decision::Deny)
        .await
        .unwrap();
    assert!(denied.starts_with(&format!("{REDIRECT}?error=access_denied&")));
    assert!(w.mail.oauth_grants(&ana).await.unwrap().is_empty());

    // Granted in the order asked, whatever order the page sent.
    let code = w
        .approve(&ana, &session, &request, &["mail:write", "mail:read"])
        .await
        .unwrap();
    let grants = w.mail.oauth_grants(&ana).await.unwrap();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].scope, "mail:read mail:write");
    assert_eq!(grants[0].resource, "https://mail.example.org/mcp");
    assert_eq!(code.len(), 43);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_session_that_is_no_longer_live_cannot_approve() {
    let w = world().await;
    let ana = w.user("ana").await;
    let (client, _) = w.register(AUTH_NONE).await;
    let request = request_for(&client.id, &"v".repeat(43), "mail:read");

    // Past its absolute expiry (as after a slow client document fetch),
    // though its row is still there.
    let zero = std::time::Duration::ZERO;
    let expired = w.mail.open_web_session(&ana, zero).await.unwrap();
    let refused = w.approve(&ana, &expired, &request, &["mail:read"]).await;
    assert!(matches!(refused, Err(AuthorizeError::SignedOut)));

    // Unused for longer than the idle timeout.
    let session = w.session(&ana).await;
    let strict = w.server.clone().with_session_idle(zero);
    let approve = Decision::Approve(vec!["mail:read".into()]);
    let refused = w
        .mail
        .oauth_decide(&strict, &w.docs, &ana, &session, &request, approve)
        .await;
    assert!(matches!(refused, Err(AuthorizeError::SignedOut)));
    assert!(w.mail.oauth_grants(&ana).await.unwrap().is_empty());

    // Within it, the same session approves.
    assert!(
        w.approve(&ana, &session, &request, &["mail:read"])
            .await
            .is_ok()
    );
    assert_eq!(w.mail.oauth_grants(&ana).await.unwrap().len(), 1);
}

/// Time limits count from, and are checked at, the time after a wait, not
/// one read before it (docs/mcp.md 4.7). An approval that waits for a lock
/// longer than a code lives still hands out a code with its whole minute.
#[tokio::test(flavor = "multi_thread")]
async fn a_code_lives_its_minute_from_the_grant_however_long_the_approval_waited() {
    let w = world().await;
    let ana = w.user("ana").await;
    let session = w.session(&ana).await;
    let (client, _) = w.register(AUTH_NONE).await;
    let verifier = "v".repeat(43);
    let request = request_for(&client.id, &verifier, "mail:read");
    let mut held = w.store.hold_account(ana.id).await;
    let task = {
        let (mail, server) = (w.mail.clone(), w.server.clone());
        let (ana, session, request) = (ana.clone(), session.clone(), request.clone());
        tokio::spawn(async move {
            let approve = Decision::Approve(vec!["mail:read".into()]);
            let docs = Docs::default();
            mail.oauth_decide(&server, &docs, &ana, &session, &request, approve)
                .await
        })
    };
    held.wait_for_waiter().await;
    w.advance(CODE_TTL + 30);
    held.release().await;
    let redirect = finished(task, "the decision").await.unwrap();
    let code = redirect
        .strip_prefix(&format!("{REDIRECT}?code="))
        .and_then(|rest| rest.split('&').next())
        .expect("a code in the redirect")
        .to_owned();
    let made = w.mail.oauth_grants(&ana).await.unwrap();
    assert_eq!(
        made[0].created_at,
        w.now(),
        "the grant is made after the wait"
    );
    // The code is good for the minute after that, to its last second.
    w.advance(CODE_TTL - 1);
    let tokens = w
        .mail
        .oauth_redeem(&w.server, &client, &code, &verifier, REDIRECT, None)
        .await;
    assert!(tokens.is_ok(), "a code was expired when it was handed out");
}

/// An access token that expires while its lookup waits (here for the
/// table; on a busy server, for a database connection) has expired when
/// the lookup answers, and authorizes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn an_access_token_that_expires_while_it_is_looked_up_is_refused() {
    let w = world().await;
    let ana = w.user("ana").await;
    let session = w.session(&ana).await;
    let (client, _) = w.register(AUTH_NONE).await;
    let verifier = "v".repeat(43);
    let request = request_for(&client.id, &verifier, "mail:read");
    let code = w
        .approve(&ana, &session, &request, &["mail:read"])
        .await
        .unwrap();
    let tokens = w
        .mail
        .oauth_redeem(&w.server, &client, &code, &verifier, REDIRECT, None)
        .await
        .unwrap();
    let lookup = || {
        let (mail, server) = (w.mail.clone(), w.server.clone());
        let token = tokens.access_token.clone();
        tokio::spawn(async move { mail.oauth_access(&server, &token).await.unwrap() })
    };

    // Still live when the lookup answers, in its last second: access.
    w.advance(ACCESS_TOKEN_TTL - 2);
    let mut held = w.store.hold_oauth_tokens().await;
    let task = lookup();
    held.wait_for_waiter().await;
    w.advance(1);
    held.release().await;
    assert!(finished(task, "the lookup").await.is_some());

    // Live when the lookup began, expired when it answers: none.
    let mut held = w.store.hold_oauth_tokens().await;
    let task = lookup();
    held.wait_for_waiter().await;
    w.advance(1);
    held.release().await;
    assert!(
        finished(task, "the lookup").await.is_none(),
        "a token that expired during its lookup authorized a request"
    );
}

/// The stored copy of a client document is as old as it is when the
/// lookup answers: one that passed its hour while the lookup waited is
/// fetched again, not used.
#[tokio::test(flavor = "multi_thread")]
async fn a_client_copy_that_goes_stale_while_it_is_looked_up_is_fetched_again() {
    let w = world().await;
    let url = "https://app.example/client.json";
    w.docs.serve(url, document(url, "App", REDIRECT));
    let request = request_for(url, &"v".repeat(43), "mail:read");
    assert!(matches!(w.check(&request).await, Ok(Checked::Consent(_))));
    assert_eq!(w.docs.fetches(), 1);
    let docs = Arc::new(Docs::default());
    docs.serve(url, document(url, "App", REDIRECT));
    let check = || {
        let (mail, server) = (w.mail.clone(), w.server.clone());
        let (docs, request) = (docs.clone(), request.clone());
        tokio::spawn(async move { mail.oauth_check(&server, &*docs, &request).await })
    };

    // Fresh when the lookup answers, in the hour's last second: used.
    w.advance(CLIENT_DOCUMENT_TTL - 2);
    let mut held = w.store.hold_oauth_clients().await;
    let task = check();
    held.wait_for_waiter().await;
    w.advance(1);
    held.release().await;
    let checked = finished(task, "the check").await;
    assert!(matches!(checked, Ok(Checked::Consent(_))));
    assert_eq!(docs.fetches(), 0);

    // Fresh when the lookup began, an hour old when it answers: fetched.
    let mut held = w.store.hold_oauth_clients().await;
    let task = check();
    held.wait_for_waiter().await;
    w.advance(1);
    held.release().await;
    let checked = finished(task, "the check").await;
    assert!(matches!(checked, Ok(Checked::Consent(_))));
    assert_eq!(docs.fetches(), 1, "a copy an hour old was used");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_code_is_redeemed_only_for_the_resource_of_the_server_now() {
    let w = world().await;
    let ana = w.user("ana").await;
    let session = w.session(&ana).await;
    let (client, _) = w.register(AUTH_NONE).await;
    let verifier = "v".repeat(43);
    let request = request_for(&client.id, &verifier, "mail:read");
    let old = w.server.resource.clone();
    let time = w.clock.clone();
    let moved = AuthServer::new("https://mail.example.net", &SCOPES, "mail:read")
        .with_clock(Arc::new(move || time.load(Ordering::SeqCst)));
    let redeem = |server: &AuthServer, code: &str, resource: Option<&str>| {
        let (server, code, resource) =
            (server.clone(), code.to_owned(), resource.map(str::to_owned));
        let (mail, client, verifier) = (w.mail.clone(), client.clone(), verifier.clone());
        async move {
            mail.oauth_redeem(
                &server,
                &client,
                &code,
                &verifier,
                REDIRECT,
                resource.as_deref(),
            )
            .await
        }
    };

    // The public URL changed after the approval: the code is refused,
    // whether the request names the old resource or none, and used up.
    for resource in [Some(old.as_str()), None] {
        let code = w
            .approve(&ana, &session, &request, &["mail:read"])
            .await
            .unwrap();
        let refused = redeem(&moved, &code, resource).await;
        assert!(
            matches!(refused, Err(TokenError::InvalidGrant)),
            "{resource:?}"
        );
        assert!(redeem(&w.server, &code, None).await.is_err());
        assert!(w.mail.oauth_grants(&ana).await.unwrap().is_empty());
    }

    // A request that names another resource is refused, and uses the code up.
    let code = w
        .approve(&ana, &session, &request, &["mail:read"])
        .await
        .unwrap();
    let other = redeem(&w.server, &code, Some("https://mail.example.org/other")).await;
    assert!(matches!(other, Err(TokenError::InvalidGrant)));
    assert!(redeem(&w.server, &code, None).await.is_err());

    // Naming the server's own resource is fine.
    let code = w
        .approve(&ana, &session, &request, &["mail:read"])
        .await
        .unwrap();
    let tokens = redeem(&w.server, &code, Some(old.as_str())).await.unwrap();
    assert_eq!(tokens.scope, "mail:read");
}

/// A deterministic random source; the seed reproduces a run.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % n as u64) as usize
    }

    fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }
}

/// Says which seed failed, whatever assertion did.
struct SeedOnFailure(u64);

impl Drop for SeedOnFailure {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "oauth invariants failed with seed {}: rerun with RUSTPOST_OAUTH_SEED={0}",
                self.0
            );
        }
    }
}

struct ModelAccount {
    account: Account,
    session: String,
    disabled: bool,
}

struct ModelClient {
    client: OauthClient,
}

/// How often a grant's refresh tokens rotate in the model: few, so that
/// runs reach the limit.
const MODEL_ROTATIONS: i64 = 4;

/// What a refresh request asks for besides new tokens.
#[derive(Clone, Copy, PartialEq)]
enum Ask {
    /// Nothing: the grant's scopes.
    Whole,
    /// The first of the grant's scopes only.
    Narrower,
    /// A scope the grant does not have.
    ForeignScope,
    /// A resource the grant is not for.
    ForeignResource,
}

struct ModelToken {
    token: String,
    expires: i64,
    /// Access tokens: what the bearer may do. Narrower than the grant's
    /// after a refresh that asked for less.
    scope: String,
    /// Refresh tokens: when it was rotated.
    used_at: Option<i64>,
}

struct ModelGrant {
    /// The server's id, learned from the list of the account's grants.
    id: String,
    account: usize,
    client: usize,
    alive: bool,
    scope: String,
    verifier: String,
    code: String,
    code_used: bool,
    code_expires: i64,
    /// Every access token issued, oldest first; only the last may work.
    access: Vec<ModelToken>,
    refresh: Vec<ModelToken>,
}

struct Model {
    w: World,
    rng: Rng,
    accounts: Vec<ModelAccount>,
    clients: Vec<ModelClient>,
    grants: Vec<ModelGrant>,
    /// The time of the last cleanup: grants that had ended by then are
    /// gone. Nothing of a grant that stays is.
    purged_at: i64,
    /// Used codes presented again after a cleanup that ran past their
    /// expiry, while their grant was alive: each must have ended it.
    late_replays: usize,
    /// Rotated refresh tokens presented again after the grace period,
    /// their own expiry and a cleanup past it, while their grant was
    /// alive: each must have ended it.
    stale_replays: usize,
    /// Rotated refresh tokens presented again after the grace period with
    /// a scope or resource the grant does not have: each must have ended
    /// its grant all the same.
    masked_replays: usize,
    /// Grants that ended because their refresh tokens had rotated as often
    /// as allowed.
    exhausted: usize,
    /// Grants whose code was used that a cleanup removed once their
    /// tokens had expired: neither the used code nor the rotated refresh
    /// tokens must keep them. Counted apart when the grant had rotated.
    idled: usize,
    idled_rotated: usize,
    steps: usize,
}

impl Model {
    async fn new(seed: u64) -> Self {
        let mut w = world().await;
        w.server = w.server.with_max_rotations(MODEL_ROTATIONS);
        let mut accounts = Vec::new();
        for name in ["ana", "eva", "leo"] {
            let account = w.user(name).await;
            let session = w.session(&account).await;
            accounts.push(ModelAccount {
                account,
                session,
                disabled: false,
            });
        }
        let mut clients = Vec::new();
        for auth_method in [AUTH_NONE, AUTH_SECRET_POST] {
            let (client, _) = w.register(auth_method).await;
            clients.push(ModelClient { client });
        }
        let url = "https://app.example/client.json";
        w.docs.serve(url, document(url, "Document", REDIRECT));
        let request = request_for(url, &"v".repeat(43), "mail:read");
        let Ok(Checked::Consent(consent)) = w.check(&request).await else {
            panic!("the metadata client was refused");
        };
        clients.push(ModelClient {
            client: consent.client,
        });
        Self {
            w,
            rng: Rng(seed | 1),
            accounts,
            clients,
            grants: Vec::new(),
            purged_at: 0,
            late_replays: 0,
            stale_replays: 0,
            masked_replays: 0,
            exhausted: 0,
            idled: 0,
            idled_rotated: 0,
            steps: 0,
        }
    }

    fn now(&self) -> i64 {
        self.w.now()
    }

    /// How often the grant's refresh tokens have rotated.
    fn rotations(grant: &ModelGrant) -> i64 {
        grant.refresh.iter().filter(|t| t.used_at.is_some()).count() as i64
    }

    fn access_works(&self, grant: &ModelGrant, index: usize) -> bool {
        grant.alive && index + 1 == grant.access.len() && grant.access[index].expires > self.now()
    }

    /// An approval, if the account can make one. Returns the new grant.
    async fn approve(&mut self, account: usize, client: usize) -> Option<usize> {
        let all = ["mail:read", "mail:write", "mail:send"];
        let asked: Vec<&str> = all.iter().copied().filter(|_| self.rng.chance(2)).collect();
        let asked = if asked.is_empty() {
            vec!["mail:read"]
        } else {
            asked
        };
        let granted: Vec<&str> = asked
            .iter()
            .copied()
            .filter(|_| !self.rng.chance(3))
            .collect();
        let granted = if granted.is_empty() {
            vec![asked[0]]
        } else {
            granted
        };
        let verifier: String = (0..50)
            .map(|_| char::from(b'a' + self.rng.below(26) as u8))
            .collect();
        let request = request_for(&self.clients[client].client.id, &verifier, &asked.join(" "));
        let who = &self.accounts[account];
        let result = self
            .w
            .approve(&who.account, &who.session, &request, &granted)
            .await;
        if who.disabled {
            assert!(
                matches!(result, Err(AuthorizeError::SignedOut)),
                "a disabled account approved"
            );
            return None;
        }
        let code = result.expect("an approval failed");
        let known: Vec<&str> = self.grants.iter().map(|g| g.id.as_str()).collect();
        let listed = self.w.mail.oauth_grants(&who.account).await.unwrap();
        let new: Vec<&OauthGrant> = listed
            .iter()
            .filter(|g| !known.contains(&g.id.as_str()))
            .collect();
        assert_eq!(new.len(), 1, "one approval makes one grant");
        assert_eq!(new[0].scope, granted.join(" "));
        self.grants.push(ModelGrant {
            id: new[0].id.clone(),
            account,
            client,
            alive: true,
            scope: granted.join(" "),
            verifier,
            code,
            code_used: false,
            code_expires: self.now() + CODE_TTL,
            access: Vec::new(),
            refresh: Vec::new(),
        });
        Some(self.grants.len() - 1)
    }

    fn issued(&mut self, grant: usize, tokens: Tokens, scope: &str) {
        assert_eq!(tokens.scope, scope);
        assert_eq!(tokens.expires_in, ACCESS_TOKEN_TTL);
        let now = self.now();
        let grant = &mut self.grants[grant];
        grant.access.push(ModelToken {
            token: tokens.access_token,
            expires: now + ACCESS_TOKEN_TTL,
            scope: scope.to_owned(),
            used_at: None,
        });
        grant.refresh.push(ModelToken {
            token: tokens.refresh_token,
            expires: now + REFRESH_TOKEN_TTL,
            scope: grant.scope.clone(),
            used_at: None,
        });
    }

    async fn redeem_with(
        &self,
        grant: usize,
        client: usize,
        verifier: &str,
    ) -> std::result::Result<Tokens, TokenError> {
        let client = self.clients[client].client.clone();
        let code = self.grants[grant].code.clone();
        self.w
            .mail
            .oauth_redeem(&self.w.server, &client, &code, verifier, REDIRECT, None)
            .await
    }

    /// Presents a grant's code: rightly, or with the wrong verifier or
    /// client.
    async fn redeem(&mut self, index: usize) {
        let (client, verifier, right) = match self.rng.below(6) {
            0 => (self.grants[index].client, "w".repeat(50), false),
            1 => (
                (self.grants[index].client + 1) % self.clients.len(),
                self.grants[index].verifier.clone(),
                false,
            ),
            _ => (
                self.grants[index].client,
                self.grants[index].verifier.clone(),
                true,
            ),
        };
        let result = self.redeem_with(index, client, &verifier).await;
        let now = self.now();
        let grant = &self.grants[index];
        // The cleanup takes a code only with its grant: one nobody used,
        // once it expired. A used one is there for as long as its grant,
        // so presenting it again ends the grant whenever that happens.
        if !grant.alive {
            assert!(result.is_err(), "a code of a dead grant was redeemed");
        } else if grant.code_used {
            assert!(result.is_err(), "a code was redeemed twice");
            if grant.code_expires <= self.purged_at {
                self.late_replays += 1;
            }
            self.grants[index].alive = false;
        } else {
            let (in_time, scope) = (grant.code_expires > now, grant.scope.clone());
            self.grants[index].code_used = true;
            if right && in_time {
                self.issued(index, result.expect("a valid code was refused"), &scope);
            } else {
                assert!(result.is_err(), "a wrong or expired code was redeemed");
                // A grant whose only code failed has nothing left.
                self.grants[index].alive = false;
            }
        }
    }

    async fn refresh_with(
        &self,
        grant: usize,
        client: usize,
        token: usize,
        scope: Option<&str>,
        resource: Option<&str>,
    ) -> std::result::Result<Tokens, TokenError> {
        let client = self.clients[client].client.clone();
        let token = self.grants[grant].refresh[token].token.clone();
        self.w
            .mail
            .oauth_refresh(&self.w.server, &client, &token, scope, resource)
            .await
    }

    /// Presents one of a grant's refresh tokens, the newest most often.
    async fn refresh(&mut self, index: usize) {
        let count = self.grants[index].refresh.len();
        if count == 0 {
            return;
        }
        let which = if self.rng.chance(2) {
            count - 1
        } else {
            self.rng.below(count)
        };
        let own = self.grants[index].client;
        if self.rng.chance(8) {
            // To another client the token is unknown, used or not: it gets
            // nothing and changes nothing.
            let other = (own + 1) % self.clients.len();
            let stolen = self.refresh_with(index, other, which, None, None).await;
            assert!(stolen.is_err(), "another client used a refresh token");
            return;
        }
        let ask = match self.rng.below(12) {
            0..=3 => Ask::Narrower,
            4 => Ask::ForeignScope,
            5 => Ask::ForeignResource,
            _ => Ask::Whole,
        };
        self.present(index, which, ask).await;
    }

    /// Presents refresh token `which` of a grant as its own client, and
    /// holds the answer to the order of docs/mcp.md 4.5: a token that was
    /// rotated before is a retry or ends the grant, whatever the request
    /// asks for and whether or not the token has expired; only then what
    /// the request asks for, the token's expiry and the rotation limit.
    async fn present(&mut self, index: usize, which: usize, ask: Ask) {
        let own = self.grants[index].client;
        let narrowed = self.grants[index]
            .scope
            .split(' ')
            .next()
            .unwrap()
            .to_owned();
        let (scope, resource) = match ask {
            Ask::Whole => (None, None),
            Ask::Narrower => (Some(narrowed.as_str()), None),
            // Not a scope of this server, so never one of the grant's.
            Ask::ForeignScope => (Some("mail:everything"), None),
            Ask::ForeignResource => (None, Some("https://other.example/mcp")),
        };
        let result = self.refresh_with(index, own, which, scope, resource).await;
        let now = self.now();
        let grant = &self.grants[index];
        let (used_at, expires) = (grant.refresh[which].used_at, grant.refresh[which].expires);
        let (rotations, whole) = (Self::rotations(grant), grant.scope.clone());
        if !grant.alive {
            assert!(result.is_err(), "a refresh token of a dead grant worked");
            return;
        }
        if let Some(used_at) = used_at {
            assert!(
                matches!(result, Err(TokenError::InvalidGrant)),
                "step {}: a rotated refresh token was not answered invalid_grant",
                self.steps
            );
            if now - used_at < REFRESH_GRACE {
                // A retry: nothing changes.
                return;
            }
            // A replay: the grant ends, whenever it comes.
            if expires <= now && expires <= self.purged_at {
                self.stale_replays += 1;
            }
            if matches!(ask, Ask::ForeignScope | Ask::ForeignResource) {
                self.masked_replays += 1;
            }
            self.grants[index].alive = false;
            return;
        }
        // Nobody used it. What the request asks for comes next, and uses
        // nothing up.
        match ask {
            Ask::ForeignScope => {
                assert!(
                    matches!(result, Err(TokenError::InvalidScope)),
                    "step {}: a scope the grant lacks was not invalid_scope",
                    self.steps
                );
                return;
            }
            Ask::ForeignResource => {
                assert!(
                    matches!(result, Err(TokenError::InvalidTarget)),
                    "step {}: a resource the grant lacks was not invalid_target",
                    self.steps
                );
                return;
            }
            Ask::Whole | Ask::Narrower => {}
        }
        if expires <= now {
            // Too late, and nothing changes: the idle grant is the
            // cleanup's to end.
            assert!(result.is_err(), "an expired refresh token worked");
            return;
        }
        if rotations >= MODEL_ROTATIONS {
            assert!(
                result.is_err(),
                "a grant rotated more often than it is allowed"
            );
            self.exhausted += 1;
            self.grants[index].alive = false;
            return;
        }
        let expected = match ask {
            Ask::Narrower => narrowed,
            _ => whole,
        };
        self.grants[index].refresh[which].used_at = Some(now);
        self.issued(
            index,
            result.expect("a live refresh token was refused"),
            &expected,
        );
    }

    /// A rotated refresh token of a live grant comes back, as a replay
    /// does: at once, a grace period later, or a month later, when the
    /// tokens of before have expired and the apps still connected have
    /// refreshed twice since. Then the longest gone that there is, and
    /// half the time after a cleanup, which must have left it where it
    /// was.
    async fn replay_rotated(&mut self) {
        match self.rng.below(4) {
            0 => {}
            1 => self.w.advance(REFRESH_GRACE),
            _ => {
                self.age().await;
                self.age().await;
            }
        }
        let now = self.now();
        // (expired, grant, token), the expired ones first.
        let mut used: Vec<(bool, usize, usize)> = Vec::new();
        for (index, grant) in self.grants.iter().enumerate() {
            if !grant.alive {
                continue;
            }
            for (which, token) in grant.refresh.iter().enumerate() {
                if token.used_at.is_some() {
                    used.push((token.expires <= now, index, which));
                }
            }
        }
        let expired: Vec<_> = used.iter().copied().filter(|found| found.0).collect();
        let from = if expired.is_empty() { used } else { expired };
        if from.is_empty() {
            return;
        }
        let (_, index, which) = from[self.rng.below(from.len())];
        if self.rng.chance(2) {
            self.purge().await;
        }
        let ask = match self.rng.below(4) {
            0 => Ask::ForeignScope,
            1 => Ask::ForeignResource,
            _ => Ask::Whole,
        };
        self.present(index, which, ask).await;
    }

    /// A refresh token nobody used, presented around the end of its 30
    /// days: a second before, at the very second, a second after, or an
    /// hour after. Before, it rotates; from then on it is refused and
    /// nothing changes. Half the time the cleanup follows, at that same
    /// moment.
    async fn expire_edge(&mut self) {
        let now = self.now();
        let unused: Vec<(usize, usize, i64)> = self
            .grants
            .iter()
            .enumerate()
            .filter(|(_, grant)| grant.alive)
            .filter_map(|(index, grant)| {
                let newest = grant.refresh.last()?;
                let which = grant.refresh.len() - 1;
                newest
                    .used_at
                    .is_none()
                    .then_some((index, which, newest.expires))
            })
            .collect();
        if unused.is_empty() {
            return;
        }
        let (index, which, expires) = unused[self.rng.below(unused.len())];
        let around = [-1, 0, 1, 3_600][self.rng.below(4)];
        let at = expires + around;
        if at > now {
            self.w.advance(at - now);
        }
        self.present(index, which, Ask::Whole).await;
        if self.rng.chance(2) {
            self.purge().await;
        }
    }

    /// Sixteen days pass, and every app that is still connected refreshes:
    /// twice of this, and a grant has outlived its earlier refresh tokens,
    /// which expired, used, while it stayed.
    async fn age(&mut self) {
        self.w.advance(16 * 86_400);
        let now = self.now();
        for index in 0..self.grants.len() {
            let grant = &self.grants[index];
            let Some(newest) = grant.refresh.last() else {
                continue;
            };
            let live = grant.alive && newest.used_at.is_none() && newest.expires > now;
            let which = grant.refresh.len() - 1;
            if live {
                self.present(index, which, Ask::Whole).await;
            }
        }
    }

    /// Revokes with any token the grant ever had, as its client or another.
    async fn revoke(&mut self, index: usize) {
        let grant = &self.grants[index];
        let total = grant.access.len() + grant.refresh.len();
        if total == 0 {
            return;
        }
        let pick = self.rng.below(total);
        // The server knows every token a grant ever had for as long as the
        // grant is there, expired or rotated, whatever the cleanup did:
        // all but the access tokens a refresh replaced.
        let (token, exists) = if pick < grant.access.len() {
            (&grant.access[pick], pick + 1 == grant.access.len())
        } else {
            (&grant.refresh[pick - grant.access.len()], true)
        };
        let other = self.rng.chance(4);
        let client = if other {
            (grant.client + 1) % self.clients.len()
        } else {
            grant.client
        };
        let client = self.clients[client].client.clone();
        let token = token.token.clone();
        self.w.mail.oauth_revoke(&client, &token).await.unwrap();
        if !other && exists {
            self.grants[index].alive = false;
        }
    }

    async fn set_disabled(&mut self, account: usize, disabled: bool) {
        let id = self.accounts[account].account.id;
        let update = UserUpdate {
            disabled: Some(disabled),
            ..UserUpdate::default()
        };
        self.w.mail.update_user(None, id, update).await.unwrap();
        self.accounts[account].disabled = disabled;
        if disabled {
            self.end_grants_of(account);
        } else {
            self.accounts[account].session = self.w.session(&self.accounts[account].account).await;
        }
    }

    async fn change_password(&mut self, account: usize) {
        let id = self.accounts[account].account.id;
        let password = Some(rp_core::AccountId::generate().to_string());
        let update = UserUpdate {
            password,
            ..UserUpdate::default()
        };
        self.w.mail.update_user(None, id, update).await.unwrap();
        self.end_grants_of(account);
        if !self.accounts[account].disabled {
            self.accounts[account].session = self.w.session(&self.accounts[account].account).await;
        }
    }

    fn end_grants_of(&mut self, account: usize) {
        for grant in self.grants.iter_mut().filter(|g| g.account == account) {
            grant.alive = false;
        }
    }

    /// The owner removes a connected app, or someone else tries to.
    async fn delete(&mut self, index: usize) {
        let owner = self.grants[index].account;
        let other = self.rng.chance(3);
        let actor = if other {
            (owner + 1) % self.accounts.len()
        } else {
            owner
        };
        let account = self.accounts[actor].account.clone();
        let id = self.grants[index].id.clone();
        self.w.mail.oauth_delete_grant(&account, &id).await.unwrap();
        if !other {
            self.grants[index].alive = false;
        }
    }

    async fn purge(&mut self) {
        self.w.mail.oauth_purge(&self.w.server).await.unwrap();
        let now = self.now();
        self.purged_at = now;
        for grant in self.grants.iter_mut().filter(|g| g.alive) {
            // The newest refresh token is the last of a grant's tokens to
            // expire; a grant with none, and no code still to be used,
            // goes, and its used code with it.
            let has_code = !grant.code_used && grant.code_expires > now;
            let has_token = grant
                .refresh
                .last()
                .is_some_and(|token| token.expires > now);
            grant.alive = has_code || has_token;
            if !grant.alive && grant.code_used {
                self.idled += 1;
                if grant.refresh.len() > 1 {
                    self.idled_rotated += 1;
                }
            }
        }
        // The cleanup also drops clients nobody uses, never one with a
        // grant. A registered one registers again, as its app would; the
        // metadata client is fetched again when it is next named.
        for index in 0..self.clients.len() {
            let client = self.clients[index].client.clone();
            if self
                .w
                .mail
                .oauth_client(&client.id)
                .await
                .unwrap()
                .is_some()
            {
                continue;
            }
            let in_use = self.grants.iter().any(|g| g.client == index && g.alive);
            assert!(!in_use, "the cleanup deleted a client with a live grant");
            if client.kind == OAUTH_CLIENT_REGISTERED {
                self.clients[index].client = self.w.register(&client.auth_method).await.0;
            }
        }
    }

    /// Several redemptions of one fresh code at once: one gets tokens, and
    /// the others, finding the code used, end the grant.
    async fn race_redeem(&mut self, account: usize, client: usize) {
        let Some(index) = self.approve(account, client).await else {
            return;
        };
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let (mail, server) = (self.w.mail.clone(), self.w.server.clone());
            let client = self.clients[client].client.clone();
            let (code, verifier) = (
                self.grants[index].code.clone(),
                self.grants[index].verifier.clone(),
            );
            tasks.push(tokio::spawn(async move {
                mail.oauth_redeem(&server, &client, &code, &verifier, REDIRECT, None)
                    .await
            }));
        }
        let mut winners = Vec::new();
        for task in tasks {
            if let Ok(tokens) = finished(task, "a concurrent redemption").await {
                winners.push(tokens);
            }
        }
        assert_eq!(winners.len(), 1, "concurrent redemptions of one code");
        let scope = self.grants[index].scope.clone();
        self.grants[index].code_used = true;
        self.issued(index, winners.remove(0), &scope);
        self.grants[index].alive = false;
    }

    /// Several refreshes with one live token at once: one rotates, the
    /// others are retries within the grace period.
    async fn race_refresh(&mut self, index: usize) {
        let grant = &self.grants[index];
        let Some(newest) = grant.refresh.last() else {
            return;
        };
        if !grant.alive || newest.used_at.is_some() || newest.expires <= self.now() {
            return;
        }
        // A grant that had its rotations ends at the first of them, and
        // the others find nothing.
        let exhausted = Self::rotations(grant) >= MODEL_ROTATIONS;
        let scope = grant.scope.clone();
        let mut tasks = Vec::new();
        for _ in 0..4 {
            let (mail, server) = (self.w.mail.clone(), self.w.server.clone());
            let client = self.clients[grant.client].client.clone();
            let token = newest.token.clone();
            tasks.push(tokio::spawn(async move {
                mail.oauth_refresh(&server, &client, &token, None, None)
                    .await
            }));
        }
        let mut winners = Vec::new();
        for task in tasks {
            if let Ok(tokens) = finished(task, "a concurrent refresh").await {
                winners.push(tokens);
            }
        }
        if exhausted {
            assert!(winners.is_empty(), "a grant rotated more than allowed");
            self.exhausted += 1;
            self.grants[index].alive = false;
            return;
        }
        assert_eq!(winners.len(), 1, "concurrent refreshes with one token");
        let now = self.now();
        let last = self.grants[index].refresh.len() - 1;
        self.grants[index].refresh[last].used_at = Some(now);
        self.issued(index, winners.remove(0), &scope);
    }

    /// A grant for the next operation: most often one for which the
    /// operation can succeed (`likely`), so that runs spend their steps on
    /// live grants, and otherwise any grant at all.
    fn pick(&mut self, likely: impl Fn(&Self, &ModelGrant) -> bool) -> Option<usize> {
        let good: Vec<usize> = (0..self.grants.len())
            .filter(|index| likely(self, &self.grants[*index]))
            .collect();
        if !good.is_empty() && !self.rng.chance(4) {
            return Some(good[self.rng.below(good.len())]);
        }
        (!self.grants.is_empty()).then(|| self.rng.below(self.grants.len()))
    }

    async fn step(&mut self) {
        self.steps += 1;
        let account = self.rng.below(self.accounts.len());
        let client = self.rng.below(self.clients.len());
        let fresh = |model: &Self, grant: &ModelGrant| {
            grant.alive && !grant.code_used && grant.code_expires > model.now()
        };
        let live = |_: &Self, grant: &ModelGrant| grant.alive && !grant.refresh.is_empty();
        match self.rng.below(100) {
            0..=11 => {
                self.approve(account, client).await;
            }
            12..=27 => match self.pick(fresh) {
                Some(grant) => self.redeem(grant).await,
                None => {
                    self.approve(account, client).await;
                }
            },
            28..=51 => {
                if let Some(grant) = self.pick(live) {
                    self.refresh(grant).await;
                }
            }
            52..=53 => self.expire_edge().await,
            54..=56 => {
                if let Some(grant) = self.pick(live) {
                    self.revoke(grant).await;
                }
            }
            57..=58 => {
                if let Some(grant) = self.pick(live) {
                    self.delete(grant).await;
                }
            }
            59..=60 => {
                let disabled = !self.accounts[account].disabled;
                self.set_disabled(account, disabled).await;
            }
            61 => self.change_password(account).await,
            62..=65 => {
                // Now and then after everything has expired, so that the
                // cleanup ends idle grants too: a long jump is otherwise
                // too rare to meet one.
                if self.rng.chance(5) {
                    self.w.advance(REFRESH_TOKEN_TTL);
                }
                self.purge().await;
            }
            66..=68 => self.race_redeem(account, client).await,
            69..=74 => {
                if let Some(grant) = self.pick(live) {
                    self.race_refresh(grant).await;
                }
            }
            75..=79 => {
                // A code that gave tokens, presented again: at once or,
                // most often when there is one, long after, with a
                // cleanup past its expiry in between. Half the time the
                // code's minute passes and the cleanup runs first.
                if self.rng.chance(2) {
                    self.w.advance(CODE_TTL + 1);
                    self.purge().await;
                }
                let used = |_: &Self, grant: &ModelGrant| grant.alive && grant.code_used;
                let late = |model: &Self, grant: &ModelGrant| {
                    used(model, grant) && grant.code_expires <= model.purged_at
                };
                let grant = match self.grants.iter().any(|grant| late(self, grant)) {
                    true => self.pick(late),
                    false => self.pick(used),
                };
                if let Some(grant) = grant {
                    self.redeem(grant).await;
                }
            }
            80..=87 => self.replay_rotated().await,
            88..=90 => self.age().await,
            _ => {
                let jumps = [
                    1,
                    20,
                    59,
                    60,
                    61,
                    300,
                    3_599,
                    3_600,
                    7_200,
                    86_400,
                    31 * 86_400,
                ];
                // Up to two hours most of the time, so that access tokens
                // expire under grants that live on and the cleanup meets
                // them. Long jumps are rare, or little would ever be alive.
                let limit = if self.rng.chance(15) { jumps.len() } else { 9 };
                self.w.advance(jumps[self.rng.below(limit)]);
            }
        }
        // A disabled account comes back soon: its grants are gone for
        // good, and nothing more can be learned while it stays away.
        for index in 0..self.accounts.len() {
            if self.accounts[index].disabled && self.rng.chance(4) {
                self.set_disabled(index, false).await;
            }
        }
    }

    /// The invariants of docs/mcp.md 9. `thorough` looks at every token
    /// ever issued; otherwise at the two newest of each grant.
    async fn check(&self, thorough: bool) {
        let (mail, server) = (&self.w.mail, &self.w.server);
        for grant in &self.grants {
            let owner = &self.accounts[grant.account];
            let from = if thorough {
                0
            } else {
                grant.access.len().saturating_sub(2)
            };
            for index in from..grant.access.len() {
                let found = mail
                    .oauth_access(server, &grant.access[index].token)
                    .await
                    .unwrap();
                let works = self.access_works(grant, index);
                assert_eq!(
                    found.is_some(),
                    works,
                    "step {}: access token {index} of a grant (alive: {})",
                    self.steps,
                    grant.alive
                );
                if let Some(access) = found {
                    assert_eq!(
                        access.account.id, owner.account.id,
                        "a token reached another account"
                    );
                    assert_eq!(access.grant_id, grant.id);
                    assert_eq!(access.client_id, self.clients[grant.client].client.id);
                    assert_eq!(
                        access.scopes,
                        scope_list(&grant.access[index].scope),
                        "step {}: what access token {index} of a grant allows",
                        self.steps
                    );
                    assert!(!owner.disabled, "a token of a disabled account worked");
                }
            }
            // Neither kind of token passes for the other.
            if let Some(refresh) = grant.refresh.last() {
                assert!(
                    mail.oauth_access(server, &refresh.token)
                        .await
                        .unwrap()
                        .is_none()
                );
            }
        }
        // The connected apps of each account are exactly its live grants.
        for (index, who) in self.accounts.iter().enumerate() {
            let mut listed: Vec<String> = mail
                .oauth_grants(&who.account)
                .await
                .unwrap()
                .into_iter()
                .map(|g| g.id)
                .collect();
            let mut alive: Vec<String> = self
                .grants
                .iter()
                .filter(|g| g.account == index && g.alive)
                .map(|g| g.id.clone())
                .collect();
            listed.sort();
            alive.sort();
            assert_eq!(
                listed, alive,
                "step {}: the grants of account {index}",
                self.steps
            );
        }
    }
}

/// How often a run met the rarer cases, which the fixed seeds must cover
/// between them.
#[derive(Default)]
struct Met {
    /// A used code replayed after a cleanup past its expiry.
    late_replays: usize,
    /// A rotated refresh token replayed after its own expiry and a cleanup
    /// past it.
    stale_replays: usize,
    /// A rotated refresh token replayed with a scope or resource its grant
    /// does not have.
    masked_replays: usize,
    /// A grant ended by the rotation limit.
    exhausted: usize,
    /// An idle grant the cleanup ended, and of those the ones that held
    /// rotated refresh tokens.
    idled: usize,
    idled_rotated: usize,
}

/// Runs `steps` random operations from `seed`, checking the invariants
/// after each. `covers` also requires the run to have exercised rotation:
/// only for the fixed seeds, which are known to, since a random seed may
/// draw too few refreshes and say nothing about the implementation.
/// Returns how often the run met the rarer cases.
async fn run_model(seed: u64, steps: usize, covers: bool) -> Met {
    let _seed = SeedOnFailure(seed);
    let mut model = Model::new(seed).await;
    for step in 0..steps {
        model.step().await;
        model.check(step % 20 == 19).await;
    }
    model.check(true).await;
    // An access token as a refresh token: never.
    for grant in &model.grants {
        if let Some(access) = grant.access.last() {
            let client = &model.clients[grant.client].client;
            let swapped = model
                .w
                .mail
                .oauth_refresh(&model.w.server, client, &access.token, None, None)
                .await;
            assert!(swapped.is_err());
        }
    }
    model.check(true).await;
    let issued: usize = model.grants.iter().map(|g| g.access.len()).sum();
    let rotated = model.grants.iter().filter(|g| g.access.len() > 1).count();
    let met = Met {
        late_replays: model.late_replays,
        stale_replays: model.stale_replays,
        masked_replays: model.masked_replays,
        exhausted: model.exhausted,
        idled: model.idled,
        idled_rotated: model.idled_rotated,
    };
    eprintln!(
        "seed {seed}: {} grants, {issued} token pairs, {rotated} grants rotated, \
         {} used codes replayed after a cleanup, {} rotated refresh tokens replayed \
         after their expiry and a cleanup, {} with a foreign scope or resource, \
         {} grants out of rotations, {} idle grants cleaned up ({} had rotated)",
        model.grants.len(),
        met.late_replays,
        met.stale_replays,
        met.masked_replays,
        met.exhausted,
        met.idled,
        met.idled_rotated
    );
    if covers {
        assert!(
            issued >= 10 && rotated >= 1,
            "seed {seed} issued too few tokens to have tested much"
        );
    }
    met
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn invariants_hold_under_random_operations() {
    // Fixed seeds for the cases every run must cover, then a fresh one;
    // RUSTPOST_OAUTH_SEED reruns a failure. Only the fixed seeds promise
    // coverage: a fresh one is checked for the invariants alone.
    if let Some(seed) = std::env::var("RUSTPOST_OAUTH_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
    {
        run_model(seed, 300, false).await;
        return;
    }
    let mut total = Met::default();
    for seed in [0x9e37_79b9_7f4a_7c15, 1, 27, 51] {
        let met = run_model(seed, 300, true).await;
        total.late_replays += met.late_replays;
        total.stale_replays += met.stale_replays;
        total.masked_replays += met.masked_replays;
        total.exhausted += met.exhausted;
        total.idled += met.idled;
        total.idled_rotated += met.idled_rotated;
    }
    assert!(
        total.late_replays >= 2,
        "the fixed seeds replayed too few used codes after a cleanup"
    );
    assert!(
        total.stale_replays >= 2,
        "the fixed seeds replayed too few rotated refresh tokens after their expiry and a cleanup"
    );
    assert!(
        total.masked_replays >= 2,
        "the fixed seeds replayed too few rotated refresh tokens with a foreign scope or resource"
    );
    assert!(
        total.exhausted >= 2,
        "the fixed seeds ended too few grants by the rotation limit"
    );
    assert!(
        total.idled >= 2 && total.idled_rotated >= 1,
        "the fixed seeds cleaned up too few grants whose tokens had expired"
    );
    let fresh = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(1, |d| d.as_nanos() as u64);
    run_model(fresh, 300, false).await;
}
