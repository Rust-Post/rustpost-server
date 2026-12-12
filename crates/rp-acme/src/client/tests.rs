use super::*;

fn last(body: &str, retry_after: Option<i64>) -> Last {
    Last {
        retry_after,
        body: Some(Bytes::from(body.to_owned())),
    }
}

#[test]
fn the_directory_says_what_it_offers() {
    let lets_encrypt = br#"{"newNonce":"n","newAccount":"a","newOrder":"o",
        "renewalInfo":"https://acme.test/ari",
        "meta":{"termsOfService":"https://acme.test/tos"}}"#;
    assert_eq!(
        parse_directory(lets_encrypt).unwrap(),
        DirectoryInfo {
            ari: true,
            terms_of_service: Some("https://acme.test/tos".into()),
            eab_required: false,
        }
    );
    let zerossl = br#"{"newOrder":"o","meta":{"externalAccountRequired":true}}"#;
    let info = parse_directory(zerossl).unwrap();
    assert!(info.eab_required && !info.ari);
    assert!(matches!(
        parse_directory(b"<html>"),
        Err(AcmeError::Transport(_))
    ));
}

#[test]
fn an_order_is_read_from_the_answer() {
    let body = r#"{"status":"invalid","expires":"2026-12-18T10:00:00Z",
        "identifiers":[{"type":"dns","value":"mail.example.org"},
                       {"type":"dns","value":"autoconfig.example.org"}],
        "authorizations":["https://acme.test/authz/1","https://acme.test/authz/2"],
        "finalize":"https://acme.test/finalize/1",
        "error":{"type":"urn:ietf:params:acme:error:unauthorized","detail":"no",
                 "subproblems":[{"type":"urn:ietf:params:acme:error:dns",
                                 "identifier":{"type":"dns","value":"autoconfig.example.org"}}]}}"#;
    let order = order_snapshot("https://acme.test/order/1", last(body, Some(7))).unwrap();
    assert_eq!(order.status, OrderStatus::Invalid);
    assert_eq!(order.names, ["mail.example.org", "autoconfig.example.org"]);
    assert_eq!(order.authorizations.len(), 2);
    assert_eq!(order.expires, Some(1_797_588_000));
    assert_eq!(order.retry_after, Some(7));
    let error = order.error.unwrap();
    assert_eq!(error.kind, "urn:ietf:params:acme:error:unauthorized");
    assert_eq!(
        error.subproblems,
        [(
            Some("autoconfig.example.org".into()),
            "urn:ietf:params:acme:error:dns".into()
        )]
    );
    assert!(matches!(
        order_snapshot("u", last(r#"{"status":"odd"}"#, None)),
        Err(AcmeError::Transport(_))
    ));
}

#[test]
fn an_authorization_is_read_from_the_answer() {
    let body = br#"{"status":"pending","identifier":{"type":"dns","value":"Mail.Example.org"},
        "challenges":[
          {"type":"tls-alpn-01","url":"https://acme.test/chall/1","token":"t1","status":"pending"},
          {"type":"dns-01","url":"https://acme.test/chall/2","token":"t2","status":"invalid",
           "error":{"type":"urn:ietf:params:acme:error:dns"}}]}"#;
    let authz = parse_authz("https://acme.test/authz/1", body).unwrap();
    assert_eq!(authz.name, "mail.example.org");
    assert_eq!(authz.status, AuthzStatus::Pending);
    assert_eq!(authz.challenges[0].kind, Some(ChallengeKind::TlsAlpn01));
    assert_eq!(authz.challenges[0].token, "t1");
    assert_eq!(authz.challenges[1].kind, None);
    assert_eq!(authz.challenges[1].status, ChallengeStatus::Invalid);
    assert!(authz.challenges[1].error.is_some());

    let mut parents = Parents::default();
    parents.learn_authz(&authz);
    assert_eq!(
        parents.challenge_authz["https://acme.test/chall/1"],
        "https://acme.test/authz/1"
    );
}

#[test]
fn problems_are_answers_and_the_rest_hints() {
    let problem = instant_acme::Problem {
        r#type: Some("urn:ietf:params:acme:error:rateLimited".into()),
        detail: Some("slow down".into()),
        status: Some(429),
        subproblems: Vec::new(),
    };
    match acme_error(instant_acme::Error::Api(problem), Some(99)) {
        AcmeError::Problem {
            problem,
            retry_after,
        } => {
            assert_eq!(problem.kind, "urn:ietf:params:acme:error:rateLimited");
            assert_eq!(problem.detail.as_deref(), Some("slow down"));
            assert_eq!(retry_after, Some(99));
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(
        acme_error(instant_acme::Error::Timeout(None), None),
        AcmeError::Timeout
    );
    assert!(matches!(
        acme_error(instant_acme::Error::Str("no nonce"), None),
        AcmeError::Transport(_)
    ));
    assert!(matches!(
        acme_error(instant_acme::Error::Unsupported("ARI"), None),
        AcmeError::Unsupported(_)
    ));
    // A problem without a type (a 5xx with a JSON body) is a hint.
    let untyped = instant_acme::Problem {
        r#type: None,
        detail: Some("Service Unavailable".into()),
        status: Some(503),
        subproblems: Vec::new(),
    };
    assert!(matches!(
        acme_error(instant_acme::Error::Api(untyped), None),
        AcmeError::Transport(_)
    ));
}

#[test]
fn retry_after_takes_seconds_and_dates() {
    let mut headers = hyper::HeaderMap::new();
    headers.insert(hyper::header::RETRY_AFTER, "120".parse().unwrap());
    let at = retry_after_of(&headers).unwrap();
    assert!((now() + 119..=now() + 121).contains(&at));
    headers.insert(
        hyper::header::RETRY_AFTER,
        "Fri, 18 Dec 2026 10:00:00 GMT".parse().unwrap(),
    );
    assert_eq!(retry_after_of(&headers), Some(1_797_588_000));
    headers.insert(hyper::header::RETRY_AFTER, "soon".parse().unwrap());
    assert_eq!(retry_after_of(&headers), None);
}

#[test]
fn eab_keys_decode_padded_or_not() {
    assert_eq!(decode_hmac("aG1hYw").unwrap(), b"hmac");
    assert_eq!(decode_hmac("aG1hYw==").unwrap(), b"hmac");
    assert!(decode_hmac("not base64!").is_err());
}

/// A directory nobody listens for is a hint, not a verdict.
#[tokio::test]
async fn an_unreachable_directory_is_a_transport_error() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    let client = AcmeClient::new().unwrap();
    let error = client
        .directory(&format!("https://127.0.0.1:{port}/directory"))
        .await
        .unwrap_err();
    assert!(matches!(error, AcmeError::Transport(_)), "{error:?}");
}

/// A directory that accepts the connection and never answers ends at the
/// time limit (rule 9).
#[tokio::test]
async fn a_silent_directory_times_out() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let held = tokio::spawn(async move {
        let mut open = Vec::new();
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            open.push(socket);
        }
    });
    let client = AcmeClient::new()
        .unwrap()
        .with_timeout(Duration::from_millis(200));
    let started = std::time::Instant::now();
    let error = client
        .open(&AccountRequest {
            directory_url: format!("https://127.0.0.1:{port}/directory"),
            contact: None,
            eab: None,
            credentials: None,
        })
        .await
        .err()
        .unwrap();
    assert_eq!(error, AcmeError::Timeout);
    assert!(started.elapsed() < Duration::from_secs(5));
    held.abort();
}
