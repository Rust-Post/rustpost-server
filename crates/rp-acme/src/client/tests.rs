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

/// An in-memory ACME server with one order of `names` names: answers
/// what the client asks and counts the requests by path.
struct FakeAcme {
    names: usize,
    requests: Mutex<HashMap<String, usize>>,
}

impl FakeAcme {
    fn count(&self, prefix: &str) -> usize {
        self.requests
            .lock()
            .unwrap()
            .iter()
            .filter(|(path, _)| path.starts_with(prefix))
            .map(|(_, n)| n)
            .sum()
    }

    fn order_body(&self) -> String {
        let identifiers: Vec<String> = (0..self.names)
            .map(|k| format!(r#"{{"type":"dns","value":"n{k}.example.org"}}"#))
            .collect();
        let authorizations: Vec<String> = (0..self.names)
            .map(|k| format!(r#""https://acme.test/authz/{k}""#))
            .collect();
        format!(
            r#"{{"status":"pending","expires":"2030-01-01T00:00:00Z","identifiers":[{}],"authorizations":[{}],"finalize":"https://acme.test/finalize/1"}}"#,
            identifiers.join(","),
            authorizations.join(",")
        )
    }
}

impl HttpClient for FakeAcme {
    fn request(
        &self,
        request: hyper::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let path = request.uri().path().to_owned();
        *self
            .requests
            .lock()
            .unwrap()
            .entry(path.clone())
            .or_default() += 1;
        let (status, location, body) = if path == "/directory" {
            (
                200,
                None,
                r#"{"newNonce":"https://acme.test/nonce","newAccount":"https://acme.test/account","newOrder":"https://acme.test/order"}"#.to_owned(),
            )
        } else if path == "/nonce" {
            (200, None, String::new())
        } else if path == "/account" {
            (
                201,
                Some("https://acme.test/acct/1"),
                r#"{"status":"valid"}"#.to_owned(),
            )
        } else if path == "/order" {
            (201, Some("https://acme.test/orders/1"), self.order_body())
        } else if path == "/orders/1" {
            (200, None, self.order_body())
        } else if let Some(k) = path.strip_prefix("/authz/") {
            (
                200,
                None,
                format!(
                    r#"{{"status":"pending","identifier":{{"type":"dns","value":"n{k}.example.org"}},"challenges":[{{"type":"tls-alpn-01","url":"https://acme.test/chall/{k}","token":"tok{k}","status":"pending"}}]}}"#
                ),
            )
        } else if let Some(k) = path.strip_prefix("/chall/") {
            (
                200,
                None,
                format!(
                    r#"{{"type":"tls-alpn-01","url":"https://acme.test/chall/{k}","token":"tok{k}","status":"processing"}}"#
                ),
            )
        } else {
            (404, None, String::new())
        };
        let mut response = hyper::Response::builder()
            .status(status)
            .header("Replay-Nonce", "nonce")
            .header("Content-Type", "application/json");
        if let Some(location) = location {
            response = response.header("Location", location);
        }
        let (parts, ()) = response.body(()).unwrap().into_parts();
        Box::pin(async move {
            Ok(BytesResponse {
                parts,
                body: Box::new(Bytes::from(body)),
            })
        })
    }
}

/// With many names, each authorization is fetched once per look, not once
/// per earlier authorization too (an order handle is kept between calls).
#[tokio::test]
async fn authorizations_are_fetched_once_per_look() {
    let names = 100;
    let fake = Arc::new(FakeAcme {
        names,
        requests: Mutex::new(HashMap::new()),
    });
    let client = AcmeClient::with_http(fake.clone());
    let opened = client
        .open(&AccountRequest {
            directory_url: "https://acme.test/directory".into(),
            contact: None,
            eab: None,
            credentials: None,
        })
        .await
        .unwrap();
    let authority = opened.authority;
    let order_names: Vec<String> = (0..names).map(|k| format!("n{k}.example.org")).collect();
    let order = authority.new_order(&order_names, None).await.unwrap();
    assert_eq!(order.authorizations.len(), names);
    // A pass as the controller makes it: look, say ready, look again.
    for (k, url) in order.authorizations.iter().enumerate() {
        let authz = authority.authorization(url).await.unwrap();
        assert_eq!(authz.name, format!("n{k}.example.org"));
        authority
            .challenge_ready(&authz.challenges[0].url)
            .await
            .unwrap();
    }
    for url in &order.authorizations {
        authority.authorization(url).await.unwrap();
    }
    assert_eq!(fake.count("/authz/"), 2 * names);
    assert_eq!(fake.count("/chall/"), names);
    assert!(fake.count("/orders/") <= 1);
}
