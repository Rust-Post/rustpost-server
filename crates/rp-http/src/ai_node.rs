//! The internal endpoint of an AI node (docs/classify.md 1): nodes without
//! models send it the text of a message and get the phishing model's
//! score.
//!
//! It is served only on its own listener (`[classify] listen`), never on
//! the public HTTP listener, and only by a node that holds the models. The
//! protocol's checks are `rp_spam::remote::serve`'s:
//!
//! 1. A request without the time and MAC headers, or with a time too far
//!    from this node's clock, is refused (401) before its body is read.
//!    The body is read up to `MAX_REQUEST_BYTES` and no further (413),
//!    within [`BODY_TIMEOUT`] (408), so a slow sender cannot hold the
//!    listener's connections. At most [`MAX_BODY_READS`] bodies are read
//!    at once on the whole listener, before anything is authenticated;
//!    one more is refused at once (503). The listener speaks HTTP/1.1 only
//!    (`serve_router_http1`), so one connection carries one request at a
//!    time, never hundreds of streams.
//! 2. Requests without a valid MAC of the key derived from the
//!    installation secret are refused (401) before the body is parsed.
//! 3. The model runs on the blocking pool under the same bound as this
//!    node's own analyses (`classify.maxConcurrent`): a node that is busy
//!    or has no model loaded answers "skipped" at once, never waits.
//! 4. Every answer to an authenticated request is signed over its MAC.

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use rp_mail::classify::ClassifyRuntime;
use rp_mail::spam::SpamRuntime;
use rp_spam::Failure;
use rp_spam::remote::serve::{MAC_HEADER, TIME_HEADER, precheck, sign, verify};
use rp_spam::remote::{Answer, MAX_REQUEST_BYTES, PATH};
use std::sync::Arc;

/// How long the body of a request may take to arrive.
pub const BODY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
/// Bodies read at once, before their MAC is checked: at most this many
/// times `MAX_REQUEST_BYTES` in memory for unauthenticated requests.
pub const MAX_BODY_READS: usize = 32;

#[derive(Clone)]
struct Node {
    spam: Arc<SpamRuntime>,
    classify: Arc<ClassifyRuntime>,
    key: [u8; 32],
    /// Rule 1: the body reads in flight.
    reads: Arc<tokio::sync::Semaphore>,
}

/// The endpoint's routes; any other path is a 404. `key` is
/// `rp_spam::remote::key` of the installation secret.
pub fn ai_node_router(
    spam: Arc<SpamRuntime>,
    classify: Arc<ClassifyRuntime>,
    key: [u8; 32],
) -> Router {
    Router::new().route(PATH, post(phishing)).with_state(Node {
        spam,
        classify,
        key,
        reads: Arc::new(tokio::sync::Semaphore::new(MAX_BODY_READS)),
    })
}

fn refused(status: u16) -> Response {
    StatusCode::from_u16(status)
        .unwrap_or(StatusCode::BAD_REQUEST)
        .into_response()
}

async fn phishing(State(node): State<Node>, headers: HeaderMap, body: Body) -> Response {
    let text = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    // Rule 1: the headers first, then a bounded body in bounded time.
    if let Err(refusal) = precheck(now, text(TIME_HEADER), text(MAC_HEADER)) {
        return refused(refusal.status());
    }
    let Ok(reading) = node.reads.clone().try_acquire_owned() else {
        return refused(503);
    };
    let body = match tokio::time::timeout(BODY_TIMEOUT, to_bytes(body, MAX_REQUEST_BYTES)).await {
        Ok(Ok(body)) => body,
        Ok(Err(_)) => return refused(413),
        Err(_) => return refused(408),
    };
    // Rule 2.
    let verified = match verify(&node.key, now, text(TIME_HEADER), text(MAC_HEADER), &body) {
        Ok(verified) => verified,
        Err(refusal) => return refused(refusal.status()),
    };
    // Authenticated: the body no longer counts against rule 1's bound.
    drop(reading);
    drop(body);
    // Rule 3: the same bound as this node's own messages.
    let settings = node.spam.engine.settings().0;
    let llm = node.classify.local().clone();
    let question = verified.question;
    let max_concurrent = settings.classify.max_concurrent;
    let result = tokio::task::spawn_blocking(move || {
        llm.score_text(&question.text, question.max_tokens, max_concurrent)
    })
    .await;
    let answer = match result {
        Ok(Ok(score)) => Answer::Score(score),
        Ok(Err(Failure::Skipped(why))) => Answer::Skipped(why),
        Ok(Err(Failure::Error(error))) => {
            tracing::warn!(%error, "the phishing model failed for another node");
            return refused(500);
        }
        Ok(Err(Failure::Timeout)) | Err(_) => return refused(500),
    };
    // Rule 4.
    let (body, mac) = sign(&node.key, &verified.mac, &answer);
    let mut response = (
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body,
    )
        .into_response();
    if let Ok(mac) = HeaderValue::from_str(&mac) {
        response.headers_mut().insert(MAC_HEADER, mac);
    }
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use rp_classify::fake::FakeModel;
    use rp_classify::{LoadOptions, TextModel};
    use rp_spam::Purpose;
    use rp_spam::classify::Models;
    use rp_spam::remote::http::HttpTransport;
    use rp_spam::remote::{Dispatcher, Question, hex, key, request_mac};
    use rp_spam::settings::{AnalyzerSettings, Settings};
    use std::path::Path;
    use std::time::Duration;
    use tower::ServiceExt;

    async fn ai_node(fraud: f32) -> (Arc<SpamRuntime>, Arc<ClassifyRuntime>) {
        let model: Arc<dyn TextModel> = Arc::new(FakeModel::new(
            "phishing-scam-detector-base",
            &["legitimate", "spam", "fraud"],
            move |_, _| Ok(vec![1.0 - fraud, 0.0, fraud]),
        ));
        let models = Arc::new(Models::with_loader(Arc::new(
            move |_: &Path, _: &LoadOptions| Ok(model.clone()),
        )));
        let classify = Arc::new(ClassifyRuntime::with_models(models));
        let spam = Arc::new(SpamRuntime::new(vec![classify.analyzer()]));
        let mut settings = Settings::default();
        settings.analyzers.insert(
            rp_spam::catalog::LLM.into(),
            AnalyzerSettings {
                enabled: true,
                observe: true,
                ..AnalyzerSettings::default()
            },
        );
        spam.engine.set_settings(settings.clone(), 1);
        classify.models.sync(&settings).await;
        (spam, classify)
    }

    fn now() -> i64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64
    }

    fn request(body: Vec<u8>, time: Option<i64>, mac: Option<String>) -> axum::http::Request<Body> {
        let mut builder = axum::http::Request::post(PATH);
        if let Some(time) = time {
            builder = builder.header(TIME_HEADER, time.to_string());
        }
        if let Some(mac) = mac {
            builder = builder.header(MAC_HEADER, mac);
        }
        builder.body(Body::from(body)).unwrap()
    }

    fn question() -> Vec<u8> {
        serde_json::to_vec(&Question {
            text: "Your account is locked, verify your password".into(),
            max_tokens: 256,
        })
        .unwrap()
    }

    #[tokio::test]
    async fn unauthenticated_and_oversized_requests_are_refused() {
        let (spam, classify) = ai_node(0.99).await;
        let secret = [3u8; 32];
        let router = ai_node_router(spam, classify, key(&secret));
        let body = question();
        let status = |request| {
            let router = router.clone();
            async move { router.oneshot(request).await.unwrap().status() }
        };
        // No key at all.
        assert_eq!(
            status(request(body.clone(), None, None)).await,
            StatusCode::UNAUTHORIZED
        );
        // The wrong key: another installation's secret.
        let t = now();
        let wrong = hex(&request_mac(&key(&[4u8; 32]), t, PATH, &body));
        assert_eq!(
            status(request(body.clone(), Some(t), Some(wrong))).await,
            StatusCode::UNAUTHORIZED
        );
        // The right key, but a stale time.
        let old = t - 3_600;
        let stale = hex(&request_mac(&key(&secret), old, PATH, &body));
        assert_eq!(
            status(request(body.clone(), Some(old), Some(stale))).await,
            StatusCode::UNAUTHORIZED
        );
        // Too large, with headers that pass the first look.
        let large = vec![b'a'; MAX_REQUEST_BYTES + 1];
        let mac = hex(&request_mac(&key(&secret), t, PATH, &large));
        assert_eq!(
            status(request(large, Some(t), Some(mac))).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        // Another path does not exist.
        let other = axum::http::Request::post("/metrics")
            .body(Body::empty())
            .unwrap();
        assert_eq!(status(other).await, StatusCode::NOT_FOUND);
        // The right key: a signed score.
        let mac = hex(&request_mac(&key(&secret), t, PATH, &body));
        let response = router
            .clone()
            .oneshot(request(body, Some(t), Some(mac)))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().contains_key(MAC_HEADER));
    }

    /// The client and the endpoint over a real socket: the score arrives
    /// and verifies; a client with another key gets nothing.
    #[tokio::test]
    async fn a_node_without_models_gets_the_score_over_the_network() {
        let (spam, classify) = ai_node(0.97).await;
        let secret = [5u8; 32];
        let router = ai_node_router(spam, classify, key(&secret));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(crate::serve_router_http1(listener, router, None, 16));
        let ask = |secret: [u8; 32]| {
            let url = url.clone();
            async move {
                let transport =
                    HttpTransport::new(std::slice::from_ref(&url), key(&secret)).unwrap();
                let dispatcher = Dispatcher::new(
                    vec![url],
                    Arc::new(transport),
                    Arc::new(rp_spam::breaker::SystemClock::default()),
                    None,
                );
                let question = Question {
                    text: "Your account is locked".into(),
                    max_tokens: 256,
                };
                dispatcher
                    .score(
                        &question,
                        Duration::from_secs(5),
                        Duration::from_secs(5),
                        Purpose::Delivery,
                        1,
                    )
                    .await
            }
        };
        let score = ask(secret).await.unwrap();
        assert!((score.fraud - 0.97).abs() < 1e-6);
        let error = ask([6u8; 32]).await.unwrap_err();
        assert!(error.contains("signature was refused"), "{error}");
        server.abort();
    }

    fn dispatcher_to(url: &str, secret: [u8; 32]) -> Dispatcher {
        let transport = HttpTransport::new(&[url.to_owned()], key(&secret)).unwrap();
        Dispatcher::new(
            vec![url.to_owned()],
            Arc::new(transport),
            Arc::new(rp_spam::breaker::SystemClock::default()),
            None,
        )
    }

    async fn ask(dispatcher: &Dispatcher) -> Result<rp_spam::classify::PhishingScore, String> {
        let question = Question {
            text: "Your account is locked".into(),
            max_tokens: 256,
        };
        let budget = Duration::from_secs(5);
        dispatcher
            .score(&question, budget, budget, Purpose::Delivery, 1)
            .await
    }

    /// Rule 3: an AI node without its model loaded answers "skipped", a
    /// signed answer that keeps its clients' breakers closed.
    #[tokio::test]
    async fn without_a_model_the_node_answers_skipped() {
        let classify = Arc::new(ClassifyRuntime::with_models(Arc::new(Models::with_loader(
            Arc::new(|_: &Path, _: &LoadOptions| {
                Err(rp_classify::ModelError::Invalid("no files".into()))
            }),
        ))));
        let spam = Arc::new(SpamRuntime::new(vec![classify.analyzer()]));
        let secret = [7u8; 32];
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(crate::serve_router_http1(
            listener,
            ai_node_router(spam, classify, key(&secret)),
            None,
            16,
        ));
        let dispatcher = dispatcher_to(&url, secret);
        for _ in 0..5 {
            let error = ask(&dispatcher).await.unwrap_err();
            assert!(
                error.contains("skipped (the phishing model is not loaded)"),
                "{error}"
            );
        }
        assert_eq!(dispatcher.status()[0].breaker, "closed");
        server.abort();
    }

    /// The client takes no answer it cannot verify or read: a wrong MAC, a
    /// body too large, JSON that is not an answer, probabilities that are
    /// not probabilities. Each is a failure.
    #[tokio::test]
    async fn the_client_takes_only_signed_readable_answers() {
        use axum::routing::post;
        let secret = [8u8; 32];
        let k = key(&secret);
        // A server that signs `body` correctly unless `bad_mac`.
        let serve = |body: Vec<u8>, bad_mac: bool| async move {
            let router = Router::new().route(
                PATH,
                post(move |headers: HeaderMap| {
                    let body = body.clone();
                    async move {
                        let mac = headers
                            .get(MAC_HEADER)
                            .and_then(|v| v.to_str().ok())
                            .and_then(rp_spam::remote::unhex)
                            .unwrap_or([0; 32]);
                        let signer = if bad_mac { [1u8; 32] } else { k };
                        let answer_mac = hex(&rp_spam::remote::answer_mac(&signer, &mac, &body));
                        ([(MAC_HEADER, answer_mac)], body).into_response()
                    }
                }),
            );
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let task = tokio::spawn(crate::serve_router(listener, router, None, 4));
            (url, task)
        };
        let good = serde_json::to_vec(&Answer::Score(rp_spam::classify::PhishingScore {
            fraud: 0.9,
            spam: 0.05,
            legitimate: 0.05,
        }))
        .unwrap();
        let (url, task) = serve(good.clone(), false).await;
        assert!(ask(&dispatcher_to(&url, secret)).await.is_ok());
        task.abort();
        let cases: Vec<(Vec<u8>, bool, &str)> = vec![
            (good.clone(), true, "signature does not verify"),
            (
                vec![b' '; rp_spam::remote::MAX_ANSWER_BYTES + 1],
                false,
                "too large",
            ),
            (b"{\"verdict\":1}".to_vec(), false, "cannot be read"),
            (
                br#"{"score":{"fraud":7.0,"spam":0.0,"legitimate":0.0}}"#.to_vec(),
                false,
                "cannot be read",
            ),
        ];
        for (body, bad_mac, expected) in cases {
            let (url, task) = serve(body, bad_mac).await;
            let dispatcher = dispatcher_to(&url, secret);
            let error = ask(&dispatcher).await.unwrap_err();
            assert!(error.contains(expected), "{expected}: {error}");
            task.abort();
        }
    }

    /// Rule 1: headers are checked before the body is read, and a body
    /// that does not arrive does not hold the connection for good.
    #[tokio::test]
    async fn requests_are_judged_on_their_headers_before_their_body() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (spam, classify) = ai_node(0.5).await;
        let router = ai_node_router(spam, classify, key(&[3u8; 32]));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(crate::serve_router_http1(listener, router, None, 4));
        // Announces a body it never sends, without the headers.
        let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        tcp.write_all(
            format!("POST {PATH} HTTP/1.1\r\nhost: ai\r\ncontent-length: 1000\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let mut answer = [0u8; 12];
        tokio::time::timeout(Duration::from_secs(2), tcp.read_exact(&mut answer))
            .await
            .expect("answered without waiting for the body")
            .unwrap();
        assert_eq!(&answer, b"HTTP/1.1 401");
        server.abort();
    }

    /// Review D1: HTTP/2 would let one connection hold hundreds of
    /// unauthenticated bodies. The listener speaks HTTP/1.1 only: an h2
    /// client with prior knowledge gets no request through.
    #[tokio::test]
    async fn the_endpoint_does_not_speak_http2() {
        let (spam, classify) = ai_node(0.5).await;
        let router = ai_node_router(spam, classify, key(&[3u8; 32]));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(crate::serve_router_http1(listener, router, None, 16));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let attempt = async {
            let (mut client, connection) = h2::client::handshake(tcp).await.ok()?;
            tokio::spawn(connection);
            let request = axum::http::Request::post(format!("http://ai{PATH}"))
                .header(TIME_HEADER, now().to_string())
                .header(MAC_HEADER, "0".repeat(64))
                .body(())
                .unwrap();
            let (response, _stream) = client.send_request(request, false).ok()?;
            response.await.ok()
        };
        let answered = tokio::time::timeout(Duration::from_secs(5), attempt)
            .await
            .expect("the attempt ended");
        assert!(
            answered.is_none(),
            "an h2 request was answered: {answered:?}"
        );
        server.abort();
    }

    /// Review D1: at most `MAX_BODY_READS` unauthenticated bodies are read
    /// at once on the whole listener; one more is refused at once, and the
    /// places come back when those senders go.
    #[tokio::test]
    async fn body_reads_before_authentication_are_bounded() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (spam, classify) = ai_node(0.5).await;
        let router = ai_node_router(spam, classify, key(&[3u8; 32]));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(crate::serve_router_http1(listener, router, None, 256));
        // Headers that pass the first look, and a body that never ends.
        let head = || {
            format!(
                "POST {PATH} HTTP/1.1\r\nhost: ai\r\n{TIME_HEADER}: {}\r\n{MAC_HEADER}: {}\r\n\
                 content-length: 60000\r\n\r\npartial",
                now(),
                "0".repeat(64)
            )
        };
        let mut held = Vec::new();
        for _ in 0..MAX_BODY_READS {
            let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
            tcp.write_all(head().as_bytes()).await.unwrap();
            held.push(tcp);
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let status = |mut tcp: tokio::net::TcpStream| async move {
            tcp.write_all(head().as_bytes()).await.unwrap();
            let mut answer = [0u8; 12];
            tokio::time::timeout(Duration::from_secs(2), tcp.read_exact(&mut answer))
                .await
                .map(|r| r.map(|_| String::from_utf8_lossy(&answer).into_owned()))
        };
        let extra = tokio::net::TcpStream::connect(addr).await.unwrap();
        assert_eq!(
            status(extra).await.expect("refused at once").unwrap(),
            "HTTP/1.1 503"
        );
        // The senders go: their places come back.
        drop(held);
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        tcp.write_all(
            format!(
                "POST {PATH} HTTP/1.1\r\nhost: ai\r\n{TIME_HEADER}: {}\r\n{MAC_HEADER}: {}\r\n\
                 content-length: 2\r\n\r\n{{}}",
                now(),
                "0".repeat(64)
            )
            .as_bytes(),
        )
        .await
        .unwrap();
        let mut answer = [0u8; 12];
        tokio::time::timeout(Duration::from_secs(2), tcp.read_exact(&mut answer))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&answer, b"HTTP/1.1 401", "a whole body with a wrong MAC");
        server.abort();
    }
}
