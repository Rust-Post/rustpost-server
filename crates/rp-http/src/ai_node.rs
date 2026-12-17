//! The internal endpoint of an AI node (docs/classify.md 1): nodes without
//! models send it the text of a message and get the phishing model's
//! score.
//!
//! It is served only on its own listener (`[classify] listen`), never on
//! the public HTTP listener, and only by a node that holds the models. The
//! protocol's checks are `rp_spam::remote::serve`'s:
//!
//! 1. The body is read up to `MAX_REQUEST_BYTES` and no further (413).
//! 2. Requests without a valid MAC of the key derived from the
//!    installation secret, or with a time too far from this node's clock,
//!    are refused (401) before the body is parsed.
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
use rp_spam::remote::serve::{MAC_HEADER, TIME_HEADER, sign, verify};
use rp_spam::remote::{Answer, MAX_REQUEST_BYTES, PATH};
use std::sync::Arc;

#[derive(Clone)]
struct Node {
    spam: Arc<SpamRuntime>,
    classify: Arc<ClassifyRuntime>,
    key: [u8; 32],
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
    })
}

fn refused(status: u16) -> Response {
    StatusCode::from_u16(status)
        .unwrap_or(StatusCode::BAD_REQUEST)
        .into_response()
}

async fn phishing(State(node): State<Node>, headers: HeaderMap, body: Body) -> Response {
    // Rule 1: a body past the limit is not read.
    let Ok(body) = to_bytes(body, MAX_REQUEST_BYTES).await else {
        return refused(413);
    };
    let text = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    // Rule 2.
    let verified = match verify(&node.key, now, text(TIME_HEADER), text(MAC_HEADER), &body) {
        Ok(verified) => verified,
        Err(refusal) => return refused(refusal.status()),
    };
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
        // Too large, whatever the headers say.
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
        let server = tokio::spawn(crate::serve_router(listener, router, None, 16));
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
                    .score(&question, Duration::from_secs(5), Purpose::Delivery, 1)
                    .await
            }
        };
        let score = ask(secret).await.unwrap();
        assert!((score.fraud - 0.97).abs() < 1e-6);
        let error = ask([6u8; 32]).await.unwrap_err();
        assert!(error.contains("signature was refused"), "{error}");
        server.abort();
    }
}
