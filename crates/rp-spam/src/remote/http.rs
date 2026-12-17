//! The real network of [`super::Dispatcher`]: one pooled HTTPS (or HTTP)
//! client to the AI nodes' internal endpoint.
//!
//! It never follows redirects and never uses a proxy (the text must go to
//! the configured node and nowhere else), reads at most
//! [`MAX_ANSWER_BYTES`], and takes an answer only when its MAC verifies
//! over this request's MAC. Certificates are checked as for any HTTPS
//! client: the URL must name a host the AI node's certificate covers.

use super::serve::{MAC_HEADER, TIME_HEADER};
use super::{
    Answer, CallError, MAX_ANSWER_BYTES, PATH, Question, Transport, answer_mac, hex, request_mac,
    same, unhex,
};
use crate::engine::BoxFuture;
use std::time::Duration;

pub struct HttpTransport {
    urls: Vec<url::Url>,
    key: [u8; 32],
    client: reqwest::Client,
}

/// The endpoint of an AI node configured as `base`
/// (`https://ai1.example.net:8091`), or why it cannot be used.
pub fn endpoint(base: &str) -> Result<url::Url, String> {
    let url = crate::rspamd::endpoint(base, PATH.trim_start_matches('/'))
        .map_err(|e| e.to_string().replace("the Rspamd URL", "the AI node URL"))?;
    if url.query().is_some() || url.fragment().is_some() {
        return Err("the AI node URL cannot have a query or a fragment".into());
    }
    Ok(url)
}

impl HttpTransport {
    /// `bases` as in the bootstrap config; `key` is [`super::key`] of the
    /// installation secret.
    pub fn new(bases: &[String], key: [u8; 32]) -> Result<Self, String> {
        let urls = bases
            .iter()
            .map(|base| endpoint(base).map_err(|why| format!("{base}: {why}")))
            .collect::<Result<Vec<_>, _>>()?;
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            // Shorter than the server's 30 s for an idle connection, so a
            // pooled connection is not reused as the server closes it.
            .pool_idle_timeout(Duration::from_secs(20))
            .user_agent(concat!("RustPost/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|e| format!("building the HTTP client: {e}"))?;
        Ok(Self { urls, key, client })
    }

    async fn send(
        &self,
        node: usize,
        question: &Question,
        limit: Duration,
    ) -> Result<Answer, CallError> {
        let url = self
            .urls
            .get(node)
            .ok_or_else(|| CallError::Request("no such node".into()))?
            .clone();
        let body = serde_json::to_vec(question).map_err(|e| CallError::Request(e.to_string()))?;
        let time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let mac = request_mac(&self.key, time, PATH, &body);
        let mut response = self
            .client
            .post(url)
            .timeout(limit)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .header(TIME_HEADER, time.to_string())
            .header(MAC_HEADER, hex(&mac))
            .body(body)
            .send()
            .await
            .map_err(|e| classify(&e))?;
        let status = response.status().as_u16();
        if status != 200 {
            return Err(CallError::Status(status));
        }
        let given = response
            .headers()
            .get(MAC_HEADER)
            .and_then(|v| v.to_str().ok())
            .and_then(unhex);
        if response
            .content_length()
            .is_some_and(|n| n > MAX_ANSWER_BYTES as u64)
        {
            return Err(CallError::TooLarge);
        }
        let mut answer = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|e| classify(&e))? {
            if answer.len() + chunk.len() > MAX_ANSWER_BYTES {
                return Err(CallError::TooLarge);
            }
            answer.extend_from_slice(&chunk);
        }
        let expected = answer_mac(&self.key, &mac, &answer);
        if !given.is_some_and(|given| same(&given, &expected)) {
            return Err(CallError::Unverified);
        }
        let answer: Answer = serde_json::from_slice(&answer).map_err(|_| CallError::Malformed)?;
        if !answer.valid() {
            return Err(CallError::Malformed);
        }
        Ok(answer)
    }
}

fn classify(error: &reqwest::Error) -> CallError {
    if error.is_timeout() {
        CallError::Timeout
    } else if error.is_connect() {
        CallError::Connect(cause(error))
    } else {
        CallError::Request(cause(error))
    }
}

/// The innermost causes of a client error (a refused connection, a
/// certificate for another name), short. reqwest's errors name the URL,
/// never the body.
fn cause(error: &reqwest::Error) -> String {
    let mut causes = Vec::new();
    let mut source = std::error::Error::source(error);
    while let Some(error) = source {
        causes.push(error.to_string());
        source = error.source();
    }
    let text = causes.last().cloned().unwrap_or_default();
    crate::url::cut(&text, 200)
        .chars()
        .filter(|c| !c.is_control())
        .collect()
}

impl Transport for HttpTransport {
    fn call<'a>(
        &'a self,
        node: usize,
        question: &'a Question,
        limit: Duration,
    ) -> BoxFuture<'a, Result<Answer, CallError>> {
        Box::pin(self.send(node, question, limit))
    }
}
