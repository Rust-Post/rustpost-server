//! Fetches MTA-STS policy files for the queue (RFC 8461, section 3.3;
//! docs/mta-sts.md), with the HTTPS client that also looks keys up: the
//! destination domain is whatever a user wrote after the `@`, so the same
//! SSRF rules apply.

use async_trait::async_trait;
use rp_crypto::fetch::{Fetcher, MTA_STS_USER_AGENT, Request, Resolve, Response};
use rp_queue::sts::MAX_POLICY_SIZE;
use std::sync::Arc;

pub struct HttpsPolicies(Fetcher);

impl HttpsPolicies {
    /// Certificates are checked against the built-in web roots. Loopback,
    /// private and reserved addresses are never fetched from.
    pub fn new(resolver: Arc<dyn Resolve>) -> anyhow::Result<Self> {
        let fetcher = Fetcher::new(resolver, &[], false)?.with_user_agent(MTA_STS_USER_AGENT);
        Ok(Self(fetcher))
    }
}

/// Where a domain's policy lives.
fn policy_url(domain: &str) -> String {
    format!("https://mta-sts.{domain}/.well-known/mta-sts.txt")
}

/// The policy text of an answer: only a 200 of type `text/plain` has one.
/// A redirect is not followed and so is not a policy either.
fn policy_text(response: Response) -> Result<String, String> {
    if response.status != 200 {
        return Err(format!("HTTP status {}", response.status));
    }
    let media_type = response
        .content_type
        .as_deref()
        .and_then(|value| value.split(';').next())
        .map(|value| value.trim().to_ascii_lowercase());
    if media_type.as_deref() != Some("text/plain") {
        let found = response.content_type.as_deref().unwrap_or("none");
        return Err(format!("content type is {found}, not text/plain"));
    }
    String::from_utf8(response.body).map_err(|_| "the policy is not text".to_owned())
}

#[async_trait]
impl rp_queue::PolicyFetch for HttpsPolicies {
    async fn fetch(&self, domain: &str) -> Result<String, String> {
        let request = Request {
            url: policy_url(domain),
            post: None,
            accept: "text/plain",
            max_size: MAX_POLICY_SIZE,
            https_only: true,
            follow_redirects: false,
        };
        let response = self.0.fetch(&request).await.map_err(|e| e.to_string())?;
        policy_text(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(status: u16, content_type: Option<&str>, body: &[u8]) -> Response {
        Response {
            status,
            content_type: content_type.map(str::to_owned),
            body: body.to_vec(),
        }
    }

    #[test]
    fn only_a_plain_text_200_is_a_policy() {
        assert_eq!(
            policy_url("example.com"),
            "https://mta-sts.example.com/.well-known/mta-sts.txt"
        );
        let text = policy_text(response(
            200,
            Some("Text/Plain; charset=utf-8"),
            b"version: STSv1",
        ));
        assert_eq!(text.unwrap(), "version: STSv1");
        // A redirect, an error page, a web page, no type, bytes.
        assert!(policy_text(response(302, None, b"")).is_err());
        assert!(policy_text(response(404, Some("text/plain"), b"no")).is_err());
        assert!(policy_text(response(200, Some("text/html"), b"<html>")).is_err());
        assert!(policy_text(response(200, None, b"version: STSv1")).is_err());
        assert!(policy_text(response(200, Some("text/plain"), &[0xff, 0xfe])).is_err());
    }
}
