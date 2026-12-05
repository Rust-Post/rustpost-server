//! The PKI relay (docs/crypto.md 4.7): OCSP answers, CRLs and issuer
//! certificates fetched for the webmail through the SSRF-guarded fetcher,
//! and cached. The server only moves bytes; the browser checks every
//! signature.

use crate::fetch::{FetchError, Request};
use crate::types::{PkiKind, PkiRequest, PkiResponse, RemoteStatus};
use crate::{Crypto, MAX_PKI_REQUESTS, Refusal, Result, asn1, unix_now};
use rp_mail::RateLimiter;
use rp_store::Account;
use rp_store::crypto::PkiCacheRecord;
use sha2::{Digest, Sha256};

const MAX_OCSP: usize = 64 * 1024;
const MAX_ISSUER: usize = 64 * 1024;
const MAX_CRL: usize = 4 * 1024 * 1024;
const MAX_TTL: i64 = 24 * 3600;
/// Without a nextUpdate, an answer is kept this long.
const DEFAULT_TTL: i64 = 3600;
const ISSUER_TTL: i64 = 7 * 86_400;

fn content_type(kind: PkiKind) -> &'static str {
    match kind {
        PkiKind::Ocsp => "application/ocsp-response",
        PkiKind::Crl => "application/pkix-crl",
        PkiKind::CaIssuers => "application/pkix-cert",
    }
}

fn cache_key(request: &PkiRequest) -> String {
    let mut hash = Sha256::new();
    hash.update(request.kind.as_str());
    hash.update([0]);
    hash.update(request.url.as_bytes());
    hash.update([0]);
    hash.update(request.body.as_deref().unwrap_or_default());
    hash.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// The first ASN.1 time after `skip` times in a sequence's children.
fn times(contents: &[u8]) -> Vec<i64> {
    asn1::children(contents)
        .unwrap_or_default()
        .iter()
        .filter_map(|t| crate::time::parse_asn1(t.tag, t.contents))
        .collect()
}

/// `nextUpdate` of a CRL: TBSCertList's second time.
fn crl_next_update(der: &[u8]) -> Option<i64> {
    let (list, _) = asn1::next(der)?;
    let tbs = asn1::children(list.contents)?.into_iter().next()?;
    times(tbs.contents).get(1).copied()
}

/// `nextUpdate` of the first SingleResponse of an OCSP answer.
fn ocsp_next_update(der: &[u8]) -> Option<i64> {
    // OCSPResponse { status, [0] { type, OCTET STRING BasicOCSPResponse } }
    let (response, _) = asn1::next(der)?;
    let parts = asn1::children(response.contents)?;
    let bytes = asn1::explicit0(parts.get(1)?)?;
    let inner = asn1::children(bytes.contents)?;
    let basic = asn1::octets(inner.get(1)?)?;
    let (basic, _) = asn1::next(&basic)?;
    let tbs = asn1::children(basic.contents)?.into_iter().next()?;
    // tbsResponseData { [0] version?, responderID, producedAt, responses }
    let fields = asn1::children(tbs.contents)?;
    let responses = fields.iter().find(|f| f.tag == asn1::SEQUENCE)?;
    let single = asn1::children(responses.contents)?.into_iter().next()?;
    // SingleResponse { certID, certStatus, thisUpdate, [0] nextUpdate? }
    let fields = asn1::children(single.contents)?;
    let next = fields.iter().find(|f| f.tag == asn1::CONTEXT_0)?;
    let time = asn1::explicit0(next)?;
    crate::time::parse_asn1(time.tag, time.contents)
}

fn expiry(kind: PkiKind, data: &[u8], now: i64) -> i64 {
    let next = match kind {
        PkiKind::Ocsp => ocsp_next_update(data),
        PkiKind::Crl => crl_next_update(data),
        PkiKind::CaIssuers => return now + ISSUER_TTL,
    };
    match next {
        Some(next) if next > now => next.min(now + MAX_TTL),
        Some(_) => now + 60,
        None => now + DEFAULT_TTL,
    }
}

impl Crypto {
    pub async fn pki_fetch(
        &self,
        actor: &Account,
        requests: Vec<PkiRequest>,
    ) -> Result<Vec<PkiResponse>> {
        if requests.is_empty() || requests.len() > MAX_PKI_REQUESTS {
            return Err(crate::CryptoError::Refused(Refusal::RequestTooLarge));
        }
        let mut out = Vec::with_capacity(requests.len());
        for request in requests {
            out.push(self.pki_one(actor, &request).await?);
        }
        Ok(out)
    }

    async fn pki_one(&self, actor: &Account, request: &PkiRequest) -> Result<PkiResponse> {
        let now = unix_now();
        let answer = |status, data: Option<Vec<u8>>| PkiResponse {
            status,
            content_type: data.as_ref().map(|_| content_type(request.kind).to_owned()),
            data,
        };
        let key = cache_key(request);
        if let Some(cached) = self.store.pki_cache(&key, now).await? {
            return Ok(answer(RemoteStatus::Found, cached.data));
        }
        if !self.limits.pki_hour.try_acquire(&actor.id.to_string(), 1) {
            return Ok(answer(RemoteStatus::RateLimited, None));
        }
        let (post, accept, max) = match request.kind {
            PkiKind::Ocsp => match &request.body {
                Some(body) => (
                    Some((body.clone(), "application/ocsp-request")),
                    "application/ocsp-response",
                    MAX_OCSP,
                ),
                None => return Ok(answer(RemoteStatus::Error, None)),
            },
            PkiKind::Crl => (None, "application/pkix-crl, */*", MAX_CRL),
            PkiKind::CaIssuers => (None, "application/pkix-cert, */*", MAX_ISSUER),
        };
        let fetched = self
            .fetcher
            .fetch(&Request {
                url: request.url.clone(),
                post,
                accept,
                max_size: max,
                https_only: false,
                follow_redirects: true,
            })
            .await;
        let response = match fetched {
            Ok(response) if response.status == 200 => response,
            Ok(_) => return Ok(answer(RemoteStatus::Error, None)),
            Err(FetchError::Forbidden(_)) => return Ok(answer(RemoteStatus::Forbidden, None)),
            Err(FetchError::TooLarge) => return Ok(answer(RemoteStatus::TooLarge, None)),
            Err(FetchError::RateLimited) => return Ok(answer(RemoteStatus::RateLimited, None)),
            Err(_) => return Ok(answer(RemoteStatus::Error, None)),
        };
        if request.kind == PkiKind::Ocsp
            && !response
                .content_type
                .as_deref()
                .is_some_and(|t| t.trim().eq_ignore_ascii_case("application/ocsp-response"))
        {
            return Ok(answer(RemoteStatus::Error, None));
        }
        self.store
            .put_pki_cache(PkiCacheRecord {
                key,
                kind: request.kind.as_str().to_owned(),
                status: "ok".into(),
                data: Some(response.body.clone()),
                fetched_at: now,
                expires_at: expiry(request.kind, &response.body, now),
            })
            .await?;
        Ok(answer(RemoteStatus::Found, Some(response.body)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A CRL whose TBS has thisUpdate and nextUpdate (structure only).
    fn crl(this: &[u8], next: &[u8]) -> Vec<u8> {
        let time = |t: &[u8]| [&[0x18, t.len() as u8][..], t].concat();
        let tbs_body = [
            &[0x30, 0x00][..], // signature algorithm (empty here)
            &[0x30, 0x00][..], // issuer
            &time(this),
            &time(next),
        ]
        .concat();
        let tbs = [&[0x30, tbs_body.len() as u8][..], &tbs_body].concat();
        let list = [&tbs[..], &[0x30, 0x00], &[0x03, 0x01, 0x00]].concat();
        [&[0x30, list.len() as u8][..], &list].concat()
    }

    #[test]
    fn next_update_bounds_the_cache() {
        let now = 1_793_491_200; // 2026-11-01
        let data = crl(b"20261101000000Z", b"20261101060000Z");
        assert_eq!(crl_next_update(&data), Some(now + 6 * 3600));
        assert_eq!(expiry(PkiKind::Crl, &data, now), now + 6 * 3600);
        let long = crl(b"20261101000000Z", b"20261201000000Z");
        assert_eq!(expiry(PkiKind::Crl, &long, now), now + MAX_TTL);
        assert_eq!(expiry(PkiKind::Crl, b"junk", now), now + DEFAULT_TTL);
        assert_eq!(expiry(PkiKind::CaIssuers, b"", now), now + ISSUER_TTL);
        assert_eq!(expiry(PkiKind::Ocsp, b"junk", now), now + DEFAULT_TTL);
        let a = PkiRequest {
            kind: PkiKind::Ocsp,
            url: "http://ocsp.ca.test/".into(),
            body: Some(vec![1]),
        };
        let b = PkiRequest {
            body: Some(vec![2]),
            ..a.clone()
        };
        assert_ne!(cache_key(&a), cache_key(&b));
    }
}
