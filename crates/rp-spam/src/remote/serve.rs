//! The AI node's side of the protocol (module rule 10), without HTTP: the
//! checks a request must pass and the signed answer. `rp-http` serves it on
//! the internal listener (`[classify] listen`).
//!
//! 1. A body larger than [`MAX_REQUEST_BYTES`] is refused (413) before it
//!    is read further.
//! 2. A request without the time and MAC headers, or with a time further
//!    than [`MAX_SKEW_SECS`] from this node's clock, is refused (401)
//!    before its body is read ([`precheck`]); one whose MAC does not verify
//!    (compared in constant time) before its body is parsed.
//! 3. An authenticated request that is not a [`Question`], or asks for
//!    more than [`MAX_TOKENS`] tokens, is refused (400).
//! 4. Every answer to an authenticated request is signed over the
//!    request's MAC, so the client takes no answer meant for another
//!    request.

use super::{
    Answer, MAX_REQUEST_BYTES, MAX_SKEW_SECS, MAX_TOKENS, PATH, Question, answer_mac, hex,
    request_mac, same, unhex,
};

/// The header with the request's time, Unix seconds.
pub const TIME_HEADER: &str = "x-rustpost-time";
/// The header with the request's or the answer's MAC, hex.
pub const MAC_HEADER: &str = "x-rustpost-mac";

/// Why a request is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Unauthenticated,
    TooLarge,
    Malformed,
}

impl Refusal {
    pub fn status(self) -> u16 {
        match self {
            Refusal::Unauthenticated => 401,
            Refusal::TooLarge => 413,
            Refusal::Malformed => 400,
        }
    }
}

/// A request that passed rules 1-3.
pub struct Verified {
    pub mac: [u8; 32],
    pub question: Question,
}

/// The headers' part of rule 2, before the body is read: the time and
/// the MAC's form. Returns them.
pub fn precheck(
    now: i64,
    time: Option<&str>,
    mac: Option<&str>,
) -> Result<(i64, [u8; 32]), Refusal> {
    let (Some(time), Some(mac)) = (time, mac) else {
        return Err(Refusal::Unauthenticated);
    };
    let Ok(time) = time.trim().parse::<i64>() else {
        return Err(Refusal::Unauthenticated);
    };
    if now.abs_diff(time) > MAX_SKEW_SECS.unsigned_abs() {
        return Err(Refusal::Unauthenticated);
    }
    let Some(given) = unhex(mac.trim()) else {
        return Err(Refusal::Unauthenticated);
    };
    Ok((time, given))
}

/// Checks one request (rules 1-3). `now` is Unix seconds.
pub fn verify(
    key: &[u8; 32],
    now: i64,
    time: Option<&str>,
    mac: Option<&str>,
    body: &[u8],
) -> Result<Verified, Refusal> {
    if body.len() > MAX_REQUEST_BYTES {
        return Err(Refusal::TooLarge);
    }
    let (time, given) = precheck(now, time, mac)?;
    let expected = request_mac(key, time, PATH, body);
    if !same(&given, &expected) {
        return Err(Refusal::Unauthenticated);
    }
    let question: Question = serde_json::from_slice(body).map_err(|_| Refusal::Malformed)?;
    if question.max_tokens == 0 || question.max_tokens > MAX_TOKENS {
        return Err(Refusal::Malformed);
    }
    Ok(Verified {
        mac: given,
        question,
    })
}

/// The body and the MAC header of the answer (rule 4).
pub fn sign(key: &[u8; 32], request: &[u8; 32], answer: &Answer) -> (Vec<u8>, String) {
    let body = serde_json::to_vec(answer).unwrap_or_default();
    let mac = hex(&answer_mac(key, request, &body));
    (body, mac)
}
