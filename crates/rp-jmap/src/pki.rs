//! `CryptoPki/fetch` (docs/crypto.md sections 4.7 and 5.8): issuer
//! certificates, OCSP answers and CRLs fetched for the browser's S/MIME
//! validation. The server only moves bytes; the browser checks them.

use crate::crypto_api::{PkiKind, PkiRequest, RemoteStatus};
use crate::crypto_key::{decode_base64, method_error};
use crate::request::{Args, Ctx, MethodError, MethodResult};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde_json::{Value, json};

/// Requests per call (section 2.4).
pub(crate) const MAX_PKI_REQUESTS: usize = 10;
/// The longest URL accepted; CA URLs are short.
const MAX_URL: usize = 2048;

/// The per-request status of section 5.8. A URL the SSRF rules refuse is
/// reported by rp-crypto as `Disabled` (nothing was fetched on purpose).
fn status_name(status: RemoteStatus) -> &'static str {
    match status {
        RemoteStatus::Found | RemoteStatus::Cached => "ok",
        RemoteStatus::TooLarge => "tooLarge",
        RemoteStatus::RateLimited => "rateLimited",
        RemoteStatus::Disabled | RemoteStatus::Skipped => "forbidden",
        RemoteStatus::NotFound | RemoteStatus::Error => "error",
    }
}

fn parse_request(value: &Value) -> Result<(String, PkiRequest), MethodError> {
    let bad = |what: &str| MethodError::invalid(format!("each request needs {what}"));
    let Value::Object(request) = value else {
        return Err(bad("to be an object"));
    };
    if let Some(key) = request
        .keys()
        .find(|k| !["id", "kind", "url", "body"].contains(&k.as_str()))
    {
        return Err(MethodError::invalid(format!(
            "unknown request property {key}"
        )));
    }
    let id = request
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty() && id.len() <= 255)
        .ok_or_else(|| bad("an id"))?;
    let kind = match request.get("kind").and_then(Value::as_str) {
        Some("ocsp") => PkiKind::Ocsp,
        Some("crl") => PkiKind::Crl,
        Some("caIssuers") => PkiKind::CaIssuers,
        _ => return Err(bad("a kind: ocsp, crl or caIssuers")),
    };
    let url = request
        .get("url")
        .and_then(Value::as_str)
        .filter(|url| !url.is_empty() && url.len() <= MAX_URL)
        .ok_or_else(|| bad("a url"))?;
    let body = match request.get("body") {
        None | Some(Value::Null) => None,
        Some(Value::String(body)) if kind == PkiKind::Ocsp => {
            Some(decode_base64(body).ok_or_else(|| bad("a base64 body"))?)
        }
        Some(_) => return Err(bad("a base64 body, for OCSP only")),
    };
    if kind == PkiKind::Ocsp && body.is_none() {
        return Err(bad("an OCSP request body"));
    }
    Ok((
        id.to_owned(),
        PkiRequest {
            kind,
            url: url.to_owned(),
            body,
        },
    ))
}

pub(crate) async fn fetch(ctx: &Ctx<'_>, args: &Args) -> MethodResult {
    ctx.check_account(args)?;
    let requests = match args.get("requests") {
        Some(Value::Array(requests)) => requests,
        _ => return Err(MethodError::invalid("requests must be an array")),
    };
    if requests.len() > MAX_PKI_REQUESTS {
        return Err(MethodError::new(
            "requestTooLarge",
            format!("at most {MAX_PKI_REQUESTS} requests per CryptoPki/fetch"),
        ));
    }
    if requests.is_empty() {
        return Err(MethodError::invalid("at least one request is required"));
    }
    let parsed = requests
        .iter()
        .map(parse_request)
        .collect::<Result<Vec<_>, _>>()?;
    let (ids, requests): (Vec<String>, Vec<PkiRequest>) = parsed.into_iter().unzip();
    let responses = ctx
        .crypto()
        .pki_fetch(ctx.account, requests)
        .await
        .map_err(method_error)?;
    let list: Vec<Value> = ids
        .iter()
        .zip(&responses)
        .map(|(id, response)| {
            json!({
                "id": id,
                "status": status_name(response.status),
                "contentType": response.content_type,
                "data": response.data.as_ref().map(|data| STANDARD.encode(data)),
            })
        })
        .collect();
    Ok(json!({
        "accountId": ctx.account.id.to_string(),
        "list": list,
    }))
}
