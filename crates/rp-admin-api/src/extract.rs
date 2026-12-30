//! Request bodies and list queries, with errors the console can show next to
//! the field that caused them.

use crate::error::{ApiError, FieldError};
use axum::body::to_bytes;
use axum::extract::{FromRequest, FromRequestParts, Query, Request};
use axum::http::header;
use axum::http::request::Parts;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rp_mail::admin::ListQuery;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Deserializer};
use utoipa::IntoParams;

/// Admin requests are small; anything bigger is not one.
const MAX_BODY: usize = 64 * 1024;
/// Three images of 256 KiB in base64, and the texts around them.
const MAX_LARGE_BODY: usize = 1536 * 1024;
const DEFAULT_LIMIT: u32 = 50;
const MAX_LIMIT: u32 = 500;
const MAX_QUERY_CHARS: usize = 256;

/// A JSON body. Not JSON at all is 400; JSON of the wrong shape is 422 with
/// the offending field.
pub struct JsonBody<T>(pub T);

impl<S, T> FromRequest<S> for JsonBody<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(request: Request, _state: &S) -> Result<Self, ApiError> {
        json_body(request, MAX_BODY).await.map(Self)
    }
}

/// As [`JsonBody`], for the requests that carry images. The body is read
/// before the handler runs, so its size counts for any signed-in admin.
pub struct LargeJsonBody<T>(pub T);

impl<S, T> FromRequest<S> for LargeJsonBody<T>
where
    S: Send + Sync,
    T: DeserializeOwned,
{
    type Rejection = ApiError;

    async fn from_request(request: Request, _state: &S) -> Result<Self, ApiError> {
        json_body(request, MAX_LARGE_BODY).await.map(Self)
    }
}

async fn json_body<T: DeserializeOwned>(request: Request, limit: usize) -> Result<T, ApiError> {
    if !is_json(request.headers()) {
        return Err(ApiError::bad_request("Expected a JSON body"));
    }
    let bytes = to_bytes(request.into_body(), limit)
        .await
        .map_err(|_| ApiError::too_large())?;
    parse(&bytes)
}

/// A JSON body that may be left out: no body at all is `T::default()`.
pub struct OptionalJsonBody<T>(pub T);

impl<S, T> FromRequest<S> for OptionalJsonBody<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Default,
{
    type Rejection = ApiError;

    async fn from_request(request: Request, _state: &S) -> Result<Self, ApiError> {
        let (parts, body) = request.into_parts();
        let bytes = to_bytes(body, MAX_BODY)
            .await
            .map_err(|_| ApiError::too_large())?;
        if bytes.iter().all(u8::is_ascii_whitespace) {
            return Ok(Self(T::default()));
        }
        if !is_json(&parts.headers) {
            return Err(ApiError::bad_request("Expected a JSON body"));
        }
        parse(&bytes).map(Self)
    }
}

fn is_json(headers: &header::HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("application/json"))
}

fn parse<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, ApiError> {
    let mut deserializer = serde_json::Deserializer::from_slice(bytes);
    let value = serde_path_to_error::deserialize(&mut deserializer).map_err(|error| {
        let path = error.path().to_string();
        let inner = error.into_inner();
        if inner.classify() != serde_json::error::Category::Data {
            return ApiError::bad_request("Expected a JSON body");
        }
        // serde reports a missing field against the object that lacks it.
        let message = inner.to_string();
        let missing = message
            .strip_prefix("missing field `")
            .and_then(|rest| rest.split('`').next());
        let at_root = path == ".";
        match missing {
            Some(name) if at_root => ApiError::field(name, "value.required"),
            Some(name) => ApiError::field(&format!("{path}.{name}"), "value.required"),
            None if at_root => ApiError::bad_request("Expected a JSON object"),
            None => ApiError::field(&path, "value.invalid"),
        }
    })?;
    deserializer
        .end()
        .map_err(|_| ApiError::bad_request("Expected a JSON body"))?;
    Ok(value)
}

/// For PATCH: an absent field is `None`, an explicit `null` is
/// `Some(None)`.
pub fn double_option<'de, D, T>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer).map(Some)
}

/// The query of every list.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct ListParams {
    /// Case-insensitive substring.
    pub q: Option<String>,
    /// Page size, 1 to 500 (larger values count as 500). Default 50.
    #[param(value_type = Option<u32>, minimum = 1, maximum = 500)]
    pub limit: Option<String>,
    /// `nextCursor` of the previous page.
    pub cursor: Option<String>,
}

/// The list query plus a domain filter, for users and aliases.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct DomainListParams {
    /// Only items in this domain.
    pub domain: Option<String>,
    /// Case-insensitive substring.
    pub q: Option<String>,
    /// Page size, 1 to 500 (larger values count as 500). Default 50.
    #[param(value_type = Option<u32>, minimum = 1, maximum = 500)]
    pub limit: Option<String>,
    /// `nextCursor` of the previous page.
    pub cursor: Option<String>,
}

impl DomainListParams {
    pub fn split(self) -> (Option<String>, ListParams) {
        let list = ListParams {
            q: self.q,
            limit: self.limit,
            cursor: self.cursor,
        };
        (self.domain.filter(|d| !d.trim().is_empty()), list)
    }
}

/// The users list query: the domain list query plus the directory filter.
#[derive(Debug, Default, Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct UserListParams {
    /// Only users in this domain.
    pub domain: Option<String>,
    /// Case-insensitive substring.
    pub q: Option<String>,
    /// `hidden`: only users hidden from the directory; `visible`: only
    /// users shown in it.
    #[param(value_type = Option<String>, pattern = "^(hidden|visible)$")]
    pub directory: Option<String>,
    /// Page size, 1 to 500 (larger values count as 500). Default 50.
    #[param(value_type = Option<u32>, minimum = 1, maximum = 500)]
    pub limit: Option<String>,
    /// `nextCursor` of the previous page.
    pub cursor: Option<String>,
}

impl UserListParams {
    /// The domain, the list query (with `hidden` set) and its errors.
    pub fn split(self) -> Result<(Option<String>, ListQuery), ApiError> {
        let hidden = match self.directory.as_deref().map(str::trim) {
            None | Some("") => None,
            Some("hidden") => Some(true),
            Some("visible") => Some(false),
            Some(_) => {
                return Err(ApiError::invalid(vec![FieldError::new(
                    "directory",
                    "value.invalid",
                )]));
            }
        };
        let (domain, list) = DomainListParams {
            domain: self.domain,
            q: self.q,
            limit: self.limit,
            cursor: self.cursor,
        }
        .split();
        let mut query = list.query()?;
        query.hidden = hidden;
        Ok((domain, query))
    }
}

/// A query string that failed to parse is a 400, like a body that is not
/// JSON.
pub struct Params<T>(pub T);

impl<S, T> FromRequestParts<S> for Params<T>
where
    S: Send + Sync,
    T: DeserializeOwned + Send,
{
    type Rejection = ApiError;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, ApiError> {
        Query::<T>::from_request_parts(parts, state)
            .await
            .map(|Query(value)| Self(value))
            .map_err(|_| ApiError::bad_request("Invalid query string"))
    }
}

impl ListParams {
    /// The store query, with `domains` still to fill in.
    pub fn query(self) -> Result<ListQuery, ApiError> {
        let mut errors = Vec::new();
        let limit = match self.limit.as_deref().map(str::trim) {
            None | Some("") => DEFAULT_LIMIT,
            Some(raw) => match raw.parse::<u64>() {
                Ok(0) | Err(_) => {
                    errors.push(FieldError::new("limit", "value.invalid"));
                    DEFAULT_LIMIT
                }
                Ok(n) => n.min(u64::from(MAX_LIMIT)) as u32,
            },
        };
        let after = match self.cursor.as_deref().filter(|c| !c.is_empty()) {
            None => None,
            Some(cursor) => {
                let decoded = URL_SAFE_NO_PAD
                    .decode(cursor)
                    .ok()
                    .and_then(|bytes| String::from_utf8(bytes).ok());
                if decoded.is_none() {
                    errors.push(FieldError::new("cursor", "value.invalid"));
                }
                decoded
            }
        };
        let q = self
            .q
            .map(|q| q.trim().to_owned())
            .filter(|q| !q.is_empty());
        if q.as_ref()
            .is_some_and(|q| q.chars().count() > MAX_QUERY_CHARS)
        {
            errors.push(FieldError::new("q", "value.invalid"));
        }
        if !errors.is_empty() {
            return Err(ApiError::invalid(errors));
        }
        Ok(ListQuery {
            domains: None,
            q,
            after,
            limit,
            hidden: None,
        })
    }
}

/// Cursors are opaque to clients: the last key of a page, base64url.
pub fn cursor(next: Option<String>) -> Option<String> {
    next.map(|key| URL_SAFE_NO_PAD.encode(key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase")]
    #[allow(dead_code)]
    struct Body {
        address: String,
        quota_bytes: Option<u64>,
        grants: Option<Vec<Inner>>,
    }

    #[derive(Debug, Deserialize)]
    #[allow(dead_code)]
    struct Inner {
        role: String,
    }

    fn fails(json: &str) -> (u16, Option<Vec<FieldError>>) {
        let error = parse::<Body>(json.as_bytes()).unwrap_err();
        let problem = error.problem();
        (problem.status, problem.errors.clone())
    }

    #[test]
    fn body_errors_name_the_field() {
        assert!(parse::<Body>(br#"{"address": "a", "extra": 1}"#).is_ok());
        assert_eq!(
            fails(r#"{"quotaBytes": 1}"#),
            (
                422,
                Some(vec![FieldError::new("address", "value.required")])
            )
        );
        assert_eq!(
            fails(r#"{"address": "a", "quotaBytes": -1}"#),
            (
                422,
                Some(vec![FieldError::new("quotaBytes", "value.invalid")])
            )
        );
        assert_eq!(
            fails(r#"{"address": "a", "grants": [{}]}"#),
            (
                422,
                Some(vec![FieldError::new("grants[0].role", "value.required")])
            )
        );
        assert_eq!(fails("{"), (400, None));
        assert_eq!(fails("[]"), (400, None));
        assert_eq!(fails(r#"{"address": "a"} x"#), (400, None));
    }

    #[test]
    fn list_params_are_checked() {
        let query = ListParams::default().query().unwrap();
        assert_eq!((query.limit, query.after, query.q), (50, None, None));
        let query = ListParams {
            q: Some("  Ana ".into()),
            limit: Some("9999".into()),
            cursor: cursor(Some("ana@example.org".into())),
        }
        .query()
        .unwrap();
        assert_eq!(query.limit, 500);
        assert_eq!(query.q.as_deref(), Some("Ana"));
        assert_eq!(query.after.as_deref(), Some("ana@example.org"));

        let error = ListParams {
            q: None,
            limit: Some("0".into()),
            cursor: Some("!!".into()),
        }
        .query()
        .unwrap_err();
        assert_eq!(
            error.problem().errors.clone().unwrap(),
            [
                FieldError::new("limit", "value.invalid"),
                FieldError::new("cursor", "value.invalid")
            ]
        );
    }
}
