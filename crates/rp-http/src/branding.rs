//! The look of the web apps (docs/branding.md) as pages get it: a `meta`
//! element in `index.html`, so that the first paint already has it, and
//! the images, which the sign-in page needs without a session.

use crate::App;
use crate::problem::Problem;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use rp_mail::Mail;
use rp_mail::branding::{Slot, image_url};
use serde_json::{Map, Value, json};
use std::time::Duration;

/// A page waits this long for the database, and then goes out with
/// RustPost's own look: it must load while the database is in trouble.
const READ_TIMEOUT: Duration = Duration::from_secs(2);

/// The `meta` element for the stored branding, or nothing when there is
/// none or it cannot be read.
pub async fn meta(mail: &Mail) -> String {
    let record = match tokio::time::timeout(READ_TIMEOUT, mail.branding()).await {
        Ok(Ok(record)) => record,
        Ok(Err(error)) => {
            tracing::warn!(%error, "could not read the branding");
            return String::new();
        }
        Err(_) => {
            tracing::warn!("reading the branding took too long");
            return String::new();
        }
    };
    let mut fields = Map::new();
    for (key, value) in [
        ("name", record.name),
        ("primaryColor", record.primary_color),
        ("accentColor", record.accent_color),
    ] {
        if let Some(value) = value {
            fields.insert(key.into(), value.into());
        }
    }
    for image in &record.images {
        let value =
            json!({ "url": image_url(image), "width": image.width, "height": image.height });
        fields.insert(image.slot.clone(), value);
    }
    if fields.is_empty() {
        return String::new();
    }
    let content = Value::Object(fields)
        .to_string()
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    format!("<meta name=\"rustpost-branding\" content=\"{content}\" />")
}

/// `GET /api/branding/{slot}/{hash}`. The hash names the content, so the
/// answer to the current one may be kept for good. A page loaded before
/// the image changed asks for the old hash and gets the current image,
/// which must not be kept under that name.
pub async fn image(State(app): State<App>, Path((slot, hash)): Path<(String, String)>) -> Response {
    let Some(slot) = Slot::parse(&slot) else {
        return Problem::not_found().into_response();
    };
    let image = match app.mail.branding_image(slot).await {
        Ok(Some(image)) => image,
        Ok(None) => return Problem::not_found().into_response(),
        Err(error) => return Problem::server_error(error).into_response(),
    };
    let cache = if image.info.hash == hash {
        "public, max-age=31536000, immutable"
    } else {
        "no-store"
    };
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, HeaderValue::from_static("image/png")),
            (header::CACHE_CONTROL, HeaderValue::from_static(cache)),
        ],
        Body::from(image.png),
    )
        .into_response()
}
