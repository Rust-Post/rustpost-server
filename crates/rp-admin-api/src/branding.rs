//! The "Branding" section of docs/admin-api.md (docs/branding.md): the
//! look of the web apps, read and saved whole by compare-and-set on its
//! revision. Validation lives in `rp_mail::branding`.

use crate::Admin;
use crate::auth::Authz;
use crate::error::{ApiError, FieldError, Problem};
use crate::extract::{LargeJsonBody, double_option};
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use rp_mail::branding::{BrandingChange, BrandingError, ImageChange, Slot, image_url};
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

type Result<T> = std::result::Result<T, ApiError>;

const CSRF_DESCRIPTION: &str = "Must be `1` on every request that changes state.";

/// One of the images, as the pages load it.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct BrandingImage {
    /// A path of this server, readable without a session.
    #[schema(example = "/api/branding/logo/9f86d081884c7d65")]
    pub url: String,
    pub width: i32,
    pub height: i32,
}

/// The look of the webmail and the console. What is null is RustPost's own.
#[derive(Debug, Serialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct Branding {
    pub name: Option<String>,
    /// The colour the palette is built from.
    #[schema(example = "#1a6bb8")]
    pub primary_color: Option<String>,
    /// The colour of selections and secondary parts; null derives it from
    /// the primary one.
    pub accent_color: Option<String>,
    pub logo: Option<BrandingImage>,
    /// For the dark theme; null shows `logo` there on a light plate.
    pub logo_dark: Option<BrandingImage>,
    /// The square symbol: small places and the browser's tab.
    pub icon: Option<BrandingImage>,
    /// 0 until the first save; send it back as `expectedRevision`.
    pub revision: i64,
    /// When it was last saved (RFC 3339); null before the first save.
    pub updated_at: Option<String>,
}

impl From<rp_store::BrandingRecord> for Branding {
    fn from(r: rp_store::BrandingRecord) -> Self {
        let image = |slot: Slot| {
            r.images
                .iter()
                .find(|i| i.slot == slot.as_str())
                .map(|i| BrandingImage {
                    url: image_url(i),
                    width: i.width,
                    height: i.height,
                })
        };
        Self {
            logo: image(Slot::Logo),
            logo_dark: image(Slot::LogoDark),
            icon: image(Slot::Icon),
            name: r.name,
            primary_color: r.primary_color,
            accent_color: r.accent_color,
            revision: r.revision,
            updated_at: (r.revision > 0).then(|| crate::model::timestamp(r.updated_at)),
        }
    }
}

/// The whole branding, saved only if it is still at `expectedRevision`.
/// The texts replace the stored ones (left out is null); an image left out
/// stays as it is, null removes it, and a string replaces it.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct UpdateBranding {
    /// Trimmed; at most 60 characters, none of them a control character.
    /// Blank is null.
    #[serde(default)]
    pub name: Option<String>,
    /// `#rrggbb`.
    #[serde(default)]
    pub primary_color: Option<String>,
    /// `#rrggbb`.
    #[serde(default)]
    pub accent_color: Option<String>,
    /// A PNG in base64, at most 256 KiB and 2048 pixels a side.
    #[serde(default, deserialize_with = "double_option")]
    #[schema(value_type = Option<String>)]
    pub logo: Option<Option<String>>,
    /// As `logo`.
    #[serde(default, deserialize_with = "double_option")]
    #[schema(value_type = Option<String>)]
    pub logo_dark: Option<Option<String>>,
    /// As `logo`.
    #[serde(default, deserialize_with = "double_option")]
    #[schema(value_type = Option<String>)]
    pub icon: Option<Option<String>>,
    /// The `revision` the change was made from.
    pub expected_revision: u64,
}

impl From<BrandingError> for ApiError {
    fn from(error: BrandingError) -> Self {
        let field = |name: &str, code: &str| ApiError::invalid(vec![FieldError::new(name, code)]);
        match error {
            BrandingError::Invalid(name) => field(name, "value.invalid"),
            BrandingError::NotPng(name) => field(name, "image.invalid"),
            BrandingError::TooLarge(name) => field(name, "image.too_large"),
            BrandingError::Changed => ApiError::new(
                StatusCode::CONFLICT,
                "branding.changed",
                "The branding changed since it was read; read it again",
            ),
            BrandingError::Mail(error) => ApiError::server(error),
        }
    }
}

fn image_change(field: &str, value: Option<Option<String>>) -> Result<ImageChange> {
    match value {
        None => Ok(ImageChange::Keep),
        Some(None) => Ok(ImageChange::Remove),
        Some(Some(encoded)) => STANDARD
            .decode(encoded)
            .map(ImageChange::Put)
            .map_err(|_| ApiError::field(field, "image.invalid")),
    }
}

/// The look of the web apps (server_admin).
#[utoipa::path(
    get, path = "/api/admin/branding", tag = "branding",
    responses(
        (status = 200, body = Branding),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
    )
)]
pub async fn get_branding(State(admin): State<Admin>, authz: Authz) -> Result<Json<Branding>> {
    authz.require_server_admin()?;
    let branding = admin.mail.branding().await.map_err(ApiError::server)?;
    Ok(Json(branding.into()))
}

/// Replaces the look of the web apps (server_admin), if nobody saved it
/// since `expectedRevision`. Pages show it when they are next loaded.
#[utoipa::path(
    put, path = "/api/admin/branding", tag = "branding",
    params(("X-RustPost-Request" = String, Header, description = CSRF_DESCRIPTION)),
    request_body = UpdateBranding,
    responses(
        (status = 200, body = Branding),
        (status = 401, description = "`auth.required`", body = Problem,
         content_type = "application/problem+json"),
        (status = 403, description = "`admin.forbidden`", body = Problem,
         content_type = "application/problem+json"),
        (status = 409, description = "`branding.changed`: saved by someone else since \
         `expectedRevision`", body = Problem, content_type = "application/problem+json"),
        (status = 413, description = "`request.invalid`: a body over 1.5 MiB", body = Problem,
         content_type = "application/problem+json"),
        (status = 422, description = "`request.invalid` with `value.invalid` (`name`, a \
         colour), `image.invalid` (not a PNG in base64) or `image.too_large`",
         body = Problem, content_type = "application/problem+json"),
    )
)]
pub async fn update_branding(
    State(admin): State<Admin>,
    authz: Authz,
    body: std::result::Result<LargeJsonBody<UpdateBranding>, ApiError>,
) -> Result<Json<Branding>> {
    authz.require_server_admin()?;
    let LargeJsonBody(body) = body?;
    let change = BrandingChange {
        name: body.name,
        primary_color: body.primary_color,
        accent_color: body.accent_color,
        logo: image_change("logo", body.logo)?,
        logo_dark: image_change("logoDark", body.logo_dark)?,
        icon: image_change("icon", body.icon)?,
        expected_revision: i64::try_from(body.expected_revision).unwrap_or(i64::MAX),
    };
    Ok(Json(admin.mail.update_branding(change).await?.into()))
}
