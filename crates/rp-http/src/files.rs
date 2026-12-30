//! The built files of the webmail (at `/`) and the admin console (at
//! `/admin/`). Paths from the request never reach the filesystem as they
//! are: each segment is decoded and checked on its own, and the resolved file
//! must still be inside the root after symlinks.

use crate::branding;
use crate::problem::Problem;
use axum::body::Body;
use axum::http::{HeaderValue, Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use percent_encoding::percent_decode_str;
use rp_mail::Mail;
use std::path::{Component, Path, PathBuf};

const NONCE_MARK: &str = "__CSP_NONCE__";

/// What `/robots.txt` says unless the webmail build brings its own. A mail
/// server has nothing for a search engine: its pages are a sign-in form and
/// people's mail.
pub const ROBOTS_TXT: &str = "User-agent: *\nDisallow: /\n";

/// Prefixes that belong to the API. A typo there must be a 404, not the
/// webmail's page.
const RESERVED: [&str; 4] = ["api", "jmap", "dav", ".well-known"];

/// The first path segment of the admin console.
const ADMIN_PREFIX: &str = "admin";

/// The two single-page apps. Each has its own root and the same rules.
#[derive(Clone, Copy)]
pub struct Roots<'a> {
    pub web: Option<&'a Path>,
    pub admin: Option<&'a Path>,
    /// Where the look of the pages is stored; the setup wizard has none.
    pub mail: Option<&'a Mail>,
}

/// The policy of `index.html`. `'wasm-unsafe-eval'` lets the scripts it
/// already allows compile WebAssembly (OpenPGP.js's Argon2) and nothing
/// else; `worker-src` admits the crypto Worker (docs/crypto.md 8.6).
pub fn csp(nonce: &str) -> String {
    format!(
        "default-src 'self'; script-src 'self' 'nonce-{nonce}' 'wasm-unsafe-eval'; \
         style-src 'self' 'nonce-{nonce}'; style-src-attr 'unsafe-inline'; \
         img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; \
         frame-src 'self' blob:; worker-src 'self'; object-src 'none'; base-uri 'none'; \
         frame-ancestors 'none'; form-action 'self'"
    )
}

/// The policy sent with every built script: a browser applies it to a
/// Worker started from that script and ignores it for a classic one.
pub const WORKER_CSP: &str = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; \
     connect-src 'self'";

/// Splits and decodes a request path. Fails on anything that could name
/// something other than a plain entry below the root: `.` and `..`,
/// encoded separators, NUL, drive prefixes and invalid UTF-8.
pub fn segments(path: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    for raw in path.split('/').filter(|s| !s.is_empty()) {
        let decoded = percent_decode_str(raw).decode_utf8().ok()?;
        if decoded.contains(['/', '\\', '\0']) {
            return None;
        }
        let mut components = Path::new(decoded.as_ref()).components();
        match (components.next(), components.next()) {
            (Some(Component::Normal(_)), None) => out.push(decoded.into_owned()),
            _ => return None,
        }
    }
    Some(out)
}

pub async fn serve(roots: Roots<'_>, method: &Method, uri: &Uri) -> Response {
    if method != Method::GET && method != Method::HEAD {
        return Problem::method_not_allowed().into_response();
    }
    let Some(mut segments) = segments(uri.path()) else {
        return Problem::invalid("Invalid path").into_response();
    };
    if segments == ["robots.txt"] {
        return robots(roots.web).await;
    }
    let (root, app) = if segments.first().is_some_and(|first| first == ADMIN_PREFIX) {
        segments.remove(0);
        (roots.admin, "admin console")
    } else if segments
        .first()
        .is_some_and(|first| RESERVED.contains(&first.as_str()))
    {
        return Problem::not_found().into_response();
    } else {
        (roots.web, "webmail")
    };
    // Dotfiles in the build are never meant to be public.
    if segments.iter().any(|s| s.starts_with('.')) {
        return Problem::not_found().into_response();
    }
    let extension = segments
        .last()
        .and_then(|last| Path::new(last).extension())
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let is_index = match &extension {
        None => true,
        Some(_) => segments == ["index.html"],
    };

    let Some(root) = root else {
        return if is_index {
            not_installed(app)
        } else {
            Problem::not_found().into_response()
        };
    };
    if is_index {
        return index(root, app, roots.mail).await;
    }

    let mut path = root.to_path_buf();
    path.extend(&segments);
    let Some(bytes) = read_inside(root, &path).await else {
        // App routes can end in something that looks like an extension
        // (`/admin/domains/example.org`, an address). A missing file whose
        // extension is not a web file type is such a route and gets the app;
        // a missing script or image stays a 404, as does anything under
        // `assets/`.
        let known_type = content_type(extension.as_deref().unwrap_or("")) != OCTET_STREAM;
        return if known_type || segments[0] == "assets" {
            Problem::not_found().into_response()
        } else {
            index(root, app, roots.mail).await
        };
    };
    let cache = if segments[0] == "assets" {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    };
    let content_type = content_type(extension.as_deref().unwrap_or(""));
    let mut response = (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, HeaderValue::from_static(content_type)),
            (header::CACHE_CONTROL, HeaderValue::from_static(cache)),
        ],
        Body::from(bytes),
    )
        .into_response();
    let script = matches!(extension.as_deref(), Some("js" | "mjs"));
    if script && segments[0] == "assets" {
        response.headers_mut().insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(WORKER_CSP),
        );
    }
    response
}

/// Reads `path` only if, with every symlink resolved, it is a regular file
/// inside `root` (which is already canonical).
async fn read_inside(root: &Path, path: &PathBuf) -> Option<Vec<u8>> {
    let real = tokio::fs::canonicalize(path).await.ok()?;
    if !real.starts_with(root) {
        tracing::warn!(path = %path.display(), "refused a file outside the web root");
        return None;
    }
    if !tokio::fs::metadata(&real).await.ok()?.is_file() {
        return None;
    }
    tokio::fs::read(&real).await.ok()
}

async fn index(root: &Path, app: &str, mail: Option<&Mail>) -> Response {
    let Some(bytes) = read_inside(root, &root.join("index.html")).await else {
        return not_installed(app);
    };
    let Ok(html) = String::from_utf8(bytes) else {
        return Problem::server_error("index.html is not UTF-8").into_response();
    };
    let mut random = [0u8; 16];
    if let Err(error) = getrandom::fill(&mut random) {
        return Problem::server_error(error).into_response();
    }
    let nonce = URL_SAFE_NO_PAD.encode(random);
    // The nonce first: the branding is text of an administrator, in which
    // the mark means nothing.
    let mut page = html.replace(NONCE_MARK, &nonce);
    if let Some(mail) = mail
        && let Some(end) = page.find("</head>")
    {
        page.insert_str(end, &branding::meta(mail).await);
    }
    let Ok(policy) = HeaderValue::from_str(&csp(&nonce)) else {
        return Problem::server_error("invalid CSP header").into_response();
    };
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (header::CONTENT_SECURITY_POLICY, policy),
        ],
        page,
    )
        .into_response()
}

/// A `robots.txt` in the webmail build wins, so an operator can replace it.
async fn robots(root: Option<&Path>) -> Response {
    let own = match root {
        Some(root) => read_inside(root, &root.join("robots.txt")).await,
        None => None,
    };
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-cache")),
        ],
        Body::from(own.unwrap_or_else(|| ROBOTS_TXT.as_bytes().to_vec())),
    )
        .into_response()
}

fn not_installed(app: &str) -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/plain; charset=utf-8"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static("default-src 'none'"),
            ),
        ],
        format!("RustPost is running, but the {app} is not installed on this server.\n"),
    )
        .into_response()
}

/// Covers what a Vite build emits. Anything else is served as opaque bytes,
/// which `nosniff` keeps the browser from reinterpreting.
const OCTET_STREAM: &str = "application/octet-stream";

fn content_type(extension: &str) -> &'static str {
    match extension {
        "html" | "htm" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "txt" => "text/plain; charset=utf-8",
        "xml" => "application/xml",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        "wasm" => "application/wasm",
        _ => OCTET_STREAM,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn segments_refuse_traversal() {
        assert_eq!(segments("/assets/a.js").unwrap(), ["assets", "a.js"]);
        assert_eq!(segments("/").unwrap(), Vec::<String>::new());
        assert_eq!(segments("//x//y/").unwrap(), ["x", "y"]);
        assert_eq!(segments("/a%20b.txt").unwrap(), ["a b.txt"]);
        for bad in [
            "/../etc/passwd",
            "/assets/../../x",
            "/%2e%2e/x",
            "/%2E%2E/x",
            "/.%2e/x",
            "/./x",
            "/%2fetc%2fpasswd",
            "/a%5c..%5cb",
            "/a%00b",
            "/%ff",
        ] {
            assert!(segments(bad).is_none(), "{bad}");
        }
    }
}
