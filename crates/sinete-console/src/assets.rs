//! Static assets embedded in the binary.
//!
//! htmx is vendored (no npm, ADR 0004) and pinned by SHA-256; the process
//! refuses to start if the embedded bytes do not match. Every asset is served
//! under a content-hashed file name with an immutable cache policy, so a new
//! release never meets a stale cached copy.

use std::sync::LazyLock;

use axum::extract::Path;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

use crate::store::{hex, sha256};

/// Vendored htmx release.
pub const HTMX_VERSION: &str = "2.0.11";

/// SHA-256 of `assets/htmx-2.0.11.min.js`, the official release file
/// (<https://github.com/bigskysoftware/htmx/releases/download/v2.0.11/htmx.min.js>,
/// identical to `dist/htmx.min.js` in the npm tarball `htmx.org@2.0.11`).
pub const HTMX_SHA256: &str = "d6fdc75f204e6bdefa99b69bf1e6d4ac69b8a364f77929f45c13476b4000f717";

const HTMX_BYTES: &[u8] = include_bytes!("../assets/htmx-2.0.11.min.js");
const CSS_BYTES: &[u8] = include_bytes!("../assets/console.css");

/// `Cache-Control` for content-hashed assets.
pub const IMMUTABLE: &str = "public, max-age=31536000, immutable";

/// The embedded htmx does not match [`HTMX_SHA256`].
#[derive(Debug, thiserror::Error)]
#[error("embedded htmx does not match the pinned SHA-256 (got {actual})")]
pub struct IntegrityError {
    actual: String,
}

/// An embedded file.
#[derive(Debug)]
pub struct Asset {
    file_name: String,
    path: String,
    content_type: &'static str,
    bytes: &'static [u8],
    sha256: String,
}

impl Asset {
    fn new(stem: &str, ext: &str, content_type: &'static str, bytes: &'static [u8]) -> Self {
        let sha256 = hex(&sha256(bytes));
        let file_name = format!("{stem}-{}.{ext}", &sha256[..16]);
        Self {
            path: format!("/assets/{file_name}"),
            file_name,
            content_type,
            bytes,
            sha256,
        }
    }

    /// URL path, such as `/assets/htmx-d6fdc75f204e6bde.js`.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Hex SHA-256 of the content.
    #[must_use]
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    /// The embedded bytes.
    #[must_use]
    pub fn bytes(&self) -> &'static [u8] {
        self.bytes
    }
}

struct Assets {
    htmx: Asset,
    css: Asset,
}

static ASSETS: LazyLock<Assets> = LazyLock::new(|| Assets {
    htmx: Asset::new("htmx", "js", "text/javascript; charset=utf-8", HTMX_BYTES),
    css: Asset::new("console", "css", "text/css; charset=utf-8", CSS_BYTES),
});

/// The vendored htmx.
#[must_use]
pub fn htmx() -> &'static Asset {
    &ASSETS.htmx
}

/// The console stylesheet.
#[must_use]
pub fn stylesheet() -> &'static Asset {
    &ASSETS.css
}

/// Checks the embedded htmx against [`HTMX_SHA256`].
///
/// # Errors
///
/// Fails if the bytes differ from the pinned release.
pub fn verify_integrity() -> Result<(), IntegrityError> {
    let actual = htmx().sha256();
    if actual == HTMX_SHA256 {
        Ok(())
    } else {
        Err(IntegrityError {
            actual: actual.to_owned(),
        })
    }
}

/// `GET /assets/{file}`.
pub(crate) async fn serve(Path(file): Path<String>) -> Response {
    let Some(asset) = [htmx(), stylesheet()]
        .into_iter()
        .find(|a| a.file_name == file)
    else {
        return StatusCode::NOT_FOUND.into_response();
    };
    (
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static(asset.content_type),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static(IMMUTABLE)),
        ],
        asset.bytes,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_htmx_matches_pinned_sha256() {
        assert_eq!(hex(&sha256(HTMX_BYTES)), HTMX_SHA256);
        verify_integrity().unwrap();
    }

    #[test]
    fn file_names_carry_the_content_hash() {
        assert!(htmx().path().starts_with("/assets/htmx-d6fdc75f204e6bde"));
        assert!(stylesheet().path().contains(&stylesheet().sha256()[..16]));
    }
}
