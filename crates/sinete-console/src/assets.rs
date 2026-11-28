//! Static assets embedded in the binary.
//!
//! htmx and the Geist fonts are vendored (no npm, no font CDN, ADR 0004) and
//! pinned by SHA-256; the process refuses to start if the embedded bytes do
//! not match. Every asset is served under a content-hashed file name with an
//! immutable cache policy, so a new release never meets a stale cached copy.
//!
//! The stylesheet names the fonts by their unhashed paths
//! (`/assets/Geist.woff2`); those are rewritten to the hashed paths when the
//! stylesheet is built, so the stylesheet's own hash covers the font hashes.

use std::borrow::Cow;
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

/// Vendored Geist release (SIL OFL 1.1, `assets/Geist.OFL.txt`).
pub const GEIST_VERSION: &str = "1.9.2";

/// SHA-256 of `assets/Geist-1.9.2.woff2`: `Geist/webfonts/Geist[wght].woff2`
/// from <https://github.com/vercel/geist-font/releases/download/v1.9.2/geist-font-v1.9.2.zip>
/// (archive SHA-256 `15f066d58dcb99fb10014a49913009fdaf41e464cfb8851a44b44e593c95d3d8`).
pub const GEIST_SHA256: &str = "3626eba547294501c8a4d662c7d9ea3b49734409a4c5a1ccf12fa86429b1687e";

/// SHA-256 of `assets/GeistMono-1.9.2.woff2`:
/// `GeistMono/webfonts/GeistMono[wght].woff2` from the same release archive.
pub const GEIST_MONO_SHA256: &str =
    "5d93ee62680bbec1abc5405c2658311f9396f6f9a821ef8551ec463887e600d4";

const HTMX_BYTES: &[u8] = include_bytes!("../assets/htmx-2.0.11.min.js");
const GEIST_BYTES: &[u8] = include_bytes!("../assets/Geist-1.9.2.woff2");
const GEIST_MONO_BYTES: &[u8] = include_bytes!("../assets/GeistMono-1.9.2.woff2");
/// Copy of `assets/brand/favicon.svg` (a test keeps them identical).
const FAVICON_BYTES: &[u8] = include_bytes!("../assets/favicon.svg");
const CSS_SOURCE: &str = include_str!("../assets/console.css");
/// Our own script for passkeys (`navigator.credentials`), see the file.
const PASSKEY_BYTES: &[u8] = include_bytes!("../assets/passkey.js");

/// Placeholder paths used by `console.css` for the fonts.
const GEIST_PLACEHOLDER: &str = "/assets/Geist.woff2";
const GEIST_MONO_PLACEHOLDER: &str = "/assets/GeistMono.woff2";

/// `Cache-Control` for content-hashed assets.
pub const IMMUTABLE: &str = "public, max-age=31536000, immutable";

/// An embedded asset does not match its pinned SHA-256.
#[derive(Debug, thiserror::Error)]
#[error("embedded {asset} does not match the pinned SHA-256 (got {actual})")]
pub struct IntegrityError {
    asset: &'static str,
    actual: String,
}

/// An embedded file.
#[derive(Debug)]
pub struct Asset {
    file_name: String,
    path: String,
    content_type: &'static str,
    bytes: Cow<'static, [u8]>,
    sha256: String,
}

impl Asset {
    fn new(
        stem: &str,
        ext: &str,
        content_type: &'static str,
        bytes: impl Into<Cow<'static, [u8]>>,
    ) -> Self {
        let bytes = bytes.into();
        let sha256 = hex(&sha256(&bytes));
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

    /// `Content-Type` it is served with.
    #[must_use]
    pub fn content_type(&self) -> &'static str {
        self.content_type
    }

    /// The embedded bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

struct Assets {
    htmx: Asset,
    geist: Asset,
    geist_mono: Asset,
    favicon: Asset,
    css: Asset,
    passkey: Asset,
}

static ASSETS: LazyLock<Assets> = LazyLock::new(|| {
    let geist = Asset::new("geist", "woff2", "font/woff2", GEIST_BYTES);
    let geist_mono = Asset::new("geist-mono", "woff2", "font/woff2", GEIST_MONO_BYTES);
    let css = CSS_SOURCE
        .replace(GEIST_PLACEHOLDER, geist.path())
        .replace(GEIST_MONO_PLACEHOLDER, geist_mono.path());
    Assets {
        htmx: Asset::new("htmx", "js", "text/javascript; charset=utf-8", HTMX_BYTES),
        passkey: Asset::new(
            "passkey",
            "js",
            "text/javascript; charset=utf-8",
            PASSKEY_BYTES,
        ),
        favicon: Asset::new("favicon", "svg", "image/svg+xml", FAVICON_BYTES),
        css: Asset::new(
            "console",
            "css",
            "text/css; charset=utf-8",
            css.into_bytes(),
        ),
        geist,
        geist_mono,
    }
});

/// The vendored htmx.
#[must_use]
pub fn htmx() -> &'static Asset {
    &ASSETS.htmx
}

/// The passkey script (`assets/passkey.js`).
#[must_use]
pub fn passkey_script() -> &'static Asset {
    &ASSETS.passkey
}

/// The console stylesheet, with the hashed font paths filled in.
#[must_use]
pub fn stylesheet() -> &'static Asset {
    &ASSETS.css
}

/// Geist (variable weight), the UI font.
#[must_use]
pub fn geist() -> &'static Asset {
    &ASSETS.geist
}

/// Geist Mono (variable weight), for times, hashes, paths and code.
#[must_use]
pub fn geist_mono() -> &'static Asset {
    &ASSETS.geist_mono
}

/// The browser favicon (the "Traço" mark on an ink tile).
#[must_use]
pub fn favicon() -> &'static Asset {
    &ASSETS.favicon
}

fn all() -> [&'static Asset; 6] {
    [
        htmx(),
        stylesheet(),
        geist(),
        geist_mono(),
        favicon(),
        passkey_script(),
    ]
}

/// Checks the vendored files against their pinned SHA-256.
///
/// # Errors
///
/// Fails if any of them differs from the pinned release.
pub fn verify_integrity() -> Result<(), IntegrityError> {
    for (asset, name, pinned) in [
        (htmx(), "htmx", HTMX_SHA256),
        (geist(), "Geist", GEIST_SHA256),
        (geist_mono(), "Geist Mono", GEIST_MONO_SHA256),
    ] {
        if asset.sha256() != pinned {
            return Err(IntegrityError {
                asset: name,
                actual: asset.sha256().to_owned(),
            });
        }
    }
    Ok(())
}

/// `GET /assets/{file}`.
pub(crate) async fn serve(Path(file): Path<String>) -> Response {
    let Some(asset) = all().into_iter().find(|a| a.file_name == file) else {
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
        asset.bytes(),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_files_match_pinned_sha256() {
        assert_eq!(hex(&sha256(HTMX_BYTES)), HTMX_SHA256);
        assert_eq!(hex(&sha256(GEIST_BYTES)), GEIST_SHA256);
        assert_eq!(hex(&sha256(GEIST_MONO_BYTES)), GEIST_MONO_SHA256);
        verify_integrity().unwrap();
    }

    #[test]
    fn file_names_carry_the_content_hash() {
        assert!(htmx().path().starts_with("/assets/htmx-d6fdc75f204e6bde"));
        for asset in all() {
            assert!(asset.path().contains(&asset.sha256()[..16]), "{asset:?}");
        }
    }

    #[test]
    fn stylesheet_points_at_the_hashed_fonts() {
        let css = std::str::from_utf8(stylesheet().bytes()).unwrap();
        assert!(!css.contains(GEIST_PLACEHOLDER));
        assert!(!css.contains(GEIST_MONO_PLACEHOLDER));
        assert!(css.contains(geist().path()));
        assert!(css.contains(geist_mono().path()));
    }

    #[test]
    fn favicon_is_the_brand_file() {
        let brand = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../assets/brand/favicon.svg"
        );
        if let Ok(bytes) = std::fs::read(brand) {
            assert_eq!(
                bytes, FAVICON_BYTES,
                "assets/favicon.svg drifted from the brand"
            );
        }
    }
}
