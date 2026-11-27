//! HTTP security middleware: response headers, origin checks and CSRF.

use axum::Form;
use axum::body::{Body, to_bytes};
use axum::extract::{FromRequest, Request, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde::Deserialize;

use crate::app::AppState;
use crate::html;
use crate::session::Session;

/// Content Security Policy for every response. No `'unsafe-inline'`, no
/// `'unsafe-eval'`: htmx runs with `allowEval=false` and all CSS and JS are
/// files served from our origin.
pub const CONTENT_SECURITY_POLICY: &str = "default-src 'none'; script-src 'self'; \
     style-src 'self'; img-src 'self'; connect-src 'self'; form-action 'self'; \
     frame-ancestors 'none'; base-uri 'none'";

/// Two years, with subdomains. Preloading is a deployment decision.
pub const STRICT_TRANSPORT_SECURITY: &str = "max-age=63072000; includeSubDomains";

/// Powerful features off, except `WebAuthn` for our own origin (passkeys).
pub const PERMISSIONS_POLICY: &str = "accelerometer=(), autoplay=(), camera=(), \
     display-capture=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), \
     midi=(), payment=(), usb=(), serial=(), hid=(), bluetooth=(), \
     publickey-credentials-create=(self), publickey-credentials-get=(self)";

/// Header in which htmx sends the CSRF token (set by `hx-headers` on
/// `<body>`).
pub const CSRF_HEADER: &str = "x-csrf-token";

/// Largest form body buffered to look for the CSRF field.
const MAX_FORM_BYTES: usize = 64 * 1024;

const SECURITY_HEADERS: [(&str, &str); 8] = [
    ("content-security-policy", CONTENT_SECURITY_POLICY),
    ("strict-transport-security", STRICT_TRANSPORT_SECURITY),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "no-referrer"),
    ("permissions-policy", PERMISSIONS_POLICY),
    ("cross-origin-opener-policy", "same-origin"),
    ("cross-origin-resource-policy", "same-origin"),
    ("x-frame-options", "DENY"),
];

/// Adds the security headers to every response, and `Cache-Control:
/// no-store` unless the handler chose a cache policy (only hashed assets
/// do).
pub(crate) async fn headers(req: Request, next: Next) -> Response {
    let mut res = next.run(req).await;
    let h = res.headers_mut();
    for (name, value) in SECURITY_HEADERS {
        h.insert(
            HeaderName::from_static(name),
            HeaderValue::from_static(value),
        );
    }
    if !h.contains_key(header::CACHE_CONTROL) {
        h.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    res
}

/// Whether a state-changing request comes from our own origin.
///
/// Requires `Sec-Fetch-Site: same-origin` when the browser sends it, and an
/// `Origin` equal to the configured public origin when present. A request
/// with neither is refused: every browser we support sends `Origin` on
/// `POST`.
pub(crate) fn same_origin(headers: &HeaderMap, public_origin: &str) -> bool {
    let fetch_site = headers.get("sec-fetch-site").map(HeaderValue::as_bytes);
    if fetch_site.is_some_and(|v| v != b"same-origin") {
        return false;
    }
    match headers.get(header::ORIGIN) {
        Some(origin) => origin
            .to_str()
            .is_ok_and(|o| o.eq_ignore_ascii_case(public_origin)),
        None => fetch_site.is_some(),
    }
}

#[derive(Deserialize)]
struct CsrfField {
    #[serde(rename = "_csrf")]
    csrf: Option<String>,
}

fn is_form(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| {
            v.split(';').next().is_some_and(|m| {
                m.trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            })
        })
}

fn forbidden() -> Response {
    (
        StatusCode::FORBIDDEN,
        html::error(
            "Request refused",
            "The request could not be verified. Reload the page and try again.",
        ),
    )
        .into_response()
}

/// Rejects state-changing requests (anything but `GET`, `HEAD`, `OPTIONS`,
/// `TRACE`) unless they come from our origin and carry the CSRF token of
/// the current session, in the `X-CSRF-Token` header or the `_csrf` form
/// field. Runs after the session layer.
pub(crate) async fn csrf(State(app): State<AppState>, req: Request, next: Next) -> Response {
    if req.method().is_safe() {
        return next.run(req).await;
    }
    if !same_origin(req.headers(), app.public_origin()) {
        return forbidden();
    }
    let Some(expected) = req.extensions().get::<Session>().map(|s| s.csrf.clone()) else {
        return forbidden();
    };

    if let Some(token) = req.headers().get(CSRF_HEADER) {
        let ok = token.to_str().is_ok_and(|t| expected.verify(t));
        return if ok { next.run(req).await } else { forbidden() };
    }

    if !is_form(req.headers()) {
        return forbidden();
    }
    let (parts, body) = req.into_parts();
    let Ok(bytes) = to_bytes(body, MAX_FORM_BYTES).await else {
        return forbidden();
    };
    let probe = Request::from_parts(parts.clone(), Body::from(bytes.clone()));
    let ok = match Form::<CsrfField>::from_request(probe, &()).await {
        Ok(Form(CsrfField { csrf: Some(t) })) => expected.verify(&t),
        _ => false,
    };
    if ok {
        next.run(Request::from_parts(parts, Body::from(bytes)))
            .await
    } else {
        forbidden()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn h(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut m = HeaderMap::new();
        for (k, v) in pairs {
            m.insert(*k, HeaderValue::from_static(v));
        }
        m
    }

    const O: &str = "https://console.example";

    #[test]
    fn origin_rules() {
        assert!(same_origin(&h(&[("origin", O)]), O));
        assert!(same_origin(
            &h(&[("origin", O), ("sec-fetch-site", "same-origin")]),
            O
        ));
        assert!(same_origin(&h(&[("sec-fetch-site", "same-origin")]), O));
        assert!(!same_origin(&h(&[("origin", "https://evil.example")]), O));
        assert!(!same_origin(&h(&[("origin", "null")]), O));
        assert!(!same_origin(
            &h(&[("origin", O), ("sec-fetch-site", "same-site")]),
            O
        ));
        assert!(!same_origin(&h(&[("sec-fetch-site", "cross-site")]), O));
        assert!(!same_origin(&h(&[]), O));
    }

    #[test]
    fn csp_has_no_unsafe_sources() {
        assert!(!CONTENT_SECURITY_POLICY.contains("unsafe"));
        assert!(CONTENT_SECURITY_POLICY.starts_with("default-src 'none'"));
    }
}
