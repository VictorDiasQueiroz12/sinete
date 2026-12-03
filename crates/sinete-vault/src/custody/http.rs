use std::{sync::Arc, time::Duration};

use aws_lc_rs::digest::{Digest, SHA256, digest};
use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use http_body_util::BodyExt as _;
use secrecy::SecretString;
use uuid::Uuid;
use zeroize::{Zeroize as _, Zeroizing};

use super::{Custody, store};
use crate::a1::{A1Error, CertificateContext};

const MAX_BUNDLE: usize = 1024 * 1024;
const MAX_PASSWORD: usize = 1024;
const MAX_BODY: usize = 2 + MAX_PASSWORD + MAX_BUNDLE;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(15);

struct UploadFailure {
    status: StatusCode,
    reason: Option<&'static str>,
}

impl From<StatusCode> for UploadFailure {
    fn from(status: StatusCode) -> Self {
        Self {
            status,
            reason: None,
        }
    }
}

impl From<A1Error> for UploadFailure {
    fn from(error: A1Error) -> Self {
        let reason = match error {
            A1Error::InvalidBundle => "bundle-format",
            A1Error::MissingBundleIntegrity => "missing-integrity-check",
            A1Error::BundleIntegrity => "bundle-integrity",
            A1Error::UnsupportedBundleEncryption => "bundle-encryption",
            A1Error::InvalidPrivateKey => "private-key-profile",
            A1Error::CertificateMismatch => "certificate-key-mismatch",
            A1Error::InvalidCertificate => "certificate-profile",
            A1Error::CertificateOutsideValidity => "certificate-validity",
            _ => {
                tracing::error!("unable to seal imported A1");
                return StatusCode::INTERNAL_SERVER_ERROR.into();
            }
        };
        tracing::warn!(reason, "A1 upload rejected");
        Self {
            status: StatusCode::BAD_REQUEST,
            reason: Some(reason),
        }
    }
}

impl IntoResponse for UploadFailure {
    fn into_response(self) -> Response {
        let mut response = self.status.into_response();
        if let Some(reason) = self.reason {
            response
                .headers_mut()
                .insert("x-sinete-a1-error", HeaderValue::from_static(reason));
        }
        response
    }
}

pub(super) fn router(state: Arc<Custody>) -> Router {
    Router::new()
        .route("/livez", get(|| async { StatusCode::OK }))
        .route("/readyz", get(ready))
        .route("/a1", post(submit).options(preflight))
        .route("/a1/upload", get(upload))
        .route("/a1/upload.css", get(upload_css))
        .route("/a1/upload.js", get(upload_script))
        .with_state(state)
}

async fn upload(State(state): State<Arc<Custody>>) -> Response {
    let Ok(console_origin) = state.console_origin.to_str() else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    // The configured HTTPS origin was canonicalized and validated at startup.
    let page = include_str!("upload.html").replace("__SINETE_CONSOLE_ORIGIN__", console_origin);
    private_response(Html(page).into_response())
}

async fn upload_css() -> Response {
    private_response(
        (
            [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
            include_str!("upload.css"),
        )
            .into_response(),
    )
}

async fn upload_script() -> Response {
    private_response(
        (
            [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
            include_str!("upload.js"),
        )
            .into_response(),
    )
}

fn private_response(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(concat!(
            "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; ",
            "form-action 'none'; frame-ancestors 'none'; base-uri 'none'"
        )),
    );
    response
}

async fn ready(State(state): State<Arc<Custody>>) -> StatusCode {
    match store::ready(&state.db).await {
        Ok(true) => StatusCode::OK,
        Ok(false) | Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}

async fn preflight(State(state): State<Arc<Custody>>, headers: HeaderMap) -> Response {
    if !allows_origin(&headers, &state.console_origin)
        || single_header(&headers, header::ACCESS_CONTROL_REQUEST_METHOD)
            .is_none_or(|method| method != "POST")
    {
        return StatusCode::FORBIDDEN.into_response();
    }
    let mut response = cors(StatusCode::NO_CONTENT, &state.console_origin);
    let headers = response.headers_mut();
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("POST"),
    );
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("authorization, content-type"),
    );
    response
}

async fn submit(State(state): State<Arc<Custody>>, request: Request) -> Response {
    let from_console = allows_origin(request.headers(), &state.console_origin);
    if !from_console && !allows_origin(request.headers(), &state.vault_origin) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let response = match mutate(Arc::clone(&state), request, from_console).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => error.into_response(),
    };
    if from_console {
        cors(response, &state.console_origin)
    } else {
        private_response(response)
    }
}

async fn mutate(
    state: Arc<Custody>,
    request: Request,
    from_console: bool,
) -> Result<(), UploadFailure> {
    let hash = proof_hash(request.headers()).ok_or(StatusCode::UNAUTHORIZED)?;
    let permit = Arc::clone(&state.in_flight)
        .try_acquire_owned()
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let octet_stream = single_header(request.headers(), header::CONTENT_TYPE)
        .is_some_and(|value| value == "application/octet-stream");
    let grant = store::consume(&state.db, hash.as_ref())
        .await
        .map_err(|error| store_status(&error))?;
    if !allows_operation(from_console, &grant.operation) {
        return Err(StatusCode::FORBIDDEN.into());
    }
    let mut body = request.into_body();

    let max_body = if grant.operation == "delete" {
        0
    } else if octet_stream {
        MAX_BODY
    } else {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE.into());
    };
    let raw = tokio::time::timeout(REQUEST_TIMEOUT, read_body(&mut body, max_body))
        .await
        .map_err(|_| StatusCode::REQUEST_TIMEOUT)??;
    let certificate = grant.certificate_id.unwrap_or_else(Uuid::now_v7);
    let (staged, _permit) = if grant.operation == "delete" {
        (None, permit)
    } else {
        let context = CertificateContext {
            organization_id: grant.organization_id,
            certificate_id: Uuid::now_v7(),
        };
        let (password, bundle) = import_body(&raw)?;
        drop(raw);
        let importer = Arc::clone(&state);
        let result = tokio::task::spawn_blocking(move || {
            let sealed = importer.vault.import_pkcs12(context, &bundle, &password);
            (sealed, permit)
        })
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let (sealed, permit) = result;
        let sealed = sealed?;
        (
            Some(store::Staged {
                sealed,
                version: context.certificate_id,
            }),
            permit,
        )
    };

    store::write(&state.db, &grant, certificate, staged)
        .await
        .map_err(|error| store_status(&error))?;
    Ok(())
}

fn allows_operation(from_console: bool, operation: &str) -> bool {
    match operation {
        "delete" => from_console,
        "create" | "update" => !from_console,
        _ => false,
    }
}

async fn read_body(body: &mut Body, limit: usize) -> Result<Zeroizing<Vec<u8>>, StatusCode> {
    let mut raw = Zeroizing::new(Vec::with_capacity(limit));
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| StatusCode::BAD_REQUEST)?;
        if let Ok(chunk) = frame.into_data() {
            let fits = chunk.len() <= limit.saturating_sub(raw.len());
            // Clear transport memory when the bytes have unique ownership.
            // The application-controlled copy is always zeroized.
            match chunk.try_into_mut() {
                Ok(mut unique) => {
                    if fits {
                        raw.extend_from_slice(&unique);
                    }
                    unique.as_mut().zeroize();
                }
                Err(shared) if fits => raw.extend_from_slice(&shared),
                Err(_) => {}
            }
            if !fits {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
        }
    }
    Ok(raw)
}

fn import_body(raw: &[u8]) -> Result<(SecretString, Zeroizing<Vec<u8>>), StatusCode> {
    let [high, low, remainder @ ..] = raw else {
        return Err(StatusCode::BAD_REQUEST);
    };
    let password_len = usize::from(u16::from_be_bytes([*high, *low]));
    let Some((password, bundle)) = remainder.split_at_checked(password_len) else {
        return Err(StatusCode::BAD_REQUEST);
    };
    if !(1..=MAX_PASSWORD).contains(&password_len) || !(1..=MAX_BUNDLE).contains(&bundle.len()) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let password = std::str::from_utf8(password).map_err(|_| StatusCode::BAD_REQUEST)?;
    Ok((
        SecretString::from(password.to_owned()),
        Zeroizing::new(bundle.to_vec()),
    ))
}

fn store_status(error: &store::Error) -> StatusCode {
    match error {
        store::Error::Unauthorized => StatusCode::UNAUTHORIZED,
        store::Error::Conflict => StatusCode::CONFLICT,
        store::Error::Internal => {
            tracing::error!("unable to persist staged certificate change");
            StatusCode::INTERNAL_SERVER_ERROR
        }
    }
}

fn single_header(headers: &HeaderMap, name: HeaderName) -> Option<&HeaderValue> {
    let all = headers.get_all(name);
    let mut values = all.iter();
    let value = values.next()?;
    values.next().is_none().then_some(value)
}

fn proof_hash(headers: &HeaderMap) -> Option<Digest> {
    let value = single_header(headers, header::AUTHORIZATION)?;
    let proof = value.as_bytes().strip_prefix(b"Bearer ")?;
    if proof.len() != 64
        || !proof
            .iter()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
    {
        return None;
    }
    Some(digest(&SHA256, proof))
}

fn allows_origin(headers: &HeaderMap, origin: &HeaderValue) -> bool {
    single_header(headers, header::ORIGIN).is_some_and(|value| value == origin)
}

fn cors(response: impl IntoResponse, origin: &HeaderValue) -> Response {
    let mut response = response.into_response();
    let headers = response.headers_mut();
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.clone());
    headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_malformed_upload_lengths_and_password_encodings() {
        for payload in [&[][..], &[0, 0, 1], &[0, 2, 1], &[0, 1, 255, 2], &[0, 1, 1]] {
            assert!(import_body(payload).is_err());
        }
        let (_, bundle) = import_body(&[0, 1, b'p', 99]).unwrap();
        assert_eq!(bundle.as_slice(), [99]);
    }

    #[test]
    fn only_the_exact_single_console_origin_is_allowed() {
        let expected = HeaderValue::from_static("https://console.example.test");
        let mut headers = HeaderMap::new();
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://other.example.test"),
        );
        assert!(!allows_origin(&headers, &expected));
        headers.insert(header::ORIGIN, expected.clone());
        assert!(allows_origin(&headers, &expected));
        headers.append(header::ORIGIN, expected.clone());
        assert!(!allows_origin(&headers, &expected));
    }

    #[test]
    fn only_the_vault_page_can_submit_certificate_material() {
        for operation in ["create", "update"] {
            assert!(allows_operation(false, operation));
            assert!(!allows_operation(true, operation));
        }
        assert!(allows_operation(true, "delete"));
        assert!(!allows_operation(false, "delete"));
        assert!(!allows_operation(false, "read"));
    }
}
