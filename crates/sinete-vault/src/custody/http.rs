use std::{sync::Arc, time::Duration};

use aws_lc_rs::digest::{Digest, SHA256, digest};
use axum::{
    Router,
    body::Body,
    extract::{Request, State},
    http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header},
    middleware::{Next, from_fn, from_fn_with_state},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use axum_server::tls::TlsInfo;
use http_body_util::BodyExt as _;
use secrecy::SecretString;
use uuid::Uuid;
use zeroize::{Zeroize as _, Zeroizing};

use super::{Custody, login_http, login_pairing_http, login_passkeys_http, store, tls::Peer};
use sinete_keys::a1::{A1Error, CertificateContext};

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
    let health = Router::new()
        .route("/livez", get(|| async { StatusCode::OK }))
        .route("/readyz", get(ready));
    let uploads = Router::new()
        .route("/a1/upload", get(upload))
        .route("/a1/upload.css", get(upload_css))
        .route("/a1/upload.js", get(upload_script));
    let routes = if state.gateway_mode {
        let routes = health
            .route_layer(from_fn_with_state(None::<Peer>, authorize_peer))
            .merge(
                uploads
                    .route("/a1", post(submit))
                    .route_layer(from_fn_with_state(Some(Peer::Gateway), authorize_peer)),
            )
            .merge(
                Router::new()
                    .route("/a1/delete", post(remove))
                    .route_layer(from_fn_with_state(Some(Peer::Console), authorize_peer)),
            )
            // The console's session and readiness lookups (plan 0003, L3). The
            // headers wrap the peer check, so its refusals carry them too.
            .merge(
                login_http::internal_routes()
                    .merge(login_pairing_http::internal_routes())
                    .merge(login_passkeys_http::internal_routes())
                    .route_layer(from_fn_with_state(Some(Peer::Console), authorize_peer))
                    .layer(from_fn(login_http::no_store)),
            );
        // The login routes exist only when the operator configured a policy.
        if state.login.is_some() {
            routes.merge(
                login_http::browser_routes(&state)
                    .merge(login_passkeys_http::browser_routes(&state))
                    .route_layer(from_fn_with_state(Some(Peer::Gateway), authorize_peer))
                    .layer(from_fn(login_http::harden)),
            )
            // Device pairing (plan 0003, L9): the agent's machine endpoints and
            // the page's form, for the same peer and with the same headers.
            .merge(
                login_pairing_http::routes(&state)
                    .route_layer(from_fn_with_state(Some(Peer::Gateway), authorize_peer))
                    .layer(from_fn(login_http::harden))
                    // Outside `harden`: the confirmation page has a form.
                    .layer(from_fn(login_pairing_http::form_headers)),
            )
        } else {
            routes
        }
    } else {
        health
            .merge(uploads)
            .route("/a1", post(submit).options(preflight))
    };
    routes.with_state(state)
}

async fn authorize_peer(
    State(expected): State<Option<Peer>>,
    request: Request,
    next: Next,
) -> Response {
    // axum-server supplies the certificate chain from the TLS handshake.
    let peer = request
        .extensions()
        .get::<Arc<TlsInfo>>()
        .and_then(|info| Peer::from_tls(info));
    if peer.is_none() || expected.is_some() && peer != expected {
        return StatusCode::FORBIDDEN.into_response();
    }
    // Axum handles HEAD using GET handlers by default.
    if request.method() == Method::HEAD {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    next.run(request).await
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
    super::health::status(&state.db, &state.vault, state.agent_mode).await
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
    if allows_origin(request.headers(), &state.vault_origin) {
        private_response(mutation_response(state, request, Operation::Import).await)
    } else if !state.gateway_mode && allows_origin(request.headers(), &state.console_origin) {
        let response = mutation_response(Arc::clone(&state), request, Operation::Delete).await;
        cors(response, &state.console_origin)
    } else {
        StatusCode::FORBIDDEN.into_response()
    }
}

async fn remove(State(state): State<Arc<Custody>>, request: Request) -> Response {
    if !allows_origin(request.headers(), &state.console_origin) {
        return StatusCode::FORBIDDEN.into_response();
    }
    private_response(mutation_response(state, request, Operation::Delete).await)
}

async fn mutation_response(
    state: Arc<Custody>,
    request: Request,
    operation: Operation,
) -> Response {
    match mutate(state, request, operation).await {
        Ok(()) => StatusCode::NO_CONTENT.into_response(),
        Err(error) => error.into_response(),
    }
}

#[derive(Clone, Copy)]
enum Operation {
    Import,
    Delete,
}

impl Operation {
    fn allows(self, grant_operation: &str) -> bool {
        matches!(
            (self, grant_operation),
            (Self::Import, "create" | "update") | (Self::Delete, "delete")
        )
    }
}

async fn mutate(
    state: Arc<Custody>,
    request: Request,
    operation: Operation,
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
    if !operation.allows(&grant.operation) {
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
        let version = Uuid::now_v7();
        let context = CertificateContext::for_version(grant.organization_id, version);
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
        (Some(store::Staged { version, sealed }), permit)
    };

    store::write(&state.db, &grant, certificate, staged)
        .await
        .map_err(|error| store_status(&error))?;
    Ok(())
}

pub(super) async fn read_body(
    body: &mut Body,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, StatusCode> {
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
    fn imports_and_removals_require_different_grants() {
        for operation in ["create", "update"] {
            assert!(Operation::Import.allows(operation));
            assert!(!Operation::Delete.allows(operation));
        }
        assert!(Operation::Delete.allows("delete"));
        assert!(!Operation::Import.allows("delete"));
        assert!(!Operation::Import.allows("read"));
        assert!(!Operation::Delete.allows("read"));
    }
}
