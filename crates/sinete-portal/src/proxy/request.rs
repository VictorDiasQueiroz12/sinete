use std::sync::Arc;
use std::sync::atomic::Ordering;

use http::header::{CACHE_CONTROL, CONNECTION, HOST, LOCATION, ORIGIN, UPGRADE};
use http::{
    HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Uri, Version,
};
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use rustls::client::ResolvesClientCert;
use sinete_packs::apps::{Application, CertificateId};

use super::block::BlockReason;
use super::chooser;
use super::chooser::{CHOOSE_PATH, ChooserPage, MAX_FORM, RESERVED_PREFIX};
use super::meter::{Exchange, ResponseMeter};
use super::renegotiate::RESPONSE_HEADER_TIMEOUT;
use super::resolve;
use super::resolve::{ClientCertificate, Resolution};
use super::response;
use super::response::ProxyBody;
use super::server::State;
use super::tunnel::{Tunnel, Upstream};
use super::upstream::{Probe, UpstreamError, UpstreamIo};
use crate::recorder::{self, RequestRecord, SessionRecorder};
use crate::signer::{NoClientCert, RemoteClientCert};
/// Hop-by-hop headers, never forwarded (RFC 9110, section 7.6.1).
const HOP_BY_HOP: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];
/// True if the request carries exactly one `Host` header.
fn has_single_host(headers: &HeaderMap) -> bool {
    headers.get_all(HOST).iter().count() == 1
}

/// The `Host` value the portal is sent: the application's own authority,
/// whatever the browser wrote.
fn upstream_host(app: &Application) -> Option<HeaderValue> {
    let authority = if app.port == 443 {
        app.host.clone()
    } else {
        format!("{}:{}", app.host, app.port)
    };
    HeaderValue::from_str(&authority).ok()
}

/// True if the request's `Host` names the tunnel's application.
fn host_matches(headers: &HeaderMap, app: &Application) -> bool {
    let Some(host) = headers.get(HOST).and_then(|h| h.to_str().ok()) else {
        return false;
    };
    let Ok(authority) = host.parse::<http::uri::Authority>() else {
        return false;
    };
    authority
        .host()
        .trim_end_matches('.')
        .eq_ignore_ascii_case(&app.host)
        && authority.port_u16().is_none_or(|p| p == app.port)
}

/// Removes hop-by-hop headers, including those named in `Connection`.
fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in HOP_BY_HOP {
        headers.remove(*name);
    }
}
/// Requests under [`RESERVED_PREFIX`]: only the chooser's post.
async fn handle_reserved(
    state: &State,
    tunnel: &Tunnel,
    req: Request<Incoming>,
    sequence: u64,
) -> Response<ProxyBody> {
    if req.uri().path() != CHOOSE_PATH || req.method() != Method::POST {
        return response::status(StatusCode::NOT_FOUND);
    }
    let expected_origin = if tunnel.app.port == 443 {
        format!("https://{}", tunnel.app.host)
    } else {
        format!("https://{}:{}", tunnel.app.host, tunnel.app.port)
    };
    if let Some(origin) = req.headers().get(ORIGIN)
        && origin.as_bytes() != expected_origin.as_bytes()
    {
        return tunnel.block(BlockReason::InvalidChoice, sequence, StatusCode::FORBIDDEN);
    }
    let body = match Limited::new(req.into_body(), MAX_FORM).collect().await {
        Ok(body) => body.to_bytes(),
        Err(_) => return response::status(StatusCode::PAYLOAD_TOO_LARGE),
    };
    let form = chooser::parse_form(&body);
    let (Some(token), Some(certificate)) = (form.get("token"), form.get("certificate")) else {
        return tunnel.block(BlockReason::InvalidChoice, sequence, StatusCode::FORBIDDEN);
    };
    let list = match resolve::allowed(state, tunnel).await {
        Ok(list) => list,
        Err(e) => {
            let (reason, code) = resolve::vault_block(e);
            return tunnel.block(reason, sequence, code);
        }
    };
    let certificate = CertificateId::new(certificate.as_str());
    if !list.iter().any(|c| c.id == certificate) {
        return tunnel.block(BlockReason::InvalidChoice, sequence, StatusCode::FORBIDDEN);
    }
    let Some(return_to) = state
        .choices
        .choose(&tunnel.choice_key(), token, certificate.clone())
    else {
        return tunnel.block(BlockReason::InvalidChoice, sequence, StatusCode::FORBIDDEN);
    };
    let mut resolved = tunnel.certificate.lock().await;
    if resolved.is_none() {
        *resolved = Some(ClientCertificate::With(certificate));
    }
    let mut res = response::status(StatusCode::SEE_OTHER);
    if let Ok(location) = HeaderValue::from_str(&return_to) {
        res.headers_mut().insert(LOCATION, location);
    }
    res.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    res
}

/// Records the outcome of an exchange that ended without a response from
/// the portal (a vault refusal or an upstream failure). The browser already
/// has its answer, so a failure is logged only.
async fn record_refused(
    recording: &Arc<dyn SessionRecorder>,
    exchange: &Exchange,
    status: StatusCode,
) {
    if let Err(e) = recording
        .record_exchange(exchange.outcome(status.as_u16(), 0, false))
        .await
    {
        tracing::warn!(error = %e, "exchange outcome not recorded");
    }
}

#[allow(clippy::too_many_lines)]
pub(super) async fn handle_request(
    state: &State,
    tunnel: &Tunnel,
    req: Request<Incoming>,
) -> Response<ProxyBody> {
    let sequence = tunnel.next_sequence.fetch_add(1, Ordering::Relaxed);
    let exchange = Exchange::begin(tunnel.context.session, sequence);
    let app = &tunnel.app;
    if !has_single_host(req.headers()) {
        return response::status(StatusCode::BAD_REQUEST);
    }
    if !host_matches(req.headers(), app) {
        return response::status(StatusCode::MISDIRECTED_REQUEST);
    }
    if req.headers().contains_key(UPGRADE) {
        // WebSocket and h2c upgrades are not proxied (yet).
        return response::status(StatusCode::NOT_IMPLEMENTED);
    }
    let Some(recording) = tunnel.recording.as_ref() else {
        // Fail closed: the session could not be recorded.
        return response::status(StatusCode::SERVICE_UNAVAILABLE);
    };
    let target = req
        .uri()
        .path_and_query()
        .map_or("/", http::uri::PathAndQuery::as_str)
        .to_owned();
    if target.starts_with(RESERVED_PREFIX) {
        return handle_reserved(state, tunnel, req, sequence).await;
    }

    if let Err(code) = probe_portal(state, tunnel).await {
        return response::status(code);
    }
    let certificate = match resolve::resolve_certificate(state, tunnel).await {
        Resolution::Use(certificate) => certificate,
        Resolution::Block(reason, code) => return tunnel.block(reason, sequence, code),
        Resolution::Choose(list) => {
            let return_to = if req.method() == Method::GET {
                target.as_str()
            } else {
                "/"
            };
            let Some(token) = state.choices.pending(&tunnel.choice_key(), return_to) else {
                return response::status(StatusCode::SERVICE_UNAVAILABLE);
            };
            return ChooserPage {
                site: &app.host,
                certificates: &list,
                token: &token,
            }
            .response();
        }
    };

    let (mut parts, body) = req.into_parts();
    let Ok(uri) = target.parse::<Uri>() else {
        return response::status(StatusCode::BAD_REQUEST);
    };

    // Metadata only: no header, no query string and no body is recorded.
    let record = RequestRecord {
        session: tunnel.context.session,
        sequence,
        app: app.id.clone(),
        host: app.host.clone(),
        method: parts.method.as_str().to_owned(),
        path: recorder::recorded_path(&target),
        certificate: certificate.clone(),
        started_unix_ms: exchange.started_unix_ms(),
    };
    // Fail closed: no part of the request goes upstream unless this record is
    // durable. The probe's TLS handshake (see `probe_portal`) may already have
    // reached the portal; it carries no request data.
    if let Err(e) = recording.record_request(&record).await {
        tracing::warn!(app = %app.id, error = %e, "request not recorded; not forwarded");
        return response::status(StatusCode::SERVICE_UNAVAILABLE);
    }
    drop(record);

    strip_hop_by_hop(&mut parts.headers);
    // The portal sees the application's own authority, never the browser's
    // spelling of it.
    let Some(host) = upstream_host(app) else {
        return response::status(StatusCode::BAD_REQUEST);
    };
    parts.headers.insert(HOST, host);
    // The body streams to the portal as the browser sends it; only its
    // bytes are counted.
    let mut upstream_req = Request::new(exchange.count_request(body).boxed());
    *upstream_req.method_mut() = parts.method;
    *upstream_req.uri_mut() = uri;
    *upstream_req.version_mut() = Version::HTTP_11;
    *upstream_req.headers_mut() = parts.headers;

    let response = match send_upstream(state, tunnel, upstream_req, certificate.as_ref()).await {
        Ok(response) => response,
        Err(UpstreamError::Sign(e)) => {
            let (reason, code) = resolve::vault_block(e);
            tracing::info!(app = %app.id, %code, "request refused by the vault");
            record_refused(recording, &exchange, code).await;
            // A portal that renegotiates asks after the request went out.
            return if app.renegotiates {
                tunnel.block_after_request(reason, sequence, code, certificate.as_ref())
            } else {
                tunnel.block_for(reason, sequence, code, certificate.as_ref())
            };
        }
        Err(e) => {
            tracing::warn!(app = %app.id, error = %e, "upstream request failed");
            record_refused(recording, &exchange, StatusCode::BAD_GATEWAY).await;
            return response::status(StatusCode::BAD_GATEWAY);
        }
    };
    let (mut parts, body) = response.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    let body = ResponseMeter::new(
        body,
        Arc::clone(recording),
        exchange,
        parts.status.as_u16(),
        tunnel.outcomes.clone(),
    );
    Response::from_parts(parts, body.boxed())
}

/// Finds out, once per tunnel, whether the portal asks for a client
/// certificate. The answer is cached per application and host for a few
/// minutes and probes are limited per device (see the `probe` module). A
/// portal that does not ask is served over the probe's own connection,
/// without the vault being consulted: nothing is listed, chosen or signed
/// for it. A portal that asks keeps the certificate path, which
/// lists, chooses, records and then signs. Only a TLS handshake reaches the
/// portal before the request is recorded; no request data does. The probe
/// is itself not recorded.
async fn probe_portal(state: &State, tunnel: &Tunnel) -> Result<(), StatusCode> {
    let app = &tunnel.app;
    if !app.listed || app.passthrough_for.is_some() {
        return Ok(());
    }
    let mut asks = tunnel.asks.lock().await;
    if asks.is_some() {
        return Ok(());
    }
    if tunnel.certificate.lock().await.is_some() {
        *asks = Some(true);
        return Ok(());
    }
    // A portal that renegotiates sends no CertificateRequest in its first
    // handshake: it always takes the certificate path and is never probed,
    // cached or counted against the probe limits.
    if app.renegotiates {
        *asks = Some(true);
        return Ok(());
    }
    // One handshake serves many tunnels: a fresh answer needs no probe.
    match state.probes.cached(app.id.as_str(), &app.host) {
        Some(true) => {
            *asks = Some(true);
            return Ok(());
        }
        Some(false) => {
            *tunnel.certificate.lock().await = Some(ClientCertificate::Without);
            *asks = Some(false);
            return Ok(());
        }
        None => {}
    }
    let Some(_permit) = state.probes.acquire(&tunnel.context.device.id) else {
        tracing::warn!(app = %app.id, "probe limit reached for the device");
        return Err(StatusCode::TOO_MANY_REQUESTS);
    };
    match state.connector.probe(app).await {
        Ok(Probe::Open(io)) => {
            let sender = start_http(io).await.map_err(|e| {
                tracing::warn!(app = %app.id, error = %e, "upstream request failed");
                StatusCode::BAD_GATEWAY
            })?;
            state.probes.remember(app.id.as_str(), &app.host, false);
            *tunnel.upstream.lock().await = Some(Upstream {
                sender,
                client_cert: None,
            });
            *tunnel.certificate.lock().await = Some(ClientCertificate::Without);
            *asks = Some(false);
            Ok(())
        }
        Ok(Probe::AsksForCertificate) => {
            state.probes.remember(app.id.as_str(), &app.host, true);
            *asks = Some(true);
            Ok(())
        }
        Err(e) => {
            tracing::warn!(app = %app.id, error = %e, "upstream request failed");
            Err(StatusCode::BAD_GATEWAY)
        }
    }
}

/// Starts HTTP/1.1 on an established upstream connection.
async fn start_http(io: Box<dyn UpstreamIo>) -> Result<SendRequest<ProxyBody>, UpstreamError> {
    let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
    tokio::spawn(async move {
        if let Err(e) = connection.await {
            tracing::debug!(error = %e, "upstream connection ended");
        }
    });
    Ok(sender)
}

/// Sends on the tunnel's upstream connection, opening it first if needed.
async fn send_upstream(
    state: &State,
    tunnel: &Tunnel,
    req: Request<ProxyBody>,
    certificate: Option<&CertificateId>,
) -> Result<Response<Incoming>, UpstreamError> {
    let mut guard = tunnel.upstream.lock().await;
    let reusable = match guard.as_mut() {
        Some(upstream) => upstream.sender.ready().await.is_ok(),
        None => false,
    };
    if !reusable {
        *guard = None;
        *guard = Some(connect_upstream(state, tunnel, certificate).await?);
    }
    let Some(upstream) = guard.as_mut() else {
        return Err(UpstreamError::Timeout);
    };
    let sending = upstream.sender.send_request(req);
    // A portal that renegotiates answers only after the second handshake: a
    // stalled one must not hold the request forever.
    let sent = if tunnel.app.renegotiates {
        tokio::time::timeout(RESPONSE_HEADER_TIMEOUT, sending)
            .await
            .map_err(|_| UpstreamError::Timeout)?
    } else {
        sending.await
    };
    match sent {
        Ok(response) => Ok(response),
        Err(e) => {
            // A portal that renegotiates asks for the certificate after the
            // request went out, so a refused signature surfaces here, as a
            // failed request: prefer the vault's answer.
            match upstream
                .client_cert
                .as_ref()
                .and_then(|cert| cert.take_failure())
            {
                Some(failure) => Err(UpstreamError::Sign(failure)),
                None => Err(UpstreamError::Http(e)),
            }
        }
    }
}

async fn connect_upstream(
    state: &State,
    tunnel: &Tunnel,
    certificate: Option<&CertificateId>,
) -> Result<Upstream, UpstreamError> {
    let app = &tunnel.app;
    let connector = &state.connector;
    let remote = match certificate {
        Some(id) => Some(Arc::new(
            RemoteClientCert::fetch(
                Arc::clone(&state.deps.signer),
                id.clone(),
                tunnel.context.clone(),
                state.sign_timeout,
            )
            .await?,
        )),
        None => None,
    };
    let resolver: Arc<dyn ResolvesClientCert> = match &remote {
        Some(remote) => Arc::clone(remote) as Arc<dyn ResolvesClientCert>,
        None => Arc::new(NoClientCert),
    };
    let io = match connector.connect(app, resolver).await {
        Ok(io) => io,
        Err(e) => {
            // rustls only says "handshake failed": prefer the vault's answer.
            if let Some(failure) = remote.as_ref().and_then(|r| r.take_failure()) {
                return Err(UpstreamError::Sign(failure));
            }
            return Err(e);
        }
    };
    let sender = start_http(io).await?;
    Ok(Upstream {
        sender,
        client_cert: remote,
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    fn app() -> Application {
        Application {
            id: sinete_packs::apps::AppId::new("br/test"),
            host: "portal.example".into(),
            port: 443,
            connect_to: None,
            certificate: None,
            observation: false,
            listed: true,
            renegotiates: false,
            passthrough_for: None,
        }
    }

    #[test]
    fn host_header_must_name_the_app() {
        let app = app();
        let mut h = HeaderMap::new();
        assert!(!host_matches(&h, &app));
        for (value, ok) in [
            ("portal.example", true),
            ("Portal.Example:443", true),
            ("portal.example:8443", false),
            ("other.example", false),
            ("portal.example.evil", false),
        ] {
            h.insert(HOST, HeaderValue::from_static(value));
            assert_eq!(host_matches(&h, &app), ok, "{value}");
        }
    }

    #[test]
    fn exactly_one_host_header_is_required() {
        let mut h = HeaderMap::new();
        assert!(!has_single_host(&h));
        h.append(HOST, HeaderValue::from_static("portal.example"));
        assert!(has_single_host(&h));
        h.append(HOST, HeaderValue::from_static("evil.example"));
        assert!(!has_single_host(&h));
    }

    #[test]
    fn the_portal_is_sent_the_apps_own_authority() {
        let mut app = app();
        assert_eq!(upstream_host(&app).unwrap(), "portal.example");
        app.port = 8443;
        assert_eq!(upstream_host(&app).unwrap(), "portal.example:8443");
    }

    #[test]
    fn strips_hop_by_hop_headers() {
        let mut h = HeaderMap::new();
        h.insert(CONNECTION, HeaderValue::from_static("keep-alive, x-secret"));
        h.insert("x-secret", HeaderValue::from_static("1"));
        h.insert("keep-alive", HeaderValue::from_static("timeout=5"));
        h.insert("proxy-authorization", HeaderValue::from_static("Basic x"));
        h.insert("accept", HeaderValue::from_static("*/*"));
        strip_hop_by_hop(&mut h);
        assert_eq!(h.len(), 1);
        assert!(h.contains_key("accept"));
    }
}
