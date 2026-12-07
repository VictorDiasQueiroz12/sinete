use std::sync::Arc;
use std::sync::atomic::AtomicU64;

use http::header::PROXY_AUTHENTICATE;
use http::{HeaderValue, Method, Request, Response, StatusCode};
use hyper::body::Incoming;
use sinete_packs::apps::{AppError, Application};

use super::block::BlockReason;
use super::meter::OutcomeWrites;
use super::response;
use super::response::ProxyBody;
use super::server::{Client, Proxy};
use super::tunnel;
use super::tunnel::Tunnel;
use crate::identity::{self, SessionError, SessionQuery};
use crate::recorder::SessionId;
use crate::signer::SigningContext;
#[allow(clippy::too_many_lines)]
pub(super) async fn handle_connect(
    proxy: Proxy,
    client: Arc<Client>,
    req: Request<Incoming>,
) -> Response<ProxyBody> {
    if req.method() != Method::CONNECT {
        return response::status(StatusCode::METHOD_NOT_ALLOWED);
    }
    let Some(authority) = req.uri().authority().cloned() else {
        return response::status(StatusCode::BAD_REQUEST);
    };
    let Some(port) = authority.port_u16() else {
        return response::status(StatusCode::BAD_REQUEST);
    };
    let site = authority.to_string();
    let Some(device) = client.device.clone() else {
        return response::refuse(BlockReason::DeviceMissing, site, StatusCode::FORBIDDEN);
    };
    let Some(token) = identity::bearer_token(req.headers()) else {
        let mut res = response::refuse(
            BlockReason::SessionMissing,
            site,
            StatusCode::PROXY_AUTHENTICATION_REQUIRED,
        );
        res.headers_mut().insert(
            PROXY_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"sinete\""),
        );
        return res;
    };
    let app = match proxy.route(authority.host(), port) {
        Ok(app) => app,
        Err(e) => {
            let reason = if matches!(e, AppError::PortNotAllowed) {
                BlockReason::PortNotAllowed
            } else {
                BlockReason::UnknownHost
            };
            return response::refuse(reason, site, StatusCode::FORBIDDEN);
        }
    };
    let state = proxy.state;
    let app = match (&app.connect_to, state.connect_overrides.get(&app.host)) {
        (None, Some(addr)) => Arc::new(Application {
            connect_to: Some(addr.clone()),
            ..(*app).clone()
        }),
        _ => app,
    };

    let session = SessionId::new();
    let trace_id = session.as_uuid().simple().to_string();
    let source_ip = Some(client.peer.ip());
    let query = SessionQuery {
        device: &device,
        app: &app.id,
        // A third-party host is verified as the application it serves.
        host: app.passthrough_for.as_deref().unwrap_or(&app.host),
        source_ip,
        trace_id: &trace_id,
    };
    let verified = match state.deps.sessions.verify(&token, query).await {
        Ok(v) => v,
        Err(SessionError::Invalid) => return response::refuse_invalid_session(site),
        // Same page as before, but unmarked: the session itself may be fine.
        Err(SessionError::Refused) => {
            return response::refuse(BlockReason::SessionInvalid, site, StatusCode::FORBIDDEN);
        }
        Err(SessionError::AssuranceRequired) => return response::refuse_for_assurance(site),
        Err(SessionError::DeviceNotReleased) => return response::refuse_device_not_released(site),
        Err(SessionError::Unavailable(e)) => {
            tracing::warn!(error = %e, "session verifier unavailable");
            return response::refuse(
                BlockReason::VaultUnavailable,
                site,
                StatusCode::SERVICE_UNAVAILABLE,
            );
        }
    };
    let leaf = match state.leaves.get(&app.host) {
        Ok(leaf) => leaf,
        Err(e) => {
            tracing::error!(app = %app.id, error = %e, "cannot mint leaf certificate");
            return response::status(StatusCode::BAD_GATEWAY);
        }
    };
    let tunnel = Tunnel {
        context: SigningContext {
            app: app.id.clone(),
            host: app.host.clone(),
            session,
            token,
            device,
            source_ip,
            trace_id,
        },
        app,
        actor: verified.actor,
        next_sequence: AtomicU64::new(0),
        upstream: tokio::sync::Mutex::new(None),
        certificate: tokio::sync::Mutex::new(None),
        asks: tokio::sync::Mutex::new(None),
        allowed: tokio::sync::Mutex::new(verified.allowed),
        recording: None,
        outcomes: OutcomeWrites::default(),
    };
    tokio::spawn(async move {
        match hyper::upgrade::on(req).await {
            Ok(upgraded) => {
                let app = tunnel.app.id.clone();
                if let Err(e) = tunnel::run_tunnel(state, tunnel, leaf, upgraded).await {
                    tracing::debug!(%app, error = %e, "tunnel ended");
                }
            }
            Err(e) => tracing::debug!(error = %e, "CONNECT upgrade failed"),
        }
    });
    response::status(StatusCode::OK)
}
