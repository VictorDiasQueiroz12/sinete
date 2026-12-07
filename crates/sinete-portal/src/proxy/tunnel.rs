use std::convert::Infallible;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use http::{Response, StatusCode};
use hyper::client::conn::http1::SendRequest;
use hyper::service;
use hyper_util::rt::{TokioIo, TokioTimer};
use rustls::ServerConfig;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use secrecy::ExposeSecret;
use sinete_packs::apps::{Application, CertificateId};
use tokio_rustls::TlsAcceptor;

use super::block::{BlockPage, BlockReason};
use super::chooser::ChoiceKey;
use super::meter::OutcomeWrites;
use super::request;
use super::resolve::ClientCertificate;
use super::response::ProxyBody;
use super::server::{HEADER_READ_TIMEOUT, State};
use crate::recorder::{self, SessionInfo, SessionRecorder, SessionSummary};
use crate::signer::{AllowedCertificate, RemoteClientCert, SigningContext};

/// Longest the tunnel waits for outcome writes before it records its close.
const OUTCOME_DRAIN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Serves the one leaf certificate of a tunnel, and refuses a client hello
/// whose SNI names another host.
struct TunnelCert {
    host: String,
    key: Arc<CertifiedKey>,
}

impl fmt::Debug for TunnelCert {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TunnelCert")
            .field("host", &self.host)
            .finish_non_exhaustive()
    }
}

impl ResolvesServerCert for TunnelCert {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        match client_hello.server_name() {
            Some(name) if !name.trim_end_matches('.').eq_ignore_ascii_case(&self.host) => None,
            _ => Some(Arc::clone(&self.key)),
        }
    }
}

/// The connection to the portal, with the resolver that signs on it.
pub(super) struct Upstream {
    pub(super) sender: SendRequest<ProxyBody>,
    /// Keeps the vault's answer when a signature made after the connection
    /// was opened (a renegotiation) is refused.
    pub(super) client_cert: Option<Arc<RemoteClientCert>>,
}

/// One browser tunnel to one application host.
pub(super) struct Tunnel {
    pub(super) context: SigningContext,
    pub(super) app: Arc<Application>,
    pub(super) actor: String,
    pub(super) next_sequence: AtomicU64,
    pub(super) upstream: tokio::sync::Mutex<Option<Upstream>>,
    /// The resolved client certificate, once known.
    pub(super) certificate: tokio::sync::Mutex<Option<ClientCertificate>>,
    /// Whether the portal asks for a client certificate, once probed.
    pub(super) asks: tokio::sync::Mutex<Option<bool>>,
    /// The vault's list, once fetched.
    pub(super) allowed: tokio::sync::Mutex<Option<Vec<AllowedCertificate>>>,
    /// The session's recording; `None` if it could not be opened.
    pub(super) recording: Option<Arc<dyn SessionRecorder>>,
    /// Exchange outcome writes still running; awaited before the close.
    pub(super) outcomes: OutcomeWrites,
}
impl Tunnel {
    pub(super) fn choice_key(&self) -> ChoiceKey {
        ChoiceKey {
            device: self.context.device.id.clone(),
            token_sha256: recorder::sha256_hex(self.context.token.expose_secret().as_bytes()),
            app: self.app.id.clone(),
        }
    }

    fn reference(&self, sequence: u64) -> String {
        format!("sessão {} · seq {sequence}", self.context.session.as_uuid())
    }

    pub(super) fn block(
        &self,
        reason: BlockReason,
        sequence: u64,
        code: StatusCode,
    ) -> Response<ProxyBody> {
        self.block_for(reason, sequence, code, None)
    }

    pub(super) fn block_for(
        &self,
        reason: BlockReason,
        sequence: u64,
        code: StatusCode,
        used: Option<&CertificateId>,
    ) -> Response<ProxyBody> {
        self.block_page(reason, sequence, used, false)
            .response(code)
    }

    /// Like [`Tunnel::block_for`], for a refusal that came after the request
    /// went to the portal (the signature of a renegotiation): the page says
    /// the request reached the portal without a certificate.
    pub(super) fn block_after_request(
        &self,
        reason: BlockReason,
        sequence: u64,
        code: StatusCode,
        used: Option<&CertificateId>,
    ) -> Response<ProxyBody> {
        self.block_page(reason, sequence, used, true).response(code)
    }

    fn block_page(
        &self,
        reason: BlockReason,
        sequence: u64,
        used: Option<&CertificateId>,
        request_reached_portal: bool,
    ) -> BlockPage {
        let certificate = match &reason {
            BlockReason::Denied(_) => used
                .or(self.app.certificate.as_ref())
                .map(|c| c.as_str().to_owned()),
            _ => None,
        };
        let reference = match &reason {
            BlockReason::Denied(d) => d.event.clone().unwrap_or_else(|| self.reference(sequence)),
            _ => self.reference(sequence),
        };
        BlockPage {
            reason,
            site: self.app.host.clone(),
            certificate,
            reference,
            request_reached_portal,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub(super) enum TunnelError {
    #[error("TLS configuration: {0}")]
    Config(#[from] rustls::Error),
    #[error("browser TLS handshake: {0}")]
    Handshake(std::io::Error),
    #[error("HTTP: {0}")]
    Http(#[from] hyper::Error),
}

pub(super) async fn run_tunnel(
    state: Arc<State>,
    mut tunnel: Tunnel,
    leaf: Arc<CertifiedKey>,
    upgraded: hyper::upgrade::Upgraded,
) -> Result<(), TunnelError> {
    let mut config = ServerConfig::builder_with_provider(Arc::clone(&state.provider))
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_cert_resolver(Arc::new(TunnelCert {
            host: tunnel.app.host.clone(),
            key: leaf,
        }));
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tls = tokio::time::timeout(
        HEADER_READ_TIMEOUT,
        TlsAcceptor::from(Arc::new(config)).accept(TokioIo::new(upgraded)),
    )
    .await
    .map_err(|_| TunnelError::Handshake(std::io::ErrorKind::TimedOut.into()))?
    .map_err(TunnelError::Handshake)?;

    let info = SessionInfo {
        session: tunnel.context.session,
        app: tunnel.app.id.clone(),
        host: tunnel.app.host.clone(),
        listed: tunnel.app.listed,
        observation: tunnel.app.observation,
        passthrough_for: tunnel.app.passthrough_for.clone(),
        actor: tunnel.actor.clone(),
        device: tunnel.context.device.clone(),
        source_ip: tunnel.context.source_ip,
        trace_id: tunnel.context.trace_id.clone(),
    };
    tunnel.recording = match state.deps.recorder.open_session(&info).await {
        Ok(recording) => Some(recording),
        Err(e) => {
            tracing::warn!(app = %tunnel.app.id, error = %e, "session not recorded; tunnel refused");
            None
        }
    };

    let tunnel = Arc::new(tunnel);
    let service = {
        let tunnel = Arc::clone(&tunnel);
        service::service_fn(move |req| {
            let state = Arc::clone(&state);
            let tunnel = Arc::clone(&tunnel);
            async move { Ok::<_, Infallible>(request::handle_request(&state, &tunnel, req).await) }
        })
    };
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_READ_TIMEOUT);
    let served = builder.serve_connection(TokioIo::new(tls), service).await;
    if let Some(recording) = &tunnel.recording {
        // Every exchange outcome goes into the ledger before the close.
        if tokio::time::timeout(OUTCOME_DRAIN_TIMEOUT, tunnel.outcomes.drained())
            .await
            .is_err()
        {
            tracing::warn!(app = %tunnel.app.id, "exchange outcomes still pending at close");
        }
        let summary = SessionSummary {
            requests: tunnel.next_sequence.load(Ordering::Relaxed),
        };
        if let Err(e) = recording.close(summary).await {
            tracing::warn!(app = %tunnel.app.id, error = %e, "session close not recorded");
        }
    }
    served?;
    Ok(())
}
