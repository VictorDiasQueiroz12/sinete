//! How the app talks to the agent.
//!
//! [`AgentClient`] hides the transport. The real mode uses [`LocalAgent`],
//! which runs the agent's [`PortalHandler`] in this process and calls it
//! directly; its events reach the app through an [`EventFeed`]. The
//! demonstration uses the demo service's socket ([`SocketClient`], macOS and
//! Linux) or [`FakeAgent`], an in-memory stand-in (Windows, and tests). The
//! real mode never falls back to the fake.

use std::future::Future;
use std::hash::{Hash, Hasher};
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use iced::futures::Stream;
use sinete_agent::ipc::protocol::{
    AccessPath, CertificateId, CertificateKind, CertificateSummary, DeviceFlowInfo, ErrorCode,
    ErrorInfo, Event, NativeInfo, NativeState, Notice, NoticeLevel, NoticeList, PickRequest,
    PickRequestId, ProgramInfo, Request, Response, StatusInfo, UsageEntry, UsageReport, UserInfo,
};
#[cfg(target_os = "macos")]
use sinete_agent::native::MacOsToken;
#[cfg(any(windows, target_os = "macos"))]
use sinete_agent::native::Native;
use sinete_agent::portal::Portal;
use sinete_agent::service::{Handler, PortalHandler};
use tokio::sync::broadcast;

/// Future returned by [`AgentClient::call`].
pub(crate) type CallFuture = Pin<Box<dyn Future<Output = Result<Response, ClientError>> + Send>>;

/// Why a call to the service failed. The in-process agent never fails a
/// call: its errors are [`Response::Error`] answers.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ClientError {
    /// Nothing answers on the socket: the service is not running.
    #[error("agent service not reachable")]
    #[cfg_attr(not(unix), allow(dead_code))] // only the Unix transport exists yet
    Unreachable,
    /// The service answered with something the app does not understand, or
    /// the connection broke mid-call.
    #[error("{0}")]
    #[cfg_attr(not(unix), allow(dead_code))] // only the Unix transport exists yet
    Protocol(String),
}

/// A way to send requests to the agent service.
pub(crate) trait AgentClient: Send + Sync + 'static {
    /// Sends `request` and resolves to the service's response.
    fn call(&self, request: Request) -> CallFuture;
}

/// Events kept for a slow app before the oldest are skipped.
const EVENT_BUFFER: usize = 32;

/// The agent in this process: a [`PortalHandler`] answered by direct calls,
/// without a socket or peer check. The handler's background work (the
/// pairing poll and the session expiry) runs on the app's Tokio runtime and stops when the last clone is dropped.
#[derive(Debug, Clone)]
pub(crate) struct LocalAgent {
    handler: Arc<PortalHandler>,
    #[cfg(target_os = "macos")]
    _broker: Option<Arc<DesktopBroker>>,
}

#[cfg(target_os = "macos")]
#[derive(Debug)]
struct DesktopBroker(tokio::task::AbortHandle);

#[cfg(target_os = "macos")]
impl Drop for DesktopBroker {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[cfg(target_os = "macos")]
fn macos_native(
    folder: &Path,
    events: &broadcast::Sender<Event>,
) -> Option<(Arc<Native>, Arc<DesktopBroker>)> {
    let executable = std::env::current_exe().ok()?;
    let host = executable.parent()?.join("SinetePreview");
    if !host.is_file() {
        return None;
    }
    tokio::runtime::Handle::try_current().ok()?;
    let token = match MacOsToken::open(&host) {
        Ok(token) => Arc::new(token),
        Err(error) => {
            tracing::warn!(%error, "cannot open the macOS token host");
            return None;
        }
    };
    let engine = Native::new(token.clone(), folder, events.clone());
    let broker = match token.bind(engine.clone()) {
        Ok(broker) => broker,
        Err(error) => {
            tracing::warn!(%error, "cannot start the macOS token broker");
            return None;
        }
    };
    if engine.recover().is_err() {
        tracing::warn!("leftover certificates could not be removed");
    }
    let task = tokio::spawn(async move {
        if let Err(error) = broker.serve(std::future::pending()).await {
            tracing::warn!(%error, "the macOS token broker stopped");
        }
    });
    Some((engine, Arc::new(DesktopBroker(task.abort_handle()))))
}

impl LocalAgent {
    /// Runs `portal` and returns the client and the feed of its events.
    /// When supplied, `native_folder` holds the platform installer's record.
    pub(crate) fn start(portal: Portal, native_folder: Option<&Path>) -> (Self, EventFeed) {
        let (events, _) = broadcast::channel(EVENT_BUFFER);
        #[cfg(target_os = "macos")]
        let (handler, broker) = match native_folder.and_then(|folder| macos_native(folder, &events))
        {
            Some((engine, broker)) => (
                PortalHandler::with_native(portal, events.clone(), engine),
                Some(broker),
            ),
            None => (PortalHandler::new(portal, events.clone()), None),
        };
        #[cfg(windows)]
        let handler = match native_folder {
            Some(folder) => {
                let installer = Arc::new(sinete_agent::native::WindowsInstaller::new());
                let engine = Native::new(installer, folder, events.clone());
                // What a crash left in the system's store goes first.
                if engine.recover().is_err() {
                    tracing::warn!("leftover certificates could not be removed");
                }
                serve_broker(&engine);
                PortalHandler::with_native(portal, events.clone(), engine)
            }
            None => PortalHandler::new(portal, events.clone()),
        };
        #[cfg(not(any(windows, target_os = "macos")))]
        let handler = {
            let _ = native_folder;
            PortalHandler::new(portal, events.clone())
        };
        (
            Self {
                handler: Arc::new(handler),
                #[cfg(target_os = "macos")]
                _broker: broker,
            },
            EventFeed::new(events),
        )
    }
}

/// Windows: opens the named pipe that the key storage provider's DLL
/// calls, served by `engine`. Any program of the user may connect (the DLL
/// is loaded into browsers and others); the broker describes the caller from
/// what the system reports and the engine asks the person.
#[cfg(windows)]
fn serve_broker(engine: &Arc<Native>) {
    use sinete_agent::native::{Broker, Gateway, PeerPolicy, WindowsBroker};

    let Some(user) = WindowsBroker::session_user() else {
        tracing::warn!("cannot read the user's identifier: the certificate pipe stays closed");
        return;
    };
    let gateway: Arc<dyn Gateway> = engine.clone();
    let broker = Broker::new(gateway, PeerPolicy::Caller { user });
    match WindowsBroker::bind(broker) {
        Ok(pipe) => {
            tokio::spawn(async move {
                if let Err(error) = pipe.serve(std::future::pending()).await {
                    tracing::warn!(%error, "the certificate pipe stopped");
                }
            });
        }
        Err(error) => tracing::warn!(%error, "cannot open the certificate pipe"),
    }
}

impl AgentClient for LocalAgent {
    fn call(&self, request: Request) -> CallFuture {
        let handler = Arc::clone(&self.handler);
        Box::pin(async move { Ok(handler.handle(request).await) })
    }
}

fn next_feed_id() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// The events of one [`LocalAgent`], for an iced subscription
/// ([`events`]). Two feeds are the same subscription only if they come from
/// the same agent.
#[derive(Debug, Clone)]
pub(crate) struct EventFeed {
    id: u64,
    events: broadcast::Sender<Event>,
}

impl EventFeed {
    fn new(events: broadcast::Sender<Event>) -> Self {
        Self {
            id: next_feed_id(),
            events,
        }
    }
}

impl Hash for EventFeed {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.id.hash(state);
    }
}

/// The events published by the feed's agent from now on, in order. Events
/// a slow app missed are skipped; the stream ends with the agent.
pub(crate) fn events(feed: &EventFeed) -> impl Stream<Item = Event> + Send + use<> {
    iced::futures::stream::unfold(feed.events.subscribe(), |mut receiver| async move {
        loop {
            match receiver.recv().await {
                Ok(event) => return Some((event, receiver)),
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    tracing::warn!(skipped, "agent events skipped");
                }
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    })
}

/// Longest time a call may take before the service is considered gone.
#[cfg(unix)]
const CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(3);

/// Client for the demo service over its local socket. Opens one short
/// connection per call, so a restarted service is picked up transparently.
#[cfg(unix)]
#[derive(Debug, Clone)]
pub(crate) struct SocketClient {
    path: Option<std::path::PathBuf>,
    #[cfg(target_os = "macos")]
    demo: bool,
}

#[cfg(unix)]
impl SocketClient {
    /// Client for the selected socket. If its path is unavailable, every
    /// call fails with [`ClientError::Unreachable`].
    pub(crate) fn from_env(demo: bool) -> Self {
        use sinete_agent::ipc::paths;

        #[cfg(target_os = "macos")]
        if demo {
            return Self {
                path: paths::macos_demo_socket_path().ok(),
                demo,
            };
        }
        #[cfg(not(target_os = "macos"))]
        let _ = demo;

        Self {
            path: paths::default_socket_path().ok(),
            #[cfg(target_os = "macos")]
            demo,
        }
    }
}

#[cfg(unix)]
impl AgentClient for SocketClient {
    fn call(&self, request: Request) -> CallFuture {
        let path = self.path.clone();
        #[cfg(target_os = "macos")]
        let demo = self.demo;
        Box::pin(async move {
            let Some(path) = path else {
                return Err(ClientError::Unreachable);
            };
            let call = async move {
                #[cfg(target_os = "macos")]
                if demo {
                    return call_demo_socket(&path, request).await;
                }
                call_socket(path, request).await
            };
            match tokio::time::timeout(CALL_TIMEOUT, call).await {
                Ok(result) => result,
                Err(_) => Err(ClientError::Unreachable),
            }
        })
    }
}

#[cfg(target_os = "macos")]
async fn call_demo_socket(
    path: &std::path::Path,
    request: Request,
) -> Result<Response, ClientError> {
    use sinete_agent::ipc::client::IpcClient;
    use sinete_agent::ipc::paths;
    use tokio::net::UnixStream;

    let expected_uid =
        paths::validate_macos_demo_socket(path).map_err(|_| ClientError::Unreachable)?;
    let stream = UnixStream::connect(path)
        .await
        .map_err(|_| ClientError::Unreachable)?;
    let peer = stream.peer_cred().map_err(|_| ClientError::Unreachable)?;
    if peer.uid() != expected_uid {
        return Err(ClientError::Unreachable);
    }
    IpcClient::from_stream(stream)
        .request(request)
        .await
        .map_err(|e| ClientError::Protocol(e.to_string()))
}

#[cfg(unix)]
async fn call_socket(path: std::path::PathBuf, request: Request) -> Result<Response, ClientError> {
    use sinete_agent::ipc::client::IpcClient;

    let mut client = IpcClient::connect(&path)
        .await
        .map_err(|_| ClientError::Unreachable)?;
    client
        .request(request)
        .await
        .map_err(|e| ClientError::Protocol(e.to_string()))
}

/// In-memory agent with demo data, for the Windows demonstration and for
/// tests. Holds no secrets: there are none to hold.
#[derive(Debug, Default)]
#[cfg_attr(unix, allow(dead_code))] // the demo uses the socket on Unix
pub(crate) struct FakeAgent {
    state: Mutex<FakeState>,
}

#[derive(Debug)]
struct FakeState {
    paused: bool,
    logged_in: bool,
    pending_pick: Option<PickRequest>,
}

impl Default for FakeState {
    fn default() -> Self {
        Self {
            paused: false,
            logged_in: false,
            pending_pick: Some(demo_pick()),
        }
    }
}

#[cfg_attr(unix, allow(dead_code))] // the demo uses the socket on Unix
impl FakeAgent {
    /// A fake agent with one pending certificate choice.
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    #[expect(
        clippy::disallowed_methods,
        reason = "poisoned-mutex read kept as is; the behaviour change is a separate pull request"
    )]
    fn respond(&self, request: Request) -> Response {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        match request {
            Request::Status => Response::Status(StatusInfo {
                agent_version: env!("CARGO_PKG_VERSION").to_owned(),
                user: state.logged_in.then(|| UserInfo {
                    display_name: "Ana Souza".to_owned(),
                    email: "ana@exemplo.com.br".to_owned(),
                    organization: "Escritório Exemplo".to_owned(),
                }),
                device_attested: false,
                edge_connected: false,
                paused: state.paused,
                pending_pick: state.pending_pick.clone(),
                session: None,
            }),
            Request::StartLogin => {
                state.logged_in = true;
                Response::LoginStarted(DeviceFlowInfo {
                    verification_uri: "https://sinete.invalid/device".to_owned(),
                    user_code: "WDJB-MJHT".to_owned(),
                    expires_in_secs: 900,
                })
            }
            Request::PickCertificate(answer) => match &state.pending_pick {
                Some(pick) if pick.id == answer.request => {
                    state.pending_pick = None;
                    Response::Ack
                }
                _ => Response::Error(ErrorInfo::new(
                    ErrorCode::UnknownPickRequest,
                    "no such certificate choice",
                )),
            },
            Request::ListNotices => Response::Notices(NoticeList {
                notices: vec![
                    Notice {
                        id: "demo-1".to_owned(),
                        level: NoticeLevel::Warning,
                        title: "Certificado vence em 15 dias".to_owned(),
                        body: "O e-CNPJ de EXEMPLO COMERCIO LTDA vence em 12/12/2026.".to_owned(),
                        published_at: "2026-11-27T09:00:00Z".to_owned(),
                    },
                    Notice {
                        id: "demo-2".to_owned(),
                        level: NoticeLevel::Info,
                        title: "Bem-vindo ao Sinete".to_owned(),
                        body: "Seus certificados agora ficam no cofre central.".to_owned(),
                        published_at: "2026-11-20T09:00:00Z".to_owned(),
                    },
                ],
            }),
            Request::MyUsage => Response::Usage(UsageReport {
                period_days: 30,
                entries: vec![
                    UsageEntry {
                        certificate_holder: "EXEMPLO COMERCIO LTDA".to_owned(),
                        path: AccessPath::Proxy,
                        target: "cav.receita.fazenda.gov.br".to_owned(),
                        count: 12,
                        last_used_at: "2026-11-26T15:42:00Z".to_owned(),
                    },
                    UsageEntry {
                        certificate_holder: "JOAO DA SILVA".to_owned(),
                        path: AccessPath::Token,
                        target: "ReceitanetBX.exe".to_owned(),
                        count: 2,
                        last_used_at: "2026-11-25T10:03:00Z".to_owned(),
                    },
                ],
            }),
            Request::SetPaused { paused } => {
                state.paused = paused;
                Response::Ack
            }
            Request::NativeStatus => Response::Native(NativeInfo {
                state: NativeState::Off,
                certificates: Vec::new(),
                organization: None,
                person: None,
            }),
            Request::ConfirmUse(_) => Response::Error(ErrorInfo::new(
                ErrorCode::UnknownConfirmRequest,
                "no confirmation is pending",
            )),
            Request::SignOut => {
                state.logged_in = false;
                Response::Ack
            }
        }
    }
}

impl AgentClient for FakeAgent {
    fn call(&self, request: Request) -> CallFuture {
        let response = self.respond(request);
        Box::pin(async move { Ok(response) })
    }
}

#[cfg_attr(unix, allow(dead_code))] // the demo uses the socket on Unix
fn demo_pick() -> PickRequest {
    PickRequest {
        id: PickRequestId(1),
        program: ProgramInfo {
            name: "ReceitanetBX.exe".to_owned(),
            path: r"C:\Arquivos de Programas\Receitanet\ReceitanetBX.exe".to_owned(),
            publisher: Some("Serpro".to_owned()),
        },
        candidates: vec![
            CertificateSummary {
                id: CertificateId("demo-ecnpj".to_owned()),
                holder: "EXEMPLO COMERCIO LTDA".to_owned(),
                document: "12.345.678/0001-90".to_owned(),
                kind: CertificateKind::ECnpj,
                not_after: "2026-12-12".to_owned(),
            },
            CertificateSummary {
                id: CertificateId("demo-ecpf".to_owned()),
                holder: "JOAO DA SILVA".to_owned(),
                document: "123.456.789-09".to_owned(),
                kind: CertificateKind::ECpf,
                not_after: "2027-08-30".to_owned(),
            },
        ],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sinete_agent::ipc::protocol::PickCertificateResponse;

    #[tokio::test]
    async fn fake_pick_is_answered_once() {
        let fake = FakeAgent::new();
        let Response::Status(status) = fake.call(Request::Status).await.unwrap() else {
            panic!("status");
        };
        let pick = status.pending_pick.unwrap();
        let answer = Request::PickCertificate(PickCertificateResponse {
            request: pick.id,
            certificate: Some(pick.candidates[0].id.clone()),
        });
        assert_eq!(fake.call(answer.clone()).await.unwrap(), Response::Ack);
        assert!(matches!(
            fake.call(answer).await.unwrap(),
            Response::Error(_)
        ));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn socket_client_without_service_is_unreachable() {
        let client = SocketClient {
            path: Some(std::env::temp_dir().join("sinete-agent-ui-test-no-such.sock")),
            #[cfg(target_os = "macos")]
            demo: false,
        };
        assert_eq!(
            client.call(Request::Status).await,
            Err(ClientError::Unreachable)
        );
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn demo_socket_accepts_the_demo_service_and_rejects_an_alias() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};

        use sinete_agent::ipc::paths::prepare_macos_demo_socket_dir;
        use sinete_agent::ipc::peer::MacOsDemoPeerVerifier;
        use sinete_agent::service::{Service, fake_handler};
        use tokio::net::UnixListener;
        use tokio::sync::oneshot;

        struct Scratch(std::path::PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let base = std::env::temp_dir().join(format!("sn-ui-{}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&base)
            .unwrap();
        let scratch = Scratch(base);
        let (dir, uid) = prepare_macos_demo_socket_dir(&scratch.0).unwrap();
        let (handler, events) = fake_handler();
        let service =
            Service::bind(&dir, MacOsDemoPeerVerifier::new(uid), handler, events).unwrap();
        let path = service.socket_path().to_path_buf();
        let client = SocketClient {
            path: Some(path.clone()),
            demo: true,
        };
        let (stop, stopped) = oneshot::channel();
        let serve = tokio::spawn(async move {
            service
                .serve(async {
                    let _ = stopped.await;
                })
                .await
        });
        assert!(matches!(
            client.call(Request::Status).await,
            Ok(Response::Status(_))
        ));
        stop.send(()).unwrap();
        serve.await.unwrap().unwrap();

        let normal_dir = scratch.0.join("sinete");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&normal_dir)
            .unwrap();
        let normal_path = normal_dir.join("agent.sock");
        let normal = UnixListener::bind(&normal_path).unwrap();
        std::fs::set_permissions(&normal_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&normal_path, path).unwrap();
        assert_eq!(
            client.call(Request::Status).await,
            Err(ClientError::Unreachable)
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(25), normal.accept())
                .await
                .is_err()
        );
    }
}
