//! How the app talks to the agent service.
//!
//! [`AgentClient`] hides the transport so the UI can run against the real
//! service ([`SocketClient`]) or against [`FakeAgent`], an in-memory stand-in
//! used when the service is not running (and in tests).

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use sinete_agent::ipc::protocol::{
    AccessPath, CertificateId, CertificateKind, CertificateSummary, DeviceFlowInfo, ErrorCode,
    ErrorInfo, Notice, NoticeLevel, NoticeList, PickRequest, PickRequestId, ProgramInfo, Request,
    Response, StatusInfo, UsageEntry, UsageReport, UserInfo,
};

/// Future returned by [`AgentClient::call`].
pub(crate) type CallFuture = Pin<Box<dyn Future<Output = Result<Response, ClientError>> + Send>>;

/// Why a call to the service failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum ClientError {
    /// Nothing answers on the socket: the service is not running.
    #[error("agent service not reachable")]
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

/// Longest time a call may take before the service is considered gone.
const CALL_TIMEOUT: Duration = Duration::from_secs(3);

/// Client for the real service over its local socket. Opens one short
/// connection per call, so a restarted service is picked up transparently.
#[derive(Debug, Clone)]
pub(crate) struct SocketClient {
    path: Option<std::path::PathBuf>,
}

impl SocketClient {
    /// Client for the default socket path. If there is no per-user runtime
    /// directory, every call fails with [`ClientError::Unreachable`].
    pub(crate) fn from_env() -> Self {
        Self {
            path: sinete_agent::ipc::paths::default_socket_path().ok(),
        }
    }
}

impl AgentClient for SocketClient {
    fn call(&self, request: Request) -> CallFuture {
        let path = self.path.clone();
        Box::pin(async move {
            let Some(path) = path else {
                return Err(ClientError::Unreachable);
            };
            match tokio::time::timeout(CALL_TIMEOUT, call_socket(path, request)).await {
                Ok(result) => result,
                Err(_) => Err(ClientError::Unreachable),
            }
        })
    }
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

#[cfg(not(unix))]
#[allow(clippy::unused_async)] // same signature as the Unix transport
async fn call_socket(
    _path: std::path::PathBuf,
    _request: Request,
) -> Result<Response, ClientError> {
    // The Windows named-pipe transport is not implemented yet.
    Err(ClientError::Unreachable)
}

/// In-memory agent with demo data. Holds no secrets: there are none to hold.
#[derive(Debug, Default)]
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

impl FakeAgent {
    /// A fake agent with one pending certificate choice.
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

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
        }
    }
}

impl AgentClient for FakeAgent {
    fn call(&self, request: Request) -> CallFuture {
        let response = self.respond(request);
        Box::pin(async move { Ok(response) })
    }
}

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

    #[tokio::test]
    async fn socket_client_without_service_is_unreachable() {
        let client = SocketClient {
            path: Some(std::env::temp_dir().join("sinete-agent-ui-test-no-such.sock")),
        };
        assert_eq!(
            client.call(Request::Status).await,
            Err(ClientError::Unreachable)
        );
    }
}
