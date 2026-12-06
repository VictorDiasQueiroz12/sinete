//! Service skeleton: accepts app connections on the local socket,
//! authenticates the peer and answers requests.
//!
//! Requests are answered by a [`Handler`]: [`FakeHandler`] returns fixed
//! data for the demo, [`PortalHandler`] runs the live device flow of
//! [`crate::portal`] (pairing, then the isolated browser behind the local
//! proxy).
//!
//! [`Handler::handle`] is asynchronous so that a request that needs the
//! network (the pairing code) is answered with its real result. Work that
//! outlives a request (waiting for the pairing approval, the browser and
//! its proxy, the session expiry) runs in Tokio tasks that report through
//! the service's [`Event`] broadcast channel.

mod live;

use std::{
    future::Future,
    sync::atomic::{AtomicBool, Ordering},
};

use tokio::sync::broadcast;

pub use live::PortalHandler;

use crate::ipc::protocol::{
    AccessPath, DeviceFlowInfo, ErrorCode, ErrorInfo, Event, Notice, NoticeLevel, NoticeList,
    Request, Response, StatusInfo, UsageEntry, UsageReport,
};

/// Connections served at the same time; further ones are dropped.
pub const MAX_CONNECTIONS: usize = 16;

/// Answers requests from the app.
pub trait Handler: Send + Sync + 'static {
    /// Produces the response to `request`. Requests on one connection are
    /// answered in order, so a slow answer delays only that connection.
    fn handle(&self, request: Request) -> impl Future<Output = Response> + Send;
}

/// Handler returning fixed data, used until the real agent exists.
#[derive(Debug)]
pub struct FakeHandler {
    paused: AtomicBool,
    events: broadcast::Sender<Event>,
}

impl FakeHandler {
    /// Creates the handler; events it emits go to `events`.
    #[must_use]
    pub fn new(events: broadcast::Sender<Event>) -> Self {
        Self {
            paused: AtomicBool::new(false),
            events,
        }
    }
}

impl Handler for FakeHandler {
    fn handle(&self, request: Request) -> impl Future<Output = Response> + Send {
        std::future::ready(self.respond(&request))
    }
}

impl FakeHandler {
    fn respond(&self, request: &Request) -> Response {
        match request {
            Request::Status => Response::Status(StatusInfo {
                agent_version: env!("CARGO_PKG_VERSION").to_owned(),
                user: None,
                device_attested: false,
                edge_connected: false,
                paused: self.paused.load(Ordering::Relaxed),
                pending_pick: None,
                session: None,
            }),
            Request::StartLogin => Response::LoginStarted(DeviceFlowInfo {
                verification_uri: "https://sinete.invalid/device".to_owned(),
                user_code: "FAKE-CODE".to_owned(),
                expires_in_secs: 600,
            }),
            Request::ListNotices => Response::Notices(NoticeList {
                notices: vec![Notice {
                    id: "fake-1".to_owned(),
                    level: NoticeLevel::Info,
                    title: "Sinete agent".to_owned(),
                    body: "This agent is a development skeleton.".to_owned(),
                    published_at: "2026-01-01T00:00:00Z".to_owned(),
                }],
            }),
            Request::MyUsage => Response::Usage(UsageReport {
                period_days: 30,
                entries: vec![UsageEntry {
                    certificate_holder: "EXEMPLO LTDA".to_owned(),
                    path: AccessPath::Proxy,
                    target: "cav.receita.fazenda.gov.br".to_owned(),
                    count: 1,
                    last_used_at: "2026-01-01T00:00:00Z".to_owned(),
                }],
            }),
            &Request::SetPaused { paused } => {
                self.paused.store(paused, Ordering::Relaxed);
                // No subscriber is fine: nobody is listening for events.
                let _ = self.events.send(Event::PausedChanged { paused });
                Response::Ack
            }
            Request::PickCertificate(_) => Response::Error(ErrorInfo::new(
                ErrorCode::UnknownPickRequest,
                "no certificate choice is pending",
            )),
            Request::OpenPortal => Response::Error(ErrorInfo::new(
                ErrorCode::Unsupported,
                "the demonstration agent has no portal",
            )),
        }
    }
}

#[cfg(unix)]
pub use unix::Service;

#[cfg(unix)]
mod unix {
    use std::future::Future;
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::{Semaphore, broadcast, mpsc};

    use super::{Handler, MAX_CONNECTIONS};
    use crate::ipc::IpcError;
    use crate::ipc::codec::{decode_client, read_frame, send};
    use crate::ipc::paths::SOCKET_NAME;
    use crate::ipc::peer::PeerVerifier;
    use crate::ipc::protocol::{ErrorCode, ErrorInfo, Event, Response, ServerFrame};

    /// The listening service. Removes its socket file when dropped.
    pub struct Service<V, H> {
        listener: UnixListener,
        socket_path: PathBuf,
        verifier: Arc<V>,
        handler: Arc<H>,
        events: broadcast::Sender<Event>,
        connections: Arc<Semaphore>,
    }

    impl<V, H> std::fmt::Debug for Service<V, H> {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("Service")
                .field("socket_path", &self.socket_path)
                .finish_non_exhaustive()
        }
    }

    impl<V, H> Service<V, H>
    where
        V: PeerVerifier<UnixStream>,
        H: Handler,
    {
        /// Binds `<socket_dir>/agent.sock`. `socket_dir` must come from
        /// [`crate::ipc::paths::prepare_socket_dir`]. A stale socket from a
        /// previous run is replaced; any other file there is an error.
        ///
        /// # Errors
        ///
        /// [`IpcError::InsecureDirectory`] if something other than a socket
        /// is in the way, [`IpcError::Io`] if binding fails.
        pub fn bind(
            socket_dir: &Path,
            verifier: V,
            handler: H,
            events: broadcast::Sender<Event>,
        ) -> Result<Self, IpcError> {
            use std::os::unix::fs::{FileTypeExt, PermissionsExt};

            let socket_path = socket_dir.join(SOCKET_NAME);
            match std::fs::symlink_metadata(&socket_path) {
                Ok(meta) if meta.file_type().is_socket() => std::fs::remove_file(&socket_path)?,
                Ok(_) => {
                    return Err(IpcError::InsecureDirectory {
                        path: socket_path,
                        reason: "a file that is not a socket is in the way",
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            let listener = UnixListener::bind(&socket_path)?;
            std::fs::set_permissions(&socket_path, std::fs::Permissions::from_mode(0o600))?;
            Ok(Self {
                listener,
                socket_path,
                verifier: Arc::new(verifier),
                handler: Arc::new(handler),
                events,
                connections: Arc::new(Semaphore::new(MAX_CONNECTIONS)),
            })
        }

        /// Path of the bound socket.
        #[must_use]
        pub fn socket_path(&self) -> &Path {
            &self.socket_path
        }

        /// Accepts connections until `shutdown` completes.
        ///
        /// # Errors
        ///
        /// [`IpcError::Io`] if accepting fails in a way that is not tied to
        /// a single connection.
        pub async fn serve(self, shutdown: impl Future<Output = ()>) -> Result<(), IpcError> {
            tokio::pin!(shutdown);
            loop {
                tokio::select! {
                    () = &mut shutdown => return Ok(()),
                    accepted = self.listener.accept() => {
                        let (stream, _) = accepted?;
                        self.accept(stream);
                    }
                }
            }
        }

        fn accept(&self, stream: UnixStream) {
            let Ok(permit) = Arc::clone(&self.connections).try_acquire_owned() else {
                tracing::warn!("too many app connections, dropping one");
                return;
            };
            let peer = match self.verifier.verify(&stream) {
                Ok(peer) => peer,
                Err(error) => {
                    tracing::warn!(%error, "refused app connection");
                    return;
                }
            };
            tracing::debug!(uid = peer.uid, pid = ?peer.pid, "app connected");
            let handler = Arc::clone(&self.handler);
            let events = self.events.subscribe();
            tokio::spawn(async move {
                if let Err(error) = connection(stream, handler, events).await {
                    tracing::debug!(%error, "app connection ended with an error");
                }
                drop(permit);
            });
        }
    }

    impl<V, H> Drop for Service<V, H> {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.socket_path);
        }
    }

    async fn connection<H: Handler>(
        stream: UnixStream,
        handler: Arc<H>,
        events: broadcast::Receiver<Event>,
    ) -> Result<(), IpcError> {
        let (mut reader, writer) = stream.into_split();
        let (tx, rx) = mpsc::channel::<ServerFrame>(16);
        let writer = tokio::spawn(write_loop(writer, rx, events));

        let result = loop {
            let body = match read_frame(&mut reader).await {
                Ok(Some(body)) => body,
                Ok(None) => break Ok(()),
                Err(error) => {
                    let _ = tx.send(bad_request(&error)).await;
                    break Err(error);
                }
            };
            match decode_client(&body) {
                Ok(frame) => {
                    let response = handler.handle(frame.request).await;
                    if tx
                        .send(ServerFrame::reply(frame.id, response))
                        .await
                        .is_err()
                    {
                        break Err(IpcError::Closed);
                    }
                }
                Err(error) => {
                    // A peer that sends garbage gets one error and is
                    // disconnected: resynchronizing is not worth the risk.
                    let _ = tx.send(bad_request(&error)).await;
                    break Err(error);
                }
            }
        };
        drop(tx);
        let _ = writer.await;
        result
    }

    fn bad_request(error: &IpcError) -> ServerFrame {
        ServerFrame::reply(
            0,
            Response::Error(ErrorInfo::new(ErrorCode::BadRequest, error.to_string())),
        )
    }

    async fn write_loop(
        mut writer: tokio::net::unix::OwnedWriteHalf,
        mut replies: mpsc::Receiver<ServerFrame>,
        mut events: broadcast::Receiver<Event>,
    ) -> Result<(), IpcError> {
        let mut events_open = true;
        loop {
            tokio::select! {
                reply = replies.recv() => match reply {
                    Some(frame) => send(&mut writer, &frame).await?,
                    None => return Ok(()),
                },
                event = events.recv(), if events_open => match event {
                    Ok(event) => send(&mut writer, &ServerFrame::event(event)).await?,
                    Err(broadcast::error::RecvError::Lagged(skipped)) => {
                        tracing::debug!(skipped, "app is slow, events skipped");
                    }
                    Err(broadcast::error::RecvError::Closed) => events_open = false,
                },
            }
        }
    }
}

/// Convenience: a fake handler plus its event channel.
#[must_use]
pub fn fake_handler() -> (FakeHandler, broadcast::Sender<Event>) {
    let (events, _) = broadcast::channel(32);
    (FakeHandler::new(events.clone()), events)
}
