//! [`PortalHandler`]: the live device flow of [`crate::portal`] behind the
//! local protocol.

use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::task::AbortHandle;
use tokio::time::{self, Instant};

use super::Handler;
use crate::ipc::protocol::{
    DeviceFlowInfo, ErrorCode, ErrorInfo, Event, ProxyCredential, Request, Response,
    SessionEndReason, SessionInfo, StatusInfo,
};
use crate::portal::{
    self, EventSender, Pairing, PairingCode, Portal, PortalEvent, ProxyCredentials, Session,
};

/// Longest wait for the isolated browser's proxy to come up.
const BROWSER_START: Duration = Duration::from_secs(15);

/// Handler backed by the live device flow for one configured portal.
///
/// - [`Request::Status`] reports the paired session and whether the
///   isolated browser's proxy is relaying to the Edge.
/// - [`Request::StartLogin`] asks the Console for a pairing code and answers
///   with it; a task then waits for the user's approval and emits
///   [`Event::LoginCompleted`], or [`Event::SessionEnded`] with
///   [`SessionEndReason::PairingFailed`].
/// - [`Request::OpenPortal`] starts the configured browser behind the
///   loopback proxy and answers with the proxy credentials. When the Edge
///   marks a refused tunnel as an invalid device session, the browser is
///   closed, its profile removed and the session dropped, then the handler
///   emits [`Event::SessionEnded`] with [`SessionEndReason::Invalid`] once;
///   an ordinary refusal keeps both open. When the session expires, the
///   browser is closed too and [`SessionEndReason::Expired`] is reported.
///
/// Long-running work runs in Tokio tasks on the runtime that awaits
/// [`Handler::handle`]; dropping the handler stops them (the browser is
/// killed and its temporary profile removed). Pausing, notices, usage and
/// certificate choices are not part of this flow yet and answer
/// [`ErrorCode::Unsupported`] or [`ErrorCode::UnknownPickRequest`].
pub struct PortalHandler {
    shared: Arc<Shared>,
}

struct Shared {
    portal: Portal,
    browser: Option<PathBuf>,
    events: broadcast::Sender<Event>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    next_id: u64,
    pairing: Option<PendingPairing>,
    session: Option<OpenSession>,
    browser: Option<RunningBrowser>,
}

struct PendingPairing {
    id: u64,
    code: PairingCode,
    until: Instant,
    task: AbortHandle,
}

struct OpenSession {
    id: u64,
    session: Session,
    expiry: AbortHandle,
}

struct RunningBrowser {
    id: u64,
    task: AbortHandle,
}

type Ready = oneshot::Sender<Result<ProxyCredentials, portal::Error>>;

impl PortalHandler {
    /// Creates the handler for `portal`. `browser` is the Chromium-compatible
    /// executable for [`Request::OpenPortal`]; without it that request
    /// answers [`ErrorCode::Unsupported`]. Events go to `events`.
    #[must_use]
    pub fn new(portal: Portal, browser: Option<PathBuf>, events: broadcast::Sender<Event>) -> Self {
        Self {
            shared: Arc::new(Shared {
                portal,
                browser,
                events,
                state: Mutex::new(State::default()),
            }),
        }
    }
}

impl fmt::Debug for PortalHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortalHandler")
            .field("portal", &self.shared.portal)
            .field("browser", &self.shared.browser)
            .finish_non_exhaustive()
    }
}

impl Drop for PortalHandler {
    fn drop(&mut self) {
        let mut state = self.shared.lock();
        if let Some(pairing) = state.pairing.take() {
            pairing.task.abort();
        }
        if let Some(session) = state.session.take() {
            session.expiry.abort();
        }
        if let Some(browser) = state.browser.take() {
            browser.task.abort();
        }
    }
}

impl Handler for PortalHandler {
    fn handle(&self, request: Request) -> impl Future<Output = Response> + Send {
        let shared = Arc::clone(&self.shared);
        async move {
            match request {
                Request::Status => shared.status(),
                Request::StartLogin => Shared::start_login(&shared).await,
                Request::OpenPortal => Shared::open_portal(&shared).await,
                Request::PickCertificate(_) => error(
                    ErrorCode::UnknownPickRequest,
                    "no certificate choice is pending",
                ),
                Request::ListNotices | Request::MyUsage | Request::SetPaused { .. } => error(
                    ErrorCode::Unsupported,
                    "not available in the portal agent yet",
                ),
            }
        }
    }
}

impl Shared {
    #[expect(
        clippy::disallowed_methods,
        reason = "poisoned-mutex read kept as is; the behaviour change is a separate pull request"
    )]
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn emit(&self, event: Event) {
        // No subscriber is fine: nobody is listening for events.
        let _ = self.events.send(event);
    }

    fn session_info(&self, session: &Session) -> SessionInfo {
        SessionInfo {
            device_id: self.portal.device_id().to_owned(),
            expires_in_secs: seconds(session.expires_in()),
        }
    }

    fn status(&self) -> Response {
        let state = self.lock();
        let session = state
            .session
            .as_ref()
            .map(|open| &open.session)
            .filter(|session| !session.is_expired());
        Response::Status(StatusInfo {
            agent_version: env!("CARGO_PKG_VERSION").to_owned(),
            user: None,
            device_attested: false,
            edge_connected: session.is_some() && state.browser.is_some(),
            paused: false,
            pending_pick: None,
            session: session.map(|session| self.session_info(session)),
        })
    }

    async fn start_login(shared: &Arc<Self>) -> Response {
        let pending = shared
            .lock()
            .pairing
            .as_ref()
            .filter(|pairing| pairing.until > Instant::now())
            .map(|pairing| flow_info(&pairing.code, pairing.until));
        if let Some(info) = pending {
            return Response::LoginStarted(info);
        }
        // The answer carries the code; the engine's events would repeat it.
        let (sink, _) = mpsc::unbounded_channel();
        let pairing = match shared.portal.start_pairing(&sink).await {
            Ok(pairing) => pairing,
            Err(error) => return failure(&error),
        };
        let code = pairing.code().clone();
        let until = pairing.expires_at();
        let info = flow_info(&code, until);
        let mut state = shared.lock();
        state.next_id += 1;
        let id = state.next_id;
        let task = tokio::spawn(Self::finish_pairing(Arc::clone(shared), id, pairing, sink));
        let previous = state.pairing.replace(PendingPairing {
            id,
            code,
            until,
            task: task.abort_handle(),
        });
        drop(state);
        if let Some(previous) = previous {
            previous.task.abort();
        }
        Response::LoginStarted(info)
    }

    async fn finish_pairing(shared: Arc<Self>, id: u64, pairing: Pairing, sink: EventSender) {
        let result = pairing.complete(&sink).await;
        let mut state = shared.lock();
        if state.pairing.as_ref().map(|pairing| pairing.id) != Some(id) {
            return;
        }
        state.pairing = None;
        let event = match result {
            Ok(session) => {
                let info = shared.session_info(&session);
                let expiry =
                    tokio::spawn(Self::expire(Arc::clone(&shared), id, session.expires_at()));
                let previous = state.session.replace(OpenSession {
                    id,
                    session,
                    expiry: expiry.abort_handle(),
                });
                if let Some(previous) = previous {
                    previous.expiry.abort();
                }
                Event::LoginCompleted(info)
            }
            Err(_) => Event::SessionEnded {
                reason: SessionEndReason::PairingFailed,
            },
        };
        drop(state);
        shared.emit(event);
    }

    async fn expire(shared: Arc<Self>, id: u64, at: Instant) {
        time::sleep_until(at).await;
        let mut state = shared.lock();
        if state.session.as_ref().map(|open| open.id) != Some(id) {
            return;
        }
        state.session = None;
        drop(state);
        shared.emit(Event::SessionEnded {
            reason: SessionEndReason::Expired,
        });
    }

    async fn open_portal(shared: &Arc<Self>) -> Response {
        let Some(executable) = shared.browser.clone() else {
            return error(
                ErrorCode::Unsupported,
                "no isolated browser is configured for the portal",
            );
        };
        let (ready, started) = oneshot::channel();
        {
            let mut state = shared.lock();
            let Some(session) = state
                .session
                .as_ref()
                .map(|open| open.session.clone())
                .filter(|session| !session.is_expired())
            else {
                return error(ErrorCode::NotLoggedIn, "pair this device first");
            };
            if state.browser.is_some() {
                return error(ErrorCode::Internal, "the isolated browser is already open");
            }
            state.next_id += 1;
            let id = state.next_id;
            let task = tokio::spawn(Self::run_browser(
                Arc::clone(shared),
                id,
                session,
                executable,
                ready,
            ));
            state.browser = Some(RunningBrowser {
                id,
                task: task.abort_handle(),
            });
        }
        match time::timeout(BROWSER_START, started).await {
            Ok(Ok(Ok(credentials))) => Response::PortalOpened(ProxyCredential {
                proxy_address: credentials.address().to_string(),
                username: credentials.username().to_owned(),
                password: SecretString::from(credentials.password().expose_secret().to_owned()),
            }),
            Ok(Ok(Err(cause))) => failure(&cause),
            Ok(Err(_)) | Err(_) => error(ErrorCode::Internal, "the isolated browser did not start"),
        }
    }

    async fn run_browser(
        shared: Arc<Self>,
        id: u64,
        session: Session,
        executable: PathBuf,
        ready: Ready,
    ) {
        let (events, mut received) = mpsc::unbounded_channel();
        let mut ready = Some(ready);
        let result = {
            let browse =
                shared
                    .portal
                    .browse(&session, &executable, &events, std::future::pending());
            tokio::pin!(browse);
            loop {
                tokio::select! {
                    biased;
                    Some(event) = received.recv() => shared.forward(event, &mut ready),
                    result = &mut browse => break result,
                }
            }
        };
        while let Ok(event) = received.try_recv() {
            shared.forward(event, &mut ready);
        }
        // `browse` has closed the browser and removed its profile.
        {
            let mut state = shared.lock();
            if state.browser.as_ref().map(|browser| browser.id) == Some(id) {
                state.browser = None;
            }
        }
        let started = ready.is_none();
        match result {
            // Reported once, after the browser is gone.
            Err(portal::Error::SessionInvalid) => shared.invalidate(),
            // The expiry task reports an expired session.
            Err(portal::Error::Expired) => {}
            _ if started => shared.emit(Event::SessionEnded {
                reason: SessionEndReason::BrowserClosed,
            }),
            _ => {}
        }
        if let Some(ready) = ready {
            let _ = ready.send(Err(result.err().unwrap_or(portal::Error::Browser)));
        }
    }

    fn forward(&self, event: PortalEvent, ready: &mut Option<Ready>) {
        match event {
            PortalEvent::ProxyCredentials(credentials) => {
                if let Some(ready) = ready.take() {
                    let _ = ready.send(Ok(credentials));
                }
            }
            PortalEvent::AssuranceRequired { confirmation_uri } => {
                self.emit(Event::AssuranceRequired {
                    confirmation_uri: confirmation_uri.into(),
                });
            }
            // Only the Edge's explicit marker ends the session, and `browse`
            // returns it once the browser is closed (see `run_browser`); an
            // ordinary refusal (`PortalEvent::Denied`) leaves it open.
            _ => {}
        }
    }

    fn invalidate(&self) {
        let Some(open) = self.lock().session.take() else {
            return;
        };
        open.expiry.abort();
        self.emit(Event::SessionEnded {
            reason: SessionEndReason::Invalid,
        });
    }
}

fn flow_info(code: &PairingCode, until: Instant) -> DeviceFlowInfo {
    DeviceFlowInfo {
        verification_uri: code.verification_uri().to_string(),
        user_code: code.user_code().to_owned(),
        expires_in_secs: seconds(until.saturating_duration_since(Instant::now())),
    }
}

fn seconds(duration: Duration) -> u32 {
    u32::try_from(duration.as_secs()).unwrap_or(u32::MAX)
}

fn error(code: ErrorCode, message: &str) -> Response {
    Response::Error(ErrorInfo::new(code, message))
}

fn failure(cause: &portal::Error) -> Response {
    // Portal error messages are fixed texts without secrets.
    Response::Error(ErrorInfo::new(ErrorCode::Internal, cause.to_string()))
}
