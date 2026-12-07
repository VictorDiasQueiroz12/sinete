//! [`PortalHandler`]: the live device flow of [`crate::portal`] behind the
//! local protocol.

use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::task::AbortHandle;
use tokio::time::{self, Instant};

use super::Handler;
use crate::ipc::protocol::{
    DeviceFlowInfo, ErrorCode, ErrorInfo, Event, ProxyCredential, Request, Response,
    SessionEndReason, SessionInfo, StatusInfo,
};
use crate::portal::{
    self, Availability, EventSender, Pairing, PairingCode, Portal, PortalEvent, PortalInfo,
    ProxyCredentials, Session,
};

/// Longest wait for the isolated browser's proxy to come up.
const BROWSER_START: Duration = Duration::from_secs(15);

/// Handler backed by the live device flow for one Sinete.
///
/// - [`Request::Status`] reports the paired session and whether the
///   isolated browser's proxy is relaying to the Edge.
/// - [`Request::StartLogin`] asks the Console for a pairing code and answers
///   with it; a task then waits for the user's approval and emits
///   [`Event::LoginCompleted`], or [`Event::SessionEnded`] with
///   [`SessionEndReason::PairingFailed`].
/// - After the pairing, a task asks the Vault which portals this person may
///   open ([`PortalHandler::availability`]), again every 15 s while there is
///   none. [`Request::OpenPortal`] opens the only portal, or the one chosen
///   with [`PortalHandler::select_portal`].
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
    availability: watch::Sender<Option<Availability>>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    next_id: u64,
    pairing: Option<PendingPairing>,
    session: Option<OpenSession>,
    browser: Option<RunningBrowser>,
    /// The portal the person chose among several.
    selected: Option<String>,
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
    portals: AbortHandle,
}

struct RunningBrowser {
    id: u64,
    task: AbortHandle,
}

type Ready = oneshot::Sender<Result<ProxyCredentials, portal::Error>>;

/// What one browser run needs.
struct RunBrowser {
    session: Session,
    portal: PortalInfo,
    executable: PathBuf,
}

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
                availability: watch::channel(None).0,
                state: Mutex::new(State::default()),
            }),
        }
    }
}

impl PortalHandler {
    /// What the Sinete offers this person on this computer: `None` until
    /// the Vault has answered for the current session, then the latest
    /// answer. It is the "waiting for your administrator" state, the list
    /// to pick from, or [`Availability::SecurityChanged`].
    #[must_use]
    pub fn availability(&self) -> watch::Receiver<Option<Availability>> {
        self.shared.availability.subscribe()
    }

    /// Chooses which of the available portals [`Request::OpenPortal`]
    /// opens. `false` if no portal with this id is available now.
    #[must_use]
    pub fn select_portal(&self, id: &str) -> bool {
        let available = self
            .shared
            .current_portals()
            .iter()
            .any(|portal| portal.id() == id);
        if available {
            self.shared.lock().selected = Some(id.to_owned());
        }
        available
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
            session.portals.abort();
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

fn no_portal() -> Box<Response> {
    Box::new(error(
        ErrorCode::BadRequest,
        "no portal is available for this person on this computer yet",
    ))
}

fn choose_first() -> Box<Response> {
    Box::new(error(ErrorCode::BadRequest, "choose a portal first"))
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

    fn session_info(session: &Session) -> SessionInfo {
        SessionInfo {
            device_id: session.device_id().to_owned(),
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
            session: session.map(Self::session_info),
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
        shared.availability.send_replace(None);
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
                let info = Self::session_info(&session);
                let expiry =
                    tokio::spawn(Self::expire(Arc::clone(&shared), id, session.expires_at()));
                let portals = tokio::spawn(Self::watch_portals(
                    Arc::clone(&shared),
                    id,
                    session.clone(),
                ));
                state.selected = None;
                let previous = state.session.replace(OpenSession {
                    id,
                    session,
                    expiry: expiry.abort_handle(),
                    portals: portals.abort_handle(),
                });
                if let Some(previous) = previous {
                    previous.expiry.abort();
                    previous.portals.abort();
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

    /// Asks which portals the person may open, again and again while there
    /// is none, and publishes each answer. A refused session ends it like
    /// the Edge's marker does; other failures (no network) are retried.
    async fn watch_portals(shared: Arc<Self>, id: u64, session: Session) {
        loop {
            let (sink, mut received) = mpsc::unbounded_channel();
            let result = {
                let wait = shared.portal.wait_for_portals(&session, &sink);
                tokio::pin!(wait);
                loop {
                    tokio::select! {
                        biased;
                        Some(event) = received.recv() => shared.publish(&event),
                        result = &mut wait => break result,
                    }
                }
            };
            while let Ok(event) = received.try_recv() {
                shared.publish(&event);
            }
            match result {
                Ok(_) | Err(portal::Error::Expired) => return,
                Err(portal::Error::SessionInvalid) => {
                    shared.invalidate(Some(id));
                    return;
                }
                Err(_) => time::sleep(shared.portal.recheck_interval()).await,
            }
        }
    }

    fn publish(&self, event: &PortalEvent) {
        let availability = match event {
            PortalEvent::DeviceNotReleased => Availability::NotReleased,
            PortalEvent::NoPortals => Availability::NoPortals,
            PortalEvent::Portals(portals) => Availability::Portals(portals.clone()),
            PortalEvent::SecurityChanged => Availability::SecurityChanged,
            _ => return,
        };
        self.availability.send_replace(Some(availability));
    }

    fn current_portals(&self) -> Vec<PortalInfo> {
        match &*self.availability.borrow() {
            Some(Availability::Portals(portals)) => portals.clone(),
            _ => Vec::new(),
        }
    }

    /// The portal [`Request::OpenPortal`] opens: the chosen one, or the
    /// only one.
    fn portal_to_open(&self) -> Result<PortalInfo, Box<Response>> {
        let portals = self.current_portals();
        let selected = self.lock().selected.clone();
        match (portals.as_slice(), selected) {
            ([], _) => Err(no_portal()),
            ([only], _) => Ok(only.clone()),
            (many, Some(id)) => many
                .iter()
                .find(|portal| portal.id() == id)
                .cloned()
                .ok_or_else(choose_first),
            (_, None) => Err(choose_first()),
        }
    }

    async fn expire(shared: Arc<Self>, id: u64, at: Instant) {
        time::sleep_until(at).await;
        let mut state = shared.lock();
        if state.session.as_ref().map(|open| open.id) != Some(id) {
            return;
        }
        if let Some(open) = state.session.take() {
            open.portals.abort();
        }
        drop(state);
        shared.availability.send_replace(None);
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
        let paired = shared
            .lock()
            .session
            .as_ref()
            .is_some_and(|open| !open.session.is_expired());
        if !paired {
            return error(ErrorCode::NotLoggedIn, "pair this device first");
        }
        // The list is asked for right after the pairing; if the person is
        // quicker than that, ask now.
        if shared.availability.borrow().is_none() {
            let session = shared
                .lock()
                .session
                .as_ref()
                .map(|open| open.session.clone());
            if let Some(session) = session {
                let (sink, mut received) = mpsc::unbounded_channel();
                let _ = shared.portal.portals(&session, &sink).await;
                while let Ok(event) = received.try_recv() {
                    shared.publish(&event);
                }
            }
        }
        let portal = match shared.portal_to_open() {
            Ok(portal) => portal,
            Err(response) => return *response,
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
                RunBrowser {
                    session,
                    portal,
                    executable,
                },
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

    async fn run_browser(shared: Arc<Self>, id: u64, run: RunBrowser, ready: Ready) {
        let RunBrowser {
            session,
            portal,
            executable,
        } = run;
        let (events, mut received) = mpsc::unbounded_channel();
        let mut ready = Some(ready);
        let result = {
            let browse = shared.portal.browse(
                &session,
                &portal,
                &executable,
                &events,
                std::future::pending(),
            );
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
            Err(portal::Error::SessionInvalid) => shared.invalidate(None),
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
            // The Edge knows this computer but an administrator has not
            // released it: the app shows the waiting screen.
            PortalEvent::DeviceNotReleased => self.publish(&PortalEvent::DeviceNotReleased),
            // The stored settings no longer match: drop them so that the
            // next pairing fetches them again, and tell the app.
            PortalEvent::SecurityChanged => {
                self.portal.forget_settings();
                self.publish(&PortalEvent::SecurityChanged);
            }
            // Only the Edge's explicit marker ends the session, and `browse`
            // returns it once the browser is closed (see `run_browser`); an
            // ordinary refusal (`PortalEvent::Denied`) leaves it open.
            _ => {}
        }
    }

    /// Drops the session and reports it ended. With `only`, only if that is
    /// still the session in force.
    fn invalidate(&self, only: Option<u64>) {
        let mut state = self.lock();
        if only.is_some_and(|id| state.session.as_ref().map(|open| open.id) != Some(id)) {
            return;
        }
        let Some(open) = state.session.take() else {
            return;
        };
        drop(state);
        open.expiry.abort();
        open.portals.abort();
        self.availability.send_replace(None);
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
