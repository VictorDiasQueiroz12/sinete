//! [`PortalHandler`]: the live device flow of [`crate::portal`] behind the
//! local protocol.

use std::fmt;
use std::future::Future;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;

use tokio::sync::{broadcast, mpsc};
use tokio::task::AbortHandle;
use tokio::time::{self, Instant};

use super::Handler;
use crate::ipc::protocol::{
    DeviceFlowInfo, ErrorCode, ErrorInfo, Event, NativeInfo, NativeState, Request, Response,
    SessionEndReason, SessionInfo, StatusInfo,
};
use crate::native::{EndCallback, Native};
use crate::portal::{self, EventSender, Pairing, PairingCode, Portal, Session};

/// Handler backed by the live device flow for one Sinete.
///
/// - [`Request::Status`] reports the paired session.
/// - [`Request::StartLogin`] asks the Console for a pairing code and answers
///   with it; a task then waits for the user's approval and emits
///   [`Event::LoginCompleted`], or [`Event::SessionEnded`] with
///   [`SessionEndReason::PairingFailed`].
/// - When the session expires, the handler drops it and emits
///   [`Event::SessionEnded`] with [`SessionEndReason::Expired`].
///
/// With a [`Native`] engine ([`PortalHandler::with_native`]) an open session
/// also keeps the operating system's certificate store equal to the Vault's
/// list; the end of the session, its revocation and [`Request::SignOut`]
/// remove every certificate. Without one the handler does nothing native.
///
/// Long-running work runs in Tokio tasks on the runtime that awaits
/// [`Handler::handle`]; dropping the handler stops them. Pausing, notices,
/// usage and certificate choices are not part of this flow yet and answer
/// [`ErrorCode::Unsupported`] or [`ErrorCode::UnknownPickRequest`].
pub struct PortalHandler {
    shared: Arc<Shared>,
}

struct Shared {
    portal: Portal,
    events: broadcast::Sender<Event>,
    native: Option<Arc<Native>>,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    next_id: u64,
    pairing: Option<PendingPairing>,
    session: Option<OpenSession>,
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

impl PortalHandler {
    /// Creates the handler for `portal`. Events go to `events`.
    #[must_use]
    pub fn new(portal: Portal, events: broadcast::Sender<Event>) -> Self {
        Self::build(portal, events, None)
    }

    /// Creates the handler for `portal` with the native engine `native`:
    /// the session also drives the operating system's certificate store.
    /// `native` should report to the same `events`.
    #[must_use]
    pub fn with_native(
        portal: Portal,
        events: broadcast::Sender<Event>,
        native: Arc<Native>,
    ) -> Self {
        Self::build(portal, events, Some(native))
    }

    fn build(
        portal: Portal,
        events: broadcast::Sender<Event>,
        native: Option<Arc<Native>>,
    ) -> Self {
        Self {
            shared: Arc::new(Shared {
                portal,
                events,
                native,
                state: Mutex::new(State::default()),
            }),
        }
    }
}

impl fmt::Debug for PortalHandler {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PortalHandler")
            .field("portal", &self.shared.portal)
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
        drop(state);
        // The agent ends: nothing of the organization stays in the system.
        if let Some(native) = &self.shared.native {
            let _ = native.end();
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
                Request::PickCertificate(_) => error(
                    ErrorCode::UnknownPickRequest,
                    "no certificate choice is pending",
                ),
                Request::NativeStatus => Response::Native(shared.native_info()),
                Request::ConfirmUse(answer) => match &shared.native {
                    Some(native) if native.confirm().answer(answer) => Response::Ack,
                    _ => error(
                        ErrorCode::UnknownConfirmRequest,
                        "no such confirmation is pending",
                    ),
                },
                Request::SignOut => shared.sign_out(),
                Request::ListNotices | Request::MyUsage | Request::SetPaused { .. } => {
                    error(ErrorCode::Unsupported, "not available in the agent yet")
                }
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

    fn session_info(session: &Session) -> SessionInfo {
        SessionInfo {
            device_id: session.device_id().to_owned(),
            expires_in_secs: seconds(session.expires_in()),
        }
    }

    fn native_info(&self) -> NativeInfo {
        self.native.as_ref().map_or_else(
            || NativeInfo {
                state: NativeState::Off,
                certificates: Vec::new(),
                organization: None,
                person: None,
            },
            |native| native.info(),
        )
    }

    /// Ends the pairing and the session on the person's request and removes
    /// every certificate from the operating system before answering.
    fn sign_out(&self) -> Response {
        let (pairing, session, issued) = {
            let mut state = self.lock();
            (state.pairing.take(), state.session.take(), state.next_id)
        };
        if let Some(pairing) = pairing {
            pairing.task.abort();
        }
        if let Some(session) = session {
            session.expiry.abort();
        }
        // Every pairing issued so far is over, including one that finishes
        // after this point: the engine refuses to begin it.
        let removed = self
            .native
            .as_ref()
            .map(|native| native.end_session(issued));
        self.emit(Event::SessionEnded {
            reason: SessionEndReason::SignedOut,
        });
        match removed {
            Some(Err(_)) => error(
                ErrorCode::Internal,
                "some certificates could not be removed; they are removed at the next start",
            ),
            _ => Response::Ack,
        }
    }

    /// The Vault stopped accepting session `id`: it is over.
    fn native_ended(&self, id: u64, reason: SessionEndReason) {
        let mut state = self.lock();
        if state.session.as_ref().map(|open| open.id) != Some(id) {
            return;
        }
        if let Some(open) = state.session.take() {
            open.expiry.abort();
        }
        drop(state);
        self.emit(Event::SessionEnded { reason });
    }

    /// Starts the native side for the session just opened, if there is an
    /// engine and the device key can be read.
    fn begin_native(shared: &Arc<Self>, id: u64, session: &Session) {
        let Some(native) = &shared.native else {
            return;
        };
        let Ok(client) = shared.portal.native(session) else {
            tracing::warn!("cannot start the native certificate sync");
            return;
        };
        let weak: Weak<Self> = Arc::downgrade(shared);
        let on_end: EndCallback = Arc::new(move |reason| {
            if let Some(shared) = weak.upgrade() {
                shared.native_ended(id, reason);
            }
        });
        native.begin_session(id, Arc::new(client), on_end);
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
            edge_connected: false,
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
        let mut opened = None;
        let event = match result {
            Ok(session) => {
                let info = Self::session_info(&session);
                opened = Some(session.clone());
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
        // Begun under the handler's lock, bound to this pairing's id: a
        // sign-out cannot slip in between the session and its engine.
        if let Some(session) = &opened {
            Self::begin_native(&shared, id, session);
        }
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
        // Ends this session's engine and no later one.
        if let Some(native) = &shared.native {
            let _ = native.end_session(id);
        }
        drop(state);
        shared.emit(Event::SessionEnded {
            reason: SessionEndReason::Expired,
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
