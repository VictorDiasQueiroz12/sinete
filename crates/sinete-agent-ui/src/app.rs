//! The iced application: state, messages, update and view.
//!
//! All decisions live in [`App::update`], which is a plain function over
//! [`App`] and [`Message`] and is unit-tested without opening a window.
//! Side effects (calls to the agent, opening the system browser for the
//! pairing page, window commands) are returned as [`Task`]s.
//!
//! The app runs in one of two modes, chosen at launch ([`Launch`]):
//!
//! - **Demo** (`--demo`): simulated data from the demo service or the
//!   in-memory fake; sign-in is disabled.
//! - **Live** (the default): the agent's device engine in this process
//!   ([`crate::client::LocalAgent`]). Its answers and events drive pairing
//!   and the session. When the engine cannot start, the app says why (with
//!   the profile path) and never shows simulated data.
//!
//! In the live mode the app holds, in memory only, the paired session's
//! device id and expiry. The session token stays inside the engine.

use std::collections::VecDeque;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use iced::{Subscription, Task, Theme, window};
use sinete_agent::ipc::protocol::{
    CertificateId, ConfirmRequest, ConfirmRequestId, ConfirmUseAnswer, DeviceFlowInfo, ErrorInfo,
    Event, NativeInfo, Notice, PickCertificateResponse, PickRequest, Request, Response,
    SessionEndReason, SessionInfo, StatusInfo, UsageReport,
};

use crate::browser;
use crate::client::{self, AgentClient, ClientError, EventFeed};
use crate::clock;
use crate::setup::{self, AddressProblem, Engine, Launch, Opened, SetupError};
use crate::strings::{Lang, Strings};

/// How often the app asks the agent for its status.
const STATUS_INTERVAL: Duration = Duration::from_secs(3);
/// How long "Pausar por 15 min" pauses before the app resumes by itself.
pub(crate) const PAUSE_FOR: Duration = Duration::from_mins(15);
/// How often the login countdown is redrawn.
const COUNTDOWN_INTERVAL: Duration = Duration::from_secs(1);
/// How often the tray menu is checked for clicks.
#[cfg(feature = "tray")]
const TRAY_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// The screens of the main window. Status, usage and notices are the three
/// tabs of the home screen; login and the picker take the whole window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Screen {
    /// Agent and login state, pause/resume, language.
    Status,
    /// Device pairing (live) or device-flow login.
    Login,
    /// Certificate choice for token mode.
    Picker,
    /// Notices from the organization.
    Notices,
    /// The user's recent usage.
    Usage,
}

/// Whether the agent answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Connection {
    /// No answer yet.
    Connecting,
    /// The agent answered.
    Connected,
    /// The demo service is unreachable.
    ServiceNotRunning,
}

/// Progress of the pairing (device-flow login).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Login {
    /// Nothing started.
    Idle,
    /// Waiting for the agent to return a code.
    Starting,
    /// Code shown; waiting for the user to finish in the browser.
    Waiting(DeviceFlowInfo),
}

/// The paired device session, as the live engine reported it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Paired {
    /// Device identifier from the device certificate.
    pub(crate) device_id: String,
    /// When the session expires.
    pub(crate) until: Instant,
}

/// A certificate choice the user asked to remember ("até o fim do dia").
/// Only offered for signed programs, and matched on path and publisher.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Remembered {
    /// Full path of the program.
    pub(crate) path: String,
    /// Code-signing publisher of the program.
    pub(crate) publisher: String,
    /// The certificate chosen.
    pub(crate) certificate: CertificateId,
    /// When the choice stops applying.
    pub(crate) until: SystemTime,
}

/// Which request a reply belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Call {
    /// [`Request::Status`].
    Status,
    /// [`Request::StartLogin`].
    StartLogin,
    /// [`Request::PickCertificate`].
    Pick,
    /// [`Request::ListNotices`].
    Notices,
    /// [`Request::MyUsage`].
    Usage,
    /// [`Request::SetPaused`].
    SetPaused,
    /// [`Request::NativeStatus`].
    Native,
    /// [`Request::ConfirmUse`].
    Confirm,
    /// [`Request::SignOut`].
    SignOut,
}

/// Everything that can happen in the app.
#[derive(Debug, Clone)]
pub(crate) enum Message {
    /// Go to a screen.
    Navigate(Screen),
    /// Periodic status refresh.
    Tick,
    /// The agent answered (or failed to).
    Replied(Call, Result<Response, ClientError>),
    /// The live agent reported an event.
    Agent(Event),
    /// Start the pairing (device-flow login).
    StartLogin,
    /// Open the verification page in the system browser.
    OpenBrowser,
    /// Copy the pairing code to the clipboard.
    CopyCode,
    /// Redraw the login countdown.
    Countdown,
    /// The browser opener finished; `true` on success.
    BrowserOpened(bool),
    /// Start the live engine again after the profile was fixed.
    RetrySetup,
    /// The person typed in the address field.
    AddressChanged(String),
    /// Check the typed address and start pairing with it.
    SubmitAddress,
    /// The user highlighted a certificate in the picker.
    SelectCertificate(CertificateId),
    /// Tick or untick "remember until the end of the day".
    ToggleRemember(bool),
    /// Use the highlighted certificate.
    ConfirmPick,
    /// Refuse the program's request.
    DeclinePick,
    /// Pause or resume the agent.
    TogglePause,
    /// "Sair": end the session and take the certificates out of the
    /// system.
    SignOut,
    /// "Permitir": open the window for the certificate asked about. Carries
    /// the id of the question on screen, so it answers that one and no
    /// other.
    AllowUse(ConfirmRequestId),
    /// "Recusar": refuse the use asked about (the question on screen).
    DenyUse(ConfirmRequestId),
    /// Change the UI language.
    SetLanguage(Lang),
    /// Hide the error banner.
    DismissError,
    /// The user closed the window.
    WindowCloseRequested(window::Id),
    /// Bring the window back.
    ShowWindow,
    /// Quit the app (sent from the tray menu).
    #[cfg_attr(not(feature = "tray"), allow(dead_code))]
    Quit,
    /// Create the tray icon once the event loop runs.
    #[cfg(feature = "tray")]
    TrayInit,
    /// Check the tray menu for clicks.
    #[cfg(feature = "tray")]
    TrayPoll,
}

impl Message {
    /// Actions of the live device flow, which the demo ignores.
    fn is_live_action(&self) -> bool {
        matches!(
            self,
            Self::Navigate(Screen::Login)
                | Self::StartLogin
                | Self::OpenBrowser
                | Self::CopyCode
                | Self::RetrySetup
                | Self::AddressChanged(_)
                | Self::SubmitAddress
                | Self::SignOut
                | Self::AllowUse(_)
                | Self::DenyUse(_)
        )
    }
}

/// Which agent the app talks to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Simulated data, sign-in disabled.
    Demo,
    /// The real device flow in this process.
    Live,
}

/// Application state.
pub(crate) struct App {
    /// `None` in the live mode when the engine could not start.
    client: Option<Arc<dyn AgentClient>>,
    /// The live engine's events.
    feed: Option<EventFeed>,
    mode: Mode,
    /// Live mode: the profile in use, when a location is known.
    profile: Option<PathBuf>,
    /// Live mode: why the engine could not start.
    pub(crate) setup: Option<SetupError>,
    /// Live mode: the address of the person's Sinete, typed or stored.
    pub(crate) address: String,
    /// Live mode: why the typed address did not lead to a pairing.
    pub(crate) address_problem: Option<AddressProblem>,
    /// Live mode: the paired device session.
    pub(crate) session: Option<Paired>,
    /// Live mode: what the native store holds, as last reported.
    pub(crate) native: Option<NativeInfo>,
    /// Live mode: uses a program asked for and the person has not answered;
    /// the first is on screen.
    pub(crate) confirms: VecDeque<ConfirmRequest>,
    /// Live mode: how the last pairing or session ended.
    pub(crate) ended: Option<SessionEndReason>,
    pub(crate) connection: Connection,
    pub(crate) screen: Screen,
    pub(crate) lang: Lang,
    pub(crate) status: Option<StatusInfo>,
    pub(crate) login: Login,
    pub(crate) pick: Option<PickRequest>,
    pub(crate) selected: Option<CertificateId>,
    pub(crate) notices: Vec<Notice>,
    pub(crate) usage: Option<UsageReport>,
    pub(crate) error: Option<String>,
    /// When the pairing code expires.
    pub(crate) login_deadline: Option<Instant>,
    /// The pairing code was copied to the clipboard.
    pub(crate) code_copied: bool,
    /// When a "pause for 15 min" ends; `None` for an open-ended pause.
    pub(crate) pause_until: Option<Instant>,
    /// "Remember until the end of the day" is ticked in the picker.
    pub(crate) remember: bool,
    /// The remembered choice, if any.
    pub(crate) remembered: Option<Remembered>,
    #[cfg(feature = "tray")]
    tray: Option<crate::tray::Tray>,
}

impl fmt::Debug for App {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("App")
            .field("mode", &self.mode)
            .field("profile", &self.profile)
            .field("setup", &self.setup)
            .field("address", &self.address)
            .field("address_problem", &self.address_problem)
            .field("session", &self.session)
            .field("ended", &self.ended)
            .field("connection", &self.connection)
            .field("screen", &self.screen)
            .field("status", &self.status)
            .field("login", &self.login)
            .field("error", &self.error)
            .finish_non_exhaustive()
    }
}

/// The agent of the demonstration: the demo service's socket on macOS and
/// Linux, the in-memory fake elsewhere (Windows).
fn demo_client() -> Arc<dyn AgentClient> {
    #[cfg(unix)]
    {
        Arc::new(client::SocketClient::from_env(true))
    }
    #[cfg(not(unix))]
    {
        client::FakeAgent::new()
    }
}

impl App {
    fn blank(mode: Mode, lang: Lang) -> Self {
        Self {
            client: None,
            feed: None,
            mode,
            profile: None,
            setup: None,
            address: String::new(),
            address_problem: None,
            session: None,
            native: None,
            confirms: VecDeque::new(),
            ended: None,
            connection: Connection::Connecting,
            screen: Screen::Status,
            lang,
            status: None,
            login: Login::Idle,
            pick: None,
            selected: None,
            notices: Vec::new(),
            usage: None,
            error: None,
            login_deadline: None,
            code_copied: false,
            pause_until: None,
            remember: false,
            remembered: None,
            #[cfg(feature = "tray")]
            tray: None,
        }
    }

    /// State in `mode` talking to `client`, before anything was received.
    pub(crate) fn with_client(mode: Mode, client: Arc<dyn AgentClient>, lang: Lang) -> Self {
        let mut app = Self::blank(mode, lang);
        app.client = Some(client);
        app
    }

    /// Live state for `profile`: the started engine, or why it could not
    /// start.
    pub(crate) fn live(
        profile: Option<PathBuf>,
        engine: Result<Engine, SetupError>,
        lang: Lang,
    ) -> Self {
        let mut app = Self::blank(Mode::Live, lang);
        app.profile = profile;
        match engine {
            Ok(engine) => app.attach(engine),
            Err(error) => app.setup = Some(error),
        }
        app
    }

    fn attach(&mut self, engine: Engine) {
        self.client = Some(Arc::new(engine.client));
        self.feed = Some(engine.feed);
        self.address = engine.address;
        self.setup = None;
    }

    /// iced boot function for the selected mode.
    pub(crate) fn boot(launch: Launch) -> (Self, Task<Message>) {
        let lang = Lang::detect();
        let app = match launch {
            Launch::Demo => Self::with_client(Mode::Demo, demo_client(), lang),
            Launch::Live { data_dir } => match setup::profile_path(data_dir) {
                Ok(profile) => {
                    let engine = setup::start(&profile);
                    Self::live(Some(profile), engine, lang)
                }
                Err(error) => Self::live(None, Err(error), lang),
            },
        };
        if let Some(error) = &app.setup {
            tracing::warn!(?error, "the live agent could not start");
        }
        let status = app.refresh();
        #[cfg(feature = "tray")]
        let status = if app.is_demo() {
            status
        } else {
            Task::batch([status, Task::done(Message::TrayInit)])
        };
        (app, status)
    }

    pub(crate) fn strings(&self) -> &'static Strings {
        self.lang.strings()
    }

    fn call(&self, call: Call, request: Request) -> Task<Message> {
        match &self.client {
            Some(client) => Task::perform(client.call(request), move |result| {
                Message::Replied(call, result)
            }),
            None => Task::none(),
        }
    }

    /// Requests that keep the current screen up to date. The live agent
    /// has no notices, usage or pause: only its status is asked for.
    fn refresh(&self) -> Task<Message> {
        let mut tasks = vec![self.call(Call::Status, Request::Status)];
        if self.is_live() && self.session.is_some() {
            tasks.push(self.call(Call::Native, Request::NativeStatus));
        }
        if self.is_demo() {
            match self.screen {
                Screen::Notices => tasks.push(self.call(Call::Notices, Request::ListNotices)),
                // The status tab lists today's uses too.
                Screen::Status | Screen::Usage => {
                    tasks.push(self.call(Call::Usage, Request::MyUsage));
                }
                Screen::Login | Screen::Picker => {}
            }
        }
        Task::batch(tasks)
    }

    #[cfg_attr(not(feature = "tray"), allow(clippy::unused_self))]
    fn has_tray(&self) -> bool {
        #[cfg(feature = "tray")]
        {
            self.tray.is_some()
        }
        #[cfg(not(feature = "tray"))]
        {
            false
        }
    }

    /// Handles one message.
    pub(crate) fn update(&mut self, message: Message) -> Task<Message> {
        if self.is_demo() && message.is_live_action() {
            return Task::none();
        }
        match message {
            Message::Navigate(screen) => {
                self.screen = screen;
                self.refresh()
            }
            Message::Tick => {
                let resume = self.resume_if_due(Instant::now());
                Task::batch([self.refresh(), resume])
            }
            Message::Replied(call, result) => self.on_reply(call, result),
            Message::Agent(event) => self.on_event(event),
            // Without an agent there is nothing to pair with.
            Message::StartLogin if self.client.is_none() => Task::none(),
            Message::StartLogin => self.start_login(),
            Message::OpenBrowser => match &self.login {
                Login::Waiting(info) => {
                    let url = info.verification_uri.clone();
                    self.open_url(url)
                }
                _ => Task::none(),
            },
            Message::CopyCode => self.copy_code(),
            Message::Countdown => Task::none(),
            Message::RetrySetup => self.retry_setup(),
            Message::AddressChanged(text) => self.edit_address(text),
            Message::SubmitAddress => self.submit_address(),
            Message::ToggleRemember(on) => self.toggle_remember(on),
            Message::BrowserOpened(true) => Task::none(),
            Message::BrowserOpened(false) => {
                self.error = Some(self.strings().browser_failed.to_owned());
                Task::none()
            }
            Message::SelectCertificate(id) => self.select_certificate(id),
            Message::ConfirmPick => self.confirm_pick(),
            Message::DeclinePick => match &self.pick {
                Some(pick) => self.answer_pick(pick.id, None),
                None => Task::none(),
            },
            Message::TogglePause => match &self.status {
                // The live agent cannot pause.
                Some(status) if self.is_demo() => {
                    let paused = !status.paused;
                    self.pause_until = paused.then(|| Instant::now() + PAUSE_FOR);
                    self.call(Call::SetPaused, Request::SetPaused { paused })
                }
                _ => Task::none(),
            },
            Message::SignOut => self.call(Call::SignOut, Request::SignOut),
            Message::AllowUse(request) => self.answer_confirm(request, true),
            Message::DenyUse(request) => self.answer_confirm(request, false),
            Message::SetLanguage(lang) => {
                self.lang = lang;
                self.sync_tray();
                Task::none()
            }
            Message::DismissError => {
                self.error = None;
                Task::none()
            }
            Message::WindowCloseRequested(id) => {
                if self.has_tray() {
                    window::set_mode(id, window::Mode::Hidden)
                } else {
                    iced::exit()
                }
            }
            Message::ShowWindow => window::latest().and_then(|id| {
                Task::batch([
                    window::set_mode(id, window::Mode::Windowed),
                    window::gain_focus(id),
                ])
            }),
            Message::Quit => iced::exit(),
            #[cfg(feature = "tray")]
            Message::TrayInit => self.tray_init(),
            #[cfg(feature = "tray")]
            Message::TrayPoll => self.tray_poll(),
        }
    }

    fn on_reply(&mut self, call: Call, result: Result<Response, ClientError>) -> Task<Message> {
        match result {
            // Only the demo service's socket can be unreachable. Nothing
            // stands in for it.
            Err(ClientError::Unreachable) => {
                self.connection = Connection::ServiceNotRunning;
                self.status = None;
                self.usage = None;
                self.notices.clear();
                self.pause_until = None;
                self.remembered = None;
                self.clear_pick();
                Task::none()
            }
            Err(ClientError::Protocol(message)) => {
                self.error = Some(message);
                Task::none()
            }
            Ok(response) => {
                self.connection = Connection::Connected;
                self.apply_response(call, response)
            }
        }
    }

    /// An event from the live agent.
    fn on_event(&mut self, event: Event) -> Task<Message> {
        match event {
            Event::LoginCompleted(info) => {
                self.session = Some(paired(info));
                self.login = Login::Idle;
                self.login_deadline = None;
                self.ended = None;
                if self.screen == Screen::Login {
                    self.screen = Screen::Status;
                }
                // The user approved in the browser: bring the app back, and
                // ask what the native store holds.
                Task::batch([
                    self.update(Message::ShowWindow),
                    self.call(Call::Native, Request::NativeStatus),
                ])
            }
            Event::SessionEnded { reason } => self.session_ended(reason),
            Event::NativeChanged(info) => {
                if self.session.is_some() {
                    self.native = Some(info);
                }
                Task::none()
            }
            Event::ConfirmUse(request) => {
                if self.session.is_none() || self.confirms.iter().any(|c| c.id == request.id) {
                    return Task::none();
                }
                self.confirms.push_back(request);
                self.update(Message::ShowWindow)
            }
            Event::ConfirmUseClosed { request } => {
                self.confirms.retain(|c| c.id != request);
                Task::none()
            }
            // The live agent has no certificate choices, notices or pause;
            // the status poll carries them for other agents.
            Event::PickCertificate(_) | Event::Notice(_) | Event::PausedChanged { .. } => {
                Task::none()
            }
        }
    }

    fn session_ended(&mut self, reason: SessionEndReason) -> Task<Message> {
        self.ended = Some(reason);
        match reason {
            SessionEndReason::PairingFailed => {
                self.login = Login::Idle;
                self.login_deadline = None;
                Task::none()
            }
            SessionEndReason::Expired | SessionEndReason::Invalid | SessionEndReason::SignedOut => {
                self.session = None;
                self.native = None;
                self.confirms.clear();
                self.login = Login::Idle;
                self.login_deadline = None;
                self.screen = Screen::Login;
                self.update(Message::ShowWindow)
            }
        }
    }

    /// The person answered the question `request` on screen. The question is
    /// taken off at once, so a second press cannot answer another one. A
    /// press for a question that already closed (it timed out or was
    /// answered elsewhere while the press was on its way) is dropped: it
    /// never answers whatever is first in the queue.
    fn answer_confirm(&mut self, request: ConfirmRequestId, allow: bool) -> Task<Message> {
        let Some(position) = self.confirms.iter().position(|c| c.id == request) else {
            return Task::none();
        };
        self.confirms.remove(position);
        self.call(
            Call::Confirm,
            Request::ConfirmUse(ConfirmUseAnswer { request, allow }),
        )
    }

    /// Ticks or unticks "remember until the end of the day"; only signed
    /// programs can be remembered.
    fn toggle_remember(&mut self, on: bool) -> Task<Message> {
        self.remember = on
            && self
                .pick
                .as_ref()
                .is_some_and(|pick| pick.program.publisher.is_some());
        Task::none()
    }

    /// Highlights a certificate of the pending choice.
    fn select_certificate(&mut self, id: CertificateId) -> Task<Message> {
        if self
            .pick
            .as_ref()
            .is_some_and(|pick| pick.candidates.iter().any(|c| c.id == id))
        {
            self.selected = Some(id);
        }
        Task::none()
    }

    /// Asks for a pairing code, from any screen ("Parear de novo" too).
    fn start_login(&mut self) -> Task<Message> {
        self.login = Login::Starting;
        self.ended = None;
        self.screen = Screen::Login;
        self.call(Call::StartLogin, Request::StartLogin)
    }

    fn edit_address(&mut self, text: String) -> Task<Message> {
        self.address = text;
        self.address_problem = None;
        Task::none()
    }

    /// The person pressed "Continuar" with an address: open the engine for
    /// it and start pairing. The Sinete itself is asked when the pairing
    /// starts, so a wrong address answers there.
    fn submit_address(&mut self) -> Task<Message> {
        let typed = self.address.trim().to_owned();
        if typed.is_empty() {
            return Task::none();
        }
        let Some(profile) = self.profile.clone() else {
            return Task::none();
        };
        let opened = setup::open_address(&profile, &typed);
        self.address_opened(opened)
    }

    fn address_opened(&mut self, opened: Result<Engine, Opened>) -> Task<Message> {
        match opened {
            Ok(engine) => {
                self.address_problem = None;
                self.attach(engine);
                self.update(Message::StartLogin)
            }
            Err(Opened::Problem(problem)) => {
                self.address_problem = Some(problem);
                Task::none()
            }
            Err(Opened::Setup(error)) => {
                self.setup = Some(error);
                Task::none()
            }
        }
    }

    /// The Sinete did not answer for the address: back to the field, with
    /// the address kept for editing.
    fn back_to_address(&mut self, problem: AddressProblem) {
        self.address_problem = Some(problem);
        self.client = None;
        self.feed = None;
        self.login = Login::Idle;
        self.login_deadline = None;
        self.screen = Screen::Status;
        if let Some(profile) = self.profile.clone() {
            self.setup = Some(SetupError::ProfileMissing(profile));
        }
    }

    fn retry_setup(&mut self) -> Task<Message> {
        if self.client.is_some() {
            return Task::none();
        }
        let engine = match &self.profile {
            Some(profile) => setup::start(profile),
            None => Err(SetupError::NoProfileLocation),
        };
        match engine {
            Ok(engine) => {
                self.attach(engine);
                self.refresh()
            }
            Err(error) => {
                self.setup = Some(error);
                Task::none()
            }
        }
    }

    fn copy_code(&mut self) -> Task<Message> {
        match &self.login {
            Login::Waiting(info) => {
                self.code_copied = true;
                iced::clipboard::write(info.user_code.clone())
            }
            _ => Task::none(),
        }
    }

    fn confirm_pick(&mut self) -> Task<Message> {
        match (&self.pick, &self.selected) {
            (Some(pick), Some(selected)) => {
                let (id, selected) = (pick.id, selected.clone());
                if self.remember {
                    self.remembered = remember(pick, &selected, SystemTime::now());
                }
                self.answer_pick(id, Some(selected))
            }
            _ => Task::none(),
        }
    }

    /// Resumes the agent when a timed pause is over.
    pub(crate) fn resume_if_due(&mut self, now: Instant) -> Task<Message> {
        match self.pause_until {
            Some(until) if now >= until => {
                self.pause_until = None;
                if self.status.as_ref().is_some_and(|s| s.paused) {
                    self.call(Call::SetPaused, Request::SetPaused { paused: false })
                } else {
                    Task::none()
                }
            }
            _ => Task::none(),
        }
    }

    /// The remembered certificate for `pick`, if the remembered choice
    /// applies to it at `now`.
    pub(crate) fn remembered_choice(
        &self,
        pick: &PickRequest,
        now: SystemTime,
    ) -> Option<CertificateId> {
        let r = self.remembered.as_ref()?;
        (now < r.until
            && pick.program.path == r.path
            && pick.program.publisher.as_deref() == Some(r.publisher.as_str())
            && pick.candidates.iter().any(|c| c.id == r.certificate))
        .then(|| r.certificate.clone())
    }

    /// Opens `url` in the system browser, after checking it.
    fn open_url(&mut self, url: String) -> Task<Message> {
        if !browser::is_safe_url(&url) {
            self.error = Some(self.strings().invalid_url.to_owned());
            return Task::none();
        }
        Task::perform(
            async move {
                tokio::task::spawn_blocking(move || browser::open(&url).is_ok())
                    .await
                    .unwrap_or(false)
            },
            Message::BrowserOpened,
        )
    }

    #[cfg(feature = "tray")]
    fn tray_init(&mut self) -> Task<Message> {
        if self.tray.is_none() {
            let paused = self.status.as_ref().is_some_and(|s| s.paused);
            match crate::tray::Tray::new(self.strings(), paused) {
                Ok(tray) => self.tray = Some(tray),
                Err(error) => tracing::warn!(%error, "no tray icon"),
            }
        }
        Task::none()
    }

    #[cfg(feature = "tray")]
    fn tray_poll(&mut self) -> Task<Message> {
        let actions = self
            .tray
            .as_ref()
            .map(crate::tray::Tray::poll)
            .unwrap_or_default();
        let tasks: Vec<_> = actions
            .into_iter()
            .map(|action| match action {
                crate::tray::TrayAction::Open => Message::ShowWindow,
                crate::tray::TrayAction::TogglePause => Message::TogglePause,
                crate::tray::TrayAction::Quit => Message::Quit,
            })
            .map(|message| self.update(message))
            .collect();
        Task::batch(tasks)
    }

    fn answer_pick(
        &self,
        request: sinete_agent::ipc::protocol::PickRequestId,
        certificate: Option<CertificateId>,
    ) -> Task<Message> {
        self.call(
            Call::Pick,
            Request::PickCertificate(PickCertificateResponse {
                request,
                certificate,
            }),
        )
    }

    fn apply_response(&mut self, call: Call, response: Response) -> Task<Message> {
        match (call, response) {
            (_, Response::Status(status)) => self.apply_status(status),
            (_, Response::LoginStarted(_)) if self.is_demo() => Task::none(),
            (_, Response::LoginStarted(info)) => {
                self.login_deadline =
                    Some(Instant::now() + Duration::from_secs(u64::from(info.expires_in_secs)));
                self.code_copied = false;
                self.ended = None;
                // A new code opens the verification page by itself; asking
                // again for a pending pairing returns the same code.
                let new_code = !matches!(&self.login, Login::Waiting(shown) if shown.user_code == info.user_code);
                let uri = info.verification_uri.clone();
                self.login = Login::Waiting(info);
                if new_code {
                    self.open_url(uri)
                } else {
                    Task::none()
                }
            }
            (_, Response::Notices(list)) => {
                self.notices = list.notices;
                Task::none()
            }
            (_, Response::Usage(report)) => {
                self.usage = Some(report);
                Task::none()
            }
            (Call::Pick, Response::Ack) => {
                self.clear_pick();
                self.call(Call::Status, Request::Status)
            }
            (Call::SetPaused, Response::Ack) => self.call(Call::Status, Request::Status),
            (Call::Native, Response::Native(info)) => {
                if self.session.is_some() {
                    self.native = Some(info);
                }
                Task::none()
            }
            // The agent also sends the end of the session as an event; this
            // is the same end, taken once.
            (Call::SignOut, Response::Ack) if self.session.is_some() => {
                self.session_ended(SessionEndReason::SignedOut)
            }
            // An unsolicited answer is dropped.
            (_, Response::Native(_) | Response::Ack) => Task::none(),
            (call, Response::Error(error)) => self.on_call_error(call, &error),
        }
    }

    /// An error answer: what the person is told, and where the app goes.
    /// The engine's messages are fixed texts, so the ones that mean
    /// something to the person are recognised by them.
    fn on_call_error(&mut self, call: Call, error: &ErrorInfo) -> Task<Message> {
        let s = self.strings();
        let message = match call {
            Call::StartLogin => {
                self.login = Login::Idle;
                self.login_deadline = None;
                if let Some(problem) = AddressProblem::from_engine_message(&error.message) {
                    self.back_to_address(problem);
                    return Task::none();
                }
                format!("{}: {}", s.pair_failed, error.message)
            }
            Call::Pick => {
                // The choice expired or was answered elsewhere.
                self.clear_pick();
                error.message.clone()
            }
            // The window closed or was answered elsewhere; nothing to tell.
            Call::Confirm => return Task::none(),
            Call::Status
            | Call::Notices
            | Call::Usage
            | Call::SetPaused
            | Call::Native
            | Call::SignOut => error.message.clone(),
        };
        self.error = Some(message);
        Task::none()
    }

    fn clear_pick(&mut self) {
        self.pick = None;
        self.selected = None;
        self.remember = false;
        if self.screen == Screen::Picker {
            self.screen = Screen::Status;
        }
    }

    fn apply_status(&mut self, status: StatusInfo) -> Task<Message> {
        if !status.paused {
            self.pause_until = None;
        }
        if status.user.is_some() && matches!(self.login, Login::Waiting(_) | Login::Starting) {
            self.login = Login::Idle;
            self.login_deadline = None;
            if self.screen == Screen::Login {
                self.screen = Screen::Status;
            }
        }
        let mut task = Task::none();
        match &status.pending_pick {
            Some(pick) if self.pick.as_ref().map(|p| p.id) != Some(pick.id) => {
                self.pick = Some(pick.clone());
                self.remember = false;
                if let Some(certificate) = self.remembered_choice(pick, SystemTime::now()) {
                    // Answered from the remembered choice, without the window.
                    self.selected = Some(certificate.clone());
                    task = self.answer_pick(pick.id, Some(certificate));
                } else {
                    self.selected = None;
                    self.screen = Screen::Picker;
                    task = self.update(Message::ShowWindow);
                }
            }
            Some(_) => {}
            None => {
                if self.pick.is_some() {
                    self.clear_pick();
                }
            }
        }
        self.status = Some(status);
        self.sync_tray();
        task
    }

    #[cfg_attr(not(feature = "tray"), allow(clippy::unused_self))]
    fn sync_tray(&self) {
        #[cfg(feature = "tray")]
        if let Some(tray) = &self.tray {
            let paused = self.status.as_ref().is_some_and(|s| s.paused);
            tray.set_paused(self.strings(), paused);
        }
    }

    /// Whether the app explicitly started in demo mode.
    pub(crate) fn is_demo(&self) -> bool {
        self.mode == Mode::Demo
    }

    /// Whether the app runs the real device flow.
    pub(crate) fn is_live(&self) -> bool {
        self.mode == Mode::Live
    }

    /// Window title. Never shows a secret.
    pub(crate) fn title(&self) -> String {
        let s = self.strings();
        if self.is_demo() {
            format!("{} · {}", s.app_title, s.demo_title)
        } else {
            s.app_title.to_owned()
        }
    }

    /// The "Tinta e lacre" theme. The screens are designed light (with ink
    /// surfaces), so the app does not follow the system dark mode.
    #[allow(clippy::unused_self)]
    pub(crate) fn theme(&self) -> Theme {
        crate::theme::brand()
    }

    /// Timers, window close requests, tray polling and the live agent's
    /// events.
    pub(crate) fn subscription(&self) -> Subscription<Message> {
        let mut subscriptions = vec![
            iced::time::every(STATUS_INTERVAL).map(|_| Message::Tick),
            window::close_requests().map(Message::WindowCloseRequested),
        ];
        #[cfg(feature = "tray")]
        if self.tray.is_some() {
            subscriptions.push(iced::time::every(TRAY_POLL_INTERVAL).map(|_| Message::TrayPoll));
        }
        if self.screen == Screen::Login && matches!(self.login, Login::Waiting(_)) {
            subscriptions.push(iced::time::every(COUNTDOWN_INTERVAL).map(|_| Message::Countdown));
        }
        if let Some(feed) = &self.feed {
            subscriptions
                .push(Subscription::run_with(feed.clone(), client::events).map(Message::Agent));
        }
        Subscription::batch(subscriptions)
    }

    /// The text of the live mode's setup error: title, explanation and the
    /// file to look at.
    pub(crate) fn setup_text(&self, error: &SetupError) -> (&'static str, String, Option<String>) {
        let s = self.strings();
        let profile = error.profile().map(setup::display);
        let (title, detail) = match error {
            SetupError::NoProfileLocation => (s.setup_first_run, s.setup_no_location.to_owned()),
            SetupError::ProfileMissing(_) => (s.welcome_title, s.welcome_body.to_owned()),
            SetupError::ProfileUnreadable(_) => {
                (s.setup_failed, s.setup_profile_unreadable.to_owned())
            }
            SetupError::ProfileInvalid(_) => (s.setup_failed, s.setup_profile_invalid.to_owned()),
            SetupError::Certificate(_) => (s.setup_failed, s.setup_certificate.to_owned()),
            SetupError::DeviceIdentity(_) => (s.setup_failed, s.setup_identity.to_owned()),
            SetupError::Engine { message, .. } => {
                (s.setup_failed, format!("{}: {message}", s.setup_engine))
            }
        };
        (title, detail, profile)
    }

    /// The live header's two lines: what state the computer is in, and a
    /// hint or the device id.
    pub(crate) fn live_identity(&self) -> (&'static str, String) {
        let s = self.strings();
        match (&self.setup, &self.session) {
            (Some(error), _) if error.asks_address() => (s.not_paired, s.welcome_hint.to_owned()),
            (Some(_), _) => (s.setup_title, s.setup_hint.to_owned()),
            (None, None) => (s.not_paired, s.pair_prompt.to_owned()),
            (None, Some(session)) => (
                s.paired_title,
                crate::strings::fill(s.device, "device", &session.device_id),
            ),
        }
    }

    /// Whether the person is to type the address of their Sinete now.
    pub(crate) fn asks_address(&self) -> bool {
        self.is_live() && self.setup.as_ref().is_some_and(SetupError::asks_address)
    }

    /// What the screen says about the address the person typed, when it did
    /// not lead to a pairing.
    pub(crate) fn address_problem_text(&self) -> Option<&'static str> {
        let s = self.strings();
        self.address_problem.map(|problem| match problem {
            AddressProblem::NotASinete => s.address_not_a_sinete,
            AddressProblem::NoNetwork => s.address_no_network,
        })
    }

    /// What the last end of a pairing or session means for the
    /// user, if anything is to be said.
    pub(crate) fn ended_text(&self) -> Option<&'static str> {
        let s = self.strings();
        self.ended.and_then(|reason| match reason {
            SessionEndReason::PairingFailed => Some(s.ended_pairing),
            SessionEndReason::Expired => Some(s.ended_expired),
            SessionEndReason::Invalid => Some(s.ended_invalid),
            // The person did it: nothing to explain.
            SessionEndReason::SignedOut => None,
        })
    }

    /// Time left in the paired session at `now`, for the screen.
    pub(crate) fn session_left(&self, now: Instant) -> Option<String> {
        let session = self.session.as_ref()?;
        Some(clock::duration_label(
            session.until.saturating_duration_since(now),
        ))
    }

    /// Everything the live home screen says, top to bottom. For tests: the
    /// view shows the same texts.
    #[cfg(test)]
    pub(crate) fn live_texts(&self) -> Vec<String> {
        let mut texts = Vec::new();
        let (title, detail) = self.live_identity();
        texts.push(title.to_owned());
        texts.push(detail);
        if let Some(error) = &self.error {
            texts.push(error.clone());
        }
        if let Some(setup) = &self.setup {
            let (title, detail, file) = self.setup_text(setup);
            texts.extend([title.to_owned(), detail]);
            texts.extend(file);
        }
        texts.extend(self.address_problem_text().map(str::to_owned));
        texts.extend(self.ended_text().map(str::to_owned));
        texts.extend(self.session_left(Instant::now()));
        texts
    }
}

fn paired(info: SessionInfo) -> Paired {
    Paired {
        device_id: info.device_id,
        until: Instant::now() + Duration::from_secs(u64::from(info.expires_in_secs)),
    }
}

/// The choice to remember for `pick`, or `None` for unsigned programs.
fn remember(
    pick: &PickRequest,
    certificate: &CertificateId,
    now: SystemTime,
) -> Option<Remembered> {
    Some(Remembered {
        path: pick.program.path.clone(),
        publisher: pick.program.publisher.clone()?,
        certificate: certificate.clone(),
        until: clock::end_of_utc_day(now),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::CallFuture;
    use sinete_agent::ipc::protocol::{
        CertificateKind, CertificateSummary, ConfirmRequest, ErrorCode, NativeCertificateInfo,
        NativeState, NoticeLevel, PickRequestId, ProgramInfo, UserInfo,
    };
    use sinete_agent::portal::{self, Portal, TOKEN_PREFIX};
    use sinete_agent_testkit::{
        console::USER_CODE,
        lab::{self, Lab, LabSpec},
        pki::DEVICE_ID,
        secrets,
    };

    /// An agent that is never reached in these tests: update is tested by
    /// feeding it replies directly.
    struct Unreachable;

    impl AgentClient for Unreachable {
        fn call(&self, _request: Request) -> CallFuture {
            Box::pin(async { Err(ClientError::Unreachable) })
        }
    }

    /// The live mode, with replies fed by hand.
    fn app() -> App {
        App::with_client(Mode::Live, Arc::new(Unreachable), Lang::PtBr)
    }

    /// The demonstration, with replies fed by hand.
    fn demo() -> App {
        App::with_client(Mode::Demo, Arc::new(Unreachable), Lang::PtBr)
    }

    fn status(
        paused: bool,
        pending_pick: Option<PickRequest>,
        user: Option<UserInfo>,
    ) -> StatusInfo {
        StatusInfo {
            agent_version: "0.0.0".into(),
            user,
            device_attested: true,
            edge_connected: true,
            paused,
            pending_pick,
            session: None,
        }
    }

    fn pick(id: u64) -> PickRequest {
        PickRequest {
            id: PickRequestId(id),
            program: ProgramInfo {
                name: "app.exe".into(),
                path: "/opt/app".into(),
                publisher: None,
            },
            candidates: vec![
                CertificateSummary {
                    id: CertificateId("a".into()),
                    holder: "A".into(),
                    document: "1".into(),
                    kind: CertificateKind::ECnpj,
                    not_after: "2027-01-01".into(),
                },
                CertificateSummary {
                    id: CertificateId("b".into()),
                    holder: "B".into(),
                    document: "2".into(),
                    kind: CertificateKind::ECpf,
                    not_after: "2027-01-01".into(),
                },
            ],
        }
    }

    fn reply(call: Call, response: Response) -> Message {
        Message::Replied(call, Ok(response))
    }

    #[test]
    fn starts_connecting_on_status_screen_in_portuguese() {
        let app = app();
        assert_eq!(app.connection, Connection::Connecting);
        assert_eq!(app.screen, Screen::Status);
        assert_eq!(app.lang, Lang::PtBr);
        assert!(app.is_live() && !app.is_demo());
    }

    #[test]
    fn real_mode_never_falls_back_to_simulated_data() {
        let mut app = app();
        let _ = app.update(Message::Replied(
            Call::Status,
            Err(ClientError::Unreachable),
        ));
        // Nothing stands in for the agent: no status, usage or notices,
        // and no request goes to a fake.
        assert!(app.status.is_none() && app.usage.is_none() && app.notices.is_empty());
        assert_no_demo_data(&app);
        let _ = app.update(Message::Tick);
        let _ = app.update(Message::Navigate(Screen::Usage));
        let _ = app.update(Message::Navigate(Screen::Notices));
        assert!(app.status.is_none() && app.usage.is_none() && app.notices.is_empty());
        assert_no_demo_data(&app);
    }

    #[test]
    fn demo_requires_its_service_and_recovers_when_it_replies() {
        let mut app = demo();
        let _ = app.update(reply(
            Call::Status,
            Response::Status(status(false, None, None)),
        ));
        assert_eq!(app.connection, Connection::Connected);

        let _ = app.update(Message::Replied(
            Call::Status,
            Err(ClientError::Unreachable),
        ));
        assert_eq!(app.connection, Connection::ServiceNotRunning);
        assert!(app.status.is_none());

        let _ = app.update(reply(
            Call::Status,
            Response::Status(status(false, None, None)),
        ));
        assert_eq!(app.connection, Connection::Connected);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_demo_uses_simulated_agent_without_socket_and_disables_login() {
        let (mut app, _) = App::boot(Launch::Demo);
        assert!(app.is_demo());

        let client = app.client.clone().unwrap();
        let reply = client.call(Request::Status).await.unwrap();
        let Response::Status(status) = reply else {
            panic!("expected status from the demo agent");
        };
        assert!(status.user.is_none());
        assert!(!status.edge_connected);
        assert!(!status.device_attested);
        assert!(status.pending_pick.is_some());

        let _ = app.update(Message::Replied(Call::Status, Ok(Response::Status(status))));
        assert_eq!(app.connection, Connection::Connected);
        assert_eq!(app.update(Message::StartLogin).units(), 0);
        assert_eq!(app.update(Message::OpenBrowser).units(), 0);
        assert_eq!(app.login, Login::Idle);
    }

    #[test]
    fn demo_ignores_login_and_device_code_actions() {
        let mut app = demo();
        let unsolicited = reply(
            Call::Status,
            Response::LoginStarted(DeviceFlowInfo {
                verification_uri: "https://example.test/device".into(),
                user_code: "ABCD-EFGH".into(),
                expires_in_secs: 600,
            }),
        );
        for message in [
            unsolicited,
            Message::Navigate(Screen::Login),
            Message::StartLogin,
            Message::OpenBrowser,
            Message::CopyCode,
            Message::RetrySetup,
        ] {
            assert_eq!(app.update(message).units(), 0);
        }
        assert_eq!(app.login, Login::Idle);
        assert_eq!(app.screen, Screen::Status);
        assert!(!app.code_copied);
    }

    #[test]
    fn real_reply_marks_connected() {
        let mut app = app();
        let _ = app.update(reply(
            Call::Status,
            Response::Status(status(true, None, None)),
        ));
        assert_eq!(app.connection, Connection::Connected);
        assert!(app.status.as_ref().unwrap().paused);
    }

    #[test]
    fn navigation_changes_screen() {
        let mut app = app();
        for screen in [
            Screen::Login,
            Screen::Picker,
            Screen::Notices,
            Screen::Usage,
            Screen::Status,
        ] {
            let _ = app.update(Message::Navigate(screen));
            assert_eq!(app.screen, screen);
        }
    }

    #[test]
    fn login_flow_shows_code_then_completes() {
        let mut app = app();
        let _ = app.update(Message::Navigate(Screen::Login));
        let _ = app.update(Message::StartLogin);
        assert_eq!(app.login, Login::Starting);
        let info = DeviceFlowInfo {
            verification_uri: "https://login.example.com/device".into(),
            user_code: "ABCD-EFGH".into(),
            expires_in_secs: 600,
        };
        let _ = app.update(reply(
            Call::StartLogin,
            Response::LoginStarted(info.clone()),
        ));
        assert_eq!(app.login, Login::Waiting(info));
        let user = UserInfo {
            display_name: "Ana".into(),
            email: "ana@example.com".into(),
            organization: "Org".into(),
        };
        let _ = app.update(reply(
            Call::Status,
            Response::Status(status(false, None, Some(user))),
        ));
        assert_eq!(app.login, Login::Idle);
        assert_eq!(app.screen, Screen::Status);
    }

    #[test]
    fn login_error_resets_login_and_shows_error() {
        let mut app = app();
        let _ = app.update(Message::StartLogin);
        let _ = app.update(reply(
            Call::StartLogin,
            Response::Error(ErrorInfo::new(ErrorCode::Internal, "idp down")),
        ));
        assert_eq!(app.login, Login::Idle);
        let error = app.error.clone().unwrap();
        assert!(
            error.starts_with(Lang::PtBr.strings().pair_failed) && error.ends_with("idp down"),
            "{error}"
        );
        let _ = app.update(Message::DismissError);
        assert!(app.error.is_none());
    }

    #[test]
    fn unsafe_verification_url_is_not_opened() {
        let mut app = app();
        let _ = app.update(reply(
            Call::StartLogin,
            Response::LoginStarted(DeviceFlowInfo {
                verification_uri: "file:///etc/passwd".into(),
                user_code: "X".into(),
                expires_in_secs: 60,
            }),
        ));
        let _ = app.update(Message::OpenBrowser);
        assert_eq!(app.error.as_deref(), Some(Lang::PtBr.strings().invalid_url));
    }

    #[test]
    fn pending_pick_opens_picker_and_confirm_needs_a_selection() {
        let mut app = app();
        let _ = app.update(reply(
            Call::Status,
            Response::Status(status(false, Some(pick(1)), None)),
        ));
        assert_eq!(app.screen, Screen::Picker);
        assert_eq!(app.pick.as_ref().unwrap().id, PickRequestId(1));
        assert!(app.selected.is_none());

        // Unknown ids are ignored.
        let _ = app.update(Message::SelectCertificate(CertificateId("zzz".into())));
        assert!(app.selected.is_none());

        let _ = app.update(Message::SelectCertificate(CertificateId("b".into())));
        assert_eq!(app.selected, Some(CertificateId("b".into())));

        // The same pick on the next poll keeps the selection.
        let _ = app.update(reply(
            Call::Status,
            Response::Status(status(false, Some(pick(1)), None)),
        ));
        assert_eq!(app.selected, Some(CertificateId("b".into())));

        let _ = app.update(Message::ConfirmPick);
        let _ = app.update(reply(Call::Pick, Response::Ack));
        assert!(app.pick.is_none());
        assert!(app.selected.is_none());
        assert_eq!(app.screen, Screen::Status);
    }

    #[test]
    fn new_pick_replaces_old_one_and_resets_selection() {
        let mut app = app();
        let _ = app.update(reply(
            Call::Status,
            Response::Status(status(false, Some(pick(1)), None)),
        ));
        let _ = app.update(Message::SelectCertificate(CertificateId("a".into())));
        let _ = app.update(reply(
            Call::Status,
            Response::Status(status(false, Some(pick(2)), None)),
        ));
        assert_eq!(app.pick.as_ref().unwrap().id, PickRequestId(2));
        assert!(app.selected.is_none());
    }

    #[test]
    fn expired_pick_is_cleared() {
        let mut app = app();
        let _ = app.update(reply(
            Call::Status,
            Response::Status(status(false, Some(pick(1)), None)),
        ));
        let _ = app.update(reply(
            Call::Status,
            Response::Status(status(false, None, None)),
        ));
        assert!(app.pick.is_none());
        assert_eq!(app.screen, Screen::Status);
    }

    #[test]
    fn notices_and_usage_are_stored() {
        let mut app = app();
        let _ = app.update(reply(
            Call::Notices,
            Response::Notices(sinete_agent::ipc::protocol::NoticeList {
                notices: vec![Notice {
                    id: "n".into(),
                    level: NoticeLevel::Critical,
                    title: "t".into(),
                    body: "b".into(),
                    published_at: "2026-01-01T00:00:00Z".into(),
                }],
            }),
        ));
        assert_eq!(app.notices.len(), 1);
        let _ = app.update(reply(
            Call::Usage,
            Response::Usage(UsageReport {
                period_days: 7,
                entries: vec![],
            }),
        ));
        assert_eq!(app.usage.as_ref().unwrap().period_days, 7);
    }

    #[test]
    fn protocol_errors_are_shown() {
        let mut app = app();
        let _ = app.update(Message::Replied(
            Call::Status,
            Err(ClientError::Protocol("bad frame".into())),
        ));
        assert_eq!(app.error.as_deref(), Some("bad frame"));
        assert_eq!(app.connection, Connection::Connecting);
    }

    #[test]
    fn language_can_be_changed() {
        let mut app = app();
        let _ = app.update(Message::SetLanguage(Lang::Es));
        assert_eq!(app.lang, Lang::Es);
        assert_eq!(app.title(), "Sinete");
    }

    #[test]
    fn theme_is_the_brand_theme() {
        let theme = app().theme();
        assert_eq!(theme.palette().primary, crate::theme::INK);
    }

    #[test]
    fn views_render_for_every_screen() {
        // Building the element tree must not panic in any state.
        for mut app in [app(), demo()] {
            let _ = app.update(Message::Replied(
                Call::Status,
                Err(ClientError::Unreachable),
            ));
            let _ = app.update(reply(
                Call::Status,
                Response::Status(status(false, Some(pick(1)), None)),
            ));
            for screen in [
                Screen::Status,
                Screen::Login,
                Screen::Picker,
                Screen::Notices,
                Screen::Usage,
            ] {
                app.screen = screen;
                let _ = app.view();
            }
        }
    }

    fn signed_pick(id: u64) -> PickRequest {
        let mut pick = pick(id);
        pick.program.publisher = Some("Serpro".into());
        pick
    }

    fn user() -> UserInfo {
        UserInfo {
            display_name: "Ana Lima".into(),
            email: "ana@example.com".into(),
            organization: "Org".into(),
        }
    }

    #[test]
    fn views_render_logged_in_waiting_and_with_signed_pick() {
        let mut app = app();
        let _ = app.update(reply(
            Call::Status,
            Response::Status(status(true, Some(signed_pick(1)), Some(user()))),
        ));
        let _ = app.update(Message::ToggleRemember(true));
        let _ = app.update(Message::SelectCertificate(CertificateId("a".into())));
        app.pause_until = Some(Instant::now() + PAUSE_FOR);
        for screen in [
            Screen::Picker,
            Screen::Status,
            Screen::Usage,
            Screen::Notices,
        ] {
            app.screen = screen;
            let _ = app.view();
        }
        let mut app = self::app();
        let _ = app.update(Message::Navigate(Screen::Login));
        let _ = app.update(reply(
            Call::StartLogin,
            Response::LoginStarted(DeviceFlowInfo {
                verification_uri: "https://login.example.com/device".into(),
                user_code: "KQWD-RTXP".into(),
                expires_in_secs: 0,
            }),
        ));
        // Expired code.
        let _ = app.view();
        app.login_deadline = Some(Instant::now() + Duration::from_secs(60));
        let _ = app.view();
    }

    #[test]
    fn login_started_sets_the_deadline_and_success_clears_it() {
        let mut app = app();
        let before = Instant::now();
        let _ = app.update(reply(
            Call::StartLogin,
            Response::LoginStarted(DeviceFlowInfo {
                verification_uri: "https://login.example.com/device".into(),
                user_code: "ABCD".into(),
                expires_in_secs: 600,
            }),
        ));
        let deadline = app.login_deadline.unwrap();
        assert!(deadline >= before + Duration::from_secs(600));
        assert!(deadline <= Instant::now() + Duration::from_secs(600));
        let _ = app.update(Message::CopyCode);
        assert!(app.code_copied);
        let _ = app.update(reply(
            Call::Status,
            Response::Status(status(false, None, Some(user()))),
        ));
        assert!(app.login_deadline.is_none());
        assert_eq!(app.login, Login::Idle);
    }

    #[test]
    fn copy_code_needs_a_code() {
        let mut app = app();
        let _ = app.update(Message::CopyCode);
        assert!(!app.code_copied);
    }

    #[test]
    fn pause_is_for_fifteen_minutes_and_resumes_by_itself() {
        let mut app = demo();
        let _ = app.update(reply(
            Call::Status,
            Response::Status(status(false, None, None)),
        ));
        let before = Instant::now();
        let _ = app.update(Message::TogglePause);
        let until = app.pause_until.unwrap();
        assert!(until >= before + PAUSE_FOR && until <= Instant::now() + PAUSE_FOR);

        // The service confirms the pause; the timer stays.
        let _ = app.update(reply(
            Call::Status,
            Response::Status(status(true, None, None)),
        ));
        assert_eq!(app.pause_until, Some(until));

        // Not due yet.
        let _ = app.resume_if_due(until.checked_sub(Duration::from_secs(1)).unwrap());
        assert_eq!(app.pause_until, Some(until));
        // Due: cleared (and SetPaused(false) sent).
        let _ = app.resume_if_due(until);
        assert!(app.pause_until.is_none());
    }

    #[test]
    fn resuming_by_hand_or_elsewhere_cancels_the_timer() {
        let mut app = demo();
        let _ = app.update(reply(
            Call::Status,
            Response::Status(status(true, None, None)),
        ));
        app.pause_until = Some(Instant::now() + PAUSE_FOR);
        let _ = app.update(Message::TogglePause);
        assert!(app.pause_until.is_none());

        app.pause_until = Some(Instant::now() + PAUSE_FOR);
        let _ = app.update(reply(
            Call::Status,
            Response::Status(status(false, None, None)),
        ));
        assert!(app.pause_until.is_none());
    }

    #[test]
    fn remember_is_only_offered_for_signed_programs() {
        let mut app = app();
        let _ = app.update(reply(
            Call::Status,
            Response::Status(status(false, Some(pick(1)), None)),
        ));
        let _ = app.update(Message::ToggleRemember(true));
        assert!(!app.remember);
        let _ = app.update(Message::SelectCertificate(CertificateId("a".into())));
        let _ = app.update(Message::ConfirmPick);
        assert!(app.remembered.is_none());
    }

    #[test]
    fn remembered_choice_answers_the_next_pick_from_the_same_program() {
        let mut app = app();
        let _ = app.update(reply(
            Call::Status,
            Response::Status(status(false, Some(signed_pick(1)), None)),
        ));
        let _ = app.update(Message::ToggleRemember(true));
        assert!(app.remember);
        let _ = app.update(Message::SelectCertificate(CertificateId("b".into())));
        let _ = app.update(Message::ConfirmPick);
        let remembered = app.remembered.clone().unwrap();
        assert_eq!(remembered.certificate, CertificateId("b".into()));
        assert_eq!(remembered.publisher, "Serpro");
        assert!(remembered.until > SystemTime::now());
        let _ = app.update(reply(Call::Pick, Response::Ack));
        assert!(
            !app.remember,
            "the tick does not carry over to the next pick"
        );

        // The next request from the same signed program is answered without
        // opening the picker.
        let _ = app.update(reply(
            Call::Status,
            Response::Status(status(false, Some(signed_pick(2)), None)),
        ));
        assert_eq!(app.screen, Screen::Status);
        assert_eq!(app.selected, Some(CertificateId("b".into())));
        let _ = app.update(reply(Call::Pick, Response::Ack));
        assert!(app.pick.is_none());
    }

    #[test]
    fn remembered_choice_does_not_apply_elsewhere_or_after_the_day() {
        let mut app = app();
        let now = SystemTime::now();
        app.remembered = Some(Remembered {
            path: "/opt/app".into(),
            publisher: "Serpro".into(),
            certificate: CertificateId("a".into()),
            until: now + Duration::from_secs(60),
        });
        assert!(app.remembered_choice(&signed_pick(1), now).is_some());
        // After the end of the day.
        assert!(
            app.remembered_choice(&signed_pick(1), now + Duration::from_secs(60))
                .is_none()
        );
        // Another path, another publisher, unsigned, or a certificate that
        // is no longer offered.
        let mut other = signed_pick(1);
        other.program.path = "/tmp/app".into();
        assert!(app.remembered_choice(&other, now).is_none());
        let mut other = signed_pick(1);
        other.program.publisher = Some("Someone else".into());
        assert!(app.remembered_choice(&other, now).is_none());
        assert!(app.remembered_choice(&pick(1), now).is_none());
        let mut other = signed_pick(1);
        other
            .candidates
            .retain(|c| c.id != CertificateId("a".into()));
        assert!(app.remembered_choice(&other, now).is_none());

        // A pick from another program opens the picker.
        let _ = app.update(reply(
            Call::Status,
            Response::Status(status(false, Some(pick(3)), None)),
        ));
        assert_eq!(app.screen, Screen::Picker);
        assert!(app.selected.is_none());
    }

    // ----- live mode ------------------------------------------------------

    /// Strings that only the simulated agents produce.
    const DEMO_DATA: [&str; 6] = [
        "Ana Souza",
        "EXEMPLO",
        "FAKE-CODE",
        "WDJB-MJHT",
        "Escritório Exemplo",
        "JOAO DA SILVA",
    ];

    fn assert_no_demo_data(app: &App) {
        let shown = format!(
            "{:?} {app:?} {:?} {:?} {:?}",
            app.live_texts(),
            app.notices,
            app.usage,
            app.pick
        );
        for fake in DEMO_DATA {
            assert!(!shown.contains(fake), "{fake} in {shown}");
        }
    }

    fn event(event: Event) -> Message {
        Message::Agent(event)
    }

    fn ended(reason: SessionEndReason) -> Message {
        event(Event::SessionEnded { reason })
    }

    fn login_completed(device_id: &str) -> Message {
        event(Event::LoginCompleted(SessionInfo {
            device_id: device_id.into(),
            expires_in_secs: 3 * 3600,
        }))
    }

    /// A live app paired as device `pc-1`, on the status screen.
    fn paired_app() -> App {
        let mut app = app();
        let _ = app.update(login_completed("pc-1"));
        app
    }

    #[test]
    fn pairing_shows_the_code_then_the_session() {
        let mut app = app();
        let s = Lang::PtBr.strings();
        assert_eq!(app.live_identity().0, s.not_paired);
        let _ = app.update(Message::Navigate(Screen::Login));
        let _ = app.update(Message::StartLogin);
        assert_eq!(app.login, Login::Starting);
        let info = DeviceFlowInfo {
            verification_uri: "https://console.example.test/devices".into(),
            user_code: "ABCDE-FGH23".into(),
            expires_in_secs: 300,
        };
        let _ = app.update(reply(
            Call::StartLogin,
            Response::LoginStarted(info.clone()),
        ));
        assert_eq!(app.login, Login::Waiting(info));
        assert!(app.login_deadline.is_some());
        assert!(app.error.is_none(), "the safe page opens by itself");

        let _ = app.update(login_completed("pc-1"));
        assert_eq!(app.screen, Screen::Status);
        assert_eq!(app.login, Login::Idle);
        assert!(app.login_deadline.is_none());
        let session = app.session.clone().unwrap();
        assert_eq!(session.device_id, "pc-1");
        let (title, detail) = app.live_identity();
        assert_eq!(title, s.paired_title);
        assert!(detail.contains("pc-1"));
        let left = app.session_left(Instant::now()).unwrap();
        assert!(
            left.starts_with("2 h 5") || left.starts_with("3 h"),
            "{left}"
        );
        assert_no_demo_data(&app);
    }

    #[test]
    fn refused_or_expired_pairing_returns_to_the_start_with_a_message() {
        let mut app = app();
        let _ = app.update(Message::Navigate(Screen::Login));
        let _ = app.update(Message::StartLogin);
        let _ = app.update(reply(
            Call::StartLogin,
            Response::LoginStarted(DeviceFlowInfo {
                verification_uri: "https://console.example.test/devices".into(),
                user_code: "ABCDE-FGH23".into(),
                expires_in_secs: 300,
            }),
        ));
        let _ = app.update(ended(SessionEndReason::PairingFailed));
        assert_eq!(app.login, Login::Idle);
        assert!(app.session.is_none());
        assert_eq!(app.ended_text(), Some(Lang::PtBr.strings().ended_pairing));
        // Starting again clears the message.
        let _ = app.update(Message::StartLogin);
        assert_eq!(app.ended_text(), None);
    }

    #[test]
    fn expired_and_invalid_sessions_go_back_to_pairing_with_their_message() {
        let s = Lang::PtBr.strings();
        for (reason, text) in [
            (SessionEndReason::Expired, s.ended_expired),
            (SessionEndReason::Invalid, s.ended_invalid),
        ] {
            let mut app = paired_app();
            let _ = app.update(ended(reason));
            assert!(app.session.is_none(), "{reason:?}");
            assert_eq!(app.screen, Screen::Login);
            assert_eq!(app.login, Login::Idle);
            assert_eq!(app.ended_text(), Some(text));
            assert_eq!(app.live_identity().0, s.not_paired);
            let _ = app.view();
            // Pairing again works and clears the message.
            let _ = app.update(login_completed("pc-1"));
            assert!(app.session.is_some());
            assert_eq!(app.ended_text(), None);
        }
    }

    #[test]
    fn nothing_the_app_shows_names_a_proxy_password() {
        let app = paired_app();
        let shown = format!("{:?} {:?}", app.live_texts(), app.title());
        for word in ["password", "senha", "contraseña", "127.0.0.1"] {
            assert!(!shown.to_lowercase().contains(word), "{word} in {shown}");
        }
        let _ = app.view();
    }

    #[test]
    fn live_mode_has_no_pause_usage_or_notices() {
        let mut app = paired_app();
        let _ = app.update(reply(
            Call::Status,
            Response::Status(status(false, None, None)),
        ));
        assert_eq!(app.update(Message::TogglePause).units(), 0);
        assert!(app.pause_until.is_none());
        for screen in [Screen::Status, Screen::Usage, Screen::Notices] {
            let _ = app.update(Message::Navigate(screen));
            let _ = app.view();
        }
        assert!(app.error.is_none());
    }

    #[test]
    fn real_mode_with_missing_profile_shows_the_error_and_no_demo_data() {
        let path = std::env::temp_dir()
            .join(format!("sinete-ui-missing-{}", std::process::id()))
            .join("agent.toml");
        let mut app = App::live(Some(path.clone()), setup::start(&path), Lang::PtBr);
        let s = Lang::PtBr.strings();
        assert_eq!(app.setup, Some(SetupError::ProfileMissing(path.clone())));
        let texts = app.live_texts();
        assert!(
            texts.iter().any(|text| text == s.welcome_title),
            "{texts:?}"
        );
        assert!(texts.iter().any(|text| text == s.welcome_body), "{texts:?}");
        assert!(texts.contains(&setup::display(&path)), "{texts:?}");
        assert_no_demo_data(&app);
        // Nothing is asked of any agent.
        assert_eq!(app.update(Message::Tick).units(), 0);
        assert_eq!(app.update(Message::StartLogin).units(), 0);
        assert_eq!(app.login, Login::Idle);
        assert_eq!(app.update(Message::RetrySetup).units(), 0);
        assert_eq!(app.setup, Some(SetupError::ProfileMissing(path)));
        assert!(app.status.is_none());
        let _ = app.view();
        assert_no_demo_data(&app);

        // Without any default location either.
        let app = App::live(None, Err(SetupError::NoProfileLocation), Lang::PtBr);
        assert!(
            app.live_texts()
                .iter()
                .any(|text| text == s.setup_no_location)
        );
        assert_no_demo_data(&app);
    }

    #[test]
    fn real_mode_shows_every_setup_error_with_the_profile() {
        let profile = PathBuf::from("/home/ana/.config/sinete/agent.toml");
        let shown = setup::display(&profile);
        for (index, error) in [
            SetupError::ProfileUnreadable(profile.clone()),
            SetupError::ProfileInvalid(profile.clone()),
            SetupError::Certificate(profile.clone()),
            SetupError::DeviceIdentity(profile.clone()),
            SetupError::Engine {
                profile: profile.clone(),
                message: "cannot generate a secure random value".into(),
            },
        ]
        .into_iter()
        .enumerate()
        {
            let app = App::live(Some(profile.clone()), Err(error.clone()), Lang::PtBr);
            let texts = app.live_texts();
            assert!(texts.contains(&shown), "setup error {index}: {texts:?}");
            assert!(
                texts
                    .iter()
                    .any(|text| text == Lang::PtBr.strings().setup_failed)
            );
            assert_eq!(app.live_identity().0, Lang::PtBr.strings().setup_title);
            let _ = app.view();
        }
    }

    /// A live app in the first run: nothing stored in its data folder.
    fn first_run_app() -> App {
        let dir = std::env::temp_dir().join(format!("sinete-ui-first-run-{}", std::process::id()));
        App::live(
            Some(dir.clone()),
            Err(SetupError::ProfileMissing(dir)),
            Lang::PtBr,
        )
    }

    #[test]
    fn first_run_screen_has_one_field() {
        let mut app = first_run_app();
        let s = Lang::PtBr.strings();
        assert!(app.asks_address());
        assert_eq!(
            app.live_identity(),
            (s.not_paired, s.welcome_hint.to_owned())
        );
        let texts = app.live_texts();
        assert!(
            texts.iter().any(|text| text == s.welcome_title),
            "{texts:?}"
        );
        assert!(texts.iter().any(|text| text == s.welcome_body), "{texts:?}");
        // The only text the person enters is the address: the one input in
        // the views, and one message that carries typed text.
        assert_eq!(
            include_str!("screens.rs").matches("text_input(").count(),
            1,
            "the views have one text field"
        );
        // Nothing to submit until something is typed.
        assert_eq!(app.update(Message::SubmitAddress).units(), 0);
        assert_eq!(app.update(Message::AddressChanged("   ".into())).units(), 0);
        assert_eq!(app.update(Message::SubmitAddress).units(), 0);
        assert!(app.address_problem.is_none() && app.asks_address());
        let _ = app.update(Message::AddressChanged("sinete.example.test".into()));
        assert_eq!(app.address, "sinete.example.test");
        let _ = app.view();
        assert_no_demo_data(&app);
    }

    #[test]
    fn a_wrong_address_is_told_in_one_sentence_and_the_field_stays() {
        let mut app = first_run_app();
        let s = Lang::PtBr.strings();
        let _ = app.update(Message::AddressChanged("http://sinete.example.test".into()));
        assert_eq!(app.update(Message::SubmitAddress).units(), 0);
        assert_eq!(app.address_problem, Some(AddressProblem::NotASinete));
        assert!(app.asks_address());
        assert_eq!(app.address, "http://sinete.example.test");
        assert!(
            app.live_texts()
                .iter()
                .any(|text| text == s.address_not_a_sinete)
        );
        assert!(app.error.is_none());
        let _ = app.view();
        // Editing clears the message.
        let _ = app.update(Message::AddressChanged("sinete.example.test".into()));
        assert!(app.address_problem.is_none());
    }

    #[test]
    fn not_a_sinete_and_no_network_send_the_person_back_to_the_address() {
        let s = Lang::PtBr.strings();
        for (error, problem, text) in [
            (
                portal::Error::NotASinete,
                AddressProblem::NotASinete,
                s.address_not_a_sinete,
            ),
            (
                portal::Error::NoNetwork,
                AddressProblem::NoNetwork,
                s.address_no_network,
            ),
        ] {
            let mut app = app();
            let dir = std::env::temp_dir().join("sinete-ui-back-to-address");
            app.profile = Some(dir.clone());
            app.address = "sinete.example.test".into();
            let _ = app.update(Message::StartLogin);
            assert_eq!(app.login, Login::Starting);
            let _ = app.update(reply(
                Call::StartLogin,
                Response::Error(ErrorInfo::new(ErrorCode::Internal, error.to_string())),
            ));
            assert_eq!(app.address_problem, Some(problem));
            assert!(app.asks_address());
            assert_eq!(app.setup, Some(SetupError::ProfileMissing(dir)));
            assert_eq!(app.screen, Screen::Status);
            assert_eq!(app.login, Login::Idle);
            assert!(app.error.is_none(), "the field says it, not a banner");
            assert_eq!(app.address, "sinete.example.test");
            assert!(app.live_texts().iter().any(|shown| shown == text));
            let _ = app.view();
        }
        // Any other failure is a banner and keeps the engine.
        let mut app = app();
        let _ = app.update(Message::StartLogin);
        let _ = app.update(reply(
            Call::StartLogin,
            Response::Error(ErrorInfo::new(
                ErrorCode::Internal,
                portal::Error::PairService.to_string(),
            )),
        ));
        assert!(!app.asks_address() && app.address_problem.is_none());
        assert!(app.error.is_some());
    }

    #[test]
    fn every_end_of_a_session_has_words_and_offers_pairing_again() {
        let s = Lang::PtBr.strings();
        // Code expired, session ended, computer removed.
        for (reason, text) in [
            (SessionEndReason::PairingFailed, s.ended_pairing),
            (SessionEndReason::Expired, s.ended_expired),
            (SessionEndReason::Invalid, s.ended_invalid),
        ] {
            let mut app = paired_app();
            let _ = app.update(ended(reason));
            assert_eq!(app.ended_text(), Some(text));
            let _ = app.view();
        }
    }

    #[tokio::test]
    async fn a_typed_address_opens_the_engine_for_that_sinete() {
        let lab = Lab::start(lab_spec()).await;
        let typed = format!("https://{}/", lab.address());
        let engine =
            setup::open_address_with(lab.data_dir(), &typed, Some(lab.extra_ca())).unwrap();
        assert_eq!(engine.address, lab.address());
    }

    #[tokio::test]
    async fn the_first_run_pairs_through_the_typed_address() {
        use iced::futures::StreamExt;

        let lab = Lab::start(lab_spec()).await;
        let data = lab.data_dir().to_path_buf();
        let mut app = App::live(
            Some(data.clone()),
            Err(SetupError::ProfileMissing(data.clone())),
            Lang::PtBr,
        );
        assert!(app.asks_address());
        let _ = app.update(Message::AddressChanged(lab.address().to_owned()));

        // What `SubmitAddress` does with the typed address, with the lab's
        // CA (the app never takes one).
        let portal = Portal::open(&app.address, &data, Some(lab.extra_ca())).unwrap();
        let engine = setup::start_portal(portal);
        let mut events = Box::pin(client::events(&engine.feed));
        assert!(app.address_opened(Ok(engine)).units() > 0);
        assert!(!app.asks_address() && app.setup.is_none());
        assert_eq!(
            (app.login.clone(), app.screen),
            (Login::Starting, Screen::Login)
        );

        // The code appears; the person approves in the Sinete.
        let client = app.client.clone().unwrap();
        let answer = client.call(Request::StartLogin).await;
        let _ = app.update(Message::Replied(Call::StartLogin, answer));
        let Login::Waiting(code) = &app.login else {
            panic!("expected the pairing code, got {:?}", app.login);
        };
        assert_eq!(code.user_code, USER_CODE);
        let event = tokio::time::timeout(Duration::from_secs(30), events.next())
            .await
            .unwrap()
            .unwrap();
        let _ = app.update(Message::Agent(event));
        assert!(app.session.is_some());
        let _ = app.view();
        secrets::assert_absent(
            "the app's texts",
            &format!("{:?}", app.live_texts()),
            &lab.secrets(),
        );
    }

    /// The usual lab: the agent's own token prefix.
    fn lab_spec() -> LabSpec {
        LabSpec::new(TOKEN_PREFIX)
    }

    /// The in-process engine for the lab's Sinete: its address, a data
    /// folder and the lab's CA (which only the lab's engine takes, never
    /// the app).
    fn lab_engine(lab: &Lab) -> setup::Engine {
        let portal = Portal::open(lab.address(), lab.data_dir(), Some(lab.extra_ca())).unwrap();
        setup::start_portal(portal)
    }

    #[tokio::test]
    async fn real_mode_with_unreachable_console_shows_the_error_and_no_demo_data() {
        let mut spec = lab_spec();
        spec.console_origin = Some(lab::closed_origin().await);
        let lab = Lab::start(spec).await;
        let engine = Ok(lab_engine(&lab));
        let mut app = App::live(Some(lab.data_dir().to_path_buf()), engine, Lang::PtBr);
        assert!(app.setup.is_none(), "{:?}", app.setup);
        let _ = app.update(Message::Navigate(Screen::Login));
        let _ = app.update(Message::StartLogin);
        let client = app.client.clone().unwrap();
        let answer = client.call(Request::StartLogin).await;
        assert!(matches!(&answer, Ok(Response::Error(_))), "{answer:?}");
        let _ = app.update(Message::Replied(Call::StartLogin, answer));
        // The address does not lead anywhere: back to the field, with the
        // address kept and the person's words for it.
        assert_eq!(app.address_problem, Some(AddressProblem::NoNetwork));
        assert!(app.error.is_none(), "{:?}", app.error);
        assert!(app.asks_address());
        assert_eq!(app.address, lab.address());
        assert!(
            app.live_texts()
                .iter()
                .any(|text| text == Lang::PtBr.strings().address_no_network)
        );
        assert_eq!(app.login, Login::Idle);
        assert!(app.session.is_none());
        assert_no_demo_data(&app);
        let _ = app.view();
    }

    #[tokio::test]
    async fn in_process_agent_pairs_with_a_loopback_console_and_the_event_reaches_the_app() {
        use iced::futures::StreamExt;

        let lab = Lab::start(lab_spec()).await;
        let origin = lab.console.origin().to_owned();
        let engine = lab_engine(&lab);
        // What the app's subscription runs.
        let mut events = Box::pin(client::events(&engine.feed));
        let mut app = App::live(Some(lab.data_dir().to_path_buf()), Ok(engine), Lang::PtBr);
        let _ = app.update(Message::Navigate(Screen::Login));
        let _ = app.update(Message::StartLogin);

        // What the StartLogin task runs: a direct call into the handler.
        let client = app.client.clone().unwrap();
        let answer = client.call(Request::StartLogin).await;
        let _ = app.update(Message::Replied(Call::StartLogin, answer));
        let Login::Waiting(code) = &app.login else {
            panic!("expected the pairing code, got {:?}", app.login);
        };
        assert_eq!(code.user_code, USER_CODE);
        assert_eq!(code.verification_uri, format!("{origin}/devices"));

        // The Console approves at the first poll; the engine's event is
        // delivered to the app.
        let event = tokio::time::timeout(Duration::from_secs(20), events.next())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(event, Event::LoginCompleted(_)), "{event:?}");
        let _ = app.update(Message::Agent(event));
        assert_eq!(app.screen, Screen::Status);
        assert_eq!(app.session.unwrap().device_id, DEVICE_ID);

        let answer = client.call(Request::Status).await;
        let Ok(Response::Status(status)) = answer else {
            panic!("expected the status, got {answer:?}");
        };
        assert_eq!(status.session.unwrap().device_id, DEVICE_ID);
    }

    // ----- native screens ---------------------------------------------------

    fn native_cert(id: &str, label: &str, ready: bool, installed: bool) -> NativeCertificateInfo {
        NativeCertificateInfo {
            id: CertificateId(id.into()),
            label: label.into(),
            // 2026-12-31 12:00 UTC.
            not_after_unix: 1_798_718_400,
            ready,
            installed,
        }
    }

    fn native_info(state: NativeState, certificates: Vec<NativeCertificateInfo>) -> NativeInfo {
        NativeInfo {
            state,
            certificates,
            organization: None,
            person: None,
        }
    }

    /// A paired live app that knows the person and holds `info`.
    fn released_app(info: NativeInfo) -> App {
        let mut app = paired_app();
        app.address = "sinete.example.com".into();
        let _ = app.update(reply(
            Call::Status,
            Response::Status(status(false, None, Some(user()))),
        ));
        let _ = app.update(reply(Call::Native, Response::Native(info)));
        app
    }

    #[test]
    fn screen_released_shows_organization_person_state_certificates_and_expiry() {
        let app = released_app(native_info(
            NativeState::Ready,
            vec![
                native_cert("a", "Matriz e-CNPJ", true, true),
                native_cert("b", "Filial e-CNPJ", true, false),
                native_cert("c", "Contador e-CPF", false, false),
            ],
        ));
        let s = Lang::PtBr.strings();
        let page = app.released(Instant::now());
        assert_eq!(page.address, "sinete.example.com");
        assert_eq!(page.organization.as_deref(), Some("Org"));
        assert_eq!(page.person.as_deref(), Some("Conectado como Ana Lima"));
        assert_eq!(page.computer.0, s.native_state_ready);
        let lines: Vec<_> = page
            .certificates
            .iter()
            .map(|c| (c.label.as_str(), c.expires.as_str()))
            .collect();
        assert_eq!(
            lines,
            [
                ("Matriz e-CNPJ", "válido até 31/12/2026"),
                ("Filial e-CNPJ", "válido até 31/12/2026"),
                ("Contador e-CPF", "válido até 31/12/2026"),
            ]
        );
        let statuses: Vec<_> = page
            .certificates
            .iter()
            .filter_map(|c| c.status.as_ref().map(|(text, _)| text.as_str()))
            .collect();
        assert_eq!(
            statuses,
            [
                s.native_cert_installed,
                s.native_cert_installing,
                s.native_cert_confirm
            ]
        );
        assert!(page.empty.is_none());
        let _ = app.view();
        // The same page in the other languages, and without certificates.
        for lang in Lang::ALL {
            let mut app = released_app(native_info(NativeState::Ready, Vec::new()));
            let _ = app.update(Message::SetLanguage(lang));
            let page = app.released(Instant::now());
            assert_eq!(page.empty, Some(lang.strings().native_certs_none));
            let _ = app.view();
        }
    }

    #[test]
    fn the_released_page_shows_the_names_the_native_list_carries() {
        let mut app = paired_app();
        let mut info = native_info(NativeState::Ready, Vec::new());
        info.organization = Some("Empresa Ltda".into());
        info.person = Some("Ana Lima".into());
        let _ = app.update(reply(Call::Native, Response::Native(info)));
        // The status has no user, as in the live agent.
        let page = app.released(Instant::now());
        assert_eq!(page.organization.as_deref(), Some("Empresa Ltda"));
        assert_eq!(page.person.as_deref(), Some("Conectado como Ana Lima"));
        let _ = app.view();
    }

    #[test]
    fn screen_waiting_revoked_provider_missing() {
        let s = Lang::PtBr.strings();
        // Waiting for an administrator: no list, a line that says so.
        let app = released_app(native_info(NativeState::NotReleased, Vec::new()));
        let page = app.released(Instant::now());
        assert_eq!(page.computer.0, s.native_state_waiting);
        assert_eq!(page.hint, Some(s.native_waiting_hint));
        assert!(!page.lists_certificates);
        let _ = app.view();
        // The Sinete cannot be reached: what is installed stays on the list.
        let app = released_app(native_info(
            NativeState::Unreachable,
            vec![native_cert("a", "Matriz e-CNPJ", true, true)],
        ));
        let page = app.released(Instant::now());
        assert_eq!(page.computer.0, s.native_state_unreachable);
        assert_eq!(page.hint, Some(s.native_unreachable_hint));
        assert_eq!(page.certificates.len(), 1);
        // The system's component is missing: the person is told to install
        // again and nothing is listed.
        let app = released_app(native_info(NativeState::ComponentMissing, Vec::new()));
        let page = app.released(Instant::now());
        assert_eq!(page.computer.0, s.native_state_component);
        assert_eq!(page.hint, Some(s.native_component_hint));
        assert!(!page.lists_certificates);
        let _ = app.view();
        // Native use off: nothing is listed.
        let app = released_app(native_info(NativeState::Off, Vec::new()));
        assert_eq!(app.released(Instant::now()).hint, Some(s.native_off_hint));
        // Revoked: the certificates are gone and the person can pair again.
        let mut app = released_app(native_info(
            NativeState::Ready,
            vec![native_cert("a", "Matriz e-CNPJ", true, true)],
        ));
        let _ = app.update(ended(SessionEndReason::Invalid));
        assert!(app.session.is_none() && app.native.is_none());
        assert_eq!(app.screen, Screen::Login);
        assert_eq!(app.ended_text(), Some(s.ended_invalid));
        assert!(s.ended_invalid.contains("certificados"));
        let _ = app.view();
    }

    /// An agent whose sign-out empties a real native engine before it
    /// answers, as the live handler does.
    struct SigningOut {
        native: Arc<sinete_agent::native::Native>,
    }

    impl AgentClient for SigningOut {
        fn call(&self, request: Request) -> CallFuture {
            let native = Arc::clone(&self.native);
            Box::pin(async move {
                match request {
                    Request::SignOut => {
                        let _ = native.end();
                        Ok(Response::Ack)
                    }
                    _ => Ok(Response::Error(ErrorInfo::new(ErrorCode::Internal, "no"))),
                }
            })
        }
    }

    #[tokio::test]
    async fn sign_out_removes_certificates_then_shows_sign_in() {
        use sinete_agent::native::{Certificate, MemoryInstaller, Native};
        let held = |id: &str| Certificate {
            id: id.into(),
            label: id.into(),
            not_after: 1_798_718_400,
            chain: vec![vec![1]],
        };
        let installer = Arc::new(MemoryInstaller::holding(vec![held("a"), held("b")]));
        let dir = std::env::temp_dir().join(format!("sinete-ui-signout-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (events, _keep) = tokio::sync::broadcast::channel(8);
        let native = Native::new(installer.clone(), &dir, events);
        let client = SigningOut { native };

        let mut app = released_app(native_info(
            NativeState::Ready,
            vec![
                native_cert("a", "A", true, true),
                native_cert("b", "B", true, true),
            ],
        ));
        assert_eq!(installer.ids(), ["a", "b"]);
        let answer = client.call(Request::SignOut).await;
        // The system's store is empty before the app shows anything else.
        assert!(installer.ids().is_empty());
        let _ = app.update(Message::Replied(Call::SignOut, answer));
        assert!(app.session.is_none() && app.native.is_none());
        assert_eq!(app.screen, Screen::Login);
        assert_eq!(app.ended, Some(SessionEndReason::SignedOut));
        let _ = app.view();
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn confirm_request(id: u64, program: Option<&str>) -> ConfirmRequest {
        ConfirmRequest {
            id: sinete_agent::ipc::protocol::ConfirmRequestId(id),
            certificate: "Matriz e-CNPJ".into(),
            program: program.map(|name| ProgramInfo {
                name: name.into(),
                path: format!("/usr/bin/{name}"),
                publisher: Some("Acme".into()),
            }),
            window_secs: 600,
        }
    }

    #[test]
    fn the_confirmation_asks_with_the_program_and_the_certificate() {
        let mut app = released_app(native_info(NativeState::Ready, Vec::new()));
        let _ = app.update(event(Event::ConfirmUse(confirm_request(1, Some("chrome")))));
        let _ = app.update(event(Event::ConfirmUse(confirm_request(2, None))));
        // The first waits on screen; the second is queued.
        assert_eq!(app.confirms.len(), 2);
        let first = app.confirms[0].clone();
        assert_eq!(
            app.confirm_question(&first),
            "Permitir que chrome use o certificado Matriz e-CNPJ pelos próximos 10 minutos?"
        );
        let second = app.confirms[1].clone();
        assert_eq!(
            app.confirm_question(&second),
            crate::strings::fill_all(
                Lang::PtBr.strings().confirm_question,
                &[
                    ("program", Lang::PtBr.strings().confirm_unknown_program),
                    ("certificate", "Matriz e-CNPJ"),
                    ("minutes", "10"),
                ]
            )
        );
        let _ = app.view();
        // Answering takes the first off; the agent closing the second does too.
        let _ = app.update(Message::AllowUse(ConfirmRequestId(1)));
        assert_eq!(app.confirms.len(), 1);
        let _ = app.update(event(Event::ConfirmUseClosed {
            request: sinete_agent::ipc::protocol::ConfirmRequestId(2),
        }));
        assert!(app.confirms.is_empty());
        // Nothing is asked once the session ended.
        let _ = app.update(ended(SessionEndReason::SignedOut));
        let _ = app.update(event(Event::ConfirmUse(confirm_request(3, None))));
        assert!(app.confirms.is_empty());
    }

    #[test]
    fn an_answer_names_its_question_and_never_answers_the_next_one() {
        let mut app = released_app(native_info(NativeState::Ready, Vec::new()));
        let _ = app.update(event(Event::ConfirmUse(confirm_request(1, Some("chrome")))));
        let _ = app.update(event(Event::ConfirmUse(confirm_request(2, None))));
        // Question 1 closes (timeout) while the press on it is on its way.
        let _ = app.update(event(Event::ConfirmUseClosed {
            request: ConfirmRequestId(1),
        }));
        let _ = app.update(Message::AllowUse(ConfirmRequestId(1)));
        // Question 2 is still waiting for the person: it was not approved.
        assert_eq!(app.confirms.len(), 1);
        assert_eq!(app.confirms[0].id, ConfirmRequestId(2));
        let _ = app.update(Message::DenyUse(ConfirmRequestId(1)));
        assert_eq!(app.confirms.len(), 1);
        // An answer that names question 2 answers it.
        let _ = app.update(Message::DenyUse(ConfirmRequestId(2)));
        assert!(app.confirms.is_empty());
    }

    #[test]
    fn a_name_that_looks_like_a_placeholder_is_shown_as_it_is() {
        let app = app();
        let mut request = confirm_request(1, Some("{certificate}"));
        request.certificate = "{minutes}".into();
        let question = app.confirm_question(&request);
        assert!(question.contains("{certificate}") && question.contains("{minutes}"));
    }

    #[test]
    fn nothing_on_the_released_page_is_a_secret() {
        let app = released_app(native_info(
            NativeState::Ready,
            vec![native_cert("vault-cert-id-1", "Matriz", true, true)],
        ));
        let shown = app
            .released(Instant::now())
            .texts()
            .join(" ")
            .to_lowercase();
        // The page has names and dates: no id, token, key or digest.
        for word in [
            "sat.",
            "vault-cert-id-1",
            "token",
            "private",
            "senha",
            "password",
        ] {
            assert!(!shown.contains(word), "{word} in {shown}");
        }
    }
}
