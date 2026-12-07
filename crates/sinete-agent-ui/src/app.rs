//! The iced application: state, messages, update and view.
//!
//! All decisions live in [`App::update`], which is a plain function over
//! [`App`] and [`Message`] and is unit-tested without opening a window.
//! Side effects (calls to the agent, opening the browser, window commands)
//! are returned as [`Task`]s.
//!
//! The app runs in one of two modes, chosen at launch ([`Launch`]):
//!
//! - **Demo** (`--demo`): simulated data from the demo service or the
//!   in-memory fake; sign-in and the portal are disabled.
//! - **Live** (the default): the agent's portal engine in this process
//!   ([`crate::client::LocalAgent`]). Its answers and events drive pairing,
//!   the session, the isolated browser and the identity confirmation. When
//!   the engine cannot start, the app says why (with the profile path) and
//!   never shows simulated data.
//!
//! In the live mode the app holds, in memory only, the paired session's
//! device id and expiry. The session token and the proxy password stay
//! inside the engine: nobody types the password, the engine answers the
//! browser's proxy challenge itself.

use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use iced::{Subscription, Task, Theme, window};
use sinete_agent::ipc::protocol::{
    CertificateId, DeviceFlowInfo, ErrorCode, ErrorInfo, Event, Notice, PickCertificateResponse,
    PickRequest, Request, Response, SessionEndReason, SessionInfo, StatusInfo, UsageReport,
};
use sinete_agent::portal::{self, Availability};

use crate::browser;
use crate::client::{self, AgentClient, AvailabilityFeed, ClientError, EventFeed};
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

/// The isolated browser, in the live mode.
#[derive(Debug, Default)]
pub(crate) enum PortalView {
    /// Not running.
    #[default]
    Closed,
    /// `OpenPortal` was sent; waiting for the engine to start the browser.
    Opening,
    /// Running.
    Open,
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
    /// [`Request::OpenPortal`].
    OpenPortal,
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
    /// Open the portal in the isolated browser.
    OpenPortal,
    /// Open the identity confirmation page in the system browser.
    ConfirmIdentity,
    /// Start the live engine again after the profile was fixed.
    RetrySetup,
    /// The person typed in the address field.
    AddressChanged(String),
    /// Check the typed address and start pairing with it.
    SubmitAddress,
    /// What the Sinete offers this person changed (`None`: nothing is known
    /// for the current session).
    Availability(Option<Availability>),
    /// Open the portal with this id, among several.
    ChoosePortal(String),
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
                | Self::OpenPortal
                | Self::ConfirmIdentity
                | Self::RetrySetup
                | Self::AddressChanged(_)
                | Self::SubmitAddress
                | Self::ChoosePortal(_)
        )
    }
}

/// Which agent the app talks to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode {
    /// Simulated data, sign-in and portal disabled.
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
    /// What the Sinete offers this person, as the live engine learns it.
    availability_feed: Option<AvailabilityFeed>,
    mode: Mode,
    /// Live mode: the profile in use, when a location is known.
    profile: Option<PathBuf>,
    /// Live mode: why the engine could not start.
    pub(crate) setup: Option<SetupError>,
    /// Live mode: the address of the person's Sinete, typed or stored.
    pub(crate) address: String,
    /// Live mode: why the typed address did not lead to a pairing.
    pub(crate) address_problem: Option<AddressProblem>,
    /// Live mode: what the Sinete offers this person on this computer.
    pub(crate) availability: Option<Availability>,
    /// Live mode: the Sinete's certificates changed since this computer was
    /// paired; the person pairs again.
    pub(crate) security_changed: bool,
    /// Live mode: the paired device session.
    pub(crate) session: Option<Paired>,
    /// Live mode: the isolated browser.
    pub(crate) portal: PortalView,
    /// Live mode: the page where the user confirms their identity (MFA).
    pub(crate) assurance: Option<String>,
    /// Live mode: how the last pairing, session or browser ended.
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
            .field("availability", &self.availability)
            .field("security_changed", &self.security_changed)
            .field("session", &self.session)
            .field("portal", &self.portal)
            .field("assurance", &self.assurance)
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
            availability_feed: None,
            mode,
            profile: None,
            setup: None,
            address: String::new(),
            address_problem: None,
            availability: None,
            security_changed: false,
            session: None,
            portal: PortalView::Closed,
            assurance: None,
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
        self.availability_feed = Some(engine.availability);
        self.address = engine.address;
        self.availability = None;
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
            Message::OpenPortal => self.open_portal(),
            Message::ConfirmIdentity => match self.assurance.clone() {
                Some(uri) => self.open_url(uri),
                None => Task::none(),
            },
            Message::RetrySetup => self.retry_setup(),
            Message::AddressChanged(text) => self.edit_address(text),
            Message::SubmitAddress => self.submit_address(),
            Message::Availability(availability) => self.on_availability(availability),
            Message::ChoosePortal(id) => self.choose_portal(&id),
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
                // The user approved in the browser: bring the app back.
                self.update(Message::ShowWindow)
            }
            Event::AssuranceRequired { confirmation_uri } => {
                self.assurance = Some(confirmation_uri);
                self.update(Message::ShowWindow)
            }
            Event::SessionEnded { reason } => self.session_ended(reason),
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
            SessionEndReason::BrowserClosed => {
                // The session stays; the portal can be opened again.
                self.close_portal();
                Task::none()
            }
            SessionEndReason::Expired | SessionEndReason::Invalid => {
                self.session = None;
                self.availability = None;
                self.close_portal();
                self.login = Login::Idle;
                self.login_deadline = None;
                self.screen = Screen::Login;
                self.update(Message::ShowWindow)
            }
        }
    }

    /// Forgets the isolated browser.
    fn close_portal(&mut self) {
        self.portal = PortalView::Closed;
        self.assurance = None;
    }

    fn open_portal(&mut self) -> Task<Message> {
        if self.session.is_none() || !matches!(self.portal, PortalView::Closed) {
            return Task::none();
        }
        self.portal = PortalView::Opening;
        self.assurance = None;
        if self.ended == Some(SessionEndReason::BrowserClosed) {
            self.ended = None;
        }
        self.call(Call::OpenPortal, Request::OpenPortal)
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
        self.security_changed = false;
        self.availability = None;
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
        self.availability_feed = None;
        self.login = Login::Idle;
        self.login_deadline = None;
        self.screen = Screen::Status;
        if let Some(profile) = self.profile.clone() {
            self.setup = Some(SetupError::ProfileMissing(profile));
        }
    }

    fn on_availability(&mut self, availability: Option<Availability>) -> Task<Message> {
        if availability == Some(Availability::SecurityChanged) {
            // The engine dropped the stored settings: pair again.
            self.session = None;
            self.close_portal();
            self.security_changed = true;
            self.availability = None;
            self.screen = Screen::Status;
            return self.update(Message::ShowWindow);
        }
        self.availability = availability;
        Task::none()
    }

    /// The person picked one of several portals.
    fn choose_portal(&mut self, id: &str) -> Task<Message> {
        let chosen = self
            .client
            .as_ref()
            .is_some_and(|client| client.select_portal(id));
        if chosen {
            self.open_portal()
        } else {
            Task::none()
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
            (Call::OpenPortal, Response::PortalOpened) => {
                // Only for the browser the user asked for; if it closed or
                // the session ended meanwhile, the answer is dropped.
                if matches!(self.portal, PortalView::Opening) && self.session.is_some() {
                    self.portal = PortalView::Open;
                }
                Task::none()
            }
            (Call::Pick, Response::Ack) => {
                self.clear_pick();
                self.call(Call::Status, Request::Status)
            }
            (Call::SetPaused, Response::Ack) => self.call(Call::Status, Request::Status),
            // An unsolicited answer is dropped.
            (_, Response::Ack | Response::PortalOpened) => Task::none(),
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
            Call::OpenPortal => {
                self.portal = PortalView::Closed;
                if error.code == ErrorCode::NotLoggedIn {
                    self.session = None;
                }
                if error.message == portal::Error::DeviceNotReleased.to_string() {
                    // The waiting card says it; the engine also reports it
                    // through the availability.
                    self.availability = Some(Availability::NotReleased);
                    return Task::none();
                }
                if error.message == portal::Error::SecurityChanged.to_string() {
                    return self.on_availability(Some(Availability::SecurityChanged));
                }
                if error.message == portal::Error::EdgeDenied(403).to_string() {
                    self.error = Some(s.portal_no_access.to_owned());
                    return Task::none();
                }
                format!("{}: {}", s.portal_failed, error.message)
            }
            Call::Pick => {
                // The choice expired or was answered elsewhere.
                self.clear_pick();
                error.message.clone()
            }
            Call::Status | Call::Notices | Call::Usage | Call::SetPaused => error.message.clone(),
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
        if let Some(feed) = &self.availability_feed {
            subscriptions.push(
                Subscription::run_with(feed.clone(), client::availability)
                    .map(Message::Availability),
            );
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
            SetupError::BrowserPortalCa(_) => (s.setup_failed, s.setup_browser_ca.to_owned()),
            SetupError::DeviceIdentity(_) => (s.setup_failed, s.setup_identity.to_owned()),
            SetupError::BrowserMissing { browser, .. } => (
                s.setup_failed,
                crate::strings::fill(s.setup_browser_missing, "path", &setup::display(browser)),
            ),
            SetupError::NoBrowser(_) => (s.setup_failed, s.setup_no_browser.to_owned()),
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
            AddressProblem::NoBrowser => s.setup_no_browser,
        })
    }

    /// Whether "Abrir portal" can be pressed: the Sinete offers exactly one
    /// portal (with several, the person picks one instead).
    pub(crate) fn can_open_portal(&self) -> bool {
        matches!(&self.availability, Some(Availability::Portals(portals)) if portals.len() == 1)
    }

    /// What the paired computer's portal card says before any button: the
    /// state of what the Sinete offers this person.
    pub(crate) fn availability_text(&self) -> Option<(&'static str, Option<&'static str>)> {
        let s = self.strings();
        match &self.availability {
            None => Some((s.availability_checking, None)),
            Some(Availability::NotReleased | Availability::NoPortals) => {
                Some((s.waiting_title, Some(s.waiting_body)))
            }
            Some(Availability::Portals(portals)) if portals.len() == 1 => {
                Some((s.ready_title, None))
            }
            Some(Availability::Portals(_)) => Some((s.portals_title, None)),
            Some(Availability::SecurityChanged) => Some((s.ended_security, None)),
        }
    }

    /// What the last end of a pairing, session or browser means for the
    /// user, if anything is to be said.
    pub(crate) fn ended_text(&self) -> Option<&'static str> {
        let s = self.strings();
        self.ended.map(|reason| match reason {
            SessionEndReason::PairingFailed => s.ended_pairing,
            SessionEndReason::Expired => s.ended_expired,
            SessionEndReason::Invalid => s.ended_invalid,
            SessionEndReason::BrowserClosed => s.ended_browser,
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
        if self.security_changed {
            texts.push(self.strings().ended_security.to_owned());
        }
        if self.session.is_some() {
            if let Some((title, body)) = self.availability_text() {
                texts.push(title.to_owned());
                texts.extend(body.map(str::to_owned));
            }
            if let Some(Availability::Portals(portals)) = &self.availability {
                texts.extend(portals.iter().map(|portal| portal.name().to_owned()));
            }
        }
        texts.extend(self.session_left(Instant::now()));
        texts.extend(self.assurance.clone());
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
        CertificateKind, CertificateSummary, NoticeLevel, PickRequestId, ProgramInfo, UserInfo,
    };
    use sinete_agent::portal::{EDGE_ALPN, Portal, TOKEN_PREFIX};
    use sinete_agent_testkit::{
        console::{PortalEntry, USER_CODE},
        lab::{self, Lab, LabSpec},
        pki::DEVICE_ID,
        secrets,
    };
    // Only the portal-path test uses these, and it is Unix only.
    #[cfg(unix)]
    use sinete_agent::portal::PROXY_USER;
    #[cfg(unix)]
    use sinete_agent_testkit::{browser_client, logs};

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
            Message::OpenPortal,
            Message::ConfirmIdentity,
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

    fn portal_opened() -> Message {
        reply(Call::OpenPortal, Response::PortalOpened)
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
    fn open_portal_shows_no_credential_and_ends_when_the_browser_closes() {
        let mut app = paired_app();
        // Nothing to open without a session, and only one browser at a time.
        assert_eq!(self::app().update(Message::OpenPortal).units(), 0);
        let _ = app.update(Message::OpenPortal);
        assert!(matches!(app.portal, PortalView::Opening));
        assert_eq!(app.update(Message::OpenPortal).units(), 0);
        let _ = app.update(portal_opened());
        assert!(matches!(app.portal, PortalView::Open));

        // The browser closed: the session stays and
        // the portal can be opened again.
        let _ = app.update(ended(SessionEndReason::BrowserClosed));
        assert!(matches!(app.portal, PortalView::Closed));
        assert!(app.session.is_some());
        assert_eq!(app.screen, Screen::Status);
        assert_eq!(app.ended_text(), Some(Lang::PtBr.strings().ended_browser));
        let _ = app.update(Message::OpenPortal);
        assert!(matches!(app.portal, PortalView::Opening));
        assert_eq!(app.ended_text(), None);
        let _ = app.update(portal_opened());
        assert!(matches!(app.portal, PortalView::Open));
    }

    #[test]
    fn an_answer_that_arrives_after_the_browser_closed_is_dropped() {
        let mut app = paired_app();
        let _ = app.update(Message::OpenPortal);
        let _ = app.update(ended(SessionEndReason::BrowserClosed));
        let _ = app.update(portal_opened());
        assert!(matches!(app.portal, PortalView::Closed));
        // Nor is an unsolicited one shown.
        let mut app = paired_app();
        let _ = app.update(portal_opened());
        assert!(matches!(app.portal, PortalView::Closed));
    }

    #[test]
    fn expired_and_invalid_sessions_go_back_to_pairing_with_their_message() {
        let s = Lang::PtBr.strings();
        for (reason, text) in [
            (SessionEndReason::Expired, s.ended_expired),
            (SessionEndReason::Invalid, s.ended_invalid),
        ] {
            let mut app = paired_app();
            let _ = app.update(Message::OpenPortal);
            let _ = app.update(portal_opened());
            let _ = app.update(event(Event::AssuranceRequired {
                confirmation_uri: "https://console.example.test/auth/reauth".into(),
            }));
            let _ = app.update(ended(reason));
            assert!(app.session.is_none(), "{reason:?}");
            assert!(matches!(app.portal, PortalView::Closed));
            assert!(app.assurance.is_none());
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
    fn assurance_required_offers_the_confirmation_page() {
        let mut app = paired_app();
        let _ = app.update(Message::OpenPortal);
        let _ = app.update(portal_opened());
        let uri = "https://console.example.test/auth/reauth";
        let _ = app.update(event(Event::AssuranceRequired {
            confirmation_uri: uri.into(),
        }));
        assert_eq!(app.assurance.as_deref(), Some(uri));
        assert!(app.live_texts().iter().any(|text| text == uri));
        assert!(matches!(app.portal, PortalView::Open), "the browser stays");
        assert!(app.update(Message::ConfirmIdentity).units() > 0);
        assert!(app.error.is_none());
        let _ = app.view();
        // An unsafe address is refused.
        let _ = app.update(event(Event::AssuranceRequired {
            confirmation_uri: "file:///etc/passwd".into(),
        }));
        let _ = app.update(Message::ConfirmIdentity);
        assert_eq!(app.error.as_deref(), Some(Lang::PtBr.strings().invalid_url));
        // Closing the browser clears it.
        let _ = app.update(ended(SessionEndReason::BrowserClosed));
        assert!(app.assurance.is_none());
    }

    #[test]
    fn open_portal_errors_are_shown_and_close_the_portal() {
        let mut app = paired_app();
        let _ = app.update(Message::OpenPortal);
        let _ = app.update(reply(
            Call::OpenPortal,
            Response::Error(ErrorInfo::new(
                ErrorCode::Internal,
                "cannot start the configured browser or its local proxy",
            )),
        ));
        assert!(matches!(app.portal, PortalView::Closed));
        assert!(app.session.is_some());
        let error = app.error.clone().unwrap();
        assert!(
            error.starts_with(Lang::PtBr.strings().portal_failed),
            "{error}"
        );
        // The agent no longer has a session: pair again.
        let _ = app.update(Message::OpenPortal);
        let _ = app.update(reply(
            Call::OpenPortal,
            Response::Error(ErrorInfo::new(
                ErrorCode::NotLoggedIn,
                "pair this device first",
            )),
        ));
        assert!(app.session.is_none());
    }

    #[test]
    fn nothing_the_app_shows_names_a_proxy_password() {
        let mut app = paired_app();
        let _ = app.update(Message::OpenPortal);
        let _ = app.update(portal_opened());
        assert!(matches!(app.portal, PortalView::Open));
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
            SetupError::BrowserPortalCa(profile.clone()),
            SetupError::DeviceIdentity(profile.clone()),
            SetupError::NoBrowser(profile.clone()),
            SetupError::BrowserMissing {
                profile: profile.clone(),
                browser: PathBuf::from("/opt/chrome"),
            },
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
        let app = App::live(
            Some(profile.clone()),
            Err(SetupError::BrowserMissing {
                profile,
                browser: PathBuf::from("/opt/chrome"),
            }),
            Lang::PtBr,
        );
        assert!(
            app.live_texts()
                .iter()
                .any(|text| text.contains("/opt/chrome"))
        );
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
    fn waiting_for_an_administrator_is_one_screen_for_both_causes() {
        let s = Lang::PtBr.strings();
        let mut app = paired_app();
        // Before the Sinete answers.
        assert!(
            app.live_texts()
                .iter()
                .any(|t| t == s.availability_checking)
        );
        assert!(!app.can_open_portal());
        let _ = app.update(Message::Availability(Some(Availability::NotReleased)));
        let not_released = app.live_texts();
        assert!(not_released.iter().any(|t| t == s.waiting_title));
        assert!(not_released.iter().any(|t| t == s.waiting_body));
        assert!(!app.can_open_portal(), "\"Abrir portal\" is disabled");
        let _ = app.view();
        let _ = app.update(Message::Availability(Some(Availability::NoPortals)));
        assert_eq!(app.live_texts(), not_released, "the person cannot tell");
        assert!(!app.can_open_portal());
        let _ = app.view();
        // The session ending forgets the answer.
        let _ = app.update(ended(SessionEndReason::Expired));
        assert!(app.availability.is_none());
    }

    #[test]
    fn a_computer_that_is_not_released_when_the_portal_opens_shows_the_waiting_screen() {
        let mut app = paired_app();
        let _ = app.update(Message::OpenPortal);
        let _ = app.update(reply(
            Call::OpenPortal,
            Response::Error(ErrorInfo::new(
                ErrorCode::Internal,
                portal::Error::DeviceNotReleased.to_string(),
            )),
        ));
        assert!(matches!(app.portal, PortalView::Closed));
        assert_eq!(app.availability, Some(Availability::NotReleased));
        assert!(app.error.is_none(), "no raw message");
        assert!(app.session.is_some());
        let s = Lang::PtBr.strings();
        assert!(app.live_texts().iter().any(|t| t == s.waiting_title));
    }

    #[test]
    fn a_rule_that_is_still_missing_says_so_in_the_persons_words() {
        let mut app = paired_app();
        let _ = app.update(Message::OpenPortal);
        let _ = app.update(reply(
            Call::OpenPortal,
            Response::Error(ErrorInfo::new(
                ErrorCode::Internal,
                portal::Error::EdgeDenied(403).to_string(),
            )),
        ));
        assert_eq!(
            app.error.as_deref(),
            Some(Lang::PtBr.strings().portal_no_access)
        );
        assert!(app.session.is_some());
    }

    #[test]
    fn a_sinete_that_changed_its_security_asks_to_pair_again() {
        let s = Lang::PtBr.strings();
        let mut app = paired_app();
        let _ = app.update(Message::Availability(Some(Availability::SecurityChanged)));
        assert!(app.session.is_none());
        assert!(app.security_changed);
        assert!(matches!(app.portal, PortalView::Closed));
        assert_eq!(app.live_identity().0, s.not_paired);
        assert!(app.live_texts().iter().any(|t| t == s.ended_security));
        let _ = app.view();
        // "Parear de novo" asks for a new code at once and clears the notice.
        assert!(app.update(Message::StartLogin).units() > 0);
        assert!(!app.security_changed);
        assert_eq!(app.login, Login::Starting);
        assert_eq!(app.screen, Screen::Login);
        // The same news from a refused open.
        let mut app = paired_app();
        let _ = app.update(Message::OpenPortal);
        let _ = app.update(reply(
            Call::OpenPortal,
            Response::Error(ErrorInfo::new(
                ErrorCode::Internal,
                portal::Error::SecurityChanged.to_string(),
            )),
        ));
        assert!(app.security_changed && app.session.is_none());
        assert!(app.error.is_none());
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

    /// Waits for the next answer of the Sinete that `keep` accepts.
    async fn next_availability(
        stream: &mut (impl iced::futures::Stream<Item = Option<Availability>> + Unpin),
        keep: impl Fn(&Availability) -> bool,
    ) -> Availability {
        use iced::futures::StreamExt;

        tokio::time::timeout(Duration::from_secs(30), async {
            loop {
                match stream.next().await {
                    Some(Some(answer)) if keep(&answer) => return answer,
                    Some(_) => {}
                    None => panic!("the engine stopped"),
                }
            }
        })
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn a_typed_address_opens_the_engine_for_that_sinete() {
        let lab = Lab::start(lab_spec()).await;
        let typed = format!("https://{}/", lab.address());
        let engine = setup::open_address_with(
            lab.data_dir(),
            &typed,
            &[lab.browser.path().to_path_buf()],
            Some(lab.extra_ca()),
        )
        .unwrap();
        assert_eq!(engine.address, lab.address());
    }

    #[tokio::test]
    async fn the_first_run_pairs_waits_for_the_administrator_and_asks_which_portal() {
        use iced::futures::StreamExt;

        let s = Lang::PtBr.strings();
        let lab = Lab::start(lab_spec()).await;
        lab.console.set_released(false);
        lab.console.set_portals(vec![
            PortalEntry::fake("a", "Portal A"),
            PortalEntry::fake("b", "Portal B"),
        ]);
        let data = lab.data_dir().to_path_buf();
        let mut app = App::live(
            Some(data.clone()),
            Err(SetupError::ProfileMissing(data.clone())),
            Lang::PtBr,
        );
        assert!(app.asks_address());
        let _ = app.update(Message::AddressChanged(lab.address().to_owned()));

        // What `SubmitAddress` does with the typed address, with the lab's
        // CA (the app never takes one) and a short wait between checks.
        let portal = Portal::open(&app.address, &data, Some(lab.extra_ca()))
            .unwrap()
            .with_recheck_interval(Duration::from_millis(50));
        let engine = setup::start_portal(portal, &data, &[lab.browser.path().to_path_buf()])
            .unwrap_or_else(|_| panic!("the engine starts"));
        let mut events = Box::pin(client::events(&engine.feed));
        let mut available = Box::pin(client::availability(&engine.availability));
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

        // Not released yet: the waiting screen, and no way to open.
        let waiting = next_availability(&mut available, |a| *a == Availability::NotReleased).await;
        let _ = app.update(Message::Availability(Some(waiting)));
        assert!(app.live_texts().iter().any(|t| t == s.waiting_title));
        assert!(!app.can_open_portal());
        let _ = app.view();

        // An administrator releases it; the app learns without being asked.
        lab.console.set_released(true);
        let several =
            next_availability(&mut available, |a| matches!(a, Availability::Portals(_))).await;
        let _ = app.update(Message::Availability(Some(several)));
        let texts = app.live_texts();
        for shown in [s.portals_title, "Portal A", "Portal B"] {
            assert!(texts.iter().any(|t| t == shown), "{shown} in {texts:?}");
        }
        assert!(!app.can_open_portal(), "with several, the person picks");
        let _ = app.view();

        // A portal that is not on the list cannot be chosen; one that is
        // starts the browser.
        assert_eq!(app.update(Message::ChoosePortal("c".into())).units(), 0);
        assert!(matches!(app.portal, PortalView::Closed));
        assert!(app.update(Message::ChoosePortal("b".into())).units() > 0);
        assert!(matches!(app.portal, PortalView::Opening));
        let _ = app.view();
        secrets::assert_absent(
            "the app's texts",
            &format!("{:?}{:?}", app.live_texts(), app.portal),
            &lab.secrets(),
        );
    }

    /// The usual lab: the agent's own ALPN and token prefix.
    fn lab_spec() -> LabSpec {
        LabSpec::new(EDGE_ALPN, TOKEN_PREFIX)
    }

    /// The in-process engine for the lab's Sinete: its address, a data
    /// folder and the lab's CA (which only the lab's engine takes, never
    /// the app), with the lab's fake browser.
    fn lab_engine(lab: &Lab) -> Result<setup::Engine, SetupError> {
        let portal = Portal::open(lab.address(), lab.data_dir(), Some(lab.extra_ca())).unwrap();
        setup::start_portal(portal, lab.data_dir(), &[lab.browser.path().to_path_buf()])
    }

    #[tokio::test]
    async fn real_mode_with_unreachable_console_shows_the_error_and_no_demo_data() {
        let mut spec = lab_spec();
        spec.console_origin = Some(lab::closed_origin().await);
        let lab = Lab::start(spec).await;
        let engine = lab_engine(&lab);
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
        let engine = lab_engine(&lab).unwrap();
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

    /// The path the Windows app takes, with the real engine in process:
    /// pair, open the portal (the browser is started and the engine answers
    /// its proxy challenge), read the page through the proxy and the Edge
    /// tunnel with the credential the browser learned over its control
    /// channel, then close the browser and see the session end.
    // Unix only: the fake browser reaches the control pipe through /dev/fd.
    #[cfg(unix)]
    #[tokio::test]
    async fn in_process_agent_runs_the_whole_portal_path_and_the_app_shows_each_step() {
        use iced::futures::StreamExt;

        let logs = logs::capture();
        let lab = Lab::start(lab_spec()).await;
        let engine = lab_engine(&lab).unwrap();
        let mut events = Box::pin(client::events(&engine.feed));
        let mut available = Box::pin(client::availability(&engine.availability));
        let mut app = App::live(Some(lab.data_dir().to_path_buf()), Ok(engine), Lang::PtBr);
        let client = app.client.clone().unwrap();

        // Pair.
        let _ = app.update(Message::Navigate(Screen::Login));
        let _ = app.update(Message::StartLogin);
        let answer = client.call(Request::StartLogin).await;
        let _ = app.update(Message::Replied(Call::StartLogin, answer));
        let event = tokio::time::timeout(Duration::from_secs(60), events.next())
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(event, Event::LoginCompleted(_)), "{event:?}");
        let _ = app.update(Message::Agent(event));
        assert!(app.session.is_some());

        // The Sinete offers one portal: the app says the computer is ready
        // and "Abrir portal" can be pressed.
        let one =
            next_availability(&mut available, |a| matches!(a, Availability::Portals(_))).await;
        let _ = app.update(Message::Availability(Some(one)));
        assert!(app.can_open_portal());
        let texts = app.live_texts();
        assert!(
            texts
                .iter()
                .any(|text| text == Lang::PtBr.strings().ready_title),
            "{texts:?}"
        );

        // Open the portal: the answer carries nothing secret.
        let _ = app.update(Message::OpenPortal);
        assert!(matches!(app.portal, PortalView::Opening));
        let answer = client.call(Request::OpenPortal).await;
        let _ = app.update(Message::Replied(Call::OpenPortal, answer));
        assert!(matches!(app.portal, PortalView::Open));
        let started = lab.browser.started().await;
        assert!(started.profile().is_dir() && lab.browser.is_running());

        // What the browser learned from the engine's answer to its proxy
        // challenge, used to read the portal's page.
        let proxy = lab.browser.proxy().await;
        assert_eq!(proxy.username, PROXY_USER);
        assert!(proxy.address.starts_with("127.0.0.1:"));
        assert_eq!(proxy.password.len(), 16);
        let page = browser_client::fetch_page(
            &proxy.address,
            Some((&proxy.username, &proxy.password)),
            lab.pki.portal_ca_pem(),
        )
        .await
        .unwrap_or_else(|reply| panic!("the proxy refused: {}", reply.head));
        assert_eq!(page.status, 200);
        assert_eq!(page.body, lab.portal.body());
        assert_eq!(lab.edge.seen().len(), 1);
        assert_eq!(lab.portal.connections(), 1);

        // The user closes the browser: the session stays, the proxy goes.
        let profile = started.profile();
        lab.browser.quit(0);
        let event = tokio::time::timeout(Duration::from_secs(60), events.next())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            event,
            Event::SessionEnded {
                reason: SessionEndReason::BrowserClosed
            }
        );
        let _ = app.update(Message::Agent(event));
        assert!(matches!(app.portal, PortalView::Closed));
        assert_eq!(app.ended, Some(SessionEndReason::BrowserClosed));
        assert!(app.session.is_some());
        assert!(!profile.exists());

        // None of the secrets is on any text the app shows or logs.
        let mut secrets = lab.secrets();
        secrets.push(proxy.password);
        let shown = format!("{:?}{:?}", app.live_texts(), app.portal);
        secrets::assert_absent("the app's texts", &shown, &secrets);
        secrets::assert_absent("the captured log lines", &logs.text(), &secrets);
    }
}
