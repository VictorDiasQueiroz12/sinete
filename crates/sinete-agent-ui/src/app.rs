//! The iced application: state, messages, update and view.
//!
//! All decisions live in [`App::update`], which is a plain function over
//! [`App`] and [`Message`] and is unit-tested without opening a window.
//! Side effects (calls to the service, opening the browser, window
//! commands) are returned as [`Task`]s.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use iced::{Subscription, Task, Theme, window};
use sinete_agent::ipc::protocol::{
    CertificateId, DeviceFlowInfo, Notice, PickCertificateResponse, PickRequest, Request, Response,
    StatusInfo, UsageReport,
};

use crate::browser;
use crate::client::{AgentClient, ClientError, FakeAgent, SocketClient};
use crate::clock;
use crate::strings::{Lang, Strings};

/// How often the app asks the service for its status.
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
    /// Device-flow login.
    Login,
    /// Certificate choice for token mode.
    Picker,
    /// Notices from the organization.
    Notices,
    /// The user's recent usage.
    Usage,
}

/// Whether the real service answers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Connection {
    /// No answer yet.
    Connecting,
    /// The real service answered.
    Connected,
    /// The service is unreachable.
    ServiceNotRunning,
}

/// Progress of the device-flow login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Login {
    /// Nothing started.
    Idle,
    /// Waiting for the service to return a code.
    Starting,
    /// Code shown; waiting for the user to finish in the browser.
    Waiting(DeviceFlowInfo),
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
}

/// Everything that can happen in the app.
#[derive(Debug, Clone)]
pub(crate) enum Message {
    /// Go to a screen.
    Navigate(Screen),
    /// Periodic status refresh.
    Tick,
    /// The service answered (or failed to).
    Replied(Call, Result<Response, ClientError>),
    /// Answer to a probe of the real service while running on the fake.
    Probed(Result<Response, ClientError>),
    /// Start the device-flow login.
    StartLogin,
    /// Open the verification page in the system browser.
    OpenBrowser,
    /// Copy the device code to the clipboard.
    CopyCode,
    /// Redraw the login countdown.
    Countdown,
    /// The browser opener finished; `true` on success.
    BrowserOpened(bool),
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
    fn is_login_action(&self) -> bool {
        matches!(
            self,
            Self::Navigate(Screen::Login) | Self::StartLogin | Self::OpenBrowser | Self::CopyCode
        )
    }
}

#[derive(PartialEq, Eq)]
enum Mode {
    Normal,
    Demo,
}

/// Application state.
pub(crate) struct App {
    real: Arc<dyn AgentClient>,
    fake: Arc<FakeAgent>,
    using_fake: bool,
    mode: Mode,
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
    /// When the device code expires.
    pub(crate) login_deadline: Option<Instant>,
    /// The device code was copied to the clipboard.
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

impl App {
    /// State talking to `real`, before anything was received.
    pub(crate) fn new(real: Arc<dyn AgentClient>, lang: Lang) -> Self {
        Self {
            real,
            fake: FakeAgent::new(),
            using_fake: false,
            mode: Mode::Normal,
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

    /// iced boot function with the transport for the current platform and mode.
    pub(crate) fn boot(demo: bool) -> (Self, Task<Message>) {
        let client: Arc<dyn AgentClient> = if cfg!(windows) && demo {
            // Preview the desktop app without starting a Windows service.
            FakeAgent::new()
        } else {
            Arc::new(SocketClient::from_env(demo))
        };
        let mut app = Self::new(client, Lang::detect());
        if demo {
            app.mode = Mode::Demo;
        }
        let status = app.refresh();
        #[cfg(feature = "tray")]
        let status = if demo {
            status
        } else {
            Task::batch([status, Task::done(Message::TrayInit)])
        };
        (app, status)
    }

    /// Whether the in-memory fake is answering instead of the service.
    #[cfg(test)]
    pub(crate) fn using_fake(&self) -> bool {
        self.using_fake
    }

    pub(crate) fn strings(&self) -> &'static Strings {
        self.lang.strings()
    }

    fn client(&self) -> Arc<dyn AgentClient> {
        if self.using_fake {
            Arc::clone(&self.fake) as Arc<dyn AgentClient>
        } else {
            Arc::clone(&self.real)
        }
    }

    fn call(&self, call: Call, request: Request) -> Task<Message> {
        Task::perform(self.client().call(request), move |result| {
            Message::Replied(call, result)
        })
    }

    /// Requests that keep the current screen up to date.
    fn refresh(&self) -> Task<Message> {
        let mut tasks = vec![self.call(Call::Status, Request::Status)];
        match self.screen {
            Screen::Notices => tasks.push(self.call(Call::Notices, Request::ListNotices)),
            // The status tab lists today's uses too.
            Screen::Status | Screen::Usage => tasks.push(self.call(Call::Usage, Request::MyUsage)),
            Screen::Login | Screen::Picker => {}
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
        if self.is_demo() && message.is_login_action() {
            return Task::none();
        }
        match message {
            Message::Navigate(screen) => {
                self.screen = screen;
                self.refresh()
            }
            Message::Tick => {
                let resume = self.resume_if_due(Instant::now());
                let refresh = Task::batch([self.refresh(), resume]);
                if self.using_fake {
                    let probe = Task::perform(self.real.call(Request::Status), Message::Probed);
                    Task::batch([refresh, probe])
                } else {
                    refresh
                }
            }
            Message::Probed(Ok(Response::Status(status))) => {
                self.using_fake = false;
                self.connection = Connection::Connected;
                self.apply_status(status)
            }
            Message::Probed(_) => Task::none(),
            Message::Replied(call, result) => self.on_reply(call, result),
            Message::StartLogin => {
                self.login = Login::Starting;
                self.call(Call::StartLogin, Request::StartLogin)
            }
            Message::OpenBrowser => self.open_browser(),
            Message::CopyCode => self.copy_code(),
            Message::Countdown => Task::none(),
            Message::ToggleRemember(on) => {
                self.remember = on
                    && self
                        .pick
                        .as_ref()
                        .is_some_and(|pick| pick.program.publisher.is_some());
                Task::none()
            }
            Message::BrowserOpened(true) => Task::none(),
            Message::BrowserOpened(false) => {
                self.error = Some(self.strings().browser_failed.to_owned());
                Task::none()
            }
            Message::SelectCertificate(id) => {
                if self
                    .pick
                    .as_ref()
                    .is_some_and(|pick| pick.candidates.iter().any(|c| c.id == id))
                {
                    self.selected = Some(id);
                }
                Task::none()
            }
            Message::ConfirmPick => self.confirm_pick(),
            Message::DeclinePick => match &self.pick {
                Some(pick) => self.answer_pick(pick.id, None),
                None => Task::none(),
            },
            Message::TogglePause => match &self.status {
                Some(status) => {
                    let paused = !status.paused;
                    self.pause_until = paused.then(|| Instant::now() + PAUSE_FOR);
                    self.call(Call::SetPaused, Request::SetPaused { paused })
                }
                None => Task::none(),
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
            Err(ClientError::Unreachable) if self.is_demo() => {
                self.connection = Connection::ServiceNotRunning;
                self.status = None;
                self.usage = None;
                self.notices.clear();
                self.pause_until = None;
                self.remembered = None;
                self.clear_pick();
                Task::none()
            }
            Err(ClientError::Unreachable) => {
                if self.using_fake {
                    Task::none()
                } else {
                    self.using_fake = true;
                    self.connection = Connection::ServiceNotRunning;
                    self.refresh()
                }
            }
            Err(ClientError::Protocol(message)) => {
                self.error = Some(message);
                Task::none()
            }
            Ok(response) => {
                if !self.using_fake {
                    self.connection = Connection::Connected;
                }
                self.apply_response(call, response)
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

    fn open_browser(&mut self) -> Task<Message> {
        let Login::Waiting(info) = &self.login else {
            return Task::none();
        };
        if !browser::is_safe_url(&info.verification_uri) {
            self.error = Some(self.strings().invalid_url.to_owned());
            return Task::none();
        }
        let url = info.verification_uri.clone();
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
                self.login = Login::Waiting(info);
                Task::none()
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
            // The app does not ask to open the portal yet.
            (_, Response::Ack | Response::PortalOpened(_)) => Task::none(),
            (call, Response::Error(error)) => {
                if call == Call::StartLogin {
                    self.login = Login::Idle;
                    self.login_deadline = None;
                }
                if call == Call::Pick {
                    // The choice expired or was answered elsewhere.
                    self.clear_pick();
                }
                self.error = Some(error.message);
                Task::none()
            }
        }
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

    /// Window title.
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

    /// Timers, window close requests and tray polling.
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
        Subscription::batch(subscriptions)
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
        CertificateKind, CertificateSummary, ErrorCode, ErrorInfo, NoticeLevel, PickRequestId,
        ProgramInfo, UserInfo,
    };

    /// A "real" service that is never reached in these tests: update is
    /// tested by feeding it replies directly.
    struct Unreachable;

    impl AgentClient for Unreachable {
        fn call(&self, _request: Request) -> CallFuture {
            Box::pin(async { Err(ClientError::Unreachable) })
        }
    }

    fn app() -> App {
        App::new(Arc::new(Unreachable), Lang::PtBr)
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
        assert!(!app.using_fake());
    }

    #[test]
    fn unreachable_service_switches_to_fake_and_shows_not_running() {
        let mut app = app();
        let _ = app.update(Message::Replied(
            Call::Status,
            Err(ClientError::Unreachable),
        ));
        assert_eq!(app.connection, Connection::ServiceNotRunning);
        assert!(app.using_fake());
        // Replies from the fake keep the "not running" banner.
        let _ = app.update(reply(
            Call::Status,
            Response::Status(status(false, None, None)),
        ));
        assert_eq!(app.connection, Connection::ServiceNotRunning);
        assert!(app.status.is_some());
    }

    #[test]
    fn demo_requires_its_service_and_recovers_when_it_replies() {
        let mut app = app();
        app.mode = Mode::Demo;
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
        assert!(!app.using_fake());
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
        let (mut app, _) = App::boot(true);
        assert!(app.is_demo());
        assert!(!app.using_fake());

        let reply = app.client().call(Request::Status).await.unwrap();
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
        let mut app = app();
        app.mode = Mode::Demo;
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
        ] {
            assert_eq!(app.update(message).units(), 0);
        }
        assert_eq!(app.login, Login::Idle);
        assert_eq!(app.screen, Screen::Status);
        assert!(!app.code_copied);
    }

    #[test]
    fn successful_probe_switches_back_to_the_real_service() {
        let mut app = app();
        let _ = app.update(Message::Replied(
            Call::Status,
            Err(ClientError::Unreachable),
        ));
        let _ = app.update(Message::Probed(Err(ClientError::Unreachable)));
        assert!(app.using_fake());
        let _ = app.update(Message::Probed(Ok(Response::Status(status(
            false, None, None,
        )))));
        assert!(!app.using_fake());
        assert_eq!(app.connection, Connection::Connected);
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
        assert_eq!(app.error.as_deref(), Some("idp down"));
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
        let mut app = app();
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
        let mut app = app();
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
        let mut app = app();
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
}
