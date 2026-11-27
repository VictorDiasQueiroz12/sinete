//! The iced application: state, messages, update and view.
//!
//! All decisions live in [`App::update`], which is a plain function over
//! [`App`] and [`Message`] and is unit-tested without opening a window.
//! Side effects (calls to the service, opening the browser, window
//! commands) are returned as [`Task`]s.

use std::sync::Arc;
use std::time::Duration;

use iced::widget::{button, column, container, row, rule, scrollable, text};
use iced::{Element, Length, Subscription, Task, Theme, window};
use sinete_agent::ipc::protocol::{
    AccessPath, CertificateId, CertificateKind, CertificateSummary, DeviceFlowInfo, Notice,
    NoticeLevel, PickCertificateResponse, PickRequest, Request, Response, StatusInfo, UsageReport,
};

use crate::browser;
use crate::client::{AgentClient, ClientError, FakeAgent, SocketClient};
use crate::strings::{Lang, Strings, fill};

/// How often the app asks the service for its status.
const STATUS_INTERVAL: Duration = Duration::from_secs(3);
/// How often the tray menu is checked for clicks.
#[cfg(feature = "tray")]
const TRAY_POLL_INTERVAL: Duration = Duration::from_millis(250);

/// The screens of the main window.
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
    /// The service is unreachable; the in-memory fake is in use.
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
    /// The browser opener finished; `true` on success.
    BrowserOpened(bool),
    /// The user highlighted a certificate in the picker.
    SelectCertificate(CertificateId),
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

/// Application state.
pub(crate) struct App {
    real: Arc<dyn AgentClient>,
    fake: Arc<FakeAgent>,
    using_fake: bool,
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
            #[cfg(feature = "tray")]
            tray: None,
        }
    }

    /// iced boot function: real socket client, language from the locale.
    pub(crate) fn boot() -> (Self, Task<Message>) {
        let app = Self::new(Arc::new(SocketClient::from_env()), Lang::detect());
        let status = app.call(Call::Status, Request::Status);
        #[cfg(feature = "tray")]
        let status = Task::batch([status, Task::done(Message::TrayInit)]);
        (app, status)
    }

    /// Whether the in-memory fake is answering instead of the service.
    #[cfg(test)]
    pub(crate) fn using_fake(&self) -> bool {
        self.using_fake
    }

    fn strings(&self) -> &'static Strings {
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
            Screen::Usage => tasks.push(self.call(Call::Usage, Request::MyUsage)),
            Screen::Status | Screen::Login | Screen::Picker => {}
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
        match message {
            Message::Navigate(screen) => {
                self.screen = screen;
                self.refresh()
            }
            Message::Tick => {
                let refresh = self.refresh();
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
            Message::ConfirmPick => match (&self.pick, &self.selected) {
                (Some(pick), Some(selected)) => self.answer_pick(pick.id, Some(selected.clone())),
                _ => Task::none(),
            },
            Message::DeclinePick => match &self.pick {
                Some(pick) => self.answer_pick(pick.id, None),
                None => Task::none(),
            },
            Message::TogglePause => match &self.status {
                Some(status) => self.call(
                    Call::SetPaused,
                    Request::SetPaused {
                        paused: !status.paused,
                    },
                ),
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
            (_, Response::LoginStarted(info)) => {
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
            (_, Response::Ack) => Task::none(),
            (call, Response::Error(error)) => {
                if call == Call::StartLogin {
                    self.login = Login::Idle;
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
        if self.screen == Screen::Picker {
            self.screen = Screen::Status;
        }
    }

    fn apply_status(&mut self, status: StatusInfo) -> Task<Message> {
        if status.user.is_some() && matches!(self.login, Login::Waiting(_) | Login::Starting) {
            self.login = Login::Idle;
            if self.screen == Screen::Login {
                self.screen = Screen::Status;
            }
        }
        let mut task = Task::none();
        match &status.pending_pick {
            Some(pick) if self.pick.as_ref().map(|p| p.id) != Some(pick.id) => {
                self.pick = Some(pick.clone());
                self.selected = None;
                self.screen = Screen::Picker;
                task = self.update(Message::ShowWindow);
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

    /// Window title.
    pub(crate) fn title(&self) -> String {
        self.strings().app_title.to_owned()
    }

    /// `None` lets iced follow the system light/dark preference.
    #[allow(clippy::unused_self)]
    pub(crate) fn theme(&self) -> Option<Theme> {
        None
    }

    /// Timers, window close requests and tray polling.
    #[cfg_attr(not(feature = "tray"), allow(clippy::unused_self, unused_mut))]
    pub(crate) fn subscription(&self) -> Subscription<Message> {
        let mut subscriptions = vec![
            iced::time::every(STATUS_INTERVAL).map(|_| Message::Tick),
            window::close_requests().map(Message::WindowCloseRequested),
        ];
        #[cfg(feature = "tray")]
        if self.tray.is_some() {
            subscriptions.push(iced::time::every(TRAY_POLL_INTERVAL).map(|_| Message::TrayPoll));
        }
        Subscription::batch(subscriptions)
    }

    /// Renders the window.
    pub(crate) fn view(&self) -> Element<'_, Message> {
        let s = self.strings();
        let content = match self.screen {
            Screen::Status => self.view_status(s),
            Screen::Login => self.view_login(s),
            Screen::Picker => self.view_picker(s),
            Screen::Notices => self.view_notices(s),
            Screen::Usage => self.view_usage(s),
        };

        let mut main = column![].spacing(12);
        if let Some(banner) = self.view_connection(s) {
            main = main.push(banner);
        }
        if let Some(error) = &self.error {
            main = main.push(
                container(
                    row![
                        text(format!("{}: {error}", s.error)).width(Length::Fill),
                        button(text(s.dismiss))
                            .style(button::text)
                            .on_press(Message::DismissError),
                    ]
                    .spacing(8),
                )
                .padding(10)
                .width(Length::Fill)
                .style(container::danger),
            );
        }
        main = main.push(scrollable(content).height(Length::Fill));

        row![
            self.view_nav(s),
            rule::vertical(1),
            container(main).padding(16).width(Length::Fill)
        ]
        .height(Length::Fill)
        .into()
    }

    fn view_nav(&self, s: &'static Strings) -> Element<'_, Message> {
        let picker_label = if self.pick.is_some() {
            format!("{} (1)", s.nav_picker)
        } else {
            s.nav_picker.to_owned()
        };
        let entries = [
            (Screen::Status, s.nav_status.to_owned()),
            (Screen::Login, s.nav_login.to_owned()),
            (Screen::Picker, picker_label),
            (Screen::Notices, s.nav_notices.to_owned()),
            (Screen::Usage, s.nav_usage.to_owned()),
        ];
        let mut nav = column![text(s.app_title).size(22)]
            .spacing(6)
            .padding(12)
            .width(200);
        for (screen, label) in entries {
            let style = if self.screen == screen {
                button::primary
            } else {
                button::text
            };
            nav = nav.push(
                button(text(label))
                    .width(Length::Fill)
                    .style(style)
                    .on_press(Message::Navigate(screen)),
            );
        }
        nav.into()
    }

    fn view_connection(&self, s: &'static Strings) -> Option<Element<'_, Message>> {
        match self.connection {
            Connection::Connected => None,
            Connection::Connecting => Some(text(s.connecting).into()),
            Connection::ServiceNotRunning => Some(
                container(
                    column![
                        text(s.service_not_running).size(18),
                        text(s.service_not_running_hint)
                    ]
                    .spacing(4),
                )
                .padding(10)
                .width(Length::Fill)
                .style(container::warning)
                .into(),
            ),
        }
    }

    fn view_status(&self, s: &'static Strings) -> Element<'_, Message> {
        let mut content = column![text(s.status_title).size(24)].spacing(10);
        if let Some(status) = &self.status {
            let user = status.user.as_ref().map_or_else(
                || s.not_logged_in.to_owned(),
                |u| format!("{} <{}> · {}", u.display_name, u.email, u.organization),
            );
            content = content
                .push(field(s.agent_version, status.agent_version.clone()))
                .push(field(s.user, user))
                .push(field(
                    s.device,
                    if status.device_attested {
                        s.device_attested
                    } else {
                        s.device_not_attested
                    },
                ))
                .push(field(
                    s.server,
                    if status.edge_connected {
                        s.edge_connected
                    } else {
                        s.edge_disconnected
                    },
                ))
                .push(field(
                    s.state,
                    if status.paused { s.paused } else { s.active },
                ))
                .push(
                    button(text(if status.paused { s.resume } else { s.pause }))
                        .style(button::secondary)
                        .on_press(Message::TogglePause),
                );
        }
        let mut languages = row![text(s.language)].spacing(8);
        for lang in Lang::ALL {
            let style = if self.lang == lang {
                button::primary
            } else {
                button::secondary
            };
            languages = languages.push(
                button(text(lang.native_name()))
                    .style(style)
                    .on_press(Message::SetLanguage(lang)),
            );
        }
        content.push(rule::horizontal(1)).push(languages).into()
    }

    fn view_login(&self, s: &'static Strings) -> Element<'_, Message> {
        let mut content = column![text(s.login_title).size(24)].spacing(12);
        if let Some(user) = self.status.as_ref().and_then(|st| st.user.as_ref()) {
            return content
                .push(text(fill(s.logged_in_as, "name", &user.display_name)))
                .into();
        }
        content = content.push(text(s.login_intro));
        content = match &self.login {
            Login::Idle => content.push(
                button(text(s.login_start))
                    .style(button::primary)
                    .on_press(Message::StartLogin),
            ),
            Login::Starting => content.push(text(s.login_starting)),
            Login::Waiting(info) => content
                .push(text(s.login_code))
                .push(
                    container(text(info.user_code.clone()).size(36))
                        .padding(12)
                        .style(container::bordered_box),
                )
                .push(text(fill(s.login_go_to, "uri", &info.verification_uri)))
                .push(text(fill(
                    s.login_expires,
                    "minutes",
                    &info.expires_in_secs.div_ceil(60).to_string(),
                )))
                .push(
                    button(text(s.login_open_browser))
                        .style(button::primary)
                        .on_press(Message::OpenBrowser),
                ),
        };
        content.into()
    }

    fn view_picker(&self, s: &'static Strings) -> Element<'_, Message> {
        let content = column![text(s.picker_title).size(24)].spacing(12);
        let Some(pick) = &self.pick else {
            return content.push(text(s.picker_none)).into();
        };
        let publisher: Element<'_, Message> = match &pick.program.publisher {
            Some(publisher) => text(format!("{}: {publisher}", s.picker_publisher)).into(),
            None => text(s.picker_unsigned).style(text::danger).into(),
        };
        let mut list = column![].spacing(8);
        for candidate in &pick.candidates {
            list = list.push(self.view_candidate(s, candidate));
        }
        content
            .push(text(fill(s.picker_intro, "program", &pick.program.name)))
            .push(publisher)
            .push(text(pick.program.path.clone()).size(12))
            .push(list)
            .push(
                row![
                    button(text(s.picker_confirm))
                        .style(button::success)
                        .on_press_maybe(self.selected.is_some().then_some(Message::ConfirmPick)),
                    button(text(s.picker_cancel))
                        .style(button::danger)
                        .on_press(Message::DeclinePick),
                ]
                .spacing(8),
            )
            .into()
    }

    fn view_candidate(
        &self,
        s: &'static Strings,
        candidate: &CertificateSummary,
    ) -> Element<'_, Message> {
        let kind = match candidate.kind {
            CertificateKind::ECnpj => s.kind_ecnpj,
            CertificateKind::ECpf => s.kind_ecpf,
            CertificateKind::Other => s.kind_other,
        };
        let style = if self.selected.as_ref() == Some(&candidate.id) {
            button::primary
        } else {
            button::secondary
        };
        button(
            column![
                text(candidate.holder.clone()).size(16),
                text(format!(
                    "{kind} · {}: {}",
                    s.picker_document, candidate.document
                )),
                text(format!("{}: {}", s.picker_expires, candidate.not_after)).size(12),
            ]
            .spacing(2),
        )
        .width(Length::Fill)
        .padding(10)
        .style(style)
        .on_press(Message::SelectCertificate(candidate.id.clone()))
        .into()
    }

    fn view_notices(&self, s: &'static Strings) -> Element<'_, Message> {
        let mut content = column![text(s.notices_title).size(24)].spacing(10);
        if self.notices.is_empty() {
            return content.push(text(s.notices_empty)).into();
        }
        for notice in &self.notices {
            let (level, style): (&str, fn(&Theme) -> container::Style) = match notice.level {
                NoticeLevel::Info => (s.level_info, container::bordered_box),
                NoticeLevel::Warning => (s.level_warning, container::warning),
                NoticeLevel::Critical => (s.level_critical, container::danger),
            };
            content = content.push(
                container(
                    column![
                        text(format!("{level} · {}", notice.title)).size(16),
                        text(notice.body.clone()),
                        text(notice.published_at.clone()).size(12),
                    ]
                    .spacing(4),
                )
                .padding(10)
                .width(Length::Fill)
                .style(style),
            );
        }
        content.into()
    }

    fn view_usage(&self, s: &'static Strings) -> Element<'_, Message> {
        let mut content = column![text(s.usage_title).size(24)].spacing(10);
        let Some(report) = &self.usage else {
            return content.into();
        };
        content = content.push(text(fill(
            s.usage_period,
            "days",
            &report.period_days.to_string(),
        )));
        if report.entries.is_empty() {
            return content.push(text(s.usage_empty)).into();
        }
        for entry in &report.entries {
            let path = match entry.path {
                AccessPath::Proxy => s.usage_proxy,
                AccessPath::Token => s.usage_token,
            };
            content = content.push(
                container(
                    column![
                        text(entry.certificate_holder.clone()).size(16),
                        text(format!("{path}: {}", entry.target)),
                        text(format!(
                            "{} · {}: {}",
                            fill(s.usage_count, "count", &entry.count.to_string()),
                            s.usage_last,
                            entry.last_used_at
                        ))
                        .size(12),
                    ]
                    .spacing(2),
                )
                .padding(10)
                .width(Length::Fill)
                .style(container::bordered_box),
            );
        }
        content.into()
    }
}

fn field<'a>(label: &'static str, value: impl text::IntoFragment<'a>) -> Element<'a, Message> {
    row![text(label).width(160), text(value)].spacing(8).into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client::CallFuture;
    use sinete_agent::ipc::protocol::{ErrorCode, ErrorInfo, PickRequestId, ProgramInfo, UserInfo};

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
    fn theme_follows_the_system() {
        assert!(app().theme().is_none());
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
}
