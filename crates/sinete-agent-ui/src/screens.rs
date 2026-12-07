//! The views: home (Status / Meu uso / Avisos tabs), Entrar and Escolher
//! certificado, following `docs/design/screens/Agente*.html`.
//!
//! The live mode reuses the home header and the login screen, and shows one
//! status page instead of the tabs: the setup error, the pairing prompt, or
//! the paired session. The live
//! agent has no usage, notices or pause, so those tabs and the footer are
//! not shown.
//!
//! Views only read [`App`]; every decision is in [`App::update`].

use std::time::{Instant, SystemTime};

use iced::widget::{
    Column, button, checkbox, column, container, radio, row, rule, scrollable, space, text,
    text_input, tooltip,
};
use iced::{Alignment, Color, Element, Font, Length, Padding};
use sinete_agent::ipc::protocol::{
    AccessPath, CertificateKind, CertificateSummary, ConfirmRequest, NativeState, NoticeLevel,
    PickRequest, UsageEntry, UserInfo,
};

use crate::app::{App, Connection, Login, Message, Screen};
use crate::clock;
use crate::fonts::{BOLD, MONO, REGULAR, SEMIBOLD};
use crate::mark::{self, Glyph, Surface};
use crate::strings::{self, Lang, Strings};
use crate::theme;

type El<'a> = Element<'a, Message>;

/// Window size the screens are designed for.
pub(crate) const WINDOW: (f32, f32) = (420.0, 700.0);

fn pad(top: f32, right: f32, bottom: f32, left: f32) -> Padding {
    Padding {
        top,
        right,
        bottom,
        left,
    }
}

fn label<'a>(content: impl text::IntoFragment<'a>, size: f32, font: Font, color: Color) -> El<'a> {
    text(content).size(size).font(font).color(color).into()
}

/// A button label centred in a full-width button.
fn button_label<'a>(content: impl text::IntoFragment<'a>, size: f32) -> El<'a> {
    container(text(content).size(size).font(SEMIBOLD))
        .center_x(Length::Fill)
        .into()
}

/// How a line of the released page is coloured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tone {
    /// Working.
    Ok,
    /// Waiting for the person or an administrator.
    Warn,
    /// Not working.
    Bad,
    /// Nothing to act on.
    Quiet,
}

impl Tone {
    fn color(self) -> Color {
        match self {
            Tone::Ok => theme::OK.0,
            Tone::Warn => theme::WARNING.0,
            Tone::Bad => theme::BLOCKED.0,
            Tone::Quiet => theme::MUTED,
        }
    }
}

/// One certificate of the released page: its name, its expiry and where it
/// stands. Never a holder, a document number or anything secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CertificateLine {
    /// The name the administrator gave it.
    pub(crate) label: String,
    /// "válido até 31/12/2026".
    pub(crate) expires: String,
    /// Installed, installing or waiting for the person.
    pub(crate) status: Option<(String, Tone)>,
}

/// Everything the released page says, before it is drawn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Released {
    /// The Sinete's address.
    pub(crate) address: String,
    /// The organization's name, when the agent has it.
    pub(crate) organization: Option<String>,
    /// "Conectado como ...", when the agent has the name.
    pub(crate) person: Option<String>,
    /// This computer's state, as text and colour.
    pub(crate) computer: (&'static str, Tone),
    /// What the person can do about the state, if anything.
    pub(crate) hint: Option<&'static str>,
    /// Whether the certificate list (or its empty line) is shown.
    pub(crate) lists_certificates: bool,
    /// The certificates, by name.
    pub(crate) certificates: Vec<CertificateLine>,
    /// "Nenhum certificado está disponível para você."
    pub(crate) empty: Option<&'static str>,
    /// "Sessão · expira em ...".
    pub(crate) session: String,
}

impl Released {
    /// Every text of the page, for tests and for the secret check.
    #[cfg(test)]
    pub(crate) fn texts(&self) -> Vec<String> {
        let mut texts = vec![self.address.clone(), self.computer.0.to_owned()];
        texts.extend(self.organization.clone());
        texts.extend(self.person.clone());
        texts.extend(self.hint.map(str::to_owned));
        texts.extend(self.empty.map(str::to_owned));
        for line in &self.certificates {
            texts.push(line.label.clone());
            texts.push(line.expires.clone());
            texts.extend(line.status.as_ref().map(|(text, _)| text.clone()));
        }
        texts.push(self.session.clone());
        texts
    }
}

/// A line of a card: a quiet name on the left, its value on the right.
fn detail_row<'a>(name: &'static str, value: El<'a>) -> El<'a> {
    row![
        label(name, 13.0, REGULAR, theme::MUTED),
        space::horizontal(),
        value
    ]
    .spacing(12)
    .align_y(Alignment::Center)
    .into()
}

/// A white card around `content`.
fn card(content: Column<'_, Message>) -> El<'_> {
    container(content)
        .padding(16)
        .width(Length::Fill)
        .style(theme::card)
        .into()
}

/// Initials for the avatar: first letters of the first and last names.
pub(crate) fn initials(name: &str) -> String {
    let mut words = name.split_whitespace();
    let first = words.next().and_then(|w| w.chars().next());
    let last = words.next_back().and_then(|w| w.chars().next());
    first
        .into_iter()
        .chain(last)
        .flat_map(char::to_uppercase)
        .collect()
}

/// What the "Hoje" card lists: today's uses, or the latest ones when there
/// are none today. Each line is `(time label, entry)`, newest first.
pub(crate) fn activity(
    lang: Lang,
    entries: &[UsageEntry],
    now: SystemTime,
) -> (bool, Vec<(String, &UsageEntry)>) {
    let mut stamped: Vec<_> = entries
        .iter()
        .filter_map(|e| clock::parse(&e.last_used_at).map(|s| (s, e)))
        .collect();
    stamped.sort_by(|a, b| b.1.last_used_at.cmp(&a.1.last_used_at));
    let today: Vec<_> = stamped
        .iter()
        .filter(|(stamp, _)| clock::is_today(stamp, now))
        .map(|(stamp, e)| (stamp.time.clone(), *e))
        .collect();
    if today.is_empty() {
        let recent = stamped
            .iter()
            .take(3)
            .map(|(stamp, e)| (clock::day_month(lang, stamp), *e))
            .collect();
        (false, recent)
    } else {
        (true, today)
    }
}

impl App {
    /// Renders the window.
    pub(crate) fn view(&self) -> El<'_> {
        let s = self.strings();
        let content = match self.screen {
            _ if !self.confirms.is_empty() => self.view_confirm(s),
            Screen::Login => self.view_login(s),
            Screen::Picker => self.view_picker(s),
            Screen::Status | Screen::Usage | Screen::Notices => self.view_home(s),
        };
        let content: El<'_> = if self.is_demo() {
            let banner = container(
                column![
                    label(s.demo_title, 13.0, SEMIBOLD, theme::WARNING.0),
                    label(s.demo_hint, 12.0, REGULAR, theme::WARNING.0),
                ]
                .spacing(2),
            )
            .padding([10, 16])
            .width(Length::Fill)
            .style(theme::banner(theme::WARNING));
            column![banner, content].height(Length::Fill).into()
        } else {
            content
        };
        container(content)
            .width(Length::Fill)
            .height(Length::Fill)
            .style(if self.screen == Screen::Login {
                theme::ink
            } else {
                theme::page
            })
            .into()
    }

    /// Service and error banners, shown above the content of any screen.
    fn view_banners(&self, s: &'static Strings) -> Option<El<'_>> {
        let mut banners = column![].spacing(8);
        let mut any = false;
        if self.is_demo() && self.connection == Connection::ServiceNotRunning {
            any = true;
            let (title, hint) = (s.demo_service_stopped, s.demo_service_stopped_hint);
            banners = banners.push(
                container(
                    column![
                        label(title, 13.0, SEMIBOLD, theme::WARNING.0),
                        label(hint, 12.0, REGULAR, theme::WARNING.0),
                    ]
                    .spacing(2),
                )
                .padding([10, 12])
                .width(Length::Fill)
                .style(theme::banner(theme::WARNING)),
            );
        }
        if let Some(error) = &self.error {
            any = true;
            banners = banners.push(
                container(
                    row![
                        text(format!("{}: {error}", s.error))
                            .size(13)
                            .color(theme::BLOCKED.0)
                            .width(Length::Fill),
                        button(text(s.dismiss).size(13).font(SEMIBOLD))
                            .padding(0)
                            .style(theme::link)
                            .on_press(Message::DismissError),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center),
                )
                .padding([10, 12])
                .width(Length::Fill)
                .style(theme::banner(theme::BLOCKED)),
            );
        }
        any.then(|| banners.into())
    }

    // ----- home -----------------------------------------------------------

    fn view_home(&self, s: &'static Strings) -> El<'_> {
        let body = if self.is_live() {
            self.view_live(s)
        } else {
            match self.screen {
                Screen::Usage => self.view_usage(s),
                Screen::Notices => self.view_notices(s),
                _ => self.view_status(s),
            }
        };
        let mut main = column![].spacing(12).padding(16);
        if let Some(banners) = self.view_banners(s) {
            main = main.push(banners);
        }
        main = main.push(body);
        let mut page = column![self.view_header(s)];
        if !self.is_live() {
            page = page.push(container(self.view_tabs(s)).padding(pad(16.0, 16.0, 0.0, 16.0)));
        }
        page = page.push(scrollable(main).height(Length::Fill).style(theme::scroll));
        if !self.is_live() {
            page = page.push(self.view_footer(s));
        }
        page.into()
    }

    fn pill(&self, s: &'static Strings) -> (&'static str, theme::DarkPill) {
        if self.is_live() {
            return match (&self.setup, &self.session) {
                (Some(error), _) if error.asks_address() => {
                    (s.pill_unpaired, theme::PILL_WARN_ON_INK)
                }
                (Some(_), _) => (s.pill_setup, theme::PILL_BAD_ON_INK),
                (None, None) => (s.pill_unpaired, theme::PILL_WARN_ON_INK),
                (None, Some(_)) => (s.pill_paired, theme::PILL_OK_ON_INK),
            };
        }
        match (self.connection, &self.status) {
            (Connection::ServiceNotRunning, _) => (s.pill_no_service, theme::PILL_BAD_ON_INK),
            (Connection::Connecting, _) | (_, None) => (s.pill_connecting, theme::PILL_WARN_ON_INK),
            (Connection::Connected, Some(st)) if st.paused => {
                (s.pill_paused, theme::PILL_WARN_ON_INK)
            }
            (Connection::Connected, Some(st)) if !st.edge_connected => {
                (s.pill_offline, theme::PILL_BAD_ON_INK)
            }
            (Connection::Connected, Some(_)) => (s.pill_connected, theme::PILL_OK_ON_INK),
        }
    }

    fn view_header(&self, s: &'static Strings) -> El<'_> {
        let (pill_text, colors) = self.pill(s);
        let pill = container(
            row![
                container(space())
                    .width(7)
                    .height(7)
                    .style(theme::dot(colors.2)),
                label(pill_text, 12.0, SEMIBOLD, colors.0),
            ]
            .spacing(6)
            .align_y(Alignment::Center),
        )
        .padding([5, 10])
        .style(theme::pill_on_ink(colors));
        let top = row![
            mark::mark(22.0, Surface::Dark),
            label("sinete", 16.0, BOLD, Color::WHITE),
            space::horizontal(),
            pill,
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let user = self.status.as_ref().and_then(|st| st.user.as_ref());
        let who: El<'_> = match user {
            Some(UserInfo {
                display_name,
                email,
                organization,
            }) => row![
                container(label(initials(display_name), 16.0, BOLD, theme::LINK))
                    .center(48)
                    .style(theme::avatar),
                column![
                    label(display_name.as_str(), 17.0, BOLD, Color::WHITE),
                    label(
                        format!("{organization} · {email}"),
                        13.0,
                        REGULAR,
                        theme::ON_INK_MUTED
                    ),
                ]
                .spacing(3),
            ]
            .spacing(14)
            .align_y(Alignment::Center)
            .into(),
            None if self.is_demo() => space().into(),
            None => {
                let (title, detail) = self.live_identity();
                column![
                    label(title, 17.0, BOLD, Color::WHITE),
                    label(detail, 13.0, REGULAR, theme::ON_INK_MUTED),
                ]
                .spacing(3)
                .into()
            }
        };
        container(column![top, who].spacing(18))
            .padding(pad(20.0, 20.0, 22.0, 20.0))
            .width(Length::Fill)
            .style(theme::ink)
            .into()
    }

    fn view_tabs(&self, s: &'static Strings) -> El<'_> {
        let tab = |screen: Screen, name: &'static str| {
            let selected = self.screen == screen;
            button(
                container(
                    text(name)
                        .size(13)
                        .font(if selected { SEMIBOLD } else { REGULAR }),
                )
                .center_x(Length::Fill),
            )
            .width(Length::Fill)
            .height(40)
            .padding([11, 8])
            .style(theme::tab(selected))
            .on_press(Message::Navigate(screen))
        };
        container(
            row![
                tab(Screen::Status, s.tab_status),
                tab(Screen::Usage, s.tab_usage),
                tab(Screen::Notices, s.tab_notices),
            ]
            .spacing(4),
        )
        .padding(6)
        .width(Length::Fill)
        .style(theme::tab_track)
        .into()
    }

    /// The demonstration's status tab.
    fn view_status(&self, s: &'static Strings) -> El<'_> {
        let mut content = column![].spacing(12);
        let Some(status) = &self.status else {
            if self.connection == Connection::ServiceNotRunning {
                return self.view_settings(s);
            }
            return content
                .push(label(s.connecting, 13.0, REGULAR, theme::MUTED))
                .into();
        };

        let running = |ok: bool| {
            if status.paused {
                (s.paused, theme::WARNING.0)
            } else if ok {
                (s.active, theme::OK.0)
            } else {
                (s.edge_disconnected, theme::BLOCKED.0)
            }
        };
        let (device_text, device_value, device_color) = if status.device_attested {
            (s.check_device, s.device_tpm, theme::OK.0)
        } else {
            (s.check_device_missing, "—", theme::BLOCKED.0)
        };
        let (proxy_value, proxy_color) = running(status.edge_connected);
        let (token_value, token_color) = running(status.edge_connected);
        let check_row = |glyph: Glyph, color: Color, name: &'static str, value: &'static str| {
            row![
                mark::icon(glyph, 18.0, color),
                text(name).size(13).width(Length::Fill),
                label(value, 13.0, REGULAR, theme::MUTED),
            ]
            .spacing(12)
            .align_y(Alignment::Center)
        };
        content = content.push(
            container(
                column![
                    check_row(Glyph::ShieldCheck, device_color, device_text, device_value),
                    rule::horizontal(1).style(theme::separator),
                    check_row(Glyph::Signal, proxy_color, s.check_proxy, proxy_value),
                    rule::horizontal(1).style(theme::separator),
                    check_row(Glyph::Lock, token_color, s.check_token, token_value),
                ]
                .spacing(12),
            )
            .padding(16)
            .width(Length::Fill)
            .style(theme::card),
        );

        content = content.push(self.view_activity(s));
        content.push(self.view_settings(s)).into()
    }

    fn view_activity(&self, s: &'static Strings) -> El<'_> {
        let entries = self
            .usage
            .as_ref()
            .map_or(&[][..], |u| u.entries.as_slice());
        let (today, lines) = activity(self.lang, entries, SystemTime::now());
        let mut card = Column::new().spacing(10).push(label(
            if today || lines.is_empty() {
                s.today
            } else {
                s.recent
            },
            14.0,
            SEMIBOLD,
            theme::INK,
        ));
        if lines.is_empty() {
            card = card.push(label(s.today_empty, 13.0, REGULAR, theme::MUTED));
        }
        for (i, (when, entry)) in lines.into_iter().enumerate() {
            if i > 0 {
                card = card.push(rule::horizontal(1).style(theme::separator));
            }
            card = card.push(
                row![
                    text(when).size(12).font(MONO).color(theme::MUTED).width(44),
                    text(format!("{} · {}", entry.target, entry.certificate_holder))
                        .size(13)
                        .width(Length::Fill),
                    label(format!("{}×", entry.count), 12.0, SEMIBOLD, theme::OK.0),
                ]
                .spacing(12)
                .align_y(Alignment::Center),
            );
        }
        container(card)
            .padding(16)
            .width(Length::Fill)
            .style(theme::card)
            .into()
    }

    /// Language choice and agent version, quietly under the cards.
    fn view_settings(&self, s: &'static Strings) -> El<'_> {
        let mut languages = row![label(s.language, 12.0, REGULAR, theme::MUTED)]
            .spacing(10)
            .align_y(Alignment::Center);
        for lang in Lang::ALL {
            let chosen = self.lang == lang;
            languages = languages.push(
                button(text(lang.native_name()).size(12).font(if chosen {
                    SEMIBOLD
                } else {
                    REGULAR
                }))
                .padding(0)
                .style(if chosen { theme::plain } else { theme::link })
                .on_press_maybe((!chosen).then_some(Message::SetLanguage(lang))),
            );
        }
        let version = self
            .status
            .as_ref()
            .map(|st| format!("{} {}", s.agent_version, st.agent_version))
            .unwrap_or_default();
        row![
            languages,
            space::horizontal(),
            label(version, 12.0, MONO, theme::MUTED)
        ]
        .align_y(Alignment::Center)
        .padding([4, 4])
        .into()
    }

    fn view_footer(&self, s: &'static Strings) -> El<'_> {
        let paused = self.status.as_ref().is_some_and(|st| st.paused);
        let pause_text = if paused {
            match self.pause_until {
                Some(until) => {
                    let minutes = until
                        .saturating_duration_since(Instant::now())
                        .as_secs()
                        .div_ceil(60);
                    format!(
                        "{} · {}",
                        s.resume,
                        strings::fill(s.resume_in, "minutes", &minutes.to_string())
                    )
                }
                None => s.resume.to_owned(),
            }
        } else {
            s.pause_15.to_owned()
        };
        let pause = button(button_label(pause_text, 14.0))
            .width(Length::Fill)
            .padding([12, 12])
            .style(theme::secondary)
            .on_press_maybe(self.status.is_some().then_some(Message::TogglePause));
        // Asking for access needs the console; the agent protocol has no
        // request for it yet.
        let access = tooltip(
            button(button_label(s.request_access, 14.0))
                .width(Length::Fill)
                .padding([12, 12])
                .style(theme::primary),
            container(label(s.request_access_soon, 12.0, REGULAR, Color::WHITE))
                .padding([6, 10])
                .style(theme::ink),
            tooltip::Position::Top,
        );
        column![
            rule::horizontal(1).style(theme::hairline),
            container(row![pause, access].spacing(10))
                .padding(pad(14.0, 16.0, 18.0, 16.0))
                .width(Length::Fill)
                .style(theme::bar),
        ]
        .into()
    }

    fn view_usage(&self, s: &'static Strings) -> El<'_> {
        let Some(report) = &self.usage else {
            return label(s.connecting, 13.0, REGULAR, theme::MUTED);
        };
        let mut content = column![label(
            strings::fill(s.usage_period, "days", &report.period_days.to_string()),
            13.0,
            REGULAR,
            theme::MUTED
        )]
        .spacing(12);
        if report.entries.is_empty() {
            return content
                .push(label(s.usage_empty, 13.0, REGULAR, theme::MUTED))
                .into();
        }
        for entry in &report.entries {
            let path = match entry.path {
                AccessPath::Proxy => s.usage_proxy,
                AccessPath::Token => s.usage_token,
            };
            let last = clock::parse(&entry.last_used_at).map_or_else(
                || entry.last_used_at.clone(),
                |stamp| format!("{} {}", clock::day_month(self.lang, &stamp), stamp.time),
            );
            content = content.push(
                container(
                    column![
                        label(
                            entry.certificate_holder.as_str(),
                            14.0,
                            SEMIBOLD,
                            theme::INK
                        ),
                        row![
                            label(path, 12.0, REGULAR, theme::MUTED),
                            label(entry.target.as_str(), 12.0, MONO, theme::TEXT_SOFT),
                        ]
                        .spacing(6),
                        label(
                            format!(
                                "{} · {} {last}",
                                strings::fill(s.usage_count, "count", &entry.count.to_string()),
                                s.usage_last,
                            ),
                            12.0,
                            REGULAR,
                            theme::MUTED
                        ),
                    ]
                    .spacing(4),
                )
                .padding(14)
                .width(Length::Fill)
                .style(theme::card),
            );
        }
        content.into()
    }

    fn view_notices(&self, s: &'static Strings) -> El<'_> {
        if self.notices.is_empty() {
            return label(s.notices_empty, 13.0, REGULAR, theme::MUTED);
        }
        let mut content = column![].spacing(12);
        for notice in &self.notices {
            let (level, colors) = match notice.level {
                NoticeLevel::Info => (s.level_info, theme::NEUTRAL),
                NoticeLevel::Warning => (s.level_warning, theme::WARNING),
                NoticeLevel::Critical => (s.level_critical, theme::BLOCKED),
            };
            let date = clock::parse(&notice.published_at).map_or_else(
                || notice.published_at.clone(),
                |stamp| clock::day_month(self.lang, &stamp),
            );
            content = content.push(
                container(
                    column![
                        row![
                            container(label(level, 11.0, SEMIBOLD, colors.0))
                                .padding([3, 8])
                                .style(theme::pill(colors)),
                            space::horizontal(),
                            label(date, 12.0, MONO, theme::MUTED),
                        ]
                        .align_y(Alignment::Center),
                        label(notice.title.as_str(), 14.0, SEMIBOLD, theme::INK),
                        label(notice.body.as_str(), 13.0, REGULAR, theme::TEXT_SOFT),
                    ]
                    .spacing(8),
                )
                .padding(14)
                .width(Length::Fill)
                .style(theme::card),
            );
        }
        content.into()
    }

    // ----- live -----------------------------------------------------------

    /// The live mode's status page.
    fn view_live(&self, s: &'static Strings) -> El<'_> {
        let mut content = column![].spacing(12);
        if self.asks_address() {
            content = content.push(self.view_address(s));
        } else if let Some(error) = &self.setup {
            content = content.push(self.view_setup(s, error));
        } else if self.session.is_some() {
            content = content.push(self.view_released(s));
        } else {
            content = content.push(self.view_pair(s));
        }
        content.push(self.view_settings(s)).into()
    }

    /// The released computer's page: the organization, this computer's
    /// state, the certificates by name with their expiry, and "Sair".
    fn view_released(&self, s: &'static Strings) -> El<'_> {
        let page = self.released(Instant::now());
        let mut organization = column![detail_row(
            s.native_address,
            label(page.address.clone(), 13.0, MONO, theme::INK)
        )]
        .spacing(10);
        if let Some(name) = &page.organization {
            organization = organization.push(rule::horizontal(1).style(theme::separator));
            organization = organization.push(detail_row(
                s.native_org,
                label(name.clone(), 13.0, SEMIBOLD, theme::INK),
            ));
        }
        let (state, tone) = page.computer;
        let mut computer = column![
            detail_row(
                s.native_computer,
                label(state, 13.0, SEMIBOLD, tone.color())
            ),
            label(page.session.clone(), 12.0, REGULAR, theme::MUTED),
        ]
        .spacing(8);
        if let Some(hint) = page.hint {
            computer = computer.push(label(hint, 13.0, REGULAR, theme::TEXT_SOFT));
        }
        let mut content = column![card(organization), card(computer)].spacing(12);
        if page.lists_certificates {
            let mut certificates =
                column![label(s.native_certs, 14.0, SEMIBOLD, theme::INK)].spacing(10);
            if let Some(empty) = page.empty {
                certificates = certificates.push(label(empty, 13.0, REGULAR, theme::MUTED));
            }
            for (index, line) in page.certificates.iter().enumerate() {
                if index > 0 {
                    certificates = certificates.push(rule::horizontal(1).style(theme::separator));
                }
                let mut entry = column![
                    label(line.label.clone(), 14.0, SEMIBOLD, theme::INK),
                    label(line.expires.clone(), 12.0, REGULAR, theme::MUTED),
                ]
                .spacing(3);
                if let Some((status, tone)) = &line.status {
                    entry = entry.push(label(status.clone(), 12.0, SEMIBOLD, tone.color()));
                }
                certificates = certificates.push(entry);
            }
            content = content.push(card(certificates));
        }
        let mut leave = row![].spacing(12).align_y(Alignment::Center);
        if let Some(person) = &page.person {
            leave = leave.push(label(person.clone(), 13.0, REGULAR, theme::TEXT_SOFT));
        }
        leave = leave.push(space::horizontal()).push(
            button(button_label(s.native_sign_out, 14.0))
                .padding([10, 24])
                .style(theme::secondary)
                .on_press(Message::SignOut),
        );
        content.push(leave).into()
    }

    /// The first confirmation waiting: a program wants to sign.
    fn view_confirm(&self, s: &'static Strings) -> El<'_> {
        let Some(request) = self.confirms.front() else {
            return space().into();
        };
        let publisher: Option<El<'_>> = request
            .program
            .as_ref()
            .and_then(|program| program.publisher.as_deref())
            .map(|publisher| {
                label(
                    strings::fill(s.picker_signed_by, "publisher", publisher),
                    13.0,
                    REGULAR,
                    theme::OK.0,
                )
            });
        let mut body = column![
            label(s.confirm_eyebrow.to_uppercase(), 11.0, MONO, theme::LINK),
            row![
                container(mark::icon(Glyph::Document, 24.0, theme::INK))
                    .center(48)
                    .style(theme::tile),
                label(self.confirm_question(request), 17.0, BOLD, theme::INK),
            ]
            .spacing(14)
            .align_y(Alignment::Center),
        ]
        .spacing(16);
        if let Some(publisher) = publisher {
            body = body.push(publisher);
        }
        body = body.push(
            container(
                row![
                    mark::icon(Glyph::Lock, 16.0, theme::TEXT_SOFT),
                    label(s.confirm_note, 12.0, REGULAR, theme::TEXT_SOFT),
                ]
                .spacing(10),
            )
            .padding([12, 14])
            .width(Length::Fill)
            .style(theme::card),
        );
        let footer = column![
            rule::horizontal(1).style(theme::hairline),
            container(
                row![
                    button(button_label(s.confirm_deny, 14.0))
                        .width(Length::FillPortion(1))
                        .padding([12, 12])
                        .style(theme::secondary)
                        .on_press(Message::DenyUse),
                    button(button_label(s.confirm_allow, 14.0))
                        .width(Length::FillPortion(2))
                        .padding([12, 12])
                        .style(theme::primary)
                        .on_press(Message::AllowUse),
                ]
                .spacing(10),
            )
            .padding(pad(14.0, 16.0, 18.0, 16.0))
            .width(Length::Fill)
            .style(theme::bar),
        ];
        column![
            scrollable(container(body).padding(pad(28.0, 20.0, 18.0, 20.0)))
                .height(Length::Fill)
                .style(theme::scroll),
            footer,
        ]
        .into()
    }

    /// The question of `request`, in the person's language.
    pub(crate) fn confirm_question(&self, request: &ConfirmRequest) -> String {
        let s = self.strings();
        let program = request
            .program
            .as_ref()
            .map_or(s.confirm_unknown_program, |program| program.name.as_str());
        strings::fill_all(
            s.confirm_question,
            &[
                ("program", program),
                ("certificate", &request.certificate),
                ("minutes", &request.window_secs.div_ceil(60).to_string()),
            ],
        )
    }

    /// What the released page says, from the state the agent reported.
    pub(crate) fn released(&self, now: Instant) -> Released {
        let s = self.strings();
        let user = self.status.as_ref().and_then(|st| st.user.as_ref());
        let (computer, hint, lists_certificates) = match self.native.as_ref().map(|n| n.state) {
            None => ((s.connecting, Tone::Quiet), None, false),
            Some(NativeState::Off) => (
                (s.native_state_off, Tone::Quiet),
                Some(s.native_off_hint),
                false,
            ),
            Some(NativeState::MacOsExtensionDisabled) => (
                (s.native_state_macos_extension_disabled, Tone::Warn),
                Some(s.native_macos_extension_hint),
                false,
            ),
            Some(NativeState::NotReleased) => (
                (s.native_state_waiting, Tone::Warn),
                Some(s.native_waiting_hint),
                false,
            ),
            Some(NativeState::Ready) => ((s.native_state_ready, Tone::Ok), None, true),
            Some(NativeState::ComponentMissing) => (
                (s.native_state_component, Tone::Bad),
                Some(s.native_component_hint),
                false,
            ),
            Some(NativeState::Unreachable) => (
                (s.native_state_unreachable, Tone::Bad),
                Some(s.native_unreachable_hint),
                true,
            ),
        };
        let certificates: Vec<CertificateLine> = self
            .native
            .as_ref()
            .filter(|_| lists_certificates)
            .map_or_else(Vec::new, |native| {
                native
                    .certificates
                    .iter()
                    .map(|certificate| CertificateLine {
                        label: certificate.label.clone(),
                        expires: strings::fill(
                            s.native_cert_expires,
                            "date",
                            &clock::unix_date(self.lang, certificate.not_after_unix),
                        ),
                        status: Some(match (certificate.ready, certificate.installed) {
                            (false, _) => (s.native_cert_confirm.to_owned(), Tone::Warn),
                            (true, true) => (s.native_cert_installed.to_owned(), Tone::Ok),
                            (true, false) => (s.native_cert_installing.to_owned(), Tone::Quiet),
                        }),
                    })
                    .collect()
            });
        Released {
            address: self.address.clone(),
            // What the Sinete said in the native list first; the status
            // knows them only for the demonstration.
            organization: self
                .native
                .as_ref()
                .and_then(|native| native.organization.clone())
                .or_else(|| user.map(|user| user.organization.clone())),
            person: self
                .native
                .as_ref()
                .and_then(|native| native.person.as_deref())
                .or_else(|| user.map(|user| user.display_name.as_str()))
                .map(|name| strings::fill(s.logged_in_as, "name", name)),
            computer,
            hint,
            lists_certificates,
            empty: (lists_certificates && certificates.is_empty()).then_some(s.native_certs_none),
            certificates,
            session: format!(
                "{} · {}",
                s.session_label,
                strings::fill(
                    s.session_expires,
                    "time",
                    &self.session_left(now).unwrap_or_default()
                )
            ),
        }
    }

    /// The first screen: one field for the address of the person's Sinete.
    fn view_address(&self, s: &'static Strings) -> El<'_> {
        let mut card = column![
            label(s.welcome_title, 15.0, SEMIBOLD, theme::INK),
            label(s.welcome_body, 13.0, REGULAR, theme::TEXT_SOFT),
            text_input(s.address_placeholder, &self.address)
                .on_input(Message::AddressChanged)
                .on_submit(Message::SubmitAddress)
                .padding(12)
                .size(15),
        ]
        .spacing(12);
        if let Some(problem) = self.address_problem_text() {
            card = card.push(label(problem, 13.0, REGULAR, theme::BLOCKED.0));
        }
        let again = self.address_problem == Some(crate::setup::AddressProblem::NoNetwork);
        card = card.push(
            button(button_label(
                if again {
                    s.setup_retry
                } else {
                    s.address_continue
                },
                14.0,
            ))
            .width(Length::Fill)
            .padding([12, 16])
            .style(theme::primary)
            .on_press_maybe((!self.address.trim().is_empty()).then_some(Message::SubmitAddress)),
        );
        // Where this computer keeps what it learns about the Sinete.
        if let Some(folder) = self.setup.as_ref().and_then(|error| error.profile()) {
            card = card.push(
                column![
                    label(s.setup_profile_label, 12.0, REGULAR, theme::MUTED),
                    label(crate::setup::display(folder), 12.0, MONO, theme::INK),
                ]
                .spacing(4),
            );
        }
        container(card)
            .padding(16)
            .width(Length::Fill)
            .style(theme::card)
            .into()
    }

    fn view_setup<'a>(
        &'a self,
        s: &'static Strings,
        error: &'a crate::setup::SetupError,
    ) -> El<'a> {
        let (title, detail, file) = self.setup_text(error);
        let color = if error.is_first_run() {
            theme::INK
        } else {
            theme::BLOCKED.0
        };
        let mut card = column![
            label(title, 15.0, SEMIBOLD, color),
            label(detail, 13.0, REGULAR, theme::TEXT_SOFT),
        ]
        .spacing(10);
        if let Some(file) = file {
            card = card.push(
                column![
                    label(s.setup_profile_label, 12.0, REGULAR, theme::MUTED),
                    label(file, 12.0, MONO, theme::INK),
                ]
                .spacing(4),
            );
        }
        card = card.push(
            button(button_label(s.setup_retry, 14.0))
                .width(Length::Fill)
                .padding([12, 16])
                .style(theme::primary)
                .on_press(Message::RetrySetup),
        );
        container(card)
            .padding(16)
            .width(Length::Fill)
            .style(theme::card)
            .into()
    }

    fn view_pair(&self, s: &'static Strings) -> El<'_> {
        let mut card = column![].spacing(12);
        let notice = self.ended_text();
        if let Some(notice) = notice {
            card = card.push(
                container(label(notice, 13.0, SEMIBOLD, theme::WARNING.0))
                    .padding([10, 12])
                    .width(Length::Fill)
                    .style(theme::banner(theme::WARNING)),
            );
        }
        // After a session ended or the Sinete's security changed, one press
        // asks for a new code; the first time, the person reads first.
        let (start, message) = if notice.is_some() {
            (s.pair_again, Message::StartLogin)
        } else {
            (s.pair_start, Message::Navigate(Screen::Login))
        };
        card = card
            .push(label(s.pair_title, 15.0, SEMIBOLD, theme::INK))
            .push(label(s.pair_hint, 13.0, REGULAR, theme::TEXT_SOFT))
            .push(
                button(button_label(start, 14.0))
                    .width(Length::Fill)
                    .padding([12, 16])
                    .style(theme::primary)
                    .on_press(message),
            );
        container(card)
            .padding(16)
            .width(Length::Fill)
            .style(theme::card)
            .into()
    }

    // ----- login ----------------------------------------------------------

    fn view_login(&self, s: &'static Strings) -> El<'_> {
        let back = button(text(s.back).size(13).font(SEMIBOLD))
            .padding([6, 12])
            .style(theme::outlined_on_ink)
            .on_press(Message::Navigate(Screen::Status));
        let mut main = column![
            row![mark::mark(44.0, Surface::Dark), space::horizontal(), back]
                .align_y(Alignment::Center),
        ]
        .spacing(28)
        .padding(pad(40.0, 28.0, 24.0, 28.0));
        if let Some(banners) = self.view_banners(s) {
            main = main.push(banners);
        }

        if let Some(user) = self.status.as_ref().and_then(|st| st.user.as_ref()) {
            main = main.push(label(
                strings::fill(s.logged_in_as, "name", &user.display_name),
                22.0,
                BOLD,
                Color::WHITE,
            ));
            return main.into();
        }
        if self.session.is_some() {
            main = main.push(label(s.paired_title, 22.0, BOLD, Color::WHITE));
            return main.into();
        }
        if let Some(ended) = self.ended_text() {
            main = main.push(label(ended, 14.0, SEMIBOLD, theme::SEAL_ON_DARK));
        }
        main = main.push(
            column![
                label(s.login_title, 26.0, BOLD, Color::WHITE),
                label(s.login_intro, 14.0, REGULAR, theme::ON_INK_MUTED),
            ]
            .spacing(10),
        );

        let start = || {
            button(button_label(s.login_start, 15.0))
                .width(Length::Fill)
                .padding([14, 16])
                .style(theme::accent)
                .on_press(Message::StartLogin)
        };
        let remaining = self
            .login_deadline
            .map(|deadline| deadline.saturating_duration_since(Instant::now()).as_secs());
        let footer: Option<El<'_>> = match &self.login {
            Login::Idle => {
                main = main.push(start());
                None
            }
            Login::Starting => {
                main = main.push(label(s.login_starting, 14.0, REGULAR, theme::ON_INK_MUTED));
                None
            }
            Login::Waiting(_) if remaining == Some(0) => {
                main = main
                    .push(label(s.login_expired, 14.0, SEMIBOLD, theme::SEAL_ON_DARK))
                    .push(start());
                None
            }
            Login::Waiting(info) => {
                main = main.push(self.view_device_code(s, info));
                let secs = remaining.unwrap_or(0);
                Some(
                    row![
                        mark::icon(Glyph::Clock, 16.0, theme::ON_INK_MUTED),
                        label(s.login_waiting, 13.0, REGULAR, theme::ON_INK_MUTED),
                        label(
                            format!("{:02}:{:02}", secs / 60, secs % 60),
                            13.0,
                            MONO,
                            Color::WHITE
                        ),
                    ]
                    .spacing(8)
                    .align_y(Alignment::Center)
                    .into(),
                )
            }
        };
        let mut screen = column![scrollable(main).height(Length::Fill).style(theme::scroll)];
        if let Some(footer) = footer {
            screen = screen
                .push(rule::horizontal(1).style(theme::hairline_on_ink))
                .push(container(footer).padding(pad(16.0, 28.0, 22.0, 28.0)));
        }
        screen.into()
    }

    fn view_device_code<'a>(
        &'a self,
        s: &'static Strings,
        info: &'a sinete_agent::ipc::protocol::DeviceFlowInfo,
    ) -> El<'a> {
        let code = container(
            column![
                label(s.login_code, 12.0, REGULAR, theme::ON_INK_MUTED),
                label(info.user_code.as_str(), 38.0, MONO, Color::WHITE),
                label(
                    info.verification_uri.as_str(),
                    12.0,
                    MONO,
                    theme::ON_INK_MUTED
                ),
            ]
            .spacing(12)
            .align_x(Alignment::Center),
        )
        .padding(24)
        .center_x(Length::Fill)
        .style(theme::code_box);
        let open = button(
            container(
                row![
                    text(s.login_open_browser).size(15).font(SEMIBOLD),
                    mark::icon(Glyph::External, 16.0, Color::WHITE),
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .center_x(Length::Fill),
        )
        .width(Length::Fill)
        .padding([14, 16])
        .style(theme::accent)
        .on_press(Message::OpenBrowser);
        let copy = button(button_label(
            if self.code_copied {
                s.login_copied
            } else {
                s.login_copy
            },
            14.0,
        ))
        .width(Length::Fill)
        .padding([12, 16])
        .style(theme::outlined_on_ink)
        .on_press(Message::CopyCode);
        column![code, column![open, copy].spacing(10)]
            .spacing(28)
            .into()
    }

    // ----- picker ---------------------------------------------------------

    fn view_picker(&self, s: &'static Strings) -> El<'_> {
        let Some(pick) = &self.pick else {
            return column![
                container(mark::mark(40.0, Surface::Light)).padding(pad(32.0, 20.0, 0.0, 20.0)),
                container(label(s.picker_none, 14.0, REGULAR, theme::MUTED)).padding(20),
                container(
                    button(text(s.back).size(14).font(SEMIBOLD))
                        .padding([10, 16])
                        .style(theme::secondary)
                        .on_press(Message::Navigate(Screen::Status))
                )
                .padding([0, 20]),
            ]
            .into();
        };

        let mut body = column![].spacing(10);
        if let Some(banners) = self.view_banners(s) {
            body = body.push(banners);
        }
        body = body.push(label(s.picker_question, 14.0, SEMIBOLD, theme::INK));
        for (index, candidate) in pick.candidates.iter().enumerate() {
            body = body.push(self.view_candidate(s, index, candidate));
        }
        if pick.program.publisher.is_some() {
            body = body.push(
                container(
                    checkbox(self.remember)
                        .label(strings::fill(
                            s.picker_remember,
                            "program",
                            &pick.program.name,
                        ))
                        .size(18)
                        .spacing(10)
                        .text_size(13)
                        .font(REGULAR)
                        .style(theme::checkbox_style)
                        .on_toggle(Message::ToggleRemember),
                )
                .padding([12, 0]),
            );
        }
        body = body.push(
            container(
                row![
                    mark::icon(Glyph::Lock, 16.0, theme::TEXT_SOFT),
                    label(s.picker_note, 12.0, REGULAR, theme::TEXT_SOFT),
                ]
                .spacing(10),
            )
            .padding([12, 14])
            .width(Length::Fill)
            .style(theme::card),
        );

        let footer = column![
            rule::horizontal(1).style(theme::hairline),
            container(
                row![
                    button(button_label(s.picker_cancel, 14.0))
                        .width(Length::FillPortion(1))
                        .padding([12, 12])
                        .style(theme::secondary)
                        .on_press(Message::DeclinePick),
                    button(button_label(s.picker_confirm, 14.0))
                        .width(Length::FillPortion(2))
                        .padding([12, 12])
                        .style(theme::primary)
                        .on_press_maybe(self.selected.is_some().then_some(Message::ConfirmPick)),
                ]
                .spacing(10),
            )
            .padding(pad(14.0, 16.0, 18.0, 16.0))
            .width(Length::Fill)
            .style(theme::bar),
        ];

        column![
            view_picker_header(s, pick),
            rule::horizontal(1).style(theme::hairline),
            scrollable(container(body).padding(pad(18.0, 16.0, 18.0, 16.0)))
                .height(Length::Fill)
                .style(theme::scroll),
            footer,
        ]
        .into()
    }

    fn view_candidate<'a>(
        &'a self,
        s: &'static Strings,
        index: usize,
        candidate: &'a CertificateSummary,
    ) -> El<'a> {
        let kind = match candidate.kind {
            CertificateKind::ECnpj => s.kind_ecnpj,
            CertificateKind::ECpf => s.kind_ecpf,
            CertificateKind::Other => s.kind_other,
        };
        let selected = self.selected.as_ref() == Some(&candidate.id);
        let pick = Message::SelectCertificate(candidate.id.clone());
        let choice = selected.then_some(index);
        let dot = radio("", index, choice, {
            let pick = pick.clone();
            move |_| pick
        })
        .size(18)
        .spacing(0)
        .style(theme::radio_style);
        button(
            row![
                dot,
                column![
                    label(candidate.holder.as_str(), 14.0, SEMIBOLD, theme::INK),
                    label(
                        format!(
                            "{kind} · {} · {}",
                            candidate.document,
                            strings::fill(
                                s.picker_expires,
                                "date",
                                &clock::short_date(self.lang, &candidate.not_after)
                            )
                        ),
                        12.0,
                        REGULAR,
                        theme::MUTED
                    ),
                ]
                .spacing(3),
            ]
            .spacing(12),
        )
        .width(Length::Fill)
        .padding(14)
        .style(theme::option(selected))
        .on_press(pick)
        .into()
    }
}

fn view_picker_header<'a>(s: &'static Strings, pick: &'a PickRequest) -> El<'a> {
    let publisher: El<'a> = match &pick.program.publisher {
        Some(publisher) => row![
            mark::icon(Glyph::Check, 14.0, theme::OK.0),
            label(
                strings::fill(s.picker_signed_by, "publisher", publisher),
                13.0,
                REGULAR,
                theme::OK.0
            ),
        ]
        .spacing(6)
        .align_y(Alignment::Center)
        .into(),
        None => row![
            mark::icon(Glyph::Cross, 14.0, theme::BLOCKED.0),
            label(s.picker_unsigned, 13.0, SEMIBOLD, theme::BLOCKED.0),
        ]
        .spacing(6)
        .align_y(Alignment::Center)
        .into(),
    };
    container(
        column![
            label(s.picker_eyebrow.to_uppercase(), 11.0, MONO, theme::LINK),
            row![
                container(mark::icon(Glyph::Document, 24.0, theme::INK))
                    .center(48)
                    .style(theme::tile),
                column![
                    label(
                        strings::fill(s.picker_wants, "program", &pick.program.name),
                        17.0,
                        BOLD,
                        theme::INK
                    ),
                    publisher,
                ]
                .spacing(3),
            ]
            .spacing(14)
            .align_y(Alignment::Center),
            label(pick.program.path.as_str(), 12.0, MONO, theme::MUTED),
        ]
        .spacing(16),
    )
    .padding(pad(24.0, 20.0, 18.0, 20.0))
    .width(Length::Fill)
    .style(theme::bar)
    .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    fn entry(target: &str, at: &str) -> UsageEntry {
        UsageEntry {
            certificate_holder: "H".into(),
            path: AccessPath::Proxy,
            target: target.into(),
            count: 1,
            last_used_at: at.into(),
        }
    }

    #[test]
    fn initials_use_first_and_last_names() {
        assert_eq!(initials("Ana Lima"), "AL");
        assert_eq!(initials("ana maria de lima"), "AL");
        assert_eq!(initials("Ana"), "A");
        assert_eq!(initials(""), "");
    }

    #[test]
    fn activity_lists_today_newest_first_else_recent() {
        // 2026-11-27 12:00 UTC.
        let now = UNIX_EPOCH + Duration::from_hours(20_784 * 24 + 12);
        let entries = [
            entry("a", "2026-11-27T08:41:00-03:00"),
            entry("b", "2026-11-27T09:33:00-03:00"),
            entry("c", "2026-11-20T10:00:00Z"),
        ];
        let (today, lines) = activity(Lang::PtBr, &entries, now);
        assert!(today);
        let got: Vec<_> = lines
            .iter()
            .map(|(t, e)| (t.as_str(), e.target.as_str()))
            .collect();
        assert_eq!(got, vec![("09:33", "b"), ("08:41", "a")]);

        let (today, lines) = activity(Lang::PtBr, &entries[2..], now);
        assert!(!today);
        assert_eq!(lines[0].0, "20/11");
    }
}
