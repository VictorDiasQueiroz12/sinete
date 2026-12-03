//! Sinete agent desktop app (phase 4), built with iced.
//!
//! Tray icon, login through the system browser, certificate picker for token
//! mode, notices and "my usage". Runs as the user, holds no secrets, and
//! talks only to the local agent service.

mod app;
mod browser;
mod client;
mod clock;
mod fonts;
mod icons;
mod mark;
mod screens;
mod strings;
mod theme;
#[cfg(feature = "tray")]
mod tray;

fn main() -> iced::Result {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let (width, height) = screens::WINDOW;
    let demo = cfg!(any(target_os = "macos", windows))
        && std::env::args_os().skip(1).any(|arg| arg == "--demo");
    let mut application = iced::application(move || app::App::boot(demo), app::App::update, app::App::view)
        .title(app::App::title)
        .theme(app::App::theme)
        .subscription(app::App::subscription)
        .default_font(fonts::REGULAR)
        .window(iced::window::Settings {
            size: iced::Size::new(width, height),
            min_size: Some(iced::Size::new(360.0, 560.0)),
            icon: icons::window_icon(),
            ..iced::window::Settings::default()
        })
        // Closing the window hides it when the tray is available.
        .exit_on_close_request(false);
    for (_, bytes, _) in fonts::FILES {
        application = application.font(bytes);
    }
    application.run()
}
