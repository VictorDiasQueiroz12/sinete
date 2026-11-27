//! Sinete agent desktop app (phase 4), built with iced.
//!
//! Tray icon, login through the system browser, certificate picker for token
//! mode, notices and "my usage". Runs as the user, holds no secrets, and
//! talks only to the local agent service.

mod app;
mod browser;
mod client;
mod strings;
#[cfg(feature = "tray")]
mod tray;

fn main() -> iced::Result {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    iced::application(app::App::boot, app::App::update, app::App::view)
        .title(app::App::title)
        .theme(app::App::theme)
        .subscription(app::App::subscription)
        // Closing the window hides it when the tray is available.
        .exit_on_close_request(false)
        .window_size((780.0, 540.0))
        .run()
}
