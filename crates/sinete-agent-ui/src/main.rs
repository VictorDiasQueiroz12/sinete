//! Sinete agent desktop app (phase 4), built with iced.
//!
//! Two explicit modes:
//!
//! - `sinete-agent-ui [--config <agent.toml>]` (the default) runs the
//!   agent's portal engine in this process: pairing with the Console, the
//!   session, and the portal in an isolated browser behind a loopback proxy.
//!   Without `--config` the profile is read from the per-user default
//!   location (see [`setup::default_profile`]).
//! - `sinete-agent-ui --demo` shows simulated data from the demo service
//!   (macOS, Linux) or an in-memory fake (Windows), with sign-in and the
//!   portal disabled.
//!
//! The device private key and the device session token stay inside the
//! engine and are never shown. In the real mode the app holds in memory the
//! paired session's device id and expiry and, only while the isolated
//! browser is open, the ephemeral proxy password, which it shows on screen
//! for the user to type into the browser's proxy prompt. It never copies the
//! password to the clipboard, logs it or shows it in `Debug` output, the
//! window title or the tray, and drops it when the browser closes or the
//! session ends. The app itself writes nothing to disk; the engine removes
//! the isolated browser's temporary profile when the browser closes.

mod app;
mod browser;
mod client;
mod clock;
#[cfg(test)]
mod fake_console;
mod fonts;
mod icons;
mod mark;
mod screens;
mod setup;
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

    let launch = match setup::parse_args(std::env::args_os().skip(1)) {
        Ok(launch) => launch,
        Err(error) => {
            tracing::error!(%error, "usage: sinete-agent-ui [--demo | --config <agent.toml>]");
            std::process::exit(2);
        }
    };
    let (width, height) = screens::WINDOW;
    let mut application = iced::application(
        move || app::App::boot(launch.clone()),
        app::App::update,
        app::App::view,
    )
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
