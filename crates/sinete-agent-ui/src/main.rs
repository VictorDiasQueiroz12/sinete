//! Sinete agent desktop app (phase 4), built with iced.
//!
//! Two explicit modes:
//!
//! - `sinete-agent-ui [--data-dir <folder>]` (the default) runs the
//!   agent's device engine in this process: discovery, pairing with the
//!   Console and the session. Without `--data-dir` the agent's data is read
//!   from the per-user default location (see [`setup::default_data_dir`]).
//! - `sinete-agent-ui --demo` shows simulated data from the demo service
//!   (macOS, Linux) or an in-memory fake (Windows), with sign-in disabled.
//!
//! The app opens no portal. The device private key and the device session
//! token stay inside the engine and are never shown. In the real mode the
//! app holds in memory the paired session's device id and expiry. The only
//! file the app itself writes is its log, and only on Windows release
//! builds, which have no console: see [`logfile`].

// A release build on Windows is a GUI program: a double-click opens no
// console window. Its log goes to a file instead (see `init_logging`).
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use std::io::IsTerminal;

mod app;
mod browser;
mod client;
mod clock;
mod fonts;
mod icons;
mod logfile;
mod mark;
mod screens;
mod setup;
mod strings;
mod theme;
#[cfg(feature = "tray")]
mod tray;

/// The log file, when this process has no terminal to log to: on Windows
/// release builds, which are GUI programs. `None` means "log to the
/// terminal" (and also when the file cannot be opened: the app still
/// starts).
fn file_log() -> Option<logfile::BoundedLog<std::fs::File>> {
    if !cfg!(all(windows, not(debug_assertions))) || std::io::stderr().is_terminal() {
        return None;
    }
    let path = logfile::log_path(&|name| std::env::var_os(name))?;
    logfile::open_log(&path).ok()
}

fn init_logging() {
    let log = file_log();
    let rust_log = std::env::var("RUST_LOG").ok();
    let directives = logfile::directives(log.is_some(), rust_log.as_deref());
    let filter = tracing_subscriber::EnvFilter::try_new(&directives)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt().with_env_filter(filter);
    match log {
        Some(log) => builder
            .with_ansi(false)
            .with_writer(std::sync::Mutex::new(log))
            .init(),
        None => builder.init(),
    }
    // Without a console a panic message would be lost: put it in the log.
    std::panic::set_hook(Box::new(|info| tracing::error!(%info, "the app panicked")));
}

fn main() -> iced::Result {
    init_logging();
    tracing::info!(
        version = env!("CARGO_PKG_VERSION"),
        "sinete-agent-ui starting"
    );

    let launch = match setup::parse_args(std::env::args_os().skip(1)) {
        Ok(launch) => launch,
        Err(error) => {
            tracing::error!(%error, "usage: sinete-agent-ui [--demo | --data-dir <folder>]");
            std::process::exit(2);
        }
    };
    tracing::info!(?launch, "start mode");
    // Login and a Start menu launch can race. Hold the per-user lock for
    // the app's lifetime so only one agent reconciles CurrentUser.
    #[cfg(windows)]
    let _installed_instance = match setup::lock_installed_instance(&launch) {
        Ok(setup::InstalledInstance::Running) => return Ok(()),
        Ok(setup::InstalledInstance::Locked(file)) => Some(file),
        Ok(setup::InstalledInstance::Unmanaged) => None,
        Err(error) => {
            tracing::error!(%error, "cannot lock the installed app");
            std::process::exit(1);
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
