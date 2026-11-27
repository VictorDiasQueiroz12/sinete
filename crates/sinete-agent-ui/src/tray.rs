//! System tray icon (feature `tray`).
//!
//! Linux uses tray-icon's KSNI backend (`StatusNotifierItem` over D-Bus): no
//! GTK, no libappindicator, and no extra event loop. Desktops without a
//! `StatusNotifierItem` host (plain GNOME without the `AppIndicator`
//! extension) show no icon; the app then behaves as if the tray were off.
//!
//! Menu clicks are collected with [`Tray::poll`], called from a short
//! timer subscription.

use tray_icon::menu::{Menu, MenuEvent, MenuId, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

use crate::strings::Strings;

/// Something the user chose in the tray menu.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TrayAction {
    /// Show the main window.
    Open,
    /// Toggle pause.
    TogglePause,
    /// Quit the app (the service keeps running).
    Quit,
}

/// Why the tray icon could not be created.
#[derive(Debug, thiserror::Error)]
pub(crate) enum TrayError {
    /// Building the menu failed.
    #[error("tray menu: {0}")]
    Menu(#[from] tray_icon::menu::Error),
    /// The embedded icon could not be decoded.
    #[error("tray icon image: {0}")]
    Decode(#[from] crate::icons::IconError),
    /// The icon was rejected.
    #[error("tray icon image: {0}")]
    Icon(#[from] tray_icon::BadIcon),
    /// The platform refused the tray icon.
    #[error("tray icon: {0}")]
    Tray(#[from] tray_icon::Error),
}

/// The tray icon and its menu.
pub(crate) struct Tray {
    _icon: TrayIcon,
    open: MenuId,
    pause: MenuItem,
    quit: MenuId,
}

impl std::fmt::Debug for Tray {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tray").finish_non_exhaustive()
    }
}

impl Tray {
    /// Creates the tray icon with the open, pause/resume and quit entries.
    pub(crate) fn new(strings: &Strings, paused: bool) -> Result<Self, TrayError> {
        let open = MenuItem::new(strings.tray_open, true, None);
        let pause = MenuItem::new(pause_label(strings, paused), true, None);
        let quit = MenuItem::new(strings.tray_quit, true, None);
        let menu = Menu::new();
        menu.append(&open)?;
        menu.append(&pause)?;
        menu.append(&PredefinedMenuItem::separator())?;
        menu.append(&quit)?;

        let icon = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_tooltip(strings.app_title)
            .with_title(strings.app_title)
            .with_icon(icon()?)
            .build()?;
        Ok(Self {
            _icon: icon,
            open: open.id().clone(),
            pause,
            quit: quit.id().clone(),
        })
    }

    /// Menu actions chosen since the last call.
    pub(crate) fn poll(&self) -> Vec<TrayAction> {
        let mut actions = Vec::new();
        while let Ok(event) = MenuEvent::receiver().try_recv() {
            if event.id == self.open {
                actions.push(TrayAction::Open);
            } else if event.id == *self.pause.id() {
                actions.push(TrayAction::TogglePause);
            } else if event.id == self.quit {
                actions.push(TrayAction::Quit);
            }
        }
        actions
    }

    /// Updates the pause entry to match the agent state.
    pub(crate) fn set_paused(&self, strings: &Strings, paused: bool) {
        self.pause.set_text(pause_label(strings, paused));
    }
}

fn pause_label(strings: &Strings, paused: bool) -> &'static str {
    if paused {
        strings.tray_resume
    } else {
        strings.tray_pause
    }
}

/// Size handed to the tray. KSNI hosts (Linux) scale the pixmap to the
/// panel height, which can be well above 32 px; Windows and macOS draw the
/// tray at 16-32 px (up to 32 on high-DPI screens).
#[cfg(target_os = "linux")]
const TRAY_PX: u32 = 64;
#[cfg(not(target_os = "linux"))]
const TRAY_PX: u32 = 32;

/// The brand icon (ink tile, paper S, seal dot) from the embedded PNGs.
fn icon() -> Result<Icon, TrayError> {
    let rgba = crate::icons::decode(crate::icons::png_for(TRAY_PX))?;
    Ok(Icon::from_rgba(rgba.pixels, rgba.width, rgba.height)?)
}
