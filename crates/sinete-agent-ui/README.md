# sinete-agent-ui

Desktop app for the Sinete agent, built with [iced](https://iced.rs) 0.14.
It runs as the user, holds no secrets, and talks only to the local
`sinete-agent` service over its OS-authenticated socket
(`$XDG_RUNTIME_DIR/sinete/agent.sock` on Linux).

Screens: status (pause/resume, language), login (OAuth device-flow code and
an "open browser" button), certificate picker (holder, document, program that
asked), notices, and "my usage". When the service is not running the app says
so clearly and shows demo data from an in-memory fake.

The theme follows the system light/dark preference. Strings live in
`src/strings.rs` (pt-BR default, es, en).

## Build

```sh
cargo build -p sinete-agent-ui                        # with tray icon
cargo build -p sinete-agent-ui --no-default-features  # without tray icon
cargo test  -p sinete-agent-ui
```

Run the service in another terminal with `cargo run -p sinete-agent`.

### Cargo features

| Feature | Default | What it does |
|---|---|---|
| `tray` | yes | Tray icon with *open*, *pause/resume* and *quit*. Closing the window hides it instead of quitting. |

On Linux the tray uses tray-icon's KSNI backend (StatusNotifierItem over
D-Bus), so it needs **neither GTK nor libappindicator**. GNOME shows the
icon only with the AppIndicator/KStatusNotifierItem extension; KDE, XFCE,
Cinnamon and most others show it natively. Without a tray host the app
keeps working and closing the window quits it.

iced is built with the `tiny-skia` software renderer (no GPU stack), plus
`x11`, `wayland`, `linux-theme-detection` and `tokio`.

## System packages (Linux)

Build: a C toolchain and `pkg-config`. Runtime: the libraries winit loads
at startup (`dlopen`), plus fonts and D-Bus.

| | Debian / Ubuntu | Arch |
|---|---|---|
| Build tools | `build-essential pkg-config` | `base-devel` |
| Keyboard (always) | `libxkbcommon0` (`libxkbcommon-dev` to build) | `libxkbcommon` |
| Wayland | `libwayland-client0` (`libwayland-dev`) | `wayland` |
| X11 | `libx11-6 libxcursor1 libxrandr2 libxi6 libx11-xcb1` | `libx11 libxcursor libxrandr libxi` |
| Fonts | `fontconfig fonts-dejavu-core` | `fontconfig ttf-dejavu` |
| Tray / theme detection | `dbus` (session bus running) | `dbus` |

No GTK, `libappindicator`, `libayatana-appindicator` or `libxdo` is needed.
The "open browser" button runs `xdg-open` (`xdg-utils` on both
distributions).
