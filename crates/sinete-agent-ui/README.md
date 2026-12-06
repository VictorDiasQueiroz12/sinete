# sinete-agent-ui

Desktop app for the Sinete agent, built with [iced](https://iced.rs) 0.14.
It runs as the user in one of two explicit modes:

- **Real** (the default, `sinete-agent-ui [--config <agent.toml>]`): the
  app runs the agent's portal engine (`sinete_agent::portal` behind
  `sinete_agent::service::PortalHandler`) in its own process and calls it
  directly, with no socket. It pairs the computer through the Console, keeps
  the device session, and opens the configured portal in an isolated
  browser behind a loopback proxy. It never shows simulated data: if the
  profile, the device identity, the browser or the Console fail, the screen
  says so, with the profile path.
- **Demo** (`--demo`): simulated data, with pairing and the portal
  disabled. On macOS and Linux it talks to the demo service
  (`sinete-agent --demo`) over its OS-authenticated socket
  (`$TMPDIR/sinete-demo/agent.sock` on macOS,
  `$XDG_RUNTIME_DIR/sinete/agent.sock` on Linux); on Windows it uses an
  in-memory fake. When the demo service stops, the app says so and shows
  nothing in its place.

### What the real mode holds

The device private key and the device session token stay inside the engine;
the app never sees them. The app holds in memory the paired session's device
id and expiry and, only while the isolated browser is open, the ephemeral
proxy password. The user types that password into the browser's proxy
prompt, so the app shows it on screen in monospaced groups of four. It has
no copy button and never goes to the clipboard, a log, `Debug` output, the
window title, the tray or a notification. It is dropped (zeroized) when the
browser closes or the session ends, and is valid only for that browser. The
app writes nothing to disk (on Windows, only its log, see below); the engine removes the browser's temporary
profile when the browser closes. Quitting the app ends the session and
closes the isolated browser.

### Profile and browser

The real mode reads the agent profile (`agent.toml`, see
[the agent README](../sinete-agent/README.md)) from `--config <path>` or,
without it, from the per-user default:

| System | Default profile |
| --- | --- |
| macOS | `~/Library/Application Support/Sinete/agent.toml` |
| Linux | `$XDG_CONFIG_HOME/sinete/agent.toml`, or `~/.config/sinete/agent.toml` |
| Windows | `%APPDATA%\Sinete\agent.toml` |

Relative paths in the profile resolve from the profile's own directory, so
the certificate files can sit next to it. The isolated browser is the
profile's optional `browser` key (a Chromium-compatible executable that must
exist) or else the first of these that exists; the `PATH` is not searched:

| System | Browsers tried, in order |
| --- | --- |
| macOS | Google Chrome in `/Applications`, then in `~/Applications` |
| Windows | Chrome in `%ProgramFiles%`, `%ProgramFiles(x86)%`, `%LOCALAPPDATA%`; then Edge in the same three; then the `App Paths` registry keys of Chrome and Edge (read with `reg.exe query`) |
| Linux | `/usr/bin/chromium`, `chromium-browser`, `google-chrome`, `google-chrome-stable` |

### Screens

Screens follow `docs/design/screens/Agente*.html` (420×700 window). The
demo shows a home screen with an ink header (Traço mark, connection pill,
user and organisation) and three tabs (Status, Meu uso, Avisos), and
*Escolher certificado* (program, verified publisher, path, certificate
list, "remember until the end of the day" for signed programs,
Recusar/Assinar).

The real mode keeps the header and replaces the tabs with one status page,
because its agent has no usage, notices or pause yet:

- *First run / setup error*: what is missing or invalid, the profile path,
  and *Tentar de novo*.
- *Pairing* (dark screen): the Console's code, its countdown, and the
  verification page, which opens in the default browser by itself (and with
  *Abrir navegador*). A refused or expired pairing returns here with a
  message.
- *Paired*: device id, time left in the session, and *Abrir portal*. While
  the isolated browser is open: the proxy user name and password to type
  into its prompt. When a certificate rule asks for recent MFA, a card
  opens the Console's confirmation page in the default browser. Closing the
  isolated browser keeps the session and the portal can be opened again; an
  expired or invalidated session (for example, a revoked device) closes the
  browser and returns to pairing with "pareie de novo".

The theme is the brand's "Tinta e lacre" (`src/theme.rs`, see
`assets/brand/README.md`). The mark and the line icons are drawn with the
iced canvas (`src/mark.rs`). Geist and Geist Mono are embedded
(`fonts/`, SIL OFL 1.1, SHA-256 pinned in `src/fonts.rs` and checked by a
test). The tray and window icons are the PNGs in `assets/brand/png/`,
decoded at start-up. Strings live in `src/strings.rs` (pt-BR default, es,
en).

## Build

```sh
cargo build -p sinete-agent-ui                        # with tray icon
cargo build -p sinete-agent-ui --no-default-features  # without tray icon
cargo test  -p sinete-agent-ui
```

For the demo on Linux, run the demo service in another terminal with
`cargo run -p sinete-agent -- --demo`, then the app with `--demo`.

### macOS development preview

Build both binaries and start the demo service and app under the same macOS
user. Run the last command in a second terminal using the same per-user
`TMPDIR`.

```sh
cargo build --locked -j 1 -p sinete-agent -p sinete-agent-ui --no-default-features
target/debug/sinete-agent --demo
target/debug/sinete-agent-ui --demo
```

The preview uses a private socket at `$TMPDIR/sinete-demo/agent.sock` and
simulated agent state. It leaves login, portal access and the system proxy
disabled. Stop the service with Ctrl-C.

The real mode needs no service: put the profile at the default location (or
pass `--config`) and run `target/debug/sinete-agent-ui`.

#### Apple Silicon app bundle

Package the binaries from the build above on a Mac with Apple Silicon:

```sh
mkdir -p target/macos-preview
deploy/macos-preview/package.sh target/debug target/macos-preview
```

The output is `sinete-macos-arm64-preview.zip`. Extract it and open
**Sinete Preview.app** on the development Mac. Its launcher takes the mode
explicitly, as its first argument or `SINETE_PREVIEW_MODE`, and both must
agree when given:

- `--demo` or `SINETE_PREVIEW_MODE=demo`, and also a plain open with no
  choice: starts the demo service in its own temporary directory, runs the
  app with `--demo` and stops the service when the window closes. It uses
  simulated data and is intended for testing the interface.
- `--real` or `SINETE_PREVIEW_MODE=real`: runs only the app, without
  `--demo` and without the demo service or its socket. Further arguments go
  to the app, for example `--config <agent.toml>`.

```sh
open "Sinete Preview.app" --args --real
"Sinete Preview.app/Contents/MacOS/SinetePreview" --real --config ~/agent.toml
```

The bundle has no Developer ID signature or notarization.

### Windows x64 development preview

The release archive `sinete-windows-x86_64-preview.zip` has two launchers:
`Sinete Preview - Demo.cmd` runs the simulated UI and `Sinete Preview -
Real.cmd` runs the app on the real profile. Extract the archive before running
a launcher. To run the same preview from source:

```powershell
cargo build --locked -p sinete-agent-ui --no-default-features
.\target\debug\sinete-agent-ui.exe --demo
```

The demo uses an in-process agent with simulated usage, notices and
certificate selection. It requires no Windows service and performs no
sign-in, portal access, certificate signing or system proxy changes.
`sinete-agent-ui.exe` without `--demo` runs the real mode with the profile in
`%APPDATA%\Sinete\agent.toml` (or `--config <path>`); the sample profile,
path escaping, browser discovery, SmartScreen, what is not supported and the
download check are in the
[Windows section of the agent README](../sinete-agent/README.md#windows).

A release build on Windows is a window program: a double-click opens no
console. Its log is `%LOCALAPPDATA%\Sinete\agent-ui.log` (size-bounded: a
file above 512 KiB is moved to `agent-ui.log.1` at start, and one run writes
at most 1 MiB). Debug builds log to the terminal, as do all builds on macOS and Linux. Nothing secret is logged.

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
`canvas`, `x11`, `wayland`, `linux-theme-detection` and `tokio`.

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
distributions). The real mode also needs Chromium or Google Chrome for the
isolated browser.
