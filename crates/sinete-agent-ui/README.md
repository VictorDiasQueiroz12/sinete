# sinete-agent-ui

Desktop app for the Sinete agent, built with [iced](https://iced.rs) 0.14.
It runs as the user in one of two explicit modes:

- **Real** (the default, `sinete-agent-ui [--data-dir <folder>]`): the
  app runs the agent's portal engine (`sinete_agent::portal` behind
  `sinete_agent::service::PortalHandler`) in its own process and calls it
  directly, with no socket. The person types only the address of their
  Sinete; the app discovers the rest, pairs the computer with a code the
  person confirms in the Sinete, waits for an administrator to release the
  computer, and opens the portal the person picks in an isolated browser
  behind a loopback proxy. It never shows simulated data: if the data
  folder, the device identity, the browser or the Sinete fail, the screen
  says so, with the folder path.
- **Demo** (`--demo`): simulated data, with pairing and the portal
  disabled. On macOS and Linux it talks to the demo service
  (`sinete-agent --demo`) over its OS-authenticated socket
  (`$TMPDIR/sinete-demo/agent.sock` on macOS,
  `$XDG_RUNTIME_DIR/sinete/agent.sock` on Linux); on Windows it uses an
  in-memory fake. When the demo service stops, the app says so and shows
  nothing in its place.

### What the real mode holds

The device private key, the device session token and the ephemeral proxy
password stay inside the engine; the app never sees them. The engine answers
the isolated browser's proxy challenge itself over the browser's private
control pipe, so nobody types the password. The app holds in memory only the
paired session's device id and expiry. The app itself writes nothing to disk (on Windows, only its log, see below);
the engine keeps the Sinete's settings, the device key and the device
certificate in the data folder, and removes the browser's temporary profile
when the browser closes. Quitting the app ends the session and
closes the isolated browser.

### Data folder and browser

There is no configuration file. The real mode keeps what it learns about the
Sinete (its settings, the device key and the device certificate, one folder
per Sinete address, see [the agent README](../sinete-agent/README.md)) in the
data folder from `--data-dir <folder>` or, without it, the per-user default:

| System | Default data folder |
| --- | --- |
| macOS | `~/Library/Application Support/Sinete` |
| Linux | `$XDG_DATA_HOME/sinete`, or `~/.local/share/sinete` |
| Windows | `%APPDATA%\Sinete` |

The app never reads an extra CA (that is for the agent's `portal` command in
labs). The isolated browser is the first of these that exists; the `PATH` is
not searched:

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
because its agent has no usage, notices or pause yet. The six steps of a
first run, and what the person sees at each:

- *Welcome* (first run): one field for the address of the Sinete and
  *Continuar*. Nothing else is typed anywhere in the app. A typed
  `http://` address, an address that does not answer as a Sinete, and a
  discovery document that fails are all "this address does not answer as a
  Sinete, check the spelling" and the field stays for editing. With no
  network the message is "no connection" and the button reads *Tentar de
  novo*. Setup problems of this computer (no browser, an unreadable data
  folder, an invalid device identity) name the folder.
- *Pairing* (dark screen, starts by itself after the address): the code, its
  countdown, and the Sinete's *Computadores* page, which opens in the
  default browser by itself (and with *Abrir Sinete*; *Copiar código* copies
  the code). A refused or expired code returns here with a message.
- *Paired, waiting for an administrator*: device id, time left in the
  session, and the same words whether the computer is not released or no
  rule names the person ("Aguardando o administrador"). *Abrir portal* is
  disabled. The engine asks again every 15 seconds and the screen changes by
  itself.
- *Ready*: with one portal, "Este computador está pronto" and *Abrir portal*
  (it opens that portal). With several, "Qual portal?" and one button per
  portal name.
- *Portal open*: nothing to type; the isolated browser's proxy challenge is
  answered by the engine. When a certificate rule asks for recent MFA, a
  card opens the Sinete's confirmation page in the default browser. Closing
  the isolated browser keeps the session and the portal can be opened again.
- *Ended*: an expired or invalidated session (for example, an administrator
  removed the computer) closes the browser and returns to pairing, and so
  does a Sinete that changed its security settings ("este Sinete mudou as
  configurações de segurança"); the button reads *Parear de novo* and asks
  for a new code at once. A refused portal ("sua empresa ainda não liberou
  o acesso a este portal") is a banner and keeps the session.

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

The real mode needs no service and no file: run `target/debug/sinete-agent-ui`
(optionally with `--data-dir <folder>`) and type the Sinete's address.

#### Apple Silicon app bundle

Package the binaries from the build above on a Mac with Apple Silicon:

```sh
mkdir -p target/macos-preview
deploy/macos-preview/package.sh target/debug target/macos-preview
```

The output is `sinete-macos-arm64-preview.zip`. Extract it and open
**Sinete Preview.app** on the development Mac. A plain open starts the real
device flow. Its launcher takes the mode as its first argument or
`SINETE_PREVIEW_MODE`, and both must agree when given:

- `--real` or `SINETE_PREVIEW_MODE=real`, and also a plain open with no
  choice: runs only the app, without `--demo` and without the demo service
  or its socket. Further arguments go to the app, for example
  `--data-dir <folder>`.
- `--demo` or `SINETE_PREVIEW_MODE=demo`: starts the demo service in its own
  temporary directory, runs the app with `--demo` and stops the service when
  the window closes. It uses simulated data and is intended for testing the
  interface. It takes no other arguments.

```sh
open "Sinete Preview.app"
open "Sinete Preview.app" --args --demo
"Sinete Preview.app/Contents/MacOS/SinetePreview" --data-dir ~/sinete-data
```

The bundle has no Developer ID signature or notarization.

### Windows x64 development preview

The release archive `sinete-windows-x86_64-preview.zip` has two launchers:
`Sinete Preview - Demo.cmd` runs the simulated UI and `Sinete Preview -
Real.cmd` runs the app on the real device flow. Extract the archive before running
a launcher. To run the same preview from source:

```powershell
cargo build --locked -p sinete-agent-ui --no-default-features
.\target\debug\sinete-agent-ui.exe --demo
```

The demo uses an in-process agent with simulated usage, notices and
certificate selection. It requires no Windows service and performs no
sign-in, portal access, certificate signing or system proxy changes.
`sinete-agent-ui.exe` without `--demo` runs the real mode with the data folder
`%APPDATA%\Sinete` (or `--data-dir <folder>`); browser discovery, SmartScreen,
what is not supported and the download check are in the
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
