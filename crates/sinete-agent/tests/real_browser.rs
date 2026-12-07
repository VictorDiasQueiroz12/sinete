//! A real Chrome and a real Microsoft Edge, started by the agent's own
//! browse path, load a page that exists only behind the tunnel: through
//! the agent's loopback proxy, the fake Edge (which checks the device
//! certificate, the ALPN and the token) and the fake portal.
//!
//! Where the browser is a test seam, not a product setting: the agent is
//! handed a copy of the `sinete-agent-browser-wrapper` helper as its
//! `browser`. The helper starts the real browser with the agent's
//! arguments untouched, plus a fixed set that makes it headless, reachable
//! on a `DevTools` port the browser picks, and quiet (see its docs and its
//! test that the added switches touch no certificate, proxy or profile
//! setting). The proxy asks for a password that a person types into the
//! browser's prompt; headless has none, so the test answers the challenge
//! over the `DevTools` Protocol, from outside the browser.
//!
//! Missing browser: on Windows the test fails (the runner has both). On
//! other systems it prints `SKIPPED` with the reason and passes, because a
//! developer machine may have neither; Edge is looked for only on Windows,
//! as the desktop app does.
// Test helpers outside `#[test]` functions may unwrap and panic too.
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::print_stdout
)]

mod common;

use std::time::{Duration, Instant};

use common::{basic, handler_with, login, next, open, spec};
use serde_json::json;
use sinete_agent::ipc::protocol::{Event, SessionEndReason};
use sinete_agent_testkit::{
    browser_client,
    devtools::{Endpoint, Session},
    edge::{Outcome, Refusal},
    lab::Lab,
    pki::{DEVICE_ID, PORTAL_HOST},
    real_browser::{self, Kind, RealBrowser, Wrapper},
    secrets,
    tempdir::TempDir,
};
use tokio::{sync::Mutex, time::sleep};

/// Headless browsers are heavy: one at a time, whatever the test threads.
static ONE_AT_A_TIME: Mutex<()> = Mutex::const_new(());
/// How long after the session ends a process of the browser may linger.
/// How long a browser may take to open its `DevTools` port and a page.
const STARTUP: Duration = Duration::from_secs(30);
const LINGER: Duration = Duration::from_secs(15);

fn portal_url() -> String {
    format!("https://{PORTAL_HOST}/")
}

/// The browser to test, or `None` (after saying why) where it may be
/// missing. Prints the path and the version.
async fn installed(kind: Kind) -> Option<RealBrowser> {
    let found = real_browser::find(kind).await;
    match &found {
        Some(browser) => println!(
            "{}: {} version {}",
            kind.name(),
            browser.path.display(),
            browser.version
        ),
        None if cfg!(windows) => panic!(
            "{} is not installed in any place the app looks: {:?}",
            kind.name(),
            real_browser::candidates(kind)
        ),
        None => println!(
            "SKIPPED: {} is not installed in any place the app looks ({:?}) on {}",
            kind.name(),
            real_browser::candidates(kind),
            std::env::consts::OS
        ),
    }
    found
}

/// One session: the lab, the agent's handler, the real browser behind the
/// wrapper and a `DevTools` connection to its page, answering the proxy's
/// challenge with the credential the agent emitted.
struct Run {
    lab: Lab,
    received: tokio::sync::broadcast::Receiver<Event>,
    wrapper: Wrapper,
    started_pid: u32,
    profile: std::path::PathBuf,
    endpoint: Endpoint,
    page: Session,
    proxy_address: String,
    credentials: (String, String),
    // Dropping the handler kills a browser still running.
    _handler: sinete_agent::service::PortalHandler,
    _dir: TempDir,
}

async fn start(real: &RealBrowser, pin: bool) -> Run {
    let mut spec = spec();
    spec.pin_browser_ca = pin;
    let lab = Lab::start(spec).await;
    let dir = TempDir::new("real-browser");
    // Linux runners may forbid the sandbox's namespaces; the fixture only
    // ever shows a page of its own on loopback.
    let wrapper = real.wrap(dir.path(), cfg!(target_os = "linux"));
    let (handler, mut received) = handler_with(&lab, wrapper.path());
    login(&handler, &mut received).await;
    let proxy = open(&handler).await;
    let started = wrapper.started().await;
    let profile = started.profile();
    println!(
        "{}: started as {}, profile {}",
        real.kind.name(),
        wrapper.executable_seen(),
        profile.display()
    );

    // What the agent started: its own fixed list, nothing taken out.
    let seen = wrapper.executable_seen();
    assert!(
        !seen.starts_with(r"\\?\"),
        "the agent started the browser from a verbatim path: {seen}"
    );
    assert_eq!(profile.parent(), Some(std::env::temp_dir().as_path()));
    let mut expected = vec![
        format!("--user-data-dir={}", profile.display()),
        "--no-first-run".to_owned(),
        "--disable-background-mode".to_owned(),
        "--disable-quic".to_owned(),
        "--proxy-bypass-list=<-loopback>".to_owned(),
        format!("--proxy-server=http://{}", proxy.proxy_address),
    ];
    if pin {
        expected.push(format!(
            "--ignore-certificate-errors-spki-list={}",
            lab.pki.portal_ca_pin()
        ));
    }
    let (last, rest) = started.arguments.split_last().unwrap();
    assert_eq!(*last, portal_url());
    let mut rest = rest.to_vec();
    rest.sort();
    expected.sort();
    assert_eq!(rest, expected);
    // The real browser got every one of them, and no switch that weakens
    // certificate checking beyond the pin.
    let passed = wrapper.browser_arguments();
    for argument in &started.arguments {
        assert!(passed.contains(argument), "{argument} was lost: {passed:?}");
    }
    assert_eq!(passed.last(), Some(last));
    assert!(passed.contains(&"--headless=new".to_owned()));
    assert!(passed.iter().all(|argument| {
        argument != "--ignore-certificate-errors"
            && (pin || !argument.starts_with("--ignore-certificate-errors"))
    }));
    let credentials = basic(&proxy);
    let mut secrets = lab.secrets();
    secrets.push(credentials.1.clone());
    secrets::assert_absent("the browser's arguments", &passed.join("\n"), &secrets);

    // A browser that cannot start (a sandbox, a missing library) must fail
    // here, quickly, with what it said.
    let why = |error: String, what: &str| -> ! {
        panic!("{what}: {error}\nbrowser log:\n{}", wrapper.log());
    };
    let endpoint = Endpoint::read(&profile, STARTUP)
        .await
        .unwrap_or_else(|error| why(error, "the browser did not start"));
    let path = endpoint
        .page_path(STARTUP)
        .await
        .unwrap_or_else(|error| why(error, "the browser has no page"));
    let mut page = endpoint
        .connect(&path, Some(credentials.clone()))
        .await
        .unwrap_or_else(|error| why(error, "cannot connect to the page"));
    page.call("Page.enable", json!({})).await.unwrap();
    // Without a person to type the password, answer the challenge here.
    page.call(
        "Fetch.enable",
        json!({ "handleAuthRequests": true, "patterns": [{ "urlPattern": "*" }] }),
    )
    .await
    .unwrap();
    Run {
        lab,
        received,
        wrapper,
        started_pid: started.pid,
        profile,
        endpoint,
        page,
        proxy_address: proxy.proxy_address,
        credentials,
        _handler: handler,
        _dir: dir,
    }
}

impl Run {
    fn name(&self) -> &str {
        self.profile
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap()
    }

    /// Waits for the app to be told the session ended for `reason`, then
    /// checks the profile is gone at once and that no process of the
    /// browser is left, within [`LINGER`].
    async fn assert_ended(&mut self, reason: SessionEndReason) {
        loop {
            if let Event::SessionEnded { reason: got } = next(&mut self.received).await {
                assert_eq!(got, reason);
                break;
            }
        }
        let after = Instant::now();
        assert!(
            !self.profile.exists(),
            "the profile is still there: {}",
            self.profile.display()
        );
        let deadline = after + LINGER;
        loop {
            let left = real_browser::processes_mentioning(self.name()).await;
            if left.is_empty() {
                println!("no process of the browser left after {:?}", after.elapsed());
                break;
            }
            assert!(
                Instant::now() < deadline,
                "processes of the browser still run {LINGER:?} after the session ended: \
                 {left:?}\nbrowser log:\n{}",
                self.wrapper.log()
            );
            sleep(Duration::from_millis(250)).await;
        }
        assert!(
            !self.profile.exists(),
            "the profile came back: {}",
            self.profile.display()
        );
    }

    /// The processes of the browser's tree now; includes the one the agent
    /// started.
    async fn processes(&self) -> Vec<String> {
        let tree = real_browser::processes_mentioning(self.name()).await;
        println!("the browser's tree: {tree:?}");
        let started = format!("{} ", self.started_pid);
        assert!(
            tree.iter().any(|process| process.starts_with(&started)),
            "the process the agent started is not in {tree:?}"
        );
        tree
    }
}

/// The page that exists only behind the tunnel loads, nothing else is
/// reached, and closing the browser through the protocol ends the session
/// with the profile removed.
async fn loads_the_page(kind: Kind) {
    let Some(real) = installed(kind).await else {
        return;
    };
    let _one = ONE_AT_A_TIME.lock().await;
    let began = Instant::now();
    let mut run = start(&real, true).await;
    let tree = run.processes().await;
    if cfg!(windows) {
        assert!(tree.len() >= 2, "the wrapper and the browser: {tree:?}");
    }

    let error = run.page.navigate(&portal_url()).await.unwrap();
    assert_eq!(error, None, "browser log:\n{}", run.wrapper.log());
    let marker = run.lab.portal.body().to_owned();
    let text = run
        .page
        .wait_for_text(&marker)
        .await
        .unwrap_or_else(|last| {
            panic!(
                "the page never showed {marker}: {last}\n{}",
                run.wrapper.log()
            )
        });
    println!("the browser showed: {text:?}");
    assert_eq!(
        run.page.evaluate("location.href").await.unwrap(),
        portal_url()
    );

    // The fake Edge saw a verified device, a good token (it tunnels only
    // for those) and the portal as the only destination; the portal saw
    // TLS and a request for the page.
    let seen = run.lab.edge.seen();
    assert!(!seen.is_empty());
    for tunnel in &seen {
        assert_eq!(tunnel.outcome, Outcome::Tunnelled, "{seen:?}");
        assert_eq!(tunnel.target, format!("{PORTAL_HOST}:443"));
        assert_eq!(tunnel.device_id.as_deref(), Some(DEVICE_ID));
    }
    assert!(run.lab.portal.connections() >= 1);
    let requests = run.lab.portal.requests();
    assert!(
        requests
            .iter()
            .any(|request| request.path == "/" && request.host == PORTAL_HOST),
        "{requests:?}"
    );

    // Another host through the proxy is refused, and never reaches the Edge.
    let tunnels = (seen.len(), run.lab.portal.connections());
    let error = run
        .page
        .navigate("https://other.example.test/")
        .await
        .unwrap();
    println!("navigation to another host: {error:?}");
    assert!(
        error.is_some_and(|text| text.contains("ERR_")),
        "the other host was reached"
    );
    assert_eq!(run.lab.edge.seen().len(), tunnels.0);
    assert_eq!(run.lab.portal.connections(), tunnels.1);

    // Closing the browser through the protocol ends the session.
    let mut browser = run
        .endpoint
        .connect(&run.endpoint.browser_path, None)
        .await
        .unwrap();
    // The browser may go away before it answers.
    let _ = browser.call("Browser.close", json!({})).await;
    run.assert_ended(SessionEndReason::BrowserClosed).await;
    println!("{}: scenario took {:?}", kind.name(), began.elapsed());
}

/// Without the portal CA pinned the page does not load, with a certificate
/// error; then the Edge calls the session invalid and the agent kills the
/// browser and everything it started.
async fn refuses_the_unpinned_ca_then_kills_the_tree(kind: Kind) {
    let Some(real) = installed(kind).await else {
        return;
    };
    let _one = ONE_AT_A_TIME.lock().await;
    let began = Instant::now();
    let mut run = start(&real, false).await;

    let error = run.page.navigate(&portal_url()).await.unwrap();
    println!("navigation without the pin: {error:?}");
    assert!(
        error.is_some_and(|text| text.contains("CERT")),
        "expected a certificate error; browser log:\n{}",
        run.wrapper.log()
    );
    let shown = run.page.page_text().await.unwrap_or_default();
    assert!(!shown.contains(run.lab.portal.body()), "{shown:?}");
    assert!(run.lab.portal.requests().is_empty());

    // The session goes invalid while the browser is running.
    let _tree = run.processes().await;
    run.lab.edge.script([Refusal::SessionInvalid]);
    let (user, password) = &run.credentials;
    let reply = browser_client::connect(
        &run.proxy_address,
        Some((user.as_str(), password.as_str())),
        &format!("{PORTAL_HOST}:443"),
    )
    .await;
    drop(reply);
    run.assert_ended(SessionEndReason::Invalid).await;
    println!("{}: scenario took {:?}", kind.name(), began.elapsed());
}

#[tokio::test]
async fn real_chrome_loads_the_portal_page_through_the_proxy_and_closing_it_removes_the_profile() {
    loads_the_page(Kind::Chrome).await;
}

#[tokio::test]
async fn real_edge_loads_the_portal_page_through_the_proxy_and_closing_it_removes_the_profile() {
    loads_the_page(Kind::Edge).await;
}

#[tokio::test]
async fn real_chrome_refuses_an_unpinned_portal_ca_and_an_invalid_session_kills_its_whole_tree() {
    refuses_the_unpinned_ca_then_kills_the_tree(Kind::Chrome).await;
}

#[tokio::test]
async fn real_edge_refuses_an_unpinned_portal_ca_and_an_invalid_session_kills_its_whole_tree() {
    refuses_the_unpinned_ca_then_kills_the_tree(Kind::Edge).await;
}

/// Spike for plan 0005 (W): can the agent drive a browser on Windows over
/// `--remote-debugging-io-pipes` with the standard library alone?
///
/// Chromium reads the two values as raw handle numbers that the browser
/// inherited at the same value (`AdoptHandle` in
/// `devtools_agent_host_impl.cc`). The standard library duplicates the
/// handles of a `Stdio` as inheritable only inside `spawn`, so their
/// numbers are unknown to the parent. A launcher process started with the
/// pipes as its stdin and stdout can read its own handle numbers (safe
/// `AsRawHandle` on `Stdin` and `Stdout`) and start the browser, which
/// inherits those two handles at the same numbers. Here the launcher is
/// this test binary started again on the test below.
#[cfg(windows)]
#[allow(clippy::print_stderr)]
mod io_pipes {
    use std::io::{Read, Write};
    use std::os::windows::io::AsRawHandle;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::time::Duration;

    use sinete_agent_testkit::{real_browser::Kind, tempdir::TempDir};

    const BROWSER: &str = "SINETE_IO_PIPES_BROWSER";
    const PROFILE: &str = "SINETE_IO_PIPES_PROFILE";
    const ANSWER: Duration = Duration::from_secs(60);

    /// The launcher: not a test when the variables are unset. Its stdin and
    /// stdout are the two ends of the pipes; the browser gets their handle
    /// numbers.
    #[test]
    fn io_pipes_launcher() {
        let Some(browser) = std::env::var_os(BROWSER) else {
            return;
        };
        let profile = std::env::var_os(PROFILE).unwrap();
        let read = u32::try_from(std::io::stdin().as_raw_handle() as usize).unwrap();
        let write = u32::try_from(std::io::stdout().as_raw_handle() as usize).unwrap();
        eprintln!("launcher: browser reads handle {read}, writes handle {write}");
        let mut user_data_dir = std::ffi::OsString::from("--user-data-dir=");
        user_data_dir.push(&profile);
        let log =
            std::fs::File::create(std::path::Path::new(&profile).with_extension("log")).unwrap();
        let mut child = Command::new(browser)
            .args([
                "--headless=new",
                "--remote-debugging-pipe",
                "--no-first-run",
                "--disable-gpu",
                "--disable-background-networking",
                "--disable-sync",
                "--no-default-browser-check",
            ])
            .arg(format!("--remote-debugging-io-pipes={read},{write}"))
            .arg(user_data_dir)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(log)
            .spawn()
            .unwrap();
        let _ = child.wait();
    }

    fn browser_version(kind: Kind) -> Option<String> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let real = runtime.block_on(super::installed(kind))?;
        let dir = TempDir::new("io-pipes");
        let profile = dir.path().join("profile");
        let mut launcher = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "io_pipes::io_pipes_launcher",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(BROWSER, &real.path)
            .env(PROFILE, &profile)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut to_browser = launcher.stdin.take().unwrap();
        let mut from_browser = launcher.stdout.take().unwrap();
        let (frames, received) = mpsc::channel();
        std::thread::spawn(move || {
            // The libtest banner of the launcher shares the pipe with the
            // browser's NUL-terminated messages; keep what holds the answer.
            let mut seen = Vec::new();
            let mut chunk = [0_u8; 4096];
            while let Ok(count) = from_browser.read(&mut chunk) {
                if count == 0 {
                    break;
                }
                seen.extend_from_slice(&chunk[..count]);
                if let Some(end) = seen.iter().position(|byte| *byte == 0) {
                    let _ = frames.send(String::from_utf8_lossy(&seen[..end]).into_owned());
                    break;
                }
            }
        });
        to_browser
            .write_all(b"{\"id\":1,\"method\":\"Browser.getVersion\"}\0")
            .unwrap();
        to_browser.flush().unwrap();
        let answer = received.recv_timeout(ANSWER);
        let pid = launcher.id();
        let _ = Command::new("taskkill")
            .args(["/PID", &pid.to_string(), "/T", "/F"])
            .status();
        let _ = launcher.wait();
        match answer {
            Ok(frame) => Some(frame),
            Err(error) => {
                let log =
                    std::fs::read_to_string(profile.with_extension("log")).unwrap_or_default();
                panic!("no answer over the io pipes ({error}); browser stderr: {log}");
            }
        }
    }

    fn check(kind: Kind) {
        let Some(frame) = browser_version(kind) else {
            return;
        };
        println!("{}: io pipes answered: {frame}", kind.name());
        let start = frame.find("{\"id\":1").expect("a reply with id 1");
        assert!(frame[start..].contains("\"product\""), "{frame}");
    }

    #[test]
    fn real_chrome_answers_browser_get_version_over_remote_debugging_io_pipes() {
        check(Kind::Chrome);
    }

    #[test]
    fn real_edge_answers_browser_get_version_over_remote_debugging_io_pipes() {
        check(Kind::Edge);
    }
}
