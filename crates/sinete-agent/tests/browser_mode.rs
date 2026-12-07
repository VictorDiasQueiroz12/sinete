//! Browser mode end to end: the agent starts a fake browser behind its
//! loopback proxy, and a client that talks to the proxy as the browser
//! would reaches the fake portal through the Edge. Runs on every operating
//! system, with a fake browser that is a Rust executable, not a script.
//!
//! The fake browser answers the agent's control pipe through `/dev/fd/3` and
//! `/dev/fd/4`, which exist on Unix only (a program cannot open a handle by
//! number on Windows without `unsafe`); real Chrome and Edge cover Windows
//! in `real_browser.rs`.
#![cfg(unix)]
// Test helpers outside `#[test]` functions may unwrap and panic too.
#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

mod common;

use std::{env, time::Duration};

use common::{basic, engine, handler, login, next, open, open_portal, spec, status};
use sinete_agent::{
    ipc::protocol::{Event, Request, Response, SessionEndReason},
    portal::{Availability, PROXY_USER, PortalEvent},
    service::Handler,
};
use sinete_agent_testkit::{
    browser::Behavior,
    browser_client::{self, Page},
    edge::Refusal,
    lab::Lab,
    logs,
    pki::PORTAL_HOST,
    secrets, wait,
};
use tokio::sync::{broadcast, mpsc};

fn assert_no_more_events(received: &mut broadcast::Receiver<Event>) {
    assert!(
        matches!(
            received.try_recv(),
            Err(broadcast::error::TryRecvError::Empty)
        ),
        "an event nobody expected"
    );
}

/// `own_ca` false: the discovery document names a portal CA that did not
/// sign the portal's certificate, which the browser is told to pin.
async fn launch_arguments(own_ca: bool) {
    let mut spec = spec();
    spec.wrong_portal_ca = !own_ca;
    let lab = Lab::start(spec).await;
    let (handler, mut received) = handler(&lab);
    login(&handler, &mut received).await;
    let proxy = open(&handler, &lab.browser).await;
    let started = lab.browser.started().await;

    let profile = started.profile();
    // A fresh directory under the temporary directory, named for the agent.
    assert_eq!(profile.parent(), Some(env::temp_dir().as_path()));
    assert!(
        profile
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("sinete-browser-")),
        "{}",
        profile.display()
    );
    assert!(profile.is_dir());

    let mut expected = vec![
        format!("--user-data-dir={}", profile.display()),
        "--no-first-run".to_owned(),
        "--disable-background-mode".to_owned(),
        "--disable-quic".to_owned(),
        "--proxy-bypass-list=<-loopback>".to_owned(),
        format!("--proxy-server=http://{}", proxy.address),
        "--remote-debugging-pipe".to_owned(),
    ];
    expected.push(format!(
        "--ignore-certificate-errors-spki-list={}",
        if own_ca {
            lab.pki.portal_ca_pin()
        } else {
            lab.pki.other_portal_ca_pin()
        }
    ));
    let (last, rest) = started.arguments.split_last().unwrap();
    // The control channel opens the portal, once it can answer the proxy.
    assert_eq!(*last, "about:blank", "a blank page comes last");
    let mut rest = rest.to_vec();
    rest.sort();
    expected.sort();
    assert_eq!(rest, expected, "{:?}", started.arguments);
    assert!(proxy.address.starts_with("127.0.0.1:"));

    // No credential anywhere on the command line, where other users of the
    // machine can read it.
    let mut secrets = lab.secrets();
    secrets.push(proxy.password.clone());
    secrets::assert_absent(
        "the browser's arguments",
        &started.arguments.join("\n"),
        &secrets,
    );
    assert!(
        started
            .arguments
            .iter()
            .any(|argument| argument.starts_with("--ignore-certificate-errors-spki-list="))
    );
    assert!(started.arguments.iter().all(|argument| {
        argument != "--ignore-certificate-errors" && !argument.starts_with("--proxy-pac")
    }));
    assert!(lab.browser.is_running());
}

#[tokio::test]
async fn the_launch_arguments_are_exactly_the_expected_set_with_the_ca_pinned() {
    launch_arguments(true).await;
}

#[tokio::test]
async fn the_launch_arguments_pin_the_portal_ca_the_discovery_document_names() {
    launch_arguments(false).await;
}

#[tokio::test]
async fn a_client_through_the_proxy_reaches_the_portal_and_refusals_never_reach_the_edge() {
    let lab = Lab::start(spec()).await;
    let (handler, mut received) = handler(&lab);
    login(&handler, &mut received).await;
    let proxy = open(&handler, &lab.browser).await;
    let address = proxy.address.as_str();
    let (user, password) = basic(&proxy);
    let good = Some((user.as_str(), password.as_str()));
    let target = format!("{PORTAL_HOST}:443");

    // Without the credential, or with a wrong one: 407 and a challenge.
    let reply = browser_client::connect(address, None, &target).await;
    assert_eq!(reply.status(), 407, "{}", reply.head);
    assert!(
        reply
            .header("proxy-authenticate")
            .is_some_and(|challenge| challenge.starts_with("Basic")),
        "{}",
        reply.head
    );
    let wrong = format!("{password}x");
    for credentials in [
        Some((user.as_str(), wrong.as_str())),
        Some(("other", password.as_str())),
    ] {
        let reply = browser_client::connect(address, credentials, &target).await;
        assert_eq!(reply.status(), 407, "{}", reply.head);
    }
    // Another host or port, even with the credential: 403.
    let other_port = format!("{PORTAL_HOST}:444");
    for other in ["other.example.test:443", other_port.as_str()] {
        let reply = browser_client::connect(address, good, other).await;
        assert_eq!(reply.status(), 403, "{}", reply.head);
    }
    // Anything but CONNECT, even with the credential: 403.
    let line = browser_client::send_raw(
        address,
        &format!(
            "GET http://{PORTAL_HOST}/ HTTP/1.1\r\nHost: {PORTAL_HOST}\r\n\
             Proxy-Authorization: Basic {}\r\n\r\n",
            base64_basic((user.as_str(), password.as_str()))
        ),
    )
    .await;
    assert!(line.starts_with("HTTP/1.1 403 "), "{line}");
    // None of these opened a connection to the Edge.
    assert_eq!(lab.edge.handshakes() + lab.edge.failed_handshakes(), 0);
    assert!(lab.edge.seen().is_empty());
    assert_eq!(lab.portal.connections(), 0);

    // With the credential the browser's TLS reaches the portal through the
    // tunnel and reads the page.
    let page = browser_client::fetch_page(address, good, lab.pki.portal_ca_pem())
        .await
        .unwrap_or_else(|reply| panic!("the proxy refused: {}", reply.head));
    assert_eq!(
        page,
        Page {
            status: 200,
            body: lab.portal.body().to_owned()
        }
    );
    let seen = lab.edge.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].target, target);
    assert_eq!(lab.portal.connections(), 1);
    let requests = lab.portal.requests();
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].path, "/");
    assert_no_more_events(&mut received);
}

fn base64_basic((user, password): (&str, &str)) -> String {
    use base64::{Engine, engine::general_purpose::STANDARD};
    STANDARD.encode(format!("{user}:{password}"))
}

#[tokio::test]
async fn closing_the_browser_ends_the_session_with_browser_closed_and_removes_the_profile() {
    let lab = Lab::start(spec()).await;
    let (handler, mut received) = handler(&lab);
    login(&handler, &mut received).await;
    open_portal(&handler).await;
    let started = lab.browser.started().await;
    let profile = started.profile();
    assert!(profile.is_dir() && status(&handler).await.edge_connected);

    lab.browser.quit(0);
    assert_eq!(
        next(&mut received).await,
        Event::SessionEnded {
            reason: SessionEndReason::BrowserClosed
        }
    );
    // The profile is gone before the app hears of it.
    assert!(!profile.exists());
    assert!(!lab.browser.is_running());
    // The device session stays open, the proxy is gone.
    let after = status(&handler).await;
    assert!(after.session.is_some() && !after.edge_connected);
    assert_no_more_events(&mut received);
}

/// How a browser session ends.
#[derive(Debug, Clone, Copy)]
enum Ending {
    /// The user closes the browser.
    Closed,
    /// The browser exits with a failure.
    Failed,
    /// The device session expires.
    Expired,
    /// The Edge marks a refused tunnel as an invalid session.
    Invalid,
    /// The handler goes away (the app quits).
    Dropped,
}

/// Runs a browser session to `ending` with a browser that keeps a file open
/// in its profile and, unless the handler is dropped, writes into the
/// profile after it is gone. Checks the browser is gone, the profile is
/// gone and the app heard the right reason once.
async fn ends_with_the_profile_removed(ending: Ending) {
    let mut spec = spec();
    spec.browser = Behavior {
        hold_profile_file: true,
        late_write: !matches!(ending, Ending::Dropped),
        ..Behavior::default()
    };
    if matches!(ending, Ending::Expired) {
        // Long enough for a slow runner to start the browser first.
        spec.session_ttl = Duration::from_secs(8);
    }
    let lab = Lab::start(spec).await;
    if matches!(ending, Ending::Invalid) {
        lab.edge.script([Refusal::SessionInvalid]);
    }
    let (handler, mut received) = handler(&lab);
    login(&handler, &mut received).await;
    open_portal(&handler).await;
    let started = lab.browser.started().await;
    let profile = started.profile();
    assert!(profile.join("Default").is_dir(), "the browser holds a file");

    let reason = match ending {
        Ending::Closed => {
            lab.browser.quit(0);
            Some(SessionEndReason::BrowserClosed)
        }
        Ending::Failed => {
            lab.browser.quit(3);
            Some(SessionEndReason::BrowserClosed)
        }
        Ending::Expired => Some(SessionEndReason::Expired),
        Ending::Invalid => {
            let proxy = lab.browser.proxy().await;
            let (user, password) = basic(&proxy);
            let reply = browser_client::connect(
                &proxy.address,
                Some((&user, &password)),
                &format!("{PORTAL_HOST}:443"),
            )
            .await;
            assert_eq!(reply.status(), 403);
            Some(SessionEndReason::Invalid)
        }
        Ending::Dropped => {
            drop(handler);
            None
        }
    };
    if let Some(reason) = reason {
        assert_eq!(next(&mut received).await, Event::SessionEnded { reason });
    }
    lab.browser.ended().await;
    if !matches!(ending, Ending::Dropped) {
        lab.browser.late_write().await;
    }
    wait::until("the profile directory to be gone", || !profile.exists()).await;
    // Nothing comes back after the helper's late write.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(!profile.exists(), "{ending:?}: the profile came back");
    if reason.is_some() {
        assert_no_more_events(&mut received);
    }
}

#[tokio::test]
async fn the_profile_is_removed_when_the_browser_is_closed_with_a_file_held_open() {
    ends_with_the_profile_removed(Ending::Closed).await;
}

#[tokio::test]
async fn the_profile_is_removed_when_the_browser_fails_with_a_file_held_open() {
    ends_with_the_profile_removed(Ending::Failed).await;
}

#[tokio::test]
async fn the_profile_is_removed_when_the_session_expires_with_a_file_held_open() {
    ends_with_the_profile_removed(Ending::Expired).await;
}

#[tokio::test]
async fn the_profile_is_removed_when_the_session_is_invalid_with_a_file_held_open() {
    ends_with_the_profile_removed(Ending::Invalid).await;
}

#[tokio::test]
async fn the_profile_is_removed_when_the_handler_is_dropped_with_a_file_held_open() {
    ends_with_the_profile_removed(Ending::Dropped).await;
}

#[tokio::test]
async fn session_expiry_kills_the_browser_and_is_reported_once() {
    let mut spec = spec();
    spec.session_ttl = Duration::from_secs(8);
    let lab = Lab::start(spec).await;
    let (handler, mut received) = handler(&lab);
    login(&handler, &mut received).await;
    open_portal(&handler).await;
    let started = lab.browser.started().await;
    assert!(lab.browser.is_running());

    assert_eq!(
        next(&mut received).await,
        Event::SessionEnded {
            reason: SessionEndReason::Expired
        }
    );
    lab.browser.ended().await;
    let profile = started.profile();
    wait::until("the profile directory to be gone", || !profile.exists()).await;
    let after = status(&handler).await;
    assert!(after.session.is_none() && !after.edge_connected);
    assert!(matches!(
        handler.handle(Request::OpenPortal).await,
        Response::Error(_)
    ));
    assert_no_more_events(&mut received);
}

#[tokio::test]
async fn the_proxy_password_the_token_and_the_verifier_appear_in_no_debug_event_or_log() {
    let logs = logs::capture();
    let lab = Lab::start(spec()).await;
    let (handler, mut received) = handler(&lab);
    let mut shown = vec![format!("{handler:?}")];
    let mut events = Vec::new();

    assert!(matches!(
        handler.handle(Request::StartLogin).await,
        Response::LoginStarted(_)
    ));
    events.push(next(&mut received).await);
    let proxy = open(&handler, &lab.browser).await;
    let (user, password) = basic(&proxy);
    assert_eq!(user, PROXY_USER);
    let started = lab.browser.started().await;
    let page = browser_client::fetch_page(
        &proxy.address,
        Some((&user, &password)),
        lab.pki.portal_ca_pem(),
    )
    .await
    .unwrap_or_else(|reply| panic!("the proxy refused: {}", reply.head));
    assert_eq!(page.body, lab.portal.body());
    shown.push(format!("{:?}", status(&handler).await));
    lab.browser.quit(0);
    events.push(next(&mut received).await);
    assert_eq!(
        events[1],
        Event::SessionEnded {
            reason: SessionEndReason::BrowserClosed
        }
    );
    for event in &events {
        shown.push(format!("{event:?}{event:#?}"));
    }
    shown.push(format!("{:?}{:?}", lab.edge.seen(), lab.portal.requests()));

    let shown = shown.join("\n");
    let mut secrets = lab.secrets();
    secrets.push(password);
    assert!(secrets.len() >= 3);
    secrets::assert_absent("a Debug text or an event", &shown, &secrets);
    secrets::assert_absent("the captured log lines", &logs.text(), &secrets);
    secrets::assert_absent(
        "the browser's arguments",
        &started.arguments.join("\n"),
        &secrets,
    );
    secrets::assert_absent("the page", &page.body, &secrets);
}

#[tokio::test]
async fn the_portal_engine_reports_the_browser_starting_and_closing_and_never_the_credential() {
    let lab = Lab::start(spec()).await;
    let portal = engine(&lab);
    let (events, mut received) = mpsc::unbounded_channel();
    let pairing = portal.start_pairing(&events).await.unwrap();
    let session = pairing.complete(&events).await.unwrap();
    let Availability::Portals(portals) = portal.portals(&session, &events).await.unwrap() else {
        panic!("the lab offers a portal");
    };
    while received.try_recv().is_ok() {}

    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    let browse = portal.browse(&session, &portals[0], lab.browser.path(), &events, async {
        let _ = stopped.await;
        Ok(())
    });
    tokio::pin!(browse);
    loop {
        tokio::select! {
            Some(event) = received.recv() => {
                if matches!(event, PortalEvent::BrowserStarted) {
                    break;
                }
            }
            result = &mut browse => panic!("browse ended early: {result:?}"),
        }
    }

    // What the browser learned from the engine over the pipe reads the page
    // while `browse` runs.
    let proxy = tokio::select! {
        proxy = lab.browser.proxy() => proxy,
        result = &mut browse => panic!("browse ended early: {result:?}"),
    };
    assert_eq!(proxy.username, PROXY_USER);
    assert!(proxy.address.starts_with("127.0.0.1:"));
    let client = async {
        browser_client::fetch_page(
            &proxy.address,
            Some((PROXY_USER, proxy.password.as_str())),
            lab.pki.portal_ca_pem(),
        )
        .await
    };
    tokio::pin!(client);
    let page = tokio::select! {
        page = &mut client => page,
        result = &mut browse => panic!("browse ended early: {result:?}"),
    };
    assert_eq!(page.unwrap().body, lab.portal.body());

    // The browser closing is what ends the engine, with the right event.
    lab.browser.quit(0);
    let result = browse.await;
    assert!(result.is_ok(), "{result:?}");
    drop(stop);
    let mut closed = false;
    while let Ok(event) = received.try_recv() {
        closed |= matches!(event, PortalEvent::BrowserClosed);
        secrets::assert_absent(
            "an event's Debug",
            &format!("{event:?}"),
            std::slice::from_ref(&proxy.password),
        );
    }
    assert!(closed, "BrowserClosed was not reported");
}

#[tokio::test]
async fn proxy_without_credentials_gets_407() {
    let lab = Lab::start(spec()).await;
    let (handler, mut received) = handler(&lab);
    login(&handler, &mut received).await;
    open_portal(&handler).await;
    let proxy = lab.browser.proxy().await;
    let target = format!("{PORTAL_HOST}:443");
    // The agent answers the browser's challenge only; any other client
    // gets the challenge and nothing reaches the Edge.
    let reply = browser_client::connect(&proxy.address, None, &target).await;
    assert_eq!(reply.status(), 407, "{}", reply.head);
    assert!(
        reply
            .header("proxy-authenticate")
            .is_some_and(|challenge| challenge.starts_with("Basic")),
        "{}",
        reply.head
    );
    assert!(lab.edge.seen().is_empty());
    assert_eq!(lab.portal.connections(), 0);
    assert_no_more_events(&mut received);
}

#[tokio::test]
async fn proxy_credential_is_not_in_arguments_events_or_ui_text() {
    let logs = logs::capture();
    let lab = Lab::start(spec()).await;
    let (handler, mut received) = handler(&lab);
    login(&handler, &mut received).await;
    let response = handler.handle(Request::OpenPortal).await;
    // The browser has the credential (it answered the challenge with it)...
    let proxy = lab.browser.proxy().await;
    let started = lab.browser.started().await;
    assert!(!proxy.password.is_empty());
    lab.browser.quit(0);
    let ended = next(&mut received).await;
    // ...and nothing the agent says, shows or logs holds it.
    let shown = format!(
        "{response:?}{response:#?}{ended:?}{ended:#?}{handler:?}{:?}{:?}",
        status(&handler).await,
        lab.browser.dir(),
    );
    let mut secrets = lab.secrets();
    secrets.push(proxy.password.clone());
    secrets::assert_absent("a reply, event or Debug text", &shown, &secrets);
    secrets::assert_absent(
        "the browser's arguments",
        &started.arguments.join("\n"),
        &secrets,
    );
    secrets::assert_absent("the captured log lines", &logs.text(), &secrets);
    // The reply is the bare acknowledgement of the start.
    assert!(matches!(response, Response::PortalOpened));
    assert_no_more_events(&mut received);
}
