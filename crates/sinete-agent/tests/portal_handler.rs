//! The live handler against a fake Console, a fake Edge and a fake portal on
//! loopback, on every operating system.
// Test helpers outside `#[test]` functions may unwrap and panic too.
#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]
// What only the browser test uses is unused where it is not built (Windows).
#![cfg_attr(not(unix), allow(unused_imports, dead_code))]

mod common;

use common::{handler, login, next, open, spec, status};
use sinete_agent::ipc::protocol::{
    ErrorCode, Event, Request as AgentRequest, Response as AgentResponse, SessionEndReason,
};
use sinete_agent::portal::TOKEN_PREFIX;
use sinete_agent::service::{Handler, PortalHandler};
use sinete_agent_testkit::{
    browser::Behavior,
    browser_client,
    console::USER_CODE,
    edge::{Outcome, Refusal},
    lab::Lab,
    pki::DEVICE_ID,
    secrets,
};

#[tokio::test]
async fn start_login_returns_the_console_code_and_reports_completion() {
    let lab = Lab::start(spec()).await;
    let (handler, mut received) = handler(&lab);

    let AgentResponse::Status(initial) = handler.handle(AgentRequest::Status).await else {
        panic!("expected a status reply");
    };
    assert!(initial.session.is_none() && !initial.edge_connected);
    assert!(matches!(
        handler.handle(AgentRequest::OpenPortal).await,
        AgentResponse::Error(error) if error.code == ErrorCode::NotLoggedIn
    ));
    // Without a configured browser the portal cannot be opened at all.
    let (events, _) = tokio::sync::broadcast::channel(1);
    let without_browser = PortalHandler::new(common::engine(&lab), None, events);
    assert!(matches!(
        without_browser.handle(AgentRequest::OpenPortal).await,
        AgentResponse::Error(error) if error.code == ErrorCode::Unsupported
    ));

    let AgentResponse::LoginStarted(flow) = handler.handle(AgentRequest::StartLogin).await else {
        panic!("expected the pairing code");
    };
    assert_eq!(flow.user_code, USER_CODE);
    assert_eq!(
        flow.verification_uri,
        format!("{}/devices", lab.console.origin())
    );
    assert!(flow.expires_in_secs > 0 && flow.expires_in_secs <= 300);
    let starts = lab.console.starts();
    assert_eq!(starts.len(), 1);
    // The request carries the public key and what the person compares, and
    // not the device id: the Vault derives that from the key.
    assert!(starts[0].get("device_id").is_none(), "{:?}", starts[0]);
    assert!(
        starts[0]["public_key"]
            .as_str()
            .is_some_and(|key| !key.is_empty())
    );
    assert!(
        starts[0]["device_name"]
            .as_str()
            .is_some_and(|name| !name.is_empty())
    );
    assert_eq!(starts[0]["os"], std::env::consts::OS);
    // A second request while the pairing is pending returns the same code.
    let AgentResponse::LoginStarted(again) = handler.handle(AgentRequest::StartLogin).await else {
        panic!("expected the pending pairing code");
    };
    assert_eq!(again.user_code, USER_CODE);
    assert_eq!(lab.console.starts().len(), 1);

    let event = next(&mut received).await;
    let Event::LoginCompleted(session) = event else {
        panic!("expected the login to complete, got {event:?}");
    };
    assert_eq!(session.device_id, DEVICE_ID);
    assert!(session.expires_in_secs > 0 && session.expires_in_secs <= 600);

    let paired = status(&handler).await;
    assert_eq!(paired.session.unwrap().device_id, DEVICE_ID);
    assert!(!paired.edge_connected);
    // The session token never reaches the app.
    let shown = format!("{:?}", handler.handle(AgentRequest::Status).await);
    assert!(!shown.contains(TOKEN_PREFIX), "{shown}");
    secrets::assert_absent("the status reply", &shown, &lab.secrets());
    // The Console saw the pairing from the right device and the Edge
    // nothing at all: logging in does not open a tunnel.
    assert!(lab.edge.seen().is_empty());
}

/// The Edge answers three successive `CONNECT`s with an ordinary refusal,
/// the MFA challenge and the invalid-session marker.
const REFUSALS: [Refusal; 3] = [
    Refusal::Status(403),
    Refusal::AssuranceRequired,
    Refusal::SessionInvalid,
];

// Unix only: the fake browser reaches the control pipe through /dev/fd.
#[cfg(unix)]
#[tokio::test]
async fn only_the_edge_invalid_session_marker_ends_the_session_and_closes_the_browser() {
    let mut spec = spec();
    // The browser has a helper that outlives it and writes into its
    // profile once it is gone.
    spec.browser = Behavior {
        late_write: true,
        ..Behavior::default()
    };
    let lab = Lab::start(spec).await;
    lab.edge.script(REFUSALS);
    let (handler, mut received) = handler(&lab);

    login(&handler, &mut received).await;
    let proxy = open(&handler, &lab.browser).await;
    let started = lab.browser.started().await;
    // The browser accepts the configured CA's key, in its own profile only.
    let pin = format!(
        "--ignore-certificate-errors-spki-list={}",
        lab.pki.portal_ca_pin()
    );
    assert_eq!(
        started
            .arguments
            .iter()
            .filter(|argument| argument.starts_with("--ignore-certificate-errors"))
            .collect::<Vec<_>>(),
        [&pin],
        "{:?}",
        started.arguments
    );
    let profile = started.profile();
    assert!(profile.is_dir() && lab.browser.is_running());
    let credentials = common::basic(&proxy);
    let basic = Some((credentials.0.as_str(), credentials.1.as_str()));
    let target = format!("{}:443", sinete_agent_testkit::pki::PORTAL_HOST);

    // An ordinary refusal, then the MFA challenge: the browser sees 403
    // both times and the session stays open. The challenge is the first
    // event, so the refusal before it emitted none.
    for _ in 0..2 {
        let reply = browser_client::connect(&proxy.address, basic, &target).await;
        assert_eq!(reply.status_line, "HTTP/1.1 403 Forbidden");
    }
    let event = next(&mut received).await;
    assert!(
        matches!(event, Event::AssuranceRequired { .. }),
        "{event:?}"
    );
    let open_now = status(&handler).await;
    assert!(open_now.session.is_some() && open_now.edge_connected);
    assert!(
        profile.is_dir() && lab.browser.is_running(),
        "a refusal keeps the browser"
    );

    // The marked refusal ends the session: the browser is closed and its
    // profile removed before the app hears of it, and it hears once.
    let reply = browser_client::connect(&proxy.address, basic, &target).await;
    assert_eq!(reply.status_line, "HTTP/1.1 403 Forbidden");
    assert_eq!(
        next(&mut received).await,
        Event::SessionEnded {
            reason: SessionEndReason::Invalid
        }
    );
    assert!(!lab.browser.is_running(), "the browser is closed");
    lab.browser.late_write().await;
    assert!(
        !profile.exists(),
        "the temporary profile is removed, including what a helper wrote late"
    );
    assert!(
        matches!(
            received.try_recv(),
            Err(tokio::sync::broadcast::error::TryRecvError::Empty)
        ),
        "the end is reported once"
    );
    let ended = status(&handler).await;
    assert!(ended.session.is_none() && !ended.edge_connected);
    assert!(matches!(
        handler.handle(AgentRequest::OpenPortal).await,
        AgentResponse::Error(error) if error.code == ErrorCode::NotLoggedIn
    ));

    // Each tunnel went to the configured portal with the paired session and
    // the device certificate, and the Edge refused each as scripted.
    let seen = lab.edge.seen();
    assert_eq!(seen.len(), REFUSALS.len());
    for (seen, refusal) in seen.iter().zip(REFUSALS) {
        assert_eq!(seen.target, target);
        assert_eq!(seen.device_id.as_deref(), Some(DEVICE_ID));
        assert_eq!(seen.outcome, Outcome::Scripted(refusal));
    }
    assert_eq!(lab.portal.connections(), 0);
}
