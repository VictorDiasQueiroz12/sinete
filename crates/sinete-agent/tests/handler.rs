//! The live handler against a fake Console on loopback, on every operating
//! system.
// Test helpers outside `#[test]` functions may unwrap and panic too.
#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

mod common;

use common::{handler, next, spec, status};
use sinete_agent::ipc::protocol::{Event, Request as AgentRequest, Response as AgentResponse};
use sinete_agent::portal::TOKEN_PREFIX;
use sinete_agent::service::Handler;
use sinete_agent_testkit::{console::USER_CODE, lab::Lab, pki::DEVICE_ID, secrets};

#[tokio::test]
async fn start_login_returns_the_console_code_and_reports_completion() {
    let lab = Lab::start(spec()).await;
    let (handler, mut received) = handler(&lab);

    let AgentResponse::Status(initial) = handler.handle(AgentRequest::Status).await else {
        panic!("expected a status reply");
    };
    assert!(initial.session.is_none() && !initial.edge_connected);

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
}
