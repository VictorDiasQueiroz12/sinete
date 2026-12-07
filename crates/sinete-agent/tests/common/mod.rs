//! Helpers shared by the integration tests of the live device flow.
// Each test binary uses some of these; test helpers may unwrap and panic.
#![allow(dead_code, clippy::unwrap_used, clippy::panic)]

use sinete_agent::{
    ipc::protocol::{Event, Request as AgentRequest, Response as AgentResponse, StatusInfo},
    portal::{EDGE_ALPN, Portal, TOKEN_PREFIX},
    service::{Handler, PortalHandler},
};
use sinete_agent_testkit::{
    browser::{FakeBrowser, Proxy},
    lab::{Lab, LabSpec},
    wait,
};
use tokio::sync::broadcast;

/// The usual lab: the agent's own ALPN and token prefix.
pub(crate) fn spec() -> LabSpec {
    LabSpec::new(EDGE_ALPN, TOKEN_PREFIX)
}

/// The handler for the lab's `agent.toml`, with its event receiver.
pub(crate) fn handler(lab: &Lab) -> (PortalHandler, broadcast::Receiver<Event>) {
    handler_with(lab, lab.browser.path())
}

/// The handler for the lab's `agent.toml` that starts `browser`.
pub(crate) fn handler_with(
    lab: &Lab,
    browser: &std::path::Path,
) -> (PortalHandler, broadcast::Receiver<Event>) {
    let (events, received) = broadcast::channel(32);
    let handler = PortalHandler::new(
        Portal::load(&lab.config).unwrap(),
        Some(browser.to_path_buf()),
        events,
    );
    (handler, received)
}

/// The next event, within the patience of the tests.
pub(crate) async fn next(received: &mut broadcast::Receiver<Event>) -> Event {
    wait::bounded("an agent event", received.recv())
        .await
        .unwrap()
}

/// The status the handler reports.
pub(crate) async fn status(handler: &PortalHandler) -> StatusInfo {
    let AgentResponse::Status(status) = handler.handle(AgentRequest::Status).await else {
        panic!("expected a status reply");
    };
    status
}

/// Pairs the handler's device and waits for the login to complete.
pub(crate) async fn login(handler: &PortalHandler, received: &mut broadcast::Receiver<Event>) {
    assert!(matches!(
        handler.handle(AgentRequest::StartLogin).await,
        AgentResponse::LoginStarted(_)
    ));
    let event = next(received).await;
    assert!(matches!(event, Event::LoginCompleted(_)), "{event:?}");
}

/// Asks the handler to open the portal. The answer carries nothing secret.
pub(crate) async fn open_portal(handler: &PortalHandler) {
    let response = handler.handle(AgentRequest::OpenPortal).await;
    assert!(
        matches!(response, AgentResponse::PortalOpened),
        "expected the portal to open, got {response:?}"
    );
}

/// Asks the handler to open the portal and returns what the fake browser
/// learned from the agent over its control pipe: the proxy's address and
/// credential, as the `(user, password)` pair a browser would send. (Unix:
/// the fake answers the pipe there.)
pub(crate) async fn open(handler: &PortalHandler, browser: &FakeBrowser) -> Proxy {
    open_portal(handler).await;
    browser.proxy().await
}

/// The `(user, password)` pair of `proxy`.
pub(crate) fn basic(proxy: &Proxy) -> (String, String) {
    (proxy.username.clone(), proxy.password.clone())
}
