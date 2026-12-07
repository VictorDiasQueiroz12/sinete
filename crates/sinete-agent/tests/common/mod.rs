//! Helpers shared by the integration tests of the live device flow.
// Each test binary uses some of these; test helpers may unwrap and panic.
#![allow(dead_code, clippy::unwrap_used, clippy::panic)]

use secrecy::ExposeSecret;
use sinete_agent::{
    ipc::protocol::{
        Event, ProxyCredential, Request as AgentRequest, Response as AgentResponse, StatusInfo,
    },
    portal::{EDGE_ALPN, Portal, TOKEN_PREFIX},
    service::{Handler, PortalHandler},
};
use sinete_agent_testkit::{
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

/// Asks the handler to open the portal and returns the proxy credentials.
pub(crate) async fn open(handler: &PortalHandler) -> ProxyCredential {
    let AgentResponse::PortalOpened(proxy) = handler.handle(AgentRequest::OpenPortal).await else {
        panic!("expected the proxy credentials");
    };
    proxy
}

/// What the proxy credential holds, as the `(user, password)` pair a
/// browser would send.
pub(crate) fn basic(proxy: &ProxyCredential) -> (String, String) {
    (
        proxy.username.clone(),
        proxy.password.expose_secret().to_owned(),
    )
}
