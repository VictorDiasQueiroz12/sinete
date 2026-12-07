//! Helpers shared by the integration tests of the live device flow.
// Each test binary uses some of these; test helpers may unwrap and panic.
#![allow(dead_code, clippy::unwrap_used, clippy::panic)]

use sinete_agent::{
    ipc::protocol::{Event, Request as AgentRequest, Response as AgentResponse, StatusInfo},
    portal::{Portal, TOKEN_PREFIX},
    service::{Handler, PortalHandler},
};
use sinete_agent_testkit::{
    lab::{Lab, LabSpec},
    wait,
};
use tokio::sync::broadcast;

/// The usual lab: the agent's own token prefix.
pub(crate) fn spec() -> LabSpec {
    LabSpec::new(TOKEN_PREFIX)
}

/// The handler for the lab's Sinete, with its event receiver.
pub(crate) fn handler(lab: &Lab) -> (PortalHandler, broadcast::Receiver<Event>) {
    let (events, received) = broadcast::channel(32);
    (PortalHandler::new(engine(lab), events), received)
}

/// The engine for the lab's Sinete: its address, a data folder and the
/// lab's CA, and no file.
pub(crate) fn engine(lab: &Lab) -> Portal {
    Portal::open(lab.address(), lab.data_dir(), Some(lab.extra_ca())).unwrap()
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
