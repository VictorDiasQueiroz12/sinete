//! Helpers shared by the integration tests of the live device flow.
// Each test binary uses some of these; test helpers may unwrap and panic.
#![allow(dead_code, clippy::unwrap_used)]

use sinete_agent::portal::{Portal, TOKEN_PREFIX};
use sinete_agent_testkit::lab::{Lab, LabSpec};

/// The usual lab: the agent's own token prefix.
pub(crate) fn spec() -> LabSpec {
    LabSpec::new(TOKEN_PREFIX)
}

/// The engine for the lab's Sinete: its address, a data folder and the
/// lab's CA, and no file.
pub(crate) fn engine(lab: &Lab) -> Portal {
    Portal::open(lab.address(), lab.data_dir(), Some(lab.extra_ca())).unwrap()
}
