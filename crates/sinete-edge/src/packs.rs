//! Country packs, now in `sinete-packs`. This module keeps the old paths and
//! adds the one function that needs the edge configuration.

use crate::apps::AppRegistry;
use crate::config::ProxyConfig;

pub use sinete_packs::packs::*;

/// Builds the registry from `[[edge.proxy.apps]]` plus every enabled pack
/// application.
///
/// # Errors
///
/// Fails if a pack cannot be loaded or applied, or the combined list is
/// invalid (for example the same host twice).
pub fn registry_from_config(config: &ProxyConfig) -> Result<AppRegistry, PackError> {
    registry_from_parts(&config.apps, &config.packs)
}
