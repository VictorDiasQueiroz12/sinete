use anyhow::Result;

use crate::settings::Config;

/// What a command does before it serves: the checks that span the file, then
/// one warning for each `[unsafe]` switch that its process reads. Returns the
/// warning lines it logged. Every arm of [`main`](crate::main) that starts a process calls
/// it with the process's own scope, and a test fails when one does not.
pub(super) fn before_start(config: &Config, scope: Scope) -> Result<Vec<String>> {
    config.check_listeners(scope)?;
    let lines = config.unsafe_warnings(scope);
    for line in &lines {
        tracing::warn!("{line}");
    }
    Ok(lines)
}

/// Which processes a command starts, for the checks that depend on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Scope {
    All,
    Vault,
    Edge,
    Console,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_process_start_warns_only_about_the_switches_it_reads() {
        let config = Config::parse(
            "[unsafe]\ndatabase_tls_disabled = true\nprivate_idp_addresses = true\n[console]",
        )
        .unwrap();
        let lines = |scope| before_start(&config, scope).unwrap();
        let vault = lines(Scope::Vault);
        assert_eq!(vault.len(), 2, "{vault:?}");
        for scope in [Scope::Edge, Scope::Console] {
            let lines = lines(scope);
            assert_eq!(lines.len(), 1, "{scope:?}: {lines:?}");
            assert!(
                lines[0].contains("unsafe.database_tls_disabled"),
                "{lines:?}"
            );
        }
        // The parent of `sinete all` reads neither; each child warns for itself.
        assert!(lines(Scope::All).is_empty());
        let off = Config::parse("[console]").unwrap();
        assert!(before_start(&off, Scope::Vault).unwrap().is_empty());
    }
}
