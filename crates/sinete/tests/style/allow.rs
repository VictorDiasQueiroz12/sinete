//! The allow-lists of the style ratchets in `style.rs`.
//!
//! Each table records today's violations of one rule, sorted by path. The test fails
//! when a file has more than its entry (clean the file, do not edit the list) and
//! when it has fewer (lower the entry, or remove it at zero), so a table only
//! ever shrinks and the diff of a cleanup pull request shows it.

/// Non-test `use` statements with a `::` inside their braces, per file.
pub(super) const NESTED_USE: &[(&str, usize)] = &[
    ("crates/sinete-db/src/custody_ledger.rs", 1),
    ("crates/sinete-db/src/custody_quorum.rs", 1),
    ("crates/sinete-db/src/custody_sso.rs", 1),
    ("crates/sinete-db/src/upgrade.rs", 1),
    ("crates/sinete-keys/src/a1/envelope.rs", 1),
    ("crates/sinete-keys/src/a1/login_key.rs", 3),
    ("crates/sinete-keys/src/a1/pkcs12.rs", 3),
    ("crates/sinete-keys/src/a1/pkcs12/compat.rs", 3),
    ("crates/sinete-packs/src/vault_hosts.rs", 1),
    ("crates/sinete-portal/src/lib.rs", 1),
    ("crates/sinete-rc2-ffi/src/lib.rs", 1),
    ("crates/sinete-site/src/approval_keys.rs", 3),
    ("crates/sinete-site/src/auth.rs", 3),
    ("crates/sinete-site/src/custody_gateway.rs", 2),
    ("crates/sinete-site/src/device_pair.rs", 2),
    ("crates/sinete-site/src/downloads.rs", 2),
    ("crates/sinete-site/src/history.rs", 2),
    ("crates/sinete-site/src/http.rs", 3),
    ("crates/sinete-site/src/inventory.rs", 2),
    ("crates/sinete-site/src/lib.rs", 1),
    ("crates/sinete-site/src/policy_admin.rs", 2),
    ("crates/sinete-site/src/release_catalog.rs", 2),
    ("crates/sinete-site/src/review.rs", 4),
    ("crates/sinete-site/src/review/actions.rs", 3),
    ("crates/sinete-site/src/review/apply.rs", 3),
    ("crates/sinete-site/src/session_source.rs", 2),
    ("crates/sinete-site/src/store.rs", 1),
    ("crates/sinete-site/src/tls.rs", 3),
    ("crates/sinete-site/src/ui.rs", 1),
    ("crates/sinete-site/src/usage.rs", 3),
    ("crates/sinete-site/src/usage/store.rs", 2),
    ("crates/sinete-site/src/usage/view.rs", 1),
    ("crates/sinete/src/admin.rs", 1),
];

/// Item lines defined in non-leaf modules, per file (see `item_lines`).
pub(super) const NON_LEAF_ITEM_LINES: &[(&str, usize)] = &[
    ("crates/sinete-agent-testkit/src/lib.rs", 8),
    ("crates/sinete-agent/src/ipc/mod.rs", 12),
    ("crates/sinete-agent/src/main.rs", 99),
    ("crates/sinete-agent/src/portal.rs", 364),
    ("crates/sinete-agent/src/service.rs", 237),
    ("crates/sinete-core/src/audit.rs", 153),
    ("crates/sinete-keys/src/a1.rs", 130),
    ("crates/sinete-keys/src/a1/pkcs12.rs", 173),
    ("crates/sinete-portal/src/lib.rs", 128),
    ("crates/sinete-portal/src/proxy/mod.rs", 944),
    ("crates/sinete-site/src/lib.rs", 138),
    ("crates/sinete-site/src/review.rs", 298),
    ("crates/sinete-site/src/usage.rs", 268),
    ("crates/sinete-tasks/src/lib.rs", 88),
    ("crates/sinete-tasks/src/s3/mod.rs", 197),
    ("crates/sinete-vault/src/custody.rs", 226),
    ("crates/sinete-vault/src/lib.rs", 95),
    ("crates/sinete-vault/src/login/mod.rs", 43),
    ("crates/sinete-vault/src/login/oidc.rs", 928),
    ("crates/sinete/src/main.rs", 216),
];

/// Glob imports other than `use super::*` in test code, per file.
pub(super) const GLOB_IMPORTS: &[(&str, usize)] = &[];

/// Calls of free functions imported by name, per file (see `bare_function_calls`).
pub(super) const BARE_CALLS: &[(&str, usize)] = &[
    ("crates/sinete-db/src/changes.rs", 3),
    ("crates/sinete-db/src/custody_quorum.rs", 2),
    ("crates/sinete-db/src/db.rs", 1),
    ("crates/sinete-db/src/export.rs", 7),
    ("crates/sinete-db/src/history.rs", 1),
    ("crates/sinete-keys/src/a1/pkcs12.rs", 1),
    ("crates/sinete-keys/src/a1/pkcs12/compat.rs", 1),
    ("crates/sinete-packs/src/packs.rs", 2),
    ("crates/sinete-portal/src/ca.rs", 1),
    ("crates/sinete-portal/src/grpc.rs", 1),
    ("crates/sinete-portal/src/ledger.rs", 3),
    ("crates/sinete-portal/src/proxy/chooser.rs", 9),
    ("crates/sinete-portal/src/proxy/mod.rs", 9),
    ("crates/sinete-portal/src/proxy/tee.rs", 1),
    ("crates/sinete-rc2-ffi/src/lib.rs", 6),
    ("crates/sinete-site/src/approval_keys.rs", 14),
    ("crates/sinete-site/src/auth.rs", 1),
    ("crates/sinete-site/src/device_pair.rs", 1),
    ("crates/sinete-site/src/downloads.rs", 4),
    ("crates/sinete-site/src/history.rs", 8),
    ("crates/sinete-site/src/http.rs", 3),
    ("crates/sinete-site/src/inventory.rs", 9),
    ("crates/sinete-site/src/policy_admin.rs", 3),
    ("crates/sinete-site/src/review.rs", 9),
    ("crates/sinete-site/src/review/actions.rs", 13),
    ("crates/sinete-site/src/review/apply.rs", 2),
    ("crates/sinete-site/src/session_source.rs", 8),
    ("crates/sinete-site/src/usage.rs", 3),
    ("crates/sinete-site/src/usage/store.rs", 5),
    ("crates/sinete-site/src/vault.rs", 1),
    ("crates/sinete-tasks/src/bundle.rs", 3),
    ("crates/sinete-tasks/src/export.rs", 11),
    ("crates/sinete-tasks/src/verify.rs", 3),
    ("crates/sinete-vault/src/login/oidc.rs", 4),
    ("crates/sinete/src/admin.rs", 3),
    ("crates/sinete/src/main.rs", 1),
];

/// Uppercase hex literals in non-test code, per file.
pub(super) const UPPERCASE_HEX: &[(&str, usize)] = &[];
