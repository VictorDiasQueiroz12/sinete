//! The allow-lists of the style ratchets in `style.rs`.
//!
//! Each table records today's violations of one rule, sorted by path. The test fails
//! when a file has more than its entry (clean the file, do not edit the list) and
//! when it has fewer (lower the entry, or remove it at zero), so a table only
//! ever shrinks and the diff of a cleanup pull request shows it.

/// Non-test `use` statements with a `::` inside their braces, per file.
pub(super) const NESTED_USE: &[(&str, usize)] = &[
    ("crates/sinete-vault/src/config.rs", 1),
    ("crates/sinete-vault/src/custody.rs", 3),
    ("crates/sinete-vault/src/custody/agent.rs", 2),
    ("crates/sinete-vault/src/custody/health.rs", 2),
    ("crates/sinete-vault/src/custody/http.rs", 3),
    ("crates/sinete-vault/src/custody/login_admin_http.rs", 3),
    ("crates/sinete-vault/src/custody/login_http.rs", 4),
    ("crates/sinete-vault/src/custody/login_pairing_http.rs", 6),
    ("crates/sinete-vault/src/custody/login_passkeys_http.rs", 4),
    ("crates/sinete-vault/src/custody/store.rs", 1),
    ("crates/sinete-vault/src/custody/tls.rs", 4),
    ("crates/sinete-vault/src/lib.rs", 3),
    ("crates/sinete-vault/src/login/admin.rs", 2),
    ("crates/sinete-vault/src/login/approval.rs", 3),
    ("crates/sinete-vault/src/login/fetch.rs", 2),
    ("crates/sinete-vault/src/login/mod.rs", 1),
    ("crates/sinete-vault/src/login/oidc.rs", 5),
    ("crates/sinete-vault/src/login/oidc/settings.rs", 1),
    ("crates/sinete-vault/src/login/pairing.rs", 2),
    ("crates/sinete-vault/src/login/passkeys.rs", 1),
    ("crates/sinete-vault/src/login/session.rs", 1),
    ("crates/sinete-vault/src/login/store.rs", 2),
    ("crates/sinete-vault/src/login/webauthn.rs", 2),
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
    ("crates/sinete-vault/src/custody.rs", 228),
    ("crates/sinete-vault/src/lib.rs", 95),
    ("crates/sinete-vault/src/login/mod.rs", 43),
    ("crates/sinete-vault/src/login/oidc.rs", 928),
    ("crates/sinete/src/main.rs", 216),
];

/// Glob imports other than `use super::*` in test code, per file.
pub(super) const GLOB_IMPORTS: &[(&str, usize)] = &[];

/// Calls of free functions imported by name, per file (see `bare_function_calls`).
pub(super) const BARE_CALLS: &[(&str, usize)] = &[
    ("crates/sinete-keys/src/a1/pkcs12.rs", 1),
    ("crates/sinete-portal/src/proxy/mod.rs", 1),
    ("crates/sinete-rc2-ffi/src/lib.rs", 6),
    ("crates/sinete-vault/src/custody/agent.rs", 1),
    ("crates/sinete-vault/src/custody/health.rs", 1),
    ("crates/sinete-vault/src/custody/http.rs", 11),
    ("crates/sinete-vault/src/custody/login_admin_http.rs", 3),
    ("crates/sinete-vault/src/custody/login_http.rs", 20),
    ("crates/sinete-vault/src/custody/login_pairing_http.rs", 10),
    ("crates/sinete-vault/src/custody/login_passkeys_http.rs", 14),
    ("crates/sinete-vault/src/custody/store.rs", 1),
    ("crates/sinete-vault/src/login/admin.rs", 1),
    ("crates/sinete-vault/src/login/approval.rs", 5),
    ("crates/sinete-vault/src/login/mod.rs", 1),
    ("crates/sinete-vault/src/login/oidc.rs", 5),
    ("crates/sinete-vault/src/login/oidc/settings.rs", 7),
    ("crates/sinete-vault/src/login/pairing.rs", 1),
    ("crates/sinete-vault/src/login/passkeys.rs", 2),
    ("crates/sinete-vault/src/login/prune.rs", 1),
    ("crates/sinete-vault/src/login/session.rs", 1),
    ("crates/sinete-vault/src/login/store.rs", 5),
    ("crates/sinete-vault/src/login/webauthn.rs", 2),
    ("crates/sinete-vault/src/pg.rs", 2),
    ("crates/sinete-vault/src/server.rs", 1),
    ("crates/sinete-vault/src/service.rs", 1),
    ("crates/sinete/src/main.rs", 1),
];

/// Uppercase hex literals in non-test code, per file.
pub(super) const UPPERCASE_HEX: &[(&str, usize)] = &[];
