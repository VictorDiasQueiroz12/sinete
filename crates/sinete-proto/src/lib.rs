//! Internal gRPC contracts between the Sinete processes, generated from
//! `proto/` at build time with `tonic-prost-build` and `protox`.
//!
//! - [`v1`] is package `sinete.v1`: the [`v1::vault_server::Vault`] service
//!   the vault implements and the [`v1::vault_client::VaultClient`] the edge
//!   and console use.
//! - [`v1::vault_admin_server::VaultAdmin`] is the operator service (unseal,
//!   import, revoke, KEK rotation). Its requests that carry secrets
//!   ([`v1::UnsealRequest`], [`v1::ImportPkcs12Request`]) print redacted
//!   `Debug` output.

/// Package `sinete.v1`.
#[allow(
    missing_docs,
    unreachable_pub,
    clippy::all,
    clippy::pedantic,
    rust_2018_idioms
)]
pub mod v1 {
    include!(concat!(env!("OUT_DIR"), "/sinete.v1.rs"));
}

impl std::fmt::Debug for v1::UnsealRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UnsealRequest { share: [REDACTED] }")
    }
}

impl std::fmt::Debug for v1::ImportPkcs12Request {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ImportPkcs12Request")
            .field("pfx_len", &self.pfx.len())
            .field("groups", &self.groups)
            .field("operator", &self.operator)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::v1;

    #[test]
    fn secret_requests_have_redacted_debug() {
        let unseal = v1::UnsealRequest {
            share: "sinete-share-1-deadbeef".into(),
        };
        assert!(!format!("{unseal:?}").contains("deadbeef"));
        let import = v1::ImportPkcs12Request {
            pfx: b"PFXBYTES".to_vec(),
            password: "hunter2".into(),
            groups: vec!["company".into()],
            operator: "ops".into(),
        };
        let text = format!("{import:?}");
        assert!(!text.contains("hunter2"));
        assert!(!text.contains("PFXBYTES"));
        assert!(text.contains("company"));
    }
}
