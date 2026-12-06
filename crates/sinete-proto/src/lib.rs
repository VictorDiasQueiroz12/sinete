//! Internal gRPC contracts between the Sinete processes, generated from
//! `proto/` at build time with `tonic-prost-build` and `protox`.
//!
//! - [`sinete`] is package `sinete`: the [`sinete::vault_server::Vault`] service
//!   the vault implements and the [`sinete::vault_client::VaultClient`] the edge
//!   and console use.
//! - [`sinete::vault_admin_server::VaultAdmin`] is the operator service (unseal,
//!   import, revoke, KEK rotation). Its requests that carry secrets
//!   ([`sinete::UnsealRequest`], [`sinete::ImportPkcs12Request`]) print redacted
//!   `Debug` output.

/// Package `sinete`.
#[allow(
    missing_docs,
    unreachable_pub,
    clippy::all,
    clippy::pedantic,
    rust_2018_idioms
)]
pub mod sinete {
    include!(concat!(env!("OUT_DIR"), "/sinete.rs"));
}

impl std::fmt::Debug for sinete::UnsealRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("UnsealRequest { share: [REDACTED] }")
    }
}

impl std::fmt::Debug for sinete::ImportPkcs12Request {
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
    use super::sinete;

    #[test]
    fn secret_requests_have_redacted_debug() {
        let unseal = sinete::UnsealRequest {
            share: "sinete-share-1-deadbeef".into(),
        };
        assert!(!format!("{unseal:?}").contains("deadbeef"));
        let import = sinete::ImportPkcs12Request {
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
