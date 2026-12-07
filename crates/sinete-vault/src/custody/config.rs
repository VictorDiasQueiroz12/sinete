//! The custody listener's settings and the check of its public origin.

use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;

use serde::Deserialize;
use url::Url;
use uuid::Uuid;

use crate::login::oidc::OidcFiles;
use crate::{AgentConfig, Installation};

/// Connections in the custody database pool unless configured otherwise.
const DEFAULT_DATABASE_MAX_CONNECTIONS: u32 = 10;
/// The largest accepted `database_max_connections`.
pub(crate) const MAX_DATABASE_MAX_CONNECTIONS: u32 = 100;

fn default_database_max_connections() -> u32 {
    DEFAULT_DATABASE_MAX_CONNECTIONS
}

/// Configuration for the vault's staged A1 import and removal listener, which
/// serves the installation's one public origin behind the gateway.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustodyConfig {
    /// Address for isolated HTTPS. With gRPC disabled, defaults to `vault.listen`.
    pub listen: Option<SocketAddr>,
    /// Optional HTTP endpoint for private orchestrator probes in gateway mode.
    /// This listener exposes only liveness and readiness.
    pub health_listen: Option<SocketAddr>,
    /// Private file containing the vault runtime's Postgres connection URL.
    pub database_url_file: PathBuf,
    /// CA certificate of the Postgres server. Defaults to system roots.
    pub database_ca_cert: Option<PathBuf>,
    /// Private mount containing this vault's 32-byte wrapping key.
    pub kek_path: PathBuf,
    /// Stable identifier for the provisioned wrapping key.
    pub kek_id: Uuid,
    /// PEM chain for this listener, with the leaf first.
    pub cert_path: PathBuf,
    /// PEM private key for this listener's certificate.
    pub key_path: PathBuf,
    /// PEM trust anchors for the gateway and console client certificates.
    /// The listener requires mTLS on every connection.
    pub gateway_client_ca: PathBuf,
    /// Exact application and host allowlist shared with the edge. Applies to
    /// custody signing over internal gRPC. Defaults to the shipped Brazil pack.
    pub application_pack: Option<PathBuf>,
    /// Pack applications the Vault signs for over internal gRPC, normally the
    /// same list the Edge and the console use. Defaults to every confirmed or
    /// active application in the pack. Every id must be in the pack, and none
    /// may repeat.
    pub application_ids: Option<Vec<String>>,
    /// Connections in the custody database pool, 1 to 100. Defaults to 10, the
    /// size of the Vault's other pool. Every page the console shows costs one
    /// session lookup on this pool once the console reads sessions from the
    /// Vault, so size it for that load (not measured yet).
    #[serde(default = "default_database_max_connections")]
    pub database_max_connections: u32,
    /// The top-level settings, copied in by [`crate::run`]. Never read from
    /// the `[vault.custody]` table.
    #[serde(skip)]
    pub installation: Installation,
    /// The `[vault.agent]` table, copied in by [`crate::run`]. Never read from
    /// the `[vault.custody]` table.
    #[serde(skip)]
    pub agent: Option<AgentConfig>,
}

impl CustodyConfig {
    /// The outbound-fetch policy the login code applies to identity-provider
    /// requests, from `unsafe.private_idp_addresses`.
    #[must_use]
    pub(crate) fn fetch_guard(&self) -> crate::login::fetch::FetchGuard {
        crate::login::fetch::FetchGuard::new(self.installation.private_idp_addresses)
    }

    /// The OIDC inputs, from the top-level `[login]` table; none, no login.
    pub(super) fn oidc_files(&self) -> Option<OidcFiles> {
        self.installation.login.as_ref().map(|login| OidcFiles {
            policy: login.policy_file.clone(),
            ca: login.ca_file.clone(),
        })
    }
}

/// Parses the canonical HTTPS origin of the installation: scheme, host and an
/// optional non-default port, nothing else.
pub(crate) fn parse_origin(value: &str) -> io::Result<Url> {
    let invalid = || io::Error::new(io::ErrorKind::InvalidInput, "invalid custody HTTPS origin");
    let url = Url::parse(value).map_err(|_| invalid())?;
    if url.scheme() != "https"
        || url.origin().ascii_serialization() != value
        || url.port() == Some(0)
    {
        return Err(invalid());
    }
    Ok(url)
}
