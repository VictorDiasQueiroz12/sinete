use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use rustls::RootCertStore;
use sinete_packs::apps::AppRegistry;

use super::chooser::ChoiceStore;
use super::deps::ProxyDeps;
use super::renegotiate::{RenegotiatingConnector, RoutingConnector};
use super::roots;
use super::server::{Proxy, State};
use super::upstream::{RustlsConnector, UpstreamConnector};
use crate::ca::{LeafCache, LeafIssuer};
use crate::identity::ClientAuth;
/// Builds a [`Proxy`].
pub struct ProxyBuilder {
    pub(super) apps: AppRegistry,
    pub(super) issuer: Arc<dyn LeafIssuer>,
    pub(super) deps: ProxyDeps,
    pub(super) client_auth: ClientAuth,
    pub(super) roots: Option<Arc<RootCertStore>>,
    pub(super) leaf_validity: Duration,
    pub(super) max_request_body: usize,
    pub(super) max_recorded_response_body: usize,
    pub(super) sign_timeout: Duration,
    pub(super) connect_timeout: Duration,
    pub(super) connect_overrides: HashMap<String, String>,
}

impl fmt::Debug for ProxyBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProxyBuilder")
            .field("apps", &self.apps.len())
            .field("client_auth", &self.client_auth)
            .finish_non_exhaustive()
    }
}

impl ProxyBuilder {
    /// Upstream trust anchors. Default: the compiled-in Mozilla roots.
    #[must_use]
    pub fn upstream_roots(mut self, roots: Arc<RootCertStore>) -> Self {
        self.roots = Some(roots);
        self
    }

    /// Lifetime of minted leaf certificates. Default: one day.
    #[must_use]
    pub fn leaf_validity(mut self, validity: Duration) -> Self {
        self.leaf_validity = validity;
        self
    }

    /// Largest request body buffered before forwarding. Default: 16 MiB.
    #[must_use]
    pub fn max_request_body(mut self, bytes: usize) -> Self {
        self.max_request_body = bytes;
        self
    }

    /// Largest part of a response body that is recorded. Default: 8 MiB.
    #[must_use]
    pub fn max_recorded_response_body(mut self, bytes: usize) -> Self {
        self.max_recorded_response_body = bytes;
        self
    }

    /// Time the vault has for each certificate lookup and signing call.
    #[must_use]
    pub fn sign_timeout(mut self, timeout: Duration) -> Self {
        self.sign_timeout = timeout;
        self
    }

    /// Time to connect and handshake with a portal.
    #[must_use]
    pub fn connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Dials `addr` for `host` when the host has no `connect_to` of its own
    /// (unlisted hosts in observation mode). For tests and split-horizon
    /// DNS; the portal certificate is still verified against `host`.
    #[must_use]
    pub fn connect_override(mut self, host: impl Into<String>, addr: impl Into<String>) -> Self {
        self.connect_overrides
            .insert(host.into().to_ascii_lowercase(), addr.into());
        self
    }

    /// Builds the proxy.
    #[must_use]
    pub fn build(self) -> Proxy {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let roots = self
            .roots
            .unwrap_or_else(|| Arc::new(roots::webpki_root_store()));
        let rustls: Arc<dyn UpstreamConnector> = Arc::new(RustlsConnector::new(
            Arc::clone(&provider),
            Arc::clone(&roots),
            self.connect_timeout,
        ));
        let renegotiating: Arc<dyn UpstreamConnector> = Arc::new(RenegotiatingConnector::new(
            Arc::clone(&provider),
            roots,
            self.connect_timeout,
        ));
        let connector = Arc::new(RoutingConnector::new(rustls, renegotiating));
        Proxy {
            state: Arc::new(State {
                apps: self.apps,
                leaves: LeafCache::new(self.issuer, self.leaf_validity),
                deps: self.deps,
                client_auth: self.client_auth,
                choices: ChoiceStore::new(),
                provider,
                connector,
                max_request_body: self.max_request_body,
                max_recorded_response_body: self.max_recorded_response_body,
                sign_timeout: self.sign_timeout,
                connect_overrides: self.connect_overrides,
            }),
            application_pack: None,
        }
    }
}
