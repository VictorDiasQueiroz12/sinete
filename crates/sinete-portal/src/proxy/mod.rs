//! The TLS proxy (proxy mode, ADR 0001).
//!
//! Flow for one browser tunnel:
//!
//! 1. The PC agent connects to the proxy listener over TLS with its device
//!    certificate ([`ClientAuth`](crate::identity::ClientAuth)); the device id comes from the
//!    certificate. Without a valid device certificate every `CONNECT` gets
//!    `403` with the [`block`] page.
//! 2. The browser (through the agent) sends `CONNECT host:port` with
//!    `Proxy-Authorization: Bearer <session token>`. No token: `407`; a
//!    token the [`SessionVerifier`](crate::identity::SessionVerifier) refuses: `403`; verifier down: `503`.
//!    Only configured application hosts are accepted ([`AppRegistry`](sinete_packs::apps::AppRegistry)),
//!    plus observed domains in observation mode ([`sinete_packs::apps`]); anything
//!    else gets `403` with the block page.
//! 3. The edge answers `200`, terminates the browser's TLS with a leaf for
//!    `host` minted by the company CA ([`LeafCache`](crate::ca::LeafCache)), and opens the
//!    session's recording ([`RequestRecorder::open_session`](crate::recorder::RequestRecorder::open_session)); if that
//!    fails, every request in the tunnel gets `503`.
//! 4. For each HTTP request the edge checks `Host`, resolves the client
//!    certificate (the vault's `ListAllowedCertificates`; with several, the
//!    [`chooser`] page) and **awaits the recorder** before any part of the
//!    request goes upstream. A recorder error means `503` and nothing is
//!    forwarded. The only traffic that can reach a portal earlier is the TLS
//!    handshake that finds out whether it asks for a client certificate: it
//!    carries no request data, is cached and is limited per device. The
//!    request body is not read here: it streams to the portal as the browser
//!    sends it, and only its bytes are counted.
//! 5. On the first forwarded request the edge connects to the real portal,
//!    verifying its certificate, and, if the portal requests a client
//!    certificate, has the vault sign the handshake ([`crate::signer`]).
//!    If the vault refuses, the browser gets the block page with the
//!    vault's reason, which says that nothing was signed or sent.
//! 6. The response streams back to the browser through a byte counter. When
//!    the body ends, one record with the status, the byte counts and the
//!    duration is written. No header, query string or body is ever recorded
//!    (decision record G13).
//!
//! Portals that ask for the certificate in a TLS 1.2 renegotiation (marked
//! `renegotiates` in the pack) are reached by [`renegotiate`].
//!
//! The edge speaks HTTP/1.1 on both sides for now.

pub mod block;
mod builder;
pub mod chooser;
mod connect;
mod deps;
mod error;
mod meter;
mod probe;
pub mod renegotiate;
mod request;
mod resolve;
mod response;
mod roots;
mod server;
mod tunnel;
pub mod upstream;

pub use self::builder::ProxyBuilder;
pub use self::deps::ProxyDeps;
pub use self::error::ProxyError;
pub use self::response::ProxyBody;
pub use self::roots::{pem_root_store, webpki_root_store};
pub use self::server::Proxy;
pub use renegotiate::{RenegotiatingConnector, RoutingConnector};
pub use upstream::{
    DEFAULT_CONNECT_TIMEOUT, RustlsConnector, UpstreamConnector, UpstreamError, UpstreamIo,
};
