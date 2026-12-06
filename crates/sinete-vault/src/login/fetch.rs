//! The guard on the Vault's outbound requests to identity providers.
//!
//! The issuer URL comes from the operator's policy file, but the host it names
//! is outside the deployment's control, so a fetch must not become a way to
//! reach the metadata service or an internal address (threat T-ssrf-1). A
//! [`FetchGuard`] builds clients that:
//!
//! - speak only `https`, never to an IP literal;
//! - resolve a name once per request through a `GuardedResolver` that drops
//!   every refused address and connect only to what is left (no connection is
//!   kept for a later request, so each request resolves again and checks again);
//! - follow no redirect, accept no `Content-Encoding`, read at most a fixed
//!   number of bytes and give up after 3 s to connect and 5 s in total;
//! - write one log line per fetch with the host and the outcome, never the URL
//!   query, a header or the body.
//!
//! "Allow private addresses" is an operator setting of the process (see
//! [`crate::CustodyConfig::allow_private_addresses`]). It is never read from the
//! policy file, the database or tenant data. It lets loopback and private
//! addresses through, for a lab whose identity provider runs on a local host,
//! and nothing else: link-local (the metadata address), unspecified, multicast,
//! NAT64, 6to4 and reserved ranges stay refused.

use std::{
    error::Error as StdError,
    fmt,
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    time::Duration,
};

use reqwest::{
    Client, IntoUrl, RequestBuilder, StatusCode,
    dns::{Addrs, Name, Resolve, Resolving},
    header,
};
use url::Host;
use zeroize::Zeroizing;

type BoxError = Box<dyn StdError + Send + Sync>;

/// Result of a [`Lookup`]: the addresses a name resolves to.
pub(crate) type LookupFuture = Pin<Box<dyn Future<Output = io::Result<Vec<IpAddr>>> + Send>>;

/// Name resolution behind the guard. The system resolver is the production
/// implementation; tests supply their own to script the answers.
pub(crate) trait Lookup: Send + Sync {
    /// Resolves `host` to its addresses.
    fn lookup(&self, host: String) -> LookupFuture;
}

/// Resolves through the operating system.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SystemLookup;

/// Time the system lookup may take, inside the 3 s connect budget.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(2);

/// How many answers of a lookup the guard considers; the rest are ignored.
const MAX_ANSWERS: usize = 16;

impl Lookup for SystemLookup {
    fn lookup(&self, host: String) -> LookupFuture {
        Box::pin(async move {
            let answers =
                tokio::time::timeout(LOOKUP_TIMEOUT, tokio::net::lookup_host((host.as_str(), 0)))
                    .await
                    .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
            Ok(answers
                .map(|address| address.ip())
                .take(MAX_ANSWERS)
                .collect())
        })
    }
}

/// The kind of range an address falls in when the guard refuses it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AddressClass {
    /// `127.0.0.0/8` and `::1`.
    Loopback,
    /// `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, CGNAT `100.64.0.0/10`
    /// and IPv6 unique-local `fc00::/7`.
    Private,
    /// `169.254.0.0/16` (includes the metadata address) and `fe80::/10`.
    LinkLocal,
    /// `0.0.0.0/8` and `::`.
    Unspecified,
    /// `224.0.0.0/4` and `ff00::/8`.
    Multicast,
    /// NAT64 (`64:ff9b::/96`, `64:ff9b:1::/48`), 6to4 (`2002::/16`), SIIT
    /// (`::ffff:0:0:0/96`) and Teredo (`2001::/32`), which carry an IPv4
    /// address the guard cannot vouch for.
    Transition,
    /// `240.0.0.0/4` (includes broadcast), the IPv4 special-purpose ranges
    /// `192.0.0.0/24`, `192.0.2.0/24`, `192.88.99.0/24`, `198.18.0.0/15`,
    /// `198.51.100.0/24` and `203.0.113.0/24`, IPv6 site-local `fec0::/10`,
    /// documentation `2001:db8::/32`, discard `100::/64` and the deprecated
    /// IPv4-compatible `::/96`.
    Reserved,
}

/// Returns why `address` is refused, or `None` if it is an ordinary public
/// address. An IPv4-mapped IPv6 address (`::ffff:0:0/96`) is judged as the
/// IPv4 address it carries.
#[must_use]
pub(crate) fn refused_class(address: IpAddr) -> Option<AddressClass> {
    match address {
        IpAddr::V4(address) => classify_v4(address),
        IpAddr::V6(address) => classify_v6(address),
    }
}

/// Whether the guard lets a connection to `address` through. With
/// `allow_private` the loopback and private classes pass; every other refused
/// class stays refused.
#[must_use]
pub(crate) fn address_allowed(address: IpAddr, allow_private: bool) -> bool {
    match refused_class(address) {
        None => true,
        Some(AddressClass::Loopback | AddressClass::Private) => allow_private,
        Some(_) => false,
    }
}

fn classify_v4(address: Ipv4Addr) -> Option<AddressClass> {
    let [first, second, third, _] = address.octets();
    match (first, second, third) {
        (0, _, _) => Some(AddressClass::Unspecified),
        (127, _, _) => Some(AddressClass::Loopback),
        (10, _, _) | (172, 16..=31, _) | (192, 168, _) | (100, 64..=127, _) => {
            Some(AddressClass::Private)
        }
        (169, 254, _) => Some(AddressClass::LinkLocal),
        (224..=239, _, _) => Some(AddressClass::Multicast),
        (240..=255, _, _)
        | (192, 0, 0 | 2)
        | (192, 88, 99)
        | (198, 18 | 19, _)
        | (198, 51, 100)
        | (203, 0, 113) => Some(AddressClass::Reserved),
        _ => None,
    }
}

fn classify_v6(address: Ipv6Addr) -> Option<AddressClass> {
    if let Some(mapped) = address.to_ipv4_mapped() {
        return classify_v4(mapped);
    }
    let segments = address.segments();
    let first = segments[0];
    // SIIT, `::ffff:0:a.b.c.d`: an IPv4 address translated into IPv6.
    if segments[..4].iter().all(|segment| *segment == 0)
        && segments[4] == 0xffff
        && segments[5] == 0
    {
        return Some(AddressClass::Transition);
    }
    if segments[..6].iter().all(|segment| *segment == 0) {
        return Some(if address == Ipv6Addr::UNSPECIFIED {
            AddressClass::Unspecified
        } else if address == Ipv6Addr::LOCALHOST {
            AddressClass::Loopback
        } else {
            AddressClass::Reserved
        });
    }
    if first == 0x0064
        && segments[1] == 0xff9b
        && (segments[2..6].iter().all(|segment| *segment == 0) || segments[2] == 1)
    {
        return Some(AddressClass::Transition);
    }
    if first == 0x2001 && segments[1] == 0 {
        return Some(AddressClass::Transition);
    }
    if (first == 0x2001 && segments[1] == 0x0db8)
        || (first == 0x0100 && segments[1..4].iter().all(|segment| *segment == 0))
    {
        return Some(AddressClass::Reserved);
    }
    match first {
        0x2002 => Some(AddressClass::Transition),
        _ if first & 0xffc0 == 0xfe80 => Some(AddressClass::LinkLocal),
        _ if first & 0xffc0 == 0xfec0 => Some(AddressClass::Reserved),
        _ if first & 0xfe00 == 0xfc00 => Some(AddressClass::Private),
        _ if first >> 8 == 0xff => Some(AddressClass::Multicast),
        _ => None,
    }
}

/// How one fetch ended, as written to the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Outcome {
    /// The response was read within its limits.
    Allowed,
    /// The URL was not `https`.
    RefusedScheme,
    /// The URL host was an IP literal.
    RefusedLiteral,
    /// Every address the name resolved to was refused.
    RefusedAddress,
    /// The server answered with a redirect.
    RefusedRedirect,
    /// The response was larger than the limit.
    RefusedSize,
    /// Anything else: lookup, connection, TLS, timeout, status, encoding.
    Error,
    /// The caller dropped the fetch before it finished.
    Cancelled,
}

impl Outcome {
    /// The fixed label written to the log.
    #[must_use]
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Allowed => "allowed",
            Self::RefusedScheme => "refused_scheme",
            Self::RefusedLiteral => "refused_literal",
            Self::RefusedAddress => "refused_address",
            Self::RefusedRedirect => "refused_redirect",
            Self::RefusedSize => "refused_size",
            Self::Error => "error",
            Self::Cancelled => "cancelled",
        }
    }
}

/// Why a fetch failed. Messages are fixed and carry no response data.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub(crate) enum FetchError {
    /// The URL was not `https`.
    #[error("only https is allowed")]
    Scheme,
    /// The URL host was an IP literal.
    #[error("an IP literal host is not allowed")]
    Literal,
    /// The name resolved only to refused addresses.
    #[error("the host resolves only to refused addresses")]
    Address,
    /// The server answered with a redirect.
    #[error("redirects are not followed")]
    Redirect,
    /// The response was larger than the limit.
    #[error("the response is too large")]
    Size,
    /// The status was not 200 or the response was encoded.
    #[error("unexpected response status or encoding")]
    Response,
    /// The request could not be built or sent, or the body could not be read.
    #[error("the request failed")]
    Transport,
    /// The configured CA bundle holds no usable certificate.
    #[error("invalid CA bundle")]
    InvalidCa,
    /// The HTTP client could not be built.
    #[error("cannot build the HTTP client")]
    Client,
}

impl FetchError {
    /// The log label for this failure.
    #[must_use]
    pub(crate) fn outcome(&self) -> Outcome {
        match self {
            Self::Scheme => Outcome::RefusedScheme,
            Self::Literal => Outcome::RefusedLiteral,
            Self::Address => Outcome::RefusedAddress,
            Self::Redirect => Outcome::RefusedRedirect,
            Self::Size => Outcome::RefusedSize,
            Self::Response | Self::Transport | Self::InvalidCa | Self::Client => Outcome::Error,
        }
    }
}

/// Raised by the resolver when no answer survives the address rules.
#[derive(Debug)]
struct RefusedAddress;

impl fmt::Display for RefusedAddress {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("every resolved address is refused")
    }
}

impl StdError for RefusedAddress {}

/// Raised by the resolver when the lookup itself fails.
#[derive(Debug)]
struct LookupFailed;

impl fmt::Display for LookupFailed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("name lookup failed")
    }
}

impl StdError for LookupFailed {}

/// The resolver the guarded clients use: one lookup per call, refused answers
/// dropped, an error if nothing remains.
struct GuardedResolver {
    lookup: Arc<dyn Lookup>,
    allow_private: bool,
}

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let lookup = Arc::clone(&self.lookup);
        let host = name.as_str().to_owned();
        let allow_private = self.allow_private;
        Box::pin(async move {
            allowed_answers(lookup.as_ref(), host, allow_private)
                .await
                .map(|addresses| {
                    Box::new(
                        addresses
                            .into_iter()
                            .map(|address| SocketAddr::new(address, 0)),
                    ) as Addrs
                })
        })
    }
}

async fn allowed_answers(
    lookup: &dyn Lookup,
    host: String,
    allow_private: bool,
) -> Result<Vec<IpAddr>, BoxError> {
    let answers = lookup
        .lookup(host)
        .await
        .map_err(|_| Box::new(LookupFailed) as BoxError)?;
    let allowed: Vec<IpAddr> = answers
        .into_iter()
        .take(MAX_ANSWERS)
        .filter(|address| address_allowed(*address, allow_private))
        .collect();
    if allowed.is_empty() {
        return Err(Box::new(RefusedAddress));
    }
    Ok(allowed)
}

/// The operator's outbound-fetch policy and the lookup it applies to.
#[derive(Clone)]
pub(crate) struct FetchGuard {
    lookup: Arc<dyn Lookup>,
    allow_private: bool,
}

impl fmt::Debug for FetchGuard {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FetchGuard")
            .field("allow_private_addresses", &self.allow_private)
            .finish_non_exhaustive()
    }
}

impl FetchGuard {
    /// A guard that resolves through the operating system.
    #[must_use]
    pub(crate) fn new(allow_private_addresses: bool) -> Self {
        Self::with_lookup(Arc::new(SystemLookup), allow_private_addresses)
    }

    /// A guard over another lookup (tests script the answers).
    #[must_use]
    pub(crate) fn with_lookup(lookup: Arc<dyn Lookup>, allow_private_addresses: bool) -> Self {
        Self {
            lookup,
            allow_private: allow_private_addresses,
        }
    }

    /// Whether loopback and private addresses pass.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn allow_private_addresses(&self) -> bool {
        self.allow_private
    }

    /// Builds a client under the rules of this module, optionally trusting only
    /// the certificates of `ca_pem`.
    ///
    /// # Errors
    ///
    /// [`FetchError::InvalidCa`] if the bundle is unparsable or empty,
    /// [`FetchError::Client`] if the client cannot be built.
    pub(crate) fn client(&self, ca_pem: Option<&[u8]>) -> Result<GuardedClient, FetchError> {
        let mut http = Client::builder()
            .tls_backend_rustls()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            // A kept-alive connection would carry a later request to an address
            // that request never checked.
            .pool_max_idle_per_host(0)
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(TOTAL_TIMEOUT)
            .dns_resolver(GuardedResolver {
                lookup: Arc::clone(&self.lookup),
                allow_private: self.allow_private,
            });
        if let Some(pem) = ca_pem {
            let certs =
                reqwest::Certificate::from_pem_bundle(pem).map_err(|_| FetchError::InvalidCa)?;
            if certs.is_empty() {
                return Err(FetchError::InvalidCa);
            }
            http = http.tls_certs_only(certs);
        }
        let client = http.build().map_err(|_| FetchError::Client)?;
        Ok(GuardedClient { client })
    }
}

/// Time allowed to establish a connection.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// Time allowed for a whole request, body included.
pub(crate) const TOTAL_TIMEOUT: Duration = Duration::from_secs(5);

/// An HTTP client that only sends requests through the guard.
#[derive(Clone)]
pub(crate) struct GuardedClient {
    client: Client,
}

impl GuardedClient {
    /// Starts a `GET` request.
    pub(crate) fn get(&self, url: impl IntoUrl) -> RequestBuilder {
        self.client.get(url)
    }

    /// Starts a `POST` request.
    pub(crate) fn post(&self, url: impl IntoUrl) -> RequestBuilder {
        self.client.post(url)
    }

    /// Sends `request` and reads a `200` response of at most `limit` bytes, with
    /// no `Content-Encoding`. Writes one log line with the host and the
    /// outcome, whatever the result.
    ///
    /// # Errors
    ///
    /// A [`FetchError`] naming the first rule the request or response broke.
    pub(crate) async fn fetch(
        &self,
        request: RequestBuilder,
        limit: usize,
    ) -> Result<Zeroizing<Vec<u8>>, FetchError> {
        let Ok(request) = request.build() else {
            tracing::info!(host = "", outcome = %Outcome::Error.as_str(), "oidc fetch");
            return Err(FetchError::Transport);
        };
        let mut line = FetchLine {
            host: request.url().host_str().unwrap_or_default().to_owned(),
            outcome: Outcome::Cancelled,
        };
        let result = self.send(request, limit).await;
        line.outcome = result
            .as_ref()
            .map_or_else(FetchError::outcome, |_| Outcome::Allowed);
        result
    }

    async fn send(
        &self,
        request: reqwest::Request,
        limit: usize,
    ) -> Result<Zeroizing<Vec<u8>>, FetchError> {
        if request.url().scheme() != "https" {
            return Err(FetchError::Scheme);
        }
        if !matches!(request.url().host(), Some(Host::Domain(_))) {
            return Err(FetchError::Literal);
        }
        let mut response = self
            .client
            .execute(request)
            .await
            .map_err(|error| classify(&error))?;
        let status = response.status();
        if status.is_redirection() {
            return Err(FetchError::Redirect);
        }
        if status != StatusCode::OK || response.headers().contains_key(header::CONTENT_ENCODING) {
            return Err(FetchError::Response);
        }
        if response
            .content_length()
            .is_some_and(|length| length > limit as u64)
        {
            return Err(FetchError::Size);
        }
        let mut body = Zeroizing::new(Vec::with_capacity(limit));
        while let Some(chunk) = response.chunk().await.map_err(|error| classify(&error))? {
            if chunk.len() > limit - body.len() {
                return Err(FetchError::Size);
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
}

/// The log line of one fetch. It is written when the value is dropped, so a
/// fetch whose future the caller drops still leaves exactly one line, with the
/// outcome `cancelled`.
struct FetchLine {
    host: String,
    outcome: Outcome,
}

impl Drop for FetchLine {
    fn drop(&mut self) {
        tracing::info!(host = %self.host, outcome = %self.outcome.as_str(), "oidc fetch");
    }
}

/// Tells a refusal by the resolver from any other transport error by walking
/// the error's causes.
fn classify(error: &reqwest::Error) -> FetchError {
    let mut cause: Option<&(dyn StdError + 'static)> = Some(error);
    while let Some(current) = cause {
        if current.downcast_ref::<RefusedAddress>().is_some() {
            return FetchError::Address;
        }
        cause = current.source();
    }
    FetchError::Transport
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        io::Write,
        sync::{
            Mutex,
            atomic::{AtomicUsize, Ordering},
        },
    };

    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use rustls::{ServerConfig, crypto::aws_lc_rs, pki_types::PrivateKeyDer};
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };
    use tokio_rustls::TlsAcceptor;
    use tracing_subscriber::fmt::MakeWriter;

    use super::*;

    const LIMIT: usize = 1024;
    const HOST: &str = "idp.example.test";
    const PUBLIC: &str = "93.184.216.34";
    const LOOPBACK: &str = "127.0.0.1";

    /// An `http` URL, made by changing the scheme of an `https` one.
    fn plain_http(url: &str) -> reqwest::Url {
        let mut url = reqwest::Url::parse(url).unwrap();
        url.set_scheme("http").unwrap();
        url
    }

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// A lookup that returns scripted answers, one per call, repeating the last,
    /// and counts its calls.
    struct Scripted {
        answers: Vec<Vec<IpAddr>>,
        calls: AtomicUsize,
        hosts: Mutex<Vec<String>>,
    }

    impl Scripted {
        fn new(answers: &[&[&str]]) -> Arc<Self> {
            Arc::new(Self {
                answers: answers
                    .iter()
                    .map(|answer| answer.iter().map(|text| ip(text)).collect())
                    .collect(),
                calls: AtomicUsize::new(0),
                hosts: Mutex::new(Vec::new()),
            })
        }

        fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl Lookup for Scripted {
        fn lookup(&self, host: String) -> LookupFuture {
            let call = self.calls.fetch_add(1, Ordering::SeqCst);
            self.hosts.lock().unwrap().push(host);
            let answer = self.answers[call.min(self.answers.len() - 1)].clone();
            Box::pin(async move { Ok(answer) })
        }
    }

    #[test]
    fn address_rule_table_covers_every_refused_range_and_its_mapped_forms() {
        use AddressClass::{
            LinkLocal, Loopback, Multicast, Private, Reserved, Transition, Unspecified,
        };
        let refused = [
            ("127.0.0.1", Loopback),
            ("127.255.255.254", Loopback),
            ("::1", Loopback),
            ("::ffff:127.0.0.1", Loopback),
            ("0.0.0.0", Unspecified),
            ("0.1.2.3", Unspecified),
            ("0.255.255.255", Unspecified),
            ("::", Unspecified),
            ("::ffff:0.1.2.3", Unspecified),
            ("::ffff:192.0.2.1", Reserved),
            ("169.254.169.254", LinkLocal),
            ("169.254.0.1", LinkLocal),
            ("::ffff:169.254.169.254", LinkLocal),
            ("fe80::1", LinkLocal),
            ("febf::1", LinkLocal),
            ("10.0.0.1", Private),
            ("10.255.255.255", Private),
            ("::ffff:10.0.0.1", Private),
            ("172.16.0.1", Private),
            ("172.31.255.255", Private),
            ("192.168.1.1", Private),
            ("::ffff:192.168.1.1", Private),
            ("100.64.0.1", Private),
            ("100.127.255.255", Private),
            ("::ffff:100.64.0.1", Private),
            ("fc00::1", Private),
            ("fd00::1", Private),
            ("fdff::1", Private),
            ("224.0.0.1", Multicast),
            ("239.255.255.255", Multicast),
            ("::ffff:224.0.0.1", Multicast),
            ("ff00::", Multicast),
            ("ff02::1", Multicast),
            ("64:ff9b::c0a8:0101", Transition),
            ("64:ff9b::808:808", Transition),
            ("64:ff9b:1::1", Transition),
            ("64:ff9b:1:ffff::1", Transition),
            ("2002:c0a8:0101::1", Transition),
            ("2002:808:808::1", Transition),
            ("::ffff:0:127.0.0.1", Transition),
            ("::ffff:0:10.0.0.1", Transition),
            ("2001::1", Transition),
            ("2001:0:4136:e378:8000:63bf:3fff:fdd2", Transition),
            ("2001:0:ffff:ffff:ffff:ffff:ffff:ffff", Transition),
            ("192.0.0.1", Reserved),
            ("192.0.0.255", Reserved),
            ("192.0.2.1", Reserved),
            ("192.88.99.1", Reserved),
            ("198.18.0.1", Reserved),
            ("198.19.255.255", Reserved),
            ("198.51.100.1", Reserved),
            ("203.0.113.1", Reserved),
            ("2001:db8::1", Reserved),
            ("2001:db8:ffff::1", Reserved),
            ("100::1", Reserved),
            ("100::ffff:1", Reserved),
            ("240.0.0.1", Reserved),
            ("255.255.255.255", Reserved),
            ("fec0::1", Reserved),
            ("::127.0.0.1", Reserved),
        ];
        for (text, class) in refused {
            let address = ip(text);
            assert_eq!(refused_class(address), Some(class), "{text}");
            assert!(!address_allowed(address, false), "{text}");
            assert_eq!(
                address_allowed(address, true),
                matches!(class, Loopback | Private),
                "{text} with private addresses allowed"
            );
        }
    }

    #[test]
    fn neighbours_of_the_refused_ranges_and_public_addresses_pass() {
        for text in [
            PUBLIC,
            "8.8.8.8",
            "11.0.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "169.253.255.255",
            "169.255.0.1",
            "192.167.1.1",
            "192.169.1.1",
            "223.255.255.255",
            "::ffff:8.8.8.8",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "64:ff9a::1",
            "64:ff9c::1",
            "64:ff9b:2::1",
            "2003::1",
            "2001:1::1",
            "2001:4860::1",
            "2001:db7::1",
            "2001:db9::1",
            "::fffe:0:808:808",
            "100:0:0:1::1",
            "101::1",
            "192.0.1.1",
            "192.0.3.1",
            "192.88.98.1",
            "192.88.100.1",
            "198.17.255.255",
            "198.20.0.1",
            "198.51.99.1",
            "198.51.101.1",
            "203.0.112.1",
            "203.0.114.1",
            "fbff::1",
            "fe00::1",
        ] {
            let address = ip(text);
            assert_eq!(refused_class(address), None, "{text}");
            assert!(address_allowed(address, false), "{text}");
        }
    }

    #[tokio::test]
    async fn resolver_keeps_only_allowed_answers_and_fails_when_none_remain() {
        let mixed = Scripted::new(&[&[LOOPBACK, PUBLIC, "10.0.0.1"]]);
        let resolver = GuardedResolver {
            lookup: mixed.clone(),
            allow_private: false,
        };
        let name: Name = HOST.parse().ok().unwrap();
        let addresses: Vec<SocketAddr> = resolver.resolve(name).await.unwrap().collect();
        assert_eq!(addresses, vec![SocketAddr::new(ip(PUBLIC), 0)]);
        assert_eq!(mixed.calls(), 1);
        assert_eq!(mixed.hosts.lock().unwrap().as_slice(), [HOST]);

        let refused = Scripted::new(&[&[LOOPBACK, "169.254.169.254", "::ffff:10.0.0.1"]]);
        let resolver = GuardedResolver {
            lookup: refused,
            allow_private: false,
        };
        let name: Name = HOST.parse().ok().unwrap();
        let error = resolver.resolve(name).await.err().unwrap();
        assert!(error.downcast_ref::<RefusedAddress>().is_some());

        let empty = Scripted::new(&[&[]]);
        let resolver = GuardedResolver {
            lookup: empty,
            allow_private: true,
        };
        let name: Name = HOST.parse().ok().unwrap();
        assert!(resolver.resolve(name).await.is_err());
    }

    #[tokio::test]
    async fn dns_rebinding_the_second_answer_is_checked_on_its_own() {
        let lookup = Scripted::new(&[&[PUBLIC], &[LOOPBACK]]);
        let resolver = GuardedResolver {
            lookup: lookup.clone(),
            allow_private: false,
        };
        let first: Name = HOST.parse().ok().unwrap();
        let first: Vec<SocketAddr> = resolver.resolve(first).await.unwrap().collect();
        assert_eq!(first, vec![SocketAddr::new(ip(PUBLIC), 0)]);

        let second: Name = HOST.parse().ok().unwrap();
        let second = resolver.resolve(second).await.err().unwrap();
        assert!(second.downcast_ref::<RefusedAddress>().is_some());
        assert_eq!(lookup.calls(), 2);
    }

    #[tokio::test]
    async fn only_the_first_answers_of_a_lookup_are_considered() {
        let many: Vec<String> = (0..20).map(|n| format!("93.184.216.{n}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        let resolver = GuardedResolver {
            lookup: Scripted::new(&[many.as_slice()]),
            allow_private: false,
        };
        let name: Name = HOST.parse().ok().unwrap();
        let kept: Vec<SocketAddr> = resolver.resolve(name).await.unwrap().collect();
        assert_eq!(kept.len(), MAX_ANSWERS);

        // A public address past the cap does not rescue a refused answer.
        let mut hidden = vec![LOOPBACK; MAX_ANSWERS];
        hidden.push(PUBLIC);
        let resolver = GuardedResolver {
            lookup: Scripted::new(&[hidden.as_slice()]),
            allow_private: false,
        };
        let name: Name = HOST.parse().ok().unwrap();
        let error = resolver.resolve(name).await.err().unwrap();
        assert!(error.downcast_ref::<RefusedAddress>().is_some());
    }

    /// A lookup that never answers.
    struct Hang;

    impl Lookup for Hang {
        fn lookup(&self, _host: String) -> LookupFuture {
            Box::pin(std::future::pending::<io::Result<Vec<IpAddr>>>())
        }
    }

    #[tokio::test]
    async fn a_dropped_fetch_still_writes_one_line_marked_cancelled() {
        let (capture, _guard) = capture_logs();
        let client = FetchGuard::with_lookup(Arc::new(Hang), false)
            .client(None)
            .unwrap();
        let pending = client.fetch(client.get("https://idp.example.test/jwks"), LIMIT);
        let elapsed = tokio::time::timeout(Duration::from_millis(100), pending).await;
        assert!(elapsed.is_err());
        let lines = capture.fetch_lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains(&format!("host={HOST}")), "{}", lines[0]);
        assert!(lines[0].contains("outcome=cancelled"), "{}", lines[0]);
    }

    /// Everything a fetch test needs from the fake identity provider.
    struct Server {
        port: u16,
        accepted: Arc<AtomicUsize>,
        ca_pem: Vec<u8>,
    }

    impl Server {
        fn url(&self, path: &str) -> String {
            format!("https://{HOST}:{}{path}", self.port)
        }
    }

    fn response(status: &str, headers: &str, body: &[u8]) -> Vec<u8> {
        let mut bytes = format!("HTTP/1.1 {status}\r\n{headers}\r\n").into_bytes();
        bytes.extend_from_slice(body);
        bytes
    }

    fn json(body: &str) -> Vec<u8> {
        response(
            "200 OK",
            &format!(
                "Content-Type: application/json\r\nContent-Length: {}\r\n",
                body.len()
            ),
            body.as_bytes(),
        )
    }

    /// A TLS server on loopback that keeps connections open, so a client that
    /// pooled connections would reuse one.
    async fn serve(routes: HashMap<&'static str, Vec<u8>>) -> Server {
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().unwrap();
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = Issuer::new(ca_params, ca_key);
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec![HOST.to_owned()])
            .unwrap()
            .signed_by(&leaf_key, &issuer)
            .unwrap();
        let config = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf.der().clone()],
                PrivateKeyDer::Pkcs8(leaf_key.serialize_der().into()),
            )
            .unwrap();
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = TcpListener::bind((LOOPBACK, 0)).await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicUsize::new(0));
        let routes = Arc::new(routes);
        let counter = Arc::clone(&accepted);
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                counter.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                let routes = Arc::clone(&routes);
                tokio::spawn(async move {
                    let Ok(mut stream) = acceptor.accept(socket).await else {
                        return;
                    };
                    let mut buffer = Vec::new();
                    loop {
                        let head_end = loop {
                            if let Some(at) = buffer.windows(4).position(|w| w == b"\r\n\r\n") {
                                break at + 4;
                            }
                            let mut chunk = [0_u8; 1024];
                            match stream.read(&mut chunk).await {
                                Ok(read) if read > 0 => buffer.extend_from_slice(&chunk[..read]),
                                _ => return,
                            }
                        };
                        let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
                        buffer.drain(..head_end);
                        let target = head.split_whitespace().nth(1).unwrap_or("/");
                        let path = target.split('?').next().unwrap_or("/");
                        let reply = routes.get(path).cloned().unwrap_or_else(|| {
                            response("404 Not Found", "Content-Length: 0\r\n", b"")
                        });
                        if stream.write_all(&reply).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        Server {
            port,
            accepted,
            ca_pem: ca.pem().into_bytes(),
        }
    }

    fn client(
        lookup: &Arc<Scripted>,
        allow_private: bool,
        server: Option<&Server>,
    ) -> GuardedClient {
        FetchGuard::with_lookup(lookup.clone(), allow_private)
            .client(server.map(|server| server.ca_pem.as_slice()))
            .unwrap()
    }

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    impl Write for Capture {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Capture {
        type Writer = Capture;

        fn make_writer(&'a self) -> Capture {
            self.clone()
        }
    }

    impl Capture {
        fn fetch_lines(&self) -> Vec<String> {
            String::from_utf8_lossy(&self.0.lock().unwrap())
                .lines()
                .filter(|line| line.contains("oidc fetch"))
                .map(str::to_owned)
                .collect()
        }
    }

    fn capture_logs() -> (Capture, tracing::subscriber::DefaultGuard) {
        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .finish();
        (capture, tracing::subscriber::set_default(subscriber))
    }

    #[tokio::test]
    async fn a_fetch_connects_to_its_own_checked_answer_and_each_fetch_looks_up_again() {
        let server = serve(HashMap::from([("/jwks", json("{}"))])).await;
        // The second answer is a loopback address nothing listens on. If the
        // first connection were kept, or the first answer cached, the second
        // fetch would still succeed.
        let lookup = Scripted::new(&[&[LOOPBACK], &["127.0.0.2"]]);
        let client = client(&lookup, true, Some(&server));

        let body = client
            .fetch(client.get(server.url("/jwks")), LIMIT)
            .await
            .unwrap();
        assert_eq!(&**body, b"{}");
        assert_eq!(lookup.calls(), 1);
        assert_eq!(server.accepted.load(Ordering::SeqCst), 1);

        let second = client.fetch(client.get(server.url("/jwks")), LIMIT).await;
        assert_eq!(second.unwrap_err(), FetchError::Transport);
        assert_eq!(lookup.calls(), 2);
        assert_eq!(server.accepted.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn the_operator_setting_decides_loopback_and_nothing_else() {
        let server = serve(HashMap::from([("/jwks", json("{}"))])).await;
        let lookup = Scripted::new(&[&[LOOPBACK]]);

        let closed = client(&lookup, false, Some(&server));
        let refused = closed.fetch(closed.get(server.url("/jwks")), LIMIT).await;
        assert_eq!(refused.unwrap_err(), FetchError::Address);
        assert_eq!(server.accepted.load(Ordering::SeqCst), 0);

        let open = client(&lookup, true, Some(&server));
        assert!(
            open.fetch(open.get(server.url("/jwks")), LIMIT)
                .await
                .is_ok()
        );
        assert_eq!(server.accepted.load(Ordering::SeqCst), 1);

        let metadata = Scripted::new(&[&["169.254.169.254"]]);
        let open = client(&metadata, true, Some(&server));
        let refused = open.fetch(open.get(server.url("/jwks")), LIMIT).await;
        assert_eq!(refused.unwrap_err(), FetchError::Address);
    }

    #[tokio::test]
    async fn only_https_and_never_an_ip_literal() {
        let lookup = Scripted::new(&[&[PUBLIC]]);
        let client = client(&lookup, true, None);
        for (url, error) in [
            ("https://127.0.0.1:1/jwks", FetchError::Literal),
            ("https://8.8.8.8/jwks", FetchError::Literal),
            ("https://[::1]/jwks", FetchError::Literal),
            ("https://[::ffff:192.168.1.1]/jwks", FetchError::Literal),
            ("https://2130706433/jwks", FetchError::Literal),
        ] {
            let result = client.fetch(client.get(url), LIMIT).await;
            assert_eq!(result.unwrap_err(), error, "{url}");
        }
        let plain = client.fetch(
            client.get(plain_http("https://idp.example.test/jwks")),
            LIMIT,
        );
        assert_eq!(plain.await.unwrap_err(), FetchError::Scheme);
        assert_eq!(lookup.calls(), 0);
    }

    #[tokio::test]
    async fn redirects_oversized_bodies_and_encodings_are_refused() {
        let routes = HashMap::from([
            (
                "/redirect",
                response(
                    "302 Found",
                    "Location: https://idp.example.test/jwks\r\nContent-Length: 0\r\n",
                    b"",
                ),
            ),
            (
                "/declared",
                response("200 OK", "Content-Length: 2048\r\n", &[b'x'; 2048]),
            ),
            (
                "/chunked",
                response(
                    "200 OK",
                    "Transfer-Encoding: chunked\r\n",
                    format!("800\r\n{}\r\n0\r\n\r\n", "x".repeat(2048)).as_bytes(),
                ),
            ),
            (
                "/encoded",
                response(
                    "200 OK",
                    "Content-Encoding: gzip\r\nContent-Length: 2\r\n",
                    b"{}",
                ),
            ),
            ("/limit", json(&format!("\"{}\"", "x".repeat(LIMIT - 2)))),
        ]);
        let server = serve(routes).await;
        let lookup = Scripted::new(&[&[LOOPBACK]]);
        let client = client(&lookup, true, Some(&server));
        for (path, error) in [
            ("/redirect", FetchError::Redirect),
            ("/declared", FetchError::Size),
            ("/chunked", FetchError::Size),
            ("/encoded", FetchError::Response),
            ("/missing", FetchError::Response),
        ] {
            let result = client.fetch(client.get(server.url(path)), LIMIT).await;
            assert_eq!(result.unwrap_err(), error, "{path}");
        }
        // A body of exactly the limit is accepted.
        let exact = client.fetch(client.get(server.url("/limit")), LIMIT).await;
        assert_eq!(exact.unwrap().len(), LIMIT);
    }

    #[tokio::test]
    async fn each_fetch_writes_one_line_with_host_and_outcome_and_no_body_or_query() {
        let secret_body = "body-marker-4f1c";
        let server = serve(HashMap::from([
            ("/jwks", json(&format!("{{\"k\":\"{secret_body}\"}}"))),
            (
                "/redirect",
                response("302 Found", "Location: /x\r\nContent-Length: 0\r\n", b""),
            ),
        ]))
        .await;
        let lookup = Scripted::new(&[&[LOOPBACK]]);
        let (capture, _guard) = capture_logs();

        let open = client(&lookup, true, Some(&server));
        let url = server.url("/jwks?code=query-marker-9a7e");
        open.fetch(open.get(url), LIMIT).await.unwrap();
        let lines = capture.fetch_lines();
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert!(lines[0].contains(&format!("host={HOST}")), "{}", lines[0]);
        assert!(lines[0].contains("outcome=allowed"), "{}", lines[0]);

        assert!(
            open.fetch(open.get(server.url("/redirect")), LIMIT)
                .await
                .is_err()
        );
        let closed = client(&lookup, false, Some(&server));
        assert!(
            closed
                .fetch(closed.get(server.url("/jwks")), LIMIT)
                .await
                .is_err()
        );
        assert!(
            closed
                .fetch(closed.get(plain_http("https://idp.example.test/")), LIMIT)
                .await
                .is_err()
        );
        assert!(
            closed
                .fetch(closed.get("https://127.0.0.1/"), LIMIT)
                .await
                .is_err()
        );

        let lines = capture.fetch_lines();
        assert_eq!(lines.len(), 5, "{lines:?}");
        for (line, outcome) in lines.iter().zip([
            "allowed",
            "refused_redirect",
            "refused_address",
            "refused_scheme",
            "refused_literal",
        ]) {
            assert!(line.contains(&format!("outcome={outcome}")), "{line}");
        }
        let everything = String::from_utf8_lossy(&capture.0.lock().unwrap()).into_owned();
        assert!(!everything.contains(secret_body));
        assert!(!everything.contains("query-marker-9a7e"));
    }

    #[test]
    fn custody_config_defaults_private_addresses_off_and_reads_the_toml_key() {
        let table = |extra: &str| {
            format!(
                "database_url_file = \"/run/db\"\nkek_path = \"/run/kek\"\n\
                 kek_id = \"0198f1c2-7d5e-7a3b-8c1d-0e2f3a4b5c6d\"\n\
                 cert_path = \"/run/cert\"\nkey_path = \"/run/key\"\n\
                 console_origin = \"https://console.example.test\"\n\
                 public_origin = \"https://vault.example.test\"\n{extra}"
            )
        };
        let default: crate::CustodyConfig = toml::from_str(&table("")).unwrap();
        assert!(!default.allow_private_addresses);
        assert!(!default.fetch_guard().allow_private_addresses());
        let lab: crate::CustodyConfig =
            toml::from_str(&table("allow_private_addresses = true\n")).unwrap();
        assert!(lab.fetch_guard().allow_private_addresses());
    }
}
