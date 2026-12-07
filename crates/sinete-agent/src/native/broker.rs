//! The local broker: what the CTK extension (macOS) and the KSP DLL
//! (Windows) call.
//!
//! They hold no secret, no session and no network code. They turn an
//! operating-system call into one request here and return the bytes. The
//! frames are the length-prefixed JSON of [`crate::ipc::codec`]: a request
//! `{"type": "list"}`, `{"type": "chain", "certificate_id": ...}` or
//! `{"type": "sign", "certificate_id": ..., "algorithm": ..., "digest": ...}`
//! (the digest in unpadded base64url), answered by one response frame.
//!
//! The broker checks who is calling ([`PeerPolicy`]) before it reads a byte,
//! describes the caller from what the system says and never from what the
//! caller says, and forwards the digest and its scheme to the Vault without
//! looking inside. The signature goes back unchanged.

use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::time;

use super::peer::{Caller, PeerError, PeerIdentity, PeerPolicy};
use super::vault::BoxFuture;
use crate::ipc::codec;
use crate::portal::{Algorithm, DenyReason, ProgramClaim};

/// How many connections the broker serves at once.
pub const MAX_BROKER_CONNECTIONS: usize = 16;
/// How long the broker waits for one frame to be read from a peer, or
/// written to it, before it lets the peer go: a connection that sends
/// nothing, sends a frame slowly or does not read its answer cannot hold one
/// of the [`MAX_BROKER_CONNECTIONS`] places for long. A client that is idle
/// longer than this connects again.
pub const BROKER_IO_TIMEOUT: Duration = Duration::from_secs(30);
/// The largest response frame, in bytes. Requests stay within
/// [`codec::MAX_FRAME_LEN`] (64 KiB); only an answer can be larger, because
/// a chain's DER travels in Base64 and the Vault accepts chains of up to
/// 256 KiB of DER, which is about 342 KiB of Base64.
pub const MAX_BROKER_RESPONSE_LEN: usize = 512 * 1024;
/// File name of the broker's socket inside the App Group container.
const SOCKET_NAME: &str = "sinete-broker.sock";

/// The broker's socket inside `container` (the App Group container on
/// macOS). Unix socket paths are short: the container's path must leave
/// room for the name.
#[must_use]
pub fn broker_socket_path(container: &Path) -> PathBuf {
    container.join(SOCKET_NAME)
}

/// What the extension or the DLL asks for.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum BrokerRequest {
    /// The certificates that are installed and ready, by id and name.
    List,
    /// The public chain of one of them.
    Chain {
        /// An id of the list.
        certificate_id: String,
    },
    /// One signature over a digest.
    Sign {
        /// An id of the list.
        certificate_id: String,
        /// The scheme.
        algorithm: Algorithm,
        /// The digest, unpadded base64url, of the length of the scheme's
        /// hash.
        digest: String,
        /// Whether the caller forbids prompting for confirmation.
        #[serde(default)]
        silent: bool,
    },
}

impl fmt::Debug for BrokerRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::List => f.write_str("List"),
            Self::Chain { certificate_id } => f
                .debug_struct("Chain")
                .field("certificate_id", certificate_id)
                .finish(),
            Self::Sign {
                certificate_id,
                algorithm,
                ..
            } => f
                .debug_struct("Sign")
                .field("certificate_id", certificate_id)
                .field("algorithm", algorithm)
                .field("digest", &"[redacted]")
                .finish(),
        }
    }
}

/// A certificate the broker offers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BrokerCertificate {
    /// The Vault's id: the key name of the token or the provider.
    pub id: String,
    /// The name the person sees.
    pub label: String,
}

/// Why the broker did not sign.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrokerErrorCode {
    /// No session, or the certificate is not in the store.
    NotReady,
    /// The person said no, or did not answer.
    Declined,
    /// The caller forbids prompting and has no open confirmation window.
    SilentContext,
    /// The Vault decided no.
    Denied,
    /// The signature budget is spent.
    Budget,
    /// The Vault cannot answer now.
    Unavailable,
    /// The request was malformed.
    BadRequest,
    /// The Vault does not accept the session any more.
    SessionEnded,
}

/// What the broker answers.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum BrokerResponse {
    /// Answer to [`BrokerRequest::List`].
    Certificates {
        /// The certificates.
        certificates: Vec<BrokerCertificate>,
    },
    /// Answer to [`BrokerRequest::Chain`].
    Chain {
        /// The DER of the leaf, then the intermediates, each in standard
        /// base64.
        chain: Vec<String>,
    },
    /// Answer to [`BrokerRequest::Sign`].
    Signature {
        /// The signature as the Vault made it, unpadded base64url.
        signature: String,
    },
    /// The request failed.
    Error {
        /// Why.
        code: BrokerErrorCode,
        /// A fixed text, never containing a secret.
        message: String,
    },
}

impl fmt::Debug for BrokerResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Certificates { certificates } => f
                .debug_struct("Certificates")
                .field("certificates", certificates)
                .finish(),
            Self::Chain { chain } => f.debug_struct("Chain").field("len", &chain.len()).finish(),
            Self::Signature { .. } => f
                .debug_struct("Signature")
                .field("signature", &"[redacted]")
                .finish(),
            Self::Error { code, message } => f
                .debug_struct("Error")
                .field("code", code)
                .field("message", message)
                .finish(),
        }
    }
}

/// Writes `response` as one frame of at most [`MAX_BROKER_RESPONSE_LEN`].
async fn send_response<W: AsyncWrite + Unpin>(
    writer: &mut W,
    response: &BrokerResponse,
) -> Result<(), crate::ipc::IpcError> {
    let body = serde_json::to_vec(response)?;
    codec::write_frame_within(writer, &body, MAX_BROKER_RESPONSE_LEN).await
}

fn failure(code: BrokerErrorCode) -> BrokerResponse {
    let message = match code {
        BrokerErrorCode::NotReady => "the certificate is not available now",
        BrokerErrorCode::Declined => "the use of the certificate was not confirmed",
        BrokerErrorCode::SilentContext => "the caller requires an open confirmation window",
        BrokerErrorCode::Denied => "the Sinete refused to sign",
        BrokerErrorCode::Budget => "too many signatures; try again later",
        BrokerErrorCode::Unavailable => "the Sinete cannot answer now",
        BrokerErrorCode::BadRequest => "the request is not valid",
        BrokerErrorCode::SessionEnded => "the session ended; sign in again",
    };
    BrokerResponse::Error {
        code,
        message: message.to_owned(),
    }
}

/// One signature to ask of the Vault: what the broker forwards.
pub struct GatewaySign {
    /// An id of the list.
    pub certificate_id: String,
    /// The scheme.
    pub algorithm: Algorithm,
    /// The digest, of the length of the scheme's hash.
    pub digest: Vec<u8>,
    /// The caller, from what the operating system said about it.
    pub program: Option<ProgramClaim>,
    /// Who is asking, for the confirmation window: from the policy and what
    /// the system said, never from what the caller said.
    pub caller: Caller,
    /// Whether the caller forbids prompting for confirmation.
    pub silent: bool,
}

impl fmt::Debug for GatewaySign {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GatewaySign")
            .field("certificate_id", &self.certificate_id)
            .field("algorithm", &self.algorithm)
            .field("digest", &"[redacted]")
            .finish_non_exhaustive()
    }
}

/// Why a signature was not made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GatewayError {
    /// No session, or the certificate is not installed and ready.
    NotReady,
    /// The person said no, or did not answer.
    Declined,
    /// The caller forbids prompting and has no open confirmation window.
    SilentContext,
    /// The Vault decided no.
    Denied(DenyReason),
    /// The signature budget is spent.
    Budget,
    /// The Vault cannot answer now.
    Unavailable,
    /// The Vault did not accept the request.
    BadRequest,
    /// The Vault does not accept the session any more.
    SessionEnded,
}

impl GatewayError {
    fn code(self) -> BrokerErrorCode {
        match self {
            Self::NotReady => BrokerErrorCode::NotReady,
            Self::Declined => BrokerErrorCode::Declined,
            Self::SilentContext => BrokerErrorCode::SilentContext,
            Self::Denied(_) => BrokerErrorCode::Denied,
            Self::Budget => BrokerErrorCode::Budget,
            Self::Unavailable => BrokerErrorCode::Unavailable,
            Self::BadRequest => BrokerErrorCode::BadRequest,
            Self::SessionEnded => BrokerErrorCode::SessionEnded,
        }
    }
}

/// What the broker serves from: [`Native`](super::Native) in the agent, a
/// fake in tests.
pub trait Gateway: Send + Sync + 'static {
    /// The certificates that are installed and ready.
    fn certificates(&self) -> Vec<BrokerCertificate>;

    /// The public chain of an installed certificate, each DER in standard
    /// base64.
    fn chain(&self, certificate_id: &str) -> Option<Vec<String>>;

    /// One signature through the Vault.
    fn sign(&self, request: GatewaySign) -> BoxFuture<'_, Result<Vec<u8>, GatewayError>>;
}

/// The broker: a gateway and the rule about who may call it.
pub struct Broker {
    gateway: Arc<dyn Gateway>,
    policy: PeerPolicy,
    io_timeout: Duration,
}

impl fmt::Debug for Broker {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Broker")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

impl Broker {
    /// A broker that serves `gateway` to the peers `policy` accepts.
    #[must_use]
    pub fn new(gateway: Arc<dyn Gateway>, policy: PeerPolicy) -> Self {
        Self {
            gateway,
            policy,
            io_timeout: BROKER_IO_TIMEOUT,
        }
    }

    /// The same broker with another read and write deadline
    /// (see [`BROKER_IO_TIMEOUT`]).
    #[must_use]
    pub fn with_io_timeout(mut self, io_timeout: Duration) -> Self {
        self.io_timeout = io_timeout;
        self
    }

    /// Serves one connection whose peer the system identified as
    /// `identity`. A refused peer gets no answer and no byte is read from
    /// it. Returns when the peer disconnects, stays silent or stalls past the
    /// I/O deadline, or sends something that is not a request.
    ///
    /// # Errors
    ///
    /// [`PeerError`] when the policy refuses the peer.
    pub async fn serve<S>(&self, identity: &PeerIdentity, stream: S) -> Result<(), PeerError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.serve_connection(identity, stream, false).await
    }

    /// Serves a single Windows KSP request. Once the answer is sent, the
    /// client has one second to finish reading it and close its pipe handle.
    ///
    /// # Errors
    ///
    /// [`PeerError`] when the policy refuses the peer.
    pub async fn serve_once<S>(&self, identity: &PeerIdentity, stream: S) -> Result<(), PeerError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        self.serve_connection(identity, stream, true).await
    }

    async fn serve_connection<S>(
        &self,
        identity: &PeerIdentity,
        mut stream: S,
        once: bool,
    ) -> Result<(), PeerError>
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        let program = self.policy.check(identity)?;
        let caller = self.policy.caller(identity);
        loop {
            let Ok(Ok(Some(body))) =
                time::timeout(self.io_timeout, codec::read_frame(&mut stream)).await
            else {
                return Ok(());
            };
            let (response, keep_going) = match serde_json::from_slice::<BrokerRequest>(&body) {
                Ok(request) => (self.handle(request, program.as_ref(), &caller).await, true),
                // A peer that sends garbage gets one error and is
                // disconnected: resynchronizing is not worth the risk.
                Err(_) => (failure(BrokerErrorCode::BadRequest), false),
            };
            let sent = time::timeout(self.io_timeout, send_response(&mut stream, &response)).await;
            if !matches!(sent, Ok(Ok(()))) {
                return Ok(());
            }
            if once {
                // The client closes the pipe after reading the answer. A
                // second request is never handled, and a peer that leaves
                // its handle open cannot keep the connection beyond this grace.
                let close_timeout = self.io_timeout.min(Duration::from_secs(1));
                let _ = time::timeout(close_timeout, stream.read_u8()).await;
                return Ok(());
            }
            if !keep_going {
                return Ok(());
            }
        }
    }

    async fn handle(
        &self,
        request: BrokerRequest,
        program: Option<&ProgramClaim>,
        caller: &Caller,
    ) -> BrokerResponse {
        match request {
            BrokerRequest::List => BrokerResponse::Certificates {
                certificates: self.gateway.certificates(),
            },
            BrokerRequest::Chain { certificate_id } => {
                self.gateway.chain(&certificate_id).map_or_else(
                    || failure(BrokerErrorCode::NotReady),
                    |chain| BrokerResponse::Chain { chain },
                )
            }
            BrokerRequest::Sign {
                certificate_id,
                algorithm,
                digest,
                silent,
            } => {
                let Some(digest) = URL_SAFE_NO_PAD
                    .decode(digest)
                    .ok()
                    .filter(|digest| digest.len() == algorithm.digest_len())
                else {
                    return failure(BrokerErrorCode::BadRequest);
                };
                let request = GatewaySign {
                    certificate_id,
                    algorithm,
                    digest,
                    program: program.cloned(),
                    caller: caller.clone(),
                    silent,
                };
                match self.gateway.sign(request).await {
                    Ok(signature) => BrokerResponse::Signature {
                        signature: URL_SAFE_NO_PAD.encode(signature),
                    },
                    Err(error) => failure(error.code()),
                }
            }
        }
    }
}
