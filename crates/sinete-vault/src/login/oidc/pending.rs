//! The pending login: what is sealed between the redirect and the callback, and
//! the associated data that binds it.

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use super::{OidcClient, OidcError};

/// Lifetime of a started login, in seconds.
pub(crate) const LOGIN_TTL: u32 = 300;

/// What a pending login was started for. It is part of the associated data of
/// the sealed state, so a state sealed for one flow does not open for another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Flow {
    /// A person signs in.
    Login,
    /// A signed-in person confirms their identity again, in the session with
    /// this id. The id is bound into the sealed state.
    Reauth(Uuid),
    /// A signed-in person links an external account. The Vault does not serve
    /// it (the console's link route is dead in custody); the tag exists so the
    /// layout is the one the plan fixes.
    Link,
}

impl Flow {
    fn tag(self) -> &'static [u8] {
        match self {
            Self::Login => b"login",
            Self::Reauth(_) => b"reauth",
            Self::Link => b"link",
        }
    }

    /// The session a confirmation is for: the fifth part of the associated data.
    fn session(self) -> Option<Uuid> {
        match self {
            Self::Reauth(session) => Some(session),
            Self::Login | Self::Link => None,
        }
    }
}

/// Fixed tag at the start of the associated data of a sealed pending login.
pub(super) const PENDING_AAD_TAG: &[u8] = b"sinete login pending aad";

/// The associated data of a sealed pending login: the concatenation, each part
/// preceded by its length as eight big-endian bytes, of the fixed
/// [`PENDING_AAD_TAG`], the OAuth `state`, the SHA-256 hash of the
/// browser-binding cookie, the [`Flow`] tag and, for a confirmation, the 16
/// bytes of the session it is for (an empty part for the other flows). A row
/// whose browser hash, flow or confirmed session was rewritten does not open.
/// Not bound: the pending row's `link_session_id`, because the Vault serves no
/// link flow and refuses a row that has one.
pub(super) fn pending_aad(state: &str, browser_hash: &[u8], flow: Flow) -> Vec<u8> {
    let session = flow.session();
    let session: &[u8] = session.as_ref().map_or(&[], |id| id.as_bytes().as_slice());
    let parts: [&[u8]; 5] = [
        PENDING_AAD_TAG,
        state.as_bytes(),
        browser_hash,
        flow.tag(),
        session,
    ];
    let mut aad = Vec::with_capacity(parts.iter().map(|part| 8 + part.len()).sum());
    for part in parts {
        aad.extend_from_slice(&(part.len() as u64).to_be_bytes());
        aad.extend_from_slice(part);
    }
    aad
}

/// A short-lived login transaction. Its serialized form contains secrets and
/// belongs only in trusted server-side session storage, never in a cookie.
/// Deserialization is for restoring trusted storage immediately after an atomic take.
#[derive(Deserialize, Serialize, ZeroizeOnDrop)]
pub(crate) struct PendingLogin {
    pub(super) state: String,
    pub(super) nonce: String,
    pub(super) verifier: String,
    pub(super) expires_at: u64,
    pub(super) registration: [u8; 32],
    pub(super) require_fresh_auth: bool,
}

impl PendingLogin {
    /// Opaque state to index within the initiating browser session.
    #[must_use]
    pub(crate) fn state(&self) -> &str {
        &self.state
    }

    /// Exclusive expiration time in seconds since the Unix epoch.
    #[must_use]
    pub(crate) fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// The time when the browser-bound authorization request was created.
    #[must_use]
    pub(crate) fn requested_at(&self) -> u64 {
        self.expires_at.saturating_sub(u64::from(LOGIN_TTL))
    }
}

impl OidcClient {
    /// Protects the transaction before it is stored. The key derives from the
    /// mounted wrapping key, so any replica that holds the same key can resume
    /// the transaction. The associated data binds the state, the hash of the
    /// browser-binding cookie, the kind of flow and, for a confirmation, the
    /// session it is for (see [`pending_aad`]), so a row whose browser hash or
    /// session columns were rewritten no longer opens.
    ///
    /// # Errors
    ///
    /// Returns [`OidcError::Seal`] if serialization or encryption fails.
    pub(crate) fn seal_pending(
        &self,
        pending: &PendingLogin,
        browser_hash: &[u8],
        flow: Flow,
    ) -> Result<Vec<u8>, OidcError> {
        let plaintext = Zeroizing::new(serde_json::to_vec(pending).map_err(|_| OidcError::Seal)?);
        self.pending_key
            .seal(
                &pending_aad(pending.state(), browser_hash, flow),
                &plaintext,
            )
            .map_err(|_| OidcError::Seal)
    }

    /// Opens a transaction sealed by [`seal_pending`](Self::seal_pending) under
    /// the same key, the same `state`, the same browser hash and the same flow.
    ///
    /// # Errors
    ///
    /// Returns [`OidcError::InvalidTransaction`] for another key, another state,
    /// browser or flow, or modified or truncated bytes.
    pub(crate) fn open_pending(
        &self,
        state: &str,
        browser_hash: &[u8],
        flow: Flow,
        bytes: Vec<u8>,
    ) -> Result<PendingLogin, OidcError> {
        let bytes = Zeroizing::new(bytes);
        let opened = self
            .pending_key
            .open(&pending_aad(state, browser_hash, flow), &bytes)
            .map_err(|_| OidcError::InvalidTransaction)?;
        serde_json::from_slice(&opened).map_err(|_| OidcError::InvalidTransaction)
    }
}
