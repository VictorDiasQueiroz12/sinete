//! The `WebAuthn` assertion as the console carries it to the Vault.
//!
//! The console verifies nothing: registration and approval assertions are
//! verified by the Vault (`docs/protocol/internal-approval-v1.md`), which owns
//! the relying party check, the signature and the counter. The browser side is
//! `approval_passkeys.js`, served from `/assets` (CSP `script-src 'self'`).

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// `navigator.credentials.get()` result, as posted by `approval_passkeys.js`.
#[derive(Clone)]
pub struct Assertion {
    /// `rawId`.
    pub credential_id: Vec<u8>,
    /// `response.authenticatorData`.
    pub authenticator_data: Vec<u8>,
    /// `response.clientDataJSON`.
    pub client_data_json: Vec<u8>,
    /// `response.signature` (DER).
    pub signature: Vec<u8>,
    /// `response.userHandle`, for discoverable credentials.
    pub user_handle: Option<Vec<u8>>,
}

/// base64url without padding.
#[must_use]
pub fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes base64url, with or without padding. `None` on invalid input.
#[must_use]
pub fn unb64(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s.trim().trim_end_matches('=')).ok()
}
