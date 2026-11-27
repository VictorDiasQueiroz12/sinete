//! OIDC single sign-on (not implemented yet).
//!
//! ADR 0006: each organization chooses own login, OIDC SSO, or both. SAML is
//! out of scope. This module documents the intended flow so the
//! implementation and its review start from the same plan.
//!
//! # Flow (authorization code with PKCE)
//!
//! 1. `GET /login/oidc/{provider}` creates (or reuses) an anonymous session
//!    and stores in it, server side only:
//!    - `state`: 32 random bytes, checked on callback (login CSRF);
//!    - `nonce`: 32 random bytes, must come back in the ID token;
//!    - `code_verifier`: 32 random bytes (RFC 7636), sent later; the
//!      redirect carries only `code_challenge = BASE64URL(SHA-256(verifier))`
//!      with `code_challenge_method=S256` (`plain` is never used).
//!
//!    Then it redirects (303) to the provider's `authorization_endpoint`
//!    from discovery, with `response_type=code`, `scope=openid email`, an
//!    exact, pre-registered `redirect_uri`, and `prompt`/`max_age` as
//!    configured. The CSP `form-action 'self'` is unaffected because this is
//!    a redirect, not a form post.
//! 2. `GET /login/oidc/{provider}/callback?code&state`:
//!    - reject unless `state` matches the session's (constant time) and the
//!      session is younger than a few minutes; consume it (one use);
//!    - exchange `code` at the `token_endpoint` with the `code_verifier` and
//!      client authentication (`private_key_jwt` preferred over a secret),
//!      over rustls with aws-lc-rs;
//!    - validate the ID token: signature against the provider's JWKS
//!      (`RS256`/`ES256`/`EdDSA` only, never `none`, never HMAC with a public
//!      key), `iss` exactly the configured issuer, `aud` contains our client
//!      id (and `azp` if several audiences), `exp`/`iat`/`nbf` with small
//!      skew, `nonce` equals the session's;
//!    - map `(iss, sub)` (not the e-mail) to a console user through
//!      `UserDirectory`; unknown or disabled users get the generic error.
//! 3. Second factor: the session becomes
//!    [`AuthState::Authenticated`](crate::session::AuthState) only if the
//!    ID token's `amr` contains a multi-factor value (`mfa`, `hwk`, `otp`,
//!    `fpt`, ... per RFC 8176) or `acr` is one the organization configured as
//!    multi-factor. Otherwise it becomes
//!    [`AuthState::PendingSecondFactor`](crate::session::AuthState) and the
//!    user must present a Sinete passkey, exactly as after a password.
//! 4. The session id is rotated at each step, like the password flow.
//!
//! Administrators always hold a Sinete passkey even with SSO: only that
//! passkey signs changes the vault accepts, so a compromised identity
//! provider grants console access but cannot change rules or release
//! certificates.
