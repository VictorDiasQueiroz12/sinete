//! Console authentication (ADR 0006): own login (passkey, or password plus
//! a second factor: TOTP or passkey) and OIDC SSO with step-up to a Sinete
//! second factor when the identity provider does not prove one.

mod directory;
pub mod oidc;
pub mod passkeys;
pub mod password;
pub mod rate_limit;
pub mod second_factor;
pub mod totp;
pub use sinete_custody_console::webauthn;

pub use directory::{
    InMemoryUserDirectory, SsoProfile, UserDirectory, UserId, UserOrigin, UserRecord,
    normalize_email,
};
pub use passkeys::{InMemoryPasskeys, PasskeyStore, StoredPasskey};
pub use password::{PasswordHash, PasswordHasher, PasswordParams};
pub use rate_limit::{InMemoryRateLimiter, LoginRateLimiter};
pub use second_factor::{InMemoryTotp, NoSecondFactor, SecondFactor, StaticCodes, TotpStatus};
