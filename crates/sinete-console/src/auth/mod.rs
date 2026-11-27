//! Console authentication: own login (password + second factor, passkeys
//! later) and, later, OIDC SSO. See ADR 0006.

mod directory;
pub mod oidc;
pub mod password;
pub mod rate_limit;
pub mod second_factor;

pub use directory::{InMemoryUserDirectory, UserDirectory, UserId, UserRecord, normalize_email};
pub use password::{PasswordHash, PasswordHasher, PasswordParams};
pub use rate_limit::{InMemoryRateLimiter, LoginRateLimiter};
pub use second_factor::{NoSecondFactor, SecondFactor, StaticCodes};
