//! In-process import, custody and authorized signing for software A1 credentials.
//!
//! See `crates/sinete-vault/README.md` for the operator and caller requirements.

mod context;
mod envelope;
mod error;
mod login_key;
mod pkcs12;
mod request;
mod sealed;
mod vault;

pub use self::context::CertificateContext;
pub use self::error::A1Error;
pub use self::login_key::{LoginKeyError, LoginPendingKey};
pub use self::request::{SignRequest, SignatureScheme};
pub use self::sealed::SealedA1;
pub use self::vault::LocalA1Vault;

#[cfg(any(test, feature = "test-support"))]
mod tests;

#[cfg(any(test, feature = "test-support"))]
pub use tests::synthetic_pkcs12;
