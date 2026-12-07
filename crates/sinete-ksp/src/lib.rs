//! Windows CNG Key Storage Provider (plan 0006, slice W).
//!
//! Makes the organization's certificates appear in `CurrentUser\My` and
//! lets any program that uses the system's certificate API sign with them,
//! while the private key stays in the Vault.
//!
//! The DLL carries no key and no crypto. `NCryptSignHash` turns into one
//! request over the agent's named pipe (`wire`): the digest, the scheme and
//! the certificate's id, which is the key name of the certificate's provider
//! information. The agent identifies the calling program from the pipe
//! (process id, executable, hash, Authenticode publisher), asks the person
//! and the Vault, and returns the signature.
//!
//! What is here:
//!
//! - [`scheme`], [`wire`] and [`der`]: platform independent, with tests on
//!   every platform.
//! - `provider` (Windows): the exported `GetKeyStorageInterface` and the
//!   function table the key storage router calls. It runs inside the
//!   browser's process, so it is small, has no async runtime, never blocks
//!   longer than the agent's patience and refuses every scheme but the six
//!   RSA digest schemes.
//! - `register` (Windows): `BCryptRegisterProvider` and its undoing, run
//!   elevated by the MSI through the `sinete-ksp-setup` program.
//! - `store`, `server` and `identity` (Windows): what the agent uses. The
//!   store puts the certificate in `CurrentUser\My` with the key provider
//!   information pointing at this provider and the intermediates in
//!   `CurrentUser\CA`; the server is the named pipe; the identity is who is
//!   at the other end of it.

// Tests index JSON values and slices freely; the shipped code does not.
#![cfg_attr(test, allow(clippy::indexing_slicing))]

pub mod der;
mod names;
pub mod scheme;
pub mod wire;

#[cfg(windows)]
mod client;
#[cfg(windows)]
mod ffi;
#[cfg(windows)]
mod identity;
#[cfg(windows)]
mod provider;
#[cfg(windows)]
mod register;
#[cfg(windows)]
mod server;
#[cfg(windows)]
mod store;

#[cfg(test)]
#[cfg(windows)]
mod windows_tests;

#[cfg(windows)]
pub use identity::{ClientIdentity, IdentityError, current_user_sid, identify_client};
#[cfg(windows)]
pub use provider::GetKeyStorageInterface;
#[cfg(windows)]
pub use register::{RegisterError, provider_available, register_provider, unregister_provider};
#[cfg(windows)]
pub use server::PipeServer;
#[cfg(windows)]
pub use store::{CertificateStore, StoreError, StoredCertificate};

pub use names::{PROVIDER_IMAGE, PROVIDER_NAME, pipe_name};
