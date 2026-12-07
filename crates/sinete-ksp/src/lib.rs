//! Windows CNG Key Storage Provider (phase 4).
//!
//! Exposes the user's allowed Sinete certificates to desktop programs. Every
//! signing request goes to the local agent together with the calling
//! program's identity (path, hash and Authenticode publisher); the key never
//! leaves the server.
//!
//! This build is the S0w spike of plan 0006: it signs with one fixed test key
//! read from a file, logs what the caller asks for, and has no agent
//! connection yet. It exists to prove registration, loading and the exact
//! `NCryptSignHash` calls that Chrome and Edge make.

#[cfg(windows)]
mod provider;

#[cfg(windows)]
pub use provider::GetKeyStorageInterface;
