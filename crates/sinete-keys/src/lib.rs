//! Server-side key providers for Sinete.
//!
//! Today this crate holds [`kek`], the vault's KEK slot, which starts sealed,
//! [`a1`], the imported PKCS#12 (A1) credentials with their sealed envelopes,
//! and [`import`], which parses and seals an uploaded PKCS#12 file. The [`sinete_core::crypto::KekProvider`] trait and the crypto primitives
//! stay in `sinete-core`.

pub mod a1;
pub mod import;
pub mod kek;
