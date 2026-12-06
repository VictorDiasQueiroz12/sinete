//! Server-side key providers for Sinete.
//!
//! Today this crate holds [`kek`], the vault's KEK slot, which starts sealed,
//! [`a1`], the imported PKCS#12 (A1) credentials with their sealed envelopes,
//! [`import`], which parses and seals an uploaded PKCS#12 file, and [`sign`],
//! which opens a sealed key and signs with it. The
//! [`sinete_core::crypto::KekProvider`] trait and the crypto primitives stay
//! in `sinete-core`.

pub mod a1;
pub mod import;
pub mod kek;
pub mod sign;
