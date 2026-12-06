//! Server-side key providers for Sinete.
//!
//! Today this crate holds [`kek`], the vault's KEK slot, which starts sealed.
//! The [`sinete_core::crypto::KekProvider`] trait and the crypto primitives
//! stay in `sinete-core`.

pub mod kek;
