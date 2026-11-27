//! Windows CNG Key Storage Provider (phase 4).
//!
//! Exposes the user's allowed Sinete certificates to desktop programs. Every
//! signing request goes to the local agent together with the calling
//! program's identity (path, hash and Authenticode publisher); the key never
//! leaves the server.
