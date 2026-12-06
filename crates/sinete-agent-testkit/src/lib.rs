//! Test support for the PC-side crates (`sinete-agent` and
//! `sinete-agent-ui`), shared so that neither copies the other's fixtures.
//!
//! The pieces build a small Sinete deployment on loopback, in process:
//!
//! - [`pki::Pki`]: every key and certificate, generated per run;
//! - [`console::Console`]: the Console's two pairing endpoints;
//! - [`edge::Edge`]: a full Edge that checks the device certificate, the
//!   ALPN and the bearer token, then tunnels to a [`portal::FakePortal`];
//! - [`browser::FakeBrowser`]: a stand-in for the isolated browser that
//!   works on Windows and Unix;
//! - [`browser_client`]: what the browser does with the loopback proxy;
//! - [`lab::Lab`]: all of the above wired together with an `agent.toml`;
//! - [`logs`] and [`secrets`]: log capture and the "no secret leaked" check.
//!
//! Nothing here binds a fixed port or needs more than loopback.
// This is test support: its helpers may unwrap and panic like tests do.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::must_use_candidate,
    clippy::missing_panics_doc,
    clippy::missing_errors_doc,
    clippy::too_many_lines
)]

pub mod browser;
pub mod browser_client;
pub mod console;
pub mod edge;
pub mod lab;
pub mod logs;
pub mod pki;
pub mod portal;
pub mod random;
pub mod secrets;
pub mod tempdir;
pub mod tokens;
pub mod wait;
