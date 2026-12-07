//! Test support for the PC-side crates (`sinete-agent` and
//! `sinete-agent-ui`), shared so that neither copies the other's fixtures.
//!
//! The pieces build a small Sinete deployment on loopback, in process:
//!
//! - [`pki::Pki`]: every key and certificate, generated per run;
//! - [`console::Console`]: the Sinete's discovery document, its two
//!   pairing endpoints (key-based, with the device certificate returned at
//!   redeem);
//! - [`lab::Lab`]: the two wired together, with the address, data
//!   folder and CA (or the hidden command-line flags) that point the agent
//!   at them;
//! - [`logs`] and [`secrets`]: log capture and the "no secret leaked" check.
//!
//! Nothing here binds a fixed port or needs more than loopback.
// This is test support: its helpers may unwrap and panic like tests do.
#![allow(clippy::unwrap_used)]
#![allow(clippy::expect_used)]
#![allow(clippy::panic)]
#![allow(clippy::must_use_candidate)]
#![allow(clippy::missing_panics_doc)]
#![allow(clippy::missing_errors_doc)]
#![allow(clippy::too_many_lines)]

pub mod console;
pub mod lab;
pub mod logs;
pub mod pki;
pub mod random;
pub mod secrets;
pub mod tempdir;
pub mod tokens;
pub mod wait;
