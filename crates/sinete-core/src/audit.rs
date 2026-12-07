//! Audit events.
//!
//! An [`AuditEvent`] is evidence: it must reach the ledger and nothing else.
//! The type deliberately implements neither `Debug`, `Display` nor
//! `Serialize`, so it cannot be passed to `tracing`, `format!` or a JSON
//! logger by mistake. The only way out is [`crate::ledger`].
//!
//! ```compile_fail
//! use sinete_core::{audit::{AuditEvent, EventKind}, id::ActorId};
//! let event = AuditEvent::new(EventKind::ConsoleLogin, ActorId::new("user:ana"));
//! let leaked = format!("{event:?}"); // does not compile: no Debug
//! ```
//!
//! ```compile_fail
//! use sinete_core::{audit::{AuditEvent, EventKind}, id::ActorId};
//! let event = AuditEvent::new(EventKind::ConsoleLogin, ActorId::new("user:ana"));
//! let leaked = format!("{event}"); // does not compile: no Display
//! ```

pub mod decode;
mod decoded_event;
mod event;
mod kind;

pub use self::decoded_event::{DecodeError, DecodedEvent, decode};
pub use self::event::AuditEvent;
pub use self::kind::EventKind;
