//! Native signing: what the agent asks the Vault so that a computer's own
//! certificate store can offer a company certificate (plan 0006, sections 4.4
//! and 4.5).
//!
//! Two operations, both machine routes of the custody listener:
//!
//! - [`list()`]: the certificates this person may use natively on this computer;
//! - [`sign()`]: one RSA signature over a digest the operating system hands over.
//!
//! The Vault is not told a host: the operating system only gives a digest, so
//! the portal rules of earlier plans cannot apply. What decides is a native
//! grant (a person's or the organization's), the organization's switch, the
//! person's confirmation and a budget. Every signature and every denial is a
//! ledger event in the transaction that decides it, and the signature leaves
//! this module only after that transaction committed.
//!
//! Each request proves two things. The bearer session says which person; the
//! device-key proof says it is the computer the session was issued to, now,
//! once. See [`Proof`] and `docs/protocol/protocol.md`.

mod budget;
mod list;
mod proof;
mod shared;
mod sign;

pub(in crate::custody) use self::budget::spend_address;
pub(in crate::custody) use self::list::list;
pub(in crate::custody) use self::proof::Proof;
pub(in crate::custody) use self::shared::Failure;
pub(in crate::custody) use self::sign::{Program, SignInput, sign};
