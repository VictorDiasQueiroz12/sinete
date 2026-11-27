//! The only module allowed to emit unescaped HTML.
//!
//! Maud escapes every `(expression)` by default; [`maud::PreEscaped`] turns
//! that off. The crate's `clippy.toml` disallows the type and its
//! constructor everywhere, and CI runs clippy with `-D warnings`, so the
//! `#![expect]` below is the single reviewed exception. Anything added here
//! must be a compile-time constant: never pass request or database data.

#![expect(
    clippy::disallowed_types,
    reason = "reviewed: compile-time constants only, no external input"
)]

use maud::PreEscaped;

/// `<!DOCTYPE html>`.
pub(crate) const DOCTYPE: PreEscaped<&str> = maud::DOCTYPE;
