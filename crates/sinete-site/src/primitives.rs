//! Small plumbing shared with the retiring workspace console: the boxed
//! future alias.

use std::future::Future;
use std::pin::Pin;

/// A boxed, sendable future. Storage traits return it so they stay
/// object safe and can be shared as `Arc<dyn Trait>`.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
