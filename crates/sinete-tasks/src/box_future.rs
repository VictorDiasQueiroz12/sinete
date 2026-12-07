use std::future::Future;
use std::pin::Pin;

/// A boxed, sendable future (for the object-safe traits).
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
