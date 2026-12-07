//! The [`Handler`] trait.

use std::future::Future;

use crate::ipc::protocol::{Request, Response};

/// Answers requests from the app.
pub trait Handler: Send + Sync + 'static {
    /// Produces the response to `request`. Requests on one connection are
    /// answered in order, so a slow answer delays only that connection.
    fn handle(&self, request: Request) -> impl Future<Output = Response> + Send;
}
