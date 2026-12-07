//! Service skeleton: accepts app connections on the local socket,
//! authenticates the peer and answers requests.
//!
//! Requests are answered by a [`Handler`]: [`FakeHandler`] returns fixed
//! data for the demo, [`PortalHandler`] runs the live device flow of
//! [`crate::portal`] (pairing, then the isolated browser behind the local
//! proxy).
//!
//! [`Handler::handle`] is asynchronous so that a request that needs the
//! network (the pairing code) is answered with its real result. Work that
//! outlives a request (waiting for the pairing approval, the browser and
//! its proxy, the session expiry) runs in Tokio tasks that report through
//! the service's [`Event`](crate::ipc::protocol::Event) broadcast channel.

mod fake;
mod handler;
mod limits;
mod live;
#[cfg(unix)]
mod unix;

pub use fake::{FakeHandler, fake_handler};
pub use handler::Handler;
pub use limits::MAX_CONNECTIONS;
pub use live::PortalHandler;
#[cfg(unix)]
pub use unix::Service;
