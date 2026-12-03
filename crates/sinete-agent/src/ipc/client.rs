//! App side of the local channel (Unix domain socket).
//!
//! The socket lives in a 0700 directory owned by the session user, so only
//! a process of that user can have created it; the client does not need to
//! authenticate the service further.

use std::path::Path;

use tokio::net::UnixStream;

use super::IpcError;
use super::codec::{decode_server, read_frame, send};
use super::protocol::{ClientFrame, Event, Request, Response, ServerMessage};

/// Events kept between calls to [`IpcClient::take_events`]; older ones are
/// dropped.
pub const MAX_PENDING_EVENTS: usize = 64;

/// A connection to the agent service.
#[derive(Debug)]
pub struct IpcClient {
    stream: UnixStream,
    next_id: u64,
    events: Vec<Event>,
}

impl IpcClient {
    /// Connects to the service listening at `path`.
    ///
    /// # Errors
    ///
    /// [`IpcError::Io`] if nothing listens there (the service is not
    /// running) or the socket cannot be opened.
    pub async fn connect(path: &Path) -> Result<Self, IpcError> {
        let stream = UnixStream::connect(path).await?;
        Ok(Self::from_stream(stream))
    }

    /// Wraps an existing connection without reopening the socket.
    /// The caller must verify the peer first if authentication is required.
    #[must_use]
    pub fn from_stream(stream: UnixStream) -> Self {
        Self {
            stream,
            next_id: 1,
            events: Vec::new(),
        }
    }

    /// Sends `request` and waits for its reply. Events received meanwhile
    /// are kept and returned by [`IpcClient::take_events`].
    ///
    /// # Errors
    ///
    /// [`IpcError::Closed`] if the service hangs up, codec errors otherwise.
    pub async fn request(&mut self, request: Request) -> Result<Response, IpcError> {
        let id = self.next_id;
        self.next_id = self.next_id.wrapping_add(1);
        send(&mut self.stream, &ClientFrame::new(id, request)).await?;
        loop {
            let body = read_frame(&mut self.stream)
                .await?
                .ok_or(IpcError::Closed)?;
            match decode_server(&body)?.message {
                ServerMessage::Reply { id: got, response } if got == id => return Ok(response),
                ServerMessage::Reply { .. } => return Err(IpcError::UnexpectedReply),
                ServerMessage::Event { event } => {
                    if self.events.len() >= MAX_PENDING_EVENTS {
                        self.events.remove(0);
                    }
                    self.events.push(event);
                }
            }
        }
    }

    /// Returns and clears the events received so far.
    pub fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }
}
