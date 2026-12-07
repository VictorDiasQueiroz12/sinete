//! The agent's named pipe, made so that only the user and `LocalSystem` can
//! open it, and no other computer.
//!
//! [`PipeServer::bind`] creates the first instance (and fails if the name is
//! taken, so a squatter that came first is noticed); [`PipeServer::accept`]
//! waits for a client, makes the next instance ready, identifies the client
//! from the system's account of it ([`crate::identity`]) and hands over the
//! connected stream. The caller decides who it serves from the identity.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::io;
use std::os::windows::io::AsRawHandle;
use std::ptr;

use tokio::net::windows::named_pipe::{NamedPipeServer, PipeMode, ServerOptions};

use crate::ffi::{
    self, ConvertStringSecurityDescriptorToSecurityDescriptorW, LocalFree, SECURITY_ATTRIBUTES,
};
use crate::identity::{self, ClientIdentity};

/// `SDDL_REVISION_1`.
const SDDL_REVISION_1: u32 = 1;
/// Buffer capacity per direction. Responses can span multiple reads.
const BUFFER_SIZE: u32 = 64 * 1024;

/// The agent's pipe: one instance waiting for a client at all times.
#[derive(Debug)]
pub struct PipeServer {
    name: String,
    sid: String,
    next: NamedPipeServer,
}

/// A security descriptor made from SDDL text, freed on drop.
struct Descriptor(*mut c_void);

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: allocated by the system call that made it, which asks for
        // `LocalFree`; freed once.
        unsafe { LocalFree(self.0) };
    }
}

/// One pipe instance with the DACL "this user and `LocalSystem` only".
fn instance(name: &str, sid: &str, first: bool) -> io::Result<NamedPipeServer> {
    // A protected DACL: generic all to the user and to SYSTEM, nobody else.
    let sddl = ffi::wide(&format!("D:P(A;;GA;;;{sid})(A;;GA;;;SY)"));
    let mut descriptor: *mut c_void = ptr::null_mut();
    // SAFETY: `sddl` is NUL-terminated; `descriptor` is a valid out pointer;
    // the size is not wanted.
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &raw mut descriptor,
            ptr::null_mut(),
        )
    };
    if ok == 0 || descriptor.is_null() {
        return Err(io::Error::last_os_error());
    }
    let descriptor = Descriptor(descriptor);
    let mut attributes = SECURITY_ATTRIBUTES {
        length: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        security_descriptor: descriptor.0,
        inherit_handle: 0,
    };
    let mut options = ServerOptions::new();
    options
        .pipe_mode(PipeMode::Message)
        .first_pipe_instance(first)
        .reject_remote_clients(true)
        .in_buffer_size(BUFFER_SIZE)
        .out_buffer_size(BUFFER_SIZE);
    // SAFETY: `attributes` is a valid `SECURITY_ATTRIBUTES` whose descriptor
    // lives until after the call; the system copies it into the pipe.
    let pipe = unsafe {
        options.create_with_security_attributes_raw(name, (&raw mut attributes).cast::<c_void>())
    }?;
    // Use byte reads on both handles. Tokio may read only part of a
    // message, while framing preserves the length of each request.
    if !ffi::set_pipe_mode(&pipe, 0) {
        return Err(io::Error::last_os_error());
    }
    Ok(pipe)
}

impl PipeServer {
    /// Creates the pipe `name` for the user `sid`. Call from a Tokio
    /// runtime.
    ///
    /// # Errors
    ///
    /// The I/O error of the system, including "access denied" when another
    /// process already owns the name.
    pub fn bind(name: &str, sid: &str) -> io::Result<Self> {
        let next = instance(name, sid, true)?;
        Ok(Self {
            name: name.to_owned(),
            sid: sid.to_owned(),
            next,
        })
    }

    /// Waits for a client and returns its connected stream with the
    /// identity the system reports for it.
    ///
    /// # Errors
    ///
    /// An I/O error of the pipe, or `PermissionDenied` when the client's
    /// process cannot be identified (the connection is dropped).
    pub async fn accept(&mut self) -> io::Result<(NamedPipeServer, ClientIdentity)> {
        self.next.connect().await?;
        let ready = instance(&self.name, &self.sid, false)?;
        let connected = std::mem::replace(&mut self.next, ready);
        identify_connected(connected, |stream| {
            // SAFETY: the blocking task owns this connected server stream
            // and the borrow keeps its handle open through the lookup.
            unsafe { identity::identify_client(stream.as_raw_handle()) }
        })
        .await
    }
}

async fn identify_connected(
    connected: NamedPipeServer,
    identify: impl FnOnce(&NamedPipeServer) -> Result<ClientIdentity, identity::IdentityError>
    + Send
    + 'static,
) -> io::Result<(NamedPipeServer, ClientIdentity)> {
    // Cancelling the await detaches the task, which still owns the pipe.
    tokio::task::spawn_blocking(move || {
        let identity = identify(&connected)
            .map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied, error))?;
        Ok((connected, identity))
    })
    .await
    .map_err(io::Error::other)?
}

#[cfg(test)]
mod tests {
    use std::fs::OpenOptions;
    use std::sync::mpsc;

    use super::*;

    #[tokio::test]
    async fn cancellation_keeps_the_connected_pipe_open_until_identity_finishes() {
        let sid = ffi::current_user_sid().unwrap();
        let path = format!(r"\\.\pipe\sinete-cancel-test-{}", std::process::id());
        let server = instance(&path, &sid, true).unwrap();
        assert_eq!(server.info().unwrap().mode, PipeMode::Message);
        let _client = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        server.connect().await.unwrap();
        let (entered, started) = tokio::sync::oneshot::channel();
        let (release, released) = mpsc::channel();
        let (finished, done) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(identify_connected(server, move |stream| {
            entered.send(()).unwrap();
            released.recv().unwrap();
            // SAFETY: the task still owns the connected instance and the
            // client stays open until this test observes the result.
            let result = unsafe { identity::identify_client(stream.as_raw_handle()) };
            finished
                .send(result.as_ref().map(|peer| peer.pid).ok())
                .unwrap();
            result
        }));
        started.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();
        assert_eq!(done.await.unwrap(), Some(std::process::id()));
    }
}
