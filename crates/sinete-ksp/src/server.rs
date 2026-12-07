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

use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};

use crate::ffi::{
    self, ConvertStringSecurityDescriptorToSecurityDescriptorW, LocalFree, SECURITY_ATTRIBUTES,
};
use crate::identity::{self, ClientIdentity};

/// `SDDL_REVISION_1`.
const SDDL_REVISION_1: u32 = 1;
/// Size of each direction's buffer. A frame is at most 64 KiB.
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
        .first_pipe_instance(first)
        .reject_remote_clients(true)
        .in_buffer_size(BUFFER_SIZE)
        .out_buffer_size(BUFFER_SIZE);
    // SAFETY: `attributes` is a valid `SECURITY_ATTRIBUTES` whose descriptor
    // lives until after the call; the system copies it into the pipe.
    unsafe {
        options.create_with_security_attributes_raw(name, (&raw mut attributes).cast::<c_void>())
    }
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
        let handle = connected.as_raw_handle() as usize;
        // Hashing and checking a signature are blocking work.
        let identity = tokio::task::spawn_blocking(move || {
            let pipe = ptr::with_exposed_provenance_mut::<c_void>(handle);
            // SAFETY: `connected` owns the pipe instance and is held by the
            // async fn, which is suspended at this await until the blocking
            // task finishes, so the handle stays open for the call.
            unsafe { identity::identify_client(pipe) }
        })
        .await
        .map_err(io::Error::other)?
        .map_err(|error| io::Error::new(io::ErrorKind::PermissionDenied, error))?;
        Ok((connected, identity))
    }
}
