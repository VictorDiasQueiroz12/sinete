//! The provider's side of the agent's named pipe.
//!
//! One connection per request, no threads: connect, write one frame, read
//! one frame, close. The pipe is `\\.\pipe\sinete-agent-<user SID>`, made
//! by the agent with a DACL for the user and `LocalSystem` only. The client
//! opens it with `SECURITY_IDENTIFICATION`, so a process that squats the
//! name can never act as the caller. A squatter can read a digest (which is
//! not secret) and answer with a bad signature, which the browser rejects;
//! it cannot get a signature, because only the agent holds the session.
//!
//! Waiting is bounded: [`CONNECT_TIMEOUT`] to find a free instance and
//! [`RESPONSE_TIMEOUT`] for the answer, which has to cover the person's
//! answer to the agent's question (a minute) and the Vault.
#![allow(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::ptr;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::ffi::{self, PeekNamedPipe};
use crate::scheme::Scheme;
use crate::wire::{self, ErrorCode, FrameError, Request, Response};

/// How long to look for a free pipe instance.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// How long to wait for the agent's answer.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(100);
/// `SECURITY_IDENTIFICATION`: the server may learn who the client is but
/// not act as it.
const SECURITY_IDENTIFICATION: u32 = 0x0001_0000;
/// `ERROR_PIPE_BUSY`: every instance is in use right now.
const ERROR_PIPE_BUSY: i32 = 231;

/// Why a request did not get its answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientError {
    /// Nothing listens on the pipe: the agent is not running.
    Unavailable,
    /// No answer in time.
    TimedOut,
    /// The answer is not what the protocol says.
    Protocol,
    /// The agent answered with a refusal.
    Agent(ErrorCode),
}

/// The pipe name for this user, found once.
fn pipe_path() -> Option<&'static str> {
    static PATH: OnceLock<Option<String>> = OnceLock::new();
    PATH.get_or_init(|| ffi::current_user_sid().map(|sid| crate::pipe_name(&sid)))
        .as_deref()
}

fn connect() -> Result<File, ClientError> {
    let path = pipe_path().ok_or(ClientError::Unavailable)?;
    let deadline = Instant::now() + CONNECT_TIMEOUT;
    loop {
        let opened = OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(path);
        match opened {
            Ok(file) => return Ok(file),
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                if Instant::now() >= deadline {
                    return Err(ClientError::TimedOut);
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return Err(ClientError::Unavailable),
        }
    }
}

/// Reads exactly `buffer.len()` bytes before `deadline`, without ever
/// blocking in the kernel: it asks how many bytes are waiting first.
fn read_exact_by(file: &mut File, buffer: &mut [u8], deadline: Instant) -> Result<(), ClientError> {
    let mut filled = 0_usize;
    let mut pause = Duration::from_millis(1);
    while filled < buffer.len() {
        let mut available = 0_u32;
        // SAFETY: the handle is the open pipe held by `file`; the buffer
        // arguments are null with length zero and `available` is a valid out
        // pointer.
        let peeked = unsafe {
            PeekNamedPipe(
                file.as_raw_handle(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                &raw mut available,
                ptr::null_mut(),
            )
        };
        if peeked == 0 {
            // The agent closed the pipe before it answered.
            return Err(ClientError::Protocol);
        }
        if available == 0 {
            if Instant::now() >= deadline {
                return Err(ClientError::TimedOut);
            }
            std::thread::sleep(pause);
            pause = (pause * 2).min(Duration::from_millis(20));
            continue;
        }
        let want = buffer.len().saturating_sub(filled);
        let take = want.min(usize::try_from(available).unwrap_or(want));
        let chunk = buffer
            .get_mut(filled..filled.saturating_add(take))
            .ok_or(ClientError::Protocol)?;
        let read = file.read(chunk).map_err(|_| ClientError::Protocol)?;
        if read == 0 {
            return Err(ClientError::Protocol);
        }
        filled = filled.saturating_add(read);
        pause = Duration::from_millis(1);
    }
    Ok(())
}

fn exchange(request: &Request) -> Result<Response, ClientError> {
    let frame = wire::encode_request(request).map_err(|_: FrameError| ClientError::Protocol)?;
    let mut file = connect()?;
    file.write_all(&frame)
        .map_err(|_| ClientError::Unavailable)?;
    let deadline = Instant::now() + RESPONSE_TIMEOUT;
    let mut prefix = [0_u8; 4];
    read_exact_by(&mut file, &mut prefix, deadline)?;
    let len = wire::response_frame_len(prefix).map_err(|_| ClientError::Protocol)?;
    let mut body = vec![0_u8; len];
    read_exact_by(&mut file, &mut body, deadline)?;
    let response = wire::decode_response(&body).map_err(|_| ClientError::Protocol)?;
    match response {
        Response::Error { code, .. } => Err(ClientError::Agent(code)),
        other => Ok(other),
    }
}

/// The public chain of the certificate `certificate_id`, leaf first.
pub(crate) fn chain(certificate_id: &str) -> Result<Vec<Vec<u8>>, ClientError> {
    exchange(&Request::Chain {
        certificate_id: certificate_id.to_owned(),
    })?
    .chain_der()
    .filter(|chain| !chain.is_empty())
    .ok_or(ClientError::Protocol)
}

/// One signature by `certificate_id` over `digest` with `scheme`.
pub(crate) fn sign(
    certificate_id: &str,
    scheme: Scheme,
    digest: &[u8],
    silent: bool,
) -> Result<Vec<u8>, ClientError> {
    exchange(&Request::sign(certificate_id, scheme, digest, silent))?
        .signature_bytes()
        .ok_or(ClientError::Protocol)
}
