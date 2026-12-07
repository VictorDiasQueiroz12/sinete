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
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use crate::ffi;
use crate::scheme::Scheme;
use crate::wire::{self, ErrorCode, FrameError, Request, Response};

/// How long to look for a free pipe instance.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// How long to wait for the agent's answer.
const SIGN_TIMEOUT: Duration = Duration::from_secs(100);
/// Chain lookup requires no confirmation and does no network I/O.
const CHAIN_TIMEOUT: Duration = Duration::from_secs(5);
const POLL_INTERVAL: Duration = Duration::from_millis(5);
const ERROR_NO_DATA: i32 = 232;
const PIPE_NOWAIT: u32 = 1;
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

fn connect(deadline: Instant) -> Result<File, ClientError> {
    let path = pipe_path().ok_or(ClientError::Unavailable)?;
    let deadline = deadline.min(Instant::now() + CONNECT_TIMEOUT);
    loop {
        remaining(deadline)?;
        let opened = OpenOptions::new()
            .read(true)
            .write(true)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(path);
        match opened {
            Ok(file) => {
                set_nowait(&file)?;
                return Ok(file);
            }
            Err(error) if error.raw_os_error() == Some(ERROR_PIPE_BUSY) => {
                pause(deadline)?;
            }
            Err(_) => return Err(ClientError::Unavailable),
        }
    }
}

fn remaining(deadline: Instant) -> Result<Duration, ClientError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or(ClientError::TimedOut)
}

fn pause(deadline: Instant) -> Result<(), ClientError> {
    std::thread::sleep(POLL_INTERVAL.min(remaining(deadline)?));
    Ok(())
}

fn set_nowait(file: &File) -> Result<(), ClientError> {
    if ffi::set_pipe_mode(file, PIPE_NOWAIT) {
        Ok(())
    } else {
        Err(ClientError::Unavailable)
    }
}

fn write_all_by(file: &mut File, mut frame: &[u8], deadline: Instant) -> Result<(), ClientError> {
    while !frame.is_empty() {
        remaining(deadline)?;
        // In PIPE_NOWAIT the OS returns immediately. A full message-type pipe
        // reports zero bytes written, and leaves no pending operation.
        match file.write(frame) {
            Ok(0) => pause(deadline)?,
            Ok(written) => frame = frame.get(written..).ok_or(ClientError::Protocol)?,
            Err(_) => return Err(ClientError::Unavailable),
        }
    }
    Ok(())
}

fn read_exact_by(
    file: &mut File,
    mut buffer: &mut [u8],
    deadline: Instant,
) -> Result<(), ClientError> {
    while !buffer.is_empty() {
        remaining(deadline)?;
        match file.read(buffer) {
            Ok(0) => return Err(ClientError::Protocol),
            Ok(read) => buffer = buffer.get_mut(read..).ok_or(ClientError::Protocol)?,
            Err(error) if error.raw_os_error() == Some(ERROR_NO_DATA) => pause(deadline)?,
            Err(_) => return Err(ClientError::Protocol),
        }
    }
    Ok(())
}

fn exchange(request: &Request, timeout: Duration) -> Result<Response, ClientError> {
    let deadline = Instant::now() + timeout;
    let frame = wire::encode_request(request).map_err(|_: FrameError| ClientError::Protocol)?;
    let mut file = connect(deadline)?;
    write_all_by(&mut file, &frame, deadline)?;
    let mut prefix = [0_u8; 4];
    read_exact_by(&mut file, &mut prefix, deadline)?;
    let len = wire::response_frame_len(prefix).map_err(|_| ClientError::Protocol)?;
    let mut body = vec![0_u8; len];
    read_exact_by(&mut file, &mut body, deadline)?;
    remaining(deadline)?;
    let response = wire::decode_response(&body).map_err(|_| ClientError::Protocol)?;
    match response {
        Response::Error { code, .. } => Err(ClientError::Agent(code)),
        other => Ok(other),
    }
}

/// The public chain of the certificate `certificate_id`, leaf first.
pub(crate) fn chain(certificate_id: &str) -> Result<Vec<Vec<u8>>, ClientError> {
    exchange(
        &Request::Chain {
            certificate_id: certificate_id.to_owned(),
        },
        CHAIN_TIMEOUT,
    )?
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
    exchange(
        &Request::sign(certificate_id, scheme, digest, silent),
        SIGN_TIMEOUT,
    )?
    .signature_bytes()
    .ok_or(ClientError::Protocol)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::windows::named_pipe::ServerOptions;

    #[tokio::test]
    async fn pipe_writes_and_reads_respect_the_same_absolute_deadline() {
        let path = format!(r"\\.\pipe\sinete-deadline-test-{}", std::process::id());
        let server = ServerOptions::new()
            .in_buffer_size(4096)
            .create(&path)
            .unwrap();
        let mut client = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        server.connect().await.unwrap();
        set_nowait(&client).unwrap();
        let deadline = Instant::now() + Duration::from_millis(100);
        let frame = vec![0_u8; 1024 * 1024];
        assert_eq!(
            write_all_by(&mut client, &frame, deadline),
            Err(ClientError::TimedOut)
        );
        assert!(Instant::now() < deadline + Duration::from_secs(2));
        assert_eq!(
            read_exact_by(&mut client, &mut [0], deadline),
            Err(ClientError::TimedOut)
        );
    }
}
