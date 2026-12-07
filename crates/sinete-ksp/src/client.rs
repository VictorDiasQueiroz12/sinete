//! The provider's side of the agent's named pipe.
//!
//! One connection per request, no threads: connect, write one frame, read
//! one frame, close. The pipe is `\\.\pipe\sinete-agent-<user SID>`, made
//! by the agent with a DACL for the user and `LocalSystem` only. The client
//! uses `SECURITY_IDENTIFICATION` and checks the connected server's user and
//! protected MSI image before sending a request.
//!
//! Connection, request and response share an absolute deadline. Signing
//! allows time for confirmation and the Vault. Chain lookup is local.
#![allow(unsafe_code)]

use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr;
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

fn connect(
    deadline: Instant,
    expected_image: impl FnOnce() -> Option<String>,
) -> Result<File, ClientError> {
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
                authenticate_server(&file, &expected_image().ok_or(ClientError::Unavailable)?)?;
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

// FOLDERID_ProgramFilesX64, the MSI's ProgramFiles64Folder.
static PROGRAM_FILES_X64: Guid = Guid {
    data1: 0x6d80_9377,
    data2: 0x6af0,
    data3: 0x444b,
    data4: [0x89, 0x57, 0xa3, 0x77, 0x3f, 0x02, 0x20, 0x0e],
};

#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

#[link(name = "shell32")]
unsafe extern "system" {
    fn SHGetKnownFolderPath(
        id: *const Guid,
        flags: u32,
        token: ffi::Handle,
        path: *mut *mut u16,
    ) -> i32;
}

#[link(name = "ole32")]
unsafe extern "system" {
    fn CoTaskMemFree(memory: *mut std::ffi::c_void);
}

fn installed_agent_image() -> Option<String> {
    // KF_FLAG_DEFAULT_PATH | KF_FLAG_DONT_VERIFY: use the fixed system
    // location and avoid any filesystem lookups from within the provider.
    let mut path = ptr::null_mut();
    // SAFETY: the GUID and out pointer have the declared layouts; a null
    // token selects the current user.
    let status = unsafe {
        SHGetKnownFolderPath(
            &raw const PROGRAM_FILES_X64,
            0x4400,
            ptr::null_mut(),
            &raw mut path,
        )
    };
    // SAFETY: on success path is a NUL-terminated string owned by this call.
    let folder = if status == 0 {
        unsafe { ffi::read_wide(path, 32_767) }
    } else {
        None
    };
    // SAFETY: the API requires freeing its output even on failure. Null is allowed.
    unsafe { CoTaskMemFree(path.cast()) };
    Some(
        Path::new(&folder?)
            .join("Sinete")
            .join("sinete-agent-ui.exe")
            .to_str()?
            .to_owned(),
    )
}

fn authenticate_server(pipe: &File, expected_image: &str) -> Result<(), ClientError> {
    let mut pid = 0;
    // SAFETY: pipe is the connected client handle and pid is writable.
    if unsafe { ffi::GetNamedPipeServerProcessId(pipe.as_raw_handle(), &raw mut pid) } == 0 {
        return Err(ClientError::Unavailable);
    }
    let process = ffi::open_process(pid).ok_or(ClientError::Unavailable)?;
    let server_user = ffi::process_user_sid(process.raw()).ok_or(ClientError::Unavailable)?;
    let own_user = ffi::current_user_sid().ok_or(ClientError::Unavailable)?;
    let image = ffi::process_image_path(&process).ok_or(ClientError::Unavailable)?;
    if server_user != own_user || !image.eq_ignore_ascii_case(expected_image) {
        return Err(ClientError::Unavailable);
    }
    Ok(())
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

fn read_exact_by(file: &File, mut buffer: &mut [u8], deadline: Instant) -> Result<(), ClientError> {
    while !buffer.is_empty() {
        remaining(deadline)?;
        let mut read = 0;
        let len = u32::try_from(buffer.len()).map_err(|_| ClientError::Protocol)?;
        // ReadFile preserves ERROR_NO_DATA. std::fs::File maps it to EOF.
        // SAFETY: the pipe was opened for synchronous I/O, buffer is writable
        // for len bytes, and read is a valid out pointer.
        let ok = unsafe {
            ffi::ReadFile(
                file.as_raw_handle(),
                buffer.as_mut_ptr(),
                len,
                &raw mut read,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            if io::Error::last_os_error().raw_os_error() == Some(ERROR_NO_DATA) {
                pause(deadline)?;
                continue;
            }
            return Err(ClientError::Protocol);
        }
        if read == 0 {
            return Err(ClientError::Protocol);
        }
        let read = usize::try_from(read).map_err(|_| ClientError::Protocol)?;
        buffer = buffer.get_mut(read..).ok_or(ClientError::Protocol)?;
    }
    Ok(())
}

fn exchange(request: &Request, timeout: Duration) -> Result<Response, ClientError> {
    let deadline = Instant::now() + timeout;
    let frame = wire::encode_request(request).map_err(|_: FrameError| ClientError::Protocol)?;
    #[cfg(not(test))]
    let mut file = connect(deadline, installed_agent_image)?;
    #[cfg(test)]
    let mut file = connect(deadline, || {
        std::env::current_exe().ok()?.to_str().map(str::to_owned)
    })?;
    write_all_by(&mut file, &frame, deadline)?;
    let mut prefix = [0_u8; 4];
    read_exact_by(&file, &mut prefix, deadline)?;
    let len = wire::response_frame_len(prefix).map_err(|_| ClientError::Protocol)?;
    let mut body = vec![0_u8; len];
    read_exact_by(&file, &mut body, deadline)?;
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
pub(crate) fn connect_to_installed_agent() -> Result<(), ClientError> {
    let expected = installed_agent_image().expect("the system has a 64-bit Program Files folder");
    connect(Instant::now() + CONNECT_TIMEOUT, || Some(expected)).map(drop)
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
        let read_deadline = Instant::now() + Duration::from_millis(100);
        assert_eq!(
            read_exact_by(&client, &mut [0], read_deadline),
            Err(ClientError::TimedOut)
        );
        assert!(Instant::now() < read_deadline + Duration::from_secs(2));
        let deadline = Instant::now() + Duration::from_millis(100);
        let frame = vec![0_u8; 1024 * 1024];
        assert_eq!(
            write_all_by(&mut client, &frame, deadline),
            Err(ClientError::TimedOut)
        );
        assert!(Instant::now() < deadline + Duration::from_secs(2));
        assert_eq!(
            read_exact_by(&client, &mut [0], deadline),
            Err(ClientError::TimedOut)
        );
    }
}
