//! Who is at the other end of the pipe.
//!
//! The system says: the process id of the pipe's client
//! (`GetNamedPipeClientProcessId`), from it the owner of the process, the
//! path of its executable, the SHA-256 of that file and, when the file has a
//! valid Authenticode signature, the name of the signer. Nothing the client
//! says about itself is used; the client does not say anything before this
//! is read.
//!
//! Limits, stated plainly. The process id could be reused if the client
//! exits between the connection and this lookup; the owner check and the
//! executable path then describe an unrelated process of the same user,
//! which is no worse than the caller being that process. A program can load
//! the provider from a DLL it controls inside a legitimate executable
//! (that is code injection, not something a path can tell). The signature
//! check does not look at revocation: it must not touch the network.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, RawHandle};
use std::ptr;

use aws_lc_rs::digest::{Context, SHA256};
use thiserror::Error;

use crate::ffi::{self, Bool, CERT_CONTEXT, GetNamedPipeClientProcessId};

/// The security identifier of the user this process runs as.
#[must_use]
pub fn current_user_sid() -> Option<String> {
    ffi::current_user_sid()
}

/// What the system reports about the program on the other end of a pipe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientIdentity {
    /// The process id.
    pub pid: u32,
    /// The user the process runs as, as a string security identifier.
    pub user_sid: String,
    /// The full path of its executable.
    pub path: String,
    /// SHA-256 of the executable, 64 lower case hex digits.
    pub sha256: String,
    /// The signer of the executable, when it has a valid Authenticode
    /// signature (certificate simple display name).
    pub publisher: Option<String>,
}

/// Why the client could not be identified.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IdentityError {
    /// The system did not give the client's process.
    #[error("cannot tell which process is at the other end")]
    Unidentified,
}

#[link(name = "wintrust")]
unsafe extern "system" {
    fn WinVerifyTrust(window: isize, action: *const Guid, data: *mut c_void) -> i32;
    fn WTHelperProvDataFromStateData(state: *mut c_void) -> *mut c_void;
    fn WTHelperGetProvSignerFromChain(
        provider: *mut c_void,
        signer: u32,
        counter_signer: Bool,
        counter: u32,
    ) -> *mut c_void;
    fn WTHelperGetProvCertFromChain(signer: *mut c_void, index: u32) -> *mut ProviderCert;
}

#[link(name = "crypt32")]
unsafe extern "system" {
    fn CertGetNameStringW(
        context: *const CERT_CONTEXT,
        kind: u32,
        flags: u32,
        type_parameter: *const c_void,
        name: *mut u16,
        len: u32,
    ) -> u32;
}

#[repr(C)]
#[allow(dead_code, reason = "fields are read by the system")]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

/// `WINTRUST_ACTION_GENERIC_VERIFY_V2`.
static GENERIC_VERIFY_V2: Guid = Guid {
    data1: 0x00aa_c56b,
    data2: 0xcd44,
    data3: 0x11d0,
    data4: [0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee],
};

#[repr(C)]
#[allow(dead_code, reason = "fields are read by the system")]
struct WintrustFileInfo {
    size: u32,
    file_path: *const u16,
    file: *mut c_void,
    known_subject: *const Guid,
}

#[repr(C)]
#[allow(dead_code, reason = "fields are read by the system")]
struct WintrustData {
    size: u32,
    policy_callback_data: *mut c_void,
    sip_client_data: *mut c_void,
    ui_choice: u32,
    revocation_checks: u32,
    union_choice: u32,
    file: *mut WintrustFileInfo,
    state_action: u32,
    state_data: *mut c_void,
    url_reference: *mut u16,
    provider_flags: u32,
    ui_context: u32,
    signature_settings: *mut c_void,
}

/// The start of `CRYPT_PROVIDER_CERT`.
#[repr(C)]
#[allow(dead_code, reason = "fields are read by the system")]
struct ProviderCert {
    size: u32,
    certificate: *const CERT_CONTEXT,
}

const WTD_UI_NONE: u32 = 2;
const WTD_REVOKE_NONE: u32 = 0;
const WTD_CHOICE_FILE: u32 = 1;
const WTD_STATEACTION_VERIFY: u32 = 1;
const WTD_STATEACTION_CLOSE: u32 = 2;
/// No revocation lookup and no network retrieval of anything.
const WTD_REVOCATION_CHECK_NONE: u32 = 0x10;
const WTD_CACHE_ONLY_URL_RETRIEVAL: u32 = 0x1000;
const CERT_NAME_SIMPLE_DISPLAY_TYPE: u32 = 4;
/// `INVALID_HANDLE_VALUE` as the window of `WinVerifyTrust`: no interface.
const NO_WINDOW: isize = -1;

/// The identity of the client connected to the pipe server handle `pipe`.
///
/// # Errors
///
/// [`IdentityError::Unidentified`] when the system does not name the
/// client's process, its owner or its executable.
///
/// # Safety
///
/// `pipe` must be the handle of a connected named pipe server instance that
/// stays open for the duration of the call.
pub unsafe fn identify_client(pipe: RawHandle) -> Result<ClientIdentity, IdentityError> {
    let mut pid = 0_u32;
    // SAFETY: `pipe` is the handle of a connected named pipe server
    // instance held by the caller; `pid` is a valid out pointer.
    if unsafe { GetNamedPipeClientProcessId(pipe, &raw mut pid) } == 0 || pid == 0 {
        return Err(IdentityError::Unidentified);
    }
    identify_pid(pid)
}

/// The identity of the process `pid`.
pub(crate) fn identify_pid(pid: u32) -> Result<ClientIdentity, IdentityError> {
    let process = ffi::open_process(pid).ok_or(IdentityError::Unidentified)?;
    let user_sid = ffi::process_user_sid(process.raw()).ok_or(IdentityError::Unidentified)?;
    let path = ffi::process_image_path(&process).ok_or(IdentityError::Unidentified)?;
    let (sha256, publisher) = file_facts(&path).ok_or(IdentityError::Unidentified)?;
    Ok(ClientIdentity {
        pid,
        user_sid,
        path,
        sha256,
        publisher,
    })
}

fn file_facts(path: &str) -> Option<(String, Option<String>)> {
    // FILE_SHARE_READ: no other opener may write, rename or delete the
    // image while its bytes and embedded signature are being checked.
    let mut file = OpenOptions::new()
        .read(true)
        .share_mode(1)
        .open(path)
        .ok()?;
    let sha256 = sha256_hex(&mut file)?;
    file.rewind().ok()?;
    Some((sha256, publisher(path, &file)))
}

/// Lower case hexadecimal.
fn hex(bytes: &[u8]) -> String {
    let mut text = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        for nibble in [byte >> 4, byte & 0x0f] {
            text.extend(char::from_digit(u32::from(nibble), 16));
        }
    }
    text
}

fn sha256_hex(file: &mut File) -> Option<String> {
    let mut context = Context::new(&SHA256);
    let mut buffer = vec![0_u8; 64 * 1024];
    loop {
        let read = file.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        context.update(buffer.get(..read)?);
    }
    let digest = context.finish();
    Some(hex(digest.as_ref()))
}

/// The signer's name when the file's Authenticode signature is valid and
/// chains to a trusted root; `None` for an unsigned file, a signature that
/// does not verify or no name.
fn publisher(path: &str, image: &File) -> Option<String> {
    let path = ffi::wide(path);
    let mut file = WintrustFileInfo {
        size: u32::try_from(size_of::<WintrustFileInfo>()).ok()?,
        file_path: path.as_ptr(),
        file: image.as_raw_handle(),
        known_subject: ptr::null(),
    };
    let mut data = WintrustData {
        size: u32::try_from(size_of::<WintrustData>()).ok()?,
        policy_callback_data: ptr::null_mut(),
        sip_client_data: ptr::null_mut(),
        ui_choice: WTD_UI_NONE,
        revocation_checks: WTD_REVOKE_NONE,
        union_choice: WTD_CHOICE_FILE,
        file: &raw mut file,
        state_action: WTD_STATEACTION_VERIFY,
        state_data: ptr::null_mut(),
        url_reference: ptr::null_mut(),
        provider_flags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
        ui_context: 0,
        signature_settings: ptr::null_mut(),
    };
    // SAFETY: `data` and the file information it points to are fully
    // initialized and outlive both calls; the state it returns is closed
    // below whatever the result.
    let status = unsafe {
        WinVerifyTrust(
            NO_WINDOW,
            &raw const GENERIC_VERIFY_V2,
            (&raw mut data).cast::<c_void>(),
        )
    };
    let name = if status == 0 {
        signer_name(data.state_data)
    } else {
        None
    };
    data.state_action = WTD_STATEACTION_CLOSE;
    // SAFETY: closes the state opened by the verify call above, with the
    // same data.
    unsafe {
        WinVerifyTrust(
            NO_WINDOW,
            &raw const GENERIC_VERIFY_V2,
            (&raw mut data).cast::<c_void>(),
        );
    }
    name
}

/// The display name of the first signer's certificate in a verified state.
fn signer_name(state: *mut c_void) -> Option<String> {
    if state.is_null() {
        return None;
    }
    // SAFETY: `state` is the state handle of a successful verification that
    // has not been closed; the helpers return null on failure, which is
    // checked, and pointers into that state, valid until it is closed.
    let certificate = unsafe {
        let provider = WTHelperProvDataFromStateData(state);
        if provider.is_null() {
            return None;
        }
        let signer = WTHelperGetProvSignerFromChain(provider, 0, 0, 0);
        if signer.is_null() {
            return None;
        }
        let entry = WTHelperGetProvCertFromChain(signer, 0);
        if entry.is_null() {
            return None;
        }
        (*entry).certificate
    };
    if certificate.is_null() {
        return None;
    }
    let mut name = vec![0_u16; 512];
    // SAFETY: `certificate` is a live context of the open state; `name` is
    // writable for 512 units.
    let written = unsafe {
        CertGetNameStringW(
            certificate,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            ptr::null(),
            name.as_mut_ptr(),
            512,
        )
    };
    // The count includes the terminating NUL; one means an empty name.
    let units = name.get(..usize::try_from(written).ok()?.checked_sub(1)?)?;
    (!units.is_empty()).then(|| String::from_utf16_lossy(units))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn changed_bytes_with_the_same_path_size_and_timestamp_get_a_new_hash() {
        let mut nonce = [0_u8; 16];
        aws_lc_rs::rand::fill(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!("sinete-image-{}.exe", hex(&nonce)));
        std::fs::write(&path, b"one").unwrap();
        let modified = std::fs::metadata(&path).unwrap().modified().unwrap();
        let name = path.to_str().unwrap();
        let original = file_facts(name).unwrap();
        std::fs::write(&path, b"two").unwrap();
        File::options()
            .write(true)
            .open(&path)
            .unwrap()
            .set_modified(modified)
            .unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().modified().unwrap(),
            modified
        );
        assert_ne!(file_facts(name).unwrap().0, original.0);
        std::fs::remove_file(path).unwrap();
    }
}
