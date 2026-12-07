//! The Windows API declarations this crate uses, and the small safe
//! wrappers around the ones every module needs.
//!
//! `windows-sys` is not a workspace dependency, so the few functions and
//! structures are declared by hand, 64-bit layouts as in the SDK headers
//! (`repr(C)` gives the padding the compiler adds there).
#![allow(unsafe_code)]
#![allow(non_snake_case, non_camel_case_types)]

use std::ffi::c_void;
use std::ptr;

pub(crate) type Handle = *mut c_void;
pub(crate) type Bool = i32;

pub(crate) const TOKEN_QUERY: u32 = 0x0008;
pub(crate) const TOKEN_USER_CLASS: u32 = 1;
pub(crate) const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;

/// `TOKEN_USER`: the SID, then its attributes.
#[repr(C)]
#[allow(dead_code, reason = "fields are read or written by the system")]
pub(crate) struct TOKEN_USER {
    pub(crate) sid: *mut c_void,
    pub(crate) attributes: u32,
}

/// `SECURITY_ATTRIBUTES`.
#[repr(C)]
#[allow(dead_code, reason = "fields are read or written by the system")]
pub(crate) struct SECURITY_ATTRIBUTES {
    pub(crate) length: u32,
    pub(crate) security_descriptor: *mut c_void,
    pub(crate) inherit_handle: Bool,
}

/// `CRYPT_DATA_BLOB`.
#[repr(C)]
#[allow(dead_code, reason = "fields are read or written by the system")]
pub(crate) struct CRYPT_DATA_BLOB {
    pub(crate) len: u32,
    pub(crate) data: *mut u8,
}

/// The start of `CERT_CONTEXT`.
#[repr(C)]
#[allow(dead_code, reason = "fields are read or written by the system")]
pub(crate) struct CERT_CONTEXT {
    pub(crate) encoding_type: u32,
    pub(crate) encoded: *mut u8,
    pub(crate) encoded_len: u32,
    pub(crate) info: *mut c_void,
    pub(crate) store: *mut c_void,
}

/// `CRYPT_KEY_PROV_INFO`.
#[repr(C)]
#[allow(dead_code, reason = "fields are read or written by the system")]
pub(crate) struct CRYPT_KEY_PROV_INFO {
    pub(crate) container_name: *mut u16,
    pub(crate) provider_name: *mut u16,
    pub(crate) provider_type: u32,
    pub(crate) flags: u32,
    pub(crate) param_count: u32,
    pub(crate) params: *mut c_void,
    pub(crate) key_spec: u32,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    pub(crate) fn CloseHandle(handle: Handle) -> Bool;
    pub(crate) fn GetCurrentProcess() -> Handle;
    pub(crate) fn OpenProcess(access: u32, inherit: Bool, pid: u32) -> Handle;
    pub(crate) fn QueryFullProcessImageNameW(
        process: Handle,
        flags: u32,
        name: *mut u16,
        len: *mut u32,
    ) -> Bool;
    pub(crate) fn LocalFree(memory: *mut c_void) -> *mut c_void;
    pub(crate) fn ReadFile(
        file: Handle,
        buffer: *mut u8,
        len: u32,
        read: *mut u32,
        overlapped: *mut c_void,
    ) -> Bool;
    fn SetNamedPipeHandleState(
        pipe: Handle,
        mode: *const u32,
        max_collection_count: *const u32,
        collect_data_timeout: *const u32,
    ) -> Bool;
    pub(crate) fn GetNamedPipeClientProcessId(pipe: Handle, pid: *mut u32) -> Bool;
    pub(crate) fn GetNamedPipeServerProcessId(pipe: Handle, pid: *mut u32) -> Bool;
    #[cfg(test)]
    pub(crate) fn GetLastError() -> u32;
}

#[link(name = "advapi32")]
unsafe extern "system" {
    pub(crate) fn OpenProcessToken(process: Handle, access: u32, token: *mut Handle) -> Bool;
    pub(crate) fn GetTokenInformation(
        token: Handle,
        class: u32,
        information: *mut c_void,
        len: u32,
        needed: *mut u32,
    ) -> Bool;
    pub(crate) fn ConvertSidToStringSidW(sid: *mut c_void, string: *mut *mut u16) -> Bool;
    pub(crate) fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl: *const u16,
        revision: u32,
        descriptor: *mut *mut c_void,
        size: *mut u32,
    ) -> Bool;
}

/// An owned kernel handle, closed on drop.
pub(crate) struct OwnedKernelHandle(Handle);

impl OwnedKernelHandle {
    /// The raw handle, for calls that borrow it.
    pub(crate) fn raw(&self) -> Handle {
        self.0
    }
}

impl Drop for OwnedKernelHandle {
    fn drop(&mut self) {
        // SAFETY: the handle was returned by the system to this value alone
        // and is closed once, here.
        unsafe { CloseHandle(self.0) };
    }
}

/// The UTF-16 form of `text` with a terminating NUL.
pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Reads a NUL-terminated UTF-16 string of at most `max` units, or `None`
/// for a null pointer or a longer string.
///
/// # Safety
///
/// `p` must be null or point to a NUL-terminated UTF-16 string.
pub(crate) unsafe fn read_wide(p: *const u16, max: usize) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let mut units = Vec::new();
    for i in 0..max {
        // SAFETY: the caller guarantees a NUL-terminated string, and the loop
        // stops at the first NUL, so every offset read is inside the string.
        let unit = unsafe { *p.add(i) };
        if unit == 0 {
            return Some(String::from_utf16_lossy(&units));
        }
        units.push(unit);
    }
    None
}

/// The user of the process whose handle is `process`, as a string
/// security identifier. `None` when the system will not say.
pub(crate) fn process_user_sid(process: Handle) -> Option<String> {
    let mut token: Handle = ptr::null_mut();
    // SAFETY: `process` is a valid process handle held by the caller and
    // `token` is a valid out pointer.
    if unsafe { OpenProcessToken(process, TOKEN_QUERY, &raw mut token) } == 0 {
        return None;
    }
    let token = OwnedKernelHandle(token);
    let mut needed = 0_u32;
    // SAFETY: a null buffer of length zero asks for the size.
    unsafe {
        GetTokenInformation(
            token.raw(),
            TOKEN_USER_CLASS,
            ptr::null_mut(),
            0,
            &raw mut needed,
        );
    }
    if needed == 0 {
        return None;
    }
    // `u64` units keep the buffer aligned for the pointer inside `TOKEN_USER`.
    let units = usize::try_from(needed).ok()?.div_ceil(8);
    let mut buffer = vec![0_u64; units];
    // SAFETY: `buffer` is writable for `needed` bytes (it has at least that
    // many) and 8-byte aligned.
    let ok = unsafe {
        GetTokenInformation(
            token.raw(),
            TOKEN_USER_CLASS,
            buffer.as_mut_ptr().cast::<c_void>(),
            needed,
            &raw mut needed,
        )
    };
    if ok == 0 {
        return None;
    }
    // SAFETY: the call succeeded, so the buffer starts with a `TOKEN_USER`
    // whose SID points into the same buffer.
    let sid = unsafe { (*buffer.as_ptr().cast::<TOKEN_USER>()).sid };
    let mut text: *mut u16 = ptr::null_mut();
    // SAFETY: `sid` is a valid SID inside `buffer`, `text` a valid out
    // pointer.
    if unsafe { ConvertSidToStringSidW(sid, &raw mut text) } == 0 || text.is_null() {
        return None;
    }
    // SAFETY: on success `text` is a NUL-terminated string the system
    // allocated; it is copied and then freed once.
    let result = unsafe { read_wide(text, 256) };
    // SAFETY: `text` was allocated by `ConvertSidToStringSidW`, which asks
    // for `LocalFree`.
    unsafe { LocalFree(text.cast::<c_void>()) };
    result
}

/// The security identifier of the user this process runs as.
pub(crate) fn current_user_sid() -> Option<String> {
    // SAFETY: the pseudo handle of the current process is always valid.
    let process = unsafe { GetCurrentProcess() };
    process_user_sid(process)
}

/// The full path of the executable of the process with id `pid`, and its
/// owner, from a handle opened with limited query rights.
pub(crate) fn open_process(pid: u32) -> Option<OwnedKernelHandle> {
    // SAFETY: plain call with values; a null result is handled.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    (!handle.is_null()).then(|| OwnedKernelHandle(handle))
}

/// The path of the executable of the process `process`.
pub(crate) fn process_image_path(process: &OwnedKernelHandle) -> Option<String> {
    let mut buffer = vec![0_u16; 32_768];
    let mut len = u32::try_from(buffer.len()).ok()?;
    // SAFETY: `buffer` is writable for `len` units; `len` is updated to the
    // number written, without the NUL.
    let ok =
        unsafe { QueryFullProcessImageNameW(process.raw(), 0, buffer.as_mut_ptr(), &raw mut len) };
    if ok == 0 {
        return None;
    }
    let text = buffer.get(..usize::try_from(len).ok()?)?;
    Some(String::from_utf16_lossy(text))
}

/// Sets the read and wait mode of a pipe.
pub(crate) fn set_pipe_mode(pipe: &impl std::os::windows::io::AsHandle, mode: u32) -> bool {
    use std::os::windows::io::AsRawHandle as _;
    let pipe = pipe.as_handle();
    // SAFETY: pipe borrows a live handle and mode lives through the call.
    unsafe {
        SetNamedPipeHandleState(
            pipe.as_raw_handle(),
            &raw const mode,
            ptr::null(),
            ptr::null(),
        ) != 0
    }
}

/// The last error of the calling thread, for the tests.
#[cfg(test)]
pub(crate) fn last_error() -> u32 {
    // SAFETY: plain call, no arguments.
    unsafe { GetLastError() }
}
