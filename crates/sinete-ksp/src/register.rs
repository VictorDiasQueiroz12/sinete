//! Registering the provider with CNG, and undoing it.
//!
//! Registration writes to `HKLM`, so it needs an administrator. The MSI does
//! it through `sinete-ksp-setup`. Spike S0w found that the image must be the
//! bare file name with the DLL in `C:\Windows\System32`, and that
//! `BCryptRegisterProvider` with one `NCRYPT_KEY_STORAGE_INTERFACE`
//! interface, followed by `BCryptAddContextFunctionProvider`, is the
//! sequence that works.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::ptr;

use thiserror::Error;

use crate::ffi;
use crate::{PROVIDER_IMAGE, PROVIDER_NAME};

/// `NCRYPT_KEY_STORAGE_INTERFACE`.
const NCRYPT_KEY_STORAGE_INTERFACE: u32 = 0x0001_0001;
/// `CRYPT_LOCAL`.
const CRYPT_LOCAL: u32 = 1;
/// `CRYPT_OVERWRITE`.
const CRYPT_OVERWRITE: u32 = 1;
/// `CRYPT_PRIORITY_BOTTOM`.
const CRYPT_PRIORITY_BOTTOM: u32 = 0xffff_ffff;
/// The function name the key storage router looks for.
const KEY_STORAGE: &str = "KEY_STORAGE";

/// `CRYPT_INTERFACE_REG`.
#[repr(C)]
#[allow(dead_code, reason = "fields are read by the system")]
struct InterfaceReg {
    interface: u32,
    flags: u32,
    function_count: u32,
    functions: *mut *mut u16,
}

/// `CRYPT_IMAGE_REG`.
#[repr(C)]
#[allow(dead_code, reason = "fields are read by the system")]
struct ImageReg {
    image: *mut u16,
    interface_count: u32,
    interfaces: *mut *mut InterfaceReg,
}

/// `CRYPT_PROVIDER_REG`.
#[repr(C)]
#[allow(dead_code, reason = "fields are read by the system")]
struct ProviderReg {
    alias_count: u32,
    aliases: *mut *mut u16,
    user_mode: *mut ImageReg,
    kernel_mode: *mut ImageReg,
}

#[link(name = "kernel32")]
unsafe extern "system" {
    fn LoadLibraryW(name: *const u16) -> *mut c_void;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
}

type RegisterFn = unsafe extern "system" fn(*const u16, u32, *const ProviderReg) -> i32;
type UnregisterFn = unsafe extern "system" fn(*const u16) -> i32;
type AddFn = unsafe extern "system" fn(u32, *const u16, u32, *const u16, *const u16, u32) -> i32;
type RemoveFn = unsafe extern "system" fn(u32, *const u16, u32, *const u16, *const u16) -> i32;

/// The registration functions. They are not in the import library of
/// `bcrypt.dll` that the linker has, so they are looked up by name.
struct Bcrypt {
    register: RegisterFn,
    unregister: UnregisterFn,
    add: AddFn,
    remove: RemoveFn,
}

impl Bcrypt {
    fn load() -> Option<Self> {
        let library = ffi::wide("bcrypt.dll");
        // SAFETY: `library` is NUL-terminated; a null result is handled.
        let module = unsafe { LoadLibraryW(library.as_ptr()) };
        if module.is_null() {
            return None;
        }
        let find = |name: &'static [u8]| -> Option<*mut c_void> {
            // SAFETY: `module` is a loaded module and `name` is NUL-terminated.
            let found = unsafe { GetProcAddress(module, name.as_ptr()) };
            (!found.is_null()).then_some(found)
        };
        let register = find(b"BCryptRegisterProvider\0")?;
        let unregister = find(b"BCryptUnregisterProvider\0")?;
        let add = find(b"BCryptAddContextFunctionProvider\0")?;
        let remove = find(b"BCryptRemoveContextFunctionProvider\0")?;
        // SAFETY: each address is the exported function of that name, whose
        // signature in `bcrypt.h` is the one of the type it is cast to.
        unsafe {
            Some(Self {
                register: std::mem::transmute::<*mut c_void, RegisterFn>(register),
                unregister: std::mem::transmute::<*mut c_void, UnregisterFn>(unregister),
                add: std::mem::transmute::<*mut c_void, AddFn>(add),
                remove: std::mem::transmute::<*mut c_void, RemoveFn>(remove),
            })
        }
    }
}

/// Why registration or its undoing failed, with the `NTSTATUS`.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegisterError {
    /// `bcrypt.dll` does not export the registration functions.
    #[error("the registration functions are not available")]
    Unavailable,
    /// `BCryptRegisterProvider` failed.
    #[error("registering the provider failed: {0:#010x}")]
    Register(u32),
    /// `BCryptAddContextFunctionProvider` failed.
    #[error("adding the provider to the key storage context failed: {0:#010x}")]
    AddContext(u32),
    /// `BCryptUnregisterProvider` failed.
    #[error("unregistering the provider failed: {0:#010x}")]
    Unregister(u32),
}

fn code(status: i32) -> u32 {
    status.cast_unsigned()
}

/// Registers [`PROVIDER_NAME`] with the DLL [`PROVIDER_IMAGE`] as its key
/// storage provider, for the whole computer. Needs an administrator, and
/// the DLL must already be in `C:\Windows\System32`. Registering again
/// overwrites.
///
/// # Errors
///
/// [`RegisterError`] with the status the system returned.
pub fn register_provider() -> Result<(), RegisterError> {
    let bcrypt = Bcrypt::load().ok_or(RegisterError::Unavailable)?;
    let name = ffi::wide(PROVIDER_NAME);
    let mut image_name = ffi::wide(PROVIDER_IMAGE);
    let mut function = ffi::wide(KEY_STORAGE);
    let mut functions = [function.as_mut_ptr()];
    let mut interface = InterfaceReg {
        interface: NCRYPT_KEY_STORAGE_INTERFACE,
        flags: CRYPT_LOCAL,
        function_count: 1,
        functions: functions.as_mut_ptr(),
    };
    let mut interfaces = [&raw mut interface];
    let mut image = ImageReg {
        image: image_name.as_mut_ptr(),
        interface_count: 1,
        interfaces: interfaces.as_mut_ptr(),
    };
    let registration = ProviderReg {
        alias_count: 0,
        aliases: ptr::null_mut(),
        user_mode: &raw mut image,
        kernel_mode: ptr::null_mut(),
    };
    // SAFETY: `name` is NUL-terminated and `registration` points to the
    // structures above, which hold only pointers to the buffers declared
    // before them and outlive the call.
    let status =
        unsafe { (bcrypt.register)(name.as_ptr(), CRYPT_OVERWRITE, &raw const registration) };
    if status != 0 {
        return Err(RegisterError::Register(code(status)));
    }
    // SAFETY: all strings are NUL-terminated and live through the call; a
    // null context is the default one.
    let status = unsafe {
        (bcrypt.add)(
            CRYPT_LOCAL,
            ptr::null(),
            NCRYPT_KEY_STORAGE_INTERFACE,
            function.as_ptr(),
            name.as_ptr(),
            CRYPT_PRIORITY_BOTTOM,
        )
    };
    if status != 0 {
        return Err(RegisterError::AddContext(code(status)));
    }
    Ok(())
}

/// Removes the registration made by [`register_provider`]. A provider that
/// is not registered is not an error. The DLL stays where it is.
///
/// # Errors
///
/// [`RegisterError::Unregister`] if the system refuses.
pub fn unregister_provider() -> Result<(), RegisterError> {
    let bcrypt = Bcrypt::load().ok_or(RegisterError::Unavailable)?;
    let name = ffi::wide(PROVIDER_NAME);
    let function = ffi::wide(KEY_STORAGE);
    // SAFETY: all strings are NUL-terminated and live through the call. A
    // failure here (the function was never added) does not stop the
    // unregistration.
    unsafe {
        (bcrypt.remove)(
            CRYPT_LOCAL,
            ptr::null(),
            NCRYPT_KEY_STORAGE_INTERFACE,
            function.as_ptr(),
            name.as_ptr(),
        );
    }
    // SAFETY: `name` is NUL-terminated and lives through the call.
    let status = unsafe { (bcrypt.unregister)(name.as_ptr()) };
    // `STATUS_NOT_FOUND` (0xc0000225): nothing to remove.
    if status != 0 && code(status) != 0xc000_0225 {
        return Err(RegisterError::Unregister(code(status)));
    }
    Ok(())
}

#[link(name = "ncrypt")]
unsafe extern "system" {
    fn NCryptOpenStorageProvider(provider: *mut usize, name: *const u16, flags: u32) -> i32;
    fn NCryptFreeObject(object: usize) -> i32;
}

/// Whether the provider can be opened through the key storage router, which
/// is what every program that uses a Sinete certificate does first. `false`
/// when the MSI never ran, was removed, or the DLL is not in `System32`.
#[must_use]
pub fn provider_available() -> bool {
    let name = ffi::wide(PROVIDER_NAME);
    let mut provider = 0_usize;
    // SAFETY: `name` is NUL-terminated and `provider` a valid out pointer.
    let status = unsafe { NCryptOpenStorageProvider(&raw mut provider, name.as_ptr(), 0) };
    if status != 0 {
        return false;
    }
    // SAFETY: the handle was just opened and is freed once.
    unsafe { NCryptFreeObject(provider) };
    true
}
