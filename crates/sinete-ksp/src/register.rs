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
const STATUS_OBJECT_NAME_COLLISION: u32 = 0xc000_0035;
const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xc000_0034;
const STATUS_NOT_FOUND: u32 = 0xc000_0225;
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
    fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
    fn FreeLibrary(module: *mut c_void) -> ffi::Bool;
    fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
}

type RegisterFn = unsafe extern "system" fn(*const u16, u32, *const ProviderReg) -> i32;
type UnregisterFn = unsafe extern "system" fn(*const u16) -> i32;
type AddFn = unsafe extern "system" fn(u32, *const u16, u32, *const u16, *const u16, u32) -> i32;
type RemoveFn = unsafe extern "system" fn(u32, *const u16, u32, *const u16, *const u16) -> i32;

/// One loader reference, including when symbol lookup fails.
struct Module(*mut c_void);

impl Module {
    fn load(name: &[u16]) -> Option<Self> {
        const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x800;
        if name.last() != Some(&0) {
            return None;
        }
        // SAFETY: name is NUL-terminated and lives through the call.
        let module =
            unsafe { LoadLibraryExW(name.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        (!module.is_null()).then(|| Self(module))
    }

    fn find(&self, name: &'static [u8]) -> Option<*mut c_void> {
        if name.last() != Some(&0) {
            return None;
        }
        // SAFETY: self owns the loaded module and name is NUL-terminated.
        let found = unsafe { GetProcAddress(self.0, name.as_ptr()) };
        (!found.is_null()).then_some(found)
    }
}

impl Drop for Module {
    fn drop(&mut self) {
        // SAFETY: this guard owns one reference acquired by LoadLibraryExW.
        unsafe { FreeLibrary(self.0) };
    }
}

/// The registration functions. They are not in the import library of
/// `bcrypt.dll` that the linker has, so they are looked up by name.
struct Bcrypt {
    _module: Module,
    register: RegisterFn,
    unregister: UnregisterFn,
    add: AddFn,
    remove: RemoveFn,
}

impl Bcrypt {
    fn load() -> Option<Self> {
        let module = Module::load(&ffi::wide("bcrypt.dll"))?;
        let register = module.find(b"BCryptRegisterProvider\0")?;
        let unregister = module.find(b"BCryptUnregisterProvider\0")?;
        let add = module.find(b"BCryptAddContextFunctionProvider\0")?;
        let remove = module.find(b"BCryptRemoveContextFunctionProvider\0")?;
        // SAFETY: each address is the exported function of that name, whose
        // signature in `bcrypt.h` is the one of the type it is cast to.
        unsafe {
            Some(Self {
                _module: module,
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
    /// Adding the context failed, then unregistering the new provider failed.
    #[error(
        "adding the provider to the key storage context failed: {add:#010x}; rollback failed: {rollback:#010x}"
    )]
    Rollback {
        /// Status of the failed context addition.
        add: u32,
        /// Status of the failed rollback.
        rollback: u32,
    },
    /// `BCryptRemoveContextFunctionProvider` failed.
    #[error("removing the provider from the key storage context failed: {0:#010x}")]
    RemoveContext(u32),
    /// `BCryptUnregisterProvider` failed.
    #[error("unregistering the provider failed: {0:#010x}")]
    Unregister(u32),
}

fn code(status: i32) -> u32 {
    status.cast_unsigned()
}

/// Registers [`PROVIDER_NAME`] with the DLL [`PROVIDER_IMAGE`] as its key
/// storage provider, for the whole computer. Needs an administrator, and
/// the DLL must already be in `C:\Windows\System32`. A repeated call
/// preserves the existing registration and ensures the context is present.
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
    let status = unsafe { (bcrypt.register)(name.as_ptr(), 0, &raw const registration) };
    if status != 0 && code(status) != STATUS_OBJECT_NAME_COLLISION {
        return Err(RegisterError::Register(code(status)));
    }
    let created = status == 0;
    // SAFETY: the strings are live and NUL-terminated; null is the default context.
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
    finish_registration(created, code(status), || {
        // SAFETY: the provider name is NUL-terminated and lives through the call.
        code(unsafe { (bcrypt.unregister)(name.as_ptr()) })
    })
}

fn finish_registration(
    created: bool,
    add: u32,
    rollback: impl FnOnce() -> u32,
) -> Result<(), RegisterError> {
    if add == 0 {
        return Ok(());
    }
    if created {
        let rollback = rollback();
        if !removed_or_absent(rollback) {
            return Err(RegisterError::Rollback { add, rollback });
        }
    }
    Err(RegisterError::AddContext(add))
}

fn removed_or_absent(status: u32) -> bool {
    matches!(status, 0 | STATUS_NOT_FOUND | STATUS_OBJECT_NAME_NOT_FOUND)
}

fn context_removal(status: u32) -> Result<(), RegisterError> {
    if removed_or_absent(status) {
        Ok(())
    } else {
        Err(RegisterError::RemoveContext(status))
    }
}

/// Removes the registration made by [`register_provider`]. A provider that
/// is not registered is not an error. The DLL stays where it is.
///
/// # Errors
///
/// [`RegisterError`] if the system refuses either removal.
pub fn unregister_provider() -> Result<(), RegisterError> {
    let bcrypt = Bcrypt::load().ok_or(RegisterError::Unavailable)?;
    let name = ffi::wide(PROVIDER_NAME);
    let function = ffi::wide(KEY_STORAGE);
    // SAFETY: all strings are NUL-terminated and live through the call.
    let status = unsafe {
        (bcrypt.remove)(
            CRYPT_LOCAL,
            ptr::null(),
            NCRYPT_KEY_STORAGE_INTERFACE,
            function.as_ptr(),
            name.as_ptr(),
        )
    };
    context_removal(code(status))?;
    // SAFETY: `name` is NUL-terminated and lives through the call.
    let status = unsafe { (bcrypt.unregister)(name.as_ptr()) };
    if !removed_or_absent(code(status)) {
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

#[cfg(test)]
mod tests {
    use super::*;

    const ACCESS_DENIED: u32 = 0xc000_0022;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetModuleHandleW(name: *const u16) -> *mut c_void;
    }

    #[test]
    fn a_missing_symbol_does_not_leak_the_loaded_module() {
        let mut nonce = [0_u8; 8];
        aws_lc_rs::rand::fill(&mut nonce).unwrap();
        let name = format!("sinete-registration-test-{}.dll", u64::from_ne_bytes(nonce));
        let copy = std::env::temp_dir().join(name);
        let root = std::env::var_os("SystemRoot").unwrap();
        let original = std::path::Path::new(&root)
            .join("System32")
            .join("version.dll");
        std::fs::copy(original, &copy).unwrap();
        let path = ffi::wide(copy.to_str().unwrap());
        {
            let module = Module::load(&path).unwrap();
            // SAFETY: path is a live, NUL-terminated module path.
            assert!(!unsafe { GetModuleHandleW(path.as_ptr()) }.is_null());
            assert!(module.find(b"SineteMissingExport\0").is_none());
        }
        // SAFETY: path is still a live, NUL-terminated module path.
        assert!(unsafe { GetModuleHandleW(path.as_ptr()) }.is_null());
        std::fs::remove_file(copy).unwrap();
    }

    #[test]
    fn add_failure_rolls_back_only_a_new_registration() {
        assert_eq!(
            finish_registration(true, ACCESS_DENIED, || 0),
            Err(RegisterError::AddContext(ACCESS_DENIED))
        );
        assert_eq!(
            finish_registration(true, ACCESS_DENIED, || ACCESS_DENIED),
            Err(RegisterError::Rollback {
                add: ACCESS_DENIED,
                rollback: ACCESS_DENIED
            })
        );
        assert_eq!(
            finish_registration(false, ACCESS_DENIED, || panic!("existing provider")),
            Err(RegisterError::AddContext(ACCESS_DENIED))
        );
        assert_eq!(
            finish_registration(true, 0, || panic!("added context")),
            Ok(())
        );
    }

    #[test]
    fn removing_a_missing_context_is_idempotent_and_other_errors_are_reported() {
        assert_eq!(context_removal(0), Ok(()));
        assert_eq!(context_removal(STATUS_NOT_FOUND), Ok(()));
        assert_eq!(context_removal(STATUS_OBJECT_NAME_NOT_FOUND), Ok(()));
        assert_eq!(
            context_removal(ACCESS_DENIED),
            Err(RegisterError::RemoveContext(ACCESS_DENIED))
        );
    }
}
