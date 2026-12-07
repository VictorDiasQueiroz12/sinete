//! The CNG key storage provider boundary: the exported entry point and the
//! function table the key storage router calls.
//!
//! Every function here is called by `ncrypt.dll` with the arguments of the
//! `NCryptXxxFn` typedefs in `ncrypt_provider.h`, inside the process of the
//! program that uses the certificate (a browser, usually). Handles are
//! `ULONG_PTR` values that this module created from boxed Rust values and
//! gets back unchanged.
//!
//! A key here is only a name: the certificate's id from the Vault and the
//! length of its RSA key. `SignHash` checks the request with
//! [`crate::scheme::choose`] and sends the digest to the agent. Nothing is
//! logged: a log inside the browser's process would record what the person
//! signs.
//!
//! The workspace builds release binaries with `panic = "abort"`, so a panic
//! here would end the host program. The crate's lints deny `unwrap`,
//! `expect`, `panic` and slice indexing, and nothing here allocates or
//! reads more than it has checked.
#![allow(unsafe_code)]
// The CNG function typedefs take up to nine arguments and long pointer types.
#![allow(clippy::too_many_arguments, clippy::type_complexity)]

use std::ffi::c_void;
use std::ptr;

use crate::PROVIDER_NAME;
use crate::client::{self, ClientError};
use crate::der;
use crate::ffi;
use crate::scheme::{self, Scheme};
use crate::wire::ErrorCode;

type Status = i32;
type Handle = usize;

const SUCCESS: Status = 0;
const NTE_BAD_KEYSET: Status = 0x8009_0016_u32.cast_signed();
const NTE_NOT_SUPPORTED: Status = 0x8009_0029_u32.cast_signed();
const NTE_INVALID_PARAMETER: Status = 0x8009_0027_u32.cast_signed();
const NTE_INVALID_HANDLE: Status = 0x8009_0026_u32.cast_signed();
const NTE_BUFFER_TOO_SMALL: Status = 0x8009_0028_u32.cast_signed();
const NTE_BAD_ALGID: Status = 0x8009_0008_u32.cast_signed();
const NTE_FAIL: Status = 0x8009_0020_u32.cast_signed();
const NTE_PERM: Status = 0x8009_0010_u32.cast_signed();
const NTE_USER_CANCELLED: Status = 0x8009_0036_u32.cast_signed();
const NTE_SILENT_CONTEXT: Status = 0x8009_0022_u32.cast_signed();
const NTE_DEVICE_NOT_READY: Status = 0x8009_0030_u32.cast_signed();

const NCRYPT_IMPL_SOFTWARE_FLAG: u32 = 0x2;
const NCRYPT_ALLOW_SIGNING_FLAG: u32 = 0x2;
const NCRYPT_MACHINE_KEY_FLAG: u32 = 0x20;
/// The longest key name accepted: the Vault's ids are far shorter.
const MAX_KEY_NAME: usize = 256;

/// What `OpenProvider` hands back; nothing is stored.
struct Provider;

/// What `OpenKey` hands back: the certificate's id and the size of its key.
struct Key {
    id: String,
    /// RSA modulus length in bytes.
    modulus_len: usize,
}

#[repr(C)]
struct Pkcs1PaddingInfo {
    alg: *const u16,
}

#[repr(C)]
struct PssPaddingInfo {
    alg: *const u16,
    salt: u32,
}

fn wide_bytes(text: &str) -> Vec<u8> {
    ffi::wide(text)
        .into_iter()
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// What the agent's refusal means to the program that called.
fn status_of(error: ClientError) -> Status {
    match error {
        ClientError::Agent(ErrorCode::SilentContext) => NTE_SILENT_CONTEXT,
        ClientError::Agent(ErrorCode::Declined) => NTE_USER_CANCELLED,
        ClientError::Agent(ErrorCode::Denied | ErrorCode::Budget) => NTE_PERM,
        ClientError::Agent(ErrorCode::BadRequest) => NTE_INVALID_PARAMETER,
        ClientError::Agent(
            ErrorCode::NotReady | ErrorCode::Unavailable | ErrorCode::SessionEnded,
        )
        | ClientError::Unavailable
        | ClientError::TimedOut
        | ClientError::Protocol => NTE_DEVICE_NOT_READY,
    }
}

/// Copies a property value out with the `NCryptGetProperty` size protocol.
///
/// # Safety
///
/// `out` must be null or valid for `cap` bytes, and `written` null or valid
/// for one `u32`.
unsafe fn write_property(value: &[u8], out: *mut u8, cap: u32, written: *mut u32) -> Status {
    if written.is_null() {
        return NTE_INVALID_PARAMETER;
    }
    let Ok(need) = u32::try_from(value.len()) else {
        return NTE_FAIL;
    };
    // SAFETY: `written` is non-null and valid for one `u32` by the contract.
    unsafe { *written = need };
    if out.is_null() {
        return SUCCESS;
    }
    if cap < need {
        return NTE_BUFFER_TOO_SMALL;
    }
    // SAFETY: `out` is valid for `cap >= need == value.len()` bytes and cannot
    // overlap `value`, which is a Rust-owned buffer.
    unsafe { ptr::copy_nonoverlapping(value.as_ptr(), out, value.len()) };
    SUCCESS
}

unsafe extern "system" fn open_provider(out: *mut Handle, name: *const u16, _flags: u32) -> Status {
    // SAFETY: `name` is null or a NUL-terminated string per `NCryptOpenStorageProviderFn`.
    let name = unsafe { ffi::read_wide(name, 512) };
    if out.is_null()
        || name
            .as_deref()
            .is_some_and(|name| !name.eq_ignore_ascii_case(PROVIDER_NAME))
    {
        return NTE_INVALID_PARAMETER;
    }
    let handle = Box::into_raw(Box::new(Provider)).expose_provenance();
    // SAFETY: `out` is non-null and points to the caller's handle slot.
    unsafe { *out = handle };
    SUCCESS
}

unsafe extern "system" fn free_provider(provider: Handle) -> Status {
    if provider != 0 {
        // SAFETY: the handle came from `open_provider` (`Box::into_raw`) and the
        // router frees each handle once.
        drop(unsafe { Box::from_raw(ptr::with_exposed_provenance_mut::<Provider>(provider)) });
    }
    SUCCESS
}

unsafe extern "system" fn open_key(
    provider: Handle,
    out: *mut Handle,
    name: *const u16,
    _legacy_spec: u32,
    flags: u32,
) -> Status {
    if flags & !(scheme::NCRYPT_SILENT_FLAG | NCRYPT_MACHINE_KEY_FLAG) != 0 {
        return scheme::NTE_BAD_FLAGS;
    }
    if flags & NCRYPT_MACHINE_KEY_FLAG != 0 {
        return NTE_BAD_KEYSET;
    }
    // SAFETY: `name` is null or a NUL-terminated string per `NCryptOpenKeyFn`.
    let name = unsafe { ffi::read_wide(name, MAX_KEY_NAME) };
    if provider == 0 || out.is_null() {
        return NTE_INVALID_PARAMETER;
    }
    let Some(id) = name.filter(|name| !name.is_empty() && !name.contains(char::is_control)) else {
        return NTE_BAD_KEYSET;
    };
    // The agent knows the certificate or the key does not exist; the
    // leaf's key size answers the size query of `SignHash` without
    // asking the agent to sign.
    let modulus_len = match client::chain(&id) {
        Ok(chain) => chain.first().and_then(|leaf| der::rsa_modulus_len(leaf)),
        Err(ClientError::Agent(ErrorCode::NotReady)) => return NTE_BAD_KEYSET,
        Err(error) => return status_of(error),
    };
    let Some(modulus_len) = modulus_len else {
        return NTE_BAD_KEYSET;
    };
    let handle = Box::into_raw(Box::new(Key { id, modulus_len })).expose_provenance();
    // SAFETY: `out` is non-null and points to the caller's handle slot.
    unsafe { *out = handle };
    SUCCESS
}

unsafe extern "system" fn free_key(_provider: Handle, key: Handle) -> Status {
    if key != 0 {
        // SAFETY: the handle came from `open_key` (`Box::into_raw`) and the
        // router frees each handle once.
        drop(unsafe { Box::from_raw(ptr::with_exposed_provenance_mut::<Key>(key)) });
    }
    SUCCESS
}

unsafe extern "system" fn free_buffer(_buffer: *mut c_void) -> Status {
    SUCCESS
}

unsafe extern "system" fn get_provider_property(
    _provider: Handle,
    property: *const u16,
    out: *mut u8,
    cap: u32,
    written: *mut u32,
    _flags: u32,
) -> Status {
    // SAFETY: `property` is a NUL-terminated string per `NCryptGetProviderPropertyFn`.
    let property = unsafe { ffi::read_wide(property, 512) };
    let value = match property.as_deref() {
        Some("Name") => wide_bytes(PROVIDER_NAME),
        Some("Impl Type") => NCRYPT_IMPL_SOFTWARE_FLAG.to_le_bytes().to_vec(),
        _ => return NTE_NOT_SUPPORTED,
    };
    // SAFETY: `out` and `written` follow the `NCryptGetProviderPropertyFn` contract.
    unsafe { write_property(&value, out, cap, written) }
}

unsafe extern "system" fn get_key_property(
    _provider: Handle,
    key: Handle,
    property: *const u16,
    out: *mut u8,
    cap: u32,
    written: *mut u32,
    _flags: u32,
) -> Status {
    // SAFETY: `property` is a NUL-terminated string per `NCryptGetKeyPropertyFn`.
    let property = unsafe { ffi::read_wide(property, 512) };
    if key == 0 {
        return NTE_INVALID_HANDLE;
    }
    // SAFETY: a non-zero key handle was made by `open_key` and not yet freed.
    let key = unsafe { &*ptr::with_exposed_provenance::<Key>(key) };
    let bits = u32::try_from(key.modulus_len.saturating_mul(8)).unwrap_or(0);
    let value = match property.as_deref() {
        Some("Name") => wide_bytes(&key.id),
        Some("Algorithm Name" | "Algorithm Group") => wide_bytes("RSA"),
        Some("Length") => bits.to_le_bytes().to_vec(),
        Some("Export Policy" | "Key Type") => 0_u32.to_le_bytes().to_vec(),
        Some("Impl Type") => NCRYPT_IMPL_SOFTWARE_FLAG.to_le_bytes().to_vec(),
        Some("Key Usage") => NCRYPT_ALLOW_SIGNING_FLAG.to_le_bytes().to_vec(),
        _ => return NTE_NOT_SUPPORTED,
    };
    // SAFETY: `out` and `written` follow the `NCryptGetKeyPropertyFn` contract.
    unsafe { write_property(&value, out, cap, written) }
}

unsafe extern "system" fn set_provider_property(
    _provider: Handle,
    _property: *const u16,
    _input: *mut u8,
    _len: u32,
    _flags: u32,
) -> Status {
    NTE_NOT_SUPPORTED
}

unsafe extern "system" fn set_key_property(
    _provider: Handle,
    _key: Handle,
    _property: *const u16,
    _input: *mut u8,
    _len: u32,
    _flags: u32,
) -> Status {
    NTE_NOT_SUPPORTED
}

unsafe extern "system" fn is_alg_supported(
    _provider: Handle,
    algorithm: *const u16,
    _flags: u32,
) -> Status {
    // SAFETY: `algorithm` is a NUL-terminated string per `NCryptIsAlgSupportedFn`.
    let algorithm = unsafe { ffi::read_wide(algorithm, 512) };
    if algorithm.as_deref() == Some("RSA") {
        SUCCESS
    } else {
        NTE_BAD_ALGID
    }
}

unsafe extern "system" fn sign_hash(
    _provider: Handle,
    key: Handle,
    padding: *const c_void,
    hash: *const u8,
    hash_len: u32,
    out: *mut u8,
    cap: u32,
    written: *mut u32,
    flags: u32,
) -> Status {
    if key == 0 || written.is_null() {
        return NTE_INVALID_PARAMETER;
    }
    // SAFETY: a non-zero key handle was made by `open_key` and not yet freed.
    let key = unsafe { &*ptr::with_exposed_provenance::<Key>(key) };
    let need = u32::try_from(key.modulus_len).unwrap_or(0);

    if padding.is_null() {
        return scheme::NTE_BAD_FLAGS;
    }
    let pss = match scheme::is_pss(flags) {
        Ok(pss) => pss,
        Err(refusal) => return refusal.status(),
    };
    let (alg, salt) = if pss {
        // SAFETY: the validated PSS flag requires a non-null pointer to
        // BCRYPT_PSS_PADDING_INFO under the callback contract.
        let info = unsafe { &*padding.cast::<PssPaddingInfo>() };
        (info.alg, Some(info.salt))
    } else {
        // SAFETY: the validated PKCS#1 flag requires a non-null pointer to
        // BCRYPT_PKCS1_PADDING_INFO under the callback contract.
        let info = unsafe { &*padding.cast::<Pkcs1PaddingInfo>() };
        (info.alg, None)
    };
    // SAFETY: the padding structure's name is a NUL-terminated string.
    let hash_name = unsafe { ffi::read_wide(alg, 64) };
    let digest_len = usize::try_from(hash_len).unwrap_or(usize::MAX);
    let chosen: Scheme = match scheme::choose(flags, true, hash_name.as_deref(), salt, digest_len) {
        Ok(chosen) => chosen,
        Err(refusal) => return refusal.status(),
    };
    if hash.is_null() {
        return NTE_INVALID_PARAMETER;
    }
    // SAFETY: `written` is non-null and valid for one `u32`.
    unsafe { *written = need };
    if out.is_null() {
        return SUCCESS;
    }
    if cap < need {
        return NTE_BUFFER_TOO_SMALL;
    }
    // SAFETY: `hash` is non-null and the caller guarantees `hash_len`
    // readable bytes; `hash_len` equals the scheme's digest length.
    let digest = unsafe { std::slice::from_raw_parts(hash, digest_len) };
    let silent = flags & scheme::NCRYPT_SILENT_FLAG != 0;
    let signature = match client::sign(&key.id, chosen, digest, silent) {
        Ok(signature) => signature,
        Err(error) => return status_of(error),
    };
    if signature.len() != key.modulus_len {
        return NTE_FAIL;
    }
    // SAFETY: `out` is non-null and valid for `cap >= need == signature.len()`
    // bytes, and cannot overlap the Rust-owned `signature`.
    unsafe { ptr::copy_nonoverlapping(signature.as_ptr(), out, signature.len()) };
    SUCCESS
}

/// Defines a table entry that reports "not supported".
macro_rules! unsupported {
    ($name:ident, $label:literal, ($($ty:ty),*)) => {
        unsafe extern "system" fn $name($(_: $ty),*) -> Status {
            NTE_NOT_SUPPORTED
        }
    };
}

unsupported!(
    create_persisted_key,
    "CreatePersistedKey",
    (Handle, *mut Handle, *const u16, *const u16, u32, u32)
);
unsupported!(finalize_key, "FinalizeKey", (Handle, Handle, u32));
unsupported!(delete_key, "DeleteKey", (Handle, Handle, u32));
unsupported!(
    encrypt,
    "Encrypt",
    (
        Handle,
        Handle,
        *mut u8,
        u32,
        *mut c_void,
        *mut u8,
        u32,
        *mut u32,
        u32
    )
);
unsupported!(
    decrypt,
    "Decrypt",
    (
        Handle,
        Handle,
        *mut u8,
        u32,
        *mut c_void,
        *mut u8,
        u32,
        *mut u32,
        u32
    )
);
unsupported!(
    enum_algorithms,
    "EnumAlgorithms",
    (Handle, u32, *mut u32, *mut *mut c_void, u32)
);
unsupported!(
    enum_keys,
    "EnumKeys",
    (Handle, *const u16, *mut *mut c_void, *mut *mut c_void, u32)
);
unsupported!(
    import_key,
    "ImportKey",
    (
        Handle,
        Handle,
        *const u16,
        *mut c_void,
        *mut Handle,
        *mut u8,
        u32,
        u32
    )
);
unsupported!(
    export_key,
    "ExportKey",
    (
        Handle,
        Handle,
        Handle,
        *const u16,
        *mut c_void,
        *mut u8,
        u32,
        *mut u32,
        u32
    )
);
unsupported!(
    verify_signature,
    "VerifySignature",
    (Handle, Handle, *mut c_void, *mut u8, u32, *mut u8, u32, u32)
);
unsupported!(prompt_user, "PromptUser", (Handle, Handle, *const u16, u32));
unsupported!(
    notify_change_key,
    "NotifyChangeKey",
    (Handle, *mut *mut c_void, u32)
);
unsupported!(
    secret_agreement,
    "SecretAgreement",
    (Handle, Handle, Handle, *mut Handle, u32)
);
unsupported!(
    derive_key,
    "DeriveKey",
    (
        Handle,
        Handle,
        *const u16,
        *mut c_void,
        *mut u8,
        u32,
        *mut u32,
        u32
    )
);
unsupported!(free_secret, "FreeSecret", (Handle, Handle));

/// `NCRYPT_KEY_STORAGE_FUNCTION_TABLE`, interface version 1.0 layout.
#[repr(C)]
struct FunctionTable {
    major: u16,
    minor: u16,
    open_provider: unsafe extern "system" fn(*mut Handle, *const u16, u32) -> Status,
    open_key: unsafe extern "system" fn(Handle, *mut Handle, *const u16, u32, u32) -> Status,
    create_persisted_key:
        unsafe extern "system" fn(Handle, *mut Handle, *const u16, *const u16, u32, u32) -> Status,
    get_provider_property:
        unsafe extern "system" fn(Handle, *const u16, *mut u8, u32, *mut u32, u32) -> Status,
    get_key_property: unsafe extern "system" fn(
        Handle,
        Handle,
        *const u16,
        *mut u8,
        u32,
        *mut u32,
        u32,
    ) -> Status,
    set_provider_property:
        unsafe extern "system" fn(Handle, *const u16, *mut u8, u32, u32) -> Status,
    set_key_property:
        unsafe extern "system" fn(Handle, Handle, *const u16, *mut u8, u32, u32) -> Status,
    finalize_key: unsafe extern "system" fn(Handle, Handle, u32) -> Status,
    delete_key: unsafe extern "system" fn(Handle, Handle, u32) -> Status,
    free_provider: unsafe extern "system" fn(Handle) -> Status,
    free_key: unsafe extern "system" fn(Handle, Handle) -> Status,
    free_buffer: unsafe extern "system" fn(*mut c_void) -> Status,
    encrypt: unsafe extern "system" fn(
        Handle,
        Handle,
        *mut u8,
        u32,
        *mut c_void,
        *mut u8,
        u32,
        *mut u32,
        u32,
    ) -> Status,
    decrypt: unsafe extern "system" fn(
        Handle,
        Handle,
        *mut u8,
        u32,
        *mut c_void,
        *mut u8,
        u32,
        *mut u32,
        u32,
    ) -> Status,
    is_alg_supported: unsafe extern "system" fn(Handle, *const u16, u32) -> Status,
    enum_algorithms:
        unsafe extern "system" fn(Handle, u32, *mut u32, *mut *mut c_void, u32) -> Status,
    enum_keys: unsafe extern "system" fn(
        Handle,
        *const u16,
        *mut *mut c_void,
        *mut *mut c_void,
        u32,
    ) -> Status,
    import_key: unsafe extern "system" fn(
        Handle,
        Handle,
        *const u16,
        *mut c_void,
        *mut Handle,
        *mut u8,
        u32,
        u32,
    ) -> Status,
    export_key: unsafe extern "system" fn(
        Handle,
        Handle,
        Handle,
        *const u16,
        *mut c_void,
        *mut u8,
        u32,
        *mut u32,
        u32,
    ) -> Status,
    sign_hash: unsafe extern "system" fn(
        Handle,
        Handle,
        *const c_void,
        *const u8,
        u32,
        *mut u8,
        u32,
        *mut u32,
        u32,
    ) -> Status,
    verify_signature: unsafe extern "system" fn(
        Handle,
        Handle,
        *mut c_void,
        *mut u8,
        u32,
        *mut u8,
        u32,
        u32,
    ) -> Status,
    prompt_user: unsafe extern "system" fn(Handle, Handle, *const u16, u32) -> Status,
    notify_change_key: unsafe extern "system" fn(Handle, *mut *mut c_void, u32) -> Status,
    secret_agreement: unsafe extern "system" fn(Handle, Handle, Handle, *mut Handle, u32) -> Status,
    derive_key: unsafe extern "system" fn(
        Handle,
        Handle,
        *const u16,
        *mut c_void,
        *mut u8,
        u32,
        *mut u32,
        u32,
    ) -> Status,
    free_secret: unsafe extern "system" fn(Handle, Handle) -> Status,
}

static TABLE: FunctionTable = FunctionTable {
    major: 1,
    minor: 0,
    open_provider,
    open_key,
    create_persisted_key,
    get_provider_property,
    get_key_property,
    set_provider_property,
    set_key_property,
    finalize_key,
    delete_key,
    free_provider,
    free_key,
    free_buffer,
    encrypt,
    decrypt,
    is_alg_supported,
    enum_algorithms,
    enum_keys,
    import_key,
    export_key,
    sign_hash,
    verify_signature,
    prompt_user,
    notify_change_key,
    secret_agreement,
    derive_key,
    free_secret,
};

/// The entry point the CNG key storage router resolves by name in this DLL.
///
/// Hands out the function table for the provider named `provider_name`.
///
/// # Safety
///
/// `provider_name` must be null or a NUL-terminated UTF-16 string, and
/// `table` must be null or valid for writing one pointer.
#[unsafe(no_mangle)]
#[allow(non_snake_case)]
pub unsafe extern "system" fn GetKeyStorageInterface(
    _provider_name: *const u16,
    table: *mut *const c_void,
    _flags: u32,
) -> Status {
    if table.is_null() {
        return NTE_INVALID_PARAMETER;
    }
    // SAFETY: `table` is non-null and valid for writing one pointer; the
    // static table lives as long as the DLL stays loaded.
    unsafe { *table = ptr::from_ref(&TABLE).cast::<c_void>() };
    SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn open_key_refuses_machine_scope_and_unknown_flags_without_opening_a_key() {
        let mut out = 0;
        let name = ffi::wide("user-key");
        // SAFETY: the flags are rejected before any handle is used, and the
        // pointers are to a valid out slot and NUL-terminated name.
        unsafe {
            assert_eq!(
                open_key(0, &raw mut out, name.as_ptr(), 0, NCRYPT_MACHINE_KEY_FLAG),
                NTE_BAD_KEYSET
            );
            assert_eq!(
                open_key(0, &raw mut out, name.as_ptr(), 0, 0x8000),
                scheme::NTE_BAD_FLAGS
            );
        }
        assert_eq!(out, 0);
    }

    #[test]
    fn property_writes_report_that_they_are_unsupported() {
        let key_usage = ffi::wide("Key Usage");
        let window = ffi::wide("HWND Handle");
        let mut value = 0_u32.to_le_bytes();
        // SAFETY: these callbacks never access the handles or pointers;
        // the property names and value buffers also live through the calls.
        unsafe {
            assert_eq!(
                set_key_property(0, 0, key_usage.as_ptr(), value.as_mut_ptr(), 4, 0),
                NTE_NOT_SUPPORTED
            );
            assert_eq!(
                set_provider_property(0, window.as_ptr(), value.as_mut_ptr(), 4, 0),
                NTE_NOT_SUPPORTED
            );
        }
    }

    #[test]
    fn invalid_sign_flags_are_refused_by_the_cng_callback() {
        let key = Key {
            id: "user-key".to_owned(),
            modulus_len: 256,
        };
        let handle = (&raw const key).expose_provenance();
        let mut written = 0;
        let padding = PssPaddingInfo {
            alg: ptr::null(),
            salt: 32,
        };
        // SAFETY: handle refers to the live test key and the padding and
        // output length pointers are valid for the duration of the call.
        let result = unsafe {
            sign_hash(
                0,
                handle,
                (&raw const padding).cast(),
                ptr::null(),
                0,
                ptr::null_mut(),
                0,
                &raw mut written,
                scheme::NCRYPT_PAD_PSS_FLAG | 0x8000,
            )
        };
        assert_eq!(result, scheme::NTE_BAD_FLAGS);
        assert_eq!(written, 0);
    }
}
