//! The CNG key storage provider boundary: the exported entry point, the
//! function table the key storage router calls, and the spike's fixed key.
//!
//! Every function here is called by `ncrypt.dll` with the arguments of the
//! `NCryptXxxFn` typedefs in `ncrypt_provider.h`. Handles are `ULONG_PTR`
//! values that this module created from boxed Rust values and gets back
//! unchanged.
#![allow(unsafe_code)]
// The CNG function typedefs take up to nine arguments and long pointer types.
#![allow(clippy::too_many_arguments, clippy::type_complexity)]

use std::ffi::c_void;
use std::io::Write;
use std::path::PathBuf;
use std::ptr;

use aws_lc_rs::digest::{Algorithm, Digest, SHA256, SHA384, SHA512};
use aws_lc_rs::signature::{self, RsaEncoding, RsaKeyPair};
use zeroize::Zeroizing;

/// The provider name the spike registers.
const PROVIDER_NAME: &str = "Sinete S0w KSP";
/// The only key name the spike opens.
const KEY_NAME: &str = "sinete-s0w-key";
/// Where the spike reads its PKCS#8 test key and appends its log.
const DATA_DIR: &str = r"C:\ProgramData\sinete-s0w";

type Status = i32;
type Handle = usize;

const SUCCESS: Status = 0;
const NTE_BAD_KEYSET: Status = 0x8009_0016_u32.cast_signed();
const NTE_NOT_SUPPORTED: Status = 0x8009_0029_u32.cast_signed();
const NTE_INVALID_PARAMETER: Status = 0x8009_0027_u32.cast_signed();
const NTE_INVALID_HANDLE: Status = 0x8009_0026_u32.cast_signed();
const NTE_BUFFER_TOO_SMALL: Status = 0x8009_0028_u32.cast_signed();
const NTE_BAD_FLAGS: Status = 0x8009_0009_u32.cast_signed();
const NTE_BAD_ALGID: Status = 0x8009_0008_u32.cast_signed();
const NTE_FAIL: Status = 0x8009_0020_u32.cast_signed();

const NCRYPT_PAD_PKCS1_FLAG: u32 = 0x2;
const NCRYPT_PAD_PSS_FLAG: u32 = 0x8;
const NCRYPT_SILENT_FLAG: u32 = 0x40;
const NCRYPT_IMPL_SOFTWARE_FLAG: u32 = 0x2;
const NCRYPT_ALLOW_SIGNING_FLAG: u32 = 0x2;

/// What `OpenProvider` hands back; nothing is stored yet.
struct Provider;

/// What `OpenKey` hands back.
struct Key {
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

/// A hash name from `BCRYPT_PKCS1_PADDING_INFO` with its signing parameters.
struct HashChoice {
    algorithm: &'static Algorithm,
    len: u32,
    pkcs1: &'static dyn RsaEncoding,
    pss: &'static dyn RsaEncoding,
}

fn hash_choice(name: &str) -> Option<HashChoice> {
    if name.eq_ignore_ascii_case("SHA256") {
        Some(HashChoice {
            algorithm: &SHA256,
            len: 32,
            pkcs1: &signature::RSA_PKCS1_SHA256,
            pss: &signature::RSA_PSS_SHA256,
        })
    } else if name.eq_ignore_ascii_case("SHA384") {
        Some(HashChoice {
            algorithm: &SHA384,
            len: 48,
            pkcs1: &signature::RSA_PKCS1_SHA384,
            pss: &signature::RSA_PSS_SHA384,
        })
    } else if name.eq_ignore_ascii_case("SHA512") {
        Some(HashChoice {
            algorithm: &SHA512,
            len: 64,
            pkcs1: &signature::RSA_PKCS1_SHA512,
            pss: &signature::RSA_PSS_SHA512,
        })
    } else {
        None
    }
}

/// Appends one line to the spike log, with the process that called us.
fn log(line: &str) {
    let exe = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_default();
    let path = PathBuf::from(DATA_DIR).join("ksp.log");
    let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    else {
        return;
    };
    let _ = writeln!(file, "pid={} exe={exe} {line}", std::process::id());
}

/// Reads a NUL-terminated UTF-16 string, or `None` for a null pointer or a
/// string longer than 512 units.
///
/// # Safety
///
/// `p` must be null or point to a NUL-terminated UTF-16 string.
unsafe fn read_wide(p: *const u16) -> Option<String> {
    if p.is_null() {
        return None;
    }
    let mut units = Vec::new();
    for i in 0..512 {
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

fn wide_bytes(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain(std::iter::once(0))
        .flat_map(u16::to_le_bytes)
        .collect()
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

fn load_key() -> Option<RsaKeyPair> {
    let path = PathBuf::from(DATA_DIR).join("key.pk8");
    let bytes = Zeroizing::new(std::fs::read(path).ok()?);
    RsaKeyPair::from_pkcs8(&bytes).ok()
}

unsafe extern "system" fn open_provider(out: *mut Handle, name: *const u16, flags: u32) -> Status {
    // SAFETY: `name` is null or a NUL-terminated string per `NCryptOpenStorageProviderFn`.
    let name = unsafe { read_wide(name) };
    log(&format!("OpenProvider name={name:?} flags={flags:#x}"));
    if out.is_null() {
        return NTE_INVALID_PARAMETER;
    }
    let handle = Box::into_raw(Box::new(Provider)).expose_provenance();
    // SAFETY: `out` is non-null and points to the caller's handle slot.
    unsafe { *out = handle };
    SUCCESS
}

unsafe extern "system" fn free_provider(provider: Handle) -> Status {
    log("FreeProvider");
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
    legacy_spec: u32,
    flags: u32,
) -> Status {
    // SAFETY: `name` is null or a NUL-terminated string per `NCryptOpenKeyFn`.
    let name = unsafe { read_wide(name) };
    log(&format!(
        "OpenKey name={name:?} legacy_spec={legacy_spec:#x} flags={flags:#x}"
    ));
    if provider == 0 || out.is_null() {
        return NTE_INVALID_PARAMETER;
    }
    if name.as_deref() != Some(KEY_NAME) {
        return NTE_BAD_KEYSET;
    }
    let Some(key) = load_key() else {
        log("OpenKey: key file unreadable");
        return NTE_BAD_KEYSET;
    };
    let handle = Box::into_raw(Box::new(Key {
        modulus_len: key.public_modulus_len(),
    }))
    .expose_provenance();
    // SAFETY: `out` is non-null and points to the caller's handle slot.
    unsafe { *out = handle };
    SUCCESS
}

unsafe extern "system" fn free_key(_provider: Handle, key: Handle) -> Status {
    log("FreeKey");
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
    flags: u32,
) -> Status {
    // SAFETY: `property` is a NUL-terminated string per `NCryptGetProviderPropertyFn`.
    let property = unsafe { read_wide(property) };
    log(&format!(
        "GetProviderProperty property={property:?} flags={flags:#x}"
    ));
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
    flags: u32,
) -> Status {
    // SAFETY: `property` is a NUL-terminated string per `NCryptGetKeyPropertyFn`.
    let property = unsafe { read_wide(property) };
    log(&format!(
        "GetKeyProperty property={property:?} flags={flags:#x}"
    ));
    if key == 0 {
        return NTE_INVALID_HANDLE;
    }
    // SAFETY: a non-zero key handle was made by `open_key` and not yet freed.
    let key = unsafe { &*ptr::with_exposed_provenance::<Key>(key) };
    let bits = u32::try_from(key.modulus_len.saturating_mul(8)).unwrap_or(0);
    let value = match property.as_deref() {
        Some("Name") => wide_bytes(KEY_NAME),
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
    property: *const u16,
    _input: *mut u8,
    _len: u32,
    flags: u32,
) -> Status {
    // SAFETY: `property` is a NUL-terminated string per `NCryptSetProviderPropertyFn`.
    let property = unsafe { read_wide(property) };
    log(&format!(
        "SetProviderProperty property={property:?} flags={flags:#x}"
    ));
    SUCCESS
}

unsafe extern "system" fn set_key_property(
    _provider: Handle,
    _key: Handle,
    property: *const u16,
    _input: *mut u8,
    _len: u32,
    flags: u32,
) -> Status {
    // SAFETY: `property` is a NUL-terminated string per `NCryptSetKeyPropertyFn`.
    let property = unsafe { read_wide(property) };
    log(&format!(
        "SetKeyProperty property={property:?} flags={flags:#x}"
    ));
    SUCCESS
}

unsafe extern "system" fn is_alg_supported(
    _provider: Handle,
    algorithm: *const u16,
    flags: u32,
) -> Status {
    // SAFETY: `algorithm` is a NUL-terminated string per `NCryptIsAlgSupportedFn`.
    let algorithm = unsafe { read_wide(algorithm) };
    log(&format!(
        "IsAlgSupported algorithm={algorithm:?} flags={flags:#x}"
    ));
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

    let pss = flags & NCRYPT_PAD_PSS_FLAG != 0;
    let pkcs1 = flags & NCRYPT_PAD_PKCS1_FLAG != 0;
    let known = NCRYPT_PAD_PSS_FLAG | NCRYPT_PAD_PKCS1_FLAG | NCRYPT_SILENT_FLAG;
    if pss == pkcs1 || flags & !known != 0 || padding.is_null() {
        log(&format!(
            "SignHash refused: flags={flags:#x} padding_null={}",
            padding.is_null()
        ));
        return NTE_BAD_FLAGS;
    }
    let (alg_ptr, salt) = if pss {
        // SAFETY: with `NCRYPT_PAD_PSS_FLAG` the caller passes a
        // `BCRYPT_PSS_PADDING_INFO` in `padding`.
        let info = unsafe { &*padding.cast::<PssPaddingInfo>() };
        (info.alg, Some(info.salt))
    } else {
        // SAFETY: with `NCRYPT_PAD_PKCS1_FLAG` the caller passes a
        // `BCRYPT_PKCS1_PADDING_INFO` in `padding`.
        let info = unsafe { &*padding.cast::<Pkcs1PaddingInfo>() };
        (info.alg, None)
    };
    // SAFETY: the padding structure's name is a NUL-terminated string.
    let hash_name = unsafe { read_wide(alg_ptr) };
    log(&format!(
        "SignHash padding={} hash={hash_name:?} salt={salt:?} hash_len={hash_len} flags={flags:#x} out_null={} cap={cap}",
        if pss { "pss" } else { "pkcs1" },
        out.is_null()
    ));

    let Some(choice) = hash_name.as_deref().and_then(hash_choice) else {
        return NTE_NOT_SUPPORTED;
    };
    if hash_len != choice.len || hash.is_null() {
        return NTE_INVALID_PARAMETER;
    }
    if salt.is_some_and(|s| s != choice.len) {
        // Plan 0006 4.3: Chrome passes the hash size as the salt. Anything else
        // is refused here and visible in the log.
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
    // SAFETY: `hash` is non-null and the caller guarantees `hash_len` readable bytes.
    let hash = unsafe { std::slice::from_raw_parts(hash, usize::try_from(hash_len).unwrap_or(0)) };
    let Ok(digest) = Digest::import_less_safe(hash, choice.algorithm) else {
        return NTE_INVALID_PARAMETER;
    };
    let Some(pair) = load_key() else {
        return NTE_BAD_KEYSET;
    };
    let mut signature = vec![0_u8; pair.public_modulus_len()];
    let encoding = if pss { choice.pss } else { choice.pkcs1 };
    if pair.sign_digest(encoding, &digest, &mut signature).is_err() {
        return NTE_FAIL;
    }
    // SAFETY: `out` is non-null and valid for `cap >= need == signature.len()`
    // bytes, and cannot overlap the Rust-owned `signature`.
    unsafe { ptr::copy_nonoverlapping(signature.as_ptr(), out, signature.len()) };
    log("SignHash ok");
    SUCCESS
}

/// Defines a table entry that logs its name and reports "not supported".
macro_rules! unsupported {
    ($name:ident, $label:literal, ($($ty:ty),*)) => {
        unsafe extern "system" fn $name($(_: $ty),*) -> Status {
            log(concat!("unsupported call ", $label));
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
    provider_name: *const u16,
    table: *mut *const c_void,
    flags: u32,
) -> Status {
    // SAFETY: the caller guarantees a null or NUL-terminated name.
    let name = unsafe { read_wide(provider_name) };
    log(&format!(
        "GetKeyStorageInterface provider={name:?} flags={flags:#x}"
    ));
    if table.is_null() {
        return NTE_INVALID_PARAMETER;
    }
    // SAFETY: `table` is non-null and valid for writing one pointer; the
    // static table lives as long as the DLL stays loaded.
    unsafe { *table = ptr::from_ref(&TABLE).cast::<c_void>() };
    SUCCESS
}
