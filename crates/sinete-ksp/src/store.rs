//! The current user's certificate stores: where the agent puts the
//! organization's certificates.
//!
//! A certificate goes into `CurrentUser\My` with its `CERT_KEY_PROV_INFO`
//! pointing at this provider and the certificate's id as the key name, which
//! is what makes Chrome, Edge and every Schannel client list it and call
//! the provider to sign. No administrator is needed for the user's own
//! stores. The intermediates go into `CurrentUser\CA`, and only those that
//! were not there already: each one the store adds carries a private
//! property that lists the certificates that need it, so removing the last
//! of them removes the intermediate, and an intermediate somebody else put
//! there is never touched. Nothing here changes a root or a trust setting.
//!
//! What is "ours" in `My` is decided by the provider name in the key
//! provider information, so a restart finds and removes what a crash left.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::ptr;

use thiserror::Error;

use crate::PROVIDER_NAME;
use crate::ffi::{self, Bool, CERT_CONTEXT, CRYPT_DATA_BLOB, CRYPT_KEY_PROV_INFO};

const X509_ASN_ENCODING: u32 = 1;
/// `CERT_STORE_PROV_SYSTEM_W`, a small integer passed as the "provider" pointer.
const CERT_STORE_PROV_SYSTEM_W: usize = 10;
/// `CERT_SYSTEM_STORE_CURRENT_USER`.
const CERT_SYSTEM_STORE_CURRENT_USER: u32 = 0x0001_0000;
/// `CERT_STORE_ADD_NEW`: fail if the certificate is there.
const CERT_STORE_ADD_NEW: u32 = 1;
/// `CERT_KEY_PROV_INFO_PROP_ID`.
const CERT_KEY_PROV_INFO_PROP_ID: u32 = 2;
/// `CERT_FRIENDLY_NAME_PROP_ID`.
const CERT_FRIENDLY_NAME_PROP_ID: u32 = 11;
/// A property id in the user range (`CERT_FIRST_USER_PROP_ID` is 0x8000):
/// the ids of the certificates that need an intermediate we added.
const OWNERS_PROP_ID: u32 = 0x8f51;
/// The longest id the store accepts.
const MAX_ID: usize = 256;

#[link(name = "crypt32")]
unsafe extern "system" {
    fn CertOpenStore(
        provider: usize,
        encoding: u32,
        crypt_provider: usize,
        flags: u32,
        parameter: *const c_void,
    ) -> *mut c_void;
    fn CertCloseStore(store: *mut c_void, flags: u32) -> Bool;
    fn CertCreateCertificateContext(
        encoding: u32,
        encoded: *const u8,
        len: u32,
    ) -> *const CERT_CONTEXT;
    fn CertAddCertificateContextToStore(
        store: *mut c_void,
        certificate: *const CERT_CONTEXT,
        disposition: u32,
        context: *mut *const CERT_CONTEXT,
    ) -> Bool;
    fn CertSetCertificateContextProperty(
        context: *const CERT_CONTEXT,
        property: u32,
        flags: u32,
        data: *const c_void,
    ) -> Bool;
    fn CertGetCertificateContextProperty(
        context: *const CERT_CONTEXT,
        property: u32,
        data: *mut c_void,
        len: *mut u32,
    ) -> Bool;
    fn CertEnumCertificatesInStore(
        store: *mut c_void,
        previous: *const CERT_CONTEXT,
    ) -> *const CERT_CONTEXT;
    fn CertDeleteCertificateFromStore(context: *const CERT_CONTEXT) -> Bool;
    fn CertDuplicateCertificateContext(context: *const CERT_CONTEXT) -> *const CERT_CONTEXT;
    fn CertFreeCertificateContext(context: *const CERT_CONTEXT) -> Bool;
}

/// Why a store could not be read or changed.
#[derive(Debug, Error, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StoreError {
    /// A store cannot be opened or read.
    #[error("cannot read the certificate store")]
    Read,
    /// The store refused a change, or the certificate is not valid.
    #[error("the certificate store refused the change")]
    Change,
    /// A failed installation could not be fully rolled back.
    #[error("cannot roll back the certificate store changes")]
    Rollback,
}

/// A certificate of ours that is in `CurrentUser\My` now.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredCertificate {
    /// The Vault's id, the key name in the key provider information.
    pub id: String,
    /// The name the person sees (the friendly name).
    pub label: String,
}

/// The current user's `My` and `CA` stores. It holds nothing: every call
/// opens and closes them.
#[derive(Debug, Clone, Copy, Default)]
pub struct CertificateStore;

/// An open system store, closed on drop.
struct Store(*mut c_void);

impl Store {
    fn open(name: &str) -> Result<Self, StoreError> {
        let name = ffi::wide(name);
        // SAFETY: `name` is NUL-terminated and lives through the call;
        // `CERT_STORE_PROV_SYSTEM_W` takes the store name as the parameter.
        let handle = unsafe {
            CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W,
                0,
                0,
                CERT_SYSTEM_STORE_CURRENT_USER,
                name.as_ptr().cast::<c_void>(),
            )
        };
        if handle.is_null() {
            Err(StoreError::Read)
        } else {
            Ok(Self(handle))
        }
    }

    /// Calls `visit` with each certificate until it returns `Ok(false)`.
    /// `visit` may delete the certificate it is given by passing a
    /// duplicate to `CertDeleteCertificateFromStore`.
    fn walk(
        &self,
        mut visit: impl FnMut(*const CERT_CONTEXT) -> Result<bool, StoreError>,
    ) -> Result<(), StoreError> {
        let mut current: *const CERT_CONTEXT = ptr::null();
        loop {
            // SAFETY: `self.0` is an open store and `current` is null or the
            // context returned by the previous call, which this call frees.
            current = unsafe { CertEnumCertificatesInStore(self.0, current) };
            if current.is_null() {
                return Ok(());
            }
            match visit(current) {
                Ok(true) => {}
                Ok(false) => {
                    // SAFETY: `current` is a context from the enumeration
                    // that has not been freed.
                    unsafe { CertFreeCertificateContext(current) };
                    return Ok(());
                }
                Err(error) => {
                    // SAFETY: as above.
                    unsafe { CertFreeCertificateContext(current) };
                    return Err(error);
                }
            }
        }
    }
}

impl Drop for Store {
    fn drop(&mut self) {
        // SAFETY: the handle was opened by `CertOpenStore` and is closed once.
        unsafe { CertCloseStore(self.0, 0) };
    }
}

/// One reference to a certificate context, freed on drop.
struct Context(*const CERT_CONTEXT);

impl Context {
    fn from_der(der: &[u8]) -> Result<Self, StoreError> {
        let len = u32::try_from(der.len()).map_err(|_| StoreError::Change)?;
        // SAFETY: DER is readable for len bytes and the API copies it.
        let context = unsafe { CertCreateCertificateContext(X509_ASN_ENCODING, der.as_ptr(), len) };
        Self::owned(context)
    }

    fn owned(context: *const CERT_CONTEXT) -> Result<Self, StoreError> {
        if context.is_null() {
            Err(StoreError::Change)
        } else {
            Ok(Self(context))
        }
    }

    fn add_to(&self, store: &Store) -> Result<Self, StoreError> {
        let mut added = ptr::null();
        // SAFETY: both handles are live and added is a valid out pointer.
        let ok = unsafe {
            CertAddCertificateContextToStore(store.0, self.0, CERT_STORE_ADD_NEW, &raw mut added)
        };
        if ok == 0 {
            return Err(StoreError::Change);
        }
        Self::owned(added)
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        // SAFETY: this value owns one reference, which it releases once.
        unsafe { CertFreeCertificateContext(self.0) };
    }
}

/// Sets a property whose value is a blob of bytes.
fn set_blob(context: *const CERT_CONTEXT, property: u32, bytes: &[u8]) -> Result<(), StoreError> {
    let blob = CRYPT_DATA_BLOB {
        len: u32::try_from(bytes.len()).map_err(|_| StoreError::Change)?,
        data: bytes.as_ptr().cast_mut(),
    };
    // SAFETY: `context` is a live context; `blob` points to `bytes`, which
    // outlive the call (the system copies the data).
    let ok = unsafe {
        CertSetCertificateContextProperty(context, property, 0, (&raw const blob).cast::<c_void>())
    };
    if ok == 0 {
        Err(StoreError::Change)
    } else {
        Ok(())
    }
}

/// The bytes of a property, or `None` when the certificate has none.
fn get_blob(context: *const CERT_CONTEXT, property: u32) -> Option<Vec<u64>> {
    let mut len = 0_u32;
    // SAFETY: a null buffer asks for the size.
    let ok = unsafe {
        CertGetCertificateContextProperty(context, property, ptr::null_mut(), &raw mut len)
    };
    if ok == 0 || len == 0 {
        return None;
    }
    // `u64` units keep the buffer aligned for structures holding pointers.
    let mut buffer = vec![0_u64; usize::try_from(len).ok()?.div_ceil(8)];
    // SAFETY: `buffer` has room for at least `len` bytes.
    let ok = unsafe {
        CertGetCertificateContextProperty(
            context,
            property,
            buffer.as_mut_ptr().cast::<c_void>(),
            &raw mut len,
        )
    };
    (ok != 0).then_some(buffer)
}

/// The bytes of a blob property as a `Vec<u8>` of exactly its length.
fn get_bytes(context: *const CERT_CONTEXT, property: u32) -> Option<Vec<u8>> {
    let mut len = 0_u32;
    // SAFETY: a null buffer asks for the size.
    let ok = unsafe {
        CertGetCertificateContextProperty(context, property, ptr::null_mut(), &raw mut len)
    };
    if ok == 0 || len == 0 {
        return None;
    }
    let mut buffer = vec![0_u8; usize::try_from(len).ok()?];
    // SAFETY: `buffer` has room for `len` bytes.
    let ok = unsafe {
        CertGetCertificateContextProperty(
            context,
            property,
            buffer.as_mut_ptr().cast::<c_void>(),
            &raw mut len,
        )
    };
    if ok == 0 {
        return None;
    }
    buffer.truncate(usize::try_from(len).ok()?);
    Some(buffer)
}

/// The provider and container names in the certificate's key provider
/// information, if it has any.
fn key_provider(context: *const CERT_CONTEXT) -> Option<(String, String)> {
    let buffer = get_blob(context, CERT_KEY_PROV_INFO_PROP_ID)?;
    // SAFETY: the system filled the buffer with a `CRYPT_KEY_PROV_INFO`
    // whose strings follow it in the same buffer; the buffer is 8-byte
    // aligned.
    let info = unsafe { &*buffer.as_ptr().cast::<CRYPT_KEY_PROV_INFO>() };
    // SAFETY: both pointers are null or NUL-terminated strings inside the
    // buffer.
    let provider = unsafe { ffi::read_wide(info.provider_name, 512) }?;
    // SAFETY: as above.
    let container = unsafe { ffi::read_wide(info.container_name, 512) }?;
    Some((provider, container))
}

fn set_key_provider(
    context: *const CERT_CONTEXT,
    provider_name: &str,
    id: &str,
) -> Result<(), StoreError> {
    let mut container = ffi::wide(id);
    let mut provider = ffi::wide(provider_name);
    let info = CRYPT_KEY_PROV_INFO {
        container_name: container.as_mut_ptr(),
        provider_name: provider.as_mut_ptr(),
        provider_type: 0,
        flags: 0,
        param_count: 0,
        params: ptr::null_mut(),
        key_spec: 0,
    };
    // SAFETY: `context` is a live context; `info` and the strings it
    // points to outlive the call, and the system copies them.
    let ok = unsafe {
        CertSetCertificateContextProperty(
            context,
            CERT_KEY_PROV_INFO_PROP_ID,
            0,
            (&raw const info).cast::<c_void>(),
        )
    };
    if ok == 0 {
        return Err(StoreError::Change);
    }
    Ok(())
}

fn is_ours(provider: &str) -> bool {
    provider.eq_ignore_ascii_case(PROVIDER_NAME)
}

fn encoded<'a>(context: *const CERT_CONTEXT) -> &'a [u8] {
    // SAFETY: `context` is a live certificate context; its encoded bytes
    // stay valid while the context does, which outlives this borrow in
    // every caller (the borrow is used inside the visiting callback).
    unsafe {
        let context = &*context;
        if context.encoded.is_null() {
            return &[];
        }
        let len = usize::try_from(context.encoded_len).unwrap_or(0);
        std::slice::from_raw_parts(context.encoded, len)
    }
}

fn owners(context: *const CERT_CONTEXT) -> Option<Vec<String>> {
    let bytes = get_bytes(context, OWNERS_PROP_ID)?;
    let text = String::from_utf8(bytes).ok()?;
    Some(
        text.split('\n')
            .filter(|id| !id.is_empty())
            .map(str::to_owned)
            .collect(),
    )
}

fn set_owners(context: *const CERT_CONTEXT, owners: &[String]) -> Result<(), StoreError> {
    set_blob(context, OWNERS_PROP_ID, owners.join("\n").as_bytes())
}

fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= MAX_ID && !id.contains(char::is_control)
}

/// Changes to CA made by this install. Store contexts keep precise references
/// to entries we added or updated so rollback touches only those entries.
enum IntermediateChange {
    Added(Context),
    Owners(Context, Vec<String>),
}

impl IntermediateChange {
    fn undo(self) -> Result<(), StoreError> {
        match self {
            Self::Added(context) => delete(context.0),
            Self::Owners(context, previous) => set_owners(context.0, &previous),
        }
    }
}

fn install_intermediate(
    store: &Store,
    der: &[u8],
    id: &str,
    changes: &mut Vec<IntermediateChange>,
) -> Result<(), StoreError> {
    let mut present = false;
    store.walk(|existing| {
        if encoded(existing) != der {
            return Ok(true);
        }
        present = true;
        if let Some(previous) = owners(existing)
            && !previous.iter().any(|owner| owner == id)
        {
            // SAFETY: existing is live and the duplicate adds one owned reference.
            let context = Context::owned(unsafe { CertDuplicateCertificateContext(existing) })?;
            let mut updated = previous.clone();
            updated.push(id.to_owned());
            set_owners(context.0, &updated)?;
            changes.push(IntermediateChange::Owners(context, previous));
        }
        Ok(false)
    })?;
    if !present {
        let prepared = Context::from_der(der)?;
        set_owners(prepared.0, &[id.to_owned()])?;
        changes.push(IntermediateChange::Added(prepared.add_to(store)?));
    }
    Ok(())
}

enum LeafChange {
    Added(Context),
    Updated(Context, String, Option<Vec<u8>>),
}

impl LeafChange {
    fn undo(self) -> Result<(), StoreError> {
        match self {
            Self::Added(context) => delete(context.0),
            Self::Updated(context, id, friendly) => {
                let key = set_key_provider(context.0, PROVIDER_NAME, &id);
                let name = if let Some(friendly) = friendly {
                    set_blob(context.0, CERT_FRIENDLY_NAME_PROP_ID, &friendly)
                } else {
                    // SAFETY: the context is live and null removes this property.
                    let ok = unsafe {
                        CertSetCertificateContextProperty(
                            context.0,
                            CERT_FRIENDLY_NAME_PROP_ID,
                            0,
                            ptr::null(),
                        )
                    };
                    if ok == 0 {
                        Err(StoreError::Change)
                    } else {
                        Ok(())
                    }
                };
                key.and(name)
            }
        }
    }
}

fn install_leaf(
    my: &Store,
    prepared: &Context,
    id: &str,
    friendly: &[u8],
) -> Result<LeafChange, StoreError> {
    let mut updated = None;
    my.walk(|existing| {
        if encoded(existing) != encoded(prepared.0) {
            return Ok(true);
        }
        let Some((_, previous_id)) = key_provider(existing).filter(|(p, _)| is_ours(p)) else {
            return Err(StoreError::Change);
        };
        let previous_name = get_bytes(existing, CERT_FRIENDLY_NAME_PROP_ID);
        // SAFETY: existing is live and the duplicate adds one owned reference.
        let context = Context::owned(unsafe { CertDuplicateCertificateContext(existing) })?;
        if id != previous_id {
            set_key_provider(existing, PROVIDER_NAME, id)?;
        }
        if let Err(error) = set_blob(existing, CERT_FRIENDLY_NAME_PROP_ID, friendly) {
            if id != previous_id && set_key_provider(existing, PROVIDER_NAME, &previous_id).is_err()
            {
                return Err(StoreError::Rollback);
            }
            return Err(error);
        }
        updated = Some(LeafChange::Updated(context, previous_id, previous_name));
        Ok(false)
    })?;
    if let Some(change) = updated {
        Ok(change)
    } else {
        prepared.add_to(my).map(LeafChange::Added)
    }
}

impl CertificateStore {
    /// The store of the current user.
    #[must_use]
    pub fn new() -> Self {
        Self
    }

    /// The certificates of ours in `CurrentUser\My`.
    ///
    /// # Errors
    ///
    /// [`StoreError::Read`] if the store cannot be read.
    pub fn installed(&self) -> Result<Vec<StoredCertificate>, StoreError> {
        let my = Store::open("MY")?;
        let mut found = Vec::new();
        my.walk(|context| {
            if let Some((_, id)) = key_provider(context).filter(|(p, _)| is_ours(p)) {
                let label = get_bytes(context, CERT_FRIENDLY_NAME_PROP_ID)
                    .map(|bytes| {
                        let units: Vec<u16> = bytes
                            .as_chunks::<2>()
                            .0
                            .iter()
                            .map(|pair| u16::from_le_bytes(*pair))
                            .take_while(|unit| *unit != 0)
                            .collect();
                        String::from_utf16_lossy(&units)
                    })
                    .unwrap_or_default();
                found.push(StoredCertificate { id, label });
            }
            Ok(true)
        })?;
        Ok(found)
    }

    /// Adds the certificate whose DER is `chain[0]` to `CurrentUser\My`
    /// with the key name `id`, and the rest of `chain` to `CurrentUser\CA`.
    /// The same id again replaces.
    ///
    /// # Errors
    ///
    /// [`StoreError::Change`] if the id or the chain is not valid or a
    /// store refuses. [\`StoreError::Rollback\`] if a partial install cannot
    /// be fully undone.
    pub fn install(&self, id: &str, label: &str, chain: &[Vec<u8>]) -> Result<(), StoreError> {
        let (leaf, intermediates) = chain.split_first().ok_or(StoreError::Change)?;
        if !valid_id(id) || chain.iter().any(Vec::is_empty) {
            return Err(StoreError::Change);
        }
        let my = Store::open("MY").map_err(|_| StoreError::Change)?;
        let prepared = Context::from_der(leaf)?;
        set_key_provider(prepared.0, PROVIDER_NAME, id)?;
        let friendly: Vec<u8> = ffi::wide(label)
            .into_iter()
            .flat_map(u16::to_le_bytes)
            .collect();
        set_blob(prepared.0, CERT_FRIENDLY_NAME_PROP_ID, &friendly)?;
        if intermediates.is_empty() {
            return install_leaf(&my, &prepared, id, &friendly).map(drop);
        }

        let ca = Store::open("CA").map_err(|_| StoreError::Change)?;
        // Add the tagged leaf first so the restart cleanup can discover its
        // id even if the process exits during an intermediate insertion.
        let leaf = install_leaf(&my, &prepared, id, &friendly)?;
        let mut changes = Vec::new();
        let result = intermediates
            .iter()
            .try_for_each(|der| install_intermediate(&ca, der, id, &mut changes));
        if result.is_err() {
            let mut rolled_back = true;
            for change in changes.into_iter().rev() {
                rolled_back &= change.undo().is_ok();
            }
            // Keep the leaf discoverable if any intermediate could not be undone.
            if !rolled_back || leaf.undo().is_err() {
                return Err(StoreError::Rollback);
            }
        }
        result
    }

    /// Removes the certificate with key name `id` from `CurrentUser\My`,
    /// and the intermediates only it needed from `CurrentUser\CA`. A
    /// certificate that is not there is not an error.
    ///
    /// # Errors
    ///
    /// [`StoreError::Change`] if a store refuses.
    pub fn remove(&self, id: &str) -> Result<(), StoreError> {
        let my = Store::open("MY").map_err(|_| StoreError::Change)?;
        my.walk(|context| {
            let ours = key_provider(context)
                .is_some_and(|(provider, container)| is_ours(&provider) && container == id);
            if !ours {
                return Ok(true);
            }
            delete(context)?;
            Ok(true)
        })?;
        let ca = Store::open("CA").map_err(|_| StoreError::Change)?;
        ca.walk(|context| {
            let Some(mut list) = owners(context) else {
                return Ok(true);
            };
            if !list.iter().any(|owner| owner == id) {
                return Ok(true);
            }
            list.retain(|owner| owner != id);
            if list.is_empty() {
                delete(context)?;
            } else {
                set_owners(context, &list)?;
            }
            Ok(true)
        })
    }
}

/// Deletes `context` from its store, leaving the enumeration's own
/// reference alone.
fn delete(context: *const CERT_CONTEXT) -> Result<(), StoreError> {
    // SAFETY: `context` is a live context from an enumeration. The delete
    // call frees the reference it is given, so it gets a duplicate.
    let duplicate = unsafe { CertDuplicateCertificateContext(context) };
    if duplicate.is_null() {
        return Err(StoreError::Change);
    }
    // SAFETY: the non-null reference was just duplicated and deletion consumes it.
    let ok = unsafe { CertDeleteCertificateFromStore(duplicate) };
    if ok == 0 {
        Err(StoreError::Change)
    } else {
        Ok(())
    }
}

/// Whether `der` is in `CurrentUser\CA` now, for the tests.
#[cfg(test)]
pub(crate) fn intermediate_present(der: &[u8]) -> bool {
    let Ok(ca) = Store::open("CA") else {
        return false;
    };
    let mut present = false;
    let _ = ca.walk(|context| {
        present = encoded(context) == der;
        Ok(!present)
    });
    present
}

#[cfg(test)]
pub(crate) fn with_foreign_leaf(der: &[u8], check: impl FnOnce()) {
    let my = Store::open("MY").unwrap();
    let foreign = Context::from_der(der).unwrap();
    let provider = "Microsoft Software Key Storage Provider";
    let container = "Existing local key";
    set_key_provider(foreign.0, provider, container).unwrap();
    let _added = foreign.add_to(&my).unwrap();
    check();
    let mut found = false;
    my.walk(|context| {
        if encoded(context) == der {
            assert_eq!(
                key_provider(context),
                Some((provider.to_owned(), container.to_owned()))
            );
            delete(context).unwrap();
            found = true;
        }
        Ok(true)
    })
    .unwrap();
    assert!(found);
}
