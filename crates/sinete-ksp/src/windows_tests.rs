//! Tests that need Windows: the real certificate stores, the real named
//! pipe with a fake agent behind it, and (ignored unless the DLL is
//! registered) the real provider reached through `NCrypt`, the way a
//! browser reaches it.
#![allow(unsafe_code)]

use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;

use aws_lc_rs::digest::{self, Digest};
use aws_lc_rs::signature::KeyPair as _;
use aws_lc_rs::signature::{
    self, RsaEncoding, RsaKeyPair, UnparsedPublicKey, VerificationAlgorithm,
};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::NamedPipeServer;

use crate::client::{self, ClientError};
use crate::ffi;
use crate::identity::{self, ClientIdentity};
use crate::scheme::Scheme;
use crate::server::PipeServer;
use crate::store::{self, CertificateStore};
use crate::wire::{self, ErrorCode, Request, Response};

/// Only one agent may own the pipe name at a time.
static PIPE: Mutex<()> = Mutex::new(());

fn pipe_lock() -> MutexGuard<'static, ()> {
    PIPE.lock().unwrap()
}

/// A CA and the leaf it signed, both RSA, made for this run.
struct Pki {
    ca_der: Vec<u8>,
    leaf_der: Vec<u8>,
    leaf_key: Arc<RsaKeyPair>,
    issuer: Issuer<'static, KeyPair>,
}

fn rsa_key() -> KeyPair {
    KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap()
}

fn pki() -> Pki {
    let ca_key = rsa_key();
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "Sinete KSP test CA");
    let ca_der = ca_params.self_signed(&ca_key).unwrap().der().to_vec();
    let issuer = Issuer::new(ca_params, ca_key);
    let (leaf_der, leaf_key) = leaf(&issuer, "Sinete KSP test leaf");
    Pki {
        ca_der,
        leaf_der,
        leaf_key,
        issuer,
    }
}

/// A client-authentication leaf for `name`, signed by `issuer`.
fn leaf(issuer: &Issuer<'static, KeyPair>, name: &str) -> (Vec<u8>, Arc<RsaKeyPair>) {
    let key = rsa_key();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.distinguished_name.push(DnType::CommonName, name);
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    let der = params.signed_by(&key, issuer).unwrap().der().to_vec();
    let pair = RsaKeyPair::from_pkcs8(&key.serialize_der()).unwrap();
    (der, Arc::new(pair))
}

fn random_id() -> String {
    let mut bytes = [0_u8; 12];
    aws_lc_rs::rand::fill(&mut bytes).unwrap();
    format!("test-{}", URL_SAFE_NO_PAD.encode(bytes))
}

fn hash_for(scheme: Scheme) -> (&'static digest::Algorithm, &'static str) {
    match scheme {
        Scheme::Pkcs1Sha256 | Scheme::PssSha256 => (&digest::SHA256, "SHA256"),
        Scheme::Pkcs1Sha384 | Scheme::PssSha384 => (&digest::SHA384, "SHA384"),
        Scheme::Pkcs1Sha512 | Scheme::PssSha512 => (&digest::SHA512, "SHA512"),
    }
}

fn is_pss(scheme: Scheme) -> bool {
    matches!(
        scheme,
        Scheme::PssSha256 | Scheme::PssSha384 | Scheme::PssSha512
    )
}

fn encoding_for(scheme: Scheme) -> &'static dyn RsaEncoding {
    match scheme {
        Scheme::Pkcs1Sha256 => &signature::RSA_PKCS1_SHA256,
        Scheme::Pkcs1Sha384 => &signature::RSA_PKCS1_SHA384,
        Scheme::Pkcs1Sha512 => &signature::RSA_PKCS1_SHA512,
        Scheme::PssSha256 => &signature::RSA_PSS_SHA256,
        Scheme::PssSha384 => &signature::RSA_PSS_SHA384,
        Scheme::PssSha512 => &signature::RSA_PSS_SHA512,
    }
}

fn verifier_for(scheme: Scheme) -> &'static dyn VerificationAlgorithm {
    match scheme {
        Scheme::Pkcs1Sha256 => &signature::RSA_PKCS1_2048_8192_SHA256,
        Scheme::Pkcs1Sha384 => &signature::RSA_PKCS1_2048_8192_SHA384,
        Scheme::Pkcs1Sha512 => &signature::RSA_PKCS1_2048_8192_SHA512,
        Scheme::PssSha256 => &signature::RSA_PSS_2048_8192_SHA256,
        Scheme::PssSha384 => &signature::RSA_PSS_2048_8192_SHA384,
        Scheme::PssSha512 => &signature::RSA_PSS_2048_8192_SHA512,
    }
}

/// Signs `digest` as the Vault would.
fn vault_sign(key: &RsaKeyPair, scheme: Scheme, digest_bytes: &[u8]) -> Vec<u8> {
    let (algorithm, _) = hash_for(scheme);
    let digest = Digest::import_less_safe(digest_bytes, algorithm).unwrap();
    let mut out = vec![0_u8; key.public_modulus_len()];
    key.sign_digest(encoding_for(scheme), &digest, &mut out)
        .unwrap();
    out
}

/// Checks that `signature` is `scheme`'s signature, by the public key of
/// `key`, over the digest of `message`.
fn verifies(key: &RsaKeyPair, scheme: Scheme, message: &[u8], signature: &[u8]) -> bool {
    UnparsedPublicKey::new(verifier_for(scheme), key.public_key().as_ref())
        .verify(message, signature)
        .is_ok()
}

/// What the fake agent saw of one signing request.
#[derive(Debug, Clone)]
struct Seen {
    algorithm: Scheme,
    digest: Vec<u8>,
    caller: ClientIdentity,
}

struct Shared {
    id: String,
    key: Arc<RsaKeyPair>,
    chain: Vec<String>,
    seen: Mutex<Vec<Seen>>,
    refuse: AtomicBool,
    requires_confirmation: AtomicBool,
}

/// A fake agent and a fake Vault behind the real pipe server.
struct FakeAgent {
    _lock: MutexGuard<'static, ()>,
    shared: Arc<Shared>,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    thread: Option<JoinHandle<()>>,
}

impl FakeAgent {
    fn start(id: &str, key: Arc<RsaKeyPair>, chain: &[Vec<u8>]) -> Self {
        let lock = pipe_lock();
        let shared = Arc::new(Shared {
            id: id.to_owned(),
            key,
            chain: chain.iter().map(|der| STANDARD.encode(der)).collect(),
            seen: Mutex::new(Vec::new()),
            refuse: AtomicBool::new(false),
            requires_confirmation: AtomicBool::new(false),
        });
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let (ready_tx, ready_rx) = mpsc::channel();
        let state = Arc::clone(&shared);
        let thread = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(serve(state, stopped, ready_tx));
        });
        ready_rx.recv().unwrap().unwrap();
        Self {
            _lock: lock,
            shared,
            stop: Some(stop),
            thread: Some(thread),
        }
    }

    fn seen(&self) -> Vec<Seen> {
        self.shared.seen.lock().unwrap().clone()
    }
}

impl Drop for FakeAgent {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

async fn serve(
    state: Arc<Shared>,
    mut stopped: tokio::sync::oneshot::Receiver<()>,
    ready: mpsc::Sender<std::io::Result<()>>,
) {
    let sid = ffi::current_user_sid().unwrap();
    let mut server = match PipeServer::bind(&crate::pipe_name(&sid), &sid) {
        Ok(server) => server,
        Err(error) => {
            let _ = ready.send(Err(error));
            return;
        }
    };
    let _ = ready.send(Ok(()));
    loop {
        tokio::select! {
            _ = &mut stopped => return,
            accepted = server.accept() => {
                if let Ok((stream, caller)) = accepted {
                    tokio::spawn(answer(Arc::clone(&state), stream, caller));
                }
            }
        }
    }
}

async fn answer(state: Arc<Shared>, mut stream: NamedPipeServer, caller: ClientIdentity) {
    loop {
        let mut prefix = [0_u8; 4];
        if stream.read_exact(&mut prefix).await.is_err() {
            return;
        }
        let Ok(len) = wire::frame_len(prefix) else {
            return;
        };
        let mut body = vec![0_u8; len];
        if stream.read_exact(&mut body).await.is_err() {
            return;
        }
        let response = match serde_json::from_slice::<Request>(&body) {
            Ok(request) => respond(&state, request, &caller),
            Err(_) => Response::Error {
                code: ErrorCode::BadRequest,
                message: "bad request".to_owned(),
            },
        };
        let body = serde_json::to_vec(&response).unwrap();
        let mut frame = u32::try_from(body.len()).unwrap().to_be_bytes().to_vec();
        frame.extend_from_slice(&body);
        if stream.write_all(&frame).await.is_err() {
            return;
        }
    }
}

fn respond(state: &Shared, request: Request, caller: &ClientIdentity) -> Response {
    let not_ready = || Response::Error {
        code: ErrorCode::NotReady,
        message: "not ready".to_owned(),
    };
    match request {
        Request::List => Response::Certificates {
            certificates: Vec::new(),
        },
        Request::Chain { certificate_id } if certificate_id == state.id => Response::Chain {
            chain: state.chain.clone(),
        },
        Request::Sign {
            certificate_id,
            algorithm,
            digest,
            silent,
        } if certificate_id == state.id => {
            if silent && state.requires_confirmation.load(Ordering::SeqCst) {
                return Response::Error {
                    code: ErrorCode::SilentContext,
                    message: "needs confirmation".to_owned(),
                };
            }
            let Ok(digest) = URL_SAFE_NO_PAD.decode(digest) else {
                return not_ready();
            };
            if state.refuse.load(Ordering::SeqCst) {
                return Response::Error {
                    code: ErrorCode::Denied,
                    message: "denied".to_owned(),
                };
            }
            let signature = vault_sign(&state.key, algorithm, &digest);
            state.seen.lock().unwrap().push(Seen {
                algorithm,
                digest,
                caller: caller.clone(),
            });
            Response::Signature {
                signature: URL_SAFE_NO_PAD.encode(signature),
            }
        }
        _ => not_ready(),
    }
}

/// A message and its digest for `scheme`.
fn message_and_digest(scheme: Scheme) -> (Vec<u8>, Vec<u8>) {
    let message = format!("handshake transcript for {}", scheme.wire_name()).into_bytes();
    let (algorithm, _) = hash_for(scheme);
    let digest = digest::digest(algorithm, &message).as_ref().to_vec();
    (message, digest)
}

#[test]
fn the_client_gets_the_chain_and_six_valid_signatures_and_the_agent_sees_the_caller() {
    let pki = pki();
    let id = random_id();
    let agent = FakeAgent::start(
        &id,
        Arc::clone(&pki.leaf_key),
        &[pki.leaf_der.clone(), pki.ca_der.clone()],
    );

    let chain = client::chain(&id).unwrap();
    assert_eq!(chain, vec![pki.leaf_der.clone(), pki.ca_der.clone()]);
    for scheme in Scheme::ALL {
        let (message, digest) = message_and_digest(scheme);
        let signature = client::sign(&id, scheme, &digest, false).unwrap();
        assert!(
            verifies(&pki.leaf_key, scheme, &message, &signature),
            "{scheme:?}"
        );
    }

    let seen = agent.seen();
    assert_eq!(seen.len(), 6);
    let exe = std::env::current_exe().unwrap();
    for item in &seen {
        assert_eq!(item.caller.pid, std::process::id());
        assert_eq!(Some(item.caller.user_sid.clone()), ffi::current_user_sid());
        assert!(
            item.caller
                .path
                .eq_ignore_ascii_case(&exe.display().to_string()),
            "{}",
            item.caller.path
        );
        assert_eq!(item.caller.sha256.len(), 64);
        assert!(item.caller.sha256.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(item.digest.len(), item.algorithm.digest_len());
    }
}

#[test]
fn the_client_reports_what_the_agent_refuses_and_an_absent_agent() {
    let pki = pki();
    let id = random_id();
    {
        let agent = FakeAgent::start(
            &id,
            Arc::clone(&pki.leaf_key),
            std::slice::from_ref(&pki.leaf_der),
        );
        let digest = [1_u8; 32];
        assert_eq!(
            client::chain("another-id"),
            Err(ClientError::Agent(ErrorCode::NotReady))
        );
        assert_eq!(
            client::sign("another-id", Scheme::Pkcs1Sha256, &digest, false),
            Err(ClientError::Agent(ErrorCode::NotReady))
        );
        agent.shared.refuse.store(true, Ordering::SeqCst);
        assert_eq!(
            client::sign(&id, Scheme::Pkcs1Sha256, &digest, false),
            Err(ClientError::Agent(ErrorCode::Denied))
        );
        assert!(agent.seen().is_empty());
    }
    // The agent is gone and the lock is free: nothing listens.
    let _lock = pipe_lock();
    assert_eq!(client::chain(&id), Err(ClientError::Unavailable));
}

#[test]
fn message_type_pipe_delivers_a_chain_across_partial_reads() {
    let pki = pki();
    let id = random_id();
    let chain = vec![pki.leaf_der, vec![0_u8; 150 * 1024]];
    let _agent = FakeAgent::start(&id, pki.leaf_key, &chain);
    assert_eq!(client::chain(&id).unwrap(), chain);
}

#[test]
fn the_client_refuses_a_pipe_hosted_by_an_unexpected_image() {
    let pki = pki();
    let agent = FakeAgent::start(
        &random_id(),
        pki.leaf_key,
        std::slice::from_ref(&pki.leaf_der),
    );
    assert_eq!(
        client::connect_to_installed_agent(),
        Err(ClientError::Unavailable)
    );
    assert!(agent.seen().is_empty());
}

#[test]
fn a_second_server_cannot_take_the_pipe_name() {
    let pki = pki();
    let _agent = FakeAgent::start(
        &random_id(),
        Arc::clone(&pki.leaf_key),
        std::slice::from_ref(&pki.leaf_der),
    );
    let sid = ffi::current_user_sid().unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let _enter = runtime.enter();
    assert!(PipeServer::bind(&crate::pipe_name(&sid), &sid).is_err());
}

#[test]
fn a_failed_open_process_preserves_the_system_error() {
    // PID 0 is defined to fail with ERROR_INVALID_PARAMETER.
    assert!(ffi::open_process(0).is_none());
    assert_eq!(ffi::last_error(), 87);
}

#[test]
fn this_process_is_identified_from_the_system() {
    let identity = identity::identify_pid(std::process::id()).unwrap();
    assert_eq!(identity.pid, std::process::id());
    assert_eq!(Some(identity.user_sid), ffi::current_user_sid());
    assert!(identity.path.to_lowercase().ends_with(".exe"));
    assert_eq!(identity.sha256.len(), 64);
    // A test binary is not signed.
    assert_eq!(identity.publisher, None);
    // A process that does not exist is not identified.
    assert!(identity::identify_pid(0x00ff_fff0).is_err());
}

#[test]
fn a_leaf_with_a_foreign_key_binding_survives_install_and_remove() {
    let pki = pki();
    let id = random_id();
    let store = CertificateStore::new();
    store::with_foreign_leaf(&pki.leaf_der, || {
        assert!(
            store
                .install(&id, "Sinete label", std::slice::from_ref(&pki.leaf_der))
                .is_err()
        );
        store.remove(&id).unwrap();
    });
}

#[test]
fn a_partial_chain_install_removes_its_additions_and_keeps_existing_entries() {
    let pki = pki();
    let other = self::pki();
    let id = random_id();
    let second = random_id();
    let store = CertificateStore::new();
    store
        .install(&id, "Existing", &[pki.leaf_der.clone(), pki.ca_der.clone()])
        .unwrap();

    let chain = [
        other.leaf_der,
        pki.ca_der.clone(),
        other.ca_der.clone(),
        b"invalid DER".to_vec(),
    ];
    assert!(store.install(&second, "Partial", &chain).is_err());
    assert!(!store::intermediate_present(&other.ca_der));
    assert!(
        store
            .installed()
            .unwrap()
            .iter()
            .all(|item| item.id != second)
    );
    assert!(store::intermediate_present(&pki.ca_der));
    store.remove(&id).unwrap();
    assert!(!store::intermediate_present(&pki.ca_der));
}

#[test]
fn the_store_installs_replaces_and_removes_with_their_intermediates() {
    let pki = pki();
    let (second_der, _) = leaf(&pki.issuer, "Sinete KSP test second leaf");
    let first = random_id();
    let second = random_id();
    let store = CertificateStore::new();
    let chain = |der: &Vec<u8>| vec![der.clone(), pki.ca_der.clone()];

    store
        .install(&first, "First certificate", &chain(&pki.leaf_der))
        .unwrap();
    // The same id again replaces; it is not a second entry.
    store
        .install(&first, "First certificate, renamed", &chain(&pki.leaf_der))
        .unwrap();
    store
        .install(&second, "Second certificate", &chain(&second_der))
        .unwrap();

    let held = store.installed().unwrap();
    let mine: Vec<_> = held
        .iter()
        .filter(|item| item.id == first || item.id == second)
        .collect();
    assert_eq!(mine.len(), 2, "{held:?}");
    assert!(
        mine.iter()
            .any(|item| item.id == first && item.label == "First certificate, renamed")
    );
    assert!(
        mine.iter()
            .any(|item| item.id == second && item.label == "Second certificate")
    );
    assert!(store::intermediate_present(&pki.ca_der));

    // The intermediate stays while one certificate still needs it.
    store.remove(&first).unwrap();
    assert!(store::intermediate_present(&pki.ca_der));
    assert!(
        store
            .installed()
            .unwrap()
            .iter()
            .all(|item| item.id != first)
    );
    store.remove(&second).unwrap();
    assert!(!store::intermediate_present(&pki.ca_der));
    assert!(
        store
            .installed()
            .unwrap()
            .iter()
            .all(|item| item.id != second)
    );
    // Removing what is not there is not an error.
    store.remove(&second).unwrap();
}

#[test]
fn the_store_refuses_a_bad_id_and_an_empty_chain_and_leaves_foreign_intermediates() {
    let pki = pki();
    let store = CertificateStore::new();
    assert!(
        store
            .install("", "x", std::slice::from_ref(&pki.leaf_der))
            .is_err()
    );
    assert!(
        store
            .install("a\nb", "x", std::slice::from_ref(&pki.leaf_der))
            .is_err()
    );
    assert!(store.install("id", "x", &[]).is_err());
    assert!(
        store
            .install("id", "x", std::slice::from_ref(&Vec::new()))
            .is_err()
    );
    assert!(store.install("id", "x", &[b"not der".to_vec()]).is_err());
}

// ---------------------------------------------------------------------------
// The real provider, reached through NCrypt the way a browser reaches it.
// ---------------------------------------------------------------------------

#[repr(C)]
#[allow(dead_code, reason = "fields are read or written by the system")]
struct Pkcs1Padding {
    algorithm: *const u16,
}

#[repr(C)]
#[allow(dead_code, reason = "fields are read or written by the system")]
struct PssPadding {
    algorithm: *const u16,
    salt: u32,
}

#[repr(C)]
#[allow(dead_code, reason = "fields are read or written by the system")]
struct FindPara {
    size: u32,
    usage: *const u8,
    key_spec: u32,
    acquire_flags: u32,
    issuer_count: u32,
    issuers: *mut c_void,
    callback: *mut c_void,
    argument: *mut c_void,
}

#[repr(C)]
#[allow(dead_code, reason = "fields are read or written by the system")]
struct ChainContext {
    size: u32,
    trust_error: u32,
    trust_info: u32,
    chain_count: u32,
    chains: *mut *mut SimpleChain,
}

#[repr(C)]
#[allow(dead_code, reason = "fields are read or written by the system")]
struct SimpleChain {
    size: u32,
    trust_error: u32,
    trust_info: u32,
    element_count: u32,
    elements: *mut *mut ChainElement,
}

#[repr(C)]
#[allow(dead_code, reason = "fields are read or written by the system")]
struct ChainElement {
    size: u32,
    certificate: *const ffi::CERT_CONTEXT,
}

#[link(name = "ncrypt")]
unsafe extern "system" {
    fn NCryptOpenStorageProvider(provider: *mut usize, name: *const u16, flags: u32) -> i32;
    fn NCryptOpenKey(
        provider: usize,
        key: *mut usize,
        name: *const u16,
        spec: u32,
        flags: u32,
    ) -> i32;
    fn NCryptSignHash(
        key: usize,
        padding: *const c_void,
        hash: *const u8,
        hash_len: u32,
        signature: *mut u8,
        signature_len: u32,
        written: *mut u32,
        flags: u32,
    ) -> i32;
    fn NCryptFreeObject(object: usize) -> i32;
}

#[link(name = "crypt32")]
unsafe extern "system" {
    fn CertOpenStore(
        provider: usize,
        encoding: u32,
        crypt_provider: usize,
        flags: u32,
        parameter: *const c_void,
    ) -> *mut c_void;
    fn CertCloseStore(store: *mut c_void, flags: u32) -> i32;
    fn CertFindChainInStore(
        store: *mut c_void,
        encoding: u32,
        flags: u32,
        kind: u32,
        parameter: *const c_void,
        previous: *const ChainContext,
    ) -> *const ChainContext;
    fn CertFreeCertificateChain(chain: *const ChainContext);
    fn CryptAcquireCertificatePrivateKey(
        certificate: *const ffi::CERT_CONTEXT,
        flags: u32,
        reserved: *mut c_void,
        key: *mut usize,
        key_spec: *mut u32,
        must_free: *mut i32,
    ) -> i32;
}

fn status(code: u32) -> i32 {
    code.cast_signed()
}

/// `NCryptSignHash` as a browser calls it: a size query, then the call.
fn ncrypt_sign(
    key: usize,
    scheme: Scheme,
    salt: Option<u32>,
    hash_name: &str,
    digest: &[u8],
    extra_flags: u32,
) -> Result<Vec<u8>, i32> {
    let name = ffi::wide(hash_name);
    let pss = PssPadding {
        algorithm: name.as_ptr(),
        salt: salt.unwrap_or(0),
    };
    let pkcs1 = Pkcs1Padding {
        algorithm: name.as_ptr(),
    };
    let (padding, flags): (*const c_void, u32) = if is_pss(scheme) {
        ((&raw const pss).cast(), 0x8)
    } else {
        ((&raw const pkcs1).cast(), 0x2)
    };
    let flags = flags | extra_flags;
    let hash_len = u32::try_from(digest.len()).unwrap();
    let mut size = 0_u32;
    // SAFETY: the padding structure and the digest outlive the call; a null
    // signature buffer asks for the size.
    let result = unsafe {
        NCryptSignHash(
            key,
            padding,
            digest.as_ptr(),
            hash_len,
            std::ptr::null_mut(),
            0,
            &raw mut size,
            flags,
        )
    };
    if result != 0 {
        return Err(result);
    }
    let mut signature = vec![0_u8; usize::try_from(size).unwrap()];
    // SAFETY: as above, with a buffer of the size the first call returned.
    let result = unsafe {
        NCryptSignHash(
            key,
            padding,
            digest.as_ptr(),
            hash_len,
            signature.as_mut_ptr(),
            size,
            &raw mut size,
            flags,
        )
    };
    if result != 0 {
        return Err(result);
    }
    signature.truncate(usize::try_from(size).unwrap());
    Ok(signature)
}

fn salt_for(scheme: Scheme) -> Option<u32> {
    is_pss(scheme).then(|| u32::try_from(scheme.digest_len()).unwrap())
}

/// Finds the certificate in `CurrentUser\My` the way Chromium does
/// (`CertFindChainInStore`, client authentication usage) and acquires its
/// key preferring `NCrypt`, returning the key handle.
fn acquire_like_chrome() -> usize {
    let name = ffi::wide("MY");
    // SAFETY: `name` is NUL-terminated and outlives the call.
    let store = unsafe { CertOpenStore(10, 0, 0, 0x0001_0000, name.as_ptr().cast()) };
    assert!(!store.is_null());
    let usage = b"1.3.6.1.5.5.7.3.2\0";
    let para = FindPara {
        size: u32::try_from(size_of::<FindPara>()).unwrap(),
        usage: usage.as_ptr(),
        key_spec: 0,
        acquire_flags: 0,
        issuer_count: 0,
        issuers: std::ptr::null_mut(),
        callback: std::ptr::null_mut(),
        argument: std::ptr::null_mut(),
    };
    // CERT_CHAIN_FIND_BY_ISSUER is 1.
    // SAFETY: `para` is a valid `CERT_CHAIN_FIND_BY_ISSUER_PARA` and outlives the call.
    let chain =
        unsafe { CertFindChainInStore(store, 1, 0, 1, (&raw const para).cast(), std::ptr::null()) };
    assert!(!chain.is_null(), "no chain: {:#x}", ffi::last_error());
    // SAFETY: `chain` is a valid chain context until it is freed below; its
    // first simple chain and first element exist for a found chain.
    let certificate = unsafe {
        let context = &*chain;
        // The test CA is not a trusted root (the runner's Root store is not
        // touched): that is the only error the chain may have.
        assert_eq!(
            context.trust_error & !0x20,
            0,
            "trust error {:#x}",
            context.trust_error
        );
        let simple = &**context.chains;
        assert!(simple.element_count >= 2, "the chain has the intermediate");
        (**simple.elements).certificate
    };
    let mut key = 0_usize;
    let mut spec = 0_u32;
    let mut must_free = 0_i32;
    // SAFETY: `certificate` is live inside `chain`; the out pointers are valid.
    // CRYPT_ACQUIRE_PREFER_NCRYPT_KEY_FLAG is 0x20000.
    let ok = unsafe {
        CryptAcquireCertificatePrivateKey(
            certificate,
            0x0002_0000,
            std::ptr::null_mut(),
            &raw mut key,
            &raw mut spec,
            &raw mut must_free,
        )
    };
    assert!(ok != 0, "acquire failed: {:#x}", ffi::last_error());
    // CERT_NCRYPT_KEY_SPEC.
    assert_eq!(spec, 0xffff_ffff, "an NCrypt handle");
    // SAFETY: the chain and the store were opened above and are released once.
    unsafe {
        CertFreeCertificateChain(chain);
        CertCloseStore(store, 0);
    }
    key
}

#[test]
#[ignore = "needs sinete_ksp.dll in System32 and registered by sinete-ksp-setup (administrator)"]
fn ksp_signs_pkcs1_and_pss_through_ncrypt_and_the_pipe() {
    let pki = pki();
    let id = random_id();
    let agent = FakeAgent::start(
        &id,
        Arc::clone(&pki.leaf_key),
        &[pki.leaf_der.clone(), pki.ca_der.clone()],
    );
    let store = CertificateStore::new();
    store
        .install(
            &id,
            "KSP test certificate",
            &[pki.leaf_der.clone(), pki.ca_der.clone()],
        )
        .unwrap();

    // The way Chrome and Edge get at the key.
    let key = acquire_like_chrome();
    // The way an application names the provider and the key.
    let provider_name = ffi::wide(crate::PROVIDER_NAME);
    let mut provider = 0_usize;
    // SAFETY: the name is NUL-terminated; `provider` is a valid out pointer.
    assert_eq!(
        unsafe { NCryptOpenStorageProvider(&raw mut provider, provider_name.as_ptr(), 0) },
        0
    );
    let key_name = ffi::wide(&id);
    let mut direct = 0_usize;
    // SAFETY: as above, for the key.
    assert_eq!(
        unsafe { NCryptOpenKey(provider, &raw mut direct, key_name.as_ptr(), 0, 0) },
        0
    );
    let unknown = ffi::wide("no-such-certificate");
    let mut missing = 0_usize;
    // SAFETY: as above.
    let refused = unsafe { NCryptOpenKey(provider, &raw mut missing, unknown.as_ptr(), 0, 0) };
    assert_eq!(refused, status(0x8009_0016), "an unknown key does not open");

    for handle in [key, direct] {
        for scheme in Scheme::ALL {
            let (message, digest) = message_and_digest(scheme);
            let (_, hash_name) = hash_for(scheme);
            let signature =
                ncrypt_sign(handle, scheme, salt_for(scheme), hash_name, &digest, 0).unwrap();
            assert!(
                verifies(&pki.leaf_key, scheme, &message, &signature),
                "{scheme:?}"
            );
        }
    }
    // `NCRYPT_SILENT_FLAG` with PKCS#1 signs, as in the spike.
    let (message, digest) = message_and_digest(Scheme::Pkcs1Sha256);
    let signature =
        ncrypt_sign(direct, Scheme::Pkcs1Sha256, None, "SHA256", &digest, 0x40).unwrap();
    assert!(verifies(
        &pki.leaf_key,
        Scheme::Pkcs1Sha256,
        &message,
        &signature
    ));

    agent
        .shared
        .requires_confirmation
        .store(true, Ordering::SeqCst);
    assert_eq!(
        ncrypt_sign(direct, Scheme::Pkcs1Sha256, None, "SHA256", &digest, 0x40),
        Err(status(0x8009_0022))
    );

    // The agent got each digest and scheme unchanged, 13 requests in all.
    let seen = agent.seen();
    assert_eq!(seen.len(), 13);
    for scheme in Scheme::ALL {
        let (_, digest) = message_and_digest(scheme);
        assert!(
            seen.iter()
                .any(|item| item.algorithm == scheme && item.digest == digest)
        );
    }
    // The caller is this process, as the system says.
    assert!(
        seen.iter()
            .all(|item| item.caller.pid == std::process::id())
    );

    // What the provider refuses never reaches the agent.
    let (_, digest) = message_and_digest(Scheme::PssSha256);
    assert_eq!(
        ncrypt_sign(direct, Scheme::PssSha256, Some(20), "SHA256", &digest, 0),
        Err(status(0x8009_0027)),
        "a PSS salt that is not the hash size"
    );
    assert_eq!(
        ncrypt_sign(direct, Scheme::Pkcs1Sha256, None, "SHA1", &[0_u8; 20], 0),
        Err(status(0x8009_0029)),
        "SHA-1"
    );
    assert_eq!(agent.seen().len(), 13);

    // The agent says no: the program gets a refusal, not a signature.
    agent.shared.refuse.store(true, Ordering::SeqCst);
    assert_eq!(
        ncrypt_sign(direct, Scheme::Pkcs1Sha256, None, "SHA256", &digest_32(), 0),
        Err(status(0x8009_0010))
    );

    // SAFETY: the handles were opened above and are freed once.
    unsafe {
        NCryptFreeObject(direct);
        NCryptFreeObject(key);
        NCryptFreeObject(provider);
    }
    store.remove(&id).unwrap();
    assert!(store.installed().unwrap().iter().all(|item| item.id != id));
    assert!(!store::intermediate_present(&pki.ca_der));
}

fn digest_32() -> Vec<u8> {
    vec![3_u8; 32]
}
