//! A TLS 1.2 client for portals that ask for the client certificate in a
//! renegotiation, built on AWS-LC's libssl (the `BoringSSL` descendant that
//! rustls cannot replace here: rustls never renegotiates).
//!
//! This crate is the only place with `unsafe` for that job. Its safe surface
//! is [`Config`], [`TlsStream`] and the [`Handshake`] trait:
//!
//! - TLS 1.2 only, no session tickets, no session cache, and one
//!   renegotiation per connection, only when the server sends a
//!   `HelloRequest` (`ssl_renegotiate_once`). A second request ends the
//!   connection.
//! - The caller verifies the server certificate ([`Handshake::verify_server`]),
//!   so the roots and the rules are the caller's, not libssl's.
//! - The private key never exists here. The certificate chain is handed to
//!   libssl and libssl calls its private-key method for the signature. That
//!   method starts [`Handshake::sign`], an asynchronous operation (the vault
//!   over gRPC), and answers `ssl_private_key_retry`; the stream polls the
//!   future with the task's waker and retries the TLS operation when it is
//!   done (see `TlsStream::poll_io`). Nothing signs, and the certificate is
//!   not even asked for, unless the server sends a `CertificateRequest`, in the
//!   first handshake or in the renegotiation.
//! - libssl runs on memory BIOs: this crate moves the bytes between the
//!   BIOs and any `AsyncRead + AsyncWrite` socket, so there are no threads
//!   and no blocking.

#![allow(unsafe_code)]

use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::ptr::{self, NonNull};
use std::sync::OnceLock;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use aws_lc_sys as lc;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const TLS1_2_VERSION: u16 = 0x0303;
const SSL_OP_NO_TICKET: u32 = 0x0000_4000;
const SSL_MODE_PARTIAL_AND_MOVING_WRITE: u32 = 0x0000_0003;
const SSL_SESS_CACHE_OFF: c_int = 0;
const SSL_VERIFY_PEER: c_int = 1;
/// `ssl_renegotiate_once` of `enum ssl_renegotiate_mode_t`.
const RENEGOTIATE_ONCE: lc::ssl_renegotiate_mode_t = 1;
/// Values of `enum ssl_private_key_result_t`.
const KEY_SUCCESS: lc::ssl_private_key_result_t = 0;
const KEY_RETRY: lc::ssl_private_key_result_t = 1;
const KEY_FAILURE: lc::ssl_private_key_result_t = 2;
/// Values of `enum ssl_verify_result_t`.
const VERIFY_OK: lc::ssl_verify_result_t = 0;
const VERIFY_INVALID: lc::ssl_verify_result_t = 1;

const ERROR_NONE: c_int = 0;
const ERROR_SSL: c_int = 1;
const ERROR_WANT_READ: c_int = 2;
const ERROR_WANT_WRITE: c_int = 3;
const ERROR_ZERO_RETURN: c_int = 6;
const ERROR_WANT_PRIVATE_KEY_OPERATION: c_int = 13;

/// The only TLS 1.2 cipher suites offered: ECDHE (forward secrecy) with an
/// AEAD, authenticated by an ECDSA or RSA certificate. No CBC, no static RSA
/// key exchange.
const CIPHER_LIST: &CStr = c"ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305";

/// ALPN `http/1.1`, in wire format.
const ALPN_HTTP_1_1: &[u8] = b"\x08http/1.1";
/// Largest plaintext handed to libssl in one write (one TLS record).
const MAX_WRITE: usize = 16 * 1024;
/// Size of the buffer used to read the socket.
const READ_CHUNK: usize = 16 * 1024;

/// A signature could not be made (denied, vault down, timed out, unsupported
/// scheme). The handshake fails; the caller keeps the reason.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignRefused;

/// The result of one asynchronous signature.
pub type SignFuture = Pin<Box<dyn Future<Output = Result<Vec<u8>, SignRefused>> + Send>>;

/// The client certificate to present, without its private key.
#[derive(Clone, Debug)]
pub struct ClientCertificate {
    /// DER certificates, the end-entity certificate first.
    pub chain: Vec<Vec<u8>>,
    /// TLS signature scheme code points the key can sign with, in order of
    /// preference (for example `0x0403` for ECDSA P-256 with SHA-256).
    pub schemes: Vec<u16>,
}

/// What the application decides during a handshake. Called from inside
/// the TLS operations of one connection, never from two threads at once.
pub trait Handshake: Send + 'static {
    /// Whether the server's certificate chain (DER, end-entity first) is
    /// trusted for the server name. Called once, in the first handshake.
    /// libssl then requires the same certificate in a renegotiation.
    fn verify_server(&mut self, chain: &[&[u8]]) -> bool;

    /// The server sent a `CertificateRequest`: the certificate to present, or
    /// `None` to present none. Not called when the server never asks.
    fn client_certificate(&mut self) -> Option<ClientCertificate>;

    /// Signs `message` with the key of the certificate returned by
    /// [`Handshake::client_certificate`], using the scheme `scheme`. Called
    /// only when the server needs the `CertificateVerify`.
    fn sign(&mut self, scheme: u16, message: &[u8]) -> SignFuture;

    /// The connection was dropped while a signature was in flight. The
    /// signature is not cancelled (the signer call is already running and
    /// the Vault may already have used the certificate); this lets the
    /// application record that the result was abandoned.
    fn abandoned(&mut self) {}
}

/// Per-connection state, reachable from libssl's callbacks.
struct State {
    handshake: Box<dyn Handshake>,
    /// A signature in progress (the private-key method answered "retry").
    pending: Option<SignFuture>,
    /// The finished signature, waiting for libssl's `complete` call.
    outcome: Option<Result<Vec<u8>, SignRefused>>,
    /// Why the private-key method last failed, for the error message.
    key_failure: &'static str,
}

/// The `ex_data` index of the connection state, registered once.
static STATE_INDEX: OnceLock<c_int> = OnceLock::new();

/// The registered `ex_data` index, registering it on first use. (Two threads
/// racing the first call may register two indices; one wins, the other
/// stays unused.)
fn state_index() -> io::Result<c_int> {
    if let Some(index) = STATE_INDEX.get() {
        return Ok(*index);
    }
    // SAFETY: Registers a new index with no callbacks.
    let index =
        unsafe { lc::SSL_get_ex_new_index(0, ptr::null_mut(), ptr::null_mut(), None, None) };
    if index < 0 {
        return Err(io::Error::other("cannot register the ex_data index"));
    }
    Ok(*STATE_INDEX.get_or_init(|| index))
}

/// The connection state of `ssl`.
///
/// # Safety
///
/// `ssl` must be an `SSL` made by [`Ssl::new`], and the caller must be
/// inside a libssl call made by a method of that `Ssl` (which holds no
/// reference to the state while libssl runs), so the reference is unique.
unsafe fn state_of<'a>(ssl: *mut lc::SSL) -> Option<&'a mut State> {
    let index = *STATE_INDEX.get()?;
    // SAFETY: The registered slot of the SSL's ex_data holds the `State`
    // pointer set in `Ssl::new`; it stays valid until `Ssl` is dropped.
    let slot = unsafe { lc::SSL_get_ex_data(ssl.cast_const(), index) };
    // SAFETY: Per the function contract the pointer is the unique `State`.
    unsafe { slot.cast::<State>().as_mut() }
}

// The callbacks below are `extern "C"`: a panic in one aborts the process
// instead of unwinding into C, and none of them has a path that panics.
extern "C" fn verify_callback(ssl: *mut lc::SSL, _alert: *mut u8) -> lc::ssl_verify_result_t {
    // SAFETY: libssl calls this from inside SSL_do_handshake/SSL_read made
    // by `Ssl::run`, with the SSL that `Ssl::new` configured.
    let Some(state) = (unsafe { state_of(ssl) }) else {
        return VERIFY_INVALID;
    };
    // SAFETY: A live SSL; the stack belongs to it and outlives this call.
    let stack = unsafe { lc::SSL_get0_peer_certificates(ssl.cast_const()) };
    if stack.is_null() {
        return VERIFY_INVALID;
    }
    // SAFETY: `stack` is a live stack of CRYPTO_BUFFER.
    let count = unsafe { lc::OPENSSL_sk_num(stack.cast()) };
    let mut chain: Vec<&[u8]> = Vec::with_capacity(count);
    for index in 0..count {
        // SAFETY: `index` is below the stack's length.
        let buffer = unsafe { lc::OPENSSL_sk_value(stack.cast(), index) }
            .cast::<lc::CRYPTO_BUFFER>()
            .cast_const();
        if buffer.is_null() {
            return VERIFY_INVALID;
        }
        // SAFETY: The buffer is owned by the SSL's session and is not
        // freed during this callback; the slice is not kept after it.
        chain.push(unsafe {
            std::slice::from_raw_parts(
                lc::CRYPTO_BUFFER_data(buffer),
                lc::CRYPTO_BUFFER_len(buffer),
            )
        });
    }
    if state.handshake.verify_server(&chain) {
        VERIFY_OK
    } else {
        VERIFY_INVALID
    }
}

/// The private-key method: libssl asks it to sign, it starts the signature
/// and answers "retry"; `complete` hands the finished signature back.
static KEY_METHOD: lc::SSL_PRIVATE_KEY_METHOD = lc::SSL_PRIVATE_KEY_METHOD {
    sign: Some(sign_callback),
    decrypt: None,
    complete: Some(complete_callback),
};

extern "C" fn sign_callback(
    ssl: *mut lc::SSL,
    _out: *mut u8,
    _out_len: *mut usize,
    _max_out: usize,
    algorithm: u16,
    input: *const u8,
    input_len: usize,
) -> lc::ssl_private_key_result_t {
    // SAFETY: Called by libssl inside an operation of `Ssl::run`.
    let Some(state) = (unsafe { state_of(ssl) }) else {
        return KEY_FAILURE;
    };
    if input.is_null() || state.pending.is_some() {
        state.key_failure = "sign called with no input or while a signature is pending";
        return KEY_FAILURE;
    }
    // SAFETY: libssl passes `input_len` readable bytes at `input`.
    let message = unsafe { std::slice::from_raw_parts(input, input_len) };
    state.outcome = None;
    state.pending = Some(state.handshake.sign(algorithm, message));
    KEY_RETRY
}

extern "C" fn complete_callback(
    ssl: *mut lc::SSL,
    out: *mut u8,
    out_len: *mut usize,
    max_out: usize,
) -> lc::ssl_private_key_result_t {
    // SAFETY: Called by libssl inside an operation of `Ssl::run`.
    let Some(state) = (unsafe { state_of(ssl) }) else {
        return KEY_FAILURE;
    };
    // Only retried by the stream once the signature is ready: no outcome
    // means a bug, which fails the handshake.
    let signature = match state.outcome.take() {
        Some(Ok(signature)) => signature,
        Some(Err(SignRefused)) => {
            state.key_failure = "the signer refused or failed";
            return KEY_FAILURE;
        }
        None => {
            state.key_failure = "complete called before the signature was ready";
            return KEY_FAILURE;
        }
    };
    if signature.len() > max_out || out.is_null() || out_len.is_null() {
        state.key_failure = "the signature does not fit";
        return KEY_FAILURE;
    }
    // SAFETY: libssl provides `max_out` writable bytes at `out` and a
    // writable length; the signature fits (checked above).
    unsafe {
        ptr::copy_nonoverlapping(signature.as_ptr(), out, signature.len());
        *out_len = signature.len();
    }
    KEY_SUCCESS
}

extern "C" fn certificate_callback(ssl: *mut lc::SSL, _arg: *mut c_void) -> c_int {
    // SAFETY: Called by libssl inside an operation of `Ssl::run`.
    let Some(state) = (unsafe { state_of(ssl) }) else {
        return 0;
    };
    // No certificate to present: libssl sends an empty Certificate.
    let Some(certificate) = state.handshake.client_certificate() else {
        return 1;
    };
    if certificate.chain.is_empty() || certificate.schemes.is_empty() {
        return 1;
    }
    set_chain_and_method(ssl, &certificate)
}

/// Gives libssl the chain, the signing schemes and [`KEY_METHOD`] (no key).
fn set_chain_and_method(ssl: *mut lc::SSL, certificate: &ClientCertificate) -> c_int {
    let mut buffers: Vec<*mut lc::CRYPTO_BUFFER> = Vec::with_capacity(certificate.chain.len());
    for der in &certificate.chain {
        // SAFETY: `der` is readable for its length; a null pool means no
        // deduplication.
        let buffer = unsafe { lc::CRYPTO_BUFFER_new(der.as_ptr(), der.len(), ptr::null_mut()) };
        buffers.push(buffer);
    }
    let ok = !buffers.iter().any(|b| b.is_null())
        // SAFETY: `buffers` holds live buffers (libssl takes its own
        // references); no EVP_PKEY is given, the method signs instead.
        && unsafe {
            lc::SSL_set_chain_and_key(
                ssl,
                buffers.as_ptr(),
                buffers.len(),
                ptr::null_mut(),
                ptr::from_ref(&KEY_METHOD),
            )
        } == 1
        // SAFETY: `schemes` is readable for its length; libssl copies it.
        && unsafe {
            lc::SSL_set_signing_algorithm_prefs(
                ssl,
                certificate.schemes.as_ptr(),
                certificate.schemes.len(),
            )
        } == 1;
    for buffer in buffers.into_iter().filter(|b| !b.is_null()) {
        // SAFETY: Each buffer was made above and is released once; libssl
        // holds its own reference when it accepted the chain.
        unsafe { lc::CRYPTO_BUFFER_free(buffer) };
    }
    c_int::from(ok)
}

/// Shared TLS settings, made once and used for any number of connections.
pub struct Config {
    ctx: NonNull<lc::SSL_CTX>,
    /// How long a handshake, the first or a renegotiation, may take.
    handshake_limit: Duration,
}

// SAFETY: An SSL_CTX is reference counted and internally synchronized in
// libssl; this crate configures it in `Config::new` and never again.
unsafe impl Send for Config {}
// SAFETY: See above: after construction the context is only read (by
// SSL_new, which takes a reference).
unsafe impl Sync for Config {}

impl Config {
    /// TLS 1.2 only, no tickets, no session cache, the server verified
    /// through [`Handshake::verify_server`]. A handshake, the first or a
    /// renegotiation, that takes longer than `handshake_limit` (counted from
    /// when it starts) fails the connection.
    ///
    /// # Errors
    ///
    /// Fails if libssl cannot allocate or accept the settings.
    pub fn new(handshake_limit: Duration) -> io::Result<Self> {
        // SAFETY: No arguments to check; null means allocation failure.
        let ctx = NonNull::new(unsafe { lc::SSL_CTX_new(lc::TLS_client_method()) })
            .ok_or_else(|| io::Error::other("SSL_CTX_new failed"))?;
        let config = Self {
            ctx,
            handshake_limit,
        };
        let raw = ctx.as_ptr();
        // SAFETY: `raw` is a live context owned by `config`, which is freed
        // on every return path; the callbacks have the types libssl expects.
        let versions = unsafe {
            lc::SSL_CTX_set_min_proto_version(raw, TLS1_2_VERSION) == 1
                && lc::SSL_CTX_set_max_proto_version(raw, TLS1_2_VERSION) == 1
        };
        if !versions {
            return Err(io::Error::other("cannot limit the protocol to TLS 1.2"));
        }
        // SAFETY: As above; the cipher list is a static C string.
        if unsafe { lc::SSL_CTX_set_strict_cipher_list(raw, CIPHER_LIST.as_ptr()) } != 1 {
            return Err(io::Error::other("cannot set the cipher list"));
        }
        // SAFETY: As above.
        unsafe {
            lc::SSL_CTX_set_options(raw, SSL_OP_NO_TICKET);
            lc::SSL_CTX_set_mode(raw, SSL_MODE_PARTIAL_AND_MOVING_WRITE);
            lc::SSL_CTX_set_session_cache_mode(raw, SSL_SESS_CACHE_OFF);
            lc::SSL_CTX_set_custom_verify(raw, SSL_VERIFY_PEER, Some(verify_callback));
            lc::SSL_CTX_set_cert_cb(raw, Some(certificate_callback), ptr::null_mut());
        }
        Ok(config)
    }
}

impl Drop for Config {
    fn drop(&mut self) {
        // SAFETY: The context came from SSL_CTX_new; connections hold their
        // own references, so freeing ours is always correct.
        unsafe { lc::SSL_CTX_free(self.ctx.as_ptr()) };
    }
}

/// One libssl connection on memory BIOs, with its callback state.
struct Ssl {
    handle: NonNull<lc::SSL>,
    /// Encrypted bytes from the socket go in here. Owned by `ssl`.
    rbio: *mut lc::BIO,
    /// Encrypted bytes for the socket come out of here. Owned by `ssl`.
    wbio: *mut lc::BIO,
    state: NonNull<State>,
}

// SAFETY: The SSL, its BIOs and the state are used by one thread at a time
// (the stream needs `&mut`), and the state holds only `Send` values.
unsafe impl Send for Ssl {}

/// Fails a connection that could be renegotiated unsafely: the server must
/// support secure renegotiation (RFC 5746) and the extended master secret
/// (RFC 7627), or an attacker could splice their own session into ours.
fn ensure_safe_renegotiation(
    secure_renegotiation: bool,
    extended_master_secret: bool,
) -> io::Result<()> {
    if !secure_renegotiation {
        return Err(io::Error::other(
            "the server does not support secure renegotiation (RFC 5746)",
        ));
    }
    if !extended_master_secret {
        return Err(io::Error::other(
            "the server does not support the extended master secret (RFC 7627)",
        ));
    }
    Ok(())
}

/// What a poll operation asks of libssl.
enum Op<'a> {
    Handshake,
    Read(&'a mut [u8]),
    Write(&'a [u8]),
}

fn clamp(len: usize) -> c_int {
    c_int::try_from(len).unwrap_or(c_int::MAX)
}

impl Ssl {
    fn new(
        config: &Config,
        server_name: Option<&str>,
        handshake: Box<dyn Handshake>,
    ) -> io::Result<Self> {
        let name = server_name
            .map(CString::new)
            .transpose()
            .map_err(|_| io::Error::other("server name has a NUL byte"))?;
        let index = state_index()?;
        // SAFETY: `config.ctx` is a live context.
        let ssl = NonNull::new(unsafe { lc::SSL_new(config.ctx.as_ptr()) })
            .ok_or_else(|| io::Error::other("SSL_new failed"))?;
        let state = Box::new(State {
            handshake,
            pending: None,
            outcome: None,
            key_failure: "",
        });
        let state = NonNull::from(Box::leak(state));
        // From here `this` owns the SSL and the state: Drop frees both.
        let mut this = Self {
            handle: ssl,
            rbio: ptr::null_mut(),
            wbio: ptr::null_mut(),
            state,
        };
        // SAFETY: Plain allocations of memory BIOs; null means failure.
        let (rbio, wbio) = unsafe { (lc::BIO_new(lc::BIO_s_mem()), lc::BIO_new(lc::BIO_s_mem())) };
        if rbio.is_null() || wbio.is_null() {
            // SAFETY: Each non-null BIO is ours and not yet given to the SSL.
            unsafe {
                for bio in [rbio, wbio].into_iter().filter(|b| !b.is_null()) {
                    lc::BIO_free(bio);
                }
            }
            return Err(io::Error::other("BIO_new failed"));
        }
        let raw = ssl.as_ptr();
        // SAFETY: `raw` is the live SSL of `this`; the BIOs are handed over
        // to it (it frees them); `state` outlives the SSL; the name and the
        // ALPN list are read for their length and copied by libssl.
        let configured = unsafe {
            // An empty memory BIO must say "retry", not "end of file".
            lc::BIO_set_mem_eof_return(rbio, -1);
            lc::SSL_set_bio(raw, rbio, wbio);
            lc::SSL_set_connect_state(raw);
            lc::SSL_set_renegotiate_mode(raw, RENEGOTIATE_ONCE);
            lc::SSL_set_ex_data(raw, index, state.as_ptr().cast()) == 1
                && lc::SSL_set_alpn_protos(raw, ALPN_HTTP_1_1.as_ptr(), ALPN_HTTP_1_1.len()) == 0
                && name
                    .as_ref()
                    .is_none_or(|name| lc::SSL_set_tlsext_host_name(raw, name.as_ptr()) == 1)
        };
        this.rbio = rbio;
        this.wbio = wbio;
        if configured {
            Ok(this)
        } else {
            Err(io::Error::other("cannot configure the TLS connection"))
        }
    }

    fn state_mut(&mut self) -> &mut State {
        // SAFETY: The state is a live allocation owned by `self`; libssl's
        // callbacks touch it only while a method of `self` runs, never while
        // this reference is in use.
        unsafe { self.state.as_mut() }
    }

    /// One libssl operation. The return value is libssl's.
    fn run(&mut self, op: &mut Op<'_>) -> c_int {
        let ssl = self.handle.as_ptr();
        // SAFETY: `ssl` is live; buffers are valid for the lengths given.
        unsafe {
            lc::ERR_clear_error();
            match op {
                Op::Handshake => lc::SSL_do_handshake(ssl),
                Op::Read(buf) => lc::SSL_read(ssl, buf.as_mut_ptr().cast(), clamp(buf.len())),
                Op::Write(buf) => lc::SSL_write(ssl, buf.as_ptr().cast(), clamp(buf.len())),
            }
        }
    }

    fn error_code(&self, ret: c_int) -> c_int {
        // SAFETY: A live SSL and the return value of its last operation.
        unsafe { lc::SSL_get_error(self.handle.as_ptr().cast_const(), ret) }
    }

    /// Hands encrypted bytes from the socket to libssl.
    fn feed(&mut self, data: &[u8]) -> io::Result<()> {
        // SAFETY: `rbio` is a live memory BIO; `data` is readable.
        let written = unsafe { lc::BIO_write(self.rbio, data.as_ptr().cast(), clamp(data.len())) };
        if usize::try_from(written) == Ok(data.len()) {
            Ok(())
        } else {
            Err(io::Error::other("BIO_write failed"))
        }
    }

    /// Moves what libssl wants to send into `out`.
    fn take_output(&mut self, out: &mut Vec<u8>) {
        loop {
            // SAFETY: `wbio` is a live memory BIO.
            let pending = unsafe { lc::BIO_pending(self.wbio) };
            if pending == 0 {
                return;
            }
            let start = out.len();
            out.resize(start + pending, 0);
            // SAFETY: The tail of `out` is writable for `pending` bytes.
            let read = unsafe {
                lc::BIO_read(self.wbio, out[start..].as_mut_ptr().cast(), clamp(pending))
            };
            out.truncate(start + usize::try_from(read).unwrap_or(0));
            if read <= 0 {
                return;
            }
        }
    }

    /// Polls the signature in progress, if any, and keeps its result for
    /// libssl's `complete` call.
    fn poll_signature(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let state = self.state_mut();
        let Some(pending) = state.pending.as_mut() else {
            return Poll::Ready(());
        };
        let outcome = ready!(pending.as_mut().poll(cx));
        state.pending = None;
        state.outcome = Some(outcome);
        Poll::Ready(())
    }

    /// An error for a failed libssl operation, from the error queue (reason
    /// codes only, never data).
    fn failure(&mut self, code: c_int) -> io::Error {
        let mut reasons = Vec::new();
        loop {
            let mut file: *const c_char = ptr::null();
            let mut line: c_int = 0;
            // SAFETY: Reading the calling thread's error queue; `file` and
            // `line` are writable and libssl sets `file` to a static string.
            let packed = unsafe { lc::ERR_get_error_line(&raw mut file, &raw mut line) };
            if packed == 0 {
                break;
            }
            let mut text = [0u8; 256];
            // SAFETY: `text` is writable for its length; libssl terminates it.
            unsafe {
                lc::ERR_error_string_n(packed, text.as_mut_ptr().cast::<c_char>(), text.len())
            };
            let text = CStr::from_bytes_until_nul(&text)
                .map(|text| text.to_string_lossy().into_owned())
                .unwrap_or_default();
            let origin = if file.is_null() {
                String::new()
            } else {
                // SAFETY: A non-null `file` is a NUL-terminated static string.
                let file = unsafe { CStr::from_ptr(file) };
                format!(" at {}:{line}", file.to_string_lossy())
            };
            reasons.push(format!("{text}{origin}"));
        }
        let key = self.state_mut().key_failure;
        let key = if key.is_empty() {
            String::new()
        } else {
            format!(" (private key method: {key})")
        };
        io::Error::other(format!("TLS error {code}: {}{key}", reasons.join("; ")))
    }

    /// What the last operation waits for (`SSL_want`): one of the
    /// `ERROR_WANT_*` values, or `ERROR_NONE`.
    fn wants(&self) -> c_int {
        // SAFETY: A live SSL.
        unsafe { lc::SSL_want(self.handle.as_ptr().cast_const()) }
    }

    fn clear_errors() {
        // SAFETY: Clears the calling thread's error queue.
        unsafe { lc::ERR_clear_error() };
    }

    fn send_close_notify(&mut self) {
        // SAFETY: A live SSL. Only the first stage (sending close_notify) is
        // wanted; the peer's reply is not awaited.
        unsafe { lc::SSL_shutdown(self.handle.as_ptr()) };
    }

    /// Whether libssl is in a handshake (the first or a renegotiation).
    fn in_init(&self) -> bool {
        // SAFETY: A live SSL.
        unsafe { lc::SSL_in_init(self.handle.as_ptr().cast_const()) == 1 }
    }

    /// Whether the server proved RFC 5746 secure renegotiation support.
    fn secure_renegotiation_supported(&self) -> bool {
        // SAFETY: A live SSL, after its first handshake.
        unsafe { lc::SSL_get_secure_renegotiation_support(self.handle.as_ptr().cast_const()) == 1 }
    }

    /// Whether the session uses the extended master secret (RFC 7627).
    fn extended_master_secret(&self) -> bool {
        // SAFETY: A live SSL, after its first handshake.
        unsafe { lc::SSL_get_extms_support(self.handle.as_ptr().cast_const()) == 1 }
    }

    fn renegotiations(&self) -> u32 {
        // SAFETY: A live SSL.
        let count = unsafe { lc::SSL_total_renegotiations(self.handle.as_ptr().cast_const()) };
        u32::try_from(count).unwrap_or(0)
    }
}

impl Drop for Ssl {
    fn drop(&mut self) {
        let state = self.state_mut();
        if state.pending.is_some() {
            state.handshake.abandoned();
        }
        // SAFETY: The SSL was made by `Ssl::new` and is freed once (with its
        // BIOs); the state was leaked from a `Box` there and no callback can
        // run after the SSL is gone.
        unsafe {
            lc::SSL_free(self.handle.as_ptr());
            drop(Box::from_raw(self.state.as_ptr()));
        }
    }
}

/// A TLS 1.2 client connection over `S`. Renegotiation happens inside
/// reads and writes; the caller sees plain bytes.
pub struct TlsStream<S> {
    io: S,
    ssl: Ssl,
    /// Encrypted bytes not yet written to `io`.
    out: Vec<u8>,
    out_pos: usize,
    close_sent: bool,
    /// How long a handshake may take, and the timer of the one in progress.
    handshake_limit: Duration,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsStream<S> {
    /// Runs the first handshake over `io`. `server_name` is the SNI (leave
    /// it out for an IP address).
    ///
    /// # Errors
    ///
    /// Fails if the handshake fails: network, protocol (the server does not
    /// offer TLS 1.2), an untrusted certificate or a refused signature.
    pub async fn connect(
        config: &Config,
        server_name: Option<&str>,
        io: S,
        handshake: Box<dyn Handshake>,
    ) -> io::Result<Self> {
        let mut stream = Self {
            io,
            ssl: Ssl::new(config, server_name, handshake)?,
            out: Vec::new(),
            out_pos: 0,
            close_sent: false,
            handshake_limit: config.handshake_limit,
            deadline: None,
        };
        std::future::poll_fn(|cx| stream.poll_io(cx, &mut Op::Handshake)).await?;
        // Renegotiation is only safe with RFC 5746 and the extended master
        // secret (triple handshake): check before any application data.
        ensure_safe_renegotiation(
            stream.ssl.secure_renegotiation_supported(),
            stream.ssl.extended_master_secret(),
        )?;
        Ok(stream)
    }

    /// How many renegotiations this connection has performed or started.
    #[must_use]
    pub fn renegotiations(&self) -> u32 {
        self.ssl.renegotiations()
    }

    /// Writes what is buffered to the socket.
    fn poll_flush_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out.len() {
            let written = ready!(Pin::new(&mut self.io).poll_write(cx, &self.out[self.out_pos..]))?;
            if written == 0 {
                return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
            }
            self.out_pos += written;
        }
        self.out.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }

    /// Reads encrypted bytes from the socket into libssl.
    fn poll_fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut chunk = [0u8; READ_CHUNK];
        let mut buf = ReadBuf::new(&mut chunk);
        ready!(Pin::new(&mut self.io).poll_read(cx, &mut buf))?;
        if buf.filled().is_empty() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "connection closed without close_notify",
            )));
        }
        Poll::Ready(self.ssl.feed(buf.filled()))
    }

    /// Bounds a handshake, the first or a renegotiation: the timer starts
    /// when libssl is in a handshake (`SSL_in_init`) and stops when it is not.
    fn poll_deadline(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if !self.ssl.in_init() {
            self.deadline = None;
            return Ok(());
        }
        let limit = self.handshake_limit;
        let deadline = self
            .deadline
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(limit)));
        if deadline.as_mut().poll(cx).is_ready() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "the TLS handshake or renegotiation took too long",
            ));
        }
        Ok(())
    }

    /// Drives one libssl operation to completion: runs it, sends what it
    /// produced, and waits for the socket or for the vault's signature
    /// (`ssl_private_key_retry`) whenever libssl needs one of them.
    fn poll_io(&mut self, cx: &mut Context<'_>, op: &mut Op<'_>) -> Poll<io::Result<usize>> {
        loop {
            // Another operation (a write while a read waits for the vault)
            // must not reach libssl before the signature is ready: libssl
            // would call `complete` at once and fail the handshake.
            ready!(self.ssl.poll_signature(cx));
            if let Err(timeout) = self.poll_deadline(cx) {
                return Poll::Ready(Err(timeout));
            }
            let ret = self.ssl.run(op);
            let mut code = if ret > 0 {
                ERROR_NONE
            } else {
                self.ssl.error_code(ret)
            };
            if code == ERROR_SSL {
                // `SSL_get_error` reports any error left in the queue as
                // fatal, even when the operation only waits. The state libssl
                // keeps for the operation (`SSL_want`) tells which it is: a
                // fatal error leaves it at "nothing".
                let waiting = self.ssl.wants();
                if [
                    ERROR_WANT_READ,
                    ERROR_WANT_WRITE,
                    ERROR_WANT_PRIVATE_KEY_OPERATION,
                ]
                .contains(&waiting)
                {
                    Ssl::clear_errors();
                    code = waiting;
                }
            }
            let failure = (code != ERROR_NONE
                && code != ERROR_ZERO_RETURN
                && code != ERROR_WANT_READ
                && code != ERROR_WANT_WRITE
                && code != ERROR_WANT_PRIVATE_KEY_OPERATION)
                .then(|| self.ssl.failure(code));
            // Whatever libssl produced goes out, also when it failed: an
            // alert tells the server why. A pending write registers a waker.
            self.ssl.take_output(&mut self.out);
            if let Poll::Ready(Err(error)) = self.poll_flush_out(cx) {
                return Poll::Ready(Err(error));
            }
            if let Some(failure) = failure {
                return Poll::Ready(Err(failure));
            }
            match code {
                ERROR_NONE => return Poll::Ready(Ok(usize::try_from(ret).unwrap_or(0))),
                ERROR_ZERO_RETURN => return Poll::Ready(Ok(0)),
                ERROR_WANT_READ => ready!(self.poll_fill(cx))?,
                ERROR_WANT_PRIVATE_KEY_OPERATION => ready!(self.ssl.poll_signature(cx)),
                // ERROR_WANT_WRITE: the output is in `out`; flush it, retry.
                _ => ready!(self.poll_flush_out(cx))?,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let read = ready!(this.poll_io(cx, &mut Op::Read(buf.initialize_unfilled())))?;
        buf.advance(read);
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for TlsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // Backpressure: encrypt more only once the socket took the last.
        ready!(this.poll_flush_out(cx))?;
        let chunk = &buf[..buf.len().min(MAX_WRITE)];
        this.poll_io(cx, &mut Op::Write(chunk))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        ready!(this.poll_flush_out(cx))?;
        Pin::new(&mut this.io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.close_sent {
            this.ssl.send_close_notify();
            this.ssl.take_output(&mut this.out);
            this.close_sent = true;
        }
        ready!(this.poll_flush_out(cx))?;
        Pin::new(&mut this.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::time::Duration;

    use super::{
        ClientCertificate, Config, Handshake, KEY_METHOD, SignFuture, SignRefused, Ssl,
        ensure_safe_renegotiation, lc, set_chain_and_method,
    };

    struct Silent;

    impl Handshake for Silent {
        fn verify_server(&mut self, _: &[&[u8]]) -> bool {
            false
        }

        fn client_certificate(&mut self) -> Option<ClientCertificate> {
            None
        }

        fn sign(&mut self, _: u16, _: &[u8]) -> SignFuture {
            Box::pin(std::future::ready(Err(SignRefused)))
        }
    }

    /// The behaviour behind "the Edge holds no key": after the chain is
    /// given to libssl, libssl has no private key and the only way to sign is
    /// the static method, which cannot decrypt.
    #[test]
    fn a_chain_is_given_to_libssl_with_the_method_and_no_private_key() {
        let config = Config::new(Duration::from_secs(1)).unwrap();
        let ssl = Ssl::new(&config, None, Box::new(Silent)).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["portal.test".to_owned()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let certificate = ClientCertificate {
            chain: vec![cert.der().to_vec()],
            schemes: vec![0x0403],
        };
        assert_eq!(set_chain_and_method(ssl.handle.as_ptr(), &certificate), 1);
        // SAFETY: A live SSL owned by `ssl`.
        let privkey = unsafe { lc::SSL_get_privatekey(ssl.handle.as_ptr().cast_const()) };
        assert!(privkey.is_null(), "libssl holds a private key");
        assert!(KEY_METHOD.decrypt.is_none());
        assert!(KEY_METHOD.sign.is_some() && KEY_METHOD.complete.is_some());
    }

    #[test]
    fn a_server_without_secure_renegotiation_or_the_extended_master_secret_is_refused() {
        assert!(ensure_safe_renegotiation(true, true).is_ok());
        let no_ri = ensure_safe_renegotiation(false, true).unwrap_err();
        assert!(no_ri.to_string().contains("RFC 5746"), "{no_ri}");
        let no_ems = ensure_safe_renegotiation(true, false).unwrap_err();
        assert!(no_ems.to_string().contains("RFC 7627"), "{no_ems}");
        assert!(ensure_safe_renegotiation(false, false).is_err());
    }
}
