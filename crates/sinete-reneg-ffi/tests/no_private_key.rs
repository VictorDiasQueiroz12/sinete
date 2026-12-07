//! The crate never handles a private key: libssl gets the public chain and a
//! private-key method (a callback), never a key. This scans the source for
//! the libssl and EVP entry points that would load one.

// Test code may unwrap and panic.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

const SOURCE: &str = include_str!("../src/lib.rs");

/// Names that load, parse or hold a private key.
const FORBIDDEN: &[&str] = &[
    "EVP_PKEY",
    "PrivateKey",
    "PKCS8",
    "pkcs8",
    "d2i_AutoPrivateKey",
    "PEM_read",
    "SSL_use_RSAPrivateKey",
    "SSL_use_PrivateKey",
    "SSL_CTX_use_PrivateKey",
    "SSL_CTX_use_RSAPrivateKey",
    "SSL_CTX_set_chain_and_key",
    "RSA_new",
    "EC_KEY",
];

fn code_lines() -> impl Iterator<Item = &'static str> {
    SOURCE
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
}

#[test]
fn the_ffi_crate_never_names_a_private_key_entry_point() {
    let mut hits = Vec::new();
    for line in code_lines() {
        for name in FORBIDDEN {
            if line.contains(name) {
                hits.push(format!("`{name}` in `{}`", line.trim()));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "private-key use in the FFI crate: {hits:?}"
    );
}

#[test]
fn the_chain_is_set_with_a_private_key_method_and_no_key() {
    // The one call that gives libssl a certificate passes a null key and
    // the method.
    let call = SOURCE
        .split("lc::SSL_set_chain_and_key(")
        .nth(1)
        .expect("the chain is set with SSL_set_chain_and_key");
    let args = call.split("== 1").next().unwrap();
    assert!(args.contains("ptr::null_mut()"), "{args}");
    assert!(args.contains("KEY_METHOD"), "{args}");
}
