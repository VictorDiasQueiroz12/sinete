//! RC2-40 compatibility for authenticated legacy PKCS#12 imports.

use std::ffi::c_int;
use std::fmt;
use std::ptr::{NonNull, null, null_mut};

use aws_lc_sys as lc;
use zeroize::{Zeroize as _, Zeroizing};

const BLOCK_LEN: usize = 8;
const MAX_CIPHERTEXT_LEN: usize = 1024 * 1024;

/// RC2-40 decryption failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Error;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("legacy RC2-40 decryption failed")
    }
}

impl std::error::Error for Error {}

struct Context(NonNull<lc::EVP_CIPHER_CTX>);

impl Context {
    #[allow(unsafe_code)]
    fn new() -> Result<Self, Error> {
        // SAFETY: This constructor takes no arguments. Check for allocation
        // failure before storing the sole owner of the returned context.
        NonNull::new(unsafe { lc::EVP_CIPHER_CTX_new() })
            .map(Self)
            .ok_or(Error)
    }
}

impl Drop for Context {
    #[allow(unsafe_code)]
    fn drop(&mut self) {
        // SAFETY: The context came from EVP_CIPHER_CTX_new and is owned solely
        // by this guard. Free it even if initialization or decryption failed.
        unsafe { lc::EVP_CIPHER_CTX_free(self.0.as_ptr()) };
    }
}

/// Decrypts one RC2-40-CBC ciphertext and removes PKCS#7 padding.
///
/// The caller must verify the enclosing PKCS#12 MAC before invoking this
/// function. CBC provides no authentication. The caller owns and must clear
/// the password-derived key and must not expose padding errors externally.
///
/// # Errors
///
/// Returns a generic error on invalid length, invalid padding, or an AWS-LC
/// failure. The ciphertext must be nonempty, block aligned, and at most 1 MiB.
#[allow(unsafe_code)]
pub fn decrypt_rc2_40_cbc(
    key: &[u8; 5],
    iv: &[u8; BLOCK_LEN],
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, Error> {
    if ciphertext.is_empty()
        || ciphertext.len() > MAX_CIPHERTEXT_LEN
        || !ciphertext.len().is_multiple_of(BLOCK_LEN)
    {
        return Err(Error);
    }
    let input_len = c_int::try_from(ciphertext.len()).map_err(|_| Error)?;
    let context = Context::new()?;
    let context_ptr = context.0.as_ptr();
    // SAFETY: This call sequence has exclusive access to a live context. The
    // cipher descriptor is static; the first initialization takes no key or
    // IV. Set both lengths before passing pointers to the fixed arrays.
    let initialized = unsafe {
        let cipher = lc::EVP_rc2_cbc();
        !cipher.is_null()
            && lc::EVP_DecryptInit_ex(context_ptr, cipher, null_mut(), null(), null()) == 1
            && lc::EVP_CIPHER_CTX_set_key_length(context_ptr, 5) == 1
            && lc::EVP_CIPHER_CTX_ctrl(context_ptr, lc::EVP_CTRL_SET_RC2_KEY_BITS, 40, null_mut())
                == 1
            && lc::EVP_DecryptInit_ex(context_ptr, null(), null_mut(), key.as_ptr(), iv.as_ptr())
                == 1
            && lc::EVP_CIPHER_CTX_set_padding(context_ptr, 1) == 1
    };
    if !initialized {
        return Err(Error);
    }

    let mut plaintext = Zeroizing::new(vec![0; ciphertext.len() + BLOCK_LEN]);
    let mut prefix_len = 0;
    // SAFETY: The context is initialized above. Both buffers are live and
    // nonoverlapping. EVP_DecryptUpdate can write at most one block more than
    // the representable input length and prefix_len is a writable c_int.
    let updated = unsafe {
        lc::EVP_DecryptUpdate(
            context_ptr,
            plaintext.as_mut_ptr(),
            &raw mut prefix_len,
            ciphertext.as_ptr(),
            input_len,
        )
    };
    if updated != 1 {
        return Err(Error);
    }
    let prefix_len = usize::try_from(prefix_len).map_err(|_| Error)?;
    let tail = plaintext
        .get_mut(prefix_len..)
        .filter(|tail| tail.len() >= BLOCK_LEN)
        .ok_or(Error)?;
    let mut tail_len = 0;
    // SAFETY: The checked tail slice has space for the final block and
    // tail_len is writable. The exclusive context remains live.
    let finalized =
        unsafe { lc::EVP_DecryptFinal_ex(context_ptr, tail.as_mut_ptr(), &raw mut tail_len) };
    if finalized != 1 {
        return Err(Error);
    }
    let tail_len = usize::try_from(tail_len).map_err(|_| Error)?;
    let plaintext_len = prefix_len
        .checked_add(tail_len)
        .filter(|len| *len < ciphertext.len())
        .ok_or(Error)?;
    plaintext[plaintext_len..].zeroize();
    plaintext.truncate(plaintext_len);
    Ok(plaintext)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Synthetic RC2-40-CBC and PKCS#7 known-answer fixture from OpenSSL.
    const KEY: [u8; 5] = [1, 2, 3, 4, 5];
    const IV: [u8; 8] = [0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18];
    const CIPHERTEXT: [u8; 16] = [
        0x49, 0x9a, 0x9f, 0xdb, 0x20, 0xab, 0xb5, 0x5e, 0xa7, 0x37, 0xb9, 0xc6, 0x77, 0x73, 0xdb,
        0x73,
    ];

    #[test]
    fn decrypts_the_known_answer() -> Result<(), Error> {
        assert_eq!(
            decrypt_rc2_40_cbc(&KEY, &IV, &CIPHERTEXT)?.as_slice(),
            b"sinete-rc2"
        );
        Ok(())
    }

    #[test]
    fn rejects_malformed_input() {
        assert!(decrypt_rc2_40_cbc(&KEY, &IV, &[]).is_err());
        assert!(decrypt_rc2_40_cbc(&KEY, &IV, &CIPHERTEXT[..7]).is_err());
        assert!(decrypt_rc2_40_cbc(&KEY, &IV, &vec![0; MAX_CIPHERTEXT_LEN + BLOCK_LEN]).is_err());
        let mut invalid_padding = CIPHERTEXT;
        invalid_padding[6] ^= 1;
        assert!(decrypt_rc2_40_cbc(&KEY, &IV, &invalid_padding).is_err());
    }
}
