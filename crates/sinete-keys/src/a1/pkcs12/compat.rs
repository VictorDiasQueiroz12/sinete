//! Bounded reader for authenticated PFX files using legacy PBE.

use std::num::NonZeroU32;

use aws_lc_rs::cipher::{DecryptionContext, PaddedBlockDecryptingKey, UnboundCipherKey};
use aws_lc_rs::iv::FixedLength;
use aws_lc_rs::{cipher, hmac, pbkdf2};
use der::asn1::{AnyRef, OctetStringRef};
use der::oid::ObjectIdentifier;
use der::{Decode, Reader, SliceReader, Tag, TagNumber, Tagged};
use ribergshamra_pkcs12::{Pkcs12Contents, PrivateKeyDer};
use riptering::algorithm::HashAlgorithm;
use riptering::pkcs12::{self, ID_IV, ID_KEY, ID_MAC};
use zeroize::Zeroizing;

use super::limits::IMPORT_LIMITS;
use crate::a1::A1Error;

const DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.1");
const ENCRYPTED_DATA: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.7.6");
const KEY_BAG: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.1");
const SHROUDED_KEY_BAG: ObjectIdentifier =
    ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.2");
const CERT_BAG: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.10.1.3");
const X509_CERT: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.9.22.1");
const SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.14.3.2.26");
const SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1");
const HMAC_SHA1: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.7");
const HMAC_SHA256: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.2.9");
const PBE_3DES: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.1.3");
const PBE_RC2_40: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.12.1.6");
const PBES2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.13");
const PBKDF2: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.2.840.113549.1.5.12");
const AES_128_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.2");
const AES_192_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.22");
const AES_256_CBC: ObjectIdentifier = ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.1.42");
const EXPLICIT_ZERO: Tag = Tag::ContextSpecific {
    constructed: true,
    number: TagNumber(0),
};
const IMPLICIT_OCTETS: Tag = Tag::ContextSpecific {
    constructed: false,
    number: TagNumber(0),
};

impl From<der::Error> for A1Error {
    fn from(_: der::Error) -> Self {
        Self::InvalidBundle
    }
}

struct Algorithm<'a> {
    oid: ObjectIdentifier,
    parameters: Option<AnyRef<'a>>,
}

impl<'a> Algorithm<'a> {
    fn parse(value: AnyRef<'a>) -> Result<Self, A1Error> {
        value.sequence(|reader| {
            Ok(Self {
                oid: reader.decode()?,
                parameters: reader.decode()?,
            })
        })
    }

    fn parameters(&self) -> Result<AnyRef<'a>, A1Error> {
        self.parameters.ok_or(A1Error::InvalidBundle)
    }

    fn require_null_or_absent(&self) -> Result<(), A1Error> {
        if self.parameters.is_none_or(AnyRef::is_null) {
            Ok(())
        } else {
            Err(A1Error::InvalidBundle)
        }
    }
}

struct Encrypted<'a> {
    algorithm: Algorithm<'a>,
    ciphertext: &'a [u8],
}

#[derive(Default)]
struct Budget {
    kdf_work: u64,
    bags: usize,
}

impl Budget {
    fn derive(&mut self, salt: &[u8], iterations: u32, blocks: u64) -> Result<(), A1Error> {
        if salt.is_empty()
            || salt.len() > IMPORT_LIMITS.max_salt_len
            || !(1..=IMPORT_LIMITS.max_iterations).contains(&iterations)
        {
            return Err(A1Error::InvalidBundle);
        }
        self.kdf_work += u64::from(iterations) * blocks;
        if self.kdf_work > IMPORT_LIMITS.max_kdf_work {
            return Err(A1Error::InvalidBundle);
        }
        Ok(())
    }
}

pub(super) fn parse_compatibility(
    bundle: &[u8],
    password: &str,
) -> Option<Result<Pkcs12Contents, A1Error>> {
    if bundle.len() > IMPORT_LIMITS.max_input_len
        || password.is_empty()
        || password.len() > IMPORT_LIMITS.max_password_len
    {
        return Some(Err(A1Error::InvalidBundle));
    }
    let (safe, mac) = parse_pfx(bundle).ok()?;
    if !uses_legacy_pbe(safe).ok()? {
        return None;
    }
    Some(parse_authenticated(safe, mac, password))
}

fn parse_pfx(bundle: &[u8]) -> Result<(&[u8], Option<AnyRef<'_>>), A1Error> {
    AnyRef::from_der(bundle)?.sequence(|reader| {
        if reader.decode::<u8>()? != 3 {
            return Err(A1Error::InvalidBundle);
        }
        let (content_type, auth_safe) = content_info(reader.decode()?)?;
        if content_type != DATA {
            return Err(A1Error::InvalidBundle);
        }
        Ok((octets(auth_safe)?, reader.decode()?))
    })
}

fn content_info(content: AnyRef<'_>) -> Result<(ObjectIdentifier, AnyRef<'_>), A1Error> {
    content.sequence(|reader| Ok((reader.decode()?, explicit(reader.decode()?)?)))
}

fn explicit(value: AnyRef<'_>) -> Result<AnyRef<'_>, A1Error> {
    value.tag().assert_eq(EXPLICIT_ZERO)?;
    Ok(AnyRef::from_der(value.value())?)
}

fn octets(value: AnyRef<'_>) -> Result<&[u8], A1Error> {
    let octets: &OctetStringRef = value.decode_as()?;
    Ok(octets.as_bytes())
}

fn uses_legacy_pbe(safe: &[u8]) -> Result<bool, A1Error> {
    let mut reader = sequence_reader(safe)?;
    let mut bag_count = 0;
    for _ in 0..IMPORT_LIMITS.max_content_infos {
        if reader.is_finished() {
            return Ok(false);
        }
        let (kind, value) = content_info(reader.decode()?)?;
        if kind == ENCRYPTED_DATA && needs_compatibility(&encrypted_safe(value)?.algorithm)? {
            return Ok(true);
        }
        if kind == DATA && visible_legacy_key(octets(value)?, &mut bag_count)? {
            return Ok(true);
        }
    }
    reader.finish()?;
    Ok(false)
}

fn sequence_reader(value: &[u8]) -> Result<SliceReader<'_>, A1Error> {
    let value = AnyRef::from_der(value)?;
    value.tag().assert_eq(Tag::Sequence)?;
    Ok(SliceReader::new(value.value())?)
}

fn visible_legacy_key(contents: &[u8], bag_count: &mut usize) -> Result<bool, A1Error> {
    let mut reader = sequence_reader(contents)?;
    while !reader.is_finished() {
        count_bag(bag_count)?;
        let (kind, value) = safe_bag(reader.decode()?)?;
        if kind == SHROUDED_KEY_BAG
            && needs_compatibility(&encrypted_key(explicit(value)?)?.algorithm)?
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn needs_compatibility(algorithm: &Algorithm<'_>) -> Result<bool, A1Error> {
    match algorithm.oid {
        PBE_3DES | PBE_RC2_40 => Ok(true),
        PBES2 => {
            let (_, encryption) = pbes2_parts(algorithm.parameters()?)?;
            Ok(matches!(encryption.oid, AES_128_CBC | AES_192_CBC))
        }
        _ => Ok(false),
    }
}

fn parse_authenticated(
    safe: &[u8],
    mac: Option<AnyRef<'_>>,
    password: &str,
) -> Result<Pkcs12Contents, A1Error> {
    let mut budget = Budget::default();
    verify_mac(
        mac.ok_or(A1Error::MissingBundleIntegrity)?,
        safe,
        password,
        &mut budget,
    )?;

    let mut contents = Pkcs12Contents {
        private_keys: Vec::new(),
        certificates: Vec::new(),
    };
    AnyRef::from_der(safe)?.sequence(|reader| {
        for _ in 0..IMPORT_LIMITS.max_content_infos {
            if reader.is_finished() {
                return Ok(());
            }
            let (kind, value) = content_info(reader.decode()?)?;
            match kind {
                DATA => read_bags(octets(value)?, password, &mut budget, &mut contents)?,
                ENCRYPTED_DATA => {
                    let plaintext = decrypt(encrypted_safe(value)?, password, &mut budget)?;
                    read_bags(&plaintext, password, &mut budget, &mut contents)?;
                }
                _ => return Err(A1Error::InvalidBundle),
            }
        }
        if reader.is_finished() {
            Ok(())
        } else {
            Err(A1Error::InvalidBundle)
        }
    })?;
    Ok(contents)
}

fn verify_mac(
    mac_data: AnyRef<'_>,
    safe: &[u8],
    password: &str,
    budget: &mut Budget,
) -> Result<(), A1Error> {
    let (identifier, tag, salt, iterations) = mac_data.sequence(|reader| {
        let digest: AnyRef<'_> = reader.decode()?;
        let (identifier, tag) = digest.sequence(|reader| {
            Ok::<_, A1Error>((
                Algorithm::parse(reader.decode()?)?,
                octets(reader.decode()?)?,
            ))
        })?;
        let salt = octets(reader.decode()?)?;
        let iterations = reader.decode::<Option<u32>>()?.unwrap_or(1);
        Ok::<_, A1Error>((identifier, tag, salt, iterations))
    })?;
    identifier.require_null_or_absent()?;
    let (hash, algorithm, size) = match identifier.oid {
        SHA1 => (HashAlgorithm::Sha1, hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, 20),
        SHA256 => (HashAlgorithm::Sha256, hmac::HMAC_SHA256, 32),
        _ => return Err(A1Error::UnsupportedBundleEncryption),
    };
    if tag.len() != size {
        return Err(A1Error::BundleIntegrity);
    }
    budget.derive(salt, iterations, 1)?;
    let key = kdf(hash, ID_MAC, password, salt, iterations, size)?;
    hmac::verify(&hmac::Key::new(algorithm, &key), safe, tag).map_err(|_| A1Error::BundleIntegrity)
}

fn safe_bag(bag: AnyRef<'_>) -> Result<(ObjectIdentifier, AnyRef<'_>), A1Error> {
    bag.sequence(|reader| {
        let oid = reader.decode()?;
        let value: AnyRef<'_> = reader.decode()?;
        value.tag().assert_eq(EXPLICIT_ZERO)?;
        if let Some(attributes) = reader.decode::<Option<AnyRef<'_>>>()? {
            attributes.tag().assert_eq(Tag::Set)?;
        }
        Ok((oid, value))
    })
}

fn count_bag(count: &mut usize) -> Result<(), A1Error> {
    if *count >= IMPORT_LIMITS.max_bags {
        return Err(A1Error::InvalidBundle);
    }
    *count += 1;
    Ok(())
}

fn read_bags(
    contents: &[u8],
    password: &str,
    budget: &mut Budget,
    out: &mut Pkcs12Contents,
) -> Result<(), A1Error> {
    AnyRef::from_der(contents)?.sequence(|reader| {
        while !reader.is_finished() {
            count_bag(&mut budget.bags)?;
            let (kind, wrapper) = safe_bag(reader.decode()?)?;
            let value = explicit(wrapper)?;
            match kind {
                KEY_BAG => {
                    value.tag().assert_eq(Tag::Sequence)?;
                    out.private_keys
                        .push(PrivateKeyDer::new(wrapper.value().to_vec()));
                }
                SHROUDED_KEY_BAG => {
                    let mut plain = decrypt(encrypted_key(value)?, password, budget)?;
                    AnyRef::from_der(&plain)?.tag().assert_eq(Tag::Sequence)?;
                    out.private_keys
                        .push(PrivateKeyDer::new(std::mem::take(&mut *plain)));
                }
                CERT_BAG => out.certificates.push(value.sequence(|reader| {
                    if reader.decode::<ObjectIdentifier>()? != X509_CERT {
                        return Err(A1Error::InvalidBundle);
                    }
                    let certificate = octets(explicit(reader.decode()?)?)?;
                    Ok(certificate.to_vec())
                })?),
                _ => return Err(A1Error::InvalidBundle),
            }
        }
        Ok(())
    })
}

fn encrypted_safe(value: AnyRef<'_>) -> Result<Encrypted<'_>, A1Error> {
    value.sequence(|reader| {
        if reader.decode::<u8>()? != 0 {
            return Err(A1Error::InvalidBundle);
        }
        let info: AnyRef<'_> = reader.decode()?;
        info.sequence(|reader| {
            if reader.decode::<ObjectIdentifier>()? != DATA {
                return Err(A1Error::InvalidBundle);
            }
            let algorithm = Algorithm::parse(reader.decode()?)?;
            let ciphertext: AnyRef<'_> = reader.decode()?;
            ciphertext.tag().assert_eq(IMPLICIT_OCTETS)?;
            Ok(Encrypted {
                algorithm,
                ciphertext: ciphertext.value(),
            })
        })
    })
}

fn encrypted_key(value: AnyRef<'_>) -> Result<Encrypted<'_>, A1Error> {
    value.sequence(|reader| {
        Ok(Encrypted {
            algorithm: Algorithm::parse(reader.decode()?)?,
            ciphertext: octets(reader.decode()?)?,
        })
    })
}

fn kdf(
    hash: HashAlgorithm,
    diversifier: u8,
    password: &str,
    salt: &[u8],
    iterations: u32,
    size: usize,
) -> Result<Zeroizing<Vec<u8>>, A1Error> {
    pkcs12::derive(hash, diversifier, password, salt, iterations, size)
        .map(Zeroizing::new)
        .map_err(|_| A1Error::InvalidBundle)
}

fn decrypt(
    encrypted: Encrypted<'_>,
    password: &str,
    budget: &mut Budget,
) -> Result<Zeroizing<Vec<u8>>, A1Error> {
    let Encrypted {
        algorithm,
        ciphertext,
    } = encrypted;
    if algorithm.oid == PBES2 {
        return decrypt_pbes2(algorithm.parameters()?, ciphertext, password, budget);
    }
    let key_size: usize = match algorithm.oid {
        PBE_RC2_40 => 5,
        PBE_3DES => 24,
        _ => return Err(A1Error::UnsupportedBundleEncryption),
    };
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(8) {
        return Err(A1Error::InvalidBundle);
    }
    let (salt, iterations) = algorithm.parameters()?.sequence(|reader| {
        Ok::<_, A1Error>((octets(reader.decode()?)?, reader.decode::<u32>()?))
    })?;
    budget.derive(salt, iterations, if key_size == 5 { 2 } else { 3 })?;
    let key = kdf(
        HashAlgorithm::Sha1,
        ID_KEY,
        password,
        salt,
        iterations,
        key_size,
    )?;
    let iv = kdf(HashAlgorithm::Sha1, ID_IV, password, salt, iterations, 8)?;
    let iv: &[u8; 8] = iv
        .as_slice()
        .try_into()
        .map_err(|_| A1Error::InvalidBundle)?;
    if algorithm.oid == PBE_RC2_40 {
        let key = key
            .as_slice()
            .try_into()
            .map_err(|_| A1Error::InvalidBundle)?;
        sinete_rc2_ffi::decrypt_rc2_40_cbc(key, iv, ciphertext).map_err(|_| A1Error::InvalidBundle)
    } else {
        #[expect(
            deprecated,
            reason = "Decrypt existing authenticated PKCS#12 archives only"
        )]
        let algorithm = &cipher::DES_EDE3_FOR_LEGACY_USE_ONLY;
        decrypt_cbc(
            algorithm,
            &key,
            DecryptionContext::Iv64(FixedLength::from(iv)),
            ciphertext,
        )
    }
}

fn pbes2_parts(params: AnyRef<'_>) -> Result<(Algorithm<'_>, Algorithm<'_>), A1Error> {
    params.sequence(|reader| {
        Ok((
            Algorithm::parse(reader.decode()?)?,
            Algorithm::parse(reader.decode()?)?,
        ))
    })
}

fn decrypt_pbes2(
    params: AnyRef<'_>,
    ciphertext: &[u8],
    password: &str,
    budget: &mut Budget,
) -> Result<Zeroizing<Vec<u8>>, A1Error> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err(A1Error::InvalidBundle);
    }
    let (kdf, encryption) = pbes2_parts(params)?;
    if kdf.oid != PBKDF2 {
        return Err(A1Error::UnsupportedBundleEncryption);
    }
    let (algorithm, key_size) = match encryption.oid {
        AES_128_CBC => (&cipher::AES_128, 16),
        AES_192_CBC => (&cipher::AES_192, 24),
        AES_256_CBC => (&cipher::AES_256, 32),
        _ => return Err(A1Error::UnsupportedBundleEncryption),
    };
    let iv: &[u8; 16] = octets(encryption.parameters()?)?
        .try_into()
        .map_err(|_| A1Error::InvalidBundle)?;
    let (salt, iterations, prf, hash_size) = kdf.parameters()?.sequence(|reader| {
        let salt = octets(reader.decode()?)?;
        let iterations = reader.decode::<u32>()?;
        if reader
            .decode::<Option<u32>>()?
            .is_some_and(|length| length != key_size)
        {
            return Err(A1Error::InvalidBundle);
        }
        let hash = if let Some(prf) = reader.decode::<Option<AnyRef<'_>>>()? {
            let prf = Algorithm::parse(prf)?;
            prf.require_null_or_absent()?;
            prf.oid
        } else {
            HMAC_SHA1
        };
        match hash {
            HMAC_SHA1 => Ok((salt, iterations, pbkdf2::PBKDF2_HMAC_SHA1, 20_u64)),
            HMAC_SHA256 => Ok((salt, iterations, pbkdf2::PBKDF2_HMAC_SHA256, 32_u64)),
            _ => Err(A1Error::UnsupportedBundleEncryption),
        }
    })?;
    budget.derive(salt, iterations, u64::from(key_size).div_ceil(hash_size))?;
    let rounds = NonZeroU32::new(iterations).ok_or(A1Error::InvalidBundle)?;
    let mut key = Zeroizing::new(vec![0; key_size as usize]);
    pbkdf2::derive(prf, rounds, salt, password.as_bytes(), &mut key);
    decrypt_cbc(
        algorithm,
        &key,
        DecryptionContext::Iv128(FixedLength::from(iv)),
        ciphertext,
    )
}

fn decrypt_cbc(
    algorithm: &'static cipher::Algorithm,
    key: &[u8],
    context: DecryptionContext,
    ciphertext: &[u8],
) -> Result<Zeroizing<Vec<u8>>, A1Error> {
    let key = UnboundCipherKey::new(algorithm, key).map_err(|_| A1Error::InvalidBundle)?;
    let key = PaddedBlockDecryptingKey::cbc_pkcs7(key).map_err(|_| A1Error::InvalidBundle)?;
    let mut plain = Zeroizing::new(ciphertext.to_vec());
    let len = key
        .decrypt(&mut plain, context)
        .map_err(|_| A1Error::InvalidBundle)?
        .len();
    plain[len..].fill(0);
    plain.truncate(len);
    Ok(plain)
}
