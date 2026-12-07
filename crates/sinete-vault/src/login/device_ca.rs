//! The device CA: the only place the Vault signs a device certificate (plan
//! 0005, section 4.2).
//!
//! The Vault holds the device CA certificate and key as two files, read once
//! at start. It signs one thing with the key: the certificate an agent presents
//! to the Edge, built for the public key the agent sent when it started the
//! pairing. The certificate has one `urn:sinete:device:<id>` URI name, the
//! client authentication usage, no CA flag, and lives 24 hours. The Edge loads
//! the certificate of the same CA as its trust anchor and takes the device id
//! from that name.
//!
//! The key is a file, as every key in this deployment is today (decision G6).
//! The next step replaces certificate and CA by a key bound to the OS keystore.
//!
//! What this module checks at start, so that a mistake stops the Vault there and
//! not at the first agent:
//!
//! - the certificate is one PEM certificate that is valid now;
//! - the key parses and is the certificate's own key;
//! - a certificate signed with them names the CA's subject as its issuer, byte
//!   for byte, which is what the Edge's chain building compares.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use rcgen::string::{Ia5String, PrintableString};
use rcgen::{
    CertificateParams, DistinguishedName, DnType, DnValue, ExtendedKeyUsagePurpose, Issuer,
    KeyPair, KeyUsagePurpose, PKCS_ECDSA_P256_SHA256, PublicKeyData, SanType, SerialNumber,
    SignatureAlgorithm,
};
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use time::{Duration, OffsetDateTime};
use x509_cert::Certificate;
use x509_cert::der::{Decode, Encode};
use zeroize::Zeroizing;

use super::device_key::DeviceKey;

/// URI prefix of the device id in the certificate, the one the Edge reads.
const DEVICE_URI_PREFIX: &str = "urn:sinete:device:";
/// How long a device certificate lives.
const VALIDITY: Duration = Duration::hours(24);
/// How long before issue it is already valid, for clocks that differ a little.
const BACKDATE: Duration = Duration::seconds(60);
/// DER tags of the two string types of a name this module can reproduce.
const PRINTABLE_STRING: u8 = 0x13;
const UTF8_STRING: u8 = 0x0c;
/// Largest CA file read.
const MAX_FILE: u64 = 64 * 1024;
/// Random bytes of a serial number. The top bit is cleared, so the integer is
/// positive and fits the 20 bytes RFC 5280 allows.
const SERIAL_LEN: usize = 16;

/// Why the device CA could not be loaded or a certificate not issued. The
/// messages are fixed: none carries file contents or a key.
#[derive(Debug, thiserror::Error)]
pub(crate) enum DeviceCaError {
    /// A file could not be read.
    #[error("cannot read {}: {source}", .path.display())]
    Read {
        /// The file.
        path: PathBuf,
        /// Why.
        source: std::io::Error,
    },
    /// The key file can be read by others, or by its group when the operator
    /// did not allow that. Fix the file's mode (`0600`, or `0640` with
    /// `device_ca_key_group_readable`).
    #[error("{} is readable by more than its owner", .path.display())]
    KeyPermissions {
        /// The file.
        path: PathBuf,
    },
    /// A file is larger than a CA file can be.
    #[error("{} is too large for a CA file", .path.display())]
    TooLarge {
        /// The file.
        path: PathBuf,
    },
    /// The certificate file is not exactly one PEM certificate.
    #[error("the device CA certificate is not one PEM certificate")]
    Certificate,
    /// The certificate is not valid now.
    #[error("the device CA certificate is not valid now")]
    Validity,
    /// The subject of the CA is a name this module cannot reproduce exactly.
    #[error("the device CA subject uses a name type that is not supported")]
    Name,
    /// The key file is not a private key the crypto library accepts.
    #[error("the device CA key could not be parsed")]
    Key,
    /// The key is not the certificate's key.
    #[error("the device CA key is not the key of the device CA certificate")]
    KeyMismatch,
    /// A certificate could not be built or signed.
    #[error("could not issue a device certificate")]
    Issue,
    /// A certificate signed at start does not name the CA as its issuer.
    #[error("a device certificate would not name the device CA as its issuer")]
    Issuer,
}

/// A certificate the CA issued.
pub(crate) struct IssuedCertificate {
    /// The certificate in PEM.
    pub(crate) pem: String,
    /// Its serial number, in lower case hex.
    pub(crate) serial: String,
    /// Unix seconds at which it stops being valid.
    pub(crate) not_after: i64,
}

/// The device CA's certificate name and key, ready to sign.
pub(crate) struct DeviceCa {
    issuer: Issuer<'static, KeyPair>,
}

impl std::fmt::Debug for DeviceCa {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DeviceCa").finish_non_exhaustive()
    }
}

/// The agent's public key, as `rcgen` needs it to certify it.
struct Subject<'a>(&'a DeviceKey);

impl PublicKeyData for Subject<'_> {
    fn der_bytes(&self) -> &[u8] {
        self.0.point()
    }

    fn algorithm(&self) -> &'static SignatureAlgorithm {
        &PKCS_ECDSA_P256_SHA256
    }
}

impl DeviceCa {
    /// Reads the CA certificate and key from their files and checks them (see
    /// the module docs). On Unix the key file must not be readable by others,
    /// nor by its group unless `group_readable` (a Kubernetes Secret volume
    /// with `fsGroup` is).
    ///
    /// # Errors
    /// Any of [`DeviceCaError`]; the Vault must not start.
    pub(crate) fn load(
        certificate: &Path,
        key: &Path,
        group_readable: bool,
        now: OffsetDateTime,
    ) -> Result<Self, DeviceCaError> {
        let certificate = read_text(certificate)?;
        let key = read_key(key, group_readable)?;
        Self::from_key_bytes(&certificate, &key, now)
    }

    /// As [`load`](Self::load), from the PEM text.
    ///
    /// # Errors
    /// As [`load`](Self::load), without the file errors.
    #[cfg(test)]
    pub(crate) fn from_pem(
        certificate_pem: &str,
        key_pem: &str,
        now: OffsetDateTime,
    ) -> Result<Self, DeviceCaError> {
        Self::from_key_bytes(certificate_pem, key_pem.as_bytes(), now)
    }

    fn from_key_bytes(
        certificate_pem: &str,
        key_pem: &[u8],
        now: OffsetDateTime,
    ) -> Result<Self, DeviceCaError> {
        let certificates = CertificateDer::pem_slice_iter(certificate_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| DeviceCaError::Certificate)?;
        let [der] = certificates.as_slice() else {
            return Err(DeviceCaError::Certificate);
        };
        let certificate =
            Certificate::from_der(der.as_ref()).map_err(|_| DeviceCaError::Certificate)?;
        let tbs = certificate.tbs_certificate();
        let validity = tbs.validity();
        let seconds = now.unix_timestamp();
        let from = i64::try_from(validity.not_before.to_unix_duration().as_secs())
            .map_err(|_| DeviceCaError::Validity)?;
        let until = i64::try_from(validity.not_after.to_unix_duration().as_secs())
            .map_err(|_| DeviceCaError::Validity)?;
        if !(from..until).contains(&seconds) {
            return Err(DeviceCaError::Validity);
        }
        // The DER copy of the key lives in memory that is cleared when dropped.
        let der = key_der(key_pem)?;
        let key = KeyPair::try_from(&der[..]).map_err(|_| DeviceCaError::Key)?;
        drop(der);
        let public = tbs
            .subject_public_key_info()
            .to_der()
            .map_err(|_| DeviceCaError::Certificate)?;
        if key.subject_public_key_info() != public {
            return Err(DeviceCaError::KeyMismatch);
        }
        let mut params = CertificateParams::default();
        params.distinguished_name = distinguished_name(tbs.subject())?;
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign];
        let ca = Self {
            issuer: Issuer::new(params, key),
        };
        ca.check_issuer(tbs.subject(), now)?;
        Ok(ca)
    }

    /// Signs a throwaway certificate and checks that it names the CA's own
    /// subject as its issuer, byte for byte.
    fn check_issuer(
        &self,
        subject: &x509_cert::name::Name,
        now: OffsetDateTime,
    ) -> Result<(), DeviceCaError> {
        let probe = KeyPair::generate().map_err(|_| DeviceCaError::Issue)?;
        let der = self.sign(&probe, "probe", now)?.0;
        let issued = Certificate::from_der(&der).map_err(|_| DeviceCaError::Issue)?;
        let expected = subject.to_der().map_err(|_| DeviceCaError::Issuer)?;
        let actual = issued
            .tbs_certificate()
            .issuer()
            .to_der()
            .map_err(|_| DeviceCaError::Issuer)?;
        if expected == actual {
            Ok(())
        } else {
            Err(DeviceCaError::Issuer)
        }
    }

    /// Issues the certificate of `key`: one URI name `urn:sinete:device:<id>`,
    /// client authentication, valid from a minute before `now` to 24 hours
    /// after it, signed by the device CA.
    ///
    /// # Errors
    /// [`DeviceCaError::Issue`] when the certificate cannot be built or signed.
    pub(crate) fn issue(
        &self,
        key: &DeviceKey,
        now: OffsetDateTime,
    ) -> Result<IssuedCertificate, DeviceCaError> {
        let (der, serial, not_after) = self.sign(&Subject(key), key.id(), now)?;
        Ok(IssuedCertificate {
            pem: pem_certificate(&der),
            serial,
            not_after,
        })
    }

    /// The DER of the certificate, its serial in hex, and its end of validity.
    fn sign(
        &self,
        public: &impl PublicKeyData,
        device_id: &str,
        now: OffsetDateTime,
    ) -> Result<(Vec<u8>, String, i64), DeviceCaError> {
        let mut serial = [0_u8; SERIAL_LEN];
        aws_lc_rs::rand::fill(&mut serial).map_err(|_| DeviceCaError::Issue)?;
        serial[0] &= 0x7f;
        let uri = Ia5String::try_from(format!("{DEVICE_URI_PREFIX}{device_id}"))
            .map_err(|_| DeviceCaError::Issue)?;
        let not_before = now - BACKDATE;
        let not_after = now + VALIDITY;
        let mut params = CertificateParams::default();
        params.not_before = not_before;
        params.not_after = not_after;
        params.serial_number = Some(SerialNumber::from_slice(&serial));
        params.subject_alt_names = vec![SanType::URI(uri)];
        params.distinguished_name = DistinguishedName::new();
        params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
        let certificate = params
            .signed_by(public, &self.issuer)
            .map_err(|_| DeviceCaError::Issue)?;
        Ok((
            certificate.der().to_vec(),
            hex(&serial),
            not_after.unix_timestamp(),
        ))
    }
}

/// Reads a text file of at most [`MAX_FILE`] bytes into memory that is cleared
/// when dropped: the key file is one of them.
fn read_text(path: &Path) -> Result<Zeroizing<String>, DeviceCaError> {
    let read = |source| DeviceCaError::Read {
        path: path.to_owned(),
        source,
    };
    let mut text = Zeroizing::new(String::new());
    fs::File::open(path)
        .map_err(read)?
        .take(MAX_FILE + 1)
        .read_to_string(&mut text)
        .map_err(read)?;
    if !u64::try_from(text.len()).is_ok_and(|length| length <= MAX_FILE) {
        return Err(DeviceCaError::TooLarge {
            path: path.to_owned(),
        });
    }
    Ok(text)
}

/// Reads the key file into a buffer sized once, so that no growth leaves a copy
/// of the key behind, and cleared when dropped. On Unix the file's mode is read
/// from the open file: nothing of `others`, and nothing of the group unless
/// `group_readable` (then only its read bit).
fn read_key(path: &Path, group_readable: bool) -> Result<Zeroizing<Vec<u8>>, DeviceCaError> {
    let read = |source| DeviceCaError::Read {
        path: path.to_owned(),
        source,
    };
    let file = fs::File::open(path).map_err(read)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = file.metadata().map_err(read)?.permissions().mode();
        let allowed = if group_readable { 0o640 } else { 0o600 };
        if mode & 0o777 & !allowed != 0 {
            return Err(DeviceCaError::KeyPermissions {
                path: path.to_owned(),
            });
        }
    }
    #[cfg(not(unix))]
    let _ = group_readable;
    let capacity = usize::try_from(MAX_FILE + 1).map_err(|_| DeviceCaError::Key)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    file.take(MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(read)?;
    if !u64::try_from(bytes.len()).is_ok_and(|length| length <= MAX_FILE) {
        return Err(DeviceCaError::TooLarge {
            path: path.to_owned(),
        });
    }
    Ok(bytes)
}

/// The DER of the single PKCS#8 `PRIVATE KEY` PEM block in `pem`, in memory
/// that is cleared when dropped, with the intermediate base64 text too.
fn key_der(pem: &[u8]) -> Result<Zeroizing<Vec<u8>>, DeviceCaError> {
    const BEGIN: &str = "-----BEGIN PRIVATE KEY-----";
    const END: &str = "-----END PRIVATE KEY-----";
    let text = std::str::from_utf8(pem).map_err(|_| DeviceCaError::Key)?;
    let mut lines = text.lines().map(str::trim).filter(|line| !line.is_empty());
    if lines.next() != Some(BEGIN) {
        return Err(DeviceCaError::Key);
    }
    let mut body = Zeroizing::new(String::with_capacity(text.len()));
    let mut ended = false;
    for line in lines.by_ref() {
        if line == END {
            ended = true;
            break;
        }
        body.push_str(line);
    }
    if !ended || lines.next().is_some() {
        return Err(DeviceCaError::Key);
    }
    let mut der = Zeroizing::new(Vec::with_capacity(body.len()));
    STANDARD
        .decode_vec(body.as_bytes(), &mut der)
        .map_err(|_| DeviceCaError::Key)?;
    Ok(der)
}

/// The CA's subject as `rcgen` writes it. A name made of single-valued
/// relative names of the common types, in `PrintableString` or `UTF8String`,
/// reproduces byte for byte; anything else is refused here, and
/// [`DeviceCa::check_issuer`] catches what this misses.
fn distinguished_name(subject: &x509_cert::name::Name) -> Result<DistinguishedName, DeviceCaError> {
    let mut name = DistinguishedName::new();
    for relative in subject.iter_rdn() {
        let mut attributes = relative.iter();
        let (Some(attribute), None) = (attributes.next(), attributes.next()) else {
            return Err(DeviceCaError::Name);
        };
        let kind = match attribute.oid.to_string().as_str() {
            "2.5.4.3" => DnType::CommonName,
            "2.5.4.6" => DnType::CountryName,
            "2.5.4.7" => DnType::LocalityName,
            "2.5.4.8" => DnType::StateOrProvinceName,
            "2.5.4.10" => DnType::OrganizationName,
            "2.5.4.11" => DnType::OrganizationalUnitName,
            _ => return Err(DeviceCaError::Name),
        };
        if name.get(&kind).is_some() {
            return Err(DeviceCaError::Name);
        }
        let text = std::str::from_utf8(attribute.value.value()).map_err(|_| DeviceCaError::Name)?;
        // The first byte of the DER of a value is its tag.
        let tag = attribute
            .value
            .to_der()
            .ok()
            .and_then(|der| der.first().copied())
            .ok_or(DeviceCaError::Name)?;
        let value = if tag == PRINTABLE_STRING {
            DnValue::PrintableString(
                PrintableString::try_from(text).map_err(|_| DeviceCaError::Name)?,
            )
        } else if tag == UTF8_STRING {
            DnValue::Utf8String(text.to_owned())
        } else {
            return Err(DeviceCaError::Name);
        };
        name.push(kind, value);
    }
    Ok(name)
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// A certificate in PEM, with 64-character lines.
pub(crate) fn pem_certificate(der: &[u8]) -> String {
    use base64::Engine as _;
    let encoded = base64::engine::general_purpose::STANDARD.encode(der);
    let mut pem = String::with_capacity(encoded.len() + encoded.len() / 64 + 64);
    pem.push_str("-----BEGIN CERTIFICATE-----\n");
    for line in encoded.as_bytes().chunks(64) {
        pem.push_str(&String::from_utf8_lossy(line));
        pem.push('\n');
    }
    pem.push_str("-----END CERTIFICATE-----\n");
    pem
}

#[cfg(test)]
pub(crate) mod testing {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
    use time::OffsetDateTime;

    use super::DeviceCa;

    /// A device CA made for the run: the certificate and key PEM and the CA.
    pub(crate) fn fresh_ca() -> (String, String, DeviceCa) {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let certificate = params.self_signed(&key).unwrap();
        let (certificate, key) = (certificate.pem(), key.serialize_pem());
        let ca = DeviceCa::from_pem(&certificate, &key, OffsetDateTime::now_utc()).unwrap();
        (certificate, key, ca)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use rcgen::{BasicConstraints, IsCa};
    use rustls::RootCertStore;
    use x509_cert::ext::pkix::name::GeneralName;
    use x509_cert::ext::pkix::{ExtendedKeyUsage, SubjectAltName};

    use super::super::device_key::testing::fresh_key;
    use super::testing::fresh_ca;
    use super::*;

    #[test]
    fn issued_certificate_has_one_device_san_client_auth_and_24_hours() {
        let (_, _, ca) = fresh_ca();
        let (_, key) = fresh_key();
        let now = OffsetDateTime::now_utc();
        let issued = ca.issue(&key, now).unwrap();
        let der = CertificateDer::from_pem_slice(issued.pem.as_bytes()).unwrap();
        let certificate = Certificate::from_der(der.as_ref()).unwrap();
        let tbs = certificate.tbs_certificate();

        // One name, the device's, and nothing else.
        let (_, san) = tbs.get_extension::<SubjectAltName>().unwrap().unwrap();
        let names: Vec<_> = san
            .0
            .iter()
            .map(|name| match name {
                GeneralName::UniformResourceIdentifier(uri) => uri.as_str().to_owned(),
                _ => panic!("a name that is not a URI"),
            })
            .collect();
        assert_eq!(names, vec![format!("urn:sinete:device:{}", key.id())]);

        // Client authentication only, and not a CA.
        let (_, usage) = tbs.get_extension::<ExtendedKeyUsage>().unwrap().unwrap();
        assert_eq!(usage.0.len(), 1);
        assert_eq!(usage.0[0].to_string(), "1.3.6.1.5.5.7.3.2");
        let basic = tbs
            .get_extension::<x509_cert::ext::pkix::BasicConstraints>()
            .unwrap();
        assert!(basic.is_none_or(|(_, constraints)| !constraints.ca));

        // The key is the agent's.
        assert_eq!(tbs.subject_public_key_info().to_der().unwrap(), key.spki());

        // From a minute before issue to 24 hours after it.
        let validity = tbs.validity();
        let from = i64::try_from(validity.not_before.to_unix_duration().as_secs()).unwrap();
        let until = i64::try_from(validity.not_after.to_unix_duration().as_secs()).unwrap();
        assert_eq!(from, now.unix_timestamp() - 60);
        assert_eq!(until, now.unix_timestamp() + 24 * 60 * 60);
        assert_eq!(until, issued.not_after);

        // Serials differ between two certificates of the same key.
        let again = ca.issue(&key, now).unwrap();
        assert_ne!(issued.serial, again.serial);
        assert_eq!(issued.serial.len(), SERIAL_LEN * 2);
    }

    /// Writes the CA's files into a fresh directory, the key with `mode`.
    #[cfg(unix)]
    fn written(mode: u32) -> (std::path::PathBuf, std::path::PathBuf, std::path::PathBuf) {
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let (certificate, key, _) = fresh_ca();
        let dir = std::env::temp_dir().join(format!("sinete-device-ca-{}", uuid::Uuid::now_v7()));
        fs::create_dir(&dir).unwrap();
        let (cert_path, key_path) = (dir.join("ca.crt"), dir.join("ca.key"));
        fs::write(&cert_path, certificate).unwrap();
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&key_path)
            .unwrap()
            .write_all(key.as_bytes())
            .unwrap();
        fs::set_permissions(&key_path, fs::Permissions::from_mode(mode)).unwrap();
        (dir, cert_path, key_path)
    }

    #[cfg(unix)]
    #[test]
    fn a_key_file_others_or_the_group_can_read_is_refused() {
        let now = OffsetDateTime::now_utc();
        for (mode, group_readable, loads) in [
            (0o600, false, true),
            (0o400, false, true),
            (0o640, true, true),
            (0o640, false, false),
            (0o644, false, false),
            (0o644, true, false),
            (0o604, true, false),
            (0o660, true, false),
            (0o700, false, false),
        ] {
            let (dir, certificate, key) = written(mode);
            let result = DeviceCa::load(&certificate, &key, group_readable, now);
            assert_eq!(
                result.is_ok(),
                loads,
                "mode {mode:o}, group readable {group_readable}"
            );
            if !loads {
                assert!(
                    matches!(result, Err(DeviceCaError::KeyPermissions { .. })),
                    "mode {mode:o}"
                );
            }
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn the_key_is_decoded_from_one_pkcs8_block_only() {
        let (_, key, _) = fresh_ca();
        assert!(key_der(key.as_bytes()).is_ok());
        let padded = format!("\n{key}\n");
        assert!(key_der(padded.as_bytes()).is_ok());
        for bad in [
            String::new(),
            "not a key".to_owned(),
            format!("{key}{key}"),
            key.replace("BEGIN PRIVATE KEY", "BEGIN EC PRIVATE KEY"),
            key.replace("-----END PRIVATE KEY-----", ""),
            key.replace('\n', "\n!"),
        ] {
            assert!(key_der(bad.as_bytes()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn certificate_chain_verifies_with_the_device_ca_the_edge_loads() {
        let (ca_pem, _, ca) = fresh_ca();
        let (_, key) = fresh_key();
        let issued = ca.issue(&key, OffsetDateTime::now_utc()).unwrap();
        let leaf = CertificateDer::from_pem_slice(issued.pem.as_bytes()).unwrap();

        // What the Edge does with the CA file (`ClientAuth::mtls_from_files`):
        // the certificate is the only root of a client verifier.
        let mut roots = RootCertStore::empty();
        roots
            .add(CertificateDer::from_pem_slice(ca_pem.as_bytes()).unwrap())
            .unwrap();
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            std::sync::Arc::new(roots),
            provider,
        )
        .build()
        .unwrap();
        let now = rustls_pki_types::UnixTime::now();
        verifier.verify_client_cert(&leaf, &[], now).unwrap();

        // Another CA's certificate does not verify.
        let (_, _, other) = fresh_ca();
        let foreign = other.issue(&key, OffsetDateTime::now_utc()).unwrap();
        let foreign = CertificateDer::from_pem_slice(foreign.pem.as_bytes()).unwrap();
        assert!(verifier.verify_client_cert(&foreign, &[], now).is_err());

        // A certificate that is not valid yet or any more does not either.
        let late = ca
            .issue(&key, OffsetDateTime::now_utc() + Duration::hours(25))
            .unwrap();
        let late = CertificateDer::from_pem_slice(late.pem.as_bytes()).unwrap();
        assert!(verifier.verify_client_cert(&late, &[], now).is_err());
        let early = ca
            .issue(&key, OffsetDateTime::now_utc() - Duration::hours(25))
            .unwrap();
        let early = CertificateDer::from_pem_slice(early.pem.as_bytes()).unwrap();
        assert!(verifier.verify_client_cert(&early, &[], now).is_err());
    }

    #[test]
    fn the_key_must_be_the_certificates_and_the_certificate_must_be_valid_now() {
        let (certificate, key, _) = fresh_ca();
        let now = OffsetDateTime::now_utc();
        let (_, other_key, _) = fresh_ca();
        assert!(matches!(
            DeviceCa::from_pem(&certificate, &other_key, now),
            Err(DeviceCaError::KeyMismatch)
        ));
        assert!(matches!(
            DeviceCa::from_pem(&certificate, "not a key", now),
            Err(DeviceCaError::Key)
        ));
        assert!(matches!(
            DeviceCa::from_pem("not a certificate", &key, now),
            Err(DeviceCaError::Certificate)
        ));
        // Two certificates in the file are not one CA.
        let two = format!("{certificate}{certificate}");
        assert!(matches!(
            DeviceCa::from_pem(&two, &key, now),
            Err(DeviceCaError::Certificate)
        ));
        // A certificate that has ended or has not begun is refused at start.
        let far = now + Duration::days(366 * 5000);
        assert!(matches!(
            DeviceCa::from_pem(&certificate, &key, far),
            Err(DeviceCaError::Validity)
        ));
        // Neither error names the key.
        let message = DeviceCa::from_pem(&certificate, &other_key, now)
            .unwrap_err()
            .to_string();
        assert!(!message.contains("PRIVATE"));
    }

    #[test]
    fn a_ca_with_a_name_the_issuer_check_cannot_reproduce_is_refused() {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        // An attribute type this module does not reproduce.
        params
            .distinguished_name
            .push(DnType::CommonName, "Device CA");
        params
            .distinguished_name
            .push(DnType::CustomDnType(vec![1, 2, 3, 4]), "extra");
        let certificate = params.self_signed(&key).unwrap().pem();
        assert!(matches!(
            DeviceCa::from_pem(
                &certificate,
                &key.serialize_pem(),
                OffsetDateTime::now_utc()
            ),
            Err(DeviceCaError::Name)
        ));
    }

    #[test]
    fn a_subject_with_organization_and_common_name_keeps_its_bytes() {
        let key = KeyPair::generate().unwrap();
        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.distinguished_name = DistinguishedName::new();
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Example");
        params.distinguished_name.push(
            DnType::CommonName,
            DnValue::PrintableString("Device CA".try_into().unwrap()),
        );
        let certificate = params.self_signed(&key).unwrap().pem();
        // `from_pem` runs the issuer check: it fails if the bytes differ.
        DeviceCa::from_pem(
            &certificate,
            &key.serialize_pem(),
            OffsetDateTime::now_utc(),
        )
        .unwrap();
    }

    #[test]
    fn pem_lines_are_64_characters_and_round_trip() {
        let der: Vec<u8> = (0..=255).collect();
        let pem = pem_certificate(&der);
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----\n"));
        assert!(pem.ends_with("-----END CERTIFICATE-----\n"));
        assert!(
            pem.lines()
                .all(|line| line.len() <= 64 || line.starts_with("-----"))
        );
        let parsed = CertificateDer::from_pem_slice(pem.as_bytes()).unwrap();
        assert_eq!(parsed.as_ref(), der.as_slice());
    }
}
