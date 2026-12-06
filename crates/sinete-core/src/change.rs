//! Sensitive changes and their canonical encoding, shared by the console
//! (which builds them and collects the approvals) and the vault (which
//! verifies the approvals and applies them).
//!
//! The canonical bytes are what the quorum signs (the `WebAuthn` challenge
//! is their SHA-256, [`challenge_of`]) and what `ApplySignedChange.change`
//! carries, so the encoding is deterministic and unambiguous:
//!
//! ```text
//! "sinete.change.v1" || 0x00
//! put(kind)
//! u64be(field count)
//! (put(name) || put(value))*   sorted by name (bytewise), names unique
//! put(x) = u64be(len(x)) || x
//! ```
//!
//! [`decode`] accepts only this exact form (sorted, unique names, nothing
//! after the last field), so two different byte strings never mean the same
//! change and an approval cannot be moved to another change.
//!
//! Every change carries `proposal_id` and `proposed_by`, so two identical
//! edits proposed twice never share a signature. Kinds and their fields
//! ([`ApprovedChange::parse`] checks them strictly):
//!
//! | Kind | Fields | Applied by |
//! |---|---|---|
//! | `rule.set` | `rule_id`, `cedar`, `base_version` (decimal) | vault |
//! | `certificate.import` | `pfx`, `password`, `file_name` | vault |
//! | `content.access` | `grantee`, `target`, `valid_secs` (decimal) | console |
//! | `custody.a1_usage.set` | `organization_id`, `user_id`, `certificate_id`, `version_id`, `application_id`, `action`, `confirmation`, `active`, `base_revision` | vault |
//! | `custody.passkey.enrol` | `organization_id`, `user_id`, `credential_id` (lowercase hex), `public_key_sha256` (lowercase hex) | vault |
//! | `custody.passkey.remove` | the same four fields | vault |
//!
//! The two passkey kinds decide which registered passkeys count toward a
//! quorum. `public_key_sha256` is the SHA-256 of the credential's public key
//! as an uncompressed SEC1 P-256 point (65 bytes), so an approval covers one
//! key, not whatever is later stored under the same credential id.

use aws_lc_rs::digest;
use uuid::Uuid;
use zeroize::Zeroizing;

/// Domain separator at the start of every change.
pub const DOMAIN: &[u8] = b"sinete.change.v1\0";

/// `rule.set`: create or replace a Cedar rule.
pub const RULE_SET: &str = "rule.set";
/// `certificate.import`: import a PKCS#12 file into the vault.
pub const CERTIFICATE_IMPORT: &str = "certificate.import";
/// `content.access`: let a person open recorded content for a while.
pub const CONTENT_ACCESS: &str = "content.access";
/// Publish or withdraw an exact browser custody A1 usage grant.
pub const CUSTODY_A1_USAGE_SET: &str = "custody.a1_usage.set";

/// Let a registered passkey count toward the quorum.
pub const CUSTODY_PASSKEY_ENROL: &str = "custody.passkey.enrol";
/// Stop a registered passkey counting toward the quorum.
pub const CUSTODY_PASSKEY_REMOVE: &str = "custody.passkey.remove";

/// Largest change [`decode`] accepts (a `.pfx` fits comfortably).
pub const MAX_ENCODED_LEN: usize = 4 << 20;

/// A change being built.
pub struct Change {
    kind: &'static str,
    fields: Vec<(&'static str, Zeroizing<Vec<u8>>)>,
}

impl Change {
    /// A change of `kind` for proposal `proposal_id`, proposed by
    /// `proposed_by`.
    #[must_use]
    pub fn new(kind: &'static str, proposal_id: &str, proposed_by: &str) -> Self {
        Self {
            kind,
            fields: Vec::new(),
        }
        .with("proposal_id", proposal_id.as_bytes())
        .with("proposed_by", proposed_by.as_bytes())
    }

    /// Adds (or replaces) a field.
    #[must_use]
    pub fn with(mut self, name: &'static str, value: &[u8]) -> Self {
        let value = Zeroizing::new(value.to_vec());
        match self.fields.binary_search_by_key(&name, |(n, _)| n) {
            Ok(i) => self.fields[i].1 = value,
            Err(i) => self.fields.insert(i, (name, value)),
        }
        self
    }

    /// The canonical bytes. Zeroized on drop, since a change may carry a
    /// `.pfx` password.
    #[must_use]
    pub fn canonical_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut out = Zeroizing::new(Vec::with_capacity(256));
        out.extend_from_slice(DOMAIN);
        put(&mut out, self.kind.as_bytes());
        out.extend_from_slice(&(self.fields.len() as u64).to_be_bytes());
        for (name, value) in &self.fields {
            put(&mut out, name.as_bytes());
            put(&mut out, value);
        }
        out
    }
}

impl std::fmt::Debug for Change {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Change")
            .field("kind", &self.kind)
            .field(
                "fields",
                &self.fields.iter().map(|(n, _)| n).collect::<Vec<_>>(),
            )
            .finish()
    }
}

fn put(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    out.extend_from_slice(bytes);
}

/// A decoded change: kind and raw fields.
pub struct Decoded {
    /// Kind.
    pub kind: String,
    /// Fields, sorted by name.
    pub fields: Vec<(String, Zeroizing<Vec<u8>>)>,
}

impl Decoded {
    /// Field `name`, if present.
    #[must_use]
    pub fn get(&self, name: &str) -> Option<&[u8]> {
        self.fields
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_slice())
    }
}

impl std::fmt::Debug for Decoded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Decoded")
            .field("kind", &self.kind)
            .field(
                "fields",
                &self.fields.iter().map(|(n, _)| n).collect::<Vec<_>>(),
            )
            .finish()
    }
}

/// Decodes canonical bytes. `None` for anything that is not exactly the
/// encoding in the [module docs](self), or longer than [`MAX_ENCODED_LEN`].
#[must_use]
pub fn decode(bytes: &[u8]) -> Option<Decoded> {
    struct Reader<'a>(&'a [u8]);
    impl Reader<'_> {
        fn take(&mut self, n: usize) -> Option<Vec<u8>> {
            let (h, t) = self.0.split_at_checked(n)?;
            self.0 = t;
            Some(h.to_vec())
        }
        fn u64(&mut self) -> Option<u64> {
            Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
        }
        fn field(&mut self) -> Option<Vec<u8>> {
            let len = usize::try_from(self.u64()?).ok()?;
            self.take(len)
        }
    }
    if bytes.len() > MAX_ENCODED_LEN {
        return None;
    }
    let mut r = Reader(bytes.strip_prefix(DOMAIN)?);
    let kind = String::from_utf8(r.field()?).ok()?;
    let count = r.u64()?;
    let mut fields: Vec<(String, Zeroizing<Vec<u8>>)> = Vec::new();
    for _ in 0..count {
        let name = String::from_utf8(r.field()?).ok()?;
        let value = Zeroizing::new(r.field()?);
        if fields.last().is_some_and(|(prev, _)| *prev >= name) {
            return None;
        }
        fields.push((name, value));
    }
    r.0.is_empty().then_some(Decoded { kind, fields })
}

/// SHA-256 of canonical change bytes: the `WebAuthn` challenge approvals
/// sign, and the id under which the vault records that it applied the
/// change.
#[must_use]
pub fn challenge_of(encoded: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, encoded);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Why [`ApprovedChange::parse`] rejected a change.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ChangeError {
    /// Not a canonical encoding.
    #[error("malformed change")]
    Malformed,
    /// A kind this version does not know.
    #[error("unknown change kind")]
    UnknownKind,
    /// A field is missing, unexpected, empty or not in its format.
    #[error("invalid change field {0}")]
    Field(&'static str),
}

/// What a change does, with its fields checked.
pub enum ChangeKind {
    /// Create or replace the Cedar rule `rule_id`.
    RuleSet {
        /// Rule id: every policy in `cedar` is annotated with it.
        rule_id: String,
        /// Cedar text of the rule.
        cedar: String,
        /// Version of the rule the administrators reviewed (0 for a new
        /// rule); the vault refuses the change if the rule moved on.
        base_version: u64,
    },
    /// Import a PKCS#12 file.
    CertificateImport {
        /// The `.pfx` bytes.
        pfx: Zeroizing<Vec<u8>>,
        /// Its password.
        password: Zeroizing<String>,
        /// The uploaded file's name, for the record.
        file_name: String,
    },
    /// Let `grantee` open recorded content `target` for `valid_secs`.
    ContentAccess {
        /// Who gets access.
        grantee: String,
        /// What content.
        target: String,
        /// For how long, in seconds.
        valid_secs: u64,
    },
    /// Publish or withdraw a reviewed grant for TLS client authentication.
    CustodyA1Usage(A1UsageChange),
    /// Let one registered passkey count toward the quorum.
    PasskeyEnrol(PasskeyChange),
    /// Stop one registered passkey counting toward the quorum.
    PasskeyRemove(PasskeyChange),
}

/// The exact passkey a [`CUSTODY_PASSKEY_ENROL`] or [`CUSTODY_PASSKEY_REMOVE`]
/// change is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasskeyChange {
    /// Browser custody organization.
    pub organization_id: Uuid,
    /// Browser custody user who holds the passkey.
    pub user_id: Uuid,
    /// The credential id as registered (16 to 1023 bytes).
    pub credential_id: Vec<u8>,
    /// SHA-256 of the credential's public key (uncompressed SEC1 point).
    pub public_key_sha256: [u8; 32],
}

impl PasskeyChange {
    /// Builds the canonical change that lets the passkey count.
    #[must_use]
    pub fn enrol(&self, id: &str, proposed_by: &str) -> Change {
        self.change(CUSTODY_PASSKEY_ENROL, id, proposed_by)
    }

    /// Builds the canonical change that stops the passkey counting.
    #[must_use]
    pub fn remove(&self, id: &str, proposed_by: &str) -> Change {
        self.change(CUSTODY_PASSKEY_REMOVE, id, proposed_by)
    }

    fn change(&self, kind: &'static str, id: &str, proposed_by: &str) -> Change {
        Change::new(kind, id, proposed_by)
            .with(
                "organization_id",
                self.organization_id.to_string().as_bytes(),
            )
            .with("user_id", self.user_id.to_string().as_bytes())
            .with("credential_id", hex_lower(&self.credential_id).as_bytes())
            .with(
                "public_key_sha256",
                hex_lower(&self.public_key_sha256).as_bytes(),
            )
    }
}

fn hex_lower(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 15)]));
    }
    out
}

/// Lowercase hex only, an even number of digits.
fn unhex_lower(text: &str) -> Option<Vec<u8>> {
    let digit = |b: u8| match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    };
    let pairs = text.as_bytes().chunks_exact(2);
    if !pairs.remainder().is_empty() {
        return None;
    }
    pairs
        .map(|pair| match pair {
            [high, low] => Some((digit(*high)? << 4) | digit(*low)?),
            _ => None,
        })
        .collect()
}

/// The authentication evidence required when a person uses an A1.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum A1UsageConfirmation {
    /// An active, admitted SSO session is sufficient.
    ProviderSession,
    /// A fresh proof at the configured authentication level is required.
    VerifiedMfa,
}

impl A1UsageConfirmation {
    /// The canonical representation.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ProviderSession => "provider_session",
            Self::VerifiedMfa => "verified_mfa",
        }
    }

    /// Parses a value in the signed change or storage.
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "provider_session" => Some(Self::ProviderSession),
            "verified_mfa" => Some(Self::VerifiedMfa),
            _ => None,
        }
    }
}

/// The exact user, certificate version and application in an approved grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct A1UsageChange {
    /// Browser custody organization.
    pub organization_id: Uuid,
    /// Browser custody user.
    pub user_id: Uuid,
    /// Browser custody certificate.
    pub certificate_id: Uuid,
    /// Specific version of that certificate.
    pub version_id: Uuid,
    /// An application id in the portal pack.
    pub application_id: String,
    /// Authentication evidence to use this certificate.
    pub confirmation: A1UsageConfirmation,
    /// Published when true, withdrawn when false.
    pub active: bool,
    /// The grant revision under review. Zero denotes an unused scope.
    pub base_revision: u64,
}

impl A1UsageChange {
    /// Builds the canonical change for the existing quorum workflow.
    #[must_use]
    pub fn proposal(&self, id: &str, proposed_by: &str) -> Change {
        Change::new(CUSTODY_A1_USAGE_SET, id, proposed_by)
            .with(
                "organization_id",
                self.organization_id.to_string().as_bytes(),
            )
            .with("user_id", self.user_id.to_string().as_bytes())
            .with("certificate_id", self.certificate_id.to_string().as_bytes())
            .with("version_id", self.version_id.to_string().as_bytes())
            .with("application_id", self.application_id.as_bytes())
            .with("action", b"tls_client_auth")
            .with("confirmation", self.confirmation.name().as_bytes())
            .with("active", if self.active { b"true" } else { b"false" })
            .with("base_revision", self.base_revision.to_string().as_bytes())
    }
}

impl std::fmt::Debug for ChangeKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RuleSet {
                rule_id,
                base_version,
                ..
            } => f
                .debug_struct("RuleSet")
                .field("rule_id", rule_id)
                .field("base_version", base_version)
                .finish_non_exhaustive(),
            Self::CertificateImport { file_name, pfx, .. } => f
                .debug_struct("CertificateImport")
                .field("file_name", file_name)
                .field("pfx_len", &pfx.len())
                .finish_non_exhaustive(),
            Self::ContentAccess {
                grantee,
                target,
                valid_secs,
            } => f
                .debug_struct("ContentAccess")
                .field("grantee", grantee)
                .field("target", target)
                .field("valid_secs", valid_secs)
                .finish(),
            Self::CustodyA1Usage(change) => std::fmt::Debug::fmt(change, f),
            Self::PasskeyEnrol(change) => f.debug_tuple("PasskeyEnrol").field(change).finish(),
            Self::PasskeyRemove(change) => f.debug_tuple("PasskeyRemove").field(change).finish(),
        }
    }
}

impl ChangeKind {
    /// The kind's wire name ([`RULE_SET`], ...).
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::RuleSet { .. } => RULE_SET,
            Self::CertificateImport { .. } => CERTIFICATE_IMPORT,
            Self::ContentAccess { .. } => CONTENT_ACCESS,
            Self::CustodyA1Usage(_) => CUSTODY_A1_USAGE_SET,
            Self::PasskeyEnrol(_) => CUSTODY_PASSKEY_ENROL,
            Self::PasskeyRemove(_) => CUSTODY_PASSKEY_REMOVE,
        }
    }
}

/// A decoded change with its fields checked: what was approved.
#[derive(Debug)]
pub struct ApprovedChange {
    /// Proposal id (unique per proposal).
    pub proposal_id: String,
    /// Who proposed it (a console user id, `user:...`).
    pub proposed_by: String,
    /// What it does.
    pub kind: ChangeKind,
}

impl ApprovedChange {
    /// Decodes and checks canonical bytes: a known kind with exactly its
    /// fields (none missing, none extra), non-empty UTF-8 text fields and
    /// canonical decimal numbers.
    ///
    /// # Errors
    ///
    /// See [`ChangeError`].
    pub fn parse(bytes: &[u8]) -> Result<Self, ChangeError> {
        let decoded = decode(bytes).ok_or(ChangeError::Malformed)?;
        let expected: &[&str] = match decoded.kind.as_str() {
            RULE_SET => &["base_version", "cedar", "rule_id"],
            CERTIFICATE_IMPORT => &["file_name", "password", "pfx"],
            CONTENT_ACCESS => &["grantee", "target", "valid_secs"],
            CUSTODY_A1_USAGE_SET => &[
                "action",
                "active",
                "application_id",
                "base_revision",
                "certificate_id",
                "confirmation",
                "organization_id",
                "user_id",
                "version_id",
            ],
            CUSTODY_PASSKEY_ENROL | CUSTODY_PASSKEY_REMOVE => &[
                "credential_id",
                "organization_id",
                "public_key_sha256",
                "user_id",
            ],
            _ => return Err(ChangeError::UnknownKind),
        };
        let mut names: Vec<&str> = expected.to_vec();
        names.extend(["proposal_id", "proposed_by"]);
        names.sort_unstable();
        let got: Vec<&str> = decoded.fields.iter().map(|(n, _)| n.as_str()).collect();
        if got != names {
            let odd = decoded
                .fields
                .iter()
                .map(|(n, _)| n.as_str())
                .find(|n| !names.contains(n));
            return Err(ChangeError::Field(match odd {
                Some(_) => "unexpected field",
                None => "missing field",
            }));
        }
        let text = |name: &'static str| -> Result<String, ChangeError> {
            let v = decoded.get(name).ok_or(ChangeError::Field(name))?;
            let s = std::str::from_utf8(v).map_err(|_| ChangeError::Field(name))?;
            if s.is_empty() {
                return Err(ChangeError::Field(name));
            }
            Ok(s.to_owned())
        };
        let number = |name: &'static str| -> Result<u64, ChangeError> {
            let s = text(name)?;
            let n: u64 = s.parse().map_err(|_| ChangeError::Field(name))?;
            // Canonical: no sign, no leading zeros.
            if n.to_string() != s {
                return Err(ChangeError::Field(name));
            }
            Ok(n)
        };
        let kind = match decoded.kind.as_str() {
            RULE_SET => ChangeKind::RuleSet {
                rule_id: text("rule_id")?,
                cedar: text("cedar")?,
                base_version: number("base_version")?,
            },
            CERTIFICATE_IMPORT => {
                let pfx = decoded.get("pfx").ok_or(ChangeError::Field("pfx"))?;
                if pfx.is_empty() {
                    return Err(ChangeError::Field("pfx"));
                }
                let password = decoded
                    .get("password")
                    .ok_or(ChangeError::Field("password"))?;
                let password =
                    std::str::from_utf8(password).map_err(|_| ChangeError::Field("password"))?;
                ChangeKind::CertificateImport {
                    pfx: Zeroizing::new(pfx.to_vec()),
                    password: Zeroizing::new(password.to_owned()),
                    file_name: text("file_name")?,
                }
            }
            CONTENT_ACCESS => ChangeKind::ContentAccess {
                grantee: text("grantee")?,
                target: text("target")?,
                valid_secs: number("valid_secs")?,
            },
            CUSTODY_A1_USAGE_SET => ChangeKind::CustodyA1Usage(parse_a1_usage(&text, &number)?),
            CUSTODY_PASSKEY_ENROL => ChangeKind::PasskeyEnrol(parse_passkey(&text)?),
            CUSTODY_PASSKEY_REMOVE => ChangeKind::PasskeyRemove(parse_passkey(&text)?),
            _ => return Err(ChangeError::UnknownKind),
        };
        Ok(Self {
            proposal_id: text("proposal_id")?,
            proposed_by: text("proposed_by")?,
            kind,
        })
    }
}

fn parse_passkey(
    text: &impl Fn(&'static str) -> Result<String, ChangeError>,
) -> Result<PasskeyChange, ChangeError> {
    let uuid = |field| {
        let value = text(field)?;
        let id = Uuid::parse_str(&value).map_err(|_| ChangeError::Field(field))?;
        if id.is_nil() || id.to_string() != value {
            return Err(ChangeError::Field(field));
        }
        Ok(id)
    };
    let credential_id = unhex_lower(&text("credential_id")?)
        .filter(|id| (16..=1023).contains(&id.len()))
        .ok_or(ChangeError::Field("credential_id"))?;
    let public_key_sha256 = unhex_lower(&text("public_key_sha256")?)
        .and_then(|digest| <[u8; 32]>::try_from(digest).ok())
        .ok_or(ChangeError::Field("public_key_sha256"))?;
    Ok(PasskeyChange {
        organization_id: uuid("organization_id")?,
        user_id: uuid("user_id")?,
        credential_id,
        public_key_sha256,
    })
}

fn parse_a1_usage(
    text: &impl Fn(&'static str) -> Result<String, ChangeError>,
    number: &impl Fn(&'static str) -> Result<u64, ChangeError>,
) -> Result<A1UsageChange, ChangeError> {
    let uuid = |field| {
        let value = text(field)?;
        let id = Uuid::parse_str(&value).map_err(|_| ChangeError::Field(field))?;
        if id.is_nil() || id.to_string() != value {
            return Err(ChangeError::Field(field));
        }
        Ok(id)
    };
    let application_id = text("application_id")?;
    if application_id.len() > 96
        || !application_id.split('/').all(|segment| {
            !segment.is_empty()
                && segment
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b"-_".contains(&b))
        })
    {
        return Err(ChangeError::Field("application_id"));
    }
    if text("action")? != "tls_client_auth" {
        return Err(ChangeError::Field("action"));
    }
    let active = match text("active")?.as_str() {
        "true" => true,
        "false" => false,
        _ => return Err(ChangeError::Field("active")),
    };
    let confirmation = A1UsageConfirmation::from_name(&text("confirmation")?)
        .ok_or(ChangeError::Field("confirmation"))?;
    Ok(A1UsageChange {
        organization_id: uuid("organization_id")?,
        user_id: uuid("user_id")?,
        certificate_id: uuid("certificate_id")?,
        version_id: uuid("version_id")?,
        application_id,
        confirmation,
        active,
        base_revision: number("base_revision")?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custody_usage_changes_sign_the_complete_scope_and_revision() {
        let grant = A1UsageChange {
            organization_id: Uuid::now_v7(),
            user_id: Uuid::now_v7(),
            certificate_id: Uuid::now_v7(),
            version_id: Uuid::now_v7(),
            application_id: "br/ecac".into(),
            confirmation: A1UsageConfirmation::VerifiedMfa,
            active: true,
            base_revision: 4,
        };
        let bytes = grant.proposal("fixture", "user:author").canonical_bytes();
        let approved = ApprovedChange::parse(&bytes).unwrap();
        assert!(matches!(approved.kind, ChangeKind::CustodyA1Usage(value) if value == grant));
        let withdrawn = grant
            .proposal("fixture", "user:author")
            .with("active", b"false")
            .canonical_bytes();
        assert_ne!(challenge_of(&bytes), challenge_of(&withdrawn));

        for (field, value) in [
            ("action", b"document_sign".as_slice()),
            ("application_id", b"br/../ecac"),
            ("confirmation", b"unknown"),
            ("base_revision", b"04"),
            ("version_id", b""),
        ] {
            let invalid = grant
                .proposal("fixture", "user:author")
                .with(field, value)
                .canonical_bytes();
            assert!(
                matches!(ApprovedChange::parse(&invalid), Err(ChangeError::Field(name)) if name == field)
            );
        }
    }

    #[test]
    fn encoding_is_canonical_and_round_trips() {
        let a = Change::new(RULE_SET, "p1", "user:ana")
            .with("rule_id", b"r")
            .with("cedar", b"permit(principal, action, resource);");
        let b = Change::new(RULE_SET, "p1", "user:ana")
            .with("cedar", b"permit(principal, action, resource);")
            .with("rule_id", b"r");
        assert_eq!(*a.canonical_bytes(), *b.canonical_bytes());
        let other = Change::new(RULE_SET, "p2", "user:ana").with("rule_id", b"r");
        assert_ne!(*a.canonical_bytes(), *other.canonical_bytes());

        let d = decode(&a.canonical_bytes()).unwrap();
        assert_eq!(d.kind, RULE_SET);
        assert_eq!(d.get("rule_id"), Some(&b"r"[..]));
        assert_eq!(d.get("proposed_by"), Some(&b"user:ana"[..]));
        let mut bytes = a.canonical_bytes().to_vec();
        bytes.push(0);
        assert!(decode(&bytes).is_none());
        assert!(decode(b"nope").is_none());
    }

    /// The exact bytes, so both sides (and other implementations) can check
    /// against a fixed vector.
    #[test]
    fn known_vector() {
        let bytes = Change::new(CONTENT_ACCESS, "p", "u")
            .with("valid_secs", b"60")
            .canonical_bytes();
        let mut want = b"sinete.change.v1\0".to_vec();
        let put = |out: &mut Vec<u8>, b: &[u8]| {
            out.extend_from_slice(&(b.len() as u64).to_be_bytes());
            out.extend_from_slice(b);
        };
        put(&mut want, b"content.access");
        want.extend_from_slice(&3u64.to_be_bytes());
        for (n, v) in [
            (&b"proposal_id"[..], &b"p"[..]),
            (b"proposed_by", b"u"),
            (b"valid_secs", b"60"),
        ] {
            put(&mut want, n);
            put(&mut want, v);
        }
        assert_eq!(*bytes, want);
    }

    #[test]
    fn unsorted_duplicate_truncated_and_trailing_are_rejected() {
        let good = Change::new(RULE_SET, "p", "u").canonical_bytes();
        for n in 0..good.len() {
            assert!(decode(&good[..n]).is_none(), "{n}");
        }
        // Swap the two fields: proposed_by before proposal_id.
        let mut swapped = DOMAIN.to_vec();
        put(&mut swapped, b"rule.set");
        swapped.extend_from_slice(&2u64.to_be_bytes());
        for (n, v) in [(&b"proposed_by"[..], &b"u"[..]), (b"proposal_id", b"p")] {
            put(&mut swapped, n);
            put(&mut swapped, v);
        }
        assert!(decode(&swapped).is_none());
        let mut dup = DOMAIN.to_vec();
        put(&mut dup, b"rule.set");
        dup.extend_from_slice(&2u64.to_be_bytes());
        for _ in 0..2 {
            put(&mut dup, b"proposal_id");
            put(&mut dup, b"p");
        }
        assert!(decode(&dup).is_none());
        // Without the NUL of the domain.
        assert!(decode(&good[..DOMAIN.len() - 1]).is_none());
    }

    fn rule(base: &[u8]) -> Zeroizing<Vec<u8>> {
        Change::new(RULE_SET, "p1", "user:ana")
            .with("rule_id", b"fiscal")
            .with(
                "cedar",
                b"@id(\"fiscal\") permit(principal, action, resource);",
            )
            .with("base_version", base)
            .canonical_bytes()
    }

    #[test]
    fn parse_checks_fields_strictly() {
        let c = ApprovedChange::parse(&rule(b"6")).unwrap();
        assert_eq!(c.proposal_id, "p1");
        assert_eq!(c.proposed_by, "user:ana");
        assert!(matches!(
            c.kind,
            ChangeKind::RuleSet { base_version: 6, ref rule_id, .. } if rule_id == "fiscal"
        ));
        for bad in [&b"06"[..], b"+6", b"-1", b"", b"x"] {
            assert_eq!(
                ApprovedChange::parse(&rule(bad)).err(),
                Some(ChangeError::Field("base_version"))
            );
        }
        let missing = Change::new(RULE_SET, "p", "u")
            .with("rule_id", b"r")
            .canonical_bytes();
        assert!(matches!(
            ApprovedChange::parse(&missing),
            Err(ChangeError::Field(_))
        ));
        let extra = Change::new(CONTENT_ACCESS, "p", "u")
            .with("grantee", b"user:bia")
            .with("target", b"s1")
            .with("valid_secs", b"60")
            .with("admin", b"yes")
            .canonical_bytes();
        assert!(matches!(
            ApprovedChange::parse(&extra),
            Err(ChangeError::Field(_))
        ));
        let unknown = Change::new("admin.add", "p", "u").canonical_bytes();
        assert_eq!(
            ApprovedChange::parse(&unknown).err(),
            Some(ChangeError::UnknownKind)
        );
        let import = Change::new(CERTIFICATE_IMPORT, "p", "u")
            .with("pfx", &[0x30, 0x82])
            .with("password", b"")
            .with("file_name", b"a.pfx")
            .canonical_bytes();
        let c = ApprovedChange::parse(&import).unwrap();
        assert_eq!(c.kind.name(), CERTIFICATE_IMPORT);
        assert!(!format!("{c:?}").contains("password: "));
    }

    #[test]
    fn challenge_is_sha256_of_the_bytes() {
        let bytes = rule(b"1");
        let d = digest::digest(&digest::SHA256, &bytes);
        assert_eq!(&challenge_of(&bytes)[..], d.as_ref());
        assert_ne!(challenge_of(&bytes), challenge_of(&rule(b"2")));
    }

    /// Fixed inputs for the passkey kinds' golden vectors.
    fn passkey_fixture() -> PasskeyChange {
        PasskeyChange {
            organization_id: Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0001),
            user_id: Uuid::from_u128(0x0000_0000_0000_7000_8000_0000_0000_0002),
            credential_id: vec![0x11; 16],
            public_key_sha256: [0x22; 32],
        }
    }

    fn hex_of(bytes: &[u8]) -> String {
        hex_lower(bytes)
    }

    /// The exact bytes of both passkey kinds, written out so other
    /// implementations and later refactors are held to them. The golden
    /// vector of every older kind is `known_vector` and must not change.
    #[test]
    fn passkey_kinds_have_golden_vectors() {
        let want_enrol = "73696e6574652e6368616e67652e7631000000000000000015637573746f64792e706173736b65792e656e726f6c0000000000000006000000000000000d63726564656e7469616c5f696400000000000000203131313131313131313131313131313131313131313131313131313131313131000000000000000f6f7267616e697a6174696f6e5f6964000000000000002430303030303030302d303030302d373030302d383030302d303030303030303030303031000000000000000b70726f706f73616c5f696400000000000000027031000000000000000b70726f706f7365645f6279000000000000000b757365723a617574686f7200000000000000117075626c69635f6b65795f7368613235360000000000000040323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232320000000000000007757365725f6964000000000000002430303030303030302d303030302d373030302d383030302d303030303030303030303032";
        let want_remove = "73696e6574652e6368616e67652e7631000000000000000016637573746f64792e706173736b65792e72656d6f76650000000000000006000000000000000d63726564656e7469616c5f696400000000000000203131313131313131313131313131313131313131313131313131313131313131000000000000000f6f7267616e697a6174696f6e5f6964000000000000002430303030303030302d303030302d373030302d383030302d303030303030303030303031000000000000000b70726f706f73616c5f696400000000000000027031000000000000000b70726f706f7365645f6279000000000000000b757365723a617574686f7200000000000000117075626c69635f6b65795f7368613235360000000000000040323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232320000000000000007757365725f6964000000000000002430303030303030302d303030302d373030302d383030302d303030303030303030303032";
        let fixture = passkey_fixture();
        let enrol = fixture.enrol("p1", "user:author").canonical_bytes();
        let remove = fixture.remove("p1", "user:author").canonical_bytes();
        assert_eq!(hex_of(&enrol), want_enrol);
        assert_eq!(hex_of(&remove), want_remove);
        assert_eq!(
            hex_of(&challenge_of(&enrol)),
            "f8ee642f95ecc077375a44c8b2d398a758df5932a9da6ccc582a70d3cad8f0ce"
        );
        assert_eq!(
            hex_of(&challenge_of(&remove)),
            "c1a9cbf465615805dfabdbc696ac8c13f23f94d20d6df9b3b17b804327253506"
        );
        // An approval of one kind is not an approval of the other.
        assert_ne!(challenge_of(&enrol), challenge_of(&remove));
    }

    #[test]
    fn passkey_changes_parse_back_to_exactly_what_was_signed() {
        let fixture = passkey_fixture();
        let enrol = fixture.enrol("p1", "user:author").canonical_bytes();
        let approved = ApprovedChange::parse(&enrol).unwrap();
        assert_eq!(approved.kind.name(), CUSTODY_PASSKEY_73696e6574652e6368616e67652e7631000000000000000015637573746f64792e706173736b65792e656e726f6c0000000000000006000000000000000d63726564656e7469616c5f696400000000000000203131313131313131313131313131313131313131313131313131313131313131000000000000000f6f7267616e697a6174696f6e5f6964000000000000002430303030303030302d303030302d373030302d383030302d303030303030303030303031000000000000000b70726f706f73616c5f696400000000000000027031000000000000000b70726f706f7365645f6279000000000000000b757365723a617574686f7200000000000000117075626c69635f6b65795f7368613235360000000000000040323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232320000000000000007757365725f6964000000000000002430303030303030302d303030302d373030302d383030302d303030303030303030303032);
        assert!(matches!(approved.kind, ChangeKind::PasskeyEnrol(ref c) if *c == fixture));
        let remove = fixture.remove("p1", "user:author").canonical_bytes();
        let approved = ApprovedChange::parse(&remove).unwrap();
        assert_eq!(approved.kind.name(), CUSTODY_PASSKEY_73696e6574652e6368616e67652e7631000000000000000016637573746f64792e706173736b65792e72656d6f76650000000000000006000000000000000d63726564656e7469616c5f696400000000000000203131313131313131313131313131313131313131313131313131313131313131000000000000000f6f7267616e697a6174696f6e5f6964000000000000002430303030303030302d303030302d373030302d383030302d303030303030303030303031000000000000000b70726f706f73616c5f696400000000000000027031000000000000000b70726f706f7365645f6279000000000000000b757365723a617574686f7200000000000000117075626c69635f6b65795f7368613235360000000000000040323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232320000000000000007757365725f6964000000000000002430303030303030302d303030302d373030302d383030302d303030303030303030303032);
        assert!(matches!(approved.kind, ChangeKind::PasskeyRemove(ref c) if *c == fixture));
    }

    #[test]
    fn passkey_fields_are_checked_strictly() {
        let fixture = passkey_fixture();
        let good_id = hex_of(&fixture.credential_id);
        let good_hash = hex_of(&fixture.public_key_sha256);
        let other = Uuid::from_u128(0xab).to_string();
        let cases: [(&str, String); 11] = [
            ("credential_id", good_id.to_uppercase()),
            ("credential_id", good_id[..good_id.len() - 1].to_owned()),
            ("credential_id", hex_of(&[1; 15])),
            ("credential_id", hex_of(&[1u8; 1024])),
            ("credential_id", "zz".repeat(16)),
            ("public_key_sha256", good_hash.to_uppercase()),
            ("public_key_sha256", hex_of(&[2; 31])),
            ("public_key_sha256", hex_of(&[2; 33])),
            ("organization_id", other.to_uppercase()),
            ("user_id", Uuid::nil().to_string()),
            ("user_id", format!("{{{other}}}")),
        ];
        for (field, value) in cases {
            let invalid = fixture
                .enrol("p1", "user:author")
                .with(field, value.as_bytes())
                .canonical_bytes();
            assert_eq!(
                ApprovedChange::parse(&invalid).err(),
                Some(ChangeError::Field(field)),
                "{field} = {value}"
            );
        }
        // Exactly the four fields: one more or one fewer is refused.
        let extra = fixture
            .enrol("p1", "user:author")
            .with("admin", b"yes")
            .canonical_bytes();
        assert!(matches!(
            ApprovedChange::parse(&extra),
            Err(ChangeError::Field(_))
        ));
        let missing = Change::new(CUSTODY_PASSKEY_73696e6574652e6368616e67652e7631000000000000000015637573746f64792e706173736b65792e656e726f6c0000000000000006000000000000000d63726564656e7469616c5f696400000000000000203131313131313131313131313131313131313131313131313131313131313131000000000000000f6f7267616e697a6174696f6e5f6964000000000000002430303030303030302d303030302d373030302d383030302d303030303030303030303031000000000000000b70726f706f73616c5f696400000000000000027031000000000000000b70726f706f7365645f6279000000000000000b757365723a617574686f7200000000000000117075626c69635f6b65795f7368613235360000000000000040323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232323232320000000000000007757365725f6964000000000000002430303030303030302d303030302d373030302d383030302d303030303030303030303032, "p1", "user:author")
            .with("user_id", fixture.user_id.to_string().as_bytes())
            .canonical_bytes();
        assert!(matches!(
            ApprovedChange::parse(&missing),
            Err(ChangeError::Field(_))
        ));
    }

    /// The field set of the A1 usage kind, which existed before the passkey
    /// kinds, is unchanged (`known_vector` pins the bytes of the encoding).
    #[test]
    fn existing_kinds_keep_their_bytes() {
        let grant = A1UsageChange {
            organization_id: Uuid::from_u128(1),
            user_id: Uuid::from_u128(2),
            certificate_id: Uuid::from_u128(3),
            version_id: Uuid::from_u128(4),
            application_id: "br/ecac".into(),
            confirmation: A1UsageConfirmation::VerifiedMfa,
            active: true,
            base_revision: 4,
        };
        let bytes = grant.proposal("p1", "user:author").canonical_bytes();
        let decoded = decode(&bytes).unwrap();
        assert_eq!(decoded.kind, CUSTODY_A1_USAGE_SET);
        let names: Vec<&str> = decoded.fields.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            [
                "action",
                "active",
                "application_id",
                "base_revision",
                "certificate_id",
                "confirmation",
                "organization_id",
                "proposal_id",
                "proposed_by",
                "user_id",
                "version_id"
            ]
        );
    }
}
