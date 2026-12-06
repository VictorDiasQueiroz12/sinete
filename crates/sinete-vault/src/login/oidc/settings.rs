//! The OIDC policy file: one format, no version key.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::{Path, PathBuf},
};

use reqwest::Url;
use secrecy::SecretString;
use serde::{Deserialize, de::IgnoredAny};
use serde_json::Value;
use sinete_keys::a1::LoginPendingKey;
use zeroize::Zeroizing;

use super::{
    AdminPolicy, CALLBACK_PATH, ClientAuthentication, FetchGuard, GuardedClient, MAX_CONFIG_BYTES,
    MAX_ISSUER_BYTES, MAX_JWKS_BYTES, OidcClient, OidcError, OidcFiles, Origin, PRIVILEGED_TTL,
    ProviderConfig, fetch_json, fetch_url, guarded_client, valid_code,
};

const MAX_CONFIG_FILE_BYTES: usize = 32 * 1024;
const MAX_POLICY_VALUES: usize = 64;

/// The keys of formats this file no longer has. They are probed without being
/// stored, so an inline secret of the removed format is never held.
#[derive(Deserialize)]
struct RemovedKeys {
    version: Option<IgnoredAny>,
    enabled: Option<IgnoredAny>,
    provider: Option<IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    oidc: DiscoveryProvider,
    admission: AdmissionPolicy,
    roles: RoleSettings,
    assurance: AssuranceSettings,
}

impl Settings {
    fn parse(input: &str) -> Result<Self, OidcError> {
        let removed: RemovedKeys = toml::from_str(input).map_err(|_| OidcError::InvalidConfig)?;
        if removed.version.is_some() {
            return Err(OidcError::PolicyVersionKey);
        }
        if removed.enabled.is_some() || removed.provider.is_some() {
            return Err(OidcError::PolicyLegacyFormat);
        }
        toml::from_str(input).map_err(|_| OidcError::InvalidConfig)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DiscoveryProvider {
    issuer: String,
    client_id: String,
    organization: Option<String>,
    #[serde(default)]
    authentication: DiscoveryAuthentication,
}

#[derive(Default, Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
enum DiscoveryAuthentication {
    #[default]
    Public,
    ClientSecretBasic {
        client_secret_file: PathBuf,
    },
}

impl DiscoveryAuthentication {
    fn load(self) -> Result<ClientAuthentication, OidcError> {
        match self {
            Self::Public => Ok(ClientAuthentication::Public),
            Self::ClientSecretBasic { client_secret_file } => {
                let bytes = Zeroizing::new(
                    read_file(client_secret_file, MAX_CONFIG_BYTES + 2)
                        .map_err(|_| OidcError::ClientSecretFile)?,
                );
                let contents = std::str::from_utf8(&bytes).map_err(|_| OidcError::InvalidConfig)?;
                let secret = contents
                    .strip_suffix("\r\n")
                    .or_else(|| contents.strip_suffix('\n'))
                    .unwrap_or(contents);
                if !valid_code(secret) {
                    return Err(OidcError::InvalidConfig);
                }
                Ok(ClientAuthentication::ClientSecretBasic {
                    client_secret: SecretString::from(secret),
                })
            }
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleSettings {
    claim: String,
    admin: Vec<String>,
    #[serde(default)]
    auditor: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AdmissionPolicy {
    pub(super) claim: String,
    pub(super) any_of: Vec<String>,
}

impl AdmissionPolicy {
    pub(super) fn admits(&self, claims: &BTreeMap<String, Value>) -> bool {
        let Some(values) = claims.get(&self.claim).and_then(Value::as_array) else {
            return false;
        };
        let mut admitted = false;
        for value in values {
            let Some(value) = value.as_str() else {
                return false;
            };
            admitted |= self.any_of.iter().any(|expected| expected == value);
        }
        admitted
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AssuranceSettings {
    login: LoginAssurance,
    privileged: PrivilegedAssurance,
    accepted_acr: Vec<String>,
    max_age_seconds: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum LoginAssurance {
    ProviderSession,
    VerifiedMfa,
}

#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum PrivilegedAssurance {
    ProviderSession,
    VerifiedMfa,
}

pub(super) struct AssurancePolicy {
    pub(super) admission: AdmissionPolicy,
    pub(super) login: LoginAssurance,
    pub(super) privileged: PrivilegedAssurance,
    pub(super) accepted_acr: Vec<String>,
    pub(super) max_age_seconds: u64,
}

impl AssurancePolicy {
    pub(super) fn accepted_acr(&self) -> &[String] {
        &self.accepted_acr
    }

    pub(super) fn login_requires_mfa(&self) -> bool {
        self.login == LoginAssurance::VerifiedMfa
    }

    pub(super) fn privileged_requires_mfa(&self) -> bool {
        self.privileged == PrivilegedAssurance::VerifiedMfa
    }

    pub(super) fn max_age(&self) -> u64 {
        self.max_age_seconds
    }

    pub(super) fn admission(&self) -> &AdmissionPolicy {
        &self.admission
    }

    pub(super) fn validate(&self, admin: &AdminPolicy) -> Result<(), OidcError> {
        let Self {
            admission,
            accepted_acr,
            max_age_seconds,
            ..
        } = self;
        if !valid_claim_name(&admission.claim)
            || !valid_claim_values(&admission.any_of)
            || !(1..=PRIVILEGED_TTL).contains(max_age_seconds)
            || (accepted_acr.is_empty()
                && (self.login_requires_mfa() || self.privileged_requires_mfa()))
            || !distinct_values(accepted_acr)
            || !accepted_acr.iter().all(|acr| valid_acr(acr))
            || (admin.role_claim == admission.claim
                && admission.any_of.iter().any(|value| {
                    admin.admin_roles.contains(value) || admin.auditor_roles.contains(value)
                }))
        {
            return Err(OidcError::InvalidConfig);
        }
        Ok(())
    }
}

fn distinct_values(values: &[String]) -> bool {
    values.len() <= MAX_POLICY_VALUES
        && values.iter().collect::<BTreeSet<_>>().len() == values.len()
}

pub(super) fn valid_claim_values(values: &[String]) -> bool {
    !values.is_empty() && distinct_values(values) && values.iter().all(|value| valid_code(value))
}

pub(super) fn valid_claim_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && ![
            "iss",
            "sub",
            "aud",
            "azp",
            "exp",
            "iat",
            "nonce",
            "acr",
            "auth_time",
        ]
        .contains(&name)
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte))
}

fn valid_acr(acr: &str) -> bool {
    !acr.is_empty()
        && acr.len() <= MAX_CONFIG_BYTES
        && acr.bytes().all(|byte| byte.is_ascii_graphic())
}

#[derive(Deserialize)]
struct DiscoveryDocument {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    #[serde(default)]
    authorization_response_iss_parameter_supported: bool,
    id_token_signing_alg_values_supported: Option<Vec<String>>,
    code_challenge_methods_supported: Option<Vec<String>>,
}

impl DiscoveryDocument {
    fn validate(&self, issuer: &str, url: &Url) -> Result<(), OidcError> {
        if self.issuer != issuer
            || self
                .id_token_signing_alg_values_supported
                .as_ref()
                .is_some_and(|algorithms| !algorithms.iter().any(|algorithm| algorithm == "RS256"))
            || self
                .code_challenge_methods_supported
                .as_ref()
                .is_some_and(|methods| !methods.iter().any(|method| method == "S256"))
        {
            return Err(OidcError::InvalidDiscovery);
        }
        for endpoint in [
            &self.authorization_endpoint,
            &self.token_endpoint,
            &self.jwks_uri,
        ] {
            let endpoint = fetch_url(endpoint).map_err(|_| OidcError::InvalidDiscovery)?;
            if endpoint.origin() != url.origin() {
                return Err(OidcError::InvalidDiscovery);
            }
        }
        Ok(())
    }
}

fn read_file(path: impl AsRef<Path>, limit: usize) -> Result<Vec<u8>, OidcError> {
    let mut bytes = Zeroizing::new(Vec::new());
    fs::File::open(path)
        .map_err(|_| OidcError::InvalidConfig)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| OidcError::InvalidConfig)?;
    if bytes.len() > limit {
        return Err(OidcError::InvalidConfig);
    }
    Ok(std::mem::take(&mut *bytes))
}

async fn discover(http: &GuardedClient, issuer: &str) -> Result<DiscoveryDocument, OidcError> {
    if issuer.len() > MAX_ISSUER_BYTES {
        return Err(OidcError::InvalidConfig);
    }
    let issuer_url = fetch_url(issuer)?;
    let discovery_url = format!(
        "{}/.well-known/openid-configuration",
        issuer.trim_end_matches('/')
    );
    let discovery: DiscoveryDocument =
        fetch_json(http, http.get(discovery_url), MAX_JWKS_BYTES).await?;
    discovery.validate(issuer, &issuer_url)?;
    Ok(discovery)
}

/// The part of the policy that needs no network and no other file.
struct Local {
    issuer: String,
    client_id: String,
    admin: AdminPolicy,
    policy: AssurancePolicy,
}

impl Local {
    /// The registration the provider's discovery completes.
    fn into_config(
        self,
        authentication: ClientAuthentication,
        discovery: DiscoveryDocument,
        redirect_uri: String,
        ca_pem: Option<Vec<u8>>,
    ) -> ProviderConfig {
        ProviderConfig {
            issuer: self.issuer,
            authorization_endpoint: discovery.authorization_endpoint,
            token_endpoint: discovery.token_endpoint,
            jwks_uri: discovery.jwks_uri,
            client_id: self.client_id,
            policy: self.policy,
            redirect_uri,
            authentication,
            require_response_issuer: discovery.authorization_response_iss_parameter_supported,
            admin: self.admin,
            ca_pem,
        }
    }
}

/// Validates what the policy says about itself, before any file or network.
fn local(settings: Settings) -> Result<(Local, DiscoveryAuthentication), OidcError> {
    let Settings {
        oidc,
        admission,
        roles,
        assurance,
    } = settings;
    if !valid_code(&oidc.client_id) {
        return Err(OidcError::InvalidConfig);
    }
    let admin = AdminPolicy {
        role_claim: roles.claim,
        admin_roles: roles.admin,
        auditor_roles: roles.auditor,
        organization: oidc.organization.unwrap_or_else(|| "Sinete".into()),
    };
    let policy = AssurancePolicy {
        admission,
        login: assurance.login,
        privileged: assurance.privileged,
        accepted_acr: assurance.accepted_acr,
        max_age_seconds: assurance.max_age_seconds,
    };
    admin.validate()?;
    policy.validate(&admin)?;
    Ok((
        Local {
            issuer: oidc.issuer,
            client_id: oidc.client_id,
            admin,
            policy,
        },
        oidc.authentication,
    ))
}

async fn client(
    settings: Settings,
    redirect_uri: String,
    ca_pem: Option<Vec<u8>>,
    pending_key: LoginPendingKey,
    fetch: &FetchGuard,
) -> Result<OidcClient, OidcError> {
    let (local, authentication) = local(settings)?;
    let authentication = authentication.load()?;
    let discovery = discover(&guarded_client(fetch, ca_pem.as_deref())?, &local.issuer).await?;
    OidcClient::new(
        local.into_config(authentication, discovery, redirect_uri, ca_pem),
        pending_key,
        fetch,
    )
}

fn read_policy(files: &OidcFiles) -> Result<Settings, OidcError> {
    let bytes = Zeroizing::new(
        read_file(&files.policy, MAX_CONFIG_FILE_BYTES).map_err(|_| OidcError::PolicyFile)?,
    );
    let input = std::str::from_utf8(&bytes).map_err(|_| OidcError::InvalidConfig)?;
    Settings::parse(input)
}

fn read_ca(files: &OidcFiles) -> Result<Option<Vec<u8>>, OidcError> {
    files
        .ca
        .as_ref()
        .map(|path| read_file(path, MAX_JWKS_BYTES).map_err(|_| OidcError::CaFile))
        .transpose()
}

/// Checks everything about the inputs that needs no network: the policy file
/// parses and is valid, the client-secret file it names (if any) and the CA
/// bundle can be read. The Vault runs this at start so a permanent mistake
/// stops it instead of being retried.
pub(super) fn preflight(files: &OidcFiles) -> Result<(), OidcError> {
    let (_, authentication) = local(read_policy(files)?)?;
    authentication.load()?;
    read_ca(files)?;
    Ok(())
}

pub(super) async fn configured(
    files: &OidcFiles,
    origin: &Origin,
    pending_key: LoginPendingKey,
    fetch: &FetchGuard,
) -> Result<OidcClient, OidcError> {
    let settings = read_policy(files)?;
    let ca_pem = read_ca(files)?;
    let redirect_uri = format!("{}{CALLBACK_PATH}", origin.as_str());
    client(settings, redirect_uri, ca_pem, pending_key, fetch).await
}

#[cfg(test)]
mod tests {
    use super::{
        super::{
            https_url,
            tests::{TestKek, pending_key},
        },
        *,
    };

    const POLICY: &str = r#"
        [oidc]
        issuer = "https://login.example.test/realms/work"
        client_id = "sinete"
        organization = "Test Office"
        [admission]
        claim = "roles"
        any_of = ["sinete-access", "other-explicit-access"]
        [roles]
        claim = "roles"
        admin = ["sinete-admin"]
        auditor = ["sinete-auditor"]
        [assurance]
        login = "provider_session"
        privileged = "verified_mfa"
        accepted_acr = ["2", "urn:example:mfa"]
        max_age_seconds = 300
    "#;

    #[test]
    fn parses_the_policy_and_rejects_unknown_fields() {
        let settings = Settings::parse(POLICY).unwrap();
        assert_eq!(settings.oidc.organization.as_deref(), Some("Test Office"));
        assert_eq!(settings.admission.any_of.len(), 2);
        assert!(matches!(
            settings.oidc.authentication,
            DiscoveryAuthentication::Public
        ));
        assert_eq!(settings.assurance.max_age_seconds, PRIVILEGED_TTL);
        for invalid in [
            POLICY.replace("[oidc]", "extra = true\n[oidc]"),
            POLICY.replace("privileged = \"verified_mfa\"", "privileged = \"unknown\""),
            POLICY.replace(
                "max_age_seconds = 300",
                "max_age_seconds = 300\nmax_age = 60",
            ),
            POLICY.replace("privileged = \"verified_mfa\"", ""),
            POLICY.replace("any_of =", "values ="),
            POLICY.replace("client_id = \"sinete\"", "client_secret = \"fixture\""),
        ] {
            assert!(Settings::parse(&invalid).is_err());
        }
    }

    #[test]
    fn the_version_key_and_the_removed_provider_format_fail_with_a_clear_error() {
        // The key of the format this file had until now.
        let error = Settings::parse(&format!("version = 1\n{POLICY}")).err();
        assert!(matches!(error, Some(OidcError::PolicyVersionKey)));
        let message = OidcError::PolicyVersionKey.to_string();
        assert!(message.contains("`version`"), "{message}");
        // Any version value is refused the same way, not only `1`.
        for version in ["version = 2", "version = \"1\""] {
            assert!(matches!(
                Settings::parse(&format!("{version}\n{POLICY}")).err(),
                Some(OidcError::PolicyVersionKey)
            ));
        }
        // The removed format: a `[provider]` table, with or without `enabled`.
        for legacy in [
            "enabled = false",
            "enabled = true\n[provider]\nissuer = \"https://login.example.test\"",
            "[provider]\nissuer = \"https://login.example.test\"",
        ] {
            assert!(
                matches!(
                    Settings::parse(legacy).err(),
                    Some(OidcError::PolicyLegacyFormat)
                ),
                "{legacy}"
            );
        }
        let message = OidcError::PolicyLegacyFormat.to_string();
        assert!(message.contains("[provider]"), "{message}");
    }

    #[test]
    fn empty_acr_requires_provider_session_for_both_modes() {
        let settings = Settings::parse(
            &POLICY
                .replace(
                    "privileged = \"verified_mfa\"",
                    "privileged = \"provider_session\"",
                )
                .replace(
                    "accepted_acr = [\"2\", \"urn:example:mfa\"]",
                    "accepted_acr = []",
                ),
        )
        .unwrap();

        let admin = AdminPolicy {
            role_claim: settings.roles.claim,
            admin_roles: settings.roles.admin,
            auditor_roles: settings.roles.auditor,
            organization: "Test Office".into(),
        };
        let validate = |login, privileged| {
            AssurancePolicy {
                admission: AdmissionPolicy {
                    claim: settings.admission.claim.clone(),
                    any_of: settings.admission.any_of.clone(),
                },
                login,
                privileged,
                accepted_acr: vec![],
                max_age_seconds: settings.assurance.max_age_seconds,
            }
            .validate(&admin)
        };
        assert!(validate(settings.assurance.login, settings.assurance.privileged).is_ok());
        assert!(validate(LoginAssurance::VerifiedMfa, settings.assurance.privileged).is_err());
        assert!(validate(settings.assurance.login, PrivilegedAssurance::VerifiedMfa).is_err());
    }

    #[tokio::test]
    async fn rejects_local_policy_errors_before_discovery() {
        for invalid in [
            POLICY.replace("max_age_seconds = 300", "max_age_seconds = 301"),
            POLICY.replace("max_age_seconds = 300", "max_age_seconds = 0"),
            POLICY.replace("admin = [\"sinete-admin\"]", "admin = [\"sinete-access\"]"),
            POLICY.replace(
                "any_of = [\"sinete-access\", \"other-explicit-access\"]",
                "any_of = []",
            ),
            POLICY.replace("claim = \"roles\"", "claim = \"sub\""),
            POLICY.replace(
                "accepted_acr = [\"2\", \"urn:example:mfa\"]",
                "accepted_acr = [\"2\", \"2\"]",
            ),
        ] {
            let settings = toml::from_str::<Settings>(&invalid).unwrap();
            assert!(matches!(
                client(
                    settings,
                    "https://sinete.example.test/auth/oidc/callback".into(),
                    None,
                    pending_key(&TestKek::new()),
                    &FetchGuard::new(false),
                )
                .await,
                Err(OidcError::InvalidConfig)
            ));
        }
    }

    #[test]
    fn discovery_requires_the_configured_issuer_and_same_origin_endpoints() {
        let issuer = "https://login.example.test/realms/work";
        let parsed = https_url(issuer).unwrap();
        let mut result = DiscoveryDocument {
            issuer: issuer.into(),
            authorization_endpoint: format!("{issuer}/auth"),
            token_endpoint: format!("{issuer}/redeem"),
            jwks_uri: format!("{issuer}/keys"),
            authorization_response_iss_parameter_supported: true,
            id_token_signing_alg_values_supported: Some(vec!["RS256".into()]),
            code_challenge_methods_supported: Some(vec!["S256".into()]),
        };
        assert!(result.validate(issuer, &parsed).is_ok());

        result.issuer = format!("{issuer}/");
        assert!(result.validate(issuer, &parsed).is_err());
        result.issuer = issuer.into();
        for bad_endpoint in [
            "https://foreign.example.test/redeem",
            "http://login.example.test/redeem",
            "https://login.example.test:8443/redeem",
            "https://login.example.test@foreign.example.test/redeem",
            "https://login.example.test/redeem?callback=https://foreign.example.test",
        ] {
            result.token_endpoint = bad_endpoint.into();
            assert!(result.validate(issuer, &parsed).is_err());
        }
        result.token_endpoint = format!("{issuer}/redeem");
        result.code_challenge_methods_supported = Some(vec!["plain".into()]);
        assert!(result.validate(issuer, &parsed).is_err());
    }

    #[test]
    fn discovery_refuses_an_ip_literal_issuer_and_endpoints() {
        // Issuer and endpoints share one origin and the issuer matches, so the
        // literal rule is the only one that can fire.
        let document = |issuer: &str| DiscoveryDocument {
            issuer: issuer.into(),
            authorization_endpoint: format!("{issuer}/auth"),
            token_endpoint: format!("{issuer}/redeem"),
            jwks_uri: format!("{issuer}/keys"),
            authorization_response_iss_parameter_supported: true,
            id_token_signing_alg_values_supported: None,
            code_challenge_methods_supported: None,
        };
        let name = "https://login.example.test/realms/work";
        let parsed = https_url(name).unwrap();
        assert!(document(name).validate(name, &parsed).is_ok());
        for literal in [
            "https://192.168.1.10/realms/work",
            "https://127.0.0.1:8443/realms/work",
            "https://[::1]/realms/work",
        ] {
            let parsed = https_url(literal).unwrap();
            assert!(fetch_url(literal).is_err(), "{literal}");
            assert!(matches!(
                document(literal).validate(literal, &parsed),
                Err(OidcError::InvalidDiscovery)
            ));
        }
        // A literal endpoint under a named issuer is refused as well.
        let mut result = document(name);
        result.jwks_uri = "https://10.0.0.1/keys".into();
        assert!(result.validate(name, &parsed).is_err());
    }

    #[test]
    fn a_policy_file_cannot_carry_the_private_address_setting() {
        // The operator's `sinete.toml` is the only home of that setting.
        for invalid in [
            POLICY.replace("[oidc]", "allow_private_addresses = true\n[oidc]"),
            POLICY.replace("[oidc]", "private_idp_addresses = true\n[oidc]"),
            POLICY.replace(
                "client_id = \"sinete\"",
                "client_id = \"sinete\"\nallow_private_addresses = true",
            ),
            POLICY.replace(
                "max_age_seconds = 300",
                "max_age_seconds = 300\nallow_private_addresses = true",
            ),
        ] {
            assert!(Settings::parse(&invalid).is_err());
        }
        assert!(Settings::parse(POLICY).is_ok());
    }

    /// A unique path in the system temporary directory, removed when dropped.
    struct TempFile(PathBuf);

    impl TempFile {
        fn new(contents: &[u8]) -> Self {
            let path = std::env::temp_dir().join(format!("sinete-policy-{}", uuid::Uuid::now_v7()));
            std::fs::write(&path, contents).unwrap();
            Self(path)
        }

        fn missing() -> Self {
            Self(std::env::temp_dir().join(format!("sinete-policy-{}", uuid::Uuid::now_v7())))
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn secret_policy(secret_file: &Path) -> String {
        POLICY.replace(
            "client_id = \"sinete\"",
            &format!(
                "client_id = \"sinete\"\n[oidc.authentication]\nmethod = \"client_secret_basic\"\nclient_secret_file = {:?}",
                secret_file.display().to_string()
            ),
        )
    }

    #[test]
    fn the_client_secret_file_the_policy_names_must_exist_and_be_readable() {
        let missing = TempFile::missing();
        let policy = TempFile::new(secret_policy(&missing.0).as_bytes());
        let files = OidcFiles {
            policy: policy.0.clone(),
            ca: None,
        };
        let error = preflight(&files).unwrap_err();
        assert!(matches!(error, OidcError::ClientSecretFile));
        assert!(
            error
                .to_string()
                .contains("oidc.authentication.client_secret_file"),
            "{error}"
        );

        // With a file in place the same policy passes, whatever the secret is.
        let secret = TempFile::new(crate::login::oidc::random_value().unwrap().as_bytes());
        let policy = TempFile::new(secret_policy(&secret.0).as_bytes());
        let files = OidcFiles {
            policy: policy.0.clone(),
            ca: None,
        };
        assert!(preflight(&files).is_ok());
    }

    #[test]
    fn the_policy_and_ca_files_must_exist_and_the_policy_must_be_the_current_format() {
        let missing = TempFile::missing();
        let files = OidcFiles {
            policy: missing.0.clone(),
            ca: None,
        };
        assert!(matches!(preflight(&files), Err(OidcError::PolicyFile)));
        let message = OidcError::PolicyFile.to_string();
        assert!(message.contains("login.policy_file"), "{message}");

        let policy = TempFile::new(POLICY.as_bytes());
        let files = OidcFiles {
            policy: policy.0.clone(),
            ca: Some(missing.0.clone()),
        };
        assert!(matches!(preflight(&files), Err(OidcError::CaFile)));
        let message = OidcError::CaFile.to_string();
        assert!(message.contains("login.ca_file"), "{message}");

        let versioned = TempFile::new(format!("version = 1\n{POLICY}").as_bytes());
        let files = OidcFiles {
            policy: versioned.0.clone(),
            ca: None,
        };
        assert!(matches!(
            preflight(&files),
            Err(OidcError::PolicyVersionKey)
        ));
    }

    /// The fingerprint of an installation's active registration must survive
    /// the removal of the `version` key. This is the policy the golden vector
    /// of `preserves_legacy_registration_and_binds_versioned_policy` (in
    /// `oidc.rs`) was computed from, written without the key: the registration
    /// must be the same bytes.
    #[test]
    fn a_policy_without_the_version_key_registers_as_the_activated_installation_did() {
        const ISSUER: &str = "https://idp.example.test";
        let text = r#"
            [oidc]
            issuer = "https://idp.example.test"
            client_id = "console"
            organization = "Sample Org"
            [admission]
            claim = "sinete_roles"
            any_of = ["sinete-access"]
            [roles]
            claim = "sinete_roles"
            admin = ["sinete-admin"]
            auditor = ["sinete-auditor"]
            [assurance]
            login = "provider_session"
            privileged = "verified_mfa"
            accepted_acr = ["urn:example:strong", "urn:example:stronger"]
            max_age_seconds = 120
        "#;
        let (local, authentication) = local(Settings::parse(text).unwrap()).unwrap();
        let discovery = DiscoveryDocument {
            issuer: ISSUER.into(),
            authorization_endpoint: format!("{ISSUER}/authorize"),
            token_endpoint: format!("{ISSUER}/token"),
            jwks_uri: format!("{ISSUER}/jwks"),
            authorization_response_iss_parameter_supported: true,
            id_token_signing_alg_values_supported: None,
            code_challenge_methods_supported: None,
        };
        let config = local.into_config(
            authentication.load().unwrap(),
            discovery,
            "https://console.example.test/oidc/example".into(),
            None,
        );
        assert_eq!(
            crate::login::oidc::registration(&config),
            crate::login::oidc::tests::GOLDEN_REGISTRATION
        );
    }
}
