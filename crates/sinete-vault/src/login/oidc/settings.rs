//! The legacy static provider and the versioned policy share one entry point.

use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::Read,
    path::{Path, PathBuf},
};

use reqwest::Url;
use secrecy::SecretString;
use serde::Deserialize;
use serde_json::Value;
use sinete_keys::a1::LoginPendingKey;
use zeroize::Zeroizing;

use super::{
    AdminPolicy, CALLBACK_PATH, ClientAuthentication, FetchGuard, GuardedClient, MAX_CONFIG_BYTES,
    MAX_ISSUER_BYTES, MAX_JWKS_BYTES, OidcClient, OidcError, Origin, PRIVILEGED_TTL,
    ProviderConfig, fetch_json, fetch_url, guarded_client, valid_code,
};

const MAX_CONFIG_FILE_BYTES: usize = 32 * 1024;
const MAX_POLICY_VALUES: usize = 64;

enum Settings {
    Versioned(VersionedSettings),
    Legacy(LegacySettings),
}

impl Settings {
    fn parse(input: &str) -> Result<Self, OidcError> {
        // Select the format without buffering legacy inline credentials in a
        // generic TOML value or an untagged Serde enum.
        #[derive(Deserialize)]
        struct Version {
            version: Option<u32>,
        }

        let version: Version = toml::from_str(input).map_err(|_| OidcError::InvalidConfig)?;
        match version.version {
            Some(1) => toml::from_str(input)
                .map(Self::Versioned)
                .map_err(|_| OidcError::InvalidConfig),
            Some(_) => Err(OidcError::InvalidConfig),
            None => toml::from_str(input)
                .map(Self::Legacy)
                .map_err(|_| OidcError::InvalidConfig),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacySettings {
    #[serde(default)]
    enabled: bool,
    provider: Option<StaticProvider>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StaticProvider {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
    jwks_uri: String,
    client_id: String,
    authentication: ClientAuthentication,
    trusted_acr: String,
    require_response_issuer: bool,
    role_claim: Option<String>,
    admin_role: Option<String>,
    auditor_role: Option<String>,
    organization: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VersionedSettings {
    version: u32,
    oidc: DiscoveryProvider,
    admission: AdmissionPolicy,
    roles: RoleSettings,
    assurance: AssuranceSettings,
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
                let bytes = Zeroizing::new(read_file(client_secret_file, MAX_CONFIG_BYTES + 2)?);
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

pub(super) enum AssurancePolicy {
    Legacy(String),
    V1 {
        admission: AdmissionPolicy,
        login: LoginAssurance,
        privileged: PrivilegedAssurance,
        accepted_acr: Vec<String>,
        max_age_seconds: u64,
    },
}

impl AssurancePolicy {
    pub(super) fn accepted_acr(&self) -> &[String] {
        match self {
            Self::Legacy(acr) => std::slice::from_ref(acr),
            Self::V1 { accepted_acr, .. } => accepted_acr,
        }
    }

    pub(super) fn login_requires_mfa(&self) -> bool {
        match self {
            Self::Legacy(_) => true,
            Self::V1 { login, .. } => *login == LoginAssurance::VerifiedMfa,
        }
    }

    pub(super) fn privileged_requires_mfa(&self) -> bool {
        match self {
            Self::Legacy(_) => true,
            Self::V1 { privileged, .. } => *privileged == PrivilegedAssurance::VerifiedMfa,
        }
    }

    pub(super) fn max_age(&self) -> u64 {
        match self {
            Self::Legacy(_) => PRIVILEGED_TTL,
            Self::V1 {
                max_age_seconds, ..
            } => *max_age_seconds,
        }
    }

    pub(super) fn admission(&self) -> Option<&AdmissionPolicy> {
        match self {
            Self::Legacy(_) => None,
            Self::V1 { admission, .. } => Some(admission),
        }
    }

    pub(super) fn validate(&self, admin: Option<&AdminPolicy>) -> Result<(), OidcError> {
        match self {
            Self::Legacy(acr) if valid_acr(acr) => Ok(()),
            Self::Legacy(_) => Err(OidcError::InvalidConfig),
            Self::V1 {
                admission,
                accepted_acr,
                max_age_seconds,
                ..
            } => {
                let admin = admin.ok_or(OidcError::InvalidConfig)?;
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

fn legacy_config(
    provider: StaticProvider,
    redirect_uri: String,
    sso_only: bool,
    ca_pem: Option<Vec<u8>>,
) -> Result<ProviderConfig, OidcError> {
    let admin = if sso_only {
        Some(AdminPolicy {
            role_claim: provider.role_claim.ok_or(OidcError::InvalidConfig)?,
            admin_roles: vec![provider.admin_role.ok_or(OidcError::InvalidConfig)?],
            auditor_roles: provider.auditor_role.into_iter().collect(),
            organization: provider.organization.ok_or(OidcError::InvalidConfig)?,
        })
    } else {
        None
    };
    Ok(ProviderConfig {
        issuer: provider.issuer,
        authorization_endpoint: provider.authorization_endpoint,
        token_endpoint: provider.token_endpoint,
        jwks_uri: provider.jwks_uri,
        client_id: provider.client_id,
        policy: AssurancePolicy::Legacy(provider.trusted_acr),
        redirect_uri,
        authentication: provider.authentication,
        require_response_issuer: provider.require_response_issuer,
        admin,
        ca_pem,
    })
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

async fn versioned_client(
    settings: VersionedSettings,
    redirect_uri: String,
    ca_pem: Option<Vec<u8>>,
    pending_key: LoginPendingKey,
    fetch: &FetchGuard,
) -> Result<OidcClient, OidcError> {
    if settings.version != 1 || !valid_code(&settings.oidc.client_id) {
        return Err(OidcError::InvalidConfig);
    }
    let admin = AdminPolicy {
        role_claim: settings.roles.claim,
        admin_roles: settings.roles.admin,
        auditor_roles: settings.roles.auditor,
        organization: settings
            .oidc
            .organization
            .unwrap_or_else(|| "Sinete".into()),
    };
    let policy = AssurancePolicy::V1 {
        admission: settings.admission,
        login: settings.assurance.login,
        privileged: settings.assurance.privileged,
        accepted_acr: settings.assurance.accepted_acr,
        max_age_seconds: settings.assurance.max_age_seconds,
    };
    admin.validate()?;
    policy.validate(Some(&admin))?;
    let authentication = settings.oidc.authentication.load()?;
    let discovery = discover(
        &guarded_client(fetch, ca_pem.as_deref())?,
        &settings.oidc.issuer,
    )
    .await?;
    OidcClient::new(
        ProviderConfig {
            issuer: settings.oidc.issuer,
            authorization_endpoint: discovery.authorization_endpoint,
            token_endpoint: discovery.token_endpoint,
            jwks_uri: discovery.jwks_uri,
            client_id: settings.oidc.client_id,
            policy,
            redirect_uri,
            authentication,
            require_response_issuer: discovery.authorization_response_iss_parameter_supported,
            admin: Some(admin),
            ca_pem,
        },
        pending_key,
        fetch,
    )
}

pub(super) async fn configured(
    origin: &Origin,
    sso_only: bool,
    pending_key: LoginPendingKey,
    fetch: &FetchGuard,
) -> Result<Option<OidcClient>, OidcError> {
    let Some(path) = env::var_os("SINETE_CONSOLE_OIDC_CONFIG") else {
        return Ok(None);
    };
    let bytes = Zeroizing::new(read_file(path, MAX_CONFIG_FILE_BYTES)?);
    let input = std::str::from_utf8(&bytes).map_err(|_| OidcError::InvalidConfig)?;
    let settings = Settings::parse(input)?;
    if matches!(&settings, Settings::Legacy(legacy) if !legacy.enabled) {
        return Ok(None);
    }
    let ca_pem = env::var_os("SINETE_CONSOLE_OIDC_CA_FILE")
        .map(|path| read_file(path, MAX_JWKS_BYTES))
        .transpose()?;
    let redirect_uri = format!("{}{CALLBACK_PATH}", origin.as_str());
    match settings {
        Settings::Legacy(legacy) => {
            let provider = legacy.provider.ok_or(OidcError::InvalidConfig)?;
            OidcClient::new(
                legacy_config(provider, redirect_uri, sso_only, ca_pem)?,
                pending_key,
                fetch,
            )
        }
        Settings::Versioned(versioned) => {
            if !sso_only {
                return Err(OidcError::InvalidConfig);
            }
            versioned_client(versioned, redirect_uri, ca_pem, pending_key, fetch).await
        }
    }
    .map(Some)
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
        version = 1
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
    fn parses_versioned_policy_and_rejects_mixed_or_unknown_fields() {
        let parsed = Settings::parse(POLICY).unwrap();
        let Settings::Versioned(settings) = parsed else {
            panic!("expected versioned settings");
        };
        assert_eq!(settings.oidc.organization.as_deref(), Some("Test Office"));
        assert_eq!(settings.admission.any_of.len(), 2);
        assert!(matches!(
            settings.oidc.authentication,
            DiscoveryAuthentication::Public
        ));
        assert_eq!(settings.assurance.max_age_seconds, PRIVILEGED_TTL);
        for invalid in [
            POLICY.replace("version = 1", "version = 1\nenabled = true"),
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
        assert!(matches!(
            Settings::parse("enabled = false").unwrap(),
            Settings::Legacy(config) if !config.enabled
        ));
    }

    #[test]
    fn empty_acr_requires_provider_session_for_both_modes() {
        let Settings::Versioned(settings) = Settings::parse(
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
        .unwrap() else {
            panic!("expected versioned settings");
        };

        let admin = AdminPolicy {
            role_claim: settings.roles.claim,
            admin_roles: settings.roles.admin,
            auditor_roles: settings.roles.auditor,
            organization: "Test Office".into(),
        };
        let validate = |login, privileged| {
            AssurancePolicy::V1 {
                admission: AdmissionPolicy {
                    claim: settings.admission.claim.clone(),
                    any_of: settings.admission.any_of.clone(),
                },
                login,
                privileged,
                accepted_acr: vec![],
                max_age_seconds: settings.assurance.max_age_seconds,
            }
            .validate(Some(&admin))
        };
        assert!(validate(settings.assurance.login, settings.assurance.privileged).is_ok());
        assert!(validate(LoginAssurance::VerifiedMfa, settings.assurance.privileged).is_err());
        assert!(validate(settings.assurance.login, PrivilegedAssurance::VerifiedMfa).is_err());
    }

    #[tokio::test]
    async fn rejects_local_policy_errors_before_discovery() {
        for invalid in [
            POLICY.replace("version = 1", "version = 2"),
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
            let settings = toml::from_str::<VersionedSettings>(&invalid).unwrap();
            assert!(matches!(
                versioned_client(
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
            POLICY.replace("version = 1", "version = 1\nallow_private_addresses = true"),
            POLICY.replace(
                "client_id = \"sinete\"",
                "client_id = \"sinete\"\nallow_private_addresses = true",
            ),
            POLICY.replace(
                "max_age_seconds = 300",
                "max_age_seconds = 300\nallow_private_addresses = true",
            ),
            "enabled = false\nallow_private_addresses = true".to_owned(),
        ] {
            assert!(Settings::parse(&invalid).is_err());
        }
        assert!(Settings::parse(POLICY).is_ok());
    }
}
