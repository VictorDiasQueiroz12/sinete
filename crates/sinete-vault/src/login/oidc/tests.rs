//! Tests of the OIDC client: registration fingerprint, authorization request, pending
//! state, callback, ID-token verification and admission.

use std::path::PathBuf;

use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::{
    aead::NONCE_LEN,
    digest, rand,
    rsa::{KeyPair, KeySize},
    signature::{KeyPair as _, RSA_PKCS1_SHA256},
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::DecodingKey;
use reqwest::{Url, header};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use sinete_keys::a1::{LocalA1Vault, LoginPendingKey};
use url::form_urlencoded::{Serializer, parse};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::authorization::{
    MAX_QUERY_BYTES, SECRET_ENCODED_LEN, pkce_challenge, random_value, unix_now,
};
use super::endpoints::{fetch_url, https_url};
use super::jwks::verification_key;
use super::pending::{PENDING_AAD_TAG, pending_aad};
use super::provider::registration;
use super::settings::{self, AssurancePolicy};
use super::token::{signing_key_id, verify_id_token};
use super::{
    AdminPolicy, Callback, ClientAuthentication, FederatedRole, Flow, OidcClient, OidcError,
    Origin, PendingLogin, PrivilegedLease, ProviderConfig,
};
use crate::login::fetch::FetchGuard;

const ISSUER: &str = "https://idp.example.test";
const REDIRECT: &str = "https://console.example.test/oidc/example";
const CLIENT_ID: &str = "console";
const TRUSTED_ACR: &str = "urn:example:strong";

/// A client with a pending key of its own and the system lookup.
fn new_client(config: ProviderConfig) -> OidcClient {
    OidcClient::new(
        config,
        pending_key(&TestKek::new()),
        &FetchGuard::new(false),
    )
    .unwrap()
}

/// A mounted wrapping key of random bytes, removed when dropped.
pub(super) struct TestKek {
    path: PathBuf,
    id: Uuid,
}

impl TestKek {
    pub(super) fn new() -> Self {
        let id = Uuid::now_v7();
        let path = std::env::temp_dir().join(format!("sinete-login-kek-{id}"));
        let mut bytes = Zeroizing::new([0_u8; 32]);
        rand::fill(&mut bytes[..]).unwrap();
        std::fs::write(&path, &bytes[..]).unwrap();
        Self { path, id }
    }
}

impl Drop for TestKek {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// The pending key a Vault derives from `kek`.
pub(super) fn pending_key(kek: &TestKek) -> LoginPendingKey {
    LocalA1Vault::from_mounted_kek(kek.id, &kek.path)
        .unwrap()
        .login_pending_key()
}

/// The hash of a browser-binding cookie nobody else holds.
fn browser_hash() -> Vec<u8> {
    digest::digest(&digest::SHA256, random_value().unwrap().as_bytes())
        .as_ref()
        .to_vec()
}

fn config() -> ProviderConfig {
    ProviderConfig {
        issuer: ISSUER.into(),
        authorization_endpoint: format!("{ISSUER}/authorize"),
        token_endpoint: format!("{ISSUER}/token"),
        jwks_uri: format!("{ISSUER}/jwks"),
        client_id: CLIENT_ID.into(),
        policy: AssurancePolicy {
            admission: settings::AdmissionPolicy {
                claim: "sinete_roles".into(),
                any_of: vec!["sinete-access".into()],
            },
            login: settings::LoginAssurance::VerifiedMfa,
            privileged: settings::PrivilegedAssurance::VerifiedMfa,
            accepted_acr: vec![TRUSTED_ACR.into()],
            max_age_seconds: 120,
        },
        redirect_uri: REDIRECT.into(),
        authentication: ClientAuthentication::Public,
        require_response_issuer: true,
        admin: AdminPolicy {
            role_claim: "sinete_roles".into(),
            admin_roles: vec!["sinete-admin".into()],
            auditor_roles: vec!["sinete-auditor".into()],
            organization: "Sample Org".into(),
        },
        ca_pem: None,
    }
}

/// A policy with two accepted ACR values and the given login assurance.
fn policy_config(login: settings::LoginAssurance) -> ProviderConfig {
    let mut config = config();
    config.policy.login = login;
    config
        .policy
        .accepted_acr
        .push("urn:example:stronger".into());
    config
}

/// The registration of `policy_config(ProviderSession)`, computed by the
/// release that still had the `version` key. An installation's active
/// registration is this kind of value; it must never change for the same
/// policy content.
pub(super) const GOLDEN_REGISTRATION: [u8; 32] = [
    0x43, 0x37, 0x11, 0xec, 0x06, 0xe9, 0x52, 0x8b, 0xc5, 0x19, 0x72, 0xec, 0xde, 0x7e, 0x4f, 0x4b,
    0x79, 0x54, 0xa4, 0x78, 0xd7, 0x7b, 0x44, 0x85, 0xb3, 0x02, 0x89, 0x59, 0xcc, 0x18, 0x9d, 0x8e,
];

#[test]
fn registers_the_golden_fingerprint_and_binds_the_policy() {
    let mut config = policy_config(settings::LoginAssurance::ProviderSession);
    let original = registration(&config);
    assert_eq!(original, GOLDEN_REGISTRATION);
    assert_ne!(
        original,
        registration(&policy_config(settings::LoginAssurance::VerifiedMfa))
    );
    let mut provider = policy_config(settings::LoginAssurance::ProviderSession);
    provider.policy.privileged = settings::PrivilegedAssurance::ProviderSession;
    assert_ne!(original, registration(&provider));
    config.policy.admission.any_of.push("extra-group".into());
    assert_ne!(original, registration(&config));
}

#[test]
fn login_requests_and_seals_the_required_assurance() {
    let client = new_client(policy_config(settings::LoginAssurance::ProviderSession));
    let login = client.begin(false, false).unwrap();
    let location = Url::parse(login.location.expose_secret()).unwrap();
    assert!(
        !location
            .query_pairs()
            .any(|(key, _)| key == "acr_values" || key == "max_age")
    );
    assert!(!login.pending.require_fresh_auth);

    let reauth = client.begin(false, true).unwrap();
    let location = Url::parse(reauth.location.expose_secret()).unwrap();
    let params: std::collections::HashMap<_, _> = location.query_pairs().collect();
    assert_eq!(
        params["acr_values"],
        "urn:example:strong urn:example:stronger"
    );
    assert_eq!(params["max_age"], "0");
    let browser = browser_hash();
    let session = Uuid::now_v7();
    let sealed = client
        .seal_pending(&reauth.pending, &browser, Flow::Reauth(session))
        .unwrap();
    let restored = client
        .open_pending(
            reauth.pending.state(),
            &browser,
            Flow::Reauth(session),
            sealed,
        )
        .unwrap();
    assert!(restored.require_fresh_auth);

    let strict = new_client(policy_config(settings::LoginAssurance::VerifiedMfa));
    let login = strict.begin(false, false).unwrap();
    let location = Url::parse(login.location.expose_secret()).unwrap();
    assert!(location.query_pairs().any(|(key, _)| key == "acr_values"));
    assert!(!login.pending.require_fresh_auth);
}

fn query(pairs: &[(&str, &str)]) -> String {
    let mut serializer = Serializer::new(String::new());
    serializer.extend_pairs(pairs.iter().copied());
    serializer.finish()
}

#[test]
fn stored_login_requires_the_initiating_state_and_an_intact_ciphertext() {
    let client = new_client(config());
    let login = client.begin(false, false).unwrap();
    let state = login.pending.state();
    let browser = browser_hash();
    let encoded = client
        .seal_pending(&login.pending, &browser, Flow::Login)
        .unwrap();
    let restored = client
        .open_pending(state, &browser, Flow::Login, encoded.clone())
        .unwrap();
    assert!(verify_slices_are_equal(restored.state().as_bytes(), state.as_bytes()).is_ok());
    assert!(
        client
            .open_pending("another-state", &browser, Flow::Login, encoded.clone())
            .is_err()
    );
    let mut tampered = encoded;
    tampered[NONCE_LEN] ^= 1;
    assert!(
        client
            .open_pending(state, &browser, Flow::Login, tampered)
            .is_err()
    );
}

#[test]
fn pkce_s256_matches_rfc_7636() {
    assert_eq!(
        pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
    );
}

#[test]
#[allow(
    clippy::manual_assert_eq,
    reason = "Do not print login proofs on assertion failure"
)]
fn authorization_and_token_request_share_the_registered_callback_and_pkce() {
    let client = new_client(config());
    let start = client.begin(false, false).unwrap();
    let other = client.begin(true, true).unwrap();
    assert!(start.pending.state != other.pending.state);
    assert!(start.pending.nonce != other.pending.nonce);
    assert!(start.pending.verifier != other.pending.verifier);

    let location = Url::parse(start.location.expose_secret()).unwrap();
    let params: std::collections::HashMap<_, _> = location.query_pairs().collect();
    assert_eq!(params["response_type"], "code");
    assert_eq!(params["response_mode"], "query");
    assert_eq!(params["scope"], "openid profile");
    assert_eq!(params["acr_values"], TRUSTED_ACR);
    assert!(!params.contains_key("prompt"));
    assert!(!params.contains_key("max_age"));
    assert_eq!(params["redirect_uri"], REDIRECT);
    assert_eq!(params["code_challenge_method"], "S256");
    assert!(params["state"] == start.pending.state);
    assert!(params["nonce"] == start.pending.nonce);
    assert!(params["code_challenge"] == pkce_challenge(&start.pending.verifier));
    let link = Url::parse(other.location.expose_secret()).unwrap();
    assert!(
        link.query_pairs()
            .any(|(key, value)| key == "prompt" && value == "login")
    );

    let confirmation = client.begin(false, true).unwrap();
    let confirmation_url = Url::parse(confirmation.location.expose_secret()).unwrap();
    assert!(
        confirmation_url
            .query_pairs()
            .any(|(key, value)| key == "max_age" && value == "0")
    );

    let request = client
        .token_request("test-code", &start.pending.verifier)
        .build()
        .unwrap();
    let body = request.body().and_then(reqwest::Body::as_bytes).unwrap();
    let params: std::collections::HashMap<_, _> = parse(body).collect();
    assert_eq!(params["grant_type"], "authorization_code");
    assert_eq!(params["redirect_uri"], REDIRECT);
    assert_eq!(params["client_id"], CLIENT_ID);
    assert!(params["code_verifier"] == start.pending.verifier);
}

#[test]
#[allow(
    clippy::manual_assert_eq,
    reason = "Do not print credentials on assertion failure"
)]
fn basic_auth_encodes_client_credentials_and_keeps_the_header_sensitive() {
    let mut config = config();
    config.client_id = "test:client".into();
    config.authentication = ClientAuthentication::ClientSecretBasic {
        client_secret: SecretString::from(" +%"),
    };
    let client = new_client(config);
    let confirmation = client.begin(false, true).unwrap();
    let confirmation_url = Url::parse(confirmation.location.expose_secret()).unwrap();
    assert!(
        confirmation_url
            .query_pairs()
            .any(|(key, value)| key == "max_age" && value == "0")
    );

    let request = client
        .token_request("test-code", "test-verifier")
        .build()
        .unwrap();
    let authorization = &request.headers()[header::AUTHORIZATION];

    assert!(authorization.is_sensitive());
    let encoded = authorization
        .to_str()
        .unwrap()
        .strip_prefix("Basic ")
        .unwrap();
    let credentials = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .unwrap();
    assert!(credentials == b"test%3Aclient:+%2B%25");
    let body = request.body().and_then(reqwest::Body::as_bytes).unwrap();
    assert!(!parse(body).any(|(name, _)| name == "client_id" || name == "client_secret"));
}

#[test]
fn callback_checks_the_transaction_and_response_issuer_before_exchange() {
    let client = new_client(config());
    let pending = client.begin(false, false).unwrap().pending;
    let now = pending.expires_at() - 1;
    let make_callback = |issuer| {
        Callback::parse(&query(&[
            ("state", pending.state()),
            ("iss", issuer),
            ("code", "test-code"),
        ]))
        .unwrap()
    };

    let callback = make_callback(ISSUER);
    assert!(
        client
            .check_callback(REDIRECT, &pending, &callback, now)
            .is_ok()
    );
    assert!(matches!(
        client.check_callback(REDIRECT, &pending, &callback, pending.expires_at()),
        Err(OidcError::InvalidTransaction)
    ));
    let unrelated = client.begin(false, false).unwrap().pending;
    assert!(matches!(
        client.check_callback(REDIRECT, &unrelated, &callback, now),
        Err(OidcError::InvalidTransaction)
    ));
    let mut changed = config();
    changed.policy.accepted_acr = vec!["urn:example:new-policy".into()];
    let changed = new_client(changed);
    assert!(matches!(
        changed.check_callback(REDIRECT, &pending, &callback, now),
        Err(OidcError::InvalidTransaction)
    ));
    assert!(matches!(
        client.check_callback(
            REDIRECT,
            &pending,
            &make_callback("https://other.test"),
            now
        ),
        Err(OidcError::InvalidCallback)
    ));
    assert!(matches!(
        client.check_callback(
            "https://console.example.test/oidc/other",
            &pending,
            &callback,
            now
        ),
        Err(OidcError::InvalidCallback)
    ));

    let missing_issuer =
        Callback::parse(&query(&[("state", pending.state()), ("code", "test-code")])).unwrap();
    assert!(matches!(
        client.check_callback(REDIRECT, &pending, &missing_issuer, now),
        Err(OidcError::InvalidCallback)
    ));
    let denied = Callback::parse(&query(&[
        ("state", pending.state()),
        ("iss", ISSUER),
        ("error", "access_denied"),
    ]))
    .unwrap();
    assert!(matches!(
        client.check_callback(REDIRECT, &pending, &denied, now),
        Err(OidcError::AuthorizationFailed)
    ));
}

#[test]
fn authorization_query_rejects_duplicates_and_ambiguous_responses() {
    let state = "A".repeat(SECRET_ENCODED_LEN);
    for suffix in [
        "code=a&code=b",
        "code=a&error=denied",
        "code=",
        "code=a&iss=a&iss=b",
        "code=bad%2",
    ] {
        let query = format!("state={state}&{suffix}");
        assert!(matches!(
            Callback::parse(&query),
            Err(OidcError::InvalidCallback)
        ));
    }
    assert!(Callback::parse(&format!("state={state}&%73tate={state}&code=a")).is_err());
    assert!(Callback::parse(&"a".repeat(MAX_QUERY_BYTES + 1)).is_err());
}

#[test]
fn endpoint_configuration_requires_unambiguous_https_urls() {
    for url in [
        "http://idp.example.test",
        "https://user@idp.example.test",
        "https://@idp.example.test",
        "https:///idp.example.test",
        "https://idp.example.test/path#fragment",
        "https://idp.example.test/path?state=override",
        "https://idp.example.test/path\n",
    ] {
        assert!(matches!(https_url(url), Err(OidcError::InvalidConfig)));
    }
    assert!(https_url(ISSUER).is_ok());
}

fn sign(claims: &Value, header: &Value, pair: &KeyPair) -> String {
    let protected = URL_SAFE_NO_PAD.encode(serde_json::to_vec(header).unwrap());
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
    let message = format!("{protected}.{payload}");
    let mut signature = vec![0; 256];
    pair.sign(
        &RSA_PKCS1_SHA256,
        &rand::SystemRandom::new(),
        message.as_bytes(),
        &mut signature,
    )
    .unwrap();
    format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature))
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "admission and confirmation boundaries reuse a single RSA fixture"
)]
fn checks_admission_before_granting_any_role_or_session() {
    let nonce = random_value().unwrap();
    let pair = KeyPair::generate(KeySize::Rsa2048).unwrap();
    let public = pair.public_key();
    let key = DecodingKey::from_rsa_components(
        &URL_SAFE_NO_PAD.encode(public.modulus().big_endian_without_leading_zero()),
        &URL_SAFE_NO_PAD.encode(public.exponent().big_endian_without_leading_zero()),
    )
    .unwrap();
    let now = unix_now().unwrap();
    let header = json!({"kid": "key-1", "alg": "RS256"});
    let mut claims = json!({
        "iss": ISSUER, "aud": CLIENT_ID, "sub": "CaseSensitive-1",
        "iat": now, "exp": now + 300, "nonce": nonce
    });
    let verify = |config: &ProviderConfig, claims: &Value, fresh: bool| {
        verify_id_token(
            &sign(claims, &header, &pair),
            &key,
            config,
            &nonce,
            now,
            now,
            fresh,
        )
    };
    let policy = policy_config(settings::LoginAssurance::ProviderSession);
    let Err(OidcError::AdmissionDenied(denial)) = verify(&policy, &claims, false) else {
        panic!("expected a verified rejection");
    };
    assert_eq!(denial.issuer, ISSUER);
    assert_eq!(denial.subject, "CaseSensitive-1");
    assert_eq!(denial.issued_at, i64::try_from(now).unwrap());
    assert!(!format!("{denial:?}").contains("CaseSensitive-1"));
    for (field, value) in [("iat", json!(now - 6)), ("nonce", json!("different-nonce"))] {
        let mut stale_or_invalid = claims.clone();
        stale_or_invalid[field] = value;
        assert!(matches!(
            verify(&policy, &stale_or_invalid, false),
            Err(OidcError::InvalidIdToken)
        ));
    }
    for role_claim in [
        json!(["sinete-admin"]),
        json!("sinete-access"),
        json!(["sinete-access", 7]),
        json!(["Sinete-Access", "sinete-admin"]),
    ] {
        claims["sinete_roles"] = role_claim;
        assert!(matches!(
            verify(&policy, &claims, false),
            Err(OidcError::AdmissionDenied(_))
        ));
    }

    let strict = policy_config(settings::LoginAssurance::VerifiedMfa);
    claims["sinete_roles"] = json!(["sinete-access", "sinete-auditor"]);
    assert!(matches!(
        verify(&strict, &claims, true),
        Err(OidcError::AssuranceRequired {
            role: FederatedRole::Auditor,
            ..
        })
    ));
    claims["sinete_roles"] = json!(["sinete-access", "sinete-admin"]);
    let identity = verify(&policy, &claims, false).unwrap();
    assert!(matches!(identity.role, FederatedRole::Administrator));
    assert!(identity.privilege.is_none());
    assert!(identity.use_confirmed_until.is_none());
    assert!(matches!(
        verify(&strict, &claims, false),
        Err(OidcError::AssuranceRequired { .. })
    ));
    assert!(matches!(
        verify(&policy, &claims, true),
        Err(OidcError::AssuranceRequired { .. })
    ));

    claims["acr"] = json!("urn:example:stronger");
    claims["auth_time"] = json!(now - 6);
    assert!(verify(&strict, &claims, false).unwrap().privilege.is_none());
    assert!(matches!(
        verify(&policy, &claims, true),
        Err(OidcError::AssuranceRequired { .. })
    ));
    claims["auth_time"] = json!(now);
    assert_eq!(
        verify(&policy, &claims, true).unwrap().privilege,
        Some(PrivilegedLease::VerifiedUntil(
            i64::try_from(now + 120).unwrap()
        ))
    );
    assert!(verify(&policy, &claims, false).unwrap().privilege.is_none());

    claims["sinete_roles"] = json!(["sinete-access"]);
    claims.as_object_mut().unwrap().remove("acr");
    let demoted = verify(&policy, &claims, true).unwrap();
    assert!(matches!(demoted.role, FederatedRole::Member));
    assert!(demoted.privilege.is_none());
    assert!(demoted.use_confirmed_until.is_none());

    claims["acr"] = json!(TRUSTED_ACR);
    let confirmed = verify(&policy, &claims, true).unwrap();
    assert!(matches!(confirmed.role, FederatedRole::Member));
    assert!(confirmed.privilege.is_none());
    assert_eq!(
        confirmed.use_confirmed_until,
        Some(i64::try_from(now + 120).unwrap())
    );
}

#[test]
fn provider_session_privilege_is_independent_of_certificate_mfa() {
    let nonce = random_value().unwrap();
    let pair = KeyPair::generate(KeySize::Rsa2048).unwrap();
    let public = pair.public_key();
    let key = DecodingKey::from_rsa_components(
        &URL_SAFE_NO_PAD.encode(public.modulus().big_endian_without_leading_zero()),
        &URL_SAFE_NO_PAD.encode(public.exponent().big_endian_without_leading_zero()),
    )
    .unwrap();
    let now = unix_now().unwrap();
    let header = json!({"kid": "key-1", "alg": "RS256"});
    let mut claims = json!({
        "iss": ISSUER, "aud": CLIENT_ID, "sub": "CaseSensitive-1",
        "iat": now, "exp": now + 300, "nonce": nonce,
        "sinete_roles": ["sinete-access", "sinete-admin"]
    });
    let verify = |config: &ProviderConfig, claims: &Value, fresh: bool| {
        verify_id_token(
            &sign(claims, &header, &pair),
            &key,
            config,
            &nonce,
            now,
            now,
            fresh,
        )
    };

    let mut provider = policy_config(settings::LoginAssurance::ProviderSession);
    provider.policy.privileged = settings::PrivilegedAssurance::ProviderSession;
    let configured_acr = std::mem::take(&mut provider.policy.accepted_acr);

    let admin = verify(&provider, &claims, false).unwrap();
    assert_eq!(admin.role, FederatedRole::Administrator);
    assert_eq!(admin.privilege, Some(PrivilegedLease::ProviderSession));
    assert!(admin.use_confirmed_until.is_none());

    claims["sinete_roles"] = json!(["sinete-access", "sinete-auditor"]);
    let auditor = verify(&provider, &claims, false).unwrap();
    assert_eq!(auditor.role, FederatedRole::Auditor);
    assert_eq!(auditor.privilege, Some(PrivilegedLease::ProviderSession));
    assert!(auditor.use_confirmed_until.is_none());

    claims["sinete_roles"] = json!(["sinete-access", "Sinete-Admin"]);
    let member = verify(&provider, &claims, false).unwrap();
    assert_eq!(member.role, FederatedRole::Member);
    assert!(member.privilege.is_none());

    claims["sinete_roles"] = json!(["sinete-admin"]);
    assert!(matches!(
        verify(&provider, &claims, false),
        Err(OidcError::AdmissionDenied(_))
    ));

    claims["sinete_roles"] = json!(["sinete-access", "sinete-admin"]);
    claims["acr"] = json!(TRUSTED_ACR);
    claims["auth_time"] = json!(now);
    assert!(
        verify(&provider, &claims, false)
            .unwrap()
            .use_confirmed_until
            .is_none()
    );
    provider.policy.accepted_acr = configured_acr;
    assert!(
        verify(&provider, &claims, false)
            .unwrap()
            .use_confirmed_until
            .is_none()
    );
    let confirmed = verify(&provider, &claims, true).unwrap();
    assert_eq!(confirmed.privilege, Some(PrivilegedLease::ProviderSession));
    assert_eq!(
        confirmed.use_confirmed_until,
        Some(i64::try_from(now + 120).unwrap())
    );
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "invalid claims and role observations reuse one RSA fixture"
)]
fn verifies_signed_id_token_and_rejects_invalid_claims_and_signatures() {
    let nonce = random_value().unwrap();
    let pair = KeyPair::generate(KeySize::Rsa2048).unwrap();
    let public = pair.public_key();
    let jwk = json!({
        "kty": "RSA", "kid": "key-1", "alg": "RS256", "use": "sig", "key_ops": ["verify"],
        "n": URL_SAFE_NO_PAD.encode(public.modulus().big_endian_without_leading_zero()),
        "e": URL_SAFE_NO_PAD.encode(public.exponent().big_endian_without_leading_zero()),
    });
    let keys = serde_json::from_value(json!({"keys": [&jwk]})).unwrap();
    let now = unix_now().unwrap();
    let claims = json!({
        "iss": ISSUER, "aud": [CLIENT_ID], "sub": "CaseSensitive-1",
        "iat": now, "exp": now + 300, "nonce": nonce, "acr": TRUSTED_ACR,
        "sinete_roles": ["sinete-access"],
        "email": "ignored@example.test", "amr": ["mfa"]
    });
    let header = json!({"kid": "key-1", "alg": "RS256"});
    let token = sign(&claims, &header, &pair);
    let kid = signing_key_id(&token).unwrap();
    let key = verification_key(&keys, kid.as_deref()).unwrap();
    let config = config();
    let identity = verify_id_token(&token, &key, &config, &nonce, now, now, false).unwrap();
    assert_eq!(identity.issuer, ISSUER);
    assert_eq!(identity.subject, "CaseSensitive-1");
    assert!(matches!(identity.role, FederatedRole::Member));
    assert!(identity.privilege.is_none());

    for (claim, value) in [
        ("iss", json!(format!("{ISSUER}/"))),
        ("aud", json!("other-client")),
        ("aud", json!([CLIENT_ID, "additional-audience"])),
        ("azp", json!("other-client")),
        ("sub", json!("")),
        ("sub", json!("x".repeat(256))),
        ("exp", json!(now)),
        ("iat", json!(now + 61)),
        ("nbf", json!(now + 300)),
        ("nonce", json!("other-nonce")),
        ("acr", json!("urn:example:weak")),
    ] {
        let mut invalid = claims.clone();
        invalid[claim] = value;
        let token = sign(&invalid, &header, &pair);
        assert!(
            verify_id_token(&token, &key, &config, &nonce, now, now, false).is_err(),
            "{claim}"
        );
    }
    for claim in ["nonce", "acr"] {
        let mut missing_claim = claims.clone();
        missing_claim.as_object_mut().unwrap().remove(claim);
        let token = sign(&missing_claim, &header, &pair);
        assert!(
            verify_id_token(&token, &key, &config, &nonce, now, now, false).is_err(),
            "{claim}"
        );
    }

    let bad_signer = KeyPair::generate(KeySize::Rsa2048).unwrap();
    let token = sign(&claims, &header, &bad_signer);
    assert!(verify_id_token(&token, &key, &config, &nonce, now, now, false).is_err());
    for header in [
        json!({"alg":"HS256", "kid":"key-1"}),
        json!({"alg":"none"}),
        json!({"alg":"RS256", "crit":["unknown"], "unknown":true}),
    ] {
        assert!(signing_key_id(&sign(&claims, &header, &pair)).is_err());
    }

    let duplicates = serde_json::from_value(json!({"keys": [&jwk, &jwk]})).unwrap();
    assert!(verification_key(&duplicates, Some("key-1")).is_err());
    assert!(verification_key(&keys, Some("other-key")).is_err());
    let mut encryption_key = jwk;
    encryption_key["use"] = json!("enc");
    let keys = serde_json::from_value(json!({"keys": [encryption_key]})).unwrap();
    assert!(verification_key(&keys, Some("key-1")).is_err());
}

/// A policy whose role claim (`groups`) is not its admission claim
/// (`access`), so a test of the roles reads the role path and nothing else.
fn separate_claims_config() -> ProviderConfig {
    let mut config = config();
    config.policy.admission.claim = "access".into();
    config.admin.role_claim = "groups".into();
    config
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "the role claim and the lease windows reuse one RSA fixture"
)]
fn the_role_claim_and_the_lease_windows_follow_the_signed_claims() {
    let nonce = random_value().unwrap();
    let pair = KeyPair::generate(KeySize::Rsa2048).unwrap();
    let public = pair.public_key();
    let key = DecodingKey::from_rsa_components(
        &URL_SAFE_NO_PAD.encode(public.modulus().big_endian_without_leading_zero()),
        &URL_SAFE_NO_PAD.encode(public.exponent().big_endian_without_leading_zero()),
    )
    .unwrap();
    let now = unix_now().unwrap();
    let header = json!({"kid": "key-1", "alg": "RS256"});
    let mut claims = json!({
        "iss": ISSUER, "aud": CLIENT_ID, "sub": "CaseSensitive-1",
        "iat": now, "exp": now + 300, "nonce": nonce, "acr": TRUSTED_ACR,
        "auth_time": now, "access": ["sinete-access"]
    });
    let config = separate_claims_config();
    let verify = |claims: &Value, fresh: bool| {
        verify_id_token(
            &sign(claims, &header, &pair),
            &key,
            &config,
            &nonce,
            now,
            now,
            fresh,
        )
    };
    let lease = |until: u64| {
        Some(PrivilegedLease::VerifiedUntil(
            i64::try_from(until).unwrap(),
        ))
    };

    // No role claim, or roles in the admission claim: a member.
    assert_eq!(verify(&claims, false).unwrap().role, FederatedRole::Member);
    claims["access"] = json!(["sinete-access", "sinete-admin", "sinete-auditor"]);
    let member = verify(&claims, true).unwrap();
    assert_eq!(member.role, FederatedRole::Member);
    assert!(member.privilege.is_none());
    claims["access"] = json!(["sinete-access"]);

    // The role claim must be an array of strings.
    claims["groups"] = json!("sinete-admin");
    assert!(matches!(
        verify(&claims, false),
        Err(OidcError::InvalidIdToken)
    ));
    claims["groups"] = json!(["sinete-admin", 0]);
    assert!(matches!(
        verify(&claims, false),
        Err(OidcError::InvalidIdToken)
    ));

    // Values match exactly, and the administrator role wins.
    claims["groups"] = json!(["Sinete-Admin"]);
    assert_eq!(verify(&claims, false).unwrap().role, FederatedRole::Member);
    claims["groups"] = json!(["sinete-auditor"]);
    assert_eq!(verify(&claims, false).unwrap().role, FederatedRole::Auditor);
    claims["groups"] = json!(["sinete-auditor", "sinete-admin"]);
    assert_eq!(
        verify(&claims, false).unwrap().role,
        FederatedRole::Administrator
    );

    // A privileged lease starts at `auth_time` and never outlives the token
    // or the policy's maximum age; a re-authentication needs a recent one.
    claims["groups"] = json!(["sinete-auditor"]);
    assert!(verify(&claims, false).unwrap().privilege.is_none());
    assert_eq!(verify(&claims, true).unwrap().privilege, lease(now + 120));
    claims["auth_time"] = json!(now - 3);
    assert_eq!(
        verify(&claims, true).unwrap().privilege,
        lease(now - 3 + 120)
    );
    claims["auth_time"] = json!(now);
    claims["exp"] = json!(now + 10);
    assert_eq!(verify(&claims, true).unwrap().privilege, lease(now + 10));
    claims["exp"] = json!(now + 300);
    for auth_time in [now - 6, now + 1] {
        claims["auth_time"] = json!(auth_time);
        assert!(verify(&claims, false).unwrap().privilege.is_none());
        assert!(matches!(
            verify(&claims, true),
            Err(OidcError::AssuranceRequired {
                role: FederatedRole::Auditor,
                ..
            })
        ));
    }
    claims.as_object_mut().unwrap().remove("auth_time");
    assert!(matches!(
        verify(&claims, true),
        Err(OidcError::AssuranceRequired { .. })
    ));

    // A member needs no fresh authentication time.
    claims["groups"] = json!(["Sinete-Admin"]);
    claims["auth_time"] = json!(now - 6);
    let member = verify(&claims, true).unwrap();
    assert_eq!(member.role, FederatedRole::Member);
    assert!(member.privilege.is_none());
}

#[test]
fn pending_login_resumes_on_another_instance() {
    let kek = TestKek::new();
    let first = OidcClient::new(config(), pending_key(&kek), &FetchGuard::new(false)).unwrap();
    let second = OidcClient::new(config(), pending_key(&kek), &FetchGuard::new(false)).unwrap();
    let login = first.begin(false, true).unwrap();
    let state = login.pending.state();
    let browser = browser_hash();
    let session = Uuid::now_v7();
    let sealed = first
        .seal_pending(&login.pending, &browser, Flow::Reauth(session))
        .unwrap();

    let restored = second
        .open_pending(state, &browser, Flow::Reauth(session), sealed)
        .unwrap();
    assert!(verify_slices_are_equal(restored.state().as_bytes(), state.as_bytes()).is_ok());
    assert!(restored.require_fresh_auth);
    assert_eq!(restored.registration, second.registration);
    assert_eq!(restored.expires_at(), login.pending.expires_at());
}

#[test]
fn tampered_pending_state_rejected() {
    let kek = TestKek::new();
    let client = OidcClient::new(config(), pending_key(&kek), &FetchGuard::new(false)).unwrap();
    let login = client.begin(false, false).unwrap();
    let state = login.pending.state();
    let browser = browser_hash();
    let sealed = client
        .seal_pending(&login.pending, &browser, Flow::Login)
        .unwrap();
    let refused = |result: Result<PendingLogin, OidcError>| {
        matches!(result, Err(OidcError::InvalidTransaction))
    };

    // A client built from another mounted key cannot open it.
    let other = OidcClient::new(
        config(),
        pending_key(&TestKek::new()),
        &FetchGuard::new(false),
    )
    .unwrap();
    assert!(refused(other.open_pending(
        state,
        &browser,
        Flow::Login,
        sealed.clone()
    )));

    // Another state is another associated value.
    let different = client.begin(false, false).unwrap().pending;
    assert!(refused(client.open_pending(
        different.state(),
        &browser,
        Flow::Login,
        sealed.clone()
    )));
    assert!(refused(client.open_pending(
        "another-state",
        &browser,
        Flow::Login,
        sealed.clone()
    )));

    // Any modified byte, a truncation or an empty input.
    for index in [0, NONCE_LEN - 1, NONCE_LEN, sealed.len() - 1] {
        let mut tampered = sealed.clone();
        tampered[index] ^= 1;
        assert!(
            refused(client.open_pending(state, &browser, Flow::Login, tampered)),
            "{index}"
        );
    }
    assert!(refused(client.open_pending(
        state,
        &browser,
        Flow::Login,
        sealed[..NONCE_LEN].to_vec()
    )));
    assert!(refused(client.open_pending(
        state,
        &browser,
        Flow::Login,
        sealed[..sealed.len() - 1].to_vec()
    )));
    assert!(refused(client.open_pending(
        state,
        &browser,
        Flow::Login,
        Vec::new()
    )));
    assert!(
        client
            .open_pending(state, &browser, Flow::Login, sealed)
            .is_ok()
    );
}

#[test]
fn pending_state_is_bound_to_its_browser_and_its_flow() {
    let client = new_client(config());
    let login = client.begin(false, false).unwrap();
    let state = login.pending.state();
    let browser = browser_hash();
    let sealed = client
        .seal_pending(&login.pending, &browser, Flow::Login)
        .unwrap();
    let refused = |result: Result<PendingLogin, OidcError>| {
        matches!(result, Err(OidcError::InvalidTransaction))
    };

    // A row whose browser column was rewritten to another browser's hash.
    assert!(refused(client.open_pending(
        state,
        &browser_hash(),
        Flow::Login,
        sealed.clone()
    )));
    // A row whose flow columns were rewritten: login as reauth or link.
    for flow in [Flow::Reauth(Uuid::now_v7()), Flow::Link] {
        assert!(refused(client.open_pending(
            state,
            &browser,
            flow,
            sealed.clone()
        )));
    }
    // The same holds for every sealed flow against the others.
    let session = Uuid::now_v7();
    for (sealed_for, opened_as) in [
        (Flow::Reauth(session), Flow::Login),
        (Flow::Reauth(session), Flow::Link),
        (Flow::Link, Flow::Login),
        (Flow::Link, Flow::Reauth(session)),
    ] {
        let sealed = client
            .seal_pending(&login.pending, &browser, sealed_for)
            .unwrap();
        assert!(refused(
            client.open_pending(state, &browser, opened_as, sealed)
        ));
    }
    assert!(
        client
            .open_pending(state, &browser, Flow::Login, sealed)
            .is_ok()
    );
}

#[test]
fn a_confirmation_state_does_not_open_for_another_session() {
    let client = new_client(config());
    let login = client.begin(false, true).unwrap();
    let state = login.pending.state();
    let browser = browser_hash();
    let session = Uuid::now_v7();
    let sealed = client
        .seal_pending(&login.pending, &browser, Flow::Reauth(session))
        .unwrap();
    assert!(matches!(
        client.open_pending(
            state,
            &browser,
            Flow::Reauth(Uuid::now_v7()),
            sealed.clone()
        ),
        Err(OidcError::InvalidTransaction)
    ));
    assert!(
        client
            .open_pending(state, &browser, Flow::Reauth(session), sealed)
            .is_ok()
    );
}

#[test]
fn pending_aad_prefixes_every_part_with_its_length() {
    let browser = [1_u8, 2, 3];
    let session = Uuid::now_v7();
    let aad = pending_aad("state", &browser, Flow::Reauth(session));
    let mut expected = Vec::new();
    for part in [
        PENDING_AAD_TAG,
        b"state".as_slice(),
        browser.as_slice(),
        b"reauth".as_slice(),
        session.as_bytes().as_slice(),
    ] {
        expected.extend_from_slice(&(part.len() as u64).to_be_bytes());
        expected.extend_from_slice(part);
    }
    assert_eq!(aad, expected);
    // The other flows carry an empty fifth part.
    assert!(pending_aad("state", &browser, Flow::Login).ends_with(&[0; 8]));
    // Moving a byte between neighbouring parts changes the layout.
    assert_ne!(
        pending_aad("state", &[1, 2, 3], Flow::Login),
        pending_aad("statf", &[1, 2, 3], Flow::Login)
    );
    assert_ne!(
        pending_aad("stat", &[b'e', 1, 2, 3], Flow::Login),
        pending_aad("state", &[1, 2, 3], Flow::Login)
    );
}

#[test]
fn the_private_address_setting_is_not_part_of_the_registration() {
    let kek = TestKek::new();
    let builders: [fn() -> ProviderConfig; 2] = [config, || {
        policy_config(settings::LoginAssurance::VerifiedMfa)
    }];
    for build in builders {
        let closed = OidcClient::new(build(), pending_key(&kek), &FetchGuard::new(false)).unwrap();
        let open = OidcClient::new(build(), pending_key(&kek), &FetchGuard::new(true)).unwrap();
        assert_eq!(closed.registration(), open.registration());
        assert_eq!(closed.registration(), registration(&build()).as_slice());
    }
}

#[test]
fn issuer_and_endpoints_must_be_names_not_ip_literals() {
    for url in [
        "https://127.0.0.1",
        "https://127.0.0.1:8443/realms/work",
        "https://10.0.0.5/",
        "https://169.254.169.254/latest",
        "https://[::1]/",
        "https://[::ffff:192.168.1.1]/",
        "https://[64:ff9b::c0a8:101]/",
        "https://0x7f.1/",
        "https://0177.0.0.1/",
        "https://127.1/",
        "https://2130706433/",
    ] {
        assert!(
            matches!(fetch_url(url), Err(OidcError::InvalidConfig)),
            "{url}"
        );
    }
    // A name is accepted here; what it resolves to is the guard's concern.
    for url in [
        ISSUER,
        "https://localhost/realms/work",
        "https://idp.example.test:8443/a",
    ] {
        assert!(fetch_url(url).is_ok(), "{url}");
    }

    let literal = "https://192.168.1.10";
    let mutations: [fn(&mut ProviderConfig, &str); 4] = [
        |config, value| config.issuer = value.into(),
        |config, value| config.authorization_endpoint = value.into(),
        |config, value| config.token_endpoint = value.into(),
        |config, value| config.jwks_uri = value.into(),
    ];
    for mutate in mutations {
        let mut invalid = config();
        mutate(&mut invalid, literal);
        let result = OidcClient::new(
            invalid,
            pending_key(&TestKek::new()),
            &FetchGuard::new(true),
        );
        assert!(matches!(result, Err(OidcError::InvalidConfig)));
    }
}

#[test]
fn origin_is_a_canonical_https_origin() {
    for value in [
        "https://vault.example.test",
        "https://vault.example.test:8443",
        "https://console.localhost:7443",
        "https://a-b.c1.example.test",
    ] {
        assert_eq!(Origin::parse(value).unwrap().as_str(), value);
    }
    for value in [
        "http://vault.example.test",
        "https://vault.example.test/",
        "https://vault.example.test/path",
        "https://vault.example.test:443",
        "https://user@vault.example.test",
        "https://vault.example.test:0",
        "https://localhost",
        "https://localhost:7443",
        "http://localhost:7403",
        "https://127.0.0.1",
        "https://[::1]",
        "https://my_host.example.test",
        "https://example.123",
        "https://-a.example.test",
        "https://a-.example.test",
        "https://Vault.Example.test",
        "vault.example.test",
        "",
    ] {
        assert!(Origin::parse(value).is_err(), "{value}");
    }
}
