use std::fmt;
use std::fs;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{self, SHA256};
use aws_lc_rs::rand;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http::StatusCode;
use secrecy::{ExposeSecret, SecretString};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::time::{self, Instant};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::Error;
use super::config;
use super::engine::Shared;
use super::event::{self, EventSender, PairingCode, PortalEvent};
use super::key::DeviceKey;
use super::site::Settings;

/// What every device session token starts with.
pub const TOKEN_PREFIX: &str = "sat.";
const PAIR_WINDOW: Duration = Duration::from_secs(300);
const SESSION_LIMIT: u64 = 8 * 60 * 60;
const MAX_RESPONSE: usize = 16 * 1024;
const MAX_NAME: usize = 64;

/// A device session issued by the Console after pairing.
///
/// The `sat` token stays inside: it is only handed out as a secret by
/// [`Session::bearer`], never shown by `Debug`, and zeroized when the last
/// clone is dropped.
#[derive(Clone)]
pub struct Session {
    pub(super) token: Arc<SecretString>,
    pub(super) until: Instant,
    pub(super) device_id: String,
}

impl Session {
    /// The id of this computer, from its device certificate.
    #[must_use]
    pub fn device_id(&self) -> &str {
        &self.device_id
    }

    /// The session token, to send to the Sinete's machine routes as the
    /// bearer credential and nowhere else. Never log or display it.
    #[must_use]
    pub fn bearer(&self) -> &SecretString {
        &self.token
    }

    /// When the session expires.
    #[must_use]
    pub fn expires_at(&self) -> Instant {
        self.until
    }

    /// Time left until the session expires (zero once expired).
    #[must_use]
    pub fn expires_in(&self) -> Duration {
        self.until.saturating_duration_since(Instant::now())
    }

    /// Whether the session has expired.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.until <= Instant::now()
    }
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("device_id", &self.device_id)
            .field("token", &"[redacted]")
            .field("expires_in", &self.expires_in())
            .finish_non_exhaustive()
    }
}

/// A pairing the Console started and the user still has to approve.
///
/// Holds the one-time PKCE verifier; `Debug` shows only the code.
pub struct Pairing {
    client: reqwest::Client,
    token: Url,
    pair_id: Uuid,
    verifier: SecretString,
    code: PairingCode,
    until: Instant,
    /// The public key sent at the start: the certificate must be for it.
    public_key: Vec<u8>,
    settings: Arc<Settings>,
    /// The settings were fetched for this pairing, so a success stores them.
    fresh: bool,
    shared: Arc<Shared>,
}

impl fmt::Debug for Pairing {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pairing")
            .field("code", &self.code)
            .field("expires_in", &self.expires_in())
            .finish_non_exhaustive()
    }
}

impl Pairing {
    /// The code and page to show to the user.
    #[must_use]
    pub fn code(&self) -> &PairingCode {
        &self.code
    }

    /// When the pairing window closes.
    #[must_use]
    pub fn expires_at(&self) -> Instant {
        self.until
    }

    /// Time left to approve the pairing (zero once expired).
    #[must_use]
    pub fn expires_in(&self) -> Duration {
        self.until.saturating_duration_since(Instant::now())
    }

    /// Polls the Console until the user approves the pairing, then returns
    /// the device session. Emits [`PortalEvent::SessionOpened`] or
    /// [`PortalEvent::PairingExpired`].
    ///
    /// # Errors
    ///
    /// [`Error::PairExpired`] when the window closes or the Console refuses,
    /// [`Error::PairService`] or [`Error::PairResponse`] on Console failures.
    pub async fn complete(self, events: &EventSender) -> Result<Session, Error> {
        let payload = Redeem {
            pair_id: self.pair_id,
            verifier: self.verifier.expose_secret(),
        };
        let result = time::timeout_at(
            self.until,
            redeem(&self.client, self.token.clone(), &payload),
        )
        .await
        .map_err(|_| Error::PairExpired)
        .and_then(|result| result)
        .and_then(|issued| self.accept(&issued));
        match &result {
            Ok(session) => event::emit(
                events,
                PortalEvent::SessionOpened {
                    expires_in: session.expires_in(),
                },
            ),
            Err(Error::PairExpired) => event::emit(events, PortalEvent::PairingExpired),
            Err(_) => {}
        }
        result
    }

    /// Checks what the Vault returned, then keeps the certificate (and the
    /// settings, if they were just fetched) in the Sinete's folder. A
    /// certificate for another key is refused: it would be of no use and
    /// is not what was asked for.
    fn accept(&self, issued: &Issued) -> Result<Session, Error> {
        let chain =
            config::certificates(&issued.device_certificate).map_err(|_| Error::PairResponse)?;
        let leaf = chain.first().ok_or(Error::PairResponse)?;
        if config::public_key_of(leaf.as_ref()).map_err(|_| Error::PairResponse)? != self.public_key
        {
            return Err(Error::PairResponse);
        }
        let device_id = config::device_id(leaf.as_ref()).map_err(|_| Error::PairResponse)?;
        let session = session(issued, device_id)?;
        self.shared.keep_certificate(&issued.device_certificate)?;
        if self.fresh {
            self.shared.adopt(Arc::clone(&self.settings))?;
        }
        Ok(session)
    }
}

/// The pairing request. It carries the public key and what the person
/// compares on the approval page; the private key never leaves the device.
#[derive(Serialize)]
struct Start<'a> {
    /// Base64 (standard) of the DER `SubjectPublicKeyInfo`.
    public_key: &'a str,
    /// The computer's host name. Display only.
    device_name: &'a str,
    /// The operating system: `macos`, `windows` or `linux`. Display only.
    os: &'a str,
    challenge: &'a str,
}

#[derive(Deserialize)]
struct Started {
    pair_id: Uuid,
    user_code: String,
    verification_uri: String,
}

#[derive(Serialize)]
struct Redeem<'a> {
    pair_id: Uuid,
    verifier: &'a str,
}

#[derive(Deserialize)]
struct Issued {
    token: SecretString,
    expires_at: u64,
    /// PEM of the device certificate for the public key sent at the start.
    device_certificate: String,
}

/// What [`start`] needs besides the HTTP client.
pub(super) struct Begin<'a> {
    pub(super) settings: Arc<Settings>,
    /// Whether the settings were fetched for this pairing.
    pub(super) fresh: bool,
    /// The Sinete's page where the person types the code.
    pub(super) verify: Url,
    pub(super) key: &'a DeviceKey,
    pub(super) shared: Arc<Shared>,
}

pub(super) async fn start(
    client: &reqwest::Client,
    begin: Begin<'_>,
    events: &EventSender,
) -> Result<Pairing, Error> {
    let verifier = random_secret::<32>()?;
    let challenge =
        URL_SAFE_NO_PAD.encode(digest::digest(&SHA256, verifier.expose_secret().as_bytes()));
    let device_name = computer_name().await;
    let public_key = STANDARD.encode(begin.key.public_key_der());
    let until = Instant::now() + PAIR_WINDOW;
    let response = client
        .post(begin.settings.pairing_start().clone())
        .json(&Start {
            public_key: &public_key,
            device_name: &device_name,
            os: std::env::consts::OS,
            challenge: &challenge,
        })
        .send()
        .await
        .map_err(|_| Error::PairService)?;
    if !response.status().is_success() || response.status() == StatusCode::ACCEPTED {
        return Err(Error::PairService);
    }
    let pair: Started = read_json(response).await?;
    if pair.verification_uri != begin.verify.as_str() || !valid_code(&pair.user_code) {
        return Err(Error::PairResponse);
    }
    let code = PairingCode {
        device_name,
        user_code: pair.user_code,
        verification_uri: begin.verify,
    };
    event::emit(events, PortalEvent::PairingCode(code.clone()));
    Ok(Pairing {
        client: client.clone(),
        token: begin.settings.pairing_token().clone(),
        pair_id: pair.pair_id,
        verifier,
        code,
        until,
        public_key: begin.key.public_key_der().to_vec(),
        settings: begin.settings,
        fresh: begin.fresh,
        shared: begin.shared,
    })
}

/// The computer's host name for the approval page: printable, short, and
/// never empty. It is display only and untrusted; the Sinete escapes it.
pub async fn computer_name() -> String {
    let from_command = async {
        let output = tokio::process::Command::new("hostname")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .output()
            .await
            .ok()?;
        output
            .status
            .success()
            .then(|| String::from_utf8(output.stdout).ok())
            .flatten()
    };
    let raw = match std::env::var("COMPUTERNAME") {
        Ok(name) if !name.trim().is_empty() => Some(name),
        _ => from_command
            .await
            .or_else(|| std::env::var("HOSTNAME").ok()),
    };
    clean_name(raw.as_deref().unwrap_or_default())
}

fn clean_name(raw: &str) -> String {
    let name: String = raw
        .chars()
        .filter(|character| !character.is_control())
        .take(MAX_NAME)
        .collect();
    let name = name.trim();
    if name.is_empty() {
        String::from("unknown")
    } else {
        name.to_owned()
    }
}

async fn redeem(client: &reqwest::Client, url: Url, payload: &Redeem<'_>) -> Result<Issued, Error> {
    loop {
        time::sleep(Duration::from_secs(2)).await;
        let response = client
            .post(url.clone())
            .json(payload)
            .send()
            .await
            .map_err(|_| Error::PairService)?;
        match response.status() {
            StatusCode::ACCEPTED => {}
            StatusCode::OK => return read_json(response).await,
            StatusCode::TOO_MANY_REQUESTS => time::sleep(Duration::from_secs(5)).await,
            _ => return Err(Error::PairExpired),
        }
    }
}

fn valid_code(code: &str) -> bool {
    let bytes = code.as_bytes();
    bytes.len() == 11
        && bytes[5] == b'-'
        && bytes[..5]
            .iter()
            .chain(&bytes[6..])
            .all(|byte| b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789".contains(byte))
}

fn session(issued: &Issued, device_id: String) -> Result<Session, Error> {
    let valid = issued
        .token
        .expose_secret()
        .strip_prefix(TOKEN_PREFIX)
        .is_some_and(|encoded| {
            let mut bytes = Zeroizing::new([0; 33]);
            encoded.len() == 43 && URL_SAFE_NO_PAD.decode_slice(encoded, &mut bytes[..]) == Ok(32)
        });
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::PairResponse)?
        .as_secs();
    let remaining = issued.expires_at.saturating_sub(now);
    if !valid || remaining == 0 || remaining > SESSION_LIMIT {
        return Err(Error::PairResponse);
    }
    Ok(Session {
        token: Arc::new(SecretString::from(issued.token.expose_secret().to_owned())),
        until: Instant::now() + Duration::from_secs(remaining),
        device_id,
    })
}

/// The HTTPS client for the Sinete: HTTPS only, no proxy, no redirect.
/// It trusts the system roots. With `ca_file` (a lab or a test, never the
/// app) it trusts only the CAs in that file.
pub(super) fn client(ca_file: Option<&Path>) -> Result<reqwest::Client, Error> {
    let mut builder = reqwest::Client::builder()
        .https_only(true)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10));
    if let Some(path) = ca_file {
        let pem = fs::read(path).map_err(|_| Error::Certificate)?;
        let certs = reqwest::Certificate::from_pem_bundle(&pem).map_err(|_| Error::Certificate)?;
        if certs.is_empty() {
            return Err(Error::Certificate);
        }
        builder = builder.tls_certs_only(certs);
    }
    builder.build().map_err(|_| Error::PairService)
}

pub(super) async fn read_limited(
    mut response: reqwest::Response,
    max: usize,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(max.min(4096)));
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::PairResponse)? {
        if chunk.len() > max - bytes.len() {
            return Err(Error::PairResponse);
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

async fn read_json<T: DeserializeOwned>(response: reqwest::Response) -> Result<T, Error> {
    let bytes = read_limited(response, MAX_RESPONSE).await?;
    serde_json::from_slice(&bytes).map_err(|_| Error::PairResponse)
}

pub(super) fn random_secret<const N: usize>() -> Result<SecretString, Error> {
    let mut bytes = Zeroizing::new([0; N]);
    rand::fill(&mut bytes[..]).map_err(|_| Error::Random)?;
    Ok(SecretString::from(URL_SAFE_NO_PAD.encode(&bytes[..])))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn issued(token: String, expires_at: u64) -> Issued {
        Issued {
            token: token.into(),
            expires_at,
            device_certificate: String::new(),
        }
    }

    #[test]
    fn accepts_only_unexpired_canonical_device_tokens() {
        let encoded = URL_SAFE_NO_PAD.encode([42; 32]);
        let token = format!("sat.{encoded}");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(session(&issued(token.clone(), now + 10), "pc-1".into()).is_ok());
        for invalid in [token.clone() + "=", encoded, format!("{token}a")] {
            assert!(session(&issued(invalid, now + 10), "pc-1".into()).is_err());
        }
        assert!(session(&issued(token, now), "pc-1".into()).is_err());
    }

    #[test]
    fn the_computer_name_is_printable_short_and_never_empty() {
        assert_eq!(clean_name("  Ana's Mac\n"), "Ana's Mac");
        assert_eq!(clean_name("a\u{7}b\u{1b}[31m"), "ab[31m");
        assert_eq!(clean_name(""), "unknown");
        assert_eq!(clean_name(" \n "), "unknown");
        assert_eq!(clean_name(&"x".repeat(500)).chars().count(), MAX_NAME);
    }
}
