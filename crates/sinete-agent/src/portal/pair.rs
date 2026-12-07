use std::fmt;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{self, SHA256};
use aws_lc_rs::rand;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::StatusCode;
use secrecy::{ExposeSecret, SecretString};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::time::{self, Instant};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::Error;
use super::event::{self, EventSender, PairingCode, PortalEvent};

/// What every device session token starts with.
pub const TOKEN_PREFIX: &str = "sat.";
const PAIR_WINDOW: Duration = Duration::from_secs(300);
const SESSION_LIMIT: u64 = 8 * 60 * 60;
const MAX_RESPONSE: usize = 4096;

/// A device session issued by the Console after pairing.
///
/// The `sat` token stays inside: it is only sent to the Edge, never shown
/// by `Debug`, and zeroized when the last clone is dropped.
#[derive(Clone)]
pub struct Session {
    pub(super) token: Arc<SecretString>,
    pub(super) until: Instant,
}

impl Session {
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
            .field("token", &"[redacted]")
            .field("expires_in", &self.expires_in())
            .finish()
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
        .and_then(|result| result);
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
}

#[derive(Serialize)]
struct Start<'a> {
    device_id: &'a str,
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
}

pub(super) async fn start(
    client: &reqwest::Client,
    console: &Url,
    device_id: &str,
    events: &EventSender,
) -> Result<Pairing, Error> {
    let verifier = random_secret::<32>()?;
    let challenge =
        URL_SAFE_NO_PAD.encode(digest::digest(&SHA256, verifier.expose_secret().as_bytes()));
    let start = console
        .join("/agent/pair/start")
        .map_err(|_| Error::Config)?;
    let token = console
        .join("/agent/pair/token")
        .map_err(|_| Error::Config)?;
    let verify = console.join("/devices").map_err(|_| Error::Config)?;
    let until = Instant::now() + PAIR_WINDOW;
    let response = client
        .post(start)
        .json(&Start {
            device_id,
            challenge: &challenge,
        })
        .send()
        .await
        .map_err(|_| Error::PairService)?;
    if !response.status().is_success() || response.status() == StatusCode::ACCEPTED {
        return Err(Error::PairService);
    }
    let pair: Started = read_json(response).await?;
    if pair.verification_uri != verify.as_str() || !valid_code(&pair.user_code) {
        return Err(Error::PairResponse);
    }
    let code = PairingCode {
        device_id: device_id.to_owned(),
        user_code: pair.user_code,
        verification_uri: verify,
    };
    event::emit(events, PortalEvent::PairingCode(code.clone()));
    Ok(Pairing {
        client: client.clone(),
        token,
        pair_id: pair.pair_id,
        verifier,
        code,
        until,
    })
}

async fn redeem(
    client: &reqwest::Client,
    url: Url,
    payload: &Redeem<'_>,
) -> Result<Session, Error> {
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
            StatusCode::OK => return session(read_json(response).await?),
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

fn session(issued: Issued) -> Result<Session, Error> {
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
        token: Arc::new(issued.token),
        until: Instant::now() + Duration::from_secs(remaining),
    })
}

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

async fn read_json<T: DeserializeOwned>(mut response: reqwest::Response) -> Result<T, Error> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(MAX_RESPONSE));
    while let Some(chunk) = response.chunk().await.map_err(|_| Error::PairResponse)? {
        if chunk.len() > MAX_RESPONSE - bytes.len() {
            return Err(Error::PairResponse);
        }
        bytes.extend_from_slice(&chunk);
    }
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

    #[test]
    fn accepts_only_unexpired_canonical_device_tokens() {
        let encoded = URL_SAFE_NO_PAD.encode([42; 32]);
        let token = format!("sat.{encoded}");
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        assert!(
            session(Issued {
                token: token.clone().into(),
                expires_at: now + 10
            })
            .is_ok()
        );
        for invalid in [token.clone() + "=", encoded, format!("{token}a")] {
            assert!(
                session(Issued {
                    token: invalid.into(),
                    expires_at: now + 10
                })
                .is_err()
            );
        }
        assert!(
            session(Issued {
                token: token.into(),
                expires_at: now
            })
            .is_err()
        );
    }
}
