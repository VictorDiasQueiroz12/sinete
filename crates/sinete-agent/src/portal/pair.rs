use std::{
    fs,
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use aws_lc_rs::{
    digest::{SHA256, digest},
    rand,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http::StatusCode;
use secrecy::{ExposeSecret, SecretString};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::time::{Instant, sleep, timeout_at};
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{Error, open_default, terminal};

const PAIR_WINDOW: Duration = Duration::from_secs(300);
const SESSION_LIMIT: u64 = 8 * 60 * 60;
const MAX_RESPONSE: usize = 4096;

pub(super) struct Session {
    pub(super) token: SecretString,
    pub(super) until: Instant,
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

pub(super) async fn pair(
    console: &Url,
    ca_file: Option<&Path>,
    device_id: &str,
    manual_pairing: bool,
) -> Result<Session, Error> {
    let client = client(ca_file)?;
    let verifier = random_secret::<32>()?;
    let challenge = URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.expose_secret().as_bytes()));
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
    terminal(format_args!(
        "Device {device_id}\nCompare this code in Sinete: {}\n{}",
        pair.user_code, verify
    ))?;
    if manual_pairing || open_default(&verify).is_err() {
        terminal(format_args!(
            "Open the address above in the browser that holds your company session."
        ))?;
    }
    let payload = Redeem {
        pair_id: pair.pair_id,
        verifier: verifier.expose_secret(),
    };
    timeout_at(until, redeem(&client, token, &payload))
        .await
        .map_err(|_| Error::PairExpired)?
}

async fn redeem(
    client: &reqwest::Client,
    url: Url,
    payload: &Redeem<'_>,
) -> Result<Session, Error> {
    loop {
        sleep(Duration::from_secs(2)).await;
        let response = client
            .post(url.clone())
            .json(payload)
            .send()
            .await
            .map_err(|_| Error::PairService)?;
        match response.status() {
            StatusCode::ACCEPTED => {}
            StatusCode::OK => return session(read_json(response).await?),
            StatusCode::TOO_MANY_REQUESTS => sleep(Duration::from_secs(5)).await,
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
        .strip_prefix("sat1.")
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
        token: issued.token,
        until: Instant::now() + Duration::from_secs(remaining),
    })
}

fn client(ca_file: Option<&Path>) -> Result<reqwest::Client, Error> {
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
        let token = format!("sat1.{encoded}");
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
