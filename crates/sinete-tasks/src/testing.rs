//! Test doubles: a local TSA responder, and in-process fake S3 and OTLP
//! servers over plain HTTP on loopback.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::too_many_lines,
    clippy::redundant_closure_for_method_calls
)]

use std::collections::HashMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use aws_lc_rs::digest;
use aws_lc_rs::signature::EcdsaKeyPair;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use bytes::Bytes;
use cms::cert::{CertificateChoices, IssuerAndSerialNumber};
use cms::content_info::{CmsVersion, ContentInfo};
use cms::signed_data::{
    CertificateSet, EncapsulatedContentInfo, SignedData, SignerIdentifier, SignerInfo, SignerInfos,
};
use der::asn1::{Any, ObjectIdentifier as Oid, OctetString, SetOfVec, Uint};
use der::{Decode, Encode, Tag};
use http::{HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use prost::Message as _;
use secrecy::SecretString;
use sinete_core::tsa::{
    Accuracy, MessageImprint, PkiStatusInfo, TimeStampReq, TimeStampResp, TstInfo,
};
use spki::AlgorithmIdentifierOwned;
use x509_cert::Certificate;

use crate::otlp;
use crate::s3::sigv4;

const SHA256: Oid = Oid::new_unwrap("2.16.840.1.101.3.4.2.1");
const ECDSA_SHA256: Oid = Oid::new_unwrap("1.2.840.10045.4.3.2");

/// A `TimeStampResp` granting `req_der`, signed by `key` / `cert_der`.
pub(crate) fn timestamp_response(key: &EcdsaKeyPair, cert_der: &[u8], req_der: &[u8]) -> Vec<u8> {
    let req = TimeStampReq::from_der(req_der).unwrap();
    let cert = Certificate::from_der(cert_der).unwrap();
    let now = time::OffsetDateTime::now_utc();
    let gen_time = format!(
        "{:04}{:02}{:02}{:02}{:02}{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );
    let tst = TstInfo {
        version: 1,
        policy: Oid::new_unwrap("1.3.6.1.4.1.99999.1"),
        message_imprint: MessageImprint {
            hash_algorithm: AlgorithmIdentifierOwned {
                oid: SHA256,
                parameters: None,
            },
            hashed_message: req.message_imprint.hashed_message.clone(),
        },
        serial_number: Uint::new(&now.unix_timestamp_nanos().to_be_bytes()[8..]).unwrap(),
        gen_time: Any::new(Tag::GeneralizedTime, gen_time.as_bytes()).unwrap(),
        accuracy: Some(Accuracy {
            seconds: Some(1),
            millis: None,
            micros: None,
        }),
        ordering: false,
        nonce: req.nonce.clone(),
        tsa: None,
        extensions: None,
    };
    let tst_der = tst.to_der().unwrap();
    let md = digest::digest(&digest::SHA256, &tst_der);
    let attr = |oid: Oid, value: Any| x509_cert::attr::Attribute {
        oid,
        values: SetOfVec::try_from(vec![value]).unwrap(),
    };
    let attrs = SetOfVec::try_from(vec![
        attr(
            Oid::new_unwrap("1.2.840.113549.1.9.3"),
            Any::encode_from(&Oid::new_unwrap("1.2.840.113549.1.9.16.1.4")).unwrap(),
        ),
        attr(
            Oid::new_unwrap("1.2.840.113549.1.9.4"),
            Any::encode_from(&OctetString::new(md.as_ref()).unwrap()).unwrap(),
        ),
    ])
    .unwrap();
    let sig = key
        .sign(
            &aws_lc_rs::rand::SystemRandom::new(),
            &attrs.to_der().unwrap(),
        )
        .unwrap();
    let tbs = cert.tbs_certificate();
    let signer = SignerInfo {
        version: CmsVersion::V1,
        sid: SignerIdentifier::IssuerAndSerialNumber(IssuerAndSerialNumber {
            issuer: tbs.issuer().clone(),
            serial_number: tbs.serial_number().clone(),
        }),
        digest_alg: AlgorithmIdentifierOwned {
            oid: SHA256,
            parameters: None,
        },
        signed_attrs: Some(attrs),
        signature_algorithm: AlgorithmIdentifierOwned {
            oid: ECDSA_SHA256,
            parameters: None,
        },
        signature: OctetString::new(sig.as_ref()).unwrap(),
        unsigned_attrs: None,
    };
    let sd = SignedData {
        version: CmsVersion::V3,
        digest_algorithms: SetOfVec::try_from(vec![AlgorithmIdentifierOwned {
            oid: SHA256,
            parameters: None,
        }])
        .unwrap(),
        encap_content_info: EncapsulatedContentInfo {
            econtent_type: Oid::new_unwrap("1.2.840.113549.1.9.16.1.4"),
            econtent: Some(Any::encode_from(&OctetString::new(tst_der).unwrap()).unwrap()),
        },
        certificates: Some(
            CertificateSet::try_from(vec![CertificateChoices::Certificate(cert.clone())]).unwrap(),
        ),
        crls: None,
        signer_infos: SignerInfos::try_from(vec![signer]).unwrap(),
    };
    let token = ContentInfo {
        content_type: Oid::new_unwrap("1.2.840.113549.1.7.2"),
        content: Any::encode_from(&sd).unwrap(),
    }
    .to_der()
    .unwrap();
    TimeStampResp {
        status: PkiStatusInfo {
            status: 0,
            status_string: None,
            fail_info: None,
        },
        time_stamp_token: Some(Any::from_der(&token).unwrap()),
    }
    .to_der()
    .unwrap()
}

type Handler = Arc<dyn Fn(Request<Bytes>) -> Response<Bytes> + Send + Sync>;

/// Serves `handler` on a loopback port over plain HTTP/1.1.
pub(crate) async fn serve(handler: Handler) -> SocketAddr {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let handler = handler.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let handler = handler.clone();
                    async move {
                        let (parts, body) = req.into_parts();
                        let body = body
                            .collect()
                            .await
                            .map(|b| b.to_bytes())
                            .unwrap_or_default();
                        let resp = handler(Request::from_parts(parts, body));
                        Ok::<_, Infallible>(resp.map(Full::new))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    addr
}

fn respond(status: StatusCode, body: impl Into<Bytes>) -> Response<Bytes> {
    let mut r = Response::new(body.into());
    *r.status_mut() = status;
    r
}

/// A stored object.
#[derive(Clone, Debug)]
pub(crate) struct StoredObject {
    pub(crate) body: Bytes,
    pub(crate) headers: HeaderMap,
}

/// State of the fake S3.
#[derive(Debug, Default)]
pub(crate) struct FakeS3State {
    pub(crate) object_lock: bool,
    pub(crate) objects: HashMap<String, StoredObject>,
    /// Number of upcoming PUTs to fail with 503.
    pub(crate) fail_puts: u32,
    pub(crate) rejected: u32,
}

/// A fake S3 that verifies `SigV4` (with [`sigv4::verify`], itself checked
/// against the AWS examples), the payload hash, the SHA-256 checksum and
/// the Object Lock headers.
pub(crate) async fn fake_s3(
    secret: &str,
    object_lock: bool,
) -> (SocketAddr, Arc<Mutex<FakeS3State>>) {
    let state = Arc::new(Mutex::new(FakeS3State {
        object_lock,
        ..FakeS3State::default()
    }));
    let secret = SecretString::from(secret.to_owned());
    let st = state.clone();
    let handler: Handler = Arc::new(move |req: Request<Bytes>| {
        let mut s = st.lock().unwrap();
        if sigv4::verify(req.method(), req.uri(), req.headers(), &secret).is_err() {
            return reject(&mut s, StatusCode::FORBIDDEN, "SignatureDoesNotMatch");
        }
        let header = |n: &str| {
            req.headers()
                .get(n)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
        };
        let body_sha = sigv4::sha256_hex(req.body());
        if header("x-amz-content-sha256") != body_sha {
            return reject(&mut s, StatusCode::BAD_REQUEST, "XAmzContentSHA256Mismatch");
        }
        let path = req.uri().path().to_owned();
        match (req.method().clone(), req.uri().query()) {
            (Method::GET, Some(q)) if q.starts_with("object-lock") => {
                if s.object_lock {
                    respond(
                        StatusCode::OK,
                        "<ObjectLockConfiguration>\n  <ObjectLockEnabled>Enabled</ObjectLockEnabled>\n</ObjectLockConfiguration>",
                    )
                } else {
                    reject(
                        &mut s,
                        StatusCode::NOT_FOUND,
                        "ObjectLockConfigurationNotFoundError",
                    )
                }
            }
            (Method::PUT, None) => {
                let sha = digest::digest(&digest::SHA256, req.body());
                if header("x-amz-checksum-sha256") != B64.encode(sha.as_ref()) {
                    return reject(&mut s, StatusCode::BAD_REQUEST, "BadDigest");
                }
                if header("x-amz-object-lock-mode") != "COMPLIANCE"
                    || header("x-amz-object-lock-retain-until-date").is_empty()
                {
                    return reject(&mut s, StatusCode::BAD_REQUEST, "InvalidRequest");
                }
                if s.fail_puts > 0 {
                    s.fail_puts -= 1;
                    return respond(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "<Error><Code>SlowDown</Code></Error>",
                    );
                }
                let version = format!("v{}", s.objects.len() + 1);
                s.objects.insert(
                    path,
                    StoredObject {
                        body: req.body().clone(),
                        headers: req.headers().clone(),
                    },
                );
                let mut r = respond(StatusCode::OK, "");
                r.headers_mut()
                    .insert("x-amz-version-id", version.parse().unwrap());
                r.headers_mut().insert(
                    "x-amz-checksum-sha256",
                    B64.encode(sha.as_ref()).parse().unwrap(),
                );
                r
            }
            _ => reject(&mut s, StatusCode::NOT_IMPLEMENTED, "NotImplemented"),
        }
    });
    (serve(handler).await, state)
}

fn reject(s: &mut FakeS3State, status: StatusCode, code: &str) -> Response<Bytes> {
    s.rejected += 1;
    respond(status, format!("<Error><Code>{code}</Code></Error>"))
}

/// State of the fake OTLP receiver.
#[derive(Default)]
pub(crate) struct FakeOtlpState {
    pub(crate) requests: Vec<otlp::ExportLogsServiceRequest>,
    /// Status to answer with (200 if unset).
    pub(crate) status: Option<StatusCode>,
    /// Records to report as rejected in a 200 answer.
    pub(crate) reject: i64,
    /// Header that must be present (name, value).
    pub(crate) require_header: Option<(String, String)>,
}

/// A fake OTLP/HTTP logs receiver.
pub(crate) async fn fake_otlp() -> (SocketAddr, Arc<Mutex<FakeOtlpState>>) {
    let state = Arc::new(Mutex::new(FakeOtlpState::default()));
    let st = state.clone();
    let handler: Handler = Arc::new(move |req: Request<Bytes>| {
        let mut s = st.lock().unwrap();
        if req.uri().path() != "/v1/logs"
            || req.method() != Method::POST
            || req.headers().get("content-type").map(|v| v.as_bytes())
                != Some(b"application/x-protobuf".as_slice())
        {
            return respond(StatusCode::NOT_FOUND, "");
        }
        if let Some((k, v)) = &s.require_header
            && req.headers().get(k.as_str()).map(|h| h.as_bytes()) != Some(v.as_bytes())
        {
            return respond(StatusCode::UNAUTHORIZED, "");
        }
        if let Some(status) = s.status {
            return respond(status, "");
        }
        let Ok(decoded) = otlp::ExportLogsServiceRequest::decode(req.body().clone()) else {
            return respond(StatusCode::BAD_REQUEST, "");
        };
        s.requests.push(decoded);
        let resp = otlp::ExportLogsServiceResponse {
            partial_success: (s.reject > 0).then(|| otlp::ExportLogsPartialSuccess {
                rejected_log_records: s.reject,
                error_message: "rejected".into(),
            }),
        };
        respond(StatusCode::OK, resp.encode_to_vec())
    });
    (serve(handler).await, state)
}

/// A fake TSA over HTTP answering with `tsa`.
pub(crate) async fn fake_tsa(tsa: Arc<crate::verify::tests::TestTsa>) -> SocketAddr {
    let handler: Handler = Arc::new(move |req: Request<Bytes>| {
        if req.headers().get("content-type").map(|v| v.as_bytes())
            != Some(b"application/timestamp-query".as_slice())
        {
            return respond(StatusCode::UNSUPPORTED_MEDIA_TYPE, "");
        }
        let mut r = respond(StatusCode::OK, tsa.respond(req.body()));
        r.headers_mut().insert(
            "content-type",
            "application/timestamp-reply".parse().unwrap(),
        );
        r
    });
    serve(handler).await
}
