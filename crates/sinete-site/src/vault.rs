//! The console's only call into the vault: `ApplySignedChange`.
//!
//! [`VaultClient`] is what the approval flow depends on. [`GrpcVault`]
//! speaks the `sinete.Vault` service over any tonic transport the caller
//! builds (the binary passes a `tonic::transport::Channel` with mTLS);
//! [`NoVault`] refuses (no vault configured) and [`RecordingVault`] is a
//! test double.

use std::sync::Mutex;

use sinete_proto::sinete::vault_client::VaultClient as ProtoClient;
use sinete_proto::sinete::{ApplySignedChangeRequest, WebAuthnAssertion};
use tonic::codegen::{Body, Bytes, StdError};

use crate::approvals::SignedApproval;
use crate::primitives::BoxFuture;
use crate::webauthn;

/// What the vault answered to an applied change.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Applied {
    /// Policy version after the change.
    pub policy_version: u64,
    /// Position of the vault's ledger entry.
    pub ledger_seq: u64,
}

/// The vault did not apply the change. The message is operator-facing and
/// free of secrets (it is shown to administrators and stored).
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum VaultError {
    /// The vault could not be reached or failed; retrying may work.
    #[error("vault unavailable: {0}")]
    Unavailable(String),
    /// The vault refused the change (bad signature, quorum not met, invalid
    /// change); retrying will not help.
    #[error("vault refused the change: {0}")]
    Rejected(String),
}

/// Applies signed changes in the vault.
pub trait VaultClient: Send + Sync {
    /// Sends the canonical change bytes and the approvers' assertions.
    fn apply_signed_change(
        &self,
        change: Vec<u8>,
        approvals: Vec<SignedApproval>,
    ) -> BoxFuture<'_, Result<Applied, VaultError>>;
}

fn to_proto(approvals: Vec<SignedApproval>) -> Vec<WebAuthnAssertion> {
    approvals
        .into_iter()
        .map(|a| WebAuthnAssertion {
            credential_id: webauthn::b64(&a.assertion.credential_id),
            authenticator_data: a.assertion.authenticator_data,
            client_data_json: a.assertion.client_data_json,
            signature: a.assertion.signature,
        })
        .collect()
}

/// [`VaultClient`] over gRPC.
pub struct GrpcVault<T> {
    client: ProtoClient<T>,
}

impl<T> GrpcVault<T>
where
    T: tonic::client::GrpcService<tonic::body::Body> + Clone + Send + Sync + 'static,
    T::Future: Send,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    /// A client over `transport` (for example a `tonic::transport::Channel`
    /// configured with the console's mTLS identity and the vault's CA).
    pub fn new(transport: T) -> Self {
        Self {
            client: ProtoClient::new(transport),
        }
    }
}

impl<T> VaultClient for GrpcVault<T>
where
    T: tonic::client::GrpcService<tonic::body::Body> + Clone + Send + Sync + 'static,
    T::Future: Send,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    fn apply_signed_change(
        &self,
        change: Vec<u8>,
        approvals: Vec<SignedApproval>,
    ) -> BoxFuture<'_, Result<Applied, VaultError>> {
        let mut client = self.client.clone();
        Box::pin(async move {
            let request = ApplySignedChangeRequest {
                change,
                approvals: to_proto(approvals),
            };
            match client.apply_signed_change(request).await {
                Ok(res) => {
                    let res = res.into_inner();
                    Ok(Applied {
                        policy_version: res.policy_version,
                        ledger_seq: res.ledger_seq,
                    })
                }
                Err(status) => {
                    let message: String = status.message().chars().take(200).collect();
                    match status.code() {
                        tonic::Code::InvalidArgument
                        | tonic::Code::PermissionDenied
                        | tonic::Code::FailedPrecondition
                        | tonic::Code::Unauthenticated
                        | tonic::Code::AlreadyExists => Err(VaultError::Rejected(message)),
                        _ => Err(VaultError::Unavailable(format!("{:?}", status.code()))),
                    }
                }
            }
        })
    }
}

/// Refuses every change: no vault configured.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoVault;

impl VaultClient for NoVault {
    fn apply_signed_change(
        &self,
        _change: Vec<u8>,
        _approvals: Vec<SignedApproval>,
    ) -> BoxFuture<'_, Result<Applied, VaultError>> {
        Box::pin(async { Err(VaultError::Unavailable("no vault configured".to_owned())) })
    }
}

/// Test double: records what it receives and answers with a fixed result.
pub struct RecordingVault {
    answer: Result<Applied, VaultError>,
    calls: Mutex<Vec<(Vec<u8>, Vec<SignedApproval>)>>,
}

impl RecordingVault {
    /// Answers every call with `answer`.
    #[must_use]
    pub fn new(answer: Result<Applied, VaultError>) -> Self {
        Self {
            answer,
            calls: Mutex::new(Vec::new()),
        }
    }

    /// The calls received: (change, approvals).
    #[must_use]
    pub fn calls(&self) -> Vec<(Vec<u8>, Vec<SignedApproval>)> {
        self.calls.lock().map(|c| c.clone()).unwrap_or_default()
    }
}

impl VaultClient for RecordingVault {
    fn apply_signed_change(
        &self,
        change: Vec<u8>,
        approvals: Vec<SignedApproval>,
    ) -> BoxFuture<'_, Result<Applied, VaultError>> {
        if let Ok(mut calls) = self.calls.lock() {
            calls.push((change, approvals));
        }
        let answer = self.answer.clone();
        Box::pin(async move { answer })
    }
}
