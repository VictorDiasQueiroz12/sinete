use http::StatusCode;
use sinete_packs::apps::CertificateId;

use super::block::BlockReason;
use super::server::State;
use super::tunnel::Tunnel;
use crate::signer::{AllowedCertificate, SignError};
/// How a tunnel authenticates to the portal.
#[derive(Clone, Debug)]
pub(super) enum ClientCertificate {
    /// Without a client certificate (by design, not by failure).
    Without,
    /// With this vault certificate.
    With(CertificateId),
}

impl ClientCertificate {
    fn id(&self) -> Option<CertificateId> {
        match self {
            Self::Without => None,
            Self::With(id) => Some(id.clone()),
        }
    }
}

impl From<Option<CertificateId>> for ClientCertificate {
    fn from(id: Option<CertificateId>) -> Self {
        id.map_or(Self::Without, Self::With)
    }
}
/// The client certificate for a request.
pub(super) enum Resolution {
    /// Forward, authenticating with this certificate (or none).
    Use(Option<CertificateId>),
    /// Several certificates and no choice yet: show the chooser.
    Choose(Vec<AllowedCertificate>),
    /// Refuse with this page.
    Block(BlockReason, StatusCode),
}

pub(super) fn vault_block(error: SignError) -> (BlockReason, StatusCode) {
    match error {
        SignError::Denied(denial) => (BlockReason::Denied(denial), StatusCode::FORBIDDEN),
        SignError::SessionRejected => (BlockReason::SessionInvalid, StatusCode::FORBIDDEN),
        SignError::AssuranceRequired => (BlockReason::AssuranceRequired, StatusCode::FORBIDDEN),
        SignError::DeviceNotReleased => (BlockReason::DeviceNotReleased, StatusCode::FORBIDDEN),
        SignError::UnknownCertificate => (BlockReason::NoCertificate, StatusCode::FORBIDDEN),
        e => {
            tracing::warn!(error = %e, "vault unavailable");
            (
                BlockReason::VaultUnavailable,
                StatusCode::SERVICE_UNAVAILABLE,
            )
        }
    }
}

/// The vault's list for this tunnel, filtered by the application's pin.
pub(super) async fn allowed(
    state: &State,
    tunnel: &Tunnel,
) -> Result<Vec<AllowedCertificate>, SignError> {
    let mut cached = tunnel.allowed.lock().await;
    let list = if let Some(list) = cached.as_ref() {
        list.clone()
    } else {
        let list = tokio::time::timeout(
            state.sign_timeout,
            state.deps.signer.allowed_certificates(&tunnel.context),
        )
        .await
        .map_err(|_| SignError::Timeout)??;
        *cached = Some(list.clone());
        list
    };
    Ok(match &tunnel.app.certificate {
        Some(pin) => list.into_iter().filter(|c| &c.id == pin).collect(),
        None => list,
    })
}

pub(super) async fn resolve_certificate(state: &State, tunnel: &Tunnel) -> Resolution {
    if !tunnel.app.listed || tunnel.app.passthrough_for.is_some() {
        // Observation of an unlisted host, or a third-party resource of an
        // application: the vault is never asked.
        return Resolution::Use(None);
    }
    let mut resolved = tunnel.certificate.lock().await;
    if let Some(certificate) = resolved.as_ref() {
        return Resolution::Use(certificate.id());
    }
    let list = match allowed(state, tunnel).await {
        Ok(list) => list,
        Err(e) => {
            let (reason, code) = vault_block(e);
            return Resolution::Block(reason, code);
        }
    };
    let choice = match list.as_slice() {
        [] if tunnel.app.observation => None,
        [] => {
            return Resolution::Block(BlockReason::NoCertificate, StatusCode::FORBIDDEN);
        }
        [only] => Some(only.id.clone()),
        _ => match state.choices.chosen(&tunnel.choice_key()) {
            Some(chosen) if list.iter().any(|c| c.id == chosen) => Some(chosen),
            _ => return Resolution::Choose(list),
        },
    };
    *resolved = Some(ClientCertificate::from(choice.clone()));
    Resolution::Use(choice)
}
