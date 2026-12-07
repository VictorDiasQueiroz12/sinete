use serde::Deserialize;

use crate::auth::AuthError;

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Confirmation {
    #[default]
    ProviderSession,
    VerifiedMfa,
}

impl Confirmation {
    pub(super) fn value(self) -> &'static str {
        match self {
            Self::ProviderSession => "provider_session",
            Self::VerifiedMfa => "verified_mfa",
        }
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::ProviderSession => "Sessão SSO ativa",
            Self::VerifiedMfa => "MFA recente do próprio usuário",
        }
    }
}

impl TryFrom<String> for Confirmation {
    type Error = AuthError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        match value.as_str() {
            "provider_session" => Ok(Self::ProviderSession),
            "verified_mfa" => Ok(Self::VerifiedMfa),
            _ => Err(AuthError::Data),
        }
    }
}
