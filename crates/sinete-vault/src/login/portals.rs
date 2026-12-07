//! Which portals "open portal" offers a person on a computer (plan 0005,
//! section 4.6).
//!
//! The answer to `POST /agent/portals`. It is read-only and writes no ledger
//! event. The caller presents the agent session token and the device id; the
//! Vault checks them with `custody.agent_session`, the same function it applies
//! at every signature, so a token only works for the device it was issued to.
//!
//! - A device an administrator did not release gets `released: false` and no
//!   portals. The person cannot act on the difference between "not released"
//!   and "no rule names you", so the agent shows the same screen for both.
//! - A released device gets the applications of the Vault's pack for which the
//!   person has at least one published usage rule whose certificate still
//!   exists, in the pack's order.
//!
//! What names the portals is the rule the administrators already publish, and
//! what releases the computer is the administrator's release: no new
//! per-portal setting exists.

use aws_lc_rs::digest;
use sinete_packs::vault_hosts::PortalHosts;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use super::pairing::{self, PairingError, TOKEN_PREFIX};

/// Most portals one answer lists.
pub(crate) const MAX_PORTALS: usize = 64;
/// Longest portal id on the wire.
const MAX_ID: usize = 64;
/// Most characters of a portal name.
const MAX_NAME: usize = 128;

/// One portal the agent may offer.
pub(crate) struct Portal {
    /// The application id, such as `br/ecac`.
    pub(crate) id: String,
    /// The name a person sees.
    pub(crate) name: String,
    /// Where it opens: `https://<first host>/`.
    pub(crate) url: String,
}

/// What a token and a device id come to.
pub(crate) enum Access {
    /// A live session on a released device.
    Released {
        /// The person the session belongs to.
        user: Uuid,
        /// Their organization.
        organization: Uuid,
    },
    /// A live session on a device nobody released yet.
    NotReleased,
    /// Anything else: an unknown, expired or revoked token, another device's
    /// token, a disabled person, a revoked device. Never says which.
    Invalid,
}

/// Checks `token` for `device`.
///
/// # Errors
/// Storage errors.
pub(crate) async fn access(
    tx: &mut Transaction<'_, Postgres>,
    token: &str,
    device: &str,
) -> Result<Access, PairingError> {
    if !well_formed(token) || !pairing::valid_device_id(device) {
        return Ok(Access::Invalid);
    }
    let hash = digest::digest(&digest::SHA256, token.as_bytes());
    let session: Option<(Uuid, Uuid)> =
        sqlx::query_as("SELECT user_id, organization_id FROM custody.agent_session($1, $2)")
            .bind(hash.as_ref())
            .bind(device)
            .fetch_optional(&mut **tx)
            .await?;
    if let Some((user, organization)) = session {
        return Ok(Access::Released { user, organization });
    }
    let refusal: Option<String> =
        sqlx::query_scalar("SELECT custody.agent_session_refusal($1, $2)")
            .bind(hash.as_ref())
            .bind(device)
            .fetch_one(&mut **tx)
            .await?;
    Ok(match refusal.as_deref() {
        Some("device_not_released") => Access::NotReleased,
        _ => Access::Invalid,
    })
}

/// The portals `user` may open: the pack's applications with a published usage
/// rule for them.
///
/// # Errors
/// Storage errors.
pub(crate) async fn allowed(
    tx: &mut Transaction<'_, Postgres>,
    organization: Uuid,
    user: Uuid,
    pack: &PortalHosts,
) -> Result<Vec<Portal>, PairingError> {
    let ids: Vec<String> = pack
        .applications()
        .iter()
        .map(|application| application.id.clone())
        .collect();
    let with_rule: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT g.application_id
         FROM custody.a1_usage_grants AS g
         JOIN custody.vault_a1_inventory AS c
           ON c.organization_id = g.organization_id AND c.id = g.certificate_id
          AND c.version_id = g.version_id
         WHERE g.organization_id = $1 AND g.user_id = $2
           AND g.active AND g.revision > 0 AND g.application_id = ANY($3)",
    )
    .bind(organization)
    .bind(user)
    .bind(&ids)
    .fetch_all(&mut **tx)
    .await?;
    Ok(pack
        .applications()
        .iter()
        .filter(|application| with_rule.contains(&application.id))
        .filter_map(|application| {
            Portal::wire(&application.id, &application.name, &application.host)
        })
        .take(MAX_PORTALS)
        .collect())
}

impl Portal {
    /// The portal as the agent receives it, or `None` for an application whose
    /// id, name or host does not fit the wire's limits (it is then left out
    /// rather than sent in a shape the agent refuses).
    ///
    /// The wire id allows `[A-Za-z0-9._-]` only, and an application id has
    /// `/` between its parts, which the wire cannot carry: the id is sent with
    /// each `/` as `.`. No application id holds a `.`, so it stays unique.
    fn wire(id: &str, name: &str, host: &str) -> Option<Self> {
        let id = id.replace('/', ".");
        let id_ok = (1..=MAX_ID).contains(&id.len())
            && id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
        let name_ok = !name.trim().is_empty()
            && name.chars().count() <= MAX_NAME
            && !name.chars().any(char::is_control);
        let url = format!("https://{host}/");
        let url_ok = url::Url::parse(&url).is_ok_and(|parsed| {
            parsed.scheme() == "https" && parsed.host_str() == Some(host) && parsed.as_str() == url
        });
        (id_ok && name_ok && url_ok).then(|| Self {
            id,
            name: name.to_owned(),
            url,
        })
    }
}

/// The shape of a token: the `sat.` prefix and 43 characters of base64url.
fn well_formed(token: &str) -> bool {
    token.strip_prefix(TOKEN_PREFIX).is_some_and(|rest| {
        rest.len() == 43
            && rest
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "test code")]

    use super::*;

    #[test]
    fn a_portal_goes_on_the_wire_with_a_safe_id_name_and_https_url() {
        let portal = Portal::wire(
            "br/ecac",
            "e-CAC (Receita Federal)",
            "cav.receita.fazenda.gov.br",
        )
        .unwrap();
        assert_eq!(portal.id, "br.ecac");
        assert_eq!(portal.url, "https://cav.receita.fazenda.gov.br/");
        assert!(Portal::wire("br/ecac", "", "a.example.test").is_none());
        assert!(Portal::wire("br/ecac", "bad\nname", "a.example.test").is_none());
        assert!(Portal::wire("br/ecac", &"x".repeat(129), "a.example.test").is_none());
        assert!(Portal::wire(&"a".repeat(65), "Name", "a.example.test").is_none());
        assert!(Portal::wire("br/ecac", "Name", "a.example.test/x").is_none());
    }

    #[test]
    fn a_token_is_the_prefix_and_43_url_safe_characters() {
        let body = "A".repeat(43);
        assert!(well_formed(&format!("sat.{body}")));
        for bad in [
            String::new(),
            body.clone(),
            format!("sat.{}", &body[..42]),
            format!("sat.{body}A"),
            format!("sat.{}=", &body[..42]),
            format!("xat.{body}"),
        ] {
            assert!(!well_formed(&bad), "{bad}");
        }
    }
}
