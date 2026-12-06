use std::sync::Arc;

use axum::{
    Json, Router,
    extract::{Path, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use maud::{Markup, html};
use secrecy::ExposeSecret;
use serde::{Deserialize, Serialize};
use sinete_core::audit::EventKind;
use sqlx::{Postgres, Transaction};
use uuid::Uuid;

use crate::{
    auth::{AuthError, new_proof, proof_hash},
    http::{Console, ConsoleState, require_admin},
    store::{Session, audit, user_event},
    ui::{self, WorkspacePage},
};

const LABEL_LIMIT: usize = 120;
const REFERENCE_LIMIT: usize = 240;

pub(crate) fn routes() -> Router<Arc<Console>> {
    Router::new()
        .route("/certificates", get(index))
        .route("/certificates/a1/grant", post(a1_grant))
        .route("/certificates/a3", post(a3_create))
        .route("/certificates/a3/{id}/update", post(a3_update))
        .route("/certificates/a3/{id}/delete", post(a3_delete))
        .route("/assets/inventory.css", get(stylesheet))
        .route("/assets/inventory.js", get(script))
}

#[derive(sqlx::FromRow)]
struct A1Record {
    id: Uuid,
    label: String,
    version_id: Uuid,
    fingerprint: String,
    has_published_rule: bool,
}

#[derive(sqlx::FromRow)]
struct A3Record {
    id: Uuid,
    label: String,
    reference: String,
    revision: String,
}

async fn index(State(state): ConsoleState, headers: HeaderMap) -> Result<Response, AuthError> {
    let mut tx = state.pool.begin().await?;
    let session = require_admin(&state, &headers, &mut tx).await?;
    let a1 = sqlx::query_as::<_, A1Record>(
        "SELECT i.id, i.label, i.version_id, i.fingerprint, EXISTS (
             SELECT 1 FROM custody.a1_usage_grants g
             WHERE g.organization_id = i.organization_id AND g.certificate_id = i.id
               AND g.version_id = i.version_id AND g.active
         ) AS has_published_rule FROM custody.vault_a1_inventory i
         WHERE i.organization_id = $1 ORDER BY i.updated_at DESC, i.id",
    )
    .bind(session.organization_id)
    .fetch_all(&mut *tx)
    .await?;
    let a3 = sqlx::query_as::<_, A3Record>(
        "SELECT id, label, reference, extract(epoch FROM updated_at)::text AS revision
         FROM custody.console_a3_inventory WHERE organization_id = $1 ORDER BY updated_at DESC, id",
    )
    .bind(session.organization_id)
    .fetch_all(&mut *tx)
    .await?;
    tx.commit().await?;

    Ok(ui::workspace(
        &session,
        WorkspacePage::Certificates,
        &page(
            &a1,
            &a3,
            state.vault_origin.as_deref(),
            state.custody_gateway.is_some(),
        ),
    )
    .into_response())
}

#[derive(Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum A1Grant {
    Create {
        label: String,
    },
    Update {
        id: Uuid,
        version_id: Uuid,
        label: String,
    },
    Delete {
        id: Uuid,
        version_id: Uuid,
    },
}

#[derive(Serialize)]
struct Grant<'a> {
    grant: &'a str,
}

async fn a1_grant(
    State(state): ConsoleState,
    headers: HeaderMap,
    Json(request): Json<A1Grant>,
) -> Result<Response, AuthError> {
    let mut tx = state.pool.begin().await?;
    let session = require_admin(&state, &headers, &mut tx).await?;
    if state.vault_origin.is_none() {
        return Err(AuthError::Forbidden);
    }
    let (operation, id, version_id, label) = match request {
        A1Grant::Create { label } => ("create", None, None, Some(field(&label, LABEL_LIMIT)?)),
        A1Grant::Update {
            id,
            version_id,
            label,
        } => (
            "update",
            Some(id),
            Some(version_id),
            Some(field(&label, LABEL_LIMIT)?),
        ),
        A1Grant::Delete { id, version_id } => ("delete", Some(id), Some(version_id), None),
    };
    if let Some(id) = id {
        let current = sqlx::query_scalar::<_, Uuid>(
            "SELECT version_id FROM custody.vault_a1_inventory WHERE organization_id = $1 AND id = $2",
        )
        .bind(session.organization_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
        if current.is_none() || current != version_id {
            return Err(AuthError::Conflict);
        }
    }

    let proof = new_proof()?;
    let issuer = if session.oidc_registration.is_some() {
        Some(state.oidc.as_ref().ok_or(AuthError::Unauthorized)?.issuer())
    } else {
        None
    };
    let inserted = sqlx::query(
        "INSERT INTO custody.vault_a1_grants
         (proof_hash, organization_id, actor_user_id, operation, certificate_id, version_id,
          label, expires_at, actor_session_id, actor_issuer)
         SELECT $1, $2, $3, $4, $5, $6, $7,
                LEAST(expires_at, oidc_privileged_until, clock_timestamp() + interval '60 seconds'),
                id, $9
         FROM custody.console_sessions
         WHERE id = $8 AND user_id = $3 AND expires_at > clock_timestamp()
           AND (oidc_registration IS NULL OR
                (oidc_admin_issued_at IS NOT NULL AND oidc_privileged_until > clock_timestamp()))",
    )
    .bind(proof_hash(proof.expose_secret())?)
    .bind(session.organization_id)
    .bind(session.user_id)
    .bind(operation)
    .bind(id)
    .bind(version_id)
    .bind(label)
    .bind(session.id)
    .bind(issuer)
    .execute(&mut *tx)
    .await?;
    if inserted.rows_affected() != 1 {
        return Err(AuthError::Unauthorized);
    }
    if let Some(gateway) = state
        .custody_gateway
        .as_ref()
        .filter(|_| operation == "delete")
    {
        // Vault can consume the grant only after this transaction commits.
        tx.commit().await?;
        let status = gateway.delete(&proof).await?;
        return Ok(status.into_response());
    }

    let response = (
        StatusCode::CREATED,
        Json(Grant {
            grant: proof.expose_secret(),
        }),
    )
        .into_response();
    if response.status() != StatusCode::CREATED {
        return Err(AuthError::Data);
    }
    tx.commit().await?;
    Ok(response)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct A3Metadata {
    label: String,
    reference: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct A3Update {
    label: String,
    reference: String,
    revision: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct A3Delete {
    revision: String,
}

fn field(value: &str, max: usize) -> Result<String, AuthError> {
    let value = value.trim();
    if value.is_empty() || value.chars().count() > max || value.chars().any(char::is_control) {
        return Err(AuthError::Input);
    }
    Ok(value.to_owned())
}

async fn a3_create(
    State(state): ConsoleState,
    headers: HeaderMap,
    Json(request): Json<A3Metadata>,
) -> Result<StatusCode, AuthError> {
    let mut tx = state.pool.begin().await?;
    let session = require_admin(&state, &headers, &mut tx).await?;
    let id = Uuid::now_v7();
    sqlx::query(
        "INSERT INTO custody.console_a3_inventory (id, organization_id, label, reference)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(id)
    .bind(session.organization_id)
    .bind(field(&request.label, LABEL_LIMIT)?)
    .bind(field(&request.reference, REFERENCE_LIMIT)?)
    .execute(&mut *tx)
    .await?;
    finish_a3(tx, &session, id, "console.a3.registered").await
}

async fn a3_update(
    State(state): ConsoleState,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(request): Json<A3Update>,
) -> Result<StatusCode, AuthError> {
    let mut tx = state.pool.begin().await?;
    let session = require_admin(&state, &headers, &mut tx).await?;
    let updated = sqlx::query(
        "UPDATE custody.console_a3_inventory SET label = $1, reference = $2, updated_at = clock_timestamp()
         WHERE organization_id = $3 AND id = $4 AND extract(epoch FROM updated_at)::text = $5",
    )
    .bind(field(&request.label, LABEL_LIMIT)?)
    .bind(field(&request.reference, REFERENCE_LIMIT)?)
    .bind(session.organization_id)
    .bind(id)
    .bind(request.revision)
    .execute(&mut *tx)
    .await?;
    if updated.rows_affected() != 1 {
        return Err(AuthError::Conflict);
    }
    finish_a3(tx, &session, id, "console.a3.updated").await
}

async fn a3_delete(
    State(state): ConsoleState,
    headers: HeaderMap,
    Path(id): Path<Uuid>,
    Json(request): Json<A3Delete>,
) -> Result<StatusCode, AuthError> {
    let mut tx = state.pool.begin().await?;
    let session = require_admin(&state, &headers, &mut tx).await?;
    let deleted = sqlx::query(
        "DELETE FROM custody.console_a3_inventory
         WHERE organization_id = $1 AND id = $2 AND extract(epoch FROM updated_at)::text = $3",
    )
    .bind(session.organization_id)
    .bind(id)
    .bind(request.revision)
    .execute(&mut *tx)
    .await?;
    if deleted.rows_affected() != 1 {
        return Err(AuthError::Conflict);
    }
    finish_a3(tx, &session, id, "console.a3.deleted").await
}

async fn finish_a3(
    mut tx: Transaction<'_, Postgres>,
    session: &Session,
    id: Uuid,
    action: &'static str,
) -> Result<StatusCode, AuthError> {
    audit(
        &mut tx,
        &user_event(
            EventKind::RuleChanged,
            session.user_id,
            session.organization_id,
        )
        .with("action", action)
        .with("certificate_id", id.to_string()),
    )
    .await?;
    tx.commit().await?;
    Ok(StatusCode::NO_CONTENT)
}

fn page(
    a1: &[A1Record],
    a3: &[A3Record],
    vault_origin: Option<&str>,
    delete_via_console: bool,
) -> Markup {
    html! {
        div id="certificate-inventory" data-vault-origin=[vault_origin]
            data-a1-delete-via-console=[delete_via_console.then_some("true")] {
            section class="inventory-list" aria-labelledby="inventory-title" {
                header class="inventory-list-header" {
                    h2 id="inventory-title" { "Certificados cadastrados" }
                    div class="inventory-quick-actions" {
                        button class="primary-action" type="button" aria-haspopup="dialog"
                            aria-controls="a1-import-dialog" data-open-certificate-dialog="" { "Importar A1" }
                        button class="secondary-action" type="button" aria-haspopup="dialog"
                            aria-controls="a3-register-dialog" data-open-certificate-dialog="" { "Cadastrar A3" }
                    }
                }
                p class="inventory-feedback inventory-list-feedback" role="status" tabindex="-1" {}
                @if a1.is_empty() && a3.is_empty() {
                    p class="inventory-empty" { "Nenhum certificado cadastrado." }
                } @else {
                    ul class="inventory-records" {
                        @for record in a1 {
                            (a1_record(record, vault_origin.is_some()))
                        }
                        @for record in a3 {
                            (a3_record(record))
                        }
                    }
                }
            }
            dialog class="inventory-dialog" id="a1-import-dialog" aria-labelledby="a1-import-title"
                aria-describedby="a1-import-hint" {
                header class="inventory-dialog-header" {
                    h2 id="a1-import-title" { "Importar A1" }
                    (close_dialog_button())
                }
                @if vault_origin.is_some() {
                    p id="a1-import-hint" { "Envie o arquivo na janela do cofre. Depois da importação, o A1 ficará pendente de liberação." }
                    form class="inventory-form" method="post" data-certificate-operation="a1-create" {
                        (label_field("", true))
                        button class="primary-action console-card-action" type="submit" { "Abrir cofre para importar" }
                        (form_feedback())
                    }
                } @else {
                    p id="a1-import-hint" { "Configure o endereço de importação do cofre para enviar certificados A1." }
                }
            }
            dialog class="inventory-dialog" id="a3-register-dialog" aria-labelledby="a3-register-title"
                aria-describedby="a3-register-hint" {
                header class="inventory-dialog-header" {
                    h2 id="a3-register-title" { "Cadastrar A3" }
                    (close_dialog_button())
                }
                p id="a3-register-hint" { "Informe uma referência pública do token, cartão ou provedor. A chave permanece onde está." }
                form class="inventory-form" method="post" data-certificate-operation="a3-create" {
                    (a3_fields("", "", true))
                    button class="primary-action console-card-action" type="submit" { "Cadastrar A3" }
                    (form_feedback())
                }
            }
        }
    }
}

fn close_dialog_button() -> Markup {
    html! {
        button class="inventory-dialog-close" type="button" data-close-certificate-dialog="" { "Fechar" }
    }
}

fn form_feedback() -> Markup {
    html! { p class="inventory-feedback" role="status" tabindex="-1" {} }
}

fn label_field(value: &str, autofocus: bool) -> Markup {
    html! {
        label { "Nome do certificado" input name="label" autofocus[autofocus] required maxlength=(LABEL_LIMIT) value=(value); }
    }
}

fn a3_fields(label: &str, reference: &str, autofocus: bool) -> Markup {
    html! {
        (label_field(label, autofocus))
        label {
            "Referência do token, cartão ou provedor"
            input name="reference" required maxlength=(REFERENCE_LIMIT) value=(reference);
        }
    }
}

#[derive(Clone, Copy)]
enum CertificateKind {
    A1 { has_published_rule: bool },
    A3,
}

fn record_summary(kind: CertificateKind, label: &str, subtitle: &str) -> Markup {
    let (kind, state, state_class) = match kind {
        CertificateKind::A1 {
            has_published_rule: true,
        } => ("A1", "Com regra publicada", "inventory-state"),
        CertificateKind::A1 {
            has_published_rule: false,
        } => (
            "A1",
            "Pendente de liberação",
            "inventory-state inventory-state--staged",
        ),
        CertificateKind::A3 => ("A3", "Cadastrado", "inventory-state"),
    };
    html! {
        summary class="inventory-record-summary" {
            span class="inventory-type" { (kind) }
            span class="inventory-record-heading" {
                span class="inventory-record-title" { (label) }
                span class="inventory-record-subtitle" { (subtitle) }
            }
            span class=(state_class) { (state) }
            span class="inventory-details-label" { "Detalhes" }
        }
    }
}

/// The abbreviated SHA-256 fingerprint shown as an A1 record's subtitle.
pub(crate) fn short_fingerprint(fingerprint: &str) -> String {
    match (fingerprint.get(..12), fingerprint.get(56..)) {
        (Some(start), Some(end)) if !end.is_empty() => format!("SHA-256 {start}…{end}"),
        _ => format!("SHA-256 {fingerprint}"),
    }
}

fn a1_record(record: &A1Record, editable: bool) -> Markup {
    let fingerprint = &record.fingerprint;
    let short = short_fingerprint(fingerprint);
    html! {
        li class="inventory-record" {
            details class="inventory-entry" {
                (record_summary(CertificateKind::A1 { has_published_rule: record.has_published_rule }, &record.label, &short))
                div class="inventory-record-body" {
                    div class="inventory-metadata" {
                        h3 { "Impressão digital SHA-256" }
                        div class="inventory-fingerprint" {
                            code { (fingerprint) }
                            button type="button" class="inventory-copy" data-copy-fingerprint="" { "Copiar" }
                        }
                        (form_feedback())
                        p { "Cada regra define quem pode usar esta versão, em qual portal e se precisa confirmar a identidade." }
                        a class="secondary-action console-card-action"
                            href=(format!("/certificates/{}/usage", record.id)) { "Regras de uso" }
                    }
                    @if editable {
                        div class="inventory-editor" {
                            h3 { "Substituir A1" }
                            form class="inventory-form" method="post" data-certificate-operation="a1-update"
                                data-id=(record.id) data-version=(record.version_id) {
                                (label_field(&record.label, false))
                                button class="primary-action console-card-action" type="submit" { "Abrir cofre para substituir" }
                                (form_feedback())
                            }
                            form class="inventory-delete" method="post" data-certificate-operation="a1-delete"
                                data-id=(record.id) data-version=(record.version_id) {
                                button type="submit" { "Excluir A1" }
                                (form_feedback())
                            }
                        }
                    }
                }
            }
        }
    }
}

fn a3_record(record: &A3Record) -> Markup {
    html! {
        li class="inventory-record" {
            details class="inventory-entry" {
                (record_summary(CertificateKind::A3, &record.label, &record.reference))
                div class="inventory-record-body" {
                    div class="inventory-metadata" {
                        h3 { "Referência externa" }
                        p { (record.reference) }
                        p { "A chave permanece no dispositivo ou no provedor. O uso pelo Sinete está indisponível." }
                    }
                    div class="inventory-editor" {
                        h3 { "Editar cadastro A3" }
                        form class="inventory-form" method="post" data-certificate-operation="a3-update"
                            data-id=(record.id) data-revision=(record.revision) {
                            (a3_fields(&record.label, &record.reference, false))
                            button class="primary-action console-card-action" type="submit" { "Atualizar A3" }
                            (form_feedback())
                        }
                        form class="inventory-delete" method="post" data-certificate-operation="a3-delete"
                            data-id=(record.id) data-revision=(record.revision) {
                            button type="submit" { "Excluir A3" }
                            (form_feedback())
                        }
                    }
                }
            }
        }
    }
}

async fn stylesheet() -> ([(header::HeaderName, &'static str); 1], &'static str) {
    (
        [(header::CONTENT_TYPE, "text/css; charset=utf-8")],
        include_str!("inventory.css"),
    )
}

async fn script() -> ([(header::HeaderName, &'static str); 1], &'static str) {
    (
        [(header::CONTENT_TYPE, "text/javascript; charset=utf-8")],
        include_str!("inventory.js"),
    )
}

#[cfg(test)]
mod tests {
    use super::{A1Record, A3Record, page};
    use crate::ui::tests::assert_static_markup;
    use uuid::Uuid;

    #[test]
    fn certificate_labels_and_references_are_escaped_and_the_markup_is_static() {
        let script = "<script>alert(1)</script>\"&";
        let script_escaped = "&lt;script&gt;alert(1)&lt;/script&gt;&quot;&amp;";
        let breakout = "x\" onfocus=\"alert(1)";
        let breakout_escaped = "x&quot; onfocus=&quot;alert(1)";
        let html = page(
            &[A1Record {
                id: Uuid::nil(),
                label: script.to_owned(),
                version_id: Uuid::nil(),
                fingerprint: "ab".repeat(32),
                has_published_rule: true,
            }],
            &[A3Record {
                id: Uuid::nil(),
                label: breakout.to_owned(),
                reference: script.to_owned(),
                revision: "1".to_owned(),
            }],
            Some("https://vault.example.test"),
            false,
        )
        .into_string();
        assert!(!html.contains("<script>alert"));
        assert!(!html.contains("x\" onfocus"));
        // The A1 label is text in the summary and a `value` in the edit form.
        assert!(html.contains(&format!(">{script_escaped}<")));
        assert!(html.contains(&format!("value=\"{script_escaped}\"")));
        // The A3 label and reference, likewise.
        assert!(html.contains(&format!("value=\"{breakout_escaped}\"")));
        assert!(html.contains(&format!("<p>{script_escaped}</p>")));
        assert_static_markup(&html, "certificate inventory");
    }
}
