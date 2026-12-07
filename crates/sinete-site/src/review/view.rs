use std::collections::HashMap;

use maud::{Markup, html};
use sinete_core::change::{self, A1UsageConfirmation, PasskeyChange};
use uuid::Uuid;

use crate::approval_keys;
use crate::review::actions;
use crate::review::holder_facts::HolderFacts;
use crate::review::proposal::Proposal;
use crate::webauthn;

pub(super) fn list(
    proposals: &[Proposal],
    organization: Uuid,
    current_user: &str,
    rp_id: &str,
    credentials_json: &str,
    facts: &HashMap<Uuid, HolderFacts>,
) -> Markup {
    html! {
        section class="console-card console-card--wide" aria-label="Propostas pendentes" {
            @if proposals.is_empty() {
                p { "Nenhuma proposta aguarda revisão." }
            } @else {
                p class="console-table-note" { "Até 50 propostas recentes. Consulte o estado do quórum de cada proposta." }
                table class="console-table" {
                    thead {
                        tr {
                            th scope="col" { "Proposta" }
                            th scope="col" { "Tipo" }
                            th scope="col" { "Estado" }
                            th scope="col" { "Confirmações" }
                            th scope="col" { "Revisão" }
                        }
                    }
                    tbody {
                        @for proposal in proposals {
                            tr {
                                th scope="row" { (proposal.title) }
                                td {
                                    (match proposal.kind.as_str() {
                                        "rule-change" => "Regra",
                                        "access-grant" => "Acesso ao conteúdo",
                                        "certificate" => "Certificado",
                                        _ => "Proposta",
                                    })
                                }
                                td {
                                    @if proposal.status == "quorum" { "Quórum atingido" } @else { "Aguardando quórum" }
                                }
                                td { (proposal.received) " de " (proposal.required) }
                                td { (proposal_actions(proposal, organization, current_user, rp_id, credentials_json, facts)) }
                            }
                        }
                    }
                }
            }
        }
        p role="status" data-approval-status="" {}
    }
}

fn proposal_actions(
    proposal: &Proposal,
    organization: Uuid,
    current_user: &str,
    rp_id: &str,
    credentials_json: &str,
    facts: &HashMap<Uuid, HolderFacts>,
) -> Markup {
    let reviewed = proposal.change_plain.as_deref().and_then(|canonical| {
        actions::reviewed(
            canonical,
            &proposal.change_sha256,
            &proposal.proposed_by,
            proposal.id,
            organization,
        )
    });
    html! {
        @if let Some(reviewed) = reviewed {
            details {
                summary {
                    @match &reviewed {
                        actions::Reviewed::Usage(_) => { "Ver regra de uso" }
                        actions::Reviewed::Passkey { .. } => { "Ver passkey" }
                    }
                }
                @match &reviewed {
                    actions::Reviewed::Usage(usage) => {
                        dl {
                            dt { "Operação" }
                            dd { @if usage.active { "Liberar uso" } @else { "Revogar uso" } }
                            dt { "Portal" }
                            dd { (usage.application_id) }
                            dt { "Usuário" }
                            dd { (usage.user_id) }
                            dt { "Certificado e versão" }
                            dd { (usage.certificate_id) " · " (usage.version_id) }
                            dt { "Confirmação para uso" }
                            dd {
                                @if usage.confirmation == A1UsageConfirmation::VerifiedMfa {
                                    "MFA recente"
                                } @else {
                                    "Sessão da empresa"
                                }
                            }
                        }
                    }
                    actions::Reviewed::Passkey { enrol, change } => { (passkey_details(*enrol, change, facts.get(&proposal.id))) }
                }
                @if proposal.status == "quorum" {
                    button type="button" class="secondary-action" data-approval-apply=(proposal.id) {
                        "Aplicar proposta"
                    }
                } @else if proposal.proposed_by == current_user {
                    p { "Outra pessoa precisa aprovar esta proposta." }
                } @else if proposal.signed {
                    p { "Sua aprovação já foi registrada." }
                } @else if credentials_json == "[]" {
                    a href=(approval_keys::PATH) { "Cadastrar passkey de aprovação" }
                } @else {
                    button type="button" class="primary-action"
                        data-approval-id=(proposal.id)
                        data-approval-rp-id=(rp_id)
                        data-approval-challenge=(webauthn::b64(&proposal.change_sha256))
                        data-approval-credentials=(credentials_json) { "Aprovar com passkey" }
                }
            }
        }
    }
}

/// What a passkey proposal changes, as the approvers see it before signing:
/// the person, the passkey and the fingerprint of its key.
fn passkey_details(enrol: bool, change: &PasskeyChange, holder: Option<&HolderFacts>) -> Markup {
    html! {
        dl {
            dt { "Operação" }
            dd {
                @if enrol { "A passkey passa a valer para o quórum" }
                @else { "A passkey deixa de valer para o quórum" }
            }
            @if let Some(holder) = holder {
                dt { "Pessoa" }
                dd { (holder.display_name) " (" (holder.username) ")" }
                dt { "Passkey cadastrada em" }
                dd { (holder.created_at) }
                dt { "Modelo do autenticador (AAGUID)" }
                dd { (change::hex_lower(&holder.aaguid)) }
                @if !holder.key_matches {
                    dt { "Atenção" }
                    dd { "A chave guardada hoje não é a que esta proposta assina. Recuse esta proposta." }
                }
            } @else {
                dt { "Usuário" }
                dd { (change.user_id) }
            }
            dt { "Passkey" }
            dd { (webauthn::b64(&change.credential_id)) }
            dt { "Impressão digital da chave" }
            dd { (change::hex_lower(&change.public_key_sha256)) }
        }
    }
}
