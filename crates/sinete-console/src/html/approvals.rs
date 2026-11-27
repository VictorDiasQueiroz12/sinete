//! Approvals page (`/approvals`).

use maud::{Markup, html};
use time::OffsetDateTime;

use super::{Chrome, Nav, Tone, avatar, console, icons, page_head, pill, post_button};
use crate::approvals::{DiffKind, Proposal};
use crate::auth::UserId;
use crate::text;

fn quorum(p: &Proposal) -> Markup {
    let done = p.approvals.len();
    html! {
        div.quorum {
            span.small.muted { (text::quorum(done, p.required)) }
            div.quorum-bar role="img" aria-label=(text::quorum(done, p.required)) {
                @for i in 0..usize::from(p.required) {
                    span.quorum-seg.is-done[i < done] {}
                }
            }
            @for a in &p.approvals {
                div.quorum-who {
                    (avatar(&a.by_name, "av-xs"))
                    (text::approved_by(&a.by_name, &text::hm(a.at)))
                }
            }
        }
    }
}

fn actionable(chrome: &Chrome<'_>, p: &Proposal, now: OffsetDateTime) -> Markup {
    let after_mine = usize::from(p.required).saturating_sub(p.approvals.len() + 1);
    let title_id = format!("proposal-{}", p.id);
    html! {
        article.card.card-pad-lg.stack-lg aria-labelledby=(title_id) {
            div.proposal-head {
                div.stack-sm {
                    span.pill.pill-warn.pill-start { (p.kind.label()) }
                    h2 #(title_id) .card-title.card-title-xl { (p.title) }
                    span.muted {
                        (text::proposed_by(&p.proposed_by_name, &text::relative_day(p.proposed_at, now)))
                        @if let Some(t) = &p.target { " · " (t) }
                    }
                }
                (quorum(p))
            }
            @if !p.diff.is_empty() {
                div.diff role="group" aria-label=(text::DIFF_LABEL) {
                    @for line in &p.diff {
                        @match line.kind {
                            DiffKind::Context => div.diff-ctx { span.diff-mark aria-hidden="true" { " " } (line.text) },
                            DiffKind::Added => div.diff-add { span.diff-mark { "+" } (line.text) },
                            DiffKind::Removed => div.diff-del { span.diff-mark { "-" } (line.text) },
                        }
                    }
                }
            }
            @if !p.impact.is_empty() {
                dl.facts {
                    @for (label, value) in &p.impact {
                        div.fact { dt { (label) } dd { (value) } }
                    }
                }
            }
            div.actions {
                (post_button(chrome.csrf, &format!("/approvals/{}/approve", p.id), "btn btn-primary",
                    &html! { (icons::passkey(18)) (text::APPROVE) }))
                (post_button(chrome.csrf, &format!("/approvals/{}/refuse", p.id), "btn btn-ghost",
                    &html! { (text::REFUSE) }))
                span.small.muted {
                    @if after_mine == 0 { (text::COMPLETES_QUORUM) }
                    @else { (text::quorum_remaining(after_mine)) }
                }
            }
        }
    }
}

fn waiting(p: &Proposal, user: &UserId, now: OffsetDateTime) -> Markup {
    let face = p.subject.as_deref().unwrap_or(&p.proposed_by_name);
    let why = if p.proposed_by == *user {
        text::OWN_PROPOSAL
    } else {
        text::ALREADY_APPROVED
    };
    html! {
        article.card.card-pad-lg.proposal-compact {
            div.proposal-who {
                (avatar(face, "av-lg"))
                div.stack-xs {
                    h2.card-title.card-title-sm { (p.title) }
                    span.small.muted {
                        (text::proposed_by(&p.proposed_by_name, &text::relative_day(p.proposed_at, now)))
                        " · " (text::quorum_short(p.approvals.len(), p.required))
                        " · " (why)
                    }
                }
            }
            (pill(Tone::Neutral, text::WAITING_OTHER))
        }
    }
}

/// The approvals page for `user`.
pub(crate) fn page(
    chrome: &Chrome<'_>,
    user: &UserId,
    proposals: &[Proposal],
    now: OffsetDateTime,
) -> Markup {
    let content = html! {
        (page_head(text::NAV_APPROVALS, Some(text::APPROVALS_LEAD), &html! {}))
        @for p in proposals {
            @if p.can_approve(user) { (actionable(chrome, p, now)) } @else { (waiting(p, user, now)) }
        }
        @if proposals.is_empty() {
            section.card.card-pad { p.muted { (text::APPROVALS_EMPTY) } }
        }
    };
    console(text::NAV_APPROVALS, chrome, Some(Nav::Approvals), &content)
}
