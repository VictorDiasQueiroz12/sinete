//! Overview page (`/`).

use maud::{Markup, html};

use super::{Chrome, Nav, avatar, console, icons, outcome_pill, rich};
use crate::history::{HistoryEntry, Outcome};
use crate::overview::{Attention, Overview};
use crate::text;

fn first_name(name: &str) -> &str {
    name.split_whitespace().next().unwrap_or(name)
}

/// Bars of the hourly chart as SVG geometry (percentages), so heights need
/// no inline style.
fn chart(overview: &Overview) -> Markup {
    let hours = &overview.hourly;
    let max = hours.iter().map(|h| h.count).max().unwrap_or(0);
    let Some(peak) = hours.iter().find(|h| h.count == max && max > 0) else {
        return html! {
            section.card.card-pad.col-main aria-labelledby="chart-title" {
                h2 #chart-title .card-title { (text::CHART_TITLE) }
                p.muted { (text::RECENT_NONE) }
            }
        };
    };
    #[allow(clippy::cast_precision_loss, reason = "small counts")]
    let slot = 100.0 / hours.len() as f64;
    let first = hours.first().map_or(0, |h| h.hour);
    let last = hours.last().map_or(0, |h| h.hour);
    let ticks: Vec<u8> = (first..=last).step_by(3).collect();
    html! {
        section.card.card-pad.col-main aria-labelledby="chart-title" {
            div.card-head {
                h2 #chart-title .card-title { (text::CHART_TITLE) }
                span.small.muted { (text::chart_range(first, last)) }
            }
            svg.chart role="img" aria-label=(text::chart_label(peak.hour, peak.count))
                width="100%" height="180" {
                @for (i, h) in hours.iter().enumerate() {
                    @let height = f64::from(h.count) / f64::from(max) * 100.0;
                    @let class = if h.count == max { "bar bar-peak" }
                        else if f64::from(h.count) < f64::from(max) * 0.2 { "bar bar-muted" }
                        else { "bar" };
                    @let x = slot * f64::from(u32::try_from(i).unwrap_or(0));
                    rect class=(class)
                        x=(format!("{:.2}%", x + slot * 0.12))
                        y=(format!("{:.2}%", 100.0 - height))
                        width=(format!("{:.2}%", slot * 0.76))
                        height=(format!("{:.2}%", height.max(1.0)))
                        rx="5" {
                        title { (text::chart_bar(h.hour, h.count)) }
                    }
                }
            }
            div.chart-axis aria-hidden="true" {
                @for t in &ticks { span { (format!("{t:02}h")) } }
            }
        }
    }
}

fn attention_item(item: &Attention) -> Markup {
    match item {
        Attention::PendingApprovals { count, summary } => html! {
            a.attn.attn-seal href="/approvals" {
                span.attn-icon { (icons::approvals(18)) }
                span.attn-text {
                    strong { (text::attention_approvals(*count)) }
                    span { (summary) }
                }
            }
        },
        Attention::CertificateExpiring {
            kind, holder, days, ..
        } => html! {
            a.attn.attn-neutral href="/certificates?filter=expiring" {
                span.attn-icon { (icons::clock(18)) }
                span.attn-text {
                    strong { (text::attention_expiring(kind, holder, *days)) }
                    span { (text::ATTENTION_EXPIRING_TEXT) }
                }
            }
        },
        Attention::LedgerVerified {
            at,
            events,
            last_timestamp,
        } => html! {
            div.attn.attn-ok {
                span.attn-icon { (icons::shield_check(18)) }
                span.attn-text {
                    strong { (text::attention_verified(&text::hm(*at))) }
                    span { (text::attention_verified_text(*events, &text::hm(*last_timestamp))) }
                }
            }
        },
    }
}

fn recent_item(e: &HistoryEntry) -> Markup {
    let pill = match e.outcome {
        Outcome::Blocked(_) => super::pill(super::Tone::Bad, text::OUTCOME_BLOCKED),
        other => outcome_pill(other),
    };
    html! {
        li.feed-item {
            (avatar(&e.actor, ""))
            span.feed-text {
                strong { (e.actor) } " " (rich(&e.detail))
                @if !e.certificate.is_empty() { " · " (e.certificate) }
            }
            (pill)
            a.feed-time href=(format!("/history/{}", e.id)) { (text::hm(e.at)) }
        }
    }
}

/// The overview page.
pub(crate) fn page(chrome: &Chrome<'_>, o: &Overview, recent: &[HistoryEntry]) -> Markup {
    let blocked: u32 = o.blocked.iter().map(|(_, n)| n).sum();
    let blocked_note = o
        .blocked
        .iter()
        .map(|(r, n)| format!("{n} {}", r.label().to_lowercase()))
        .collect::<Vec<_>>()
        .join(" · ");
    let sessions: u32 = o.open_sessions.iter().map(|(_, n)| n).sum();
    let sessions_note = o
        .open_sessions
        .iter()
        .map(|(app, n)| format!("{app} {n}"))
        .collect::<Vec<_>>()
        .join(" · ");
    let stat = |label: &str, value: String, class: &str, note: String| {
        html! {
            div.card.stat {
                span.stat-label { (label) }
                span class=(format!("stat-value {class}").trim_end()) { (value) }
                span.stat-note { (note) }
            }
        }
    };
    let content = html! {
        header.page-head {
            div.page-head-text {
                span.lead { (text::long_date(o.now)) }
                h1.page-title { (text::greeting(o.now.hour(), first_name(chrome.user_name))) }
            }
            div.actions {
                a.btn.btn-ghost href="/history" { (text::OVERVIEW_OPEN_HISTORY) }
                a.btn.btn-primary href="/certificates" { (icons::plus(16)) (text::OVERVIEW_IMPORT) }
            }
        }
        section.stats aria-label=(text::OVERVIEW_SUMMARY) {
            (stat(text::STAT_USES, text::number(o.uses_today), "",
                text::stat_uses_note(o.certificates_used, o.people)))
            (stat(text::STAT_BLOCKED, text::number(u64::from(blocked)), "is-bad", blocked_note))
            (stat(text::STAT_SESSIONS, text::number(u64::from(sessions)), "", sessions_note))
            (stat(text::STAT_EXPIRING, text::number(u64::from(o.expiring_30d)), "is-warn",
                text::stat_expiring_note(o.first_expiry_days)))
        }
        div.cols {
            (chart(o))
            section.card.card-pad.col-side.stack aria-labelledby="attention-title" {
                h2 #attention-title .card-title { (text::ATTENTION_TITLE) }
                @for item in &o.attention { (attention_item(item)) }
                @if o.attention.is_empty() { p.muted { (text::ATTENTION_NONE) } }
            }
        }
        section.card.card-flush aria-labelledby="recent-title" {
            div.card-head.card-head-pad {
                h2 #recent-title .card-title { (text::RECENT_TITLE) }
                a.strong-link href="/history" { (text::SEE_ALL) }
            }
            @if recent.is_empty() {
                p.empty { (text::RECENT_NONE) }
            } @else {
                ul.feed { @for e in recent { (recent_item(e)) } }
            }
        }
    };
    console(text::NAV_OVERVIEW, chrome, Some(Nav::Overview), &content)
}
