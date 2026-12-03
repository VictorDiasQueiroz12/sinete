//! History page (`/history`), its rows fragment and the event detail panel
//! (`/history/{id}`).

use maud::{Markup, html};
use time::OffsetDateTime;

use super::{Chrome, Nav, avatar, console, icons, outcome_pill, page_head, post_button, rich};
use crate::history::{
    EventDetail, HistoryAction, HistoryEntry, HistoryFilter, MAX_ROWS, OutcomeKind, Period,
};
use crate::text;

const COLUMNS: u8 = 5;

/// Only the `<tr>` rows of the history table: the htmx partial. The last
/// row carries the count, so a filter swap keeps it right.
pub(crate) fn rows(
    entries: &[HistoryEntry],
    selected: Option<&str>,
    now: OffsetDateTime,
) -> Markup {
    html! {
        @for e in entries {
            @let href = format!("/history/{}", e.id);
            tr class=[(selected == Some(e.id.as_str())).then_some("is-selected")] {
                td.cell-time {
                    a.row-link href=(href) hx-get=(href) hx-target="#event-detail"
                        hx-swap="outerHTML" hx-push-url="true"
                        aria-current=[(selected == Some(e.id.as_str())).then_some("true")] {
                        (text::row_time(e.at, now))
                    }
                }
                td {
                    span.who { (avatar(&e.actor, "av-sm")) (e.actor) }
                }
                td.nowrap {
                    @if e.certificate.is_empty() { (text::NO_CERTIFICATE) } @else { (e.certificate) }
                }
                td { (rich(&e.detail)) }
                td { (outcome_pill(e.outcome)) }
            }
        }
        @if entries.is_empty() {
            tr.table-note { td colspan=(COLUMNS) { (text::HISTORY_EMPTY) } }
        } @else {
            tr.table-note {
                td colspan=(COLUMNS) {
                    (text::history_count(entries.len()))
                    @if entries.len() >= MAX_ROWS { " · " (text::HISTORY_TRUNCATED) }
                }
            }
        }
    }
}

/// The event detail panel (`<aside id="event-detail">`), alone for htmx.
pub(crate) fn detail(
    chrome_csrf: &crate::session::CsrfToken,
    detail: Option<&EventDetail>,
) -> Markup {
    html! {
        aside #event-detail .card.card-pad.col-side.stack aria-label=(text::EVENT_DETAIL) aria-live="polite" {
            @if let Some(d) = detail {
                div.card-head {
                    (outcome_pill(d.entry.outcome))
                    span.small.mono.muted { (text::hms(d.entry.at)) }
                }
                div.stack-xs {
                    h2.card-title.card-title-lg { (d.summary) }
                    p.muted.small { (d.context) }
                }
                div.kv-list {
                    @if let Some(rule) = &d.rule {
                        div.kv { span.kv-key { (text::EVENT_RULE) }
                            a.kv-val.mono href=(format!("/rules/{rule}")) { (rule) } }
                    }
                    @if let Some(v) = &d.login {
                        div.kv { span.kv-key { (text::EVENT_LOGIN) } span.kv-val { (v) } }
                    }
                    @if let Some(v) = &d.device {
                        div.kv { span.kv-key { (text::EVENT_DEVICE) } span.kv-val { (v) } }
                    }
                    @if let Some(v) = &d.origin {
                        div.kv { span.kv-key { (text::EVENT_ORIGIN) } span.kv-val.mono { (v) } }
                    }
                    @if let Some(f) = &d.file {
                        div.kv { span.kv-key { (text::EVENT_FILE) }
                            span.kv-val.mono { (text::file_fact(f.size, &f.sha256)) } }
                    }
                }
                @if d.chain.seq > 0 {
                    div.proof {
                        span.proof-title { span.text-ok { (icons::check(16)) } (text::EVENT_CHAIN) }
                        span.proof-lines {
                            span { (text::chain_seq(d.chain.seq)) }
                            span { "hash " (text::short_hash(&d.chain.hash)) }
                            @if let Some(c) = d.chain.checkpoint {
                                span { (text::chain_checkpoint(&text::hm(c))) }
                            }
                        }
                    }
                }
                div.actions.actions-fill {
                    @if let Some(s) = &d.session {
                        a.btn.btn-primary href=(format!("/sessions/{s}")) { (text::EVENT_SEE_SESSION) }
                    }
                    @if d.file.is_some() {
                        (post_button(chrome_csrf, &format!("/history/{}/content", d.entry.id),
                            "btn btn-ghost", &html! { (text::EVENT_REQUEST_CONTENT) }))
                    }
                }
                @if d.file.is_some() {
                    p.small.muted { (text::EVENT_CONTENT_NOTE) }
                }
            } @else {
                p.muted { (text::EVENT_PICK) }
            }
        }
    }
}

fn chip_radio(name: &str, value: &str, label: &str, checked: bool) -> Markup {
    html! {
        label.chip {
            input.sr-only type="radio" name=(name) value=(value) checked[checked];
            (label)
        }
    }
}

/// Full history page. The filter form works without JavaScript (plain GET);
/// with htmx it swaps only `#history-rows` and pushes the URL.
pub(crate) fn page(
    chrome: &Chrome<'_>,
    filter: &HistoryFilter,
    entries: &[HistoryEntry],
    selected: Option<&EventDetail>,
    now: OffsetDateTime,
) -> Markup {
    let selected_id = selected.map(|d| d.entry.id.as_str());
    let actions = post_button(
        chrome.csrf,
        "/history/export",
        "btn btn-ghost",
        &html! { (icons::download(16)) (text::HISTORY_EXPORT) },
    );
    let content = html! {
        (page_head(text::NAV_HISTORY, Some(text::HISTORY_LEAD), &actions))
        form.filters role="search" method="get" action="/history"
            hx-get="/history" hx-target="#history-rows" hx-swap="innerHTML"
            hx-push-url="true"
            hx-trigger="input changed delay:300ms from:#q, change, submit" {
            label.sr-only for="q" { (text::HISTORY_SEARCH) }
            div.search {
                (icons::search(18))
                input #q type="search" name="q" value=(filter.text) maxlength="200"
                    placeholder=(text::HISTORY_PLACEHOLDER);
            }
            div.chips {
                fieldset.chip-group {
                    legend.sr-only { (text::HISTORY_PERIOD) }
                    @for p in Period::ALL {
                        (chip_radio("period", p.slug(), p.label(), filter.period == p))
                    }
                }
                span.chip-sep aria-hidden="true" {}
                label.chip.chip-select {
                    span { (text::HISTORY_ACTION) ":" }
                    select #action name="action" {
                        option value="" selected[filter.action.is_none()] { (text::ALL_FEMININE) }
                        @for a in HistoryAction::ALL {
                            option value=(a.slug()) selected[filter.action == Some(a)] { (a.label()) }
                        }
                    }
                }
                label.chip.chip-select {
                    span { (text::HISTORY_OUTCOME) ":" }
                    select #outcome name="outcome" {
                        option value="" selected[filter.outcome.is_none()] { (text::ALL_MASCULINE) }
                        @for o in OutcomeKind::ALL {
                            option value=(o.slug()) selected[filter.outcome == Some(o)] { (o.label()) }
                        }
                    }
                }
                button.btn.btn-ghost.btn-sm type="submit" { (text::HISTORY_FILTER) }
            }
        }
        div.cols {
            section.card.card-flush.col-table {
                div.table-wrap {
                    table.table {
                        thead {
                            tr {
                                th scope="col" { (text::COL_WHEN) }
                                th scope="col" { (text::COL_WHO) }
                                th scope="col" { (text::COL_CERTIFICATE) }
                                th scope="col" { (text::COL_WHAT) }
                                th scope="col" { (text::COL_OUTCOME) }
                            }
                        }
                        tbody #history-rows aria-live="polite" { (rows(entries, selected_id, now)) }
                    }
                }
            }
            (detail(chrome.csrf, selected))
        }
    };
    console(text::NAV_HISTORY, chrome, Some(Nav::History), &content)
}
