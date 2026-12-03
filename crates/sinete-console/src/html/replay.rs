//! Recorded sessions: the list (`/sessions`) and the replay
//! (`/sessions/{id}`).

use maud::{Markup, html};

use super::{Chrome, Nav, Tone, avatar, console, icons, page_head, pill, post_button};
use crate::replay::{MarkerKind, RecordedRequest, RecordedSession, RecordedValue};
use crate::session::CsrfToken;
use crate::text;

fn minutes(s: &RecordedSession) -> i64 {
    s.ended_at
        .map_or(0, |end| (end - s.started_at).whole_minutes())
}

/// `/sessions`: recent recorded sessions.
pub(crate) fn list(chrome: &Chrome<'_>, sessions: &[RecordedSession]) -> Markup {
    let content = html! {
        (page_head(text::NAV_SESSIONS, Some(text::SESSIONS_LEAD), &html! {}))
        section.card.card-flush {
            div.table-wrap {
                table.table {
                    thead {
                        tr {
                            th scope="col" { (text::COL_WHO) }
                            th scope="col" { (text::COL_APP) }
                            th scope="col" { (text::COL_CERTIFICATE) }
                            th scope="col" { (text::COL_DEVICE) }
                            th scope="col" { (text::COL_STARTED) }
                            th scope="col" { (text::COL_DURATION) }
                            th scope="col" { (text::COL_REQUESTS) }
                        }
                    }
                    tbody {
                        @for s in sessions {
                            tr {
                                td { a.who href=(format!("/sessions/{}", s.id)) { (avatar(&s.user, "av-sm")) (s.user) } }
                                td { (s.app) }
                                td { (s.certificate) }
                                td.mono { (s.device) }
                                td.cell-time { (text::day_month(s.started_at)) " " (text::hm(s.started_at)) }
                                td { (text::duration(minutes(s))) }
                                td { (text::number(u64::from(s.request_count))) }
                            }
                        }
                        @if sessions.is_empty() {
                            tr.table-note { td colspan="7" { (text::SESSIONS_EMPTY) } }
                        }
                    }
                }
            }
        }
    };
    console(text::NAV_SESSIONS, chrome, Some(Nav::Sessions), &content)
}

fn timeline(s: &RecordedSession, selected: Option<&RecordedRequest>) -> Markup {
    let progress = selected.map_or(0.0, |r| s.position(r.at));
    let end = s.ended_at.or_else(|| s.requests.last().map(|r| r.at));
    html! {
        section.card.timeline aria-label=(text::REPLAY_TIMELINE) {
            div.timeline-row {
                button.play type="button" disabled aria-label=(text::REPLAY_PLAY) title=(text::REPLAY_PLAY) {
                    (icons::play(16))
                }
                svg.timeline-track width="100%" height="32" aria-hidden="true" focusable="false" {
                    rect.track x="0" y="14" width="100%" height="4" rx="2" {}
                    rect.track-done x="0" y="14" width=(format!("{progress:.2}%")) height="4" rx="2" {}
                    @for m in &s.markers {
                        @let class = match m.kind {
                            MarkerKind::Login => "marker",
                            MarkerKind::Upload => "marker marker-key",
                            MarkerKind::Logout => "marker marker-end",
                        };
                        @let r = if m.kind == MarkerKind::Upload { "8" } else { "6.5" };
                        circle class=(class) cx=(format!("{:.2}%", s.position(m.at))) cy="16" r=(r) {
                            title { (m.label) }
                        }
                    }
                }
                span.timeline-clock {
                    @if let Some(r) = selected { (text::hms(r.at)) } @else { (text::hms(s.started_at)) }
                    " / "
                    @if let Some(end) = end { (text::hms(end)) }
                }
            }
            ol.timeline-labels {
                @for m in &s.markers { li { span.mono.muted { (text::hm(m.at)) } " " (m.label) } }
            }
        }
    }
}

fn request_detail(csrf: &CsrfToken, s: &RecordedSession, r: Option<&RecordedRequest>) -> Markup {
    html! {
        section #request-detail .card.card-pad.col-wide.stack aria-label=(text::REPLAY_DETAIL) {
            @if let Some(r) = r {
                div.card-head {
                    div.req-title {
                        span.pill.pill-neutral.pill-mono { (r.method) }
                        span.mono.strong { (r.path) }
                    }
                    @let tone = if r.status < 400 { Tone::Ok } else { Tone::Bad };
                    (pill(tone, &text::status_line(r.status, r.duration_ms)))
                }
                div {
                    h3.subhead { (text::REPLAY_HEADERS) }
                    dl.headers {
                        @for h in &r.headers {
                            div.hdr {
                                dt { (h.name) }
                                dd {
                                    @match &h.value {
                                        RecordedValue::Text(v) => { (v) }
                                        RecordedValue::Digest(d) => {
                                            "sha256 " (text::short_hash(d)) " "
                                            (pill(Tone::Neutral, text::REPLAY_NEVER_STORED))
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                @if let Some(p) = &r.payload {
                    div.locked {
                        span.locked-icon { (icons::lock(22)) }
                        div.locked-text {
                            strong { (text::encrypted_content(&p.name, p.size)) }
                            span.small.muted { (text::REPLAY_LOCKED_NOTE) }
                            span.small.mono.muted { "sha256 " (text::short_hash(&p.sha256)) }
                        }
                        (post_button(csrf, &format!("/sessions/{}/requests/{}/access", s.id, r.id),
                            "btn btn-primary", &html! { (text::REPLAY_REQUEST_ACCESS) }))
                    }
                } @else {
                    p.small.muted { (text::REPLAY_NO_BODY) }
                }
            } @else {
                p.muted { (text::REPLAY_PICK) }
            }
        }
    }
}

/// Timeline, request list and detail: the htmx partial swapped when a
/// request is picked.
pub(crate) fn split(
    csrf: &CsrfToken,
    s: &RecordedSession,
    selected: Option<&RecordedRequest>,
) -> Markup {
    html! {
        div #replay-split .stack-lg {
          (timeline(s, selected))
          div.cols {
            section.card.card-flush.col-narrow aria-labelledby="requests-title" {
                div.card-head.card-head-pad {
                    h2 #requests-title .card-title.card-title-sm { (text::REPLAY_REQUESTS) }
                    span.small.muted { (text::REPLAY_ONLY_THIS) }
                }
                ul.req-list {
                    @for r in &s.requests {
                        @let href = format!("/sessions/{}?request={}", s.id, r.id);
                        @let current = selected.is_some_and(|x| x.id == r.id);
                        li {
                            a.req href=(href) hx-get=(href) hx-target="#replay-split"
                                hx-swap="outerHTML" hx-push-url="true"
                                aria-current=[current.then_some("true")] {
                                span.req-time { (text::hms(r.at)) }
                                span.req-method { (r.method) }
                                span.req-path { (r.path) }
                                span.req-time { (r.status) }
                            }
                        }
                    }
                }
            }
            (request_detail(csrf, s, selected))
          }
        }
    }
}

/// `/sessions/{id}`.
pub(crate) fn page(
    chrome: &Chrome<'_>,
    s: &RecordedSession,
    selected: Option<&RecordedRequest>,
) -> Markup {
    let content = html! {
        nav.breadcrumb aria-label=(text::BREADCRUMB) {
            a href="/sessions" { (text::NAV_SESSIONS) }
            span aria-hidden="true" { "/" }
            span aria-current="page" { (text::session_name(&s.id)) }
        }
        header.card.card-pad.session-head {
            div.session-who {
                (avatar(&s.user, "av-xl"))
                div.stack-xs {
                    h1.page-title.page-title-sm { (text::session_title(&s.user, &s.app)) }
                    span.muted { (s.certificate) " · " (s.device) " · " (text::time_span(s.started_at, s.ended_at)) }
                }
            }
            dl.session-stats {
                div { dt { (text::REPLAY_REQUESTS) } dd { (text::number(u64::from(s.request_count))) } }
                div { dt { (text::REPLAY_FILES) } dd { (s.files_sent) } }
                div { dt { (text::REPLAY_DURATION) } dd { (text::duration(minutes(s))) } }
            }
        }
        (split(chrome.csrf, s, selected))
    };
    console(
        &text::session_name(&s.id),
        chrome,
        Some(Nav::Sessions),
        &content,
    )
}
