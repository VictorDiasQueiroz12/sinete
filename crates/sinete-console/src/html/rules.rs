//! Rules page (`/rules`, `/rules/{id}`): table, selected rule and its Cedar.

use maud::{Markup, html};

use super::{Chrome, Nav, Tone, console, icons, page_head, pill, post_button};
use crate::rules::{Effect, Rule, Token, highlight};
use crate::text;

fn effect_pill(effect: Effect) -> Markup {
    let tone = match effect {
        Effect::Permit => Tone::Ok,
        Effect::Forbid => Tone::Bad,
    };
    pill(tone, effect.label())
}

fn table(rules: &[Rule], selected: Option<&str>) -> Markup {
    html! {
        section.card.card-flush {
            div.table-wrap {
                table.table.table-top {
                    thead {
                        tr {
                            th scope="col" { (text::COL_WHO) }
                            th scope="col" { (text::COL_CERTIFICATES) }
                            th scope="col" { (text::COL_WHERE) }
                            th scope="col" { (text::COL_WHEN) }
                            th scope="col" { (text::COL_REQUIRES) }
                            th scope="col" { (text::COL_EFFECT) }
                        }
                    }
                    tbody {
                        @for r in rules {
                            @let current = selected == Some(r.id.as_str());
                            tr class=[current.then_some("is-selected")] {
                                td {
                                    a.row-link.strong href=(format!("/rules/{}", r.id))
                                        aria-current=[current.then_some("true")] { (r.principal) }
                                }
                                td { (r.certificates) }
                                td {
                                    @if r.apps.is_empty() { (text::RULE_ANY_APP) }
                                    span.tags { @for a in &r.apps { span.tag { (a) } } }
                                }
                                td { (text::rule_when(r.schedule.days, r.schedule.hours)) }
                                td {
                                    @if r.requires.is_empty() { (text::RULE_NOTHING) }
                                    @else { (r.requires.join(", ")) }
                                }
                                td { (effect_pill(r.effect)) }
                            }
                        }
                        @if rules.is_empty() {
                            tr.table-note { td colspan="6" { (text::RULES_EMPTY) } }
                        }
                    }
                }
            }
        }
    }
}

fn field(label: &str, body: &Markup) -> Markup {
    html! {
        div.f {
            span.f-label { (label) }
            div.tags { (body) }
        }
    }
}

fn editor(r: &Rule) -> Markup {
    html! {
        section.card.card-pad.col-half.stack aria-label=(text::RULE_EDITOR) {
            div.card-head {
                h2.card-title { (r.title) }
                span.small.mono.muted { (text::rule_version(&r.id, r.version)) }
            }
            (field(text::COL_WHO, &html! { span.tag { (r.principal_detail) } }))
            (field(text::COL_CERTIFICATES, &html! { span.tag { (r.certificates_detail) } }))
            (field(text::COL_WHERE, &html! {
                @if r.apps.is_empty() { span.tag { (text::RULE_ANY_APP) } }
                @for a in &r.apps { span.tag { (a) } }
            }))
            (field(text::COL_WHEN, &html! {
                ul.tags aria-label=(text::RULE_DAYS) {
                    @for (i, day) in text::WEEKDAYS_SHORT.iter().enumerate() {
                        @let on = r.schedule.days.get(i).copied().unwrap_or(false);
                        li.tag.tag-on[on] {
                            (day)
                            @if on { span.sr-only { (text::RULE_DAY_ON) } }
                        }
                    }
                }
                @if let Some((from, to)) = r.schedule.hours {
                    span.tag { (text::rule_hours(from, to, &r.schedule.timezone)) }
                } @else {
                    span.tag { (text::RULE_ALWAYS) }
                }
            }))
            (field(text::COL_REQUIRES, &html! {
                @if r.requires.is_empty() { span.tag { (text::RULE_NOTHING) } }
                @for q in &r.requires { span.tag { (q) } }
            }))
        }
    }
}

fn cedar(chrome: &Chrome<'_>, r: &Rule) -> Markup {
    html! {
        section.card.card-pad.col-half.stack aria-label=(text::RULE_CEDAR) {
            div.card-head {
                h2.card-title { (text::RULE_CEDAR_TITLE) }
                @if r.valid {
                    span.pill.pill-ok { (icons::check(12)) (text::RULE_VALID) }
                } @else {
                    (pill(Tone::Bad, text::RULE_INVALID))
                }
            }
            pre.code tabindex="0" {
                code {
                    @for (kind, part) in highlight(&r.cedar) {
                        @match kind {
                            Token::Plain => { (part) }
                            Token::Keyword => { span.tok-k { (part) } }
                            Token::String => { span.tok-s { (part) } }
                            Token::Comment => { span.tok-c { (part) } }
                        }
                    }
                }
            }
            @if let Some(note) = &r.change_note {
                div.notice {
                    strong { (text::rule_change_title(r.version.saturating_sub(1))) }
                    span { (note) }
                }
            }
            div.actions {
                (post_button(chrome.csrf, &format!("/rules/{}/proposals", r.id), "btn btn-primary",
                    &html! { (text::RULE_PROPOSE) }))
                span.small.muted { (text::rule_quorum(r.quorum)) }
            }
        }
    }
}

/// The rules page with `selected` open below the table.
pub(crate) fn page(chrome: &Chrome<'_>, rules: &[Rule], selected: Option<&Rule>) -> Markup {
    let actions = post_button(
        chrome.csrf,
        "/rules/new",
        "btn btn-primary",
        &html! { (icons::plus(16)) (text::RULES_NEW) },
    );
    let content = html! {
        (page_head(text::NAV_RULES, Some(text::RULES_LEAD), &actions))
        (table(rules, selected.map(|r| r.id.as_str())))
        @if let Some(r) = selected {
            div.cols {
                (editor(r))
                (cedar(chrome, r))
            }
        }
    };
    console(text::NAV_RULES, chrome, Some(Nav::Rules), &content)
}
