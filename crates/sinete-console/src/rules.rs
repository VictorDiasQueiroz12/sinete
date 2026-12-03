//! Rules (Cedar policies, ADR 0005) as the console shows them.
//!
//! The console reads rules and can propose changes; only the vault applies
//! them, after the quorum signed with passkeys.

use crate::store::{BoxFuture, StoreError};
use crate::text;

/// Whether a rule allows or refuses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Effect {
    /// Cedar `permit`.
    Permit,
    /// Cedar `forbid`.
    Forbid,
}

impl Effect {
    /// Label shown to people.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Permit => text::EFFECT_PERMIT,
            Self::Forbid => text::EFFECT_FORBID,
        }
    }
}

/// When a rule applies.
#[derive(Clone, Debug)]
pub struct Schedule {
    /// Monday to Sunday.
    pub days: [bool; 7],
    /// Start and end hour, if limited.
    pub hours: Option<(u8, u8)>,
    /// Time zone the hours are in, such as "São Paulo".
    pub timezone: String,
}

impl Schedule {
    /// Every day, any hour.
    #[must_use]
    pub fn always(timezone: impl Into<String>) -> Self {
        Self {
            days: [true; 7],
            hours: None,
            timezone: timezone.into(),
        }
    }
}

/// A rule.
#[derive(Clone, Debug)]
pub struct Rule {
    /// Policy id, such as `fiscal-carteira-a`.
    pub id: String,
    /// Current version.
    pub version: u32,
    /// Title, such as "Fiscal no e-CAC".
    pub title: String,
    /// Who: group or person.
    pub principal: String,
    /// Who, with size ("Grupo Fiscal · 6 pessoas").
    pub principal_detail: String,
    /// Which certificates ("Carteira A · 5").
    pub certificates: String,
    /// Which certificates, long form.
    pub certificates_detail: String,
    /// Applications; empty means any.
    pub apps: Vec<String>,
    /// When.
    pub schedule: Schedule,
    /// Extra conditions ("dispositivo atestado").
    pub requires: Vec<String>,
    /// Allow or refuse.
    pub effect: Effect,
    /// Cedar source of the current version.
    pub cedar: String,
    /// Whether the source validates against the schema.
    pub valid: bool,
    /// What changed from the previous version.
    pub change_note: Option<String>,
    /// Approvals a change needs.
    pub quorum: u8,
}

/// Reads rules. Implemented by `sinete-db` from the vault's policy store.
pub trait RuleBook: Send + Sync {
    /// Every rule, in evaluation display order.
    fn list(&self) -> BoxFuture<'_, Result<Vec<Rule>, StoreError>>;

    /// One rule by id.
    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Rule>, StoreError>>;
}

/// Fixed [`RuleBook`] for tests and the demo.
#[derive(Clone, Debug, Default)]
pub struct InMemoryRules {
    rules: Vec<Rule>,
}

impl InMemoryRules {
    /// A rule book with these rules.
    #[must_use]
    pub fn new(rules: Vec<Rule>) -> Self {
        Self { rules }
    }
}

impl RuleBook for InMemoryRules {
    fn list(&self) -> BoxFuture<'_, Result<Vec<Rule>, StoreError>> {
        let rules = self.rules.clone();
        Box::pin(async move { Ok(rules) })
    }

    fn get<'a>(&'a self, id: &'a str) -> BoxFuture<'a, Result<Option<Rule>, StoreError>> {
        let rule = self.rules.iter().find(|r| r.id == id).cloned();
        Box::pin(async move { Ok(rule) })
    }
}

/// Kind of a Cedar source token, for highlighting.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Token {
    /// Plain text.
    Plain,
    /// Keyword or operator.
    Keyword,
    /// String literal.
    String,
    /// Comment.
    Comment,
}

const KEYWORDS: [&str; 10] = [
    "permit", "forbid", "when", "unless", "in", "has", "like", "is", "if", "then",
];
const OPERATORS: [&str; 9] = ["==", "!=", ">=", "<=", "&&", "||", "<", ">", "!"];

/// Splits Cedar source into highlighted tokens. Every token is rendered
/// escaped; this only chooses classes.
pub(crate) fn highlight(src: &str) -> Vec<(Token, &str)> {
    let mut out: Vec<(Token, &str)> = Vec::new();
    let mut plain_start = 0;
    let mut i = 0;
    let bytes = src.as_bytes();
    while i < bytes.len() {
        let rest = &src[i..];
        let (token, len) = if rest.starts_with("//") {
            (Token::Comment, rest.find('\n').unwrap_or(rest.len()))
        } else if rest.starts_with('"') {
            let mut end = 1;
            let mut escaped = false;
            for (j, c) in rest.char_indices().skip(1) {
                end = j + c.len_utf8();
                if escaped {
                    escaped = false;
                } else if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    break;
                }
            }
            (Token::String, end)
        } else if let Some(op) = OPERATORS.iter().find(|op| rest.starts_with(**op)) {
            (Token::Keyword, op.len())
        } else if bytes[i].is_ascii_alphabetic() && (i == 0 || !is_ident(bytes[i - 1])) {
            let len = rest.bytes().take_while(|b| is_ident(*b)).count();
            if KEYWORDS.contains(&&rest[..len]) {
                (Token::Keyword, len)
            } else {
                i += len;
                continue;
            }
        } else {
            i += rest.chars().next().map_or(1, char::len_utf8);
            continue;
        };
        push_plain(&mut out, src, plain_start, i);
        out.push((token, &src[i..i + len]));
        i += len;
        plain_start = i;
    }
    push_plain(&mut out, src, plain_start, src.len());
    out
}

fn push_plain<'s>(out: &mut Vec<(Token, &'s str)>, src: &'s str, from: usize, to: usize) {
    if from < to {
        out.push((Token::Plain, &src[from..to]));
    }
}

fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn highlights_keywords_strings_and_comments() {
        let src = "permit (principal in Group::\"fi\\\"scal\") // note\nwhen { a >= 8 && inline };";
        let tokens = highlight(src);
        let joined: String = tokens.iter().map(|(_, s)| *s).collect();
        assert_eq!(joined, src, "tokens cover the source exactly");
        let kinds = |k: Token| -> Vec<&str> {
            tokens
                .iter()
                .filter(|(t, _)| *t == k)
                .map(|(_, s)| *s)
                .collect()
        };
        assert_eq!(kinds(Token::Keyword), ["permit", "in", "when", ">=", "&&"]);
        assert_eq!(kinds(Token::String), ["\"fi\\\"scal\""]);
        assert_eq!(kinds(Token::Comment), ["// note"]);
    }
}
