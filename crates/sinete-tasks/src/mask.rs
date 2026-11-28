//! Masking of personal data in exported events, per destination.
//!
//! A collector run by a third party (a SOC, a SIEM vendor) often must not
//! receive CPF numbers, full CNPJs or user names embedded in file paths.
//! Each export destination has a [`MaskingProfile`] applied to the actor and
//! to every event attribute value before it leaves the process. The
//! ledger itself is never changed, and `sinete.ledger.*` attributes are
//! never masked, so a masked record can still be matched against the
//! ledger by sequence number and hash.
//!
//! Detection is pattern based and errs on the side of masking:
//!
//! - CPF: `ddd.ddd.ddd-dd`, or a run of exactly 11 digits.
//! - CNPJ: `XX.XXX.XXX/XXXX-dd` (letters allowed in the first 12
//!   positions, for the alphanumeric CNPJ), or a run of exactly 14 digits,
//!   or 14 uppercase letters/digits ending in two digits.
//! - Paths: the user name after `\Users\`, `/Users/`, `/home/` or
//!   `\Documents and Settings\`.
//!
//! Check digits are not validated, so any 11- or 14-digit number is masked.

use serde::Deserialize;

/// How to treat a CPF or CNPJ.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DocumentMask {
    /// Send as is.
    Keep,
    /// CPF: keep the six middle digits (`***.456.789-**`). CNPJ: keep the
    /// eight-character company root (`12.345.678/****-**`).
    #[default]
    Partial,
    /// Replace with `[cpf]` or `[cnpj]`.
    Redact,
}

/// How to treat file system paths.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PathMask {
    /// Send as is.
    Keep,
    /// Replace the user name in home directories with `*`.
    #[default]
    HideUser,
    /// A value that is a path becomes its last component; user names
    /// inside other values are hidden as with `HideUser`.
    FileName,
}

/// The masking applied to one destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct MaskingProfile {
    /// CPF numbers.
    pub cpf: DocumentMask,
    /// CNPJ numbers.
    pub cnpj: DocumentMask,
    /// File system paths.
    pub paths: PathMask,
}

impl Default for MaskingProfile {
    fn default() -> Self {
        Self::standard()
    }
}

impl MaskingProfile {
    /// No masking at all (a collector inside the same trust boundary).
    #[must_use]
    pub const fn none() -> Self {
        Self {
            cpf: DocumentMask::Keep,
            cnpj: DocumentMask::Keep,
            paths: PathMask::Keep,
        }
    }

    /// The default: partial CPF, full CNPJ (it identifies a company, not a
    /// person), user names hidden in paths.
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            cpf: DocumentMask::Partial,
            cnpj: DocumentMask::Keep,
            paths: PathMask::HideUser,
        }
    }

    /// Everything redacted; paths reduced to file names.
    #[must_use]
    pub const fn strict() -> Self {
        Self {
            cpf: DocumentMask::Redact,
            cnpj: DocumentMask::Redact,
            paths: PathMask::FileName,
        }
    }

    /// Applies the profile to one value.
    #[must_use]
    pub fn apply(&self, value: &str) -> String {
        let value = match self.paths {
            PathMask::Keep => value.to_owned(),
            PathMask::FileName if looks_like_path(value) => file_name(value).to_owned(),
            PathMask::HideUser | PathMask::FileName => hide_users(value),
        };
        if self.cpf == DocumentMask::Keep && self.cnpj == DocumentMask::Keep {
            return value;
        }
        mask_documents(&value, self.cpf, self.cnpj)
    }
}

fn is_alnum(b: Option<&u8>) -> bool {
    b.is_some_and(u8::is_ascii_alphanumeric)
}

/// Matches `pattern` at `s[i..]`: `d` digit, `x` uppercase letter or digit,
/// anything else literal.
fn matches_at(s: &[u8], i: usize, pattern: &[u8]) -> bool {
    s.len() >= i + pattern.len()
        && pattern.iter().enumerate().all(|(k, &p)| {
            let c = s[i + k];
            match p {
                b'd' => c.is_ascii_digit(),
                b'x' => c.is_ascii_digit() || c.is_ascii_uppercase(),
                lit => c == lit,
            }
        })
}

fn mask_documents(value: &str, cpf: DocumentMask, cnpj: DocumentMask) -> String {
    let s = value.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        let at_boundary = i == 0 || !is_alnum(s.get(i - 1));
        if at_boundary && let Some((len, kind)) = document_at(s, i) {
            let token = &s[i..i + len];
            let mask = if kind == Kind::Cpf { cpf } else { cnpj };
            out.extend_from_slice(&render(token, kind, mask));
            i += len;
            continue;
        }
        out.push(s[i]);
        i += 1;
    }
    // Only ASCII ranges were replaced, so this cannot fail.
    String::from_utf8(out).unwrap_or_default()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Cpf,
    Cnpj,
}

fn document_at(s: &[u8], i: usize) -> Option<(usize, Kind)> {
    let ends = |len: usize| !is_alnum(s.get(i + len));
    if matches_at(s, i, b"xx.xxx.xxx/xxxx-dd") && ends(18) {
        return Some((18, Kind::Cnpj));
    }
    if matches_at(s, i, b"ddd.ddd.ddd-dd") && ends(14) {
        return Some((14, Kind::Cpf));
    }
    let run = s[i..]
        .iter()
        .take_while(|c| c.is_ascii_alphanumeric())
        .count();
    let token = &s[i..i + run];
    let digits = token.iter().all(u8::is_ascii_digit);
    match run {
        11 if digits => Some((11, Kind::Cpf)),
        14 if digits => Some((14, Kind::Cnpj)),
        14 if matches_at(s, i, b"xxxxxxxxxxxxdd") && token[..12].iter().any(u8::is_ascii_digit) => {
            Some((14, Kind::Cnpj))
        }
        _ => None,
    }
}

fn render(token: &[u8], kind: Kind, mask: DocumentMask) -> Vec<u8> {
    match (mask, kind) {
        (DocumentMask::Keep, _) => token.to_vec(),
        (DocumentMask::Redact, Kind::Cpf) => b"[cpf]".to_vec(),
        (DocumentMask::Redact, Kind::Cnpj) => b"[cnpj]".to_vec(),
        (DocumentMask::Partial, Kind::Cpf) => {
            // Keep digits 4..=9, mask the rest, keep punctuation.
            let mut n = 0;
            token
                .iter()
                .map(|&c| {
                    if c.is_ascii_alphanumeric() {
                        n += 1;
                        if (4..=9).contains(&n) { c } else { b'*' }
                    } else {
                        c
                    }
                })
                .collect()
        }
        (DocumentMask::Partial, Kind::Cnpj) => {
            let mut n = 0;
            token
                .iter()
                .map(|&c| {
                    if c.is_ascii_alphanumeric() {
                        n += 1;
                        if n <= 8 { c } else { b'*' }
                    } else {
                        c
                    }
                })
                .collect()
        }
    }
}

const HOME_MARKERS: [&str; 4] = [
    "\\users\\",
    "/users/",
    "/home/",
    "\\documents and settings\\",
];

fn hide_users(value: &str) -> String {
    let lower = value.to_ascii_lowercase();
    let mut out = String::with_capacity(value.len());
    let mut i = 0;
    while i < value.len() {
        let hit = HOME_MARKERS
            .iter()
            .find(|m| lower.get(i..).is_some_and(|rest| rest.starts_with(*m)));
        if let Some(marker) = hit {
            let end_marker = i + marker.len();
            out.push_str(&value[i..end_marker]);
            let rest = &value[end_marker..];
            let name_len = rest
                .find(|c: char| matches!(c, '/' | '\\' | '"' | '\'') || c.is_whitespace())
                .unwrap_or(rest.len());
            if name_len > 0 {
                out.push('*');
            }
            i = end_marker + name_len;
            continue;
        }
        let ch_len = value[i..].chars().next().map_or(1, char::len_utf8);
        out.push_str(&value[i..i + ch_len]);
        i += ch_len;
    }
    out
}

fn looks_like_path(value: &str) -> bool {
    let b = value.as_bytes();
    value.starts_with('/')
        || value.starts_with("\\\\")
        || value.starts_with('~')
        || (b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && matches!(b[2], b'\\' | b'/'))
}

fn file_name(value: &str) -> &str {
    let trimmed = value.trim_end_matches(['/', '\\']);
    trimmed.rsplit(['/', '\\']).next().unwrap_or("")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cpf_partial_and_redacted() {
        let p = MaskingProfile::standard();
        assert_eq!(p.apply("cpf 123.456.789-09 ok"), "cpf ***.456.789-** ok");
        assert_eq!(p.apply("12345678909"), "***456789**");
        assert_eq!(
            MaskingProfile::strict().apply("x=123.456.789-09"),
            "x=[cpf]"
        );
        // Not 11 digits, or part of a longer token: untouched.
        assert_eq!(p.apply("1234567890"), "1234567890");
        assert_eq!(p.apply("A12345678909"), "A12345678909");
        assert_eq!(p.apply("123456789091"), "123456789091");
    }

    #[test]
    fn cnpj_kept_partial_or_redacted() {
        let keep = MaskingProfile::standard();
        assert_eq!(keep.apply("12.345.678/0001-95"), "12.345.678/0001-95");
        let partial = MaskingProfile {
            cnpj: DocumentMask::Partial,
            ..MaskingProfile::standard()
        };
        assert_eq!(partial.apply("12.345.678/0001-95"), "12.345.678/****-**");
        assert_eq!(partial.apply("12345678000195"), "12345678******");
        // Alphanumeric CNPJ (2026).
        assert_eq!(partial.apply("12.ABC.345/01DE-35"), "12.ABC.345/****-**");
        assert_eq!(partial.apply("12ABC34501DE35"), "12ABC345******");
        assert_eq!(
            MaskingProfile::strict().apply("e-CNPJ 12.345.678/0001-95"),
            "e-CNPJ [cnpj]"
        );
    }

    #[test]
    fn paths() {
        let p = MaskingProfile::standard();
        assert_eq!(
            p.apply("C:\\Users\\maria.souza\\Desktop\\nfe.xml"),
            "C:\\Users\\*\\Desktop\\nfe.xml"
        );
        assert_eq!(
            p.apply("/home/joao/x and /Users/Ana/y"),
            "/home/*/x and /Users/*/y"
        );
        let s = MaskingProfile::strict();
        assert_eq!(s.apply("C:\\Users\\maria\\Desktop\\nfe.xml"), "nfe.xml");
        assert_eq!(s.apply("signed /home/joao/a.pdf"), "signed /home/*/a.pdf");
        assert_eq!(
            MaskingProfile::none().apply("/home/joao/12345678909"),
            "/home/joao/12345678909"
        );
    }

    #[test]
    fn unicode_is_preserved() {
        let p = MaskingProfile::strict();
        assert_eq!(p.apply("João 123.456.789-09 ação"), "João [cpf] ação");
        assert_eq!(p.apply("çã12345678909"), "çã[cpf]");
    }

    #[test]
    fn profiles_deserialize() {
        let p: MaskingProfile =
            serde_json::from_str(r#"{"cpf":"redact","paths":"file_name"}"#).unwrap();
        assert_eq!(p.cpf, DocumentMask::Redact);
        assert_eq!(p.cnpj, DocumentMask::Keep);
        assert_eq!(p.paths, PathMask::FileName);
    }
}
