//! The rules for the values the operator and the provider supply.

pub(super) const MAX_CONFIG_BYTES: usize = 4096;

pub(super) fn valid_name(value: &str) -> bool {
    value.trim() == value
        && (1..=120).contains(&value.chars().count())
        && !value.chars().any(char::is_control)
}

pub(super) fn valid_code(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_CONFIG_BYTES
        && value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ')
}
