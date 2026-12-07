//! The "no secret leaked" check.

/// Panics if any of `secrets` occurs in `text`. The message names `place`
/// and the index of the secret, never the secret itself.
pub fn assert_absent(place: &str, text: &str, secrets: &[String]) {
    for (index, secret) in secrets.iter().enumerate() {
        assert!(!secret.is_empty(), "secret {index} is empty");
        assert!(
            !text.contains(secret.as_str()),
            "secret {index} appears in {place}"
        );
    }
}
