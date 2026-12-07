//! The names the provider, the registration and the pipe agree on.

/// The name the provider is registered under and that certificates carry in
/// their key provider information.
pub const PROVIDER_NAME: &str = "Sinete Key Storage Provider";

/// The file name the provider is registered with. It must be a bare file
/// name with the DLL in `C:\Windows\System32`: a full path registers and
/// then fails to open with `NTE_PROVIDER_DLL_FAIL` (spike S0w).
pub const PROVIDER_IMAGE: &str = "sinete_ksp.dll";

/// The name of the agent's pipe for the user with the security identifier
/// `sid`.
#[must_use]
pub fn pipe_name(sid: &str) -> String {
    format!(r"\\.\pipe\sinete-agent-{sid}")
}

#[cfg(test)]
mod name_tests {
    use super::*;

    #[test]
    fn the_pipe_is_named_after_the_user() {
        assert_eq!(
            pipe_name("S-1-5-21-1-2-3-1001"),
            r"\\.\pipe\sinete-agent-S-1-5-21-1-2-3-1001"
        );
    }
}
