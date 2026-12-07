//! `sinete-ksp-setup`: registers and unregisters the key storage provider.
//!
//! The MSI runs `register` after it has copied `sinete_ksp.dll` into
//! `C:\Windows\System32` and `unregister` before it removes it. `install`
//! and `uninstall` also copy and delete the DLL and are for the CI runner,
//! which has no installer. Everything needs an administrator.

#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    #[allow(clippy::print_stderr)]
    {
        eprintln!("sinete-ksp-setup runs on Windows only");
    }
    std::process::ExitCode::FAILURE
}

#[cfg(windows)]
#[allow(clippy::print_stderr, clippy::print_stdout)]
fn main() -> std::process::ExitCode {
    use std::process::ExitCode;

    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match words.as_slice() {
        ["register"] => sinete_ksp::register_provider().map_err(|e| e.to_string()),
        ["unregister"] => sinete_ksp::unregister_provider().map_err(|e| e.to_string()),
        ["install", "--dll", dll] => install(dll),
        ["uninstall"] => uninstall(),
        _ => Err(
            "usage: sinete-ksp-setup register | unregister | install --dll <path> | uninstall"
                .to_owned(),
        ),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("sinete-ksp-setup: {message}");
            ExitCode::FAILURE
        }
    }
}

/// `C:\Windows\System32\sinete_ksp.dll`, from the system directory.
#[cfg(windows)]
fn system_dll() -> Result<std::path::PathBuf, String> {
    let root = std::env::var_os("SystemRoot").ok_or("SystemRoot is not set")?;
    Ok(std::path::Path::new(&root)
        .join("System32")
        .join(sinete_ksp::PROVIDER_IMAGE))
}

#[cfg(windows)]
fn install(dll: &str) -> Result<(), String> {
    let target = system_dll()?;
    std::fs::copy(dll, &target)
        .map_err(|e| format!("copying the DLL to {}: {e}", target.display()))?;
    sinete_ksp::register_provider().map_err(|e| e.to_string())
}

#[cfg(windows)]
fn uninstall() -> Result<(), String> {
    sinete_ksp::unregister_provider().map_err(|e| e.to_string())?;
    // A program that still has the DLL loaded keeps it open: leave it.
    let _ = std::fs::remove_file(system_dll()?);
    Ok(())
}
