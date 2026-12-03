//! Compile Postgres integration tests when a test server is configured.

#[allow(
    clippy::print_stdout,
    reason = "Cargo reads build directives from stdout"
)]
fn main() {
    println!("cargo::rustc-check-cfg=cfg(sinete_db_tests)");
    println!("cargo::rerun-if-env-changed=DATABASE_URL");
    if std::env::var_os("DATABASE_URL").is_some_and(|url| !url.is_empty()) {
        println!("cargo::rustc-cfg=sinete_db_tests");
    }
}
