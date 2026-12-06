//! Enables the database integration tests only when `DATABASE_URL` is set,
//! as in `sinete-db`: without it `tests/postgres.rs` compiles to nothing.

fn main() {
    println!("cargo::rustc-check-cfg=cfg(sinete_portal_db_tests)");
    println!("cargo::rerun-if-env-changed=DATABASE_URL");
    if std::env::var_os("DATABASE_URL").is_some_and(|v| !v.is_empty()) {
        println!("cargo::rustc-cfg=sinete_portal_db_tests");
    }
}
