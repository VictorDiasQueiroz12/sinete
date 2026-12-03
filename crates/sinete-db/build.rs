//! Enables the database integration tests only when `DATABASE_URL` is set.
//!
//! `#[sqlx::test]` needs a live Postgres. Without `DATABASE_URL` the tests in
//! `tests/` compile to nothing, so `cargo test --workspace` stays green on a
//! machine without Postgres; CI and `docker compose run --rm dev` set it.

fn main() {
    println!("cargo::rustc-check-cfg=cfg(sinete_db_tests)");
    println!("cargo::rerun-if-env-changed=DATABASE_URL");
    println!("cargo::rerun-if-changed=migrations");
    println!("cargo::rerun-if-changed=upgrade");
    if std::env::var_os("DATABASE_URL").is_some_and(|v| !v.is_empty()) {
        println!("cargo::rustc-cfg=sinete_db_tests");
    }
}
