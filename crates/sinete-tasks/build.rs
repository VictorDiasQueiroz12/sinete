//! Enables the database tests only when `DATABASE_URL` is set, like
//! `sinete-db` (see its `build.rs`).

fn main() {
    println!("cargo::rustc-check-cfg=cfg(sinete_tasks_db_tests)");
    println!("cargo::rerun-if-env-changed=DATABASE_URL");
    if std::env::var_os("DATABASE_URL").is_some_and(|v| !v.is_empty()) {
        println!("cargo::rustc-cfg=sinete_tasks_db_tests");
    }
}
