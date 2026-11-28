//! Compiles `proto/` with protox (pure Rust, no `protoc` binary) and
//! generates the prost messages and tonic services.

#![allow(clippy::print_stdout)]

use std::path::PathBuf;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?).join("../../proto");
    let file = root.join("sinete/v1/vault.proto");
    println!("cargo:rerun-if-changed={}", root.display());

    let fds = protox::compile([&file], [&root])?;
    tonic_prost_build::configure()
        .build_server(true)
        .build_client(true)
        // Transport (connect helpers) is chosen by the crates that serve or
        // dial, not by the contract.
        .build_transport(false)
        // Messages that carry secrets get a redacted Debug in lib.rs.
        .skip_debug(["sinete.v1.UnsealRequest", "sinete.v1.ImportPkcs12Request"])
        .compile_fds(fds)?;
    Ok(())
}
