//! Compiles `proto/qdrant_sec/v1/sec.proto` with protox (pure Rust, no `protoc`) and
//! tonic-build. The gRPC server shares the REST command layer.

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../proto");
    let file = root.join("qdrant_sec/v1/sec.proto");
    println!("cargo:rerun-if-changed={}", file.display());
    let fds = protox::compile([&file], [&root])?;
    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile_fds(fds)?;
    Ok(())
}
