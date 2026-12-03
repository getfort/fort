//! Generates tonic client and server stubs for the vendored OpenShell v0.1.9 protos
//! (`third_party/openshell/proto`, design/06 D1) and a descriptor set, with the pure-Rust
//! `protox` compiler, so no `protoc` binary is needed or run. Only with the `runtime` feature:
//! `render` and `profiles` compile no proto.

// `fuzzing` is the cfg `cargo fuzz` sets (the OTLP fuzz target's entry point, M18d). It is
// declared here, not in `[lints.rust]`, because the crate inherits the workspace lints.
#[cfg(feature = "runtime")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("cargo::rustc-check-cfg=cfg(fuzzing)");
    generate()
}

#[cfg(not(feature = "runtime"))]
fn main() {
    println!("cargo::rustc-check-cfg=cfg(fuzzing)");
}

/// Every vendored proto except `test.proto` (upstream's persistence-test message) and
/// `supervisor_host.proto` (the shared-supervisor attach stream, which nothing here imports).
#[cfg(feature = "runtime")]
const PROTOS: &[&str] = &[
    "compute_driver.proto",
    "credential_driver.proto",
    "datamodel.proto",
    "extension.proto",
    "gateway_interceptor.proto",
    "isolation_backend.proto",
    "openshell.proto",
    "options.proto",
    "pagination.proto",
    "sandbox.proto",
    "sandbox_protocol.proto",
    "supervisor_middleware.proto",
];

#[cfg(feature = "runtime")]
fn generate() -> Result<(), Box<dyn std::error::Error>> {
    use std::path::PathBuf;

    let manifest = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR")?);
    let root = manifest.join("../../third_party/openshell/proto");
    println!("cargo:rerun-if-changed={}", root.display());
    let out = PathBuf::from(std::env::var("OUT_DIR")?);

    let mut compiler = protox::Compiler::new([&root])?;
    compiler.include_imports(true).open_files(PROTOS)?;
    std::fs::write(
        out.join("openshell_descriptor.bin"),
        compiler.encode_file_descriptor_set(),
    )?;
    tonic_prost_build::configure()
        .build_client(true)
        .build_server(true)
        // Server methods the fake (`fake_server`, M08a) does not implement answer UNIMPLEMENTED.
        .generate_default_stubs(true)
        .include_file("openshell.rs")
        .compile_fds(compiler.file_descriptor_set())?;
    Ok(())
}
