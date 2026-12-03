//! `fort`, the Fort CLI. Composition only (ARC-004): every command lives in `fort-cli`.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

fn main() -> std::process::ExitCode {
    fort_cli::main()
}
