//! `fort-e2e dns-stub --listen <addr>:53 --allow <file> [--fixed <file>] --log <dir>`: the DNS stub of the egress
//! guard (task M18a). Started twice by `cargo xtask e2e`.

#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use fort_e2e::dns::{self, Allow, Config, Log};
use fort_e2e::fixed::Fixed;

fn arg(args: &[String], name: &str) -> Option<String> {
    let at = args.iter().position(|a| a == name)?;
    args.get(at + 1).cloned()
}

fn config(args: &[String]) -> Result<Config, String> {
    let listen: SocketAddr = arg(args, "--listen")
        .ok_or("--listen <addr>:53")?
        .parse()
        .map_err(|e| format!("--listen: {e}"))?;
    let allow_file = PathBuf::from(arg(args, "--allow").ok_or("--allow <file>")?);
    let log = PathBuf::from(arg(args, "--log").ok_or("--log <dir>")?);
    let allow = std::fs::read_to_string(&allow_file)
        .map_err(|e| format!("{}: {e}", allow_file.display()))?;
    let resolv = std::fs::read_to_string("/run/systemd/resolve/resolv.conf")
        .map_err(|e| format!("/run/systemd/resolve/resolv.conf: {e}"))?;
    let upstream = dns::upstream_from_resolv(&resolv, &[listen.ip()])
        .ok_or("no upstream nameserver in /run/systemd/resolve/resolv.conf")?;
    let allow = Allow::parse(&allow);
    let fixed = match arg(args, "--fixed") {
        Some(file) => Fixed::parse(
            &std::fs::read_to_string(&file).map_err(|e| format!("{file}: {e}"))?,
            &allow,
        )?,
        None => Fixed::default(),
    };
    Ok(Config {
        listen,
        allow,
        fixed,
        log: Log::new(&log),
        upstream,
        search: dns::search_from_resolv(&resolv),
        admit: fort_e2e::dns_admit::Admit::nft(),
    })
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().map(String::as_str) != Some("dns-stub") {
        eprintln!(
            "usage: fort-e2e dns-stub --listen <addr>:53 --allow <file> [--fixed <file>] --log <dir>"
        );
        return ExitCode::from(2);
    }
    let cfg = match config(&args) {
        Ok(cfg) => cfg,
        Err(e) => {
            eprintln!("fort-e2e dns-stub: {e}");
            return ExitCode::from(2);
        }
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("fort-e2e dns-stub: runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    match runtime.block_on(dns::serve(cfg)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("fort-e2e dns-stub: {e}");
            ExitCode::FAILURE
        }
    }
}
