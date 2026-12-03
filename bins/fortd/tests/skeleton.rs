//! The binary's exits that need no root: an invalid configuration exits 78 (OPS-018), a valid
//! one whose key files are unusable exits 78 at the key check (SEC-005; the production owner
//! rule, `root: 0`, is covered in-process), and an unknown argument exits 2.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::Command;

fn fortd(config: &str, name: &str) -> (Option<i32>, String) {
    let path = std::env::temp_dir().join(format!("fortd-{name}-{}.toml", std::process::id()));
    std::fs::write(&path, config).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_fortd"))
        .arg("--config")
        .arg(&path)
        .env("NO_COLOR", "1")
        // The temp key layout needs FORT_DEV's development key directory.
        .env("FORT_DEV", "1")
        .output()
        .unwrap();
    std::fs::remove_file(&path).unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn fortd_exits_78_without_usable_keys() {
    let dir = std::env::temp_dir().join(format!("fortd-skeleton-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for d in ["data", "run", "keys", "tls"] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
    }
    let p = |d: &str| dir.join(d).display().to_string();
    let config = format!(
        "[openshell]\ndocker0_ip = \"172.17.0.1\"\n[console]\nenabled = false\n[daemon]\ndata_dir = \"{}\"\nrun_dir = \"{}\"\nkeys_dir = \"{}\"\ntls_dir = \"{}\"\n[attest]\nkey_path = \"{}/attest.key\"\n",
        p("data"),
        p("run"),
        p("keys"),
        p("tls"),
        p("keys"),
    );
    let (code, log) = fortd(&config, "valid");
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(code, Some(78), "{log}");
    assert!(log.contains("attest.key_path"), "{log}");
}

#[test]
fn fortd_exits_78_on_invalid_configuration() {
    let (code, log) = fortd("[no_such_section]\n", "invalid");
    assert_eq!(code, Some(78), "{log}");
    let out = Command::new(env!("CARGO_BIN_EXE_fortd"))
        .arg("--bogus")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}

// contract: OPS-018
#[test]
fn fortd_exits_78_on_gate_deny_mode() {
    // `[gate] deny_mode` is gone (SPA-359): a config that sets it is refused, naming the key.
    for v in ["http_403", "jsonrpc_result"] {
        let config =
            format!("[openshell]\ndocker0_ip = \"172.17.0.1\"\n[gate]\ndeny_mode = \"{v}\"\n");
        let (code, log) = fortd(&config, &format!("deny-mode-{v}"));
        assert_eq!(code, Some(78), "{v}: {log}");
        assert!(log.contains("deny_mode"), "{v}: {log}");
    }
}
