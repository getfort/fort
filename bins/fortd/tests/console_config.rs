//! fortd refuses to start with the console on a non-loopback address without TLS (CON-006).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::Command;

#[test]
fn con_006_plain_not_loopback_refused() {
    // contract: CON-006 (C-15: `listen = 0.0.0.0:7451` and no TLS: exit 78)
    let config = "[openshell]\ndocker0_ip = \"172.17.0.1\"\n\
        [[auth.oidc.issuers]]\nname = \"corp\"\nissuer = \"https://idp.example.test\"\nclient_id = \"fort\"\ndefault = true\n\
        [console]\nenabled = true\nlisten = \"0.0.0.0:7451\"\npublic_url = \"https://console.example.test\"\n";
    let path = std::env::temp_dir().join(format!("fortd-console-{}.toml", std::process::id()));
    std::fs::write(&path, config).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_fortd"))
        .arg("--config")
        .arg(&path)
        .env("NO_COLOR", "1")
        .env_remove("FORT_DEV")
        .output()
        .unwrap();
    std::fs::remove_file(&path).unwrap();
    let log = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(78), "{log}");
    assert!(
        log.contains("not loopback") && log.contains("CON-006"),
        "{log}"
    );
}
