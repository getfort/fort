//! OPS-018 and SEC-005 at start-up: unusable or wrongly owned key material exits 78, before
//! anything is ready.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use super::support::{Install, euid};
use crate::keys::Owners;
use crate::startup::{EX_CONFIG, StartOptions};

fn put(path: &Path, bytes: &[u8], mode: u32) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn chmod(path: &Path, mode: u32) {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// A fresh install with `edit` applied refuses to start with exit 78.
async fn refused_78(what: &str, edit: impl FnOnce(&Install)) {
    let install = Install::new().await;
    edit(&install);
    let f = install.refused(install.options()).await;
    assert_eq!(f.exit, EX_CONFIG, "{what}: {f:?}");
}

// contract: OPS-018
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ops_018_exit_78() {
    refused_78("attest key missing", |i| {
        std::fs::remove_file(i.path("keys/attest.key")).unwrap();
    })
    .await;
    refused_78("attest key short", |i| {
        put(&i.path("keys/attest.key"), &[7; 31], 0o600);
    })
    .await;
    refused_78("ledger key 0644", |i| {
        chmod(&i.path("keys/ledger.ed25519"), 0o644);
    })
    .await;
    refused_78("JWT key malformed", |i| {
        put(&i.path("tls/jwt/public.pem"), b"not a key", 0o644);
    })
    .await;
    refused_78("JWT kid empty", |i| {
        put(&i.path("tls/jwt/kid"), b"", 0o644);
    })
    .await;
    refused_78("API TLS key malformed", |i| {
        put(&i.path("tls/api/mcp-gate.key"), b"junk", 0o600);
    })
    .await;
    refused_78("API certificate malformed", |i| {
        put(&i.path("tls/api/mcp-gate.pem"), b"junk", 0o644);
    })
    .await;
    refused_78("OTLP token empty", |i| {
        put(&i.path("keys/otlp.token"), b"", 0o600);
    })
    .await;
}

// contract: SEC-005
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sec_005_startup_key_modes() {
    for key in [
        "keys/attest.key",
        "keys/ledger.ed25519",
        "keys/otlp.token",
        "tls/api/mcp-gate.key",
        "tls/gate/mcp-gate.key",
        "keys/openshell-operator.key",
    ] {
        refused_78(&format!("{key} at 0640"), |i| {
            chmod(&i.path(key), 0o640);
        })
        .await;
    }
    for leaf in [
        "tls/api/mcp-gate.pem",
        "tls/gate/mcp-gate.pem",
        "keys/openshell-operator.pem",
    ] {
        refused_78(&format!("{leaf} group-writable"), |i| {
            chmod(&i.path(leaf), 0o664);
        })
        .await;
    }
    for anchor in [
        "tls/ca.pem",
        "tls/jwt/public.pem",
        "tls/jwt/kid",
        "tls/openshell-ca.pem",
    ] {
        refused_78(&format!("{anchor} group-writable"), |i| {
            chmod(&i.path(anchor), 0o664);
        })
        .await;
        refused_78(&format!("{anchor} a symlink"), |i| {
            let (p, real) = (i.path(anchor), i.path("tls/real"));
            std::fs::rename(&p, &real).unwrap();
            std::os::unix::fs::symlink(&real, &p).unwrap();
        })
        .await;
    }
    // The production rule: trust anchors owned by root, which the test user's are not.
    let install = Install::new().await;
    let me = euid();
    if me == 0 {
        return; // root owns the test's anchors too
    }
    let opts = StartOptions {
        owners: Owners { root: 0, fort: me },
        ..install.options()
    };
    assert_eq!(install.refused(opts).await.exit, EX_CONFIG);
}

// contract: OPS-018
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ops_018_interceptor_key_exit_78() {
    // The interceptor's gateway JWT files configured apart from the gate's (gate 3 round 1):
    // the gate's are good, the interceptor's key is malformed or its kid empty, each with the
    // right owner and mode, so only the interceptor's own loader can refuse it.
    for (key, kid) in [(&b"not a key"[..], &b"kid-2"[..]), (&b""[..], &b""[..])] {
        let mut install = Install::new().await;
        let dir = install.path("tls/jwt-icp");
        std::fs::create_dir_all(&dir).unwrap();
        let key = if key.is_empty() {
            std::fs::read(install.path("tls/jwt/public.pem")).unwrap()
        } else {
            key.to_vec()
        };
        put(&dir.join("public.pem"), &key, 0o644);
        put(&dir.join("kid"), kid, 0o644);
        let icp = install
            .table
            .get_mut("interceptor")
            .unwrap()
            .as_table_mut()
            .unwrap();
        let s = |p: std::path::PathBuf| toml::Value::String(p.display().to_string());
        icp.insert("gateway_jwt_public_key".into(), s(dir.join("public.pem")));
        icp.insert("gateway_jwt_kid_path".into(), s(dir.join("kid")));
        let f = install.refused(install.options()).await;
        assert_eq!(f.exit, EX_CONFIG, "{f:?}");
    }
}
