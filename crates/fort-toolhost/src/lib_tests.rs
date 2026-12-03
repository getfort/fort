// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use fort_config::DaemonConfig;

use crate::forbidden::{ForbiddenCache, SystemInterfaces};
use crate::relay::RelayError;
use crate::secrets::SecretValue;

#[test]
fn cache_rebuild_and_refresh_keep_the_set() {
    let cache = ForbiddenCache::new(
        Arc::new(DaemonConfig::default()),
        Arc::new(SystemInterfaces::new()),
    );
    let first = cache.current();
    assert_eq!(cache.rebuild(None), first);
    assert_eq!(cache.refresh_interfaces(), first);
    assert_eq!(cache.for_compile(), *first.set);
}

#[test]
fn secret_value_never_prints() {
    let v = SecretValue::new(b"hunter2".to_vec());
    assert_eq!(format!("{v:?}"), "[redacted]");
    assert_eq!(v.expose(), b"hunter2");
    assert_eq!(v.len(), 7);
    assert!(!v.is_empty());
}

#[test]
fn relay_errors_have_fixed_bodies() {
    assert_eq!(
        RelayError::AttestReplay.body(),
        r#"{"error":"relay_attest_replay","relay":"fort"}"#
    );
    assert_eq!(RelayError::AttestReplay.http_status(), 401);
    assert_eq!(RelayError::ToolNotReady.http_status(), 503);
    assert_eq!(RelayError::ToolTimeout.http_status(), 504);
    assert_eq!(RelayError::PeerRejected.http_status(), 403);
}

fn spec() -> crate::ToolServerSpec {
    use fort_core::policy_ir::{HealthCheck, McpOptions, ToolResources};
    crate::ToolServerSpec {
        id: crate::ToolServerId::from_ulid(ulid::Ulid::from_parts(1, 1)),
        project: fort_core::ProjectId::from_ulid(ulid::Ulid::from_parts(1, 2)),
        name: crate::ToolServerName::new("ops").unwrap(),
        image: format!("ghcr.io/acme/ops:1@sha256:{}", "a".repeat(64))
            .parse()
            .unwrap(),
        registry_auth: None,
        port: 8080,
        path: "/mcp".into(),
        command: Vec::new(),
        args: Vec::new(),
        run_as: Some((1000, 1000)),
        allow_root: false,
        env: std::collections::BTreeMap::new(),
        credentials: Vec::new(),
        backends: Vec::new(),
        resources: ToolResources {
            cpus_milli: 500,
            memory_mb: 256,
            pids: 128,
        },
        health: HealthCheck::Tcp,
        mcp: McpOptions {
            versions: std::collections::BTreeSet::new(),
            max_body_bytes: 1 << 20,
        },
        response_headers_timeout: std::time::Duration::from_secs(30),
        probe: None,
    }
}

#[test]
fn spec_hash_covers_spec_and_secret_versions() {
    let s = spec();
    let a = crate::SecretName::new("token").unwrap();
    let b = crate::SecretName::new("other").unwrap();
    let base = s.spec_hash(&[(a.clone(), 1), (b.clone(), 2)]);
    assert_eq!(base, s.spec_hash(&[(b.clone(), 2), (a.clone(), 1)]));
    assert_ne!(base, s.spec_hash(&[(a.clone(), 2), (b.clone(), 2)]));
    assert_eq!(
        s.spec_hash(&[(a.clone(), 1), (a.clone(), 2)]),
        s.spec_hash(&[(a.clone(), 2), (a.clone(), 1)])
    );
    let mut moved = spec();
    moved.port = 8081;
    assert_ne!(base, moved.spec_hash(&[(a, 1), (b, 2)]));
}

#[test]
fn spec_hash_stable_without_command() {
    // Computed with the spec as it was before `command` and `args` existed: a spec without them
    // hashes the same, so no container rolls on upgrade.
    let a = crate::SecretName::new("kube-token").unwrap();
    assert_eq!(
        spec().spec_hash(&[(a, 3)]).to_string(),
        "9126105408d9ad037fed6bf2c9907b446d93e5c249b8d2299eacf92c30b65bd9"
    );
}

#[test]
fn spec_hash_changes_with_command() {
    let a = crate::SecretName::new("kube-token").unwrap();
    let base = spec().spec_hash(&[(a.clone(), 3)]);
    let mut with_command = spec();
    with_command.command = vec!["httpd".into()];
    let mut with_args = spec();
    with_args.args = vec!["-f".into()];
    let c = with_command.spec_hash(&[(a.clone(), 3)]);
    let g = with_args.spec_hash(&[(a, 3)]);
    assert_ne!(base, c);
    assert_ne!(base, g);
    assert_ne!(c, g);
}

// The store's in-use check on delete reads `registry_auth` and `credentials[].secret` from
// `tool_servers.spec_json`; this pins those names in the spec's serialised shape.
#[test]
fn spec_json_names_its_secrets() {
    let mut s = spec();
    s.registry_auth = Some(crate::SecretName::new("reg").unwrap());
    s.credentials = vec![fort_core::policy_ir::CredentialRef {
        secret: crate::SecretName::new("tok").unwrap(),
        env: fort_core::policy_ir::EnvName::new("TOK").unwrap(),
    }];
    let v = serde_json::to_value(&s).unwrap();
    assert_eq!(v["registry_auth"], "reg");
    assert_eq!(v["credentials"][0]["secret"], "tok");
}

/// The executor decodes `tool_servers.spec_json`, which fort-api writes with `serde_json`
/// (owner decision on #156, issuecomment-6628356173): a spec reads back equal to itself.
#[test]
fn spec_json_reads_back_equal() {
    let spec = spec();
    let json = serde_json::to_string(&spec).unwrap();
    let back: crate::ToolServerSpec = serde_json::from_str(&json).unwrap();
    assert_eq!(back, spec);
}

/// A probe run on the spec changes its JSON and hash; without one, neither has a `probe` key
/// (the pinned hash above is unchanged by the field: FU decision on #194).
#[test]
fn spec_probe_omitted_unless_set() {
    let plain = spec();
    let v = serde_json::to_value(&plain).unwrap();
    assert!(v.get("probe").is_none(), "{v}");
    let mut probe = spec();
    probe.probe = Some(crate::ProbeRun {
        probe_id: fort_core::runtime::ApplyId::from_ulid(ulid::Ulid::from_parts(7, 7)),
        bundle_hash: fort_core::BundleHash::from_bytes([3; 32]),
    });
    assert_ne!(plain.spec_hash(&[]), probe.spec_hash(&[]));
    let json = serde_json::to_string(&probe).unwrap();
    let back: crate::ToolServerSpec = serde_json::from_str(&json).unwrap();
    assert_eq!(back, probe);
    // A row written before the field existed reads back as a non-probe spec.
    let old: crate::ToolServerSpec = serde_json::from_value(v).unwrap();
    assert_eq!(old, plain);
}
