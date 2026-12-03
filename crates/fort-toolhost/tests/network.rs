//! The `fort-tools` network (design/10 §3.1): created when missing, every option verified when
//! present, over `FakeDocker`.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used)]

use fort_testkit::docker::{DockerOp, FakeDocker};
use fort_toolhost::container::{DockerError, NetworkInfo};
use fort_toolhost::network::{
    OPT_BRIDGE_NAME, OPT_ENABLE_ICC, OPT_ENABLE_IP_MASQUERADE, ensure_network,
};
use fort_toolhost::{ToolHostError, ToolhostConfig};

/// One change to a correct network, named for the failure message.
type Edit = (&'static str, fn(&mut NetworkInfo));

/// The network as `ensure_network` creates it.
async fn created() -> NetworkInfo {
    let fake = FakeDocker::new();
    ensure_network(&fake, &ToolhostConfig::default())
        .await
        .unwrap();
    fake.network("fort-tools").unwrap()
}

#[tokio::test]
async fn network_created_when_missing() {
    let cfg = ToolhostConfig::default();
    let fake = FakeDocker::new();
    ensure_network(&fake, &cfg).await.unwrap();
    let net = fake.network("fort-tools").unwrap();
    assert_eq!(net.driver, "bridge");
    assert_eq!(net.subnets, vec!["172.30.0.0/24".to_owned()]);
    assert_eq!(net.options[OPT_BRIDGE_NAME], "arc-tools0");
    assert_eq!(net.options[OPT_ENABLE_ICC], "false");
    assert_eq!(net.options[OPT_ENABLE_IP_MASQUERADE], "true");
    assert!(!net.ipv6);
    assert_eq!(net.labels["fort.io/managed-by"], "fortd");
    // Present and correct: verified, not created again.
    ensure_network(&fake, &cfg).await.unwrap();
    assert_eq!(fake.calls_of(DockerOp::CreateNetwork).len(), 1);
}

#[tokio::test]
async fn network_mismatch_refused() {
    let good = created().await;
    let edits: [Edit; 10] = [
        ("driver", |n| n.driver = "overlay".into()),
        ("subnet", |n| n.subnets = vec!["172.31.0.0/24".into()]),
        ("extra subnet", |n| n.subnets.push("fd00::/64".into())),
        ("bridge name", |n| {
            n.options.insert(OPT_BRIDGE_NAME.into(), "docker1".into());
        }),
        ("icc on", |n| {
            n.options.insert(OPT_ENABLE_ICC.into(), "true".into());
        }),
        ("icc unset", |n| {
            n.options.remove(OPT_ENABLE_ICC);
        }),
        ("masquerade off", |n| {
            n.options
                .insert(OPT_ENABLE_IP_MASQUERADE.into(), "false".into());
        }),
        ("ipv6", |n| n.ipv6 = true),
        ("label", |n| {
            n.labels.clear();
        }),
        ("label value", |n| {
            n.labels
                .insert("fort.io/managed-by".into(), "someone".into());
        }),
    ];
    for (what, edit) in edits {
        let mut net = good.clone();
        edit(&mut net);
        let fake = FakeDocker::new();
        fake.with_network("fort-tools", net);
        let r = ensure_network(&fake, &ToolhostConfig::default()).await;
        assert!(matches!(r, Err(ToolHostError::Network)), "{what}");
        assert!(fake.calls_of(DockerOp::CreateNetwork).is_empty(), "{what}");
    }
    let down = FakeDocker::new();
    down.fail(DockerOp::InspectNetwork, DockerError::Unavailable);
    let r = ensure_network(&down, &ToolhostConfig::default()).await;
    assert!(matches!(r, Err(ToolHostError::DockerUnavailable)));
    let refused = FakeDocker::new();
    refused.fail(DockerOp::CreateNetwork, DockerError::Failed);
    let r = ensure_network(&refused, &ToolhostConfig::default()).await;
    assert!(matches!(r, Err(ToolHostError::Network)));
}
