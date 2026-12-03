//! A deployed tool server, in-process (SPA-464): the bundle with tool server `ops`, and the
//! tests that need it healthy (a surviving container across a restart, a secret rotation).

use std::time::Duration;

use fort_core::ledger::payload::EntryKind;
use fort_proto::v1::ToolServerState;
use fort_testkit::docker::DockerOp;
use fort_testkit::idp::FakeIdp;
use tonic::transport::Channel;

use super::approved::Human;
use super::support::{Install, stop};
use super::{api, calls, ledger_read};

const OPS_IMAGE: &str = "ghcr.io/acme/ops";

/// The digest-pinned image of tool server `ops`.
pub(crate) fn ops_image() -> String {
    format!("{OPS_IMAGE}@sha256:{}", "1".repeat(64))
}

/// Project `acme`: agent `bot` using tool server `ops` through ruleset `guard`, tool server
/// `ops` (tools `get_logs` and the destructive `delete_pod`) and the ruleset's one rule, which
/// denies `delete_pod` with reason `delete_forbidden`. With `credential`, `ops` uses secret
/// `tok` as `TOKEN`. `comment` makes a different bundle. The canonical tar, as `fort apply`
/// sends it, and the bundle's hash.
pub(crate) fn source(comment: &str, credential: bool) -> (Vec<u8>, fort_core::BundleHash) {
    let dir = std::env::temp_dir().join(format!(
        "fortd-tools-{}-{}",
        std::process::id(),
        ulid::Ulid::generate()
    ));
    let bot = format!("ghcr.io/acme/bot@sha256:{}", "2".repeat(64));
    let creds = if credential {
        "credentials:\n  - { secret: tok, env: TOKEN }\n"
    } else {
        ""
    };
    let files = [
        ("fort.yaml", "kind: Bundle\nschema_version: 1\n".to_owned()),
        (
            "projects/acme/project.yaml",
            format!("kind: Project\nname: acme\n{comment}"),
        ),
        (
            "projects/acme/agents/bot.yaml",
            format!(
                "kind: Agent\nname: bot\nimage: {bot}\ncommand: [\"/bin/bot\"]\nbinaries: [\"/bin/bot\"]\n\
                 tool_access:\n  - server: ops\n    rulesets: [guard]\n"
            ),
        ),
        (
            "projects/acme/tool-servers/ops.yaml",
            format!(
                "kind: ToolServer\nname: ops\nimage: {}\nlisten: {{ port: 8080, path: /mcp }}\n\
                 backends:\n  - {{ cidr: 10.20.0.0/16 }}\ntools:\n  - {{ name: get_logs }}\n  \
                 - {{ name: delete_pod, destructive: true }}\n{creds}",
                ops_image()
            ),
        ),
        (
            "projects/acme/rulesets/guard.yaml",
            "kind: Ruleset\nname: guard\nserver: ops\nrules:\n  - id: never-delete\n    \
             tools: [delete_pod]\n    outcome: deny\n    reason: delete_forbidden\n    \
             description: guard rule\n"
                .to_owned(),
        ),
    ];
    for (path, body) in files {
        let p = dir.join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, body).unwrap();
    }
    let out =
        fort_warden_policy::canonical_bundle(&fort_warden_policy::BundleSource::Dir(dir.clone()));
    std::fs::remove_dir_all(&dir).unwrap();
    let out = out.unwrap();
    (out.tar, out.hash)
}

/// Waits up to `within` for tool server `ops` of project `acme` to be `Ready`; its id.
pub(crate) async fn ready(ch: &Channel, within: Duration) -> Option<String> {
    let deadline = tokio::time::Instant::now() + within;
    while tokio::time::Instant::now() < deadline {
        let list = calls::tool_servers(ch, "acme").await.unwrap_or_default();
        if let Some(t) = list
            .iter()
            .find(|t| t.name == "ops" && t.state == i32::from(ToolServerState::Ready))
        {
            return Some(t.id.clone());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    None
}

/// The shortest full resync the config allows, so a reconciler pass that waits for the next
/// one (the workspace exists, then the tool server) does not take 30 s.
pub(crate) fn fast_resync(install: &mut Install) {
    let mut r = toml::Table::new();
    r.insert("resync_interval".into(), toml::Value::String("5s".into()));
    install
        .table
        .insert("reconciler".into(), toml::Value::Table(r));
}

/// Makes the image of tool server `ops` present in the install's fake Docker.
pub(crate) fn with_image(install: &Install) {
    install.docker.with_image(&ops_image(), image_info());
}

fn image_info() -> fort_toolhost::container::ImageInfo {
    fort_toolhost::container::ImageInfo {
        id: format!("sha256:{}", "9".repeat(64)),
        repo_digests: vec![ops_image()],
        user: "10001".to_owned(),
    }
}

// The harness itself: a tool server becomes Ready in-process.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tool_server_becomes_ready_in_process() {
    let mut install = Install::new().await;
    let idp = FakeIdp::start().await.unwrap();
    super::oidc::add_issuer(&mut install, &idp);
    fast_resync(&mut install);
    with_image(&install);
    let running = install.start().await.unwrap();
    let ch = api::admin(&running.cfg.api.admin_socket).await;
    let human = Human::sign_in(&idp, &install, &running).await;
    human.apply(&ch, source("", false).0, "").await.unwrap();
    let id = ready(&ch, Duration::from_secs(20)).await;
    assert!(id.is_some(), "tool server ops did not become Ready");
    stop(running).await;
}

/// How many containers the fake Docker has created, and removed, so far.
fn docker_counts(install: &Install) -> (usize, usize) {
    let n = |op| install.docker.calls_of(op).len();
    (n(DockerOp::CreateContainer), n(DockerOp::RemoveContainer))
}

/// The ids of the containers the fake Docker holds.
fn container_ids(install: &Install) -> Vec<String> {
    install
        .docker
        .containers()
        .into_iter()
        .map(|c| c.id)
        .collect()
}

/// Ledger entries of `kind` across both starts.
async fn count(install: &Install, kind: EntryKind) -> usize {
    ledger_read::entries(install, vec![kind]).await.len()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn restart_reuses_surviving_tool_container() {
    // One fake Docker across two starts: the first start deploys tool server `ops` (container
    // C); the stop leaves C running, as a real daemon stop does; the second start adopts C
    // before the reconciler runs. No second create, no removal, C is the healthy endpoint.
    let mut install = Install::new().await;
    let idp = FakeIdp::start().await.unwrap();
    super::oidc::add_issuer(&mut install, &idp);
    fast_resync(&mut install);
    with_image(&install);
    let running = install.start().await.unwrap();
    let ch = api::admin(&running.cfg.api.admin_socket).await;
    let human = Human::sign_in(&idp, &install, &running).await;
    human.apply(&ch, source("", false).0, "").await.unwrap();
    assert!(
        ready(&ch, Duration::from_secs(20)).await.is_some(),
        "first start"
    );
    let first = container_ids(&install);
    assert_eq!(first.len(), 1, "one container");
    assert_eq!(docker_counts(&install), (1, 0));
    stop(running).await;
    while install.notified(Duration::from_millis(50)).is_some() {}
    assert_eq!(
        container_ids(&install),
        first,
        "the stop leaves the container running"
    );
    let running = install.start().await.unwrap();
    let ch = api::admin(&running.cfg.api.admin_socket).await;
    assert!(
        ready(&ch, Duration::from_secs(20)).await.is_some(),
        "second start"
    );
    // Give the reconciler a few passes to do the wrong thing, if it would.
    tokio::time::sleep(Duration::from_secs(11)).await;
    assert_eq!(
        docker_counts(&install),
        (1, 0),
        "no new container, none removed"
    );
    assert_eq!(
        container_ids(&install),
        first,
        "the same container is the endpoint"
    );
    stop(running).await;
    assert_eq!(
        count(&install, EntryKind::ToolServerDeployed).await,
        1,
        "revision 1 only"
    );
    let stopped = ledger_read::entries(&install, vec![EntryKind::ToolServerStopped]).await;
    assert!(
        stopped.is_empty(),
        "no tool_server_stopped, orphan or otherwise"
    );
}

// rule: design/10 §3.4 rolling replace
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rotation_replaces_once_then_converges() {
    // A `PutToolSecret` for a credential a healthy tool server uses leads to exactly one more
    // container create (one rolling replace), and then the server stays current: no further
    // create or removal over the next resync passes. Through the API, the reconciler and the
    // tool host together.
    let mut install = Install::new().await;
    let idp = FakeIdp::start().await.unwrap();
    super::oidc::add_issuer(&mut install, &idp);
    fast_resync(&mut install);
    with_image(&install);
    let running = install.start().await.unwrap();
    let ch = api::admin(&running.cfg.api.admin_socket).await;
    let human = Human::sign_in(&idp, &install, &running).await;
    // A fresh install has no project, and `PutToolSecret` resolves an existing one.
    calls::create_project(&ch, "acme").await.unwrap();
    assert_eq!(
        calls::put_secret(&ch, "acme", "tok", b"v1").await.unwrap(),
        1
    );
    human.apply(&ch, source("", true).0, "").await.unwrap();
    assert!(
        ready(&ch, Duration::from_secs(20)).await.is_some(),
        "deployed with the credential"
    );
    let before = container_ids(&install);
    assert_eq!((before.len(), docker_counts(&install)), (1, (1, 0)));
    // The rotation: version 2 of the credential.
    assert_eq!(
        calls::put_secret(&ch, "acme", "tok", b"v2").await.unwrap(),
        2
    );
    let replaced = async {
        loop {
            // Created, the old one removed after it, and the server healthy again.
            if docker_counts(&install) == (2, 1)
                && ready(&ch, Duration::from_millis(1)).await.is_some()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(30), replaced)
        .await
        .expect("the rotation replaces the container");
    let after = container_ids(&install);
    assert_eq!(after.len(), 1, "one container serves");
    assert!(!after.contains(&before[0]), "the old container is gone");
    assert_eq!(docker_counts(&install), (2, 1), "one create, one removal");
    // Then it converges: two more resync passes, and an apply of the identical source.
    tokio::time::sleep(Duration::from_secs(6)).await;
    let (tar, hash) = source("", true);
    human.apply(&ch, tar, &hash.to_string()).await.unwrap();
    tokio::time::sleep(Duration::from_secs(11)).await;
    assert_eq!(
        docker_counts(&install),
        (2, 1),
        "no further create or removal"
    );
    assert_eq!(container_ids(&install), after);
    stop(running).await;
}
