//! The hardened create request (design/10 §3.2, TLH-002, TLH-011) and credentials by env only
//! (§3.5, TLH-003), over `FakeDocker` and a map of secrets.

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod support;

use fort_core::toolhost::SpecHash;
use fort_testkit::docker::{DockerOp, FakeDocker};
use fort_toolhost::container::builder::{self, CreateRequest};
use fort_toolhost::container::image::ensure_image;
use fort_toolhost::container::labels::{self, ContainerLabels};
use fort_toolhost::container::{Docker, ImageInfo};
use fort_toolhost::{Resources, ToolHostError, ToolServerSpec, ToolhostConfig};
use support::{KUBE_TOKEN, MapSecrets, REGISTRY_PASSWORD, RELAY_TOKEN, ctx, image, name, spec};

/// Builds `spec` on `image` with the sample context, `probe` as its probe id.
async fn build(
    secrets: &MapSecrets,
    spec: &ToolServerSpec,
    image: &ImageInfo,
    probe: Option<&str>,
) -> Result<CreateRequest, ToolHostError> {
    let (hash, cfg) = (SpecHash::from_bytes([7; 32]), ToolhostConfig::default());
    builder::build(secrets, spec, image, &hash, &ctx(probe), &cfg).await
}

async fn sample() -> CreateRequest {
    build(&MapSecrets::sample(), &spec(), &image(), None)
        .await
        .unwrap()
}

fn user(u: &str) -> ImageInfo {
    ImageInfo {
        user: u.to_owned(),
        ..image()
    }
}

/// JSON with sorted keys, so label and tmpfs maps snapshot deterministically.
fn sorted_json(v: &impl serde::Serialize) -> String {
    let jcs = serde_jcs::to_string(v).unwrap();
    let value: serde_json::Value = serde_json::from_str(&jcs).unwrap();
    serde_json::to_string_pretty(&value).unwrap()
}

// contract: TLH-002
#[tokio::test]
async fn tlh_002_create_request_with_command() {
    // Without a command, the image's own entrypoint and cmd run.
    let req = sample().await;
    assert!(req.body().entrypoint.is_none() && req.body().cmd.is_none());
    let mut s = spec();
    s.command = vec!["httpd".into()];
    s.args = vec!["-f".into(), "-p".into(), "8080".into()];
    let req = build(&MapSecrets::sample(), &s, &image(), None)
        .await
        .unwrap();
    let body = req.body();
    assert_eq!(body.entrypoint.as_deref(), Some(&["httpd".to_owned()][..]));
    assert_eq!(body.cmd.as_ref().map(Vec::len), Some(3));
    // Credentials still reach the container through env only (TLH-003).
    let argv = format!("{:?}{:?}", body.entrypoint, body.cmd);
    assert!(!argv.contains(KUBE_TOKEN));
    let snap = serde_json::json!({ "entrypoint": body.entrypoint, "cmd": body.cmd });
    // A command alone: no cmd is sent, and Docker runs the command without the image's cmd.
    let mut only = spec();
    only.command = vec!["httpd".into()];
    let req = build(&MapSecrets::sample(), &only, &image(), None)
        .await
        .unwrap();
    assert!(req.body().entrypoint.is_some() && req.body().cmd.is_none());
    // Args alone replace the image's cmd and keep its entrypoint.
    let mut args_only = spec();
    args_only.args = vec!["-v".into()];
    let req = build(&MapSecrets::sample(), &args_only, &image(), None)
        .await
        .unwrap();
    assert!(req.body().entrypoint.is_none() && req.body().cmd.is_some());
    insta::assert_snapshot!("tlh_002_create_request_with_command", sorted_json(&snap));
}

// contract: TLH-002
#[tokio::test]
async fn tlh_002_container_spec_snapshot() {
    let req = sample().await;
    let body = req.body();
    let hc = body.host_config.as_ref().unwrap();
    assert_eq!(req.name(), support::container_name(&spec(), "acme", 3));
    assert!(body.exposed_ports.is_none() && body.networking_config.is_none());
    assert_eq!(hc.network_mode.as_deref(), Some("fort-tools"));
    assert!(hc.port_bindings.as_ref().unwrap().is_empty());
    assert_eq!(hc.publish_all_ports, Some(false));
    assert_eq!(
        body.image,
        Some(image().id),
        "created from the verified image id"
    );
    let parsed = ContainerLabels::parse(body.labels.as_ref().unwrap()).unwrap();
    assert_eq!(
        (parsed.tool_server, parsed.rev, parsed.probe),
        (spec().id, 3, None)
    );
    let snap = serde_json::json!({ "name": req.name(), "body": body });
    insta::assert_snapshot!("tlh_002_create_request", sorted_json(&snap));

    // R101: a probe container also carries `fort.io/probe` = `fort.io/apply-id`.
    let probe = build(&MapSecrets::sample(), &spec(), &image(), Some("p1"))
        .await
        .unwrap();
    let l = probe.body().labels.as_ref().unwrap();
    assert_eq!((&*l[labels::PROBE], &*l[labels::APPLY_ID]), ("p1", "p1"));
}

// contract: TLH-011
#[tokio::test]
async fn tlh_011_container_hardening_snapshot() {
    let req = sample().await;
    let body = req.body();
    let hc = body.host_config.as_ref().unwrap();
    assert_eq!(body.user.as_deref(), Some("10001"));
    assert_eq!(
        (hc.cap_drop.clone(), hc.cap_add.clone()),
        (Some(vec!["ALL".into()]), Some(vec![]))
    );
    assert_eq!(
        hc.security_opt,
        Some(vec!["no-new-privileges:true".to_owned()])
    );
    assert_eq!(
        (hc.readonly_rootfs, hc.privileged),
        (Some(true), Some(false))
    );
    assert_eq!(
        (hc.binds.clone(), hc.volumes_from.clone()),
        (Some(vec![]), Some(vec![]))
    );
    assert_eq!(hc.mounts, Some(vec![]));
    assert_eq!(hc.ipc_mode.as_deref(), Some("private"));
    assert_eq!(
        hc.tmpfs.as_ref().unwrap()["/tmp"],
        "rw,noexec,nosuid,nodev,size=64m"
    );
    assert_eq!(
        (hc.nano_cpus, hc.pids_limit),
        (Some(500_000_000), Some(128))
    );
    assert_eq!(
        (hc.memory, hc.memory_swap),
        (Some(256 << 20), Some(256 << 20))
    );
    let snap = serde_json::json!({ "user": body.user, "host_config": hc });
    insta::assert_snapshot!("tlh_011_hardening", sorted_json(&snap));
}

// contract: TLH-011
#[tokio::test]
async fn tlh_011_root_refused() {
    let secrets = MapSecrets::sample();
    let refused = [
        "", "root", "0", "0:0", "0:1000", "node", "nonroot", "1000:", " 1000", "+1000", "1000:+1",
    ];
    for u in refused {
        let r = build(&secrets, &spec(), &user(u), None).await;
        assert!(matches!(r, Err(ToolHostError::RootImage)), "{u:?}");
    }
    for u in ["1000", "1000:1000"] {
        let req = build(&secrets, &spec(), &user(u), None).await.unwrap();
        assert_eq!(req.body().user.as_deref(), Some(u));
    }
    let mut s = spec();
    s.run_as = Some((1000, 1000));
    let req = build(&secrets, &s, &user(""), None).await.unwrap();
    assert_eq!(req.body().user.as_deref(), Some("1000:1000"));
    s.run_as = Some((0, 0));
    let r = build(&secrets, &s, &image(), None).await;
    assert!(matches!(r, Err(ToolHostError::RootImage)));
    s.allow_root = true;
    let req = build(&secrets, &s, &image(), None).await.unwrap();
    assert_eq!(req.body().user.as_deref(), Some("0:0"));
    s.run_as = None;
    let req = build(&secrets, &s, &user(""), None).await.unwrap();
    assert_eq!(req.body().user.as_deref(), Some("0"));
}

// contract: TLH-011
#[tokio::test]
async fn tlh_011_resource_limits() {
    let secrets = MapSecrets::sample();
    let limits = |cpus_milli, memory_mb, pids| Resources {
        cpus_milli,
        memory_mb,
        pids,
    };
    let over = [
        (0, 256, 128),
        (4001, 256, 128),
        (500, 0, 128),
        (500, 8193, 128),
    ];
    for (c, m, p) in over.into_iter().chain([(500, 256, 0), (500, 256, 4097)]) {
        let mut s = spec();
        s.resources = limits(c, m, p);
        let r = build(&secrets, &s, &image(), None).await;
        assert!(
            matches!(r, Err(ToolHostError::ResourceLimit)),
            "{c} {m} {p}"
        );
    }
    let mut s = spec();
    s.resources = limits(4000, 8192, 4096);
    assert!(build(&secrets, &s, &image(), None).await.is_ok());
}

// contract: TLH-003
#[tokio::test]
async fn tlh_003_credentials_only_in_tool_env() {
    let (fake, secrets) = (FakeDocker::new(), MapSecrets::sample());
    let mut s = spec();
    s.registry_auth = Some(name("registry"));
    let creds = builder::registry_credentials(&secrets, &s).await.unwrap();
    assert_eq!(format!("{creds:?}"), "Some([redacted])");
    let img = ensure_image(&fake, &s.image, creds.as_ref()).await.unwrap();
    let req = build(&secrets, &s, &img, None).await.unwrap();
    fake.create_container(req.name(), req.body()).await.unwrap();

    let env = req.body().env.clone().unwrap();
    for e in [
        format!("KUBE_TOKEN={KUBE_TOKEN}"),
        format!("FORT_RELAY_TOKEN={RELAY_TOKEN}"),
        "FORT_TOOL_SERVER=ops".to_owned(),
        "FORT_PROJECT=acme".to_owned(),
    ] {
        assert!(env.contains(&e), "{e}");
    }
    let mut without_env = req.body().clone();
    without_env.env = None;
    let rest = format!(
        "{} {}",
        req.name(),
        serde_json::to_string(&without_env).unwrap()
    );
    let debug = format!("{req:?}");
    for secret in [KUBE_TOKEN, REGISTRY_PASSWORD, RELAY_TOKEN] {
        assert!(
            !rest.contains(secret) && !debug.contains(secret),
            "{secret}"
        );
    }
    assert!(!env.iter().any(|e| e.contains(REGISTRY_PASSWORD)));
    let calls = fake.calls();
    let with_auth: Vec<_> = calls.iter().filter(|c| c.auth.is_some()).collect();
    assert_eq!(
        with_auth.len(),
        1,
        "the registry secret reaches the pull only"
    );
    assert_eq!(with_auth[0].op, DockerOp::PullImage);
    assert_eq!(with_auth[0].auth.as_deref(), Some(REGISTRY_PASSWORD));
}

// contract: TLH-003
#[tokio::test]
async fn tlh_003_env_reserved_and_secret_errors() {
    let secrets = MapSecrets::sample();
    let (mut fort_key, mut reserved, mut collides) = (spec(), spec(), spec());
    fort_key
        .env
        .insert("FORT_RELAY_TOKEN".to_owned(), "x".to_owned());
    reserved.credentials[0].env = "FORT_PROJECT".parse().unwrap();
    collides.credentials[0].env = "LOG_LEVEL".parse().unwrap();
    let (mut empty_key, mut eq_key, mut nul_value) = (spec(), spec(), spec());
    empty_key.env.insert(String::new(), "x".to_owned());
    eq_key
        .env
        .insert("A=FORT_RELAY_TOKEN".to_owned(), "x".to_owned());
    nul_value.env.insert("A".to_owned(), "x\0y".to_owned());
    let bad = [
        &fort_key, &reserved, &collides, &empty_key, &eq_key, &nul_value,
    ];
    for s in bad {
        let r = build(&secrets, s, &image(), None).await;
        assert!(matches!(r, Err(ToolHostError::SecretStore)));
    }
    let mut missing = spec();
    missing.credentials[0].secret = name("absent");
    let r = build(&secrets, &missing, &image(), None).await;
    assert!(matches!(r, Err(ToolHostError::SecretMissing(n)) if n == name("absent")));
    for bad in [&b"nul\0inside"[..], &[0xff, 0xfe][..]] {
        let s = MapSecrets::sample();
        s.set("kube-token", bad);
        let r = build(&s, &spec(), &image(), None).await;
        assert!(matches!(r, Err(ToolHostError::SecretStore)));
    }
    let broken = MapSecrets {
        broken: true,
        ..MapSecrets::default()
    };
    let r = build(&broken, &spec(), &image(), None).await;
    assert!(matches!(r, Err(ToolHostError::SecretStore)));

    let mut reg = spec();
    reg.registry_auth = Some(name("absent"));
    let r = builder::registry_credentials(&secrets, &reg).await;
    assert!(matches!(r, Err(ToolHostError::RegistryAuth)));
    secrets.set("registry", br#"{"server":"ghcr.io","username":"bot"}"#);
    reg.registry_auth = Some(name("registry"));
    let r = builder::registry_credentials(&secrets, &reg).await;
    assert!(matches!(r, Err(ToolHostError::RegistryAuth)));
}
