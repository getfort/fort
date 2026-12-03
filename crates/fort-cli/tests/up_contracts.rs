//! The M15b1 contract tests: OPS-005 (the `install.json` half) and SEC-001/SEC-005.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt as _;
use std::time::Duration;

use fake_sys::{FakeSys, Root, overrides, run};
use fort_cli::ops::fsops::{
    self, Group, HOST_DIRS, HostIds, PENDING, RENDERED, SLACK_TOKEN_FILES, UNITS, User, all_dirs,
    from_owner,
};
use fort_cli::ops::keys::Ids;
use fort_cli::ops::prereq::CheckId;
use fort_cli::ops::sys::{SysError, bin, docker_deadline};
use fort_cli::ops::up::{UpError, UpOptions};
use fort_config::install_record::{INSTALL_RECORD, InstallRecord};
use fort_config::keys::REGISTRY;

// contract: OPS-005
#[test]
#[allow(
    clippy::too_many_lines,
    clippy::cognitive_complexity,
    reason = "the block, timeout, override and usage cases of one contract"
)]
fn ops_005_prereq_block() {
    // A failing check blocks before anything changes (exit 3).
    let root = Root::new();
    let before = root.tree();
    let fake = FakeSys::fresh_ubuntu().without_landlock();
    let (r, out) = run(&fake, &root, &fake_sys::bootstrap_options());
    let e = r.unwrap_err();
    assert_eq!(e, UpError::Prereq(vec![CheckId::Landlock]));
    assert_eq!(e.exit_code(), 3);
    assert!(
        out.contains("S01 FAIL landlock: landlock is not an active LSM"),
        "{out}"
    );
    assert_eq!(root.tree(), before);
    fake.assert_read_only();
    for c in fake.cmds() {
        assert!(c.deadline > Duration::ZERO, "{c:?}");
        if c.program == bin::DOCKER {
            assert_eq!(c.deadline, docker_deadline());
        }
    }
    assert_eq!(docker_deadline(), Duration::from_secs(30));

    // A hung Docker daemon fails the check, in `up` and in `--dry-run`, and changes nothing.
    for dry_run in [false, true] {
        let root = Root::new();
        let before = root.tree();
        let timeout = SysError::Timeout {
            program: bin::DOCKER,
            after: docker_deadline(),
        };
        let fake = FakeSys::fresh_ubuntu().fail_cmd(bin::DOCKER, "info", timeout);
        let (r, out) = run(
            &fake,
            &root,
            &UpOptions {
                dry_run,
                ..fake_sys::bootstrap_options()
            },
        );
        let Err(UpError::Prereq(ids)) = r else {
            panic!("{r:?}")
        };
        assert!(ids.contains(&CheckId::Docker), "{ids:?}");
        assert!(
            out.contains("S01 FAIL docker: /usr/bin/docker timed out after 30 s"),
            "{out}"
        );
        assert_eq!(root.tree(), before);
        fake.assert_read_only();
    }

    // Overridden by id, `up` proceeds through S04 and records the override.
    let root = Root::new();
    let fake = FakeSys::fresh_ubuntu().without_landlock();
    let (r, out) = run(&fake, &root, &overrides(&["landlock"]));
    r.unwrap();
    assert!(out.contains("S01 FAIL landlock: landlock is not an active LSM (overridden)"));
    let rec = InstallRecord::parse(&root.read(INSTALL_RECORD)).unwrap();
    assert_eq!(rec.overrides, ["landlock"]);
    assert!(root.0.path("/var/lib/fort/keys").is_dir());

    // An unknown id is a usage error (exit 2).
    let (r, _) = run(
        &FakeSys::fresh_ubuntu(),
        &Root::new(),
        &overrides(&["nope"]),
    );
    assert_eq!(r.unwrap_err().exit_code(), 2);
}

/// design/11 §3.3 and design/12 §6, copied by hand: (path, user, group, mode, secret).
const EXPECTED: &[(&str, &str, &str, u32, bool)] = &[
    ("/etc/fort", "root", "fort", 0o751, false),
    ("/etc/fort/secrets", "fort", "fort", 0o700, false),
    ("/etc/openshell", "root", "openshell", 0o751, false),
    ("/var/lib/fort", "fort", "fort", 0o750, false),
    ("/var/lib/fort/backups", "fort", "fort", 0o700, false),
    ("/var/lib/openshell", "openshell", "openshell", 0o700, false),
    (
        "/var/lib/openshell/gateway",
        "openshell",
        "openshell",
        0o700,
        false,
    ),
    ("/opt/fort", "root", "root", 0o755, false),
    ("/opt/fort/releases", "root", "root", 0o755, false),
    ("/opt/openshell", "root", "root", 0o755, false),
    ("/opt/openshell/releases", "root", "root", 0o755, false),
    ("/var/backups/fort", "root", "root", 0o700, false),
    ("/var/lib/fort/keys", "fort", "fort", 0o700, false),
    ("/var/lib/fort/tls", "fort", "fort", 0o700, false),
    (
        "/var/lib/fort/keys/ledger.pub.d",
        "fort",
        "fort",
        0o700,
        false,
    ),
    ("/etc/openshell/tls", "root", "root", 0o755, false),
    ("/etc/openshell/jwt", "root", "root", 0o755, false),
    ("/etc/fort/fortd.toml", "root", "fort", 0o640, false),
    (
        "/etc/openshell/gateway.toml",
        "root",
        "openshell",
        0o640,
        false,
    ),
    (
        "/etc/fort/openshell-gateway.env",
        "root",
        "root",
        0o600,
        true,
    ),
    ("/etc/fort/firewall.nft", "root", "root", 0o644, false),
    ("/var/lib/fort/install.json", "root", "fort", 0o640, false),
    (
        "/etc/systemd/system/fort-firewall.service",
        "root",
        "root",
        0o644,
        false,
    ),
    (
        "/etc/systemd/system/fortd.service",
        "root",
        "root",
        0o644,
        false,
    ),
    (
        "/etc/systemd/system/openshell-gateway.service",
        "root",
        "root",
        0o644,
        false,
    ),
    (
        "/etc/systemd/system/systemd-time-wait-sync.service.d/fort.conf",
        "root",
        "root",
        0o644,
        false,
    ),
    ("/var/lib/fort/up.pending", "root", "root", 0o600, true),
    (
        "/etc/fort/secrets/slack.app_token",
        "fort",
        "fort",
        0o600,
        true,
    ),
    (
        "/etc/fort/secrets/slack.bot_token",
        "fort",
        "fort",
        0o600,
        true,
    ),
    ("/var/lib/fort/keys/attest.key", "fort", "fort", 0o600, true),
    (
        "/var/lib/fort/keys/slack-action.key",
        "fort",
        "fort",
        0o600,
        true,
    ),
    (
        "/var/lib/fort/keys/local-password.pepper",
        "fort",
        "fort",
        0o600,
        true,
    ),
    (
        "/var/lib/fort/keys/token.pepper",
        "fort",
        "fort",
        0o600,
        true,
    ),
    (
        "/var/lib/fort/keys/toolsecrets.kek",
        "fort",
        "fort",
        0o600,
        true,
    ),
    ("/var/lib/fort/keys/otlp.token", "fort", "fort", 0o600, true),
    (
        "/var/lib/fort/keys/ledger.ed25519",
        "fort",
        "fort",
        0o600,
        true,
    ),
    (
        "/var/lib/fort/keys/ledger.pub",
        "fort",
        "fort",
        0o644,
        false,
    ),
    ("/var/lib/fort/keys/ca.key", "fort", "fort", 0o600, true),
    ("/etc/fort/ca.pem", "root", "root", 0o644, false),
    ("/var/lib/fort/tls/api.key", "fort", "fort", 0o600, true),
    ("/var/lib/fort/tls/api.pem", "fort", "fort", 0o644, false),
    (
        "/var/lib/fort/tls/mcp-gate.key",
        "fort",
        "fort",
        0o600,
        true,
    ),
    (
        "/var/lib/fort/tls/mcp-gate.pem",
        "fort",
        "fort",
        0o644,
        false,
    ),
    (
        "/var/lib/fort/keys/openshell-operator.key",
        "fort",
        "fort",
        0o600,
        true,
    ),
    (
        "/var/lib/fort/keys/openshell-operator.pem",
        "fort",
        "fort",
        0o644,
        false,
    ),
    ("/etc/openshell/tls/ca.pem", "root", "root", 0o644, false),
    (
        "/etc/openshell/tls/server.pem",
        "root",
        "root",
        0o644,
        false,
    ),
    (
        "/etc/openshell/tls/server.key",
        "openshell",
        "openshell",
        0o600,
        true,
    ),
    (
        "/etc/openshell/jwt/signing.pem",
        "openshell",
        "openshell",
        0o600,
        true,
    ),
    (
        "/etc/openshell/jwt/public.pem",
        "root",
        "root",
        0o644,
        false,
    ),
    ("/etc/openshell/jwt/kid", "root", "root", 0o644, false),
];

// contract: SEC-001
// contract: SEC-005
#[test]
fn sec_005_planned_modes_match_table() {
    let entry = |u: User, g: Group, m: u32| (u.name(), g.name(), m);
    let mut planned: BTreeMap<&str, (&str, &str, u32)> = BTreeMap::new();
    for s in all_dirs()
        .iter()
        .chain(RENDERED)
        .chain(UNITS)
        .chain(SLACK_TOKEN_FILES.iter())
        .chain([&PENDING])
    {
        assert!(
            planned
                .insert(s.path, entry(s.user, s.group, s.mode))
                .is_none(),
            "{}",
            s.path
        );
    }
    for k in REGISTRY.iter().filter(|k| k.created) {
        let (u, g) = from_owner(k.owner);
        assert!(
            planned.insert(k.path, entry(u, g, k.mode)).is_none(),
            "{}",
            k.path
        );
    }
    let expected: BTreeMap<&str, (&str, &str, u32)> = EXPECTED
        .iter()
        .map(|(p, u, g, m, _)| (*p, (*u, *g, *m)))
        .collect();
    assert_eq!(planned, expected);
    for (path, _, _, mode, secret) in EXPECTED {
        if *secret {
            assert_eq!(mode & 0o077, 0, "{path} is group- or world-readable");
        }
    }

    // Applied on a root, every §3.3 directory gets exactly its mode.
    let root = Root::new();
    let m = fs::metadata(&root.0.root).unwrap();
    let me = Ids {
        uid: m.uid(),
        gid: m.gid(),
    };
    let ids = HostIds {
        root: me,
        fort: me,
        openshell: me,
        fort_icp_gid: me.gid,
    };
    for d in HOST_DIRS {
        fsops::apply_dir(&root.0, d, &ids).unwrap();
        let on_disk = fs::metadata(root.0.path(d.path)).unwrap().mode() & 0o7777;
        assert_eq!(on_disk, d.mode, "{}", d.path);
    }
}
