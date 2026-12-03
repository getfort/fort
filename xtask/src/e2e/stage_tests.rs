//! The pure parts of staging: the manifest cut from source, the gateway artefact, the
//! test executable and `getent` output.

use std::net::Ipv4Addr;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use std::collections::BTreeMap;
use std::ffi::OsString;

use super::super::binhome::{Trust, check_shipped, dir_in};
use super::deb_install_args;
use super::{
    Mode, embedded_manifest, gateway_artifact, images_record, login_args, login_user, login_with,
    parse_getent, pinned_images, pulled_images, require_pinned_probe, skipped_images,
    test_executable, tool_plan, use_shipped, with_login,
};

const SOURCE: &str = "pub const OTHER: u8 = 1;\npub const EMBEDDED: &str = r#\"fort_version = \"0.1.0\"\n\
[openshell]\nversion = \"0.1.5\"\n[openshell.gateway.x86_64]\nurl = \"https://example.test/gw-x86_64.tar.gz\"\nsha256 = \"aa\"\n\
[openshell.gateway.aarch64]\nurl = \"https://example.test/gw-aarch64.tar.gz\"\nsha256 = \"bb\"\n\
[openshell.images]\nsupervisor = \"ghcr.io/nvidia/openshell/supervisor@sha256:1\"\nsandbox_runtime = \"ghcr.io/nvidia/openshell/sandbox@sha256:2\"\n\
default_image = \"nvcr.io/nvidia/base/ubuntu@sha256:3\"\n[fort.images]\nprobe           = \"ghcr.io/getfort/fort-probe@sha256:<…>\"\n\"#;\n";

#[test]
fn a_pinned_deb_may_replace_a_newer_build_the_runner_carries() {
    // A GitHub-hosted runner has a newer tcpdump than the pin; `apt-get install -y` alone refuses
    // ("Packages were downgraded and -y was used without --allow-downgrades").
    let args = deb_install_args();
    assert_eq!(args[0], "install");
    assert!(args.contains(&"-y") && args.contains(&"--allow-downgrades"));
}

#[test]
fn manifest_cut_from_source() {
    let m = embedded_manifest(SOURCE).unwrap();
    assert_eq!(gateway_artifact(&m, "aarch64").unwrap().1, "bb");
    assert_eq!(
        gateway_artifact(&m, "x86_64").unwrap().0,
        "https://example.test/gw-x86_64.tar.gz"
    );
    assert!(gateway_artifact(&m, "riscv64").is_err());
    // The unset probe placeholder is not pulled.
    assert_eq!(pinned_images(&m).len(), 3);
    assert!(embedded_manifest("pub const X: u8 = 1;").is_err());
}

#[test]
fn test_binary_is_found_by_suite_name() {
    let lines = "{\"reason\":\"compiler-artifact\",\"target\":{\"name\":\"smoke\",\"kind\":[\"test\"]},\"executable\":\"/t/smoke-1\"}\n\
                 {\"reason\":\"compiler-artifact\",\"target\":{\"name\":\"fort_e2e\",\"kind\":[\"lib\"]},\"executable\":null}\n\
                 {\"reason\":\"build-finished\",\"success\":true}\n";
    assert_eq!(
        test_executable(lines, "smoke"),
        Some(PathBuf::from("/t/smoke-1"))
    );
    assert_eq!(test_executable(lines, "beacon"), None);
}

#[test]
fn getent_addresses_once_each() {
    let out = "140.82.112.33  STREAM ghcr.io\n140.82.112.33  DGRAM\n140.82.112.33  RAW\n52.1.1.1 STREAM x\n";
    assert_eq!(
        parse_getent(out),
        [Ipv4Addr::new(140, 82, 112, 33), Ipv4Addr::new(52, 1, 1, 1)]
    );
    assert!(parse_getent("").is_empty());
}

#[test]
fn tools_are_pinned_per_architecture() {
    let shipped = include_str!("../../../tests/e2e/common/tools.toml");
    let wanted = ["grpcurl".to_owned(), "tcpdump".to_owned()];
    for arch in ["x86_64", "aarch64"] {
        let plan = tool_plan(shipped, &wanted, arch).unwrap();
        assert_eq!(plan.len(), 2);
        for tool in &plan {
            assert_eq!(tool.sha256.len(), 64, "{tool:?}");
            assert!(tool.url.starts_with("http"), "{tool:?}");
            assert!(!tool.url.contains("latest"));
        }
    }
    assert!(tool_plan(shipped, &["nmap".to_owned()], "x86_64").is_err());
    assert!(tool_plan(shipped, &wanted, "riscv64").is_err());
    let floating =
        "[t]\n[t.x86_64]\nurl = \"https://example.test/latest/t.tar.gz\"\nsha256 = \"aa\"\n";
    assert!(tool_plan(floating, &["t".to_owned()], "x86_64").is_err());
}

/// A release manifest that pins its probe image.
/// `sha256sum` of `SHIPPED`, computed outside the code under test.
const SHIPPED_SHA256: &str = "2576cbe36539b33c3814c020d292e09c9462bb6711f0388f139a9c0f1e6e7865";

const SHIPPED: &str = "fort_version = \"0.1.0\"\n[fort.images]\nprobe = \"ghcr.io/spawningpool/fort-probe@sha256:abc\"\n";

/// A binary's bytes that embed `manifest`.
fn binary(manifest: &str) -> Vec<u8> {
    [
        b"\x7fELF..".as_slice(),
        manifest.as_bytes(),
        b"..".as_slice(),
    ]
    .concat()
}

/// The uid that owns `dir` (the test's own), so [`Trust`] checks a folder this test made.
fn own_uid(dir: &Path) -> u32 {
    std::fs::metadata(dir).unwrap().uid()
}

/// A fresh directory under the temp dir, named for the test: 0755 whatever the umask, since
/// `binhome::place` refuses a group- or other-writable folder on its way.
fn scratch(name: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt as _;
    let dir = std::env::temp_dir().join(format!("fort-stage-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    dir
}

#[test]
fn source_mode_never_pulls_or_uses_the_shipped_probe_pin() {
    // Coordinator decision on the release-prep PR (SPA-275): a source run builds its own probe
    // and pulls no published one; a release run builds none and pulls the pinned digest.
    let probe = "ghcr.io/getfort/fort-probe@sha256:0123";
    let m =
        embedded_manifest(&SOURCE.replace("ghcr.io/getfort/fort-probe@sha256:<…>", probe)).unwrap();
    let release = Mode::Release {
        dir: PathBuf::from("dist/x86_64"),
    };
    assert_eq!(skipped_images(&Mode::Source), &[] as &[&str]);
    let source_pulls = pulled_images(&m, &Mode::Source);
    assert_eq!(source_pulls.len(), 3);
    assert!(!source_pulls.iter().any(|i| i == probe), "{source_pulls:?}");
    assert_eq!(skipped_images(&release), &["probe"]);
    let release_pulls = pulled_images(&m, &release);
    assert_eq!(release_pulls.len(), 4);
    assert!(
        release_pulls.iter().any(|i| i == probe),
        "{release_pulls:?}"
    );
    // The placeholder is pulled in neither mode.
    let unset = embedded_manifest(SOURCE).unwrap();
    assert_eq!(pulled_images(&unset, &Mode::Source).len(), 3);
    assert_eq!(pulled_images(&unset, &release).len(), 3);
}

#[test]
fn stage_release_mode_is_chosen_by_the_binary_folder() {
    // M20a2: the release job sets FORT_E2E_BIN_DIR; nothing else changes the mode.
    assert_eq!(Mode::from_env(None), Mode::Source);
    assert_eq!(Mode::from_env(Some(OsString::new())), Mode::Source);
    assert_eq!(
        Mode::from_env(Some(OsString::from("dist/x86_64"))),
        Mode::Release {
            dir: PathBuf::from("dist/x86_64")
        }
    );
}

#[test]
fn stage_release_mode_uses_shipped_manifest() {
    // M20a2 (decision 3): the shipped binaries must carry this checkout's manifest.
    let both = binary(SHIPPED);
    assert!(check_shipped(SHIPPED, SHIPPED, &[("fort", &both), ("fortd", &both)]).is_ok());
    // A release.toml that is not the checkout's EMBEDDED stops staging.
    let err = check_shipped("other = 1\n", SHIPPED, &[("fort", &both), ("fortd", &both)])
        .unwrap_err()
        .to_string();
    assert!(err.contains("release.toml"), "{err}");
    // A binary that does not embed it stops staging, and names the binary.
    let err = check_shipped(
        SHIPPED,
        SHIPPED,
        &[("fort", &both), ("fortd", b"\x7fELF no manifest")],
    )
    .unwrap_err()
    .to_string();
    assert!(err.contains("fortd"), "{err}");
    // An empty manifest matches nothing: staging fails closed.
    assert!(check_shipped("", "", &[("fort", &both)]).is_err());
}

#[test]
fn stage_release_mode_needs_the_probe_pinned() {
    // M20a2 (decision 3): no local probe is built in release mode, so the shipped manifest must
    // pin one by digest. Today's placeholder is not a pin.
    let placeholder = embedded_manifest(SOURCE).unwrap();
    let err = require_pinned_probe(&placeholder).unwrap_err().to_string();
    assert!(err.contains("probe"), "{err}");
    let pinned: toml::Table = toml::from_str(SHIPPED).unwrap();
    assert!(require_pinned_probe(&pinned).is_ok());
}

#[test]
fn stage_release_mode_copies_the_shipped_files() {
    // contract: ENF-011
    let (bin, run, home) = (scratch("bin"), scratch("run"), scratch("home"));
    let trust = Trust {
        owner: own_uid(&home),
        top: &home,
    };
    let root = home.join("fort-e2e");
    let at = (root.as_path(), trust);
    let both = binary(SHIPPED);
    std::fs::write(bin.join("release.toml"), SHIPPED).unwrap();
    std::fs::write(bin.join("fort"), &both).unwrap();
    // `fortd` missing: staging stops, and nothing is copied.
    let err = use_shipped(&bin, at, &run, SHIPPED)
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("fortd"),
        "the error names the missing file: {err}"
    );
    assert!(!dir_in(at.0, &run).unwrap().exists(), "nothing is placed");
    std::fs::write(bin.join("fortd"), &both).unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        for f in ["fort", "fortd"] {
            std::fs::set_permissions(bin.join(f), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
    }
    let (out, sha) = use_shipped(&bin, at, &run, SHIPPED).unwrap();
    // SPA-681: outside the run folder (the checkout), in this run's own folder.
    assert_eq!(out, dir_in(at.0, &run).unwrap());
    assert!(!out.starts_with(&run));
    for f in ["fort", "fortd", "release.toml"] {
        assert_eq!(
            std::fs::read(out.join(f)).unwrap(),
            std::fs::read(bin.join(f)).unwrap(),
            "{f}: the exact shipped bytes"
        );
    }
    assert_eq!(sha, SHIPPED_SHA256, "the gate reads this hash back");
    for f in ["fort", "fortd", "release.toml"] {
        assert!(out.join(f).is_file(), "{f}");
    }
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(out.join("fort"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o111, 0o111, "the copy stays executable");
    }
    // A release.toml that differs from the checkout's EMBEDDED stops staging.
    let other = scratch("run2");
    assert!(use_shipped(&bin, at, &other, "other = 1\n").is_err());
    assert!(!dir_in(at.0, &other).unwrap().exists(), "nothing is placed");
    for d in [&bin, &run, &home, &other] {
        let _ = std::fs::remove_dir_all(d);
    }
}

#[test]
fn the_registry_token_is_never_an_argument() {
    // contract: SEC-002 (no secret in an argument vector: the token goes to stdin)
    let args = login_args("ghcr.io", "octocat");
    assert_eq!(
        args,
        ["login", "ghcr.io", "-u", "octocat", "--password-stdin"]
    );
}

#[test]
fn stage_release_mode_records_the_shipped_manifest_hash() {
    // M20a's `release e2e-result` refuses a run whose images.json is rewritten or names another
    // release.toml.
    let locals = BTreeMap::from([("driver".to_owned(), "sha256:1".to_owned())]);
    let sha = SHIPPED_SHA256;
    let release: serde_json::Value =
        serde_json::from_str(&images_record(&locals, &[], Some(sha))).unwrap();
    assert_eq!(release["release_toml_sha256"], sha);
    assert_eq!(release["manifest_rewritten"], false);
    assert_eq!(release["images"]["driver"], "sha256:1");
    // The default path writes what M18a wrote: no release.toml hash.
    let source: serde_json::Value =
        serde_json::from_str(&images_record(&locals, &[], None)).unwrap();
    assert!(source.get("release_toml_sha256").is_none());
}

#[test]
fn the_registry_login_is_skipped_without_a_token_and_logs_out_either_way() {
    // contract: SEC-002 (the login is only ever made with a token, and never outlives the pull)
    use std::cell::Cell;
    let (logins, logouts) = (Cell::new(0), Cell::new(0));
    let run = |token: Option<&str>, ok: bool| {
        with_login(
            token,
            |_| {
                logins.set(logins.get() + 1);
                Ok(())
            },
            || logouts.set(logouts.get() + 1),
            || {
                if ok {
                    Ok(())
                } else {
                    Err(super::e2e("pull failed"))
                }
            },
        )
    };
    // No token, or an empty one: no login and no logout, and the pull still runs.
    assert!(run(None, true).is_ok() && run(Some(""), true).is_ok());
    assert_eq!((logins.get(), logouts.get()), (0, 0));
    // A token: one login, and one logout whether the pull worked or not.
    assert!(run(Some("t"), true).is_ok());
    assert_eq!((logins.get(), logouts.get()), (1, 1));
    assert!(run(Some("t"), false).is_err());
    assert_eq!((logins.get(), logouts.get()), (2, 2));
    // A failed login runs no pull and has nothing to log out of.
    let pulled = Cell::new(false);
    let out = with_login(
        Some("t"),
        |_| Err(super::e2e("login failed")),
        || logouts.set(logouts.get() + 1),
        || {
            pulled.set(true);
            Ok(())
        },
    );
    assert!(out.is_err() && !pulled.get());
    assert_eq!(logouts.get(), 2);
}

#[test]
fn a_failed_docker_login_never_puts_the_token_in_its_error() {
    // contract: SEC-002 (never in an argument, a log line or an error)
    let token = "ghp_secret_token_value";
    // `false` exits 1 whatever it is given; a missing program fails to spawn.
    for program in ["/usr/bin/false", "/nonexistent/docker"] {
        let err = login_with(program, "octocat", token)
            .unwrap_err()
            .to_string();
        assert!(!err.is_empty() && !err.contains(token), "{program}: {err}");
    }
    // A login that reads its stdin to the end succeeds (`true` can exit before the write).
    let dir = scratch("login");
    let reader = dir.join("docker");
    std::fs::write(&reader, "#!/bin/sh\ncat >/dev/null\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&reader, std::fs::Permissions::from_mode(0o755)).unwrap();
    }
    assert!(login_with(reader.to_str().unwrap(), "octocat", token).is_ok());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_registry_user_is_the_ci_actor_or_fort_e2e() {
    assert_eq!(login_user(Some("octocat")), "octocat");
    assert_eq!(login_user(None), "fort-e2e");
    assert_eq!(
        login_user(Some("")),
        "fort-e2e",
        "an empty actor is no actor"
    );
}
