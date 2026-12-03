//! `fort up` and the key directory (SPA-453): it refuses a `fortd.toml` that points keys or the
//! KEK anywhere but the default, sweeps leftover temp files that can hold key bytes, and refuses
//! a wildcard `--api-name`, all on the scripted host.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;

use fake_sys::{FakeSys, Root, run};
use fort_cli::ops::keys::{Ids, Owners};
use fort_cli::ops::rotate::{ensure_quiesced, stage_kek};
use fort_cli::ops::up::UpOptions;
use fort_config::keys;

const FORTD_TOML: &str = "/etc/fort/fortd.toml";
const TEMP: &str = "0123456789abcdef";

fn opts() -> UpOptions {
    fake_sys::bootstrap_options()
}

fn installed() -> (Root, FakeSys) {
    let (root, fake) = (
        Root::new(),
        FakeSys::fresh_ubuntu().local_addr("eth0", "10.0.1.30"),
    );
    run(&fake, &root, &opts()).0.unwrap();
    fake.tick();
    (root, fake)
}

/// Path → (bytes, mode) of everything under the root except the backup directory and
/// `fortd.toml`, which a test edits.
fn snapshot(root: &Root) -> BTreeMap<String, (Vec<u8>, u32)> {
    fn walk(dir: &Path, out: &mut BTreeMap<String, (Vec<u8>, u32)>, skip: &[String]) {
        for e in fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let name = p.display().to_string();
            if skip.iter().any(|s| name.ends_with(s)) {
                continue;
            }
            let meta = fs::symlink_metadata(&p).unwrap();
            let bytes = if meta.is_file() {
                fs::read(&p).unwrap()
            } else {
                Vec::new()
            };
            out.insert(name, (bytes, meta.mode() & 0o7777));
            if meta.is_dir() {
                walk(&p, out, skip);
            }
        }
    }
    let skip = vec!["var/backups".to_owned(), "etc/fort/fortd.toml".to_owned()];
    let mut out = BTreeMap::new();
    walk(&root.0.root, &mut out, &skip);
    out
}

fn write(root: &Root, abs: &str, text: &str) {
    fs::write(root.0.path(abs), text).unwrap();
}

fn me(root: &Root) -> Owners {
    let meta = fs::metadata(&root.0.root).unwrap();
    let ids = Ids {
        uid: meta.uid(),
        gid: meta.gid(),
    };
    Owners {
        fort: ids,
        openshell: ids,
        root: ids,
    }
}

fn refused_with(
    r: Result<Vec<fort_cli::ops::up::StepReport>, fort_cli::ops::up::UpError>,
    key: &str,
) {
    let msg = r.unwrap_err().to_string();
    assert!(msg.contains(key), "{msg}");
}

#[test]
fn up_refuses_a_non_default_keys_dir_in_fortd_toml() {
    let (root, fake) = installed();
    write(
        &root,
        FORTD_TOML,
        "[daemon]\nkeys_dir = \"/srv/fort/keys\"\n",
    );
    let before = snapshot(&root);
    refused_with(run(&fake, &root, &opts()).0, "daemon.keys_dir");
    assert_eq!(snapshot(&root), before, "a key file was created or changed");
}

#[test]
fn up_refuses_a_kek_path_outside_the_default_key_file() {
    let (root, fake) = installed();
    write(
        &root,
        FORTD_TOML,
        "[secrets]\nkek_path = \"/srv/keys/toolsecrets.kek\"\n",
    );
    let before = snapshot(&root);
    refused_with(run(&fake, &root, &opts()).0, "secrets.kek_path");
    assert_eq!(snapshot(&root), before);
}

#[test]
fn up_refuses_an_unparseable_fortd_toml() {
    let (root, fake) = installed();
    write(&root, FORTD_TOML, "this = is = not toml [");
    let before = snapshot(&root);
    refused_with(run(&fake, &root, &opts()).0, "fortd.toml");
    assert_eq!(snapshot(&root), before);
}

#[test]
fn up_dry_run_is_refused_the_same_way() {
    let (root, fake) = installed();
    write(
        &root,
        FORTD_TOML,
        "[daemon]\nkeys_dir = \"/srv/fort/keys\"\n",
    );
    let dry = UpOptions {
        dry_run: true,
        ..opts()
    };
    refused_with(run(&fake, &root, &dry).0, "daemon.keys_dir");
}

#[test]
fn up_accepts_the_default_fortd_toml_it_wrote() {
    let (root, fake) = installed();
    assert!(root.read(FORTD_TOML).contains("keys_dir"));
    let (r, out) = run(&fake, &root, &opts());
    r.unwrap();
    assert!(!out.contains("refus"), "{out}");
}

/// Leftover temp files that can hold key bytes, as a crashed `fort up` leaves them.
fn plant_temps(root: &Root) -> [String; 2] {
    let a = format!("/var/lib/fort/keys/.ca.key.tmp-{TEMP}");
    let b = format!("/var/lib/fort/keys/.toolsecrets.kek.next.tmp-{TEMP}");
    for p in [&a, &b] {
        fs::write(root.0.path(p), b"key bytes").unwrap();
        fs::set_permissions(root.0.path(p), fs::Permissions::from_mode(0o600)).unwrap();
    }
    [a, b]
}

#[test]
fn up_dry_run_lists_temp_files_as_remove_and_changes_nothing() {
    let (root, fake) = installed();
    let temps = plant_temps(&root);
    // The rotation barrier: a real staged `toolsecrets.kek.next`.
    let q = ensure_quiesced(&root.0).unwrap();
    stage_kek(&root.0, &me(&root), &q).unwrap();
    let before = snapshot(&root);
    let dry = UpOptions {
        dry_run: true,
        ..opts()
    };
    let (r, out) = run(&fake, &root, &dry);
    r.unwrap();
    for t in &temps {
        let name = t.rsplit('/').next().unwrap();
        assert!(
            out.lines()
                .any(|l| l.contains("remove") && l.contains(name)),
            "no remove line for {name}: {out}"
        );
    }
    // The barrier's own name is a prefix of the staged-KEK temp file's name, so match whole
    // paths: no `remove` line may end in `/toolsecrets.kek.next`.
    assert!(
        !out.lines().any(|l| l.contains("remove")
            && l.split_whitespace()
                .any(|w| w.ends_with("/toolsecrets.kek.next"))),
        "the barrier is listed for removal: {out}"
    );
    assert_eq!(snapshot(&root), before, "a dry run changed a file");
}

#[test]
fn up_run_removes_the_temp_files_then_normal_rotation_recovery_completes() {
    let (root, fake) = installed();
    let temps = plant_temps(&root);
    let q = ensure_quiesced(&root.0).unwrap();
    stage_kek(&root.0, &me(&root), &q).unwrap();
    let staged = fs::read(root.0.path(keys::TOOLSECRETS_KEK_NEXT)).unwrap();
    let (r, out) = run(&fake, &root, &opts());
    r.unwrap();
    for t in &temps {
        assert!(!root.0.path(t).exists(), "{t} was not removed");
    }
    // A real run resumes the staged rotation and promotes `.next` over the KEK; the sweep
    // never took it away first.
    assert!(!root.0.path(keys::TOOLSECRETS_KEK_NEXT).exists(), "{out}");
    assert_eq!(
        fs::read(root.0.path(keys::TOOLSECRETS_KEK)).unwrap(),
        staged
    );
}

#[test]
fn up_refuses_a_wildcard_api_name() {
    let (root, fake) = (
        Root::new(),
        FakeSys::fresh_ubuntu().local_addr("eth0", "10.0.1.30"),
    );
    let wild = UpOptions {
        api_names: vec!["*.example.test".to_owned()],
        ..opts()
    };
    refused_with(run(&fake, &root, &wild).0, "--api-name");
    assert!(!root.0.path(keys::CA_KEY).exists(), "a key was created");
    fake.tick();
    let plain = UpOptions {
        api_names: vec!["fort.example.test".to_owned()],
        ..opts()
    };
    run(&fake, &root, &plain).0.unwrap();
}
