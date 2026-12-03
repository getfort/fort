//! `fort up` messages, `--rotate` edge cases and `fort down` (SPA-374 items 12, 13 and 14).

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

use std::fs;

use clap::Parser;
use fake_sys::{FakeSys, Root, run};
use fort_cli::cmd::ops::{RotateKey, UpArgs, rotate_prompt};
use fort_cli::ops::sys::bin;
use fort_cli::ops::up::{UpError, UpOptions, down::down};
use fort_config::keys::{TOOLSECRETS_KEK, TOOLSECRETS_KEK_NEXT};

const STATE_DB: &str = "/var/lib/fort/state.db";

const GATEWAY: &str = "openshell-gateway.service";
const WARN: &str = "S19 warn: restarting the gateway restarts every agent";

fn opts() -> UpOptions {
    fake_sys::bootstrap_options()
}

fn rotate(keys: &[RotateKey]) -> UpOptions {
    UpOptions {
        rotate: keys.to_vec(),
        yes: true,
        ..opts()
    }
}

fn installed() -> (Root, FakeSys) {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    run(&fake, &root, &opts()).0.unwrap();
    fake.tick();
    (root, fake)
}

fn stopped_fortd(fake: &FakeSys, from: usize) -> bool {
    fake.cmds()
        .iter()
        .skip(from)
        .any(|c| c.program == bin::SYSTEMCTL && c.args == ["stop", "fortd.service"])
}

/// A gateway restart is owed (its config drifted).
fn drift_gateway(root: &Root) {
    let gw = root.0.path("/etc/openshell/gateway.toml");
    let text = fs::read_to_string(&gw).unwrap();
    fs::write(&gw, format!("{text}# drift\n")).unwrap();
}

#[test]
fn up_s19_warning_only_when_the_gateway_runs() {
    let (root, fake) = installed();
    drift_gateway(&root);
    fake.host(|h| h.unit(GATEWAY).active = false);
    let (r, out) = run(&fake, &root, &opts());
    r.unwrap();
    assert!(!out.contains(WARN), "a start is not a restart: {out}");

    fake.tick();
    drift_gateway(&root);
    let (r, out) = run(&fake, &root, &opts());
    r.unwrap();
    assert!(out.contains(WARN), "{out}");
}

#[test]
fn up_rotate_prompt_and_report_use_cli_names() {
    assert_eq!(RotateKey::ToolsecretsKek.name(), "toolsecrets-kek");
    assert_eq!(RotateKey::CaLeaves.name(), "ca-leaves");
    let prompt = rotate_prompt(&[RotateKey::ToolsecretsKek, RotateKey::Otlp]);
    assert_eq!(
        prompt,
        "Rotate toolsecrets-kek, otlp? Services restart. [y/N] "
    );

    let (root, fake) = installed();
    let o = rotate(&[RotateKey::CaLeaves, RotateKey::ToolsecretsKek]);
    let dry = UpOptions {
        dry_run: true,
        ..o.clone()
    };
    let (d, d_out) = run(&fake, &root, &dry);
    d.unwrap();
    fake.tick();
    let (r, r_out) = run(&fake, &root, &o);
    r.unwrap();
    for (what, out) in [("dry run", d_out), ("real run", r_out)] {
        for want in ["rotate ca-leaves", "rotate toolsecrets-kek"] {
            assert!(out.contains(want), "{what} lacks {want:?}: {out}");
        }
        for bad in ["CaLeaves", "ToolsecretsKek", "rotate toolsecrets.kek"] {
            assert!(!out.contains(bad), "{what} still says {bad:?}: {out}");
        }
    }
}

#[test]
fn up_rotate_duplicates_are_collapsed() {
    #[derive(Parser)]
    struct W {
        #[command(flatten)]
        up: UpArgs,
    }
    let w = W::parse_from([
        "fort", "--rotate", "otlp", "--rotate", "pepper", "--rotate", "otlp",
    ]);
    let o = UpOptions::from_args(&w.up).unwrap();
    assert_eq!(o.rotate, [RotateKey::Otlp, RotateKey::Pepper]);

    let (root, fake) = installed();
    let o = UpOptions { yes: true, ..o };
    let (r, out) = run(&fake, &root, &o);
    r.unwrap();
    assert_eq!(out.matches("rotate otlp").count(), 1, "{out}");
}

#[test]
fn up_rotate_kek_on_a_fresh_host() {
    // S09 creates the KEK before the rotation step, so the state is read before S09.
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let (r, out) = run(&fake, &root, &rotate(&[RotateKey::ToolsecretsKek]));
    r.unwrap();
    assert!(
        !stopped_fortd(&fake, 0),
        "fortd was stopped on a fresh host"
    );
    assert!(
        out.contains("toolsecrets.kek is created fresh on this host; nothing to rotate"),
        "{out}"
    );
    assert!(root.0.path(TOOLSECRETS_KEK).exists());
    assert!(!root.0.path(TOOLSECRETS_KEK_NEXT).exists());
}

#[test]
fn up_rotate_kek_with_an_existing_key_still_rotates() {
    let (root, fake) = installed();
    let n = fake.cmds().len();
    let (r, out) = run(&fake, &root, &rotate(&[RotateKey::ToolsecretsKek]));
    r.unwrap();
    assert!(stopped_fortd(&fake, n), "{out}");
    assert!(!out.contains("nothing to rotate"), "{out}");
}

#[test]
fn up_rotate_kek_with_a_staged_next_still_resumes() {
    // No KEK yet but a staged `.next`: the rotation runs as normal (it may refuse the made-up
    // file, but fortd is stopped first).
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu());
    let next = root.0.path(TOOLSECRETS_KEK_NEXT);
    fs::create_dir_all(next.parent().unwrap()).unwrap();
    fs::write(&next, [7u8; 32]).unwrap();
    let (_, out) = run(&fake, &root, &rotate(&[RotateKey::ToolsecretsKek]));
    assert!(stopped_fortd(&fake, 0), "{out}");
    assert!(!out.contains("nothing to rotate"), "{out}");
}

#[test]
fn up_rotate_kek_with_a_lost_key_and_existing_state_is_not_skipped() {
    // A missing KEK is not a fresh host when `state.db` exists: its sealed secrets need the
    // old key, so the rotation keeps its checks (and stops `fortd` first).
    let (root, fake) = installed();
    fs::remove_file(root.0.path(TOOLSECRETS_KEK)).unwrap();
    fs::write(root.0.path(STATE_DB), b"not a database").unwrap();
    let n = fake.cmds().len();
    let (_, out) = run(&fake, &root, &rotate(&[RotateKey::ToolsecretsKek]));
    assert!(stopped_fortd(&fake, n), "{out}");
    assert!(!out.contains("nothing to rotate"), "{out}");
}

#[test]
fn down_needs_root() {
    let fake = FakeSys::fresh_ubuntu().not_root();
    let e = down(&fake).unwrap_err();
    assert_eq!(e, UpError::DownNotRoot);
    assert!(e.to_string().contains("fort down"), "{e}");
    assert!(!e.to_string().contains("fort up"), "{e}");
    assert_eq!(e.exit_code(), UpError::NotRoot.exit_code());
    assert!(fake.cmds().is_empty(), "{:?}", fake.cmds());
}

#[test]
fn down_leaves_the_firewall_running() {
    let (_root, fake) = installed();
    let n = fake.cmds().len();
    down(&fake).unwrap();
    let touched: Vec<_> = fake
        .cmds()
        .into_iter()
        .skip(n)
        .filter(|c| c.args.iter().any(|a| a.contains("firewall")))
        .collect();
    assert!(touched.is_empty(), "{touched:?}");
    assert!(fake.host(|h| h.units["fort-firewall.service"].active));
}
