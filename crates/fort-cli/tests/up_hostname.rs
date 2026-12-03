//! `fort up` S02 and the host name: `/etc/hostname`, else the kernel's name (SPA-689). Google
//! Compute Engine's stock Ubuntu 24.04 boots with no `/etc/hostname`.

#![allow(clippy::unwrap_used, clippy::panic)]

#[path = "common/fake_sys.rs"]
mod fake_sys;

use fake_sys::{FakeSys, Root, run};
use fort_cli::ops::up::UpOptions;

const KERNEL: &str = "/proc/sys/kernel/hostname";

fn opts() -> UpOptions {
    fake_sys::bootstrap_options()
}

fn dry() -> UpOptions {
    UpOptions {
        dry_run: true,
        ..opts()
    }
}

#[test]
fn up_names_the_file_when_it_has_the_host_name() {
    let (root, fake) = (Root::new(), FakeSys::fresh_ubuntu().file(KERNEL, "other\n"));
    let (r, out) = run(&fake, &root, &opts());
    r.unwrap();
    assert!(
        out.contains("S02 hostname fort-vm (/etc/hostname)"),
        "{out}"
    );
}

#[test]
fn up_falls_back_to_the_kernel_name_when_the_file_is_missing() {
    let fake = FakeSys::fresh_ubuntu()
        .without("/etc/hostname")
        .file(KERNEL, "gce-vm\n");
    let root = Root::new();
    let (r, out) = run(&fake, &root, &opts());
    r.unwrap();
    assert!(
        out.contains("S02 hostname gce-vm (kernel; /etc/hostname is missing)"),
        "{out}"
    );
    // The dry run says the same and runs on.
    let (r, out) = run(&fake, &Root::new(), &dry());
    r.unwrap();
    assert!(out.contains("S02 hostname gce-vm (kernel; /etc/hostname is missing)"));
}

#[test]
fn up_falls_back_to_the_kernel_name_when_the_file_is_empty() {
    let fake = FakeSys::fresh_ubuntu()
        .file("/etc/hostname", "\n")
        .file(KERNEL, "gce-vm\n");
    let (r, out) = run(&fake, &Root::new(), &opts());
    r.unwrap();
    assert!(
        out.contains("S02 hostname gce-vm (kernel; /etc/hostname is empty)"),
        "{out}"
    );
}

#[test]
fn up_refuses_before_any_change_when_no_source_has_a_name() {
    for fake in [
        FakeSys::fresh_ubuntu().without("/etc/hostname"),
        FakeSys::fresh_ubuntu()
            .file("/etc/hostname", "")
            .file(KERNEL, "(none)\n"),
    ] {
        for o in [opts(), dry()] {
            let root = Root::new();
            let before = root.tree();
            let (r, out) = run(&fake, &root, &o);
            let e = r.unwrap_err().to_string();
            assert!(e.contains("no usable host name"), "{e}");
            assert!(!out.contains("S02 hostname"), "{out}");
            assert_eq!(root.tree(), before, "a refused run changed files");
            fake.assert_read_only();
        }
    }
}
