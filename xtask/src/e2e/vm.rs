//! The default path on a developer's machine: a disposable Multipass VM built from
//! `ci/runner-image/cloud-init.yaml` (Ubuntu 24.04, Docker 28, the toolchain and the
//! disposable marker). The checkout (HEAD, as `git archive` makes it) goes in, the in-place
//! path runs inside, the artefacts come back, and the VM is deleted unless `--keep`.

use std::path::Path;
use std::process::Command;

use super::Opts;
use crate::cmd;
use crate::report::{Result, XtaskError};

/// The VM's name for a run.
pub fn name(run_id: &str) -> String {
    format!("fort-e2e-{run_id}")
}

/// `multipass launch` arguments.
pub fn launch_args(vm: &str, cloud_init: &Path) -> Vec<String> {
    let mut args: Vec<String> = [
        "launch",
        "24.04",
        "--name",
        vm,
        "--cpus",
        "4",
        "--memory",
        "8G",
        "--disk",
        "40G",
        "--cloud-init",
    ]
    .map(str::to_owned)
    .to_vec();
    args.push(cloud_init.to_string_lossy().into_owned());
    args
}

/// The command that runs the suite inside the VM, now in place.
pub fn inner_command(opts: &Opts) -> String {
    format!(
        "cd /opt/fort-src && sudo -E env \"PATH=$PATH\" cargo xtask e2e --suite {}{}",
        opts.suite,
        if opts.keep { " --keep" } else { "" }
    )
}

fn multipass(args: &[String]) -> Result<bool> {
    cmd::status(Command::new("multipass").args(args))
}

fn e2e(message: impl Into<String>) -> XtaskError {
    XtaskError::E2e(message.into())
}

/// Provisions the VM, runs the suite in it and brings the artefacts back.
pub fn run(root: &Path, opts: &Opts) -> Result<()> {
    if Command::new("multipass").arg("version").output().is_err() {
        return Err(e2e(
            "this machine is not disposable and Multipass is not installed: install Multipass to run the suite in a VM",
        ));
    }
    let id = cmd::stdout(Command::new("date").args(["-u", "+%Y%m%dT%H%M%SZ"]))?;
    let vm = name(id.trim().to_lowercase().as_str());
    let tar = root.join("target").join(format!("{vm}.tar"));
    std::fs::create_dir_all(root.join("target")).map_err(XtaskError::io(&root.join("target")))?;
    cmd::stdout(
        cmd::git(root)
            .args(["archive", "--format=tar", "-o"])
            .arg(&tar)
            .arg("HEAD"),
    )?;
    let result = provision_and_run(root, opts, &vm, &tar);
    let _ = std::fs::remove_file(&tar);
    // The VM goes unless `--keep`, and unless the run's artefacts are still only in it.
    let stranded = matches!(&result, Ok(Done { copied: false, .. }));
    if stranded {
        eprintln!(
            "xtask: the artefacts could not be copied out; the VM `{vm}` is kept. Copy \
             /opt/fort-src/target/e2e from it, then `multipass delete --purge {vm}`"
        );
    } else if !opts.keep {
        let _ = multipass(&["delete".to_owned(), "--purge".to_owned(), vm]);
    }
    match result {
        Ok(Done {
            ran: true,
            copied: true,
        }) => Ok(()),
        Ok(Done { ran: false, .. }) => Err(e2e(
            "the suite failed in the VM; artefacts are in target/e2e/",
        )),
        Ok(Done { copied: false, .. }) => {
            Err(e2e("the run's artefacts could not be copied out of the VM"))
        }
        Err(e) => Err(e),
    }
}

/// How far a VM run got.
struct Done {
    /// The suite passed.
    ran: bool,
    /// The artefacts are on this machine.
    copied: bool,
}

/// The run's artefacts, packed by root inside the VM (the suite runs as root and its ledger
/// export is mode 0600/0700, which the VM's default user could not copy file by file), then
/// copied out as one file and unpacked here.
fn copy_artefacts(root: &Path, vm: &str) -> bool {
    let pack = "tar -C /opt/fort-src/target -cf /tmp/e2e-artefacts.tar e2e && chmod 644 /tmp/e2e-artefacts.tar";
    let packed = multipass(&["exec", vm, "--", "sudo", "bash", "-c", pack].map(str::to_owned));
    let local = root.join("target").join(format!("{vm}-artefacts.tar"));
    let got = multipass(&[
        "transfer".to_owned(),
        format!("{vm}:/tmp/e2e-artefacts.tar"),
        local.to_string_lossy().into_owned(),
    ]);
    let unpacked = Command::new("tar")
        .arg("-xf")
        .arg(&local)
        .arg("-C")
        .arg(root.join("target"))
        .status()
        .is_ok_and(|s| s.success());
    let _ = std::fs::remove_file(&local);
    packed.unwrap_or(false) && got.unwrap_or(false) && unpacked
}

/// The upgrade suite's archives downloaded beforehand (`previous::CACHE`, outside `git archive`)
/// go into the VM's checkout at the same path; the suite still checks each one's sha256.
fn cached_previous(root: &Path, vm: &str) -> Vec<Vec<String>> {
    let cache = super::previous::CACHE;
    let Ok(entries) = std::fs::read_dir(root.join(cache)) else {
        return Vec::new();
    };
    let mut steps = Vec::new();
    for path in entries.flatten().map(|e| e.path()).filter(|p| p.is_file()) {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let tmp = format!("/tmp/e2e-previous-{name}");
        let place =
            format!("mkdir -p /opt/fort-src/{cache} && mv '{tmp}' '/opt/fort-src/{cache}/{name}'");
        steps.push(vec![
            "transfer".to_owned(),
            path.to_string_lossy().into_owned(),
            format!("{vm}:{tmp}"),
        ]);
        steps.push(
            ["exec", vm, "--", "sudo", "bash", "-c", place.as_str()]
                .map(str::to_owned)
                .to_vec(),
        );
    }
    steps
}

fn provision_and_run(root: &Path, opts: &Opts, vm: &str, tar: &Path) -> Result<Done> {
    if !multipass(&launch_args(
        vm,
        &root.join("ci/runner-image/cloud-init.yaml"),
    ))? {
        return Err(e2e("multipass launch failed"));
    }
    let unpack = "mkdir -p /opt/fort-src && tar -xf /tmp/src.tar -C /opt/fort-src";
    let mut steps: Vec<Vec<String>> = vec![
        vec![
            "transfer".to_owned(),
            tar.to_string_lossy().into_owned(),
            format!("{vm}:/tmp/src.tar"),
        ],
        ["exec", vm, "--", "sudo", "bash", "-c", unpack]
            .map(str::to_owned)
            .to_vec(),
    ];
    if opts.suite == super::previous::SUITE {
        steps.extend(cached_previous(root, vm));
    }
    for step in &steps {
        if !multipass(step)? {
            return Err(e2e(format!(
                "multipass {} failed",
                step.first().map_or("", String::as_str)
            )));
        }
    }
    let run_in_vm = ["exec", vm, "--", "bash", "-lc"]
        .map(str::to_owned)
        .into_iter()
        .chain([inner_command(opts)])
        .collect::<Vec<_>>();
    let ran = multipass(&run_in_vm)?;
    // The artefacts come back whether the suite passed or not.
    Ok(Done {
        ran,
        copied: copy_artefacts(root, vm),
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Opts, inner_command, launch_args, name};

    #[test]
    fn vm_launch_and_inner_command() {
        let args = launch_args(
            &name("20261109t120000z"),
            Path::new("ci/runner-image/cloud-init.yaml"),
        );
        assert_eq!(&args[..3], ["launch", "24.04", "--name"]);
        assert!(args.windows(2).any(|w| w == ["--memory", "8G"]));
        assert_eq!(args.last().unwrap(), "ci/runner-image/cloud-init.yaml");
        let opts = Opts {
            suite: "smoke".to_owned(),
            keep: false,
        };
        assert!(inner_command(&opts).ends_with("cargo xtask e2e --suite smoke"));
        assert!(inner_command(&Opts { keep: true, ..opts }).ends_with("--suite smoke --keep"));
    }
}
