//! Where the suite may run. It installs Fort and changes the firewall and the resolver, so it
//! runs only on a machine made to be thrown away: a GitHub-hosted runner, or a host carrying
//! the marker only the golden image's cloud-init writes. Anywhere else the command provisions
//! a VM instead (the default on a developer's machine).

use std::path::Path;

use crate::cmd;
use crate::report::{Result, XtaskError};

/// The marker file only the golden image's cloud-init writes.
pub const DISPOSABLE_MARKER: &str = "/etc/fort-e2e-disposable";

/// Which path the command takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// Provision a Multipass VM, run in place inside it, copy the artefacts back.
    Vm,
    /// Run on this machine.
    InPlace,
}

/// The facts [`place`] decides from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Env {
    /// `GITHUB_ACTIONS`.
    pub github_actions: Option<String>,
    /// `RUNNER_ENVIRONMENT`.
    pub runner_environment: Option<String>,
    /// Whether [`DISPOSABLE_MARKER`] exists.
    pub marker: bool,
}

impl Env {
    /// This machine's.
    pub fn real() -> Self {
        Self {
            github_actions: std::env::var("GITHUB_ACTIONS").ok(),
            runner_environment: std::env::var("RUNNER_ENVIRONMENT").ok(),
            marker: Path::new(DISPOSABLE_MARKER).exists(),
        }
    }
}

/// In place only on a GitHub-hosted runner or a marked host; otherwise a VM.
pub fn place(env: &Env) -> Place {
    let hosted = env.github_actions.as_deref() == Some("true")
        && env.runner_environment.as_deref() == Some("github-hosted");
    if hosted || env.marker {
        Place::InPlace
    } else {
        Place::Vm
    }
}

/// `ID` and `VERSION_ID` from `/etc/os-release` text.
pub fn os_release(text: &str) -> (Option<String>, Option<String>) {
    let field = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix('='))
            .map(|v| v.trim().trim_matches('"').to_owned())
    };
    (field("ID"), field("VERSION_ID"))
}

/// The major version in `docker version --format '{{.Server.Version}}'` output.
pub fn docker_major(version: &str) -> Option<u32> {
    version.trim().split('.').next()?.parse().ok()
}

/// Ubuntu 24.04, root, Docker 28: what the suite needs before it touches anything.
pub fn preflight() -> Result<()> {
    let text = std::fs::read_to_string("/etc/os-release")
        .map_err(|e| XtaskError::E2e(format!("/etc/os-release: {e}")))?;
    check_os(&text)?;
    let uid = cmd::stdout(std::process::Command::new("id").arg("-u"))?;
    if uid.trim() != "0" {
        return Err(XtaskError::E2e(
            "must run as root (sudo -E env PATH=$PATH cargo xtask e2e)".to_owned(),
        ));
    }
    let docker = cmd::stdout(std::process::Command::new("docker").args([
        "version",
        "--format",
        "{{.Server.Version}}",
    ]))?;
    check_docker(&docker)?;
    check_resolver_path(
        std::fs::read_to_string("/etc/nsswitch.conf").map_err(|e| e.to_string()),
        libnss_resolve_present()?,
    )
}

/// Refuses anything but Ubuntu 24.04.
pub fn check_os(os_release_text: &str) -> Result<()> {
    match os_release(os_release_text) {
        (Some(id), Some(version)) if id == "ubuntu" && version == "24.04" => Ok(()),
        (id, version) => Err(XtaskError::E2e(format!(
            "needs Ubuntu 24.04, found {} {}",
            id.unwrap_or_default(),
            version.unwrap_or_default()
        ))),
    }
}

/// Refuses anything but Docker 28.
pub fn check_docker(version_output: &str) -> Result<()> {
    match docker_major(version_output) {
        Some(28) => Ok(()),
        _ => Err(XtaskError::E2e(format!(
            "needs Docker 28, found `{}`",
            version_output.trim()
        ))),
    }
}

/// The sources on the `hosts:` line of `nsswitch.conf` text, in order (`files`, `dns`, ...);
/// the `[NOTFOUND=return]` actions between them are left out. `None` when there is no such line.
pub fn nss_hosts_sources(text: &str) -> Option<Vec<String>> {
    let line = text
        .lines()
        .map(|l| l.split('#').next().unwrap_or_default().trim())
        .find_map(|l| l.strip_prefix("hosts:"))?;
    let mut sources = Vec::new();
    let mut in_action = false;
    for token in line.split_whitespace() {
        if token.starts_with('[') || in_action {
            in_action = !token.ends_with(']');
        } else {
            sources.push(token.to_ascii_lowercase());
        }
    }
    Some(sources)
}

/// Whether any of the file names is glibc's `resolve` module (`libnss_resolve.so.2`).
pub fn has_libnss_resolve<'a>(mut names: impl Iterator<Item = &'a str>) -> bool {
    names.any(|n| n.starts_with("libnss_resolve.so"))
}

/// Whether `libnss_resolve` is installed in `/usr/lib` or one of its multiarch directories
/// (`/lib` is the same place on Ubuntu 24.04).
///
/// # Errors
/// `/usr/lib` cannot be read: the answer is unknown, and the run must not guess.
pub fn libnss_resolve_present() -> Result<bool> {
    let list = |dir: &std::path::Path| -> Result<Vec<std::fs::DirEntry>> {
        std::fs::read_dir(dir)
            .and_then(Iterator::collect)
            .map_err(|e| XtaskError::E2e(format!("{}: {e}", dir.display())))
    };
    let top = list(std::path::Path::new("/usr/lib"))?;
    let mut names: Vec<String> = top
        .iter()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    for dir in top.iter().filter(|e| e.path().is_dir()) {
        // A multiarch directory that cannot be read is not a reason to stop: only an
        // unreadable `/usr/lib` leaves the answer unknown.
        if let Ok(entries) = list(&dir.path()) {
            names.extend(
                entries
                    .iter()
                    .map(|e| e.file_name().to_string_lossy().into_owned()),
            );
        }
    }
    Ok(has_libnss_resolve(names.iter().map(String::as_str)))
}

/// Refuses a machine on which `docker` or `containerd` could ask systemd-resolved for a name
/// over its varlink socket. Those two units keep no private mount namespace (it breaks every
/// container start), so what keeps them off resolved's native interfaces is that glibc has no
/// module that uses them: no `resolve` on the `hosts:` line of `nsswitch.conf`, and no
/// `libnss_resolve` installed. Then every name they look up goes to `/etc/resolv.conf`, port 53,
/// which the guard rewrites to the stub. Fails closed: an unreadable or `hosts:`-less
/// `nsswitch.conf` stops the run as well. The one thing this does not cover is code in those
/// daemons calling resolved's D-Bus API on purpose (plan.md).
pub fn check_resolver_path(
    nsswitch: std::result::Result<String, String>,
    libnss: bool,
) -> Result<()> {
    let refuse = |why: String| Err(XtaskError::E2e(format!("resolver path: {why}")));
    let text = match nsswitch {
        Ok(text) => text,
        Err(e) => return refuse(format!("cannot read /etc/nsswitch.conf ({e}); cannot tell")),
    };
    let Some(sources) = nss_hosts_sources(&text) else {
        return refuse("/etc/nsswitch.conf has no `hosts:` line; cannot tell".to_owned());
    };
    if sources.iter().any(|s| s == "resolve") {
        return refuse(
            "the `hosts:` line of /etc/nsswitch.conf lists `resolve`, which asks systemd-resolved over varlink outside the guard"
                .to_owned(),
        );
    }
    if libnss {
        return refuse(
            "libnss_resolve is installed (apt remove libnss-resolve), so a daemon could ask systemd-resolved over varlink outside the guard"
                .to_owned(),
        );
    }
    Ok(())
}
