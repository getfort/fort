//! Applying a bundle that widens, as O1 requires (API-013): the daemon refuses `fort apply` from
//! the bootstrap admin (break-glass) unless a human pre-approved the bundle, so a suite signs a
//! person in at the fake IdP and has them run `fort apply --pre-approve`. There is no bypass:
//! the refusal is the daemon's, the proof is a real sign-in, and a bundle is applied once per
//! pre-approval.

use std::io::{BufRead, BufReader};
use std::process::{Command, Output, Stdio};

use serde_json::Value;

use crate::cli::Cli;
use crate::install::{INSTALLED_FORT, login_argv, parse_user_code};

/// Where a bundle a person applies is copied to, so that the person can read it.
pub const BUNDLE_ROOT: &str = "/var/tmp/fort-e2e-bundles";

/// A copy of the bundle `dir` that any user can read, under [`BUNDLE_ROOT`]. A suite renders its
/// bundles into the run folder, which on a GitHub-hosted runner is under the runner's home, a
/// directory the other OS user the commands run as cannot enter. The copy is fresh each call, so
/// it has what `dir` has now; its path names the source's.
pub fn readable_bundle(dir: &str) -> Result<String, String> {
    readable_copy(dir, std::path::Path::new(BUNDLE_ROOT))
}

/// [`readable_bundle`] under `root`.
pub fn readable_copy(dir: &str, root: &std::path::Path) -> Result<String, String> {
    let name: String = dir
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '.' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let dst = root.join(name);
    let run = |program: &str, args: &[&std::ffi::OsStr]| -> Result<(), String> {
        let out = Command::new(program)
            .args(args)
            .output()
            .map_err(|e| format!("{program}: {e}"))?;
        if out.status.success() {
            Ok(())
        } else {
            Err(format!(
                "{program}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ))
        }
    };
    std::fs::create_dir_all(root).map_err(|e| format!("{}: {e}", root.display()))?;
    let _ = std::fs::remove_dir_all(&dst);
    run("cp", &["-R".as_ref(), dir.as_ref(), dst.as_os_str()])?;
    run("chmod", &["a+rx".as_ref(), root.as_os_str()])?;
    run("chmod", &["-R".as_ref(), "a+rX".as_ref(), dst.as_os_str()])?;
    Ok(dst.to_string_lossy().into_owned())
}

/// Where `fort up` pinned the install's CA for the bootstrap admin.
const PIN: &str = "/root/.config/fort/credentials/local.json";

/// A person signed in at the fake IdP as an OS user, bound `admin` at global scope.
#[derive(Clone, Debug)]
pub struct Applier {
    /// The OS user (and the `sub` the IdP approves as).
    pub user: String,
    fort: String,
}

/// `sudo -u <user> <fort> apply --pre-approve <dir>`.
pub fn pre_approve_argv(user: &str, fort: &str, dir: &str) -> Vec<String> {
    ["sudo", "-u", user, fort, "apply", "--pre-approve", dir]
        .map(str::to_owned)
        .to_vec()
}

/// `sudo -u <user> <fort> apply --yes [--wait] <dir>`: the person's own `APPLY` sign-in.
pub fn own_apply_argv(user: &str, fort: &str, dir: &str, wait: bool) -> Vec<String> {
    let mut v: Vec<String> = ["sudo", "-u", user, fort, "apply", "--yes"]
        .map(str::to_owned)
        .to_vec();
    if wait {
        v.push("--wait".to_owned());
    }
    v.push(dir.to_owned());
    v
}

/// Whether `stderr` is the CLI's refusal that tells a service account to have a human
/// pre-approve (`step_up_unavailable`).
pub fn needs_pre_approval(stderr: &str) -> bool {
    stderr.contains("fort apply --pre-approve")
}

/// The first string under `key` anywhere in `v`.
pub fn first_str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    match v {
        Value::Object(m) => m
            .get(key)
            .and_then(Value::as_str)
            .or_else(|| m.values().find_map(|x| first_str(x, key))),
        Value::Array(a) => a.iter().find_map(|x| first_str(x, key)),
        _ => None,
    }
}

/// Runs `argv` guarded (stderr joined to stdout), approves the device code it prints with
/// `approve`, and waits; everything it printed. An error if it fails or prints no code.
pub fn device_flow(
    cli: &Cli,
    argv: &[String],
    approve: &dyn Fn(&str) -> bool,
) -> Result<String, String> {
    let mut joined: Vec<String> = ["sh", "-c", "exec \"$@\" 2>&1", "sh"]
        .map(str::to_owned)
        .to_vec();
    joined.extend(argv.iter().cloned());
    let command = cli.guarded(&joined);
    let (program, rest) = command.split_first().ok_or("an empty command")?;
    let mut child = Command::new(program)
        .args(rest)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("spawn {program}: {e}"))?;
    let stdout = child.stdout.take().ok_or("no stdout")?;
    let (mut seen, mut approved) = (String::new(), false);
    for line in BufReader::new(stdout).lines().map_while(Result::ok) {
        seen.push_str(&line);
        seen.push('\n');
        if !approved && let Some(code) = parse_user_code(&line) {
            if !approve(&code) {
                let _ = child.kill();
                return Err(format!("the IdP did not know the code {code}"));
            }
            approved = true;
        }
    }
    let status = child.wait().map_err(|e| format!("wait: {e}"))?;
    if !approved {
        return Err(format!("no device code was printed: {seen}"));
    }
    if !status.success() {
        return Err(format!("{} failed: {seen}", argv.join(" ")));
    }
    Ok(seen)
}

/// Signs `user` in at the IdP (`approve` is the IdP's `approve(code, user)`) and binds them
/// `admin` at global scope as the bootstrap admin, so they can pre-approve and apply.
pub fn provision_applier(
    cli: &Cli,
    fort: &str,
    user: &str,
    approve: &dyn Fn(&str) -> bool,
) -> Result<Applier, String> {
    let _ = Command::new("useradd")
        .args(["--create-home", "--shell", "/bin/bash", user])
        .output();
    let pin = std::fs::read_to_string(PIN).map_err(|e| format!("CLI pin {PIN}: {e}"))?;
    let pin: Value = serde_json::from_str(&pin).map_err(|e| format!("CLI pin: {e}"))?;
    let fp = first_str(&pin, "ca_fingerprint").ok_or("no pinned CA fingerprint")?;
    // The person runs the installed `fort` (see `INSTALLED_FORT`); root's calls use the staged one.
    let mut login = login_argv(user, INSTALLED_FORT);
    login.extend(["--no-browser", "--ca-fingerprint", fp].map(str::to_owned));
    device_flow(cli, &login, approve)?;
    let who = cli
        .run(&["sudo", "-u", user, INSTALLED_FORT, "whoami", "--json"].map(str::to_owned))
        .map_err(|e| format!("whoami: {e}"))?;
    let who: Value = serde_json::from_slice(&who.stdout).map_err(|e| format!("whoami: {e}"))?;
    let id = who
        .get("principal")
        .and_then(|p| first_str(p, "id"))
        .ok_or("whoami names no principal")?;
    let bound = cli
        .fort(
            fort,
            &["role", "bind", "admin", "--user", id, "--scope", "global"],
        )
        .map_err(|e| format!("role bind: {e}"))?;
    if !bound.status.success() {
        return Err(format!(
            "role bind: {}",
            String::from_utf8_lossy(&bound.stderr)
        ));
    }
    Ok(Applier {
        user: user.to_owned(),
        fort: INSTALLED_FORT.to_owned(),
    })
}

impl Applier {
    /// `fort apply --pre-approve <dir>` as this person; what it printed.
    pub fn pre_approve(
        &self,
        cli: &Cli,
        dir: &str,
        approve: &dyn Fn(&str) -> bool,
    ) -> Result<String, String> {
        let dir = readable_bundle(dir)?;
        device_flow(
            cli,
            &pre_approve_argv(&self.user, &self.fort, &dir),
            approve,
        )
    }

    /// `fort apply --yes [--wait] <dir>` as this person, with their own `APPLY` sign-in.
    pub fn apply(
        &self,
        cli: &Cli,
        dir: &str,
        wait: bool,
        approve: &dyn Fn(&str) -> bool,
    ) -> Result<String, String> {
        let dir = readable_bundle(dir)?;
        let argv = own_apply_argv(&self.user, &self.fort, &dir, wait);
        device_flow(cli, &argv, approve)
    }
}

/// `fort apply --yes [--wait] <dir>` as the bootstrap admin: the raw result, which is the
/// daemon's refusal when the bundle widens and nobody pre-approved it.
pub fn apply_as_admin(cli: &Cli, fort: &str, dir: &str, wait: bool) -> std::io::Result<Output> {
    let mut args = vec!["apply", "--yes"];
    if wait {
        args.push("--wait");
    }
    args.push(dir);
    cli.fort(fort, &args)
}

/// Applies `dir` as the bootstrap admin the way the CLI tells it to: if the daemon wants a
/// pre-approval, `by` pre-approves it and the apply is sent again. The apply's stdout.
pub fn apply_pre_approved(
    cli: &Cli,
    fort: &str,
    by: &Applier,
    dir: &str,
    wait: bool,
    approve: &dyn Fn(&str) -> bool,
) -> Result<String, String> {
    let mut out = apply_as_admin(cli, fort, dir, wait).map_err(|e| format!("fort apply: {e}"))?;
    if !out.status.success() && needs_pre_approval(&String::from_utf8_lossy(&out.stderr)) {
        by.pre_approve(cli, dir, approve)?;
        out = apply_as_admin(cli, fort, dir, wait).map_err(|e| format!("fort apply: {e}"))?;
    }
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!(
            "fort apply {dir} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

#[cfg(test)]
#[path = "apply_tests.rs"]
mod tests;
