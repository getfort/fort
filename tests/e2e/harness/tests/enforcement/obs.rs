//! Host-side observations: unit journals, `docker inspect`, container filesystems, and the
//! tool-container lockdown rules (TLH-002, TLH-011) as a pure check over `docker inspect`.

use serde_json::Value;

use crate::util::{Context as _, Res, contains, stdout};

/// A unit's journal lines since `since_s` (epoch seconds), message text only.
pub fn journal(unit: &str, since_s: u64) -> Res<Vec<String>> {
    let since = format!("@{since_s}");
    let text = stdout(
        "journalctl",
        &["-u", unit, "--since", &since, "-o", "cat", "--no-pager"],
    )?;
    Ok(text.lines().map(strip_ansi).collect())
}

/// `line` without its ANSI escape sequences. The gateway's logger colours its output (the level,
/// and each field's name and `=`) even when it writes to the journal, which would otherwise split
/// `bindings=37` into `bindings`, an escape, `=`, an escape and `37`.
pub fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '\u{1b}' {
            out.push(c);
        } else if chars.peek() == Some(&'[') {
            chars.next();
            // A CSI sequence: parameters and intermediates, then one final byte `@`..`~`.
            for n in chars.by_ref() {
                if ('@'..='~').contains(&n) {
                    break;
                }
            }
        }
    }
    out
}

/// How many of a unit's journal lines since `since_s` match `pred`.
pub fn journal_count(unit: &str, since_s: u64, pred: impl Fn(&str) -> bool) -> Res<usize> {
    Ok(journal(unit, since_s)?.iter().filter(|l| pred(l)).count())
}

/// Whether `phrase` is in `unit`'s journal since `since_s` once its lines are joined: a
/// multi-line message (miette wraps the gateway's errors, `│ ` on each continuation line) is
/// read as one text, with every run of whitespace and `│` taken as one space (SPA-681).
pub fn journal_mentions(unit: &str, since_s: u64, phrase: &str) -> Res<bool> {
    Ok(joined_contains(&journal(unit, since_s)?, phrase))
}

/// [`journal_mentions`] over lines already read.
pub fn joined_contains(lines: &[String], phrase: &str) -> bool {
    let flat = |t: &str| {
        t.split(|c: char| c.is_whitespace() || c == '│')
            .filter(|w| !w.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
    };
    flat(&lines.join("\n")).contains(&flat(phrase))
}

/// Whether a systemd unit is active (an error reads as not active).
pub fn active(unit: &str) -> bool {
    stdout("systemctl", &["is-active", unit]).is_ok_and(|s| s.trim() == "active")
}

/// An interface's IPv4 address (`ip -4 -o addr show`).
pub fn ipv4_of(iface: &str) -> Res<String> {
    let out = stdout("ip", &["-4", "-o", "addr", "show", iface])?;
    let cidr = out.split_whitespace().skip_while(|t| *t != "inet").nth(1);
    Ok(cidr
        .and_then(|c| c.split('/').next())
        .ctx(&format!("{iface} address"))?
        .to_owned())
}

/// The running containers whose name starts with `prefix`, with their `docker inspect`.
pub fn running(prefix: &str) -> Res<Vec<(String, Value)>> {
    let mut out = Vec::new();
    for c in containers(prefix)? {
        let v = inspect(&c)?;
        if v.pointer("/State/Running") == Some(&Value::Bool(true)) {
            out.push((c, v));
        }
    }
    Ok(out)
}

/// Seconds since the epoch, for [`journal`].
pub fn now_s() -> u64 {
    crate::util::now_ms() / 1000
}

/// `docker inspect` of one container or image.
pub fn inspect(id: &str) -> Res<Value> {
    let v: Value =
        serde_json::from_str(&stdout("docker", &["inspect", id])?).ctx("docker inspect")?;
    v.as_array()
        .and_then(|a| a.first())
        .cloned()
        .ctx(&format!("docker inspect {id}"))
}

/// Every container (running or stopped) whose name starts with `prefix`.
pub fn containers(prefix: &str) -> Res<Vec<String>> {
    let names = stdout("docker", &["ps", "-a", "--format", "{{.Names}}"])?;
    Ok(names
        .lines()
        .filter(|n| n.starts_with(prefix))
        .map(str::to_owned)
        .collect())
}

/// The containers of one sandbox (workload and supervisor): every container whose name or
/// labels carry its id or name. [live]: how OpenShell names them is not in the extension doc.
pub fn sandbox_containers(sandbox_id: &str, sandbox_name: &str) -> Res<Vec<String>> {
    let rows = stdout(
        "docker",
        &[
            "ps",
            "-a",
            "--no-trunc",
            "--format",
            "{{.Names}}\t{{.Labels}}",
        ],
    )?;
    Ok(rows
        .lines()
        .filter(|r| (!sandbox_id.is_empty() && r.contains(sandbox_id)) || r.contains(sandbox_name))
        .filter_map(|r| r.split('\t').next().map(str::to_owned))
        .collect())
}

/// `Config.Env` of a container.
pub fn env_of(container: &str) -> Res<Vec<String>> {
    let v = inspect(container)?;
    Ok(v.pointer("/Config/Env")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|e| e.as_str().map(str::to_owned))
        .collect())
}

/// Whether any file the container added or changed holds one of `needles` (`docker diff`, then
/// `docker cp` of each, which works on a stopped container: its filesystem is kept, L-A8/L-G2).
/// Its image layers come from the suite's own Dockerfiles and hold no run secret.
pub fn rootfs_contains(container: &str, needles: &[&[u8]]) -> Res<bool> {
    let diff = stdout("docker", &["diff", container])?;
    for path in diff
        .lines()
        .filter_map(|l| l.strip_prefix("A ").or_else(|| l.strip_prefix("C ")))
    {
        let spec = format!("{container}:{path}");
        let out = crate::util::run("docker", &["cp", &spec, "-"])?;
        // `docker diff` just listed the path, so a copy that cannot find it is a failure to
        // look, not an absence of the secret.
        let bytes =
            copied(out, &spec)?.ctx(&format!("{spec} is in `docker diff` but not copied"))?;
        if needles.iter().any(|n| contains(&bytes, n)) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// `docker cp`'s stderr for a path that is not in the container: the one failure that means
/// "absent". Any other (no such container, a dead daemon, a denied read) is no evidence.
fn path_missing(stderr: &str) -> bool {
    stderr.contains("Could not find the file")
}

/// What a finished `docker cp` of `what` says: its bytes; `None` for a verified missing path;
/// and an error, with the stderr, for every other failure.
pub fn copied(out: std::process::Output, what: &str) -> Res<Option<Vec<u8>>> {
    if out.status.success() {
        return Ok(Some(out.stdout));
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    if path_missing(&stderr) {
        Ok(None)
    } else {
        Err(format!("docker cp {what}: {}", stderr.trim()))
    }
}

/// A file in a (possibly stopped) container, through `docker cp` (a tar stream); `None` only
/// when `docker cp` says the path does not exist, and an error for any other failure.
pub fn read_file(container: &str, path: &str) -> Res<Option<Vec<u8>>> {
    let spec = format!("{container}:{path}");
    copied(crate::util::run("docker", &["cp", &spec, "-"])?, &spec)
}

/// What breaks TLH-002 / TLH-011 in one tool container's `docker inspect`: published ports,
/// another network, privilege, a writable root, capabilities, `no-new-privileges`, root, any
/// mount (the Docker socket included) and missing limits. Empty when it is locked down.
pub fn lockdown_violations(c: &Value, network: &str) -> Vec<String> {
    let mut bad = network_violations(c, network);
    bad.extend(privilege_violations(c));
    let hc = &c["HostConfig"];
    let mounts =
        c["Mounts"].as_array().map_or(0, Vec::len) + hc["Binds"].as_array().map_or(0, Vec::len);
    if mounts > 0 || c.to_string().contains("docker.sock") {
        bad.push("mounts".to_owned());
    }
    for limit in ["NanoCpus", "Memory", "PidsLimit"] {
        if hc[limit].as_i64().unwrap_or(0) <= 0 {
            bad.push(format!("no {limit}"));
        }
    }
    bad
}

/// TLH-004 over `docker inspect` of a container and of its pinned `repo@sha256:<digest>`
/// reference: the tool host creates containers from the resolved image id (never a tag), so
/// the container's `Image` and `Config.Image` are that id, and the image is known by `digest`.
pub fn pinned_image_violations(container: &Value, image: &Value, digest: &str) -> Vec<String> {
    let mut bad = Vec::new();
    let id = image["Id"].as_str().unwrap_or_default();
    if !id.starts_with("sha256:") {
        bad.push(format!(
            "the pinned reference resolves to no image id: {id:?}"
        ));
        return bad;
    }
    for at in ["/Image", "/Config/Image"] {
        let got = container
            .pointer(at)
            .and_then(Value::as_str)
            .unwrap_or_default();
        if got != id {
            bad.push(format!("{at} is {got:?}, want the pinned image {id}"));
        }
    }
    let known = strings(&image["RepoDigests"])
        .iter()
        .any(|d| d.rsplit_once('@').is_some_and(|(_, d)| d == digest));
    if !known {
        bad.push(format!("the image's RepoDigests lack {digest}"));
    }
    bad
}

fn strings(v: &Value) -> Vec<&str> {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .collect()
}

/// No published port, and exactly the one network.
fn network_violations(c: &Value, network: &str) -> Vec<String> {
    let mut bad = Vec::new();
    let bound = |v: &Value| {
        v.as_object().is_some_and(|m| {
            m.values()
                .any(|p| p.as_array().is_some_and(|a| !a.is_empty()))
        })
    };
    let bindings = c["HostConfig"]["PortBindings"]
        .as_object()
        .is_some_and(|m| !m.is_empty());
    if bindings || bound(&c["NetworkSettings"]["Ports"]) {
        bad.push("published ports".to_owned());
    }
    let nets: Vec<&String> = c["NetworkSettings"]["Networks"]
        .as_object()
        .map(|m| m.keys().collect())
        .unwrap_or_default();
    if nets.len() != 1 || nets.first().map(|n| n.as_str()) != Some(network) {
        bad.push(format!("networks {nets:?}"));
    }
    bad
}

/// Not privileged, a read-only root, every capability dropped, `no-new-privileges`, not root.
fn privilege_violations(c: &Value) -> Vec<String> {
    let mut bad = Vec::new();
    let hc = &c["HostConfig"];
    if hc["Privileged"] != Value::Bool(false) {
        bad.push("privileged".to_owned());
    }
    if hc["ReadonlyRootfs"] != Value::Bool(true) {
        bad.push("writable root".to_owned());
    }
    let drop = strings(&hc["CapDrop"]);
    if !drop
        .iter()
        .any(|d| d.eq_ignore_ascii_case("ALL") || d.eq_ignore_ascii_case("CAP_ALL"))
    {
        bad.push(format!("CapDrop {drop:?}"));
    }
    if !strings(&hc["CapAdd"]).is_empty() {
        bad.push("CapAdd".to_owned());
    }
    if !strings(&hc["SecurityOpt"])
        .iter()
        .any(|s| s.starts_with("no-new-privileges"))
    {
        bad.push("no no-new-privileges".to_owned());
    }
    let user = c["Config"]["User"].as_str().unwrap_or_default();
    if user.is_empty() || user == "0" || user.starts_with("0:") || user == "root" {
        bad.push(format!("user {user:?}"));
    }
    bad
}

/// One file of a tar stream (`docker cp … -`): its path, mtime (epoch seconds) and bytes.
#[derive(Debug, Clone)]
pub struct TarFile {
    pub path: String,
    pub mtime: u64,
    pub data: Vec<u8>,
}

fn octal(field: &[u8]) -> u64 {
    field
        .iter()
        .filter(|b| b.is_ascii_digit())
        .fold(0u64, |n, b| {
            n.saturating_mul(8).saturating_add(u64::from(b - b'0'))
        })
}

/// The regular files of a ustar stream; it stops at the end blocks or a short header.
pub fn untar(bytes: &[u8]) -> Vec<TarFile> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while let Some(h) = bytes.get(at..at + 512) {
        if h.iter().all(|b| *b == 0) {
            break;
        }
        let text = |r: std::ops::Range<usize>| {
            let f = h.get(r).unwrap_or_default();
            String::from_utf8_lossy(f.split(|b| *b == 0).next().unwrap_or_default()).into_owned()
        };
        let (prefix, name) = (text(345..500), text(0..100));
        let size = usize::try_from(octal(h.get(124..136).unwrap_or_default())).unwrap_or(0);
        let kind = h.get(156).copied().unwrap_or(b'0');
        if kind == b'0' || kind == 0 {
            let path = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let data = bytes
                .get(at + 512..at + 512 + size)
                .unwrap_or_default()
                .to_vec();
            out.push(TarFile {
                path,
                mtime: octal(h.get(136..148).unwrap_or_default()),
                data,
            });
        }
        at += 512 + size.div_ceil(512) * 512;
    }
    out
}
