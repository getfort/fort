//! Staging, before the guard goes up: the release binaries, the suite's test binary, the pinned
//! OpenShell gateway tarball and images (from the embedded manifest), and any local images the
//! suite builds. `fort up` then runs offline (`--openshell-tarball`, `--images-dir`), so the
//! egress window holds only Fort's own traffic.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Write as _;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::binhome::{self, place_built, use_shipped};
use super::images::{embedded_span, images_json, local_images, pin_probe, probe_pinned};
use crate::cmd;
use crate::report::{Result, XtaskError};

const MANIFEST_SOURCE: &str = "crates/fort-config/src/manifest.rs";

/// What staging produced.
#[derive(Debug, Clone)]
pub struct Staged {
    /// With `fort` and `fortd` (and, when shipped, `release.toml`): this run's folder under
    /// [`binhome::ROOT`], built or shipped (SPA-681).
    pub release_dir: PathBuf,
    /// The suite's prebuilt test binary.
    pub test_binary: PathBuf,
    /// The gateway tarball (hash verified).
    pub tarball: PathBuf,
    /// `docker save` archives of the pulled images ([`pulled_images`]) and the local builds.
    pub images_dir: PathBuf,
    /// The registries' IPv4 addresses, for the allowlist.
    pub registries: Vec<Ipv4Addr>,
    /// The manifest entries rewritten for this run's binaries; empty when the shipped manifest
    /// was used as it stands.
    pub rewritten: Vec<String>,
    /// `<run>/fortd.escape`, the escape build ([`super::escape`]); `Some` only for a marked suite.
    pub escape: Option<PathBuf>,
    /// `<run>/previous/`, the published release the `upgrade` suite starts from
    /// ([`super::previous`]); `Some` only for that suite.
    pub previous: Option<PathBuf>,
}

/// How staging gets `fort` and `fortd` (task M20a2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mode {
    /// Built from the checkout: the default, as M18a staged it.
    Source,
    /// The shipped binaries in `dir`, which the release job sets with `FORT_E2E_BIN_DIR`. The
    /// manifest is never rewritten and no probe is built: the probe the shipped manifest pins is
    /// pulled instead.
    Release {
        /// The folder holding `fort`, `fortd` and `release.toml`.
        dir: PathBuf,
    },
}

impl Mode {
    /// `Release` when `FORT_E2E_BIN_DIR` is set and not empty.
    #[must_use]
    pub fn from_env(bin_dir: Option<OsString>) -> Self {
        match bin_dir {
            Some(dir) if !dir.is_empty() => Self::Release {
                dir: PathBuf::from(dir),
            },
            _ => Self::Source,
        }
    }
}

/// Release mode builds no probe, so the shipped manifest must pin one by digest.
pub fn require_pinned_probe(manifest: &toml::Table) -> Result<()> {
    if probe_pinned(manifest) {
        Ok(())
    } else {
        Err(e2e(
            "release mode builds no probe image, so the manifest must pin one by digest (`[fort.images] probe`); this checkout's does not",
        ))
    }
}

/// The registry the pinned probe image is pulled from.
const PROBE_REGISTRY: &str = "ghcr.io";

/// `docker login`'s arguments. The token comes on stdin, never in an argument (SEC-002).
#[must_use]
pub fn login_args(registry: &str, user: &str) -> Vec<String> {
    ["login", registry, "-u", user, "--password-stdin"]
        .map(str::to_owned)
        .to_vec()
}

fn registry_login(token: &str) -> Result<()> {
    login_with(
        "docker",
        &login_user(std::env::var("GITHUB_ACTOR").ok().as_deref()),
        token,
    )
}

/// The registry user: the CI actor, or `fort-e2e` when there is none or it is empty.
#[must_use]
pub fn login_user(actor: Option<&str>) -> String {
    actor
        .filter(|a| !a.is_empty())
        .unwrap_or("fort-e2e")
        .to_owned()
}

/// Runs `program login …` with the token on stdin. Its output is discarded and no error text
/// carries the token (SEC-002).
pub fn login_with(program: &str, user: &str, token: &str) -> Result<()> {
    let failed = |e: std::io::Error| e2e(format!("docker login: {e}"));
    let mut child = Command::new(program)
        .args(login_args(PROBE_REGISTRY, user))
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(failed)?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(token.as_bytes()).map_err(failed)?;
    }
    let status = child.wait().map_err(failed)?;
    if status.success() {
        Ok(())
    } else {
        Err(e2e(format!(
            "docker login to {PROBE_REGISTRY} failed ({status})"
        )))
    }
}

/// Runs `f`, logged in with `token` when there is a non-empty one, and logs out afterwards
/// whether or not `f` worked. A failed login runs nothing.
pub fn with_login<T>(
    token: Option<&str>,
    login: impl FnOnce(&str) -> Result<()>,
    logout: impl FnOnce(),
    f: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let Some(token) = token.filter(|t| !t.is_empty()) else {
        return f();
    };
    login(token)?;
    let out = f();
    logout();
    out
}

/// Runs `f` logged in to the probe registry with `FORT_E2E_REGISTRY_TOKEN` (when it is set), and
/// logs out afterwards whether or not `f` worked. The token is never logged (SEC-002). Only
/// `stage()` uses it, before the egress guard goes up: the pull needs the network the guard
/// later closes.
fn logged_in<T>(f: impl FnOnce() -> Result<T>) -> Result<T> {
    let token = std::env::var("FORT_E2E_REGISTRY_TOKEN").ok();
    with_login(
        token.as_deref(),
        registry_login,
        || {
            let _ = Command::new("docker")
                .args(["logout", PROBE_REGISTRY])
                .output();
        },
        f,
    )
}

/// `<run>/images.json`: M18a's record, and in release mode the sha256 of the shipped
/// `release.toml`, which the release gate compares with the one it ships.
pub fn images_record(
    locals: &BTreeMap<String, String>,
    rewritten: &[String],
    release_toml_sha256: Option<&str>,
) -> String {
    let mut doc: serde_json::Value =
        serde_json::from_str(&images_json(locals, rewritten)).unwrap_or_default();
    if let (Some(sha), Some(object)) = (release_toml_sha256, doc.as_object_mut()) {
        object.insert("release_toml_sha256".to_owned(), sha.into());
    }
    serde_json::to_string_pretty(&doc).unwrap_or_default()
}

pub(super) fn e2e(message: impl Into<String>) -> XtaskError {
    XtaskError::E2e(message.into())
}

/// The embedded manifest's TOML, cut from `fort_config::manifest`'s source.
pub fn embedded_manifest(source: &str) -> Result<toml::Table> {
    let (start, end) = embedded_span(source)?;
    source
        .get(start..end)
        .unwrap_or_default()
        .parse()
        .map_err(|e: toml::de::Error| e2e(format!("EMBEDDED manifest: {e}")))
}

pub(super) fn text<'a>(table: &'a toml::Table, path: &[&str]) -> Option<&'a str> {
    let mut at = table;
    for key in path.iter().take(path.len().saturating_sub(1)) {
        at = at.get(*key)?.as_table()?;
    }
    at.get(*path.last()?)?.as_str()
}

/// The gateway tarball's URL and sha256 for `arch` (`x86_64` or `aarch64`).
pub fn gateway_artifact(manifest: &toml::Table, arch: &str) -> Result<(String, String)> {
    let get = |key: &str| {
        text(manifest, &["openshell", "gateway", arch, key])
            .map(str::to_owned)
            .ok_or_else(|| e2e(format!("manifest: no openshell.gateway.{arch}.{key}")))
    };
    Ok((get("url")?, get("sha256")?))
}

/// The pinned image references the install pulls: the OpenShell images, and the probe when set.
pub fn pinned_images(manifest: &toml::Table) -> Vec<String> {
    let keys: [&[&str]; 4] = [
        &["openshell", "images", "supervisor"],
        &["openshell", "images", "sandbox_runtime"],
        &["openshell", "images", "default_image"],
        &["fort", "images", "probe"],
    ];
    keys.iter()
        .filter_map(|k| text(manifest, k))
        .filter(|r| !r.contains("<…>"))
        .map(str::to_owned)
        .collect()
}

/// The executable of the `--test <suite>` target in `cargo test --no-run --message-format=json`.
pub fn test_executable(json_lines: &str, suite: &str) -> Option<PathBuf> {
    json_lines.lines().find_map(|l| {
        let v: serde_json::Value = serde_json::from_str(l).ok()?;
        let target = v.get("target")?;
        let named = target.get("name")?.as_str()? == suite
            && target.get("kind")?.as_array()?.iter().any(|k| k == "test");
        named.then(|| v.get("executable")?.as_str().map(PathBuf::from))?
    })
}

/// The IPv4 addresses in `getent ahostsv4` output, once each.
pub fn parse_getent(out: &str) -> Vec<Ipv4Addr> {
    let mut seen = Vec::new();
    for ip in out
        .lines()
        .filter_map(|l| l.split_whitespace().next()?.parse::<Ipv4Addr>().ok())
    {
        if !seen.contains(&ip) {
            seen.push(ip);
        }
    }
    seen
}

/// `sha256` of a file, as `sha256sum` prints it.
pub(super) fn sha256(path: &Path) -> Result<String> {
    let out = cmd::stdout(Command::new("sha256sum").arg(path))?;
    out.split_whitespace()
        .next()
        .map(str::to_owned)
        .ok_or_else(|| e2e("sha256sum printed nothing"))
}

/// One pinned tool for this architecture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tool {
    /// Its name (`grpcurl`).
    pub name: String,
    /// The pinned file's URL.
    pub url: String,
    /// The file's sha256.
    pub sha256: String,
}

/// The pinned entries of `wanted` in `tools.toml` for `arch`; an unknown tool, or one with no
/// entry for this architecture, is an error. Never a floating version.
pub fn tool_plan(tools_toml: &str, wanted: &[String], arch: &str) -> Result<Vec<Tool>> {
    let table: toml::Table = tools_toml
        .parse()
        .map_err(|e: toml::de::Error| e2e(format!("tools.toml: {e}")))?;
    wanted
        .iter()
        .map(|name| {
            let get = |key: &str| {
                text(&table, &[name, arch, key])
                    .map(str::to_owned)
                    .ok_or_else(|| e2e(format!("tools.toml: no pinned {name} for {arch} ({key})")))
            };
            let tool = Tool {
                name: name.clone(),
                url: get("url")?,
                sha256: get("sha256")?,
            };
            if tool.url.contains("latest") {
                return Err(e2e(format!(
                    "tools.toml: {name} is not pinned (`latest` in its URL)"
                )));
            }
            Ok(tool)
        })
        .collect()
}

/// The tools a suite lists in `tests/e2e/<suite>/tools.txt` (one per line, `#` comments).
pub fn suite_tools(root: &Path, suite: &str) -> Vec<String> {
    let path = root.join("tests/e2e").join(suite).join("tools.txt");
    std::fs::read_to_string(path)
        .map(|t| {
            t.lines()
                .map(|l| l.split('#').next().unwrap_or_default().trim().to_owned())
                .filter(|l| !l.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

/// The `apt-get` arguments (before the file) that install a pinned `.deb`. A GitHub-hosted runner
/// already carries a newer build of the same package, and the suite wants the pinned one, so a
/// downgrade is allowed. This runs only on a machine made to be thrown away ([`super::host`]).
pub fn deb_install_args() -> [&'static str; 3] {
    ["install", "-y", "--allow-downgrades"]
}

/// Downloads, checks and installs the suite's pinned tools, before the guard goes up. A
/// `.tar.gz` yields its binary in `/usr/local/bin`; a `.deb` is installed with its libraries.
pub fn stage_tools(root: &Path, run_dir: &Path, suite: &str) -> Result<()> {
    let wanted = suite_tools(root, suite);
    if wanted.is_empty() {
        return Ok(());
    }
    let path = root.join("tests/e2e/common/tools.toml");
    let toml = std::fs::read_to_string(&path).map_err(XtaskError::io(&path))?;
    for tool in tool_plan(&toml, &wanted, std::env::consts::ARCH)? {
        let file = run_dir.join(tool.url.rsplit('/').next().unwrap_or(&tool.name));
        cmd::stdout(
            Command::new("curl")
                .args(["-fsSL", "-o"])
                .arg(&file)
                .arg(&tool.url),
        )?;
        let got = sha256(&file)?;
        if got != tool.sha256 {
            return Err(e2e(format!(
                "{} sha256 {got} is not the pinned {}",
                tool.name, tool.sha256
            )));
        }
        if Path::new(&tool.url)
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("deb"))
        {
            cmd::stdout(Command::new("apt-get").args(deb_install_args()).arg(&file))?;
        } else {
            cmd::stdout(Command::new("tar").args(["-xzf"]).arg(&file).args([
                "-C",
                "/usr/local/bin",
                &tool.name,
            ]))?;
        }
    }
    Ok(())
}

/// The local images a suite does not build: `probe` in release mode only, which pulls the pinned
/// one. Source mode builds its own probe whatever the manifest pins, so a PR's e2e tests that
/// PR's probe source (coordinator decision on the release-prep PR, SPA-275).
#[must_use]
pub fn skipped_images(mode: &Mode) -> &'static [&'static str] {
    match mode {
        Mode::Release { .. } => &["probe"],
        Mode::Source => &[],
    }
}

/// The images staging pulls: every pinned image, except the shipped probe in source mode, which
/// is neither pulled nor used (the published image is private; release mode logs in for it).
#[must_use]
pub fn pulled_images(manifest: &toml::Table, mode: &Mode) -> Vec<String> {
    let mut out = pinned_images(manifest);
    if let (Mode::Source, Some(probe)) = (mode, text(manifest, &["fort", "images", "probe"])) {
        out.retain(|i| i != probe);
    }
    out
}

/// Builds and downloads everything the run needs. When the suite has an `images/probe` (built in
/// source mode even when the shipped manifest pins one), the
/// checkout's manifest is rewritten for the build only and restored after, and the run is
/// marked `manifest_rewritten` in `images.json`. That happens only on a disposable machine
/// (the VM's copy, or a CI runner's checkout), never in a developer's own checkout.
///
/// With `FORT_E2E_BIN_DIR` set ([`Mode::Release`]) the shipped binaries are staged instead of
/// built, after checking them against the checkout's manifest. No probe is built and the
/// manifest is never rewritten: the pinned probe image is pulled, logged in with
/// `FORT_E2E_REGISTRY_TOKEN` when it is set, before the guard goes up.
pub fn stage(root: &Path, run_dir: &Path, suite: &str, registries: &[&str]) -> Result<Staged> {
    let mode = Mode::from_env(std::env::var_os("FORT_E2E_BIN_DIR"));
    let manifest_path = root.join(MANIFEST_SOURCE);
    let original =
        std::fs::read_to_string(&manifest_path).map_err(XtaskError::io(&manifest_path))?;
    let manifest = embedded_manifest(&original)?;
    // Checked first, so a wrong set of binaries fails before anything is built or pulled.
    let shipped = match &mode {
        Mode::Source => None,
        Mode::Release { dir } => {
            require_pinned_probe(&manifest)?;
            let (from, to) = embedded_span(&original)?;
            let embedded = original.get(from..to).ok_or_else(|| e2e("EMBEDDED span"))?;
            // The job's folder is relative (`dist/<arch>`); an absolute one stays as it is.
            let home = (Path::new(binhome::ROOT), binhome::root_trust());
            Some(use_shipped(&root.join(dir), home, run_dir, embedded)?)
        }
    };
    stage_tools(root, run_dir, suite)?;
    let mut locals = local_images(root, suite, skipped_images(&mode))?;
    // A suite with a fake model server also gets the pinned supervisor plus that server's CA.
    let derived = super::modelca::add(root, run_dir, suite, &manifest, &mut locals)?;
    let pinned = locals
        .get("probe")
        .map(|d| pin_probe(&original, &fort_e2e::local_image::pinned("probe", d)))
        .transpose()?;
    let rewritten: Vec<String> = pinned
        .iter()
        .map(|_| "fort.images.probe".to_owned())
        .collect();
    let images_path = run_dir.join("images.json");
    let release_sha = shipped.as_ref().map(|(_, sha)| sha.as_str());
    std::fs::write(
        &images_path,
        images_record(&locals, &rewritten, release_sha),
    )
    .map_err(XtaskError::io(&images_path))?;
    super::modelca::record(run_dir, derived.as_ref(), &manifest)?;
    // The escape build runs after the normal one, in its patched-manifest window when there is
    // one; with shipped binaries it is built from the unpatched, checked manifest.
    let escape = || super::escape::stage(root, run_dir, suite);
    let (release_dir, escape) = if let Some((dir, _)) = &shipped {
        (dir.clone(), escape()?)
    } else {
        let built = build_binaries(root, &manifest_path, &original, pinned.as_deref(), escape)?;
        (place_built(&root.join("target/release"), run_dir)?, built)
    };
    let test_binary = build_test_tools(root, suite)?;
    // M18c (decision 2): `ops`'s synthetic forward chain, built after `images.json` is written and
    // recorded in it; every other suite is marked `synthetic_releases: false`.
    super::synthetic::stage(root, run_dir, suite)?;
    let previous = super::previous::stage(root, run_dir, suite)?;
    let pulls = pulled_images(&manifest, &mode);
    let images_dir = if shipped.is_some() {
        logged_in(|| save_images(run_dir, &pulls, &locals))?
    } else {
        save_images(run_dir, &pulls, &locals)?
    };
    Ok(Staged {
        release_dir,
        test_binary,
        tarball: fetch_gateway(run_dir, &manifest)?,
        images_dir,
        registries: registry_addrs(registries)?,
        rewritten,
        escape,
        previous,
    })
}

/// The release binaries, from the rewritten manifest when `patched` is set (restored after),
/// then `escape` in the same window. Returns what `escape` returned.
fn build_binaries<T>(
    root: &Path,
    manifest_path: &Path,
    original: &str,
    patched: Option<&str>,
    escape: impl FnOnce() -> Result<T>,
) -> Result<T> {
    if let Some(patched) = patched {
        if super::host::place(&super::host::Env::real()) != super::host::Place::InPlace {
            return Err(e2e(
                "refusing to rewrite the manifest outside a disposable machine",
            ));
        }
        std::fs::write(manifest_path, patched).map_err(XtaskError::io(manifest_path))?;
    }
    let built = super::escape::normal_build(root, std::env::vars_os())
        .and_then(|mut normal| cmd::status(&mut normal))
        .and_then(|ok| {
            if ok {
                escape()
            } else {
                Err(e2e("cargo build --release failed"))
            }
        });
    if patched.is_some() {
        std::fs::write(manifest_path, original).map_err(XtaskError::io(manifest_path))?;
    }
    built
}

/// The DNS stub's binary and the suite's test binary; returns the test binary's path.
fn build_test_tools(root: &Path, suite: &str) -> Result<PathBuf> {
    // The DNS stub's binary: the harness crate's own entry point, run outside the guard.
    let mut stub = cmd::cargo();
    stub.current_dir(root)
        .args(["build", "-p", "fort-e2e", "--bin", "fort-e2e"]);
    if !cmd::status(&mut stub)? {
        return Err(e2e("cargo build -p fort-e2e failed"));
    }
    let json = cmd::stdout(cmd::cargo().current_dir(root).args([
        "test",
        "-p",
        "fort-e2e",
        "--test",
        suite,
        "--no-run",
        "--message-format=json",
    ]))?;
    test_executable(&json, suite).ok_or_else(|| e2e(format!("no test binary for suite `{suite}`")))
}

/// The gateway tarball for this architecture, its sha256 checked against the manifest.
pub(super) fn fetch_gateway(run_dir: &Path, manifest: &toml::Table) -> Result<PathBuf> {
    let (url, want) = gateway_artifact(manifest, std::env::consts::ARCH)?;
    let tarball = run_dir.join("openshell-gateway.tar.gz");
    cmd::stdout(
        Command::new("curl")
            .args(["-fsSL", "-o"])
            .arg(&tarball)
            .arg(&url),
    )?;
    let got = sha256(&tarball)?;
    if got != want {
        return Err(e2e(format!(
            "gateway tarball sha256 {got} is not the manifest's {want}"
        )));
    }
    Ok(tarball)
}

/// `docker save` archives of the pulled images ([`pulled_images`]) and of the locally built ones
/// (by their manifest digest), for `fort up --images-dir`.
pub(super) fn save_images(
    run_dir: &Path,
    pulls: &[String],
    locals: &BTreeMap<String, String>,
) -> Result<PathBuf> {
    let images_dir = run_dir.join("images");
    std::fs::create_dir_all(&images_dir).map_err(XtaskError::io(&images_dir))?;
    for (n, image) in pulls.iter().enumerate() {
        cmd::stdout(Command::new("docker").args(["pull", image]))?;
        save(&images_dir.join(format!("{n}.tar")), image)?;
    }
    for (n, (name, digest)) in locals.iter().enumerate() {
        save(
            &images_dir.join(format!("local-{n}.tar")),
            &fort_e2e::local_image::pinned(name, digest),
        )?;
    }
    Ok(images_dir)
}

fn save(archive: &Path, image: &str) -> Result<()> {
    cmd::stdout(
        Command::new("docker")
            .args(["save", "-o"])
            .arg(archive)
            .arg(image),
    )
    .map(drop)
}

/// The registries' IPv4 addresses, resolved before the guard goes up.
fn registry_addrs(registries: &[&str]) -> Result<Vec<Ipv4Addr>> {
    let mut addrs = Vec::new();
    for name in registries {
        let out = cmd::stdout(Command::new("getent").args(["ahostsv4", name]))?;
        addrs.extend(parse_getent(&out));
    }
    Ok(addrs)
}

#[cfg(test)]
#[path = "stage_tests.rs"]
mod tests;
