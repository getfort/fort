//! The release SBOM: `CycloneDX` 1.5 JSON, one per architecture, made from `cargo tree` (the release
//! build graph), `cargo metadata` (licence, source, folder) and `Cargo.lock` (each registry crate's
//! SHA-256), plus the embedded console's npm packages ([`super::npm`]) and the statically linked
//! runtime ([`super::runtime`]: Rust's standard library and musl), with no new tool or crate.
//! It also names this architecture's OpenShell gateway tarball and the four pinned images by digest. Sorted by purl, with a serial derived from the content,
//! so the same commit gives the same bytes.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::{Value, json};

use super::build::Arch;
use super::exec::{self, Call, Runner, arg, refuse};
use super::features;
use super::manifest::Pinned;
use super::sums::sha256_hex;
use crate::fsutil;
use crate::report::Result;

/// One crate of the build graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Crate {
    /// Name.
    pub name: String,
    /// Version.
    pub version: String,
    /// `cargo metadata`'s source; `None` for a workspace (path) crate.
    pub source: Option<String>,
    /// The declared licence expression.
    pub license: Option<String>,
    /// The `.crate` SHA-256 from `Cargo.lock` (registry crates).
    pub checksum: Option<String>,
    /// The folder of its `Cargo.toml`.
    pub dir: PathBuf,
}

/// The SBOM's own component and build facts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    /// `fort_version`.
    pub fort_version: String,
    /// Fort's licence: the root `Cargo.toml` `license` (owner question 3, answer a).
    pub license: String,
    /// The release commit.
    pub commit: String,
    /// `rustc -V`.
    pub rustc: String,
    /// The target triple.
    pub target: String,
    /// The commit time (`SOURCE_DATE_EPOCH`).
    pub epoch: i64,
}

#[derive(Deserialize)]
struct Metadata {
    packages: Vec<MetaPackage>,
}

#[derive(Deserialize)]
struct MetaPackage {
    name: String,
    version: String,
    license: Option<String>,
    source: Option<String>,
    manifest_path: PathBuf,
}

#[derive(Deserialize)]
struct Lock {
    #[serde(default)]
    package: Vec<LockPackage>,
}

#[derive(Deserialize)]
struct LockPackage {
    name: String,
    version: String,
    checksum: Option<String>,
}

fn metadata(runner: &dyn Runner, root: &Path, offline: bool) -> Result<Metadata> {
    let mut call =
        Call::new("cargo", ["metadata", "--format-version", "1", "--locked"]).cwd(&arg(root)?);
    if offline {
        call = call.args(["--offline"]);
    }
    serde_json::from_str(&exec::text(runner, &call)?)
        .map_err(|e| refuse("sbom", format!("cargo metadata: {e}")))
}

/// Each locked package's `.crate` SHA-256, by name and version.
fn checksums(root: &Path) -> Result<BTreeMap<(String, String), String>> {
    let lock: Lock = toml::from_str(&fsutil::read(&root.join("Cargo.lock"))?)
        .map_err(|e| refuse("sbom", format!("Cargo.lock: {e}")))?;
    Ok(lock
        .package
        .into_iter()
        .filter_map(|p| Some(((p.name, p.version), p.checksum?)))
        .collect())
}

/// Every crate of the build graph of `packages` for `target`, with its licence, source and hash.
pub fn gather(
    runner: &dyn Runner,
    root: &Path,
    packages: &[&str],
    target: &str,
    offline: bool,
) -> Result<Vec<Crate>> {
    let tree = features::tree(runner, root, packages, target, offline)?;
    let metadata = metadata(runner, root, offline)?;
    let sums = checksums(root)?;
    let mut out = Vec::new();
    for line in tree {
        let package = metadata
            .packages
            .iter()
            .find(|p| p.name == line.name && p.version == line.version)
            .ok_or_else(|| {
                refuse(
                    "sbom",
                    format!("{} {} is not in cargo metadata", line.name, line.version),
                )
            })?;
        let checksum = sums
            .get(&(line.name.clone(), line.version.clone()))
            .cloned();
        if package
            .source
            .as_deref()
            .is_some_and(|s| s.starts_with("registry+"))
            && checksum.is_none()
        {
            return Err(refuse(
                "sbom",
                format!(
                    "{} {} has no checksum in Cargo.lock",
                    line.name, line.version
                ),
            ));
        }
        out.push(Crate {
            name: line.name,
            version: line.version,
            source: package.source.clone(),
            license: package.license.clone(),
            checksum,
            dir: package
                .manifest_path
                .parent()
                .map(Path::to_path_buf)
                .unwrap_or_default(),
        });
    }
    Ok(out)
}

/// The build facts for the SBOM's metadata.
pub fn meta(runner: &dyn Runner, root: &Path, pinned: &Pinned, target: &str) -> Result<Meta> {
    let cargo: toml::Table = toml::from_str(&fsutil::read(&root.join("Cargo.toml"))?)
        .map_err(|e| refuse("sbom", format!("Cargo.toml: {e}")))?;
    let license = cargo
        .get("workspace")
        .and_then(|w| w.get("package"))
        .and_then(|p| p.get("license"))
        .and_then(toml::Value::as_str)
        .ok_or_else(|| {
            refuse(
                "sbom",
                "the root Cargo.toml has no [workspace.package] license",
            )
        })?;
    let git = |args: &[&str]| -> Result<String> {
        let root = arg(root)?;
        let call = Call::new("git", ["-C", root.as_str()]).args(args.iter().copied());
        Ok(exec::text(runner, &call)?.trim().to_owned())
    };
    let epoch = git(&["log", "-1", "--format=%ct"])?;
    Ok(Meta {
        fort_version: pinned.fort_version.clone(),
        license: license.to_owned(),
        commit: git(&["rev-parse", "HEAD"])?,
        rustc: exec::text(runner, &Call::new("rustc", ["-V"]))?
            .trim()
            .to_owned(),
        target: target.to_owned(),
        epoch: epoch
            .parse()
            .map_err(|_| refuse("sbom", format!("commit time `{epoch}`")))?,
    })
}

fn hashes(hex: Option<&str>) -> Value {
    hex.map_or_else(|| json!([]), |h| json!([{"alg": "SHA-256", "content": h}]))
}

fn component(
    kind: &str,
    name: &str,
    version: &str,
    purl: &str,
    hash: Option<&str>,
    license: Option<&str>,
) -> Value {
    let mut value =
        json!({"type": kind, "bom-ref": purl, "name": name, "version": version, "purl": purl});
    if let Some(map) = value.as_object_mut() {
        if hash.is_some() {
            map.insert("hashes".to_owned(), hashes(hash));
        }
        if let Some(license) = license {
            map.insert("licenses".to_owned(), json!([{"expression": license}]));
        }
    }
    value
}

/// Rust's standard library and musl: linked statically into every binary, never in `cargo tree`.
fn runtime(meta: &Meta) -> Result<Vec<(String, Value)>> {
    let parts =
        super::runtime::components(&meta.rustc, &meta.target).map_err(|e| refuse("sbom", e))?;
    Ok(parts
        .into_iter()
        .map(|r| {
            let value = component(
                "library",
                r.name,
                &r.version,
                &r.purl,
                None,
                Some(r.license),
            );
            (r.purl, value)
        })
        .collect())
}

/// The components, sorted by purl; a repeated purl refuses.
fn components(crates: &[Crate], pinned: &Pinned, arch: Arch, meta: &Meta) -> Result<Vec<Value>> {
    let mut components = runtime(meta)?;
    for c in crates {
        let purl = if c.source.as_deref() == Some(super::npm::NPM) {
            format!("pkg:npm/{}@{}", c.name.replace('@', "%40"), c.version)
        } else {
            format!("pkg:cargo/{}@{}", c.name, c.version)
        };
        let value = component(
            "library",
            &c.name,
            &c.version,
            &purl,
            c.checksum.as_deref(),
            c.license.as_deref(),
        );
        components.push((purl, value));
    }
    for gateway in pinned.gateways.iter().filter(|g| g.arch == arch) {
        let v = &pinned.openshell_version;
        let purl = format!("pkg:generic/openshell-gateway@{v}?arch={}", arch.name());
        components.push((
            purl.clone(),
            component(
                "application",
                "openshell-gateway",
                v,
                &purl,
                Some(&gateway.sha256),
                None,
            ),
        ));
    }
    for image in &pinned.images {
        let name = image.repo.rsplit('/').next().unwrap_or(&image.repo);
        let purl = format!(
            "pkg:oci/{name}@sha256%3A{}?repository_url={}",
            image.hex, image.repo
        );
        let version = format!("sha256:{}", image.hex);
        components.push((
            purl.clone(),
            component("container", name, &version, &purl, Some(&image.hex), None),
        ));
    }
    components.sort_by(|a, b| a.0.cmp(&b.0));
    if let Some(pair) = components
        .windows(2)
        .find(|w| w.first().map(|a| &a.0) == w.get(1).map(|b| &b.0))
    {
        let repeated = pair.first().map(|p| p.0.clone()).unwrap_or_default();
        return Err(refuse("sbom", format!("{repeated} appears twice")));
    }
    Ok(components.into_iter().map(|(_, v)| v).collect())
}

/// The SBOM for `arch`.
pub fn render(meta: &Meta, crates: &[Crate], pinned: &Pinned, arch: Arch) -> Result<String> {
    let components = components(crates, pinned, arch, meta)?;
    let properties = json!([
        {"name": "fort:commit", "value": meta.commit},
        {"name": "fort:rustc", "value": meta.rustc},
        {"name": "fort:target", "value": meta.target},
    ]);
    let mut bom = json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": timestamp(meta.epoch),
            "component": {
                "type": "application",
                // The release itself, not the `fort` crate (a component with purl
                // `pkg:cargo/fort@…`): its own reference keeps every bom-ref unique.
                "bom-ref": format!("release:fort@{}:{}", meta.fort_version, meta.target),
                "name": "fort",
                "version": meta.fort_version,
                "licenses": [{"expression": meta.license}],
                "properties": properties,
            },
        },
        "components": components,
    });
    let serial = uuid(&sha256_hex(bom.to_string().as_bytes()));
    if let Some(map) = bom.as_object_mut() {
        map.insert(
            "serialNumber".to_owned(),
            json!(format!("urn:uuid:{serial}")),
        );
    }
    serde_json::to_string_pretty(&bom)
        .map(|s| s + "\n")
        .map_err(|e| refuse("sbom", e.to_string()))
}

/// A version-5-shaped UUID from the first 32 hex characters of a content hash.
fn uuid(hex: &str) -> String {
    let mut chars: Vec<char> = hex.chars().take(32).collect();
    chars.resize(32, '0');
    if let Some(c) = chars.get_mut(12) {
        *c = '5';
    }
    if let Some(c) = chars.get_mut(16) {
        let v = c.to_digit(16).unwrap_or(0);
        *c = char::from_digit((v & 0x3) | 0x8, 16).unwrap_or('8');
    }
    let s: String = chars.into_iter().collect();
    let part = |a: usize, b: usize| s.get(a..b).unwrap_or("");
    format!(
        "{}-{}-{}-{}-{}",
        part(0, 8),
        part(8, 12),
        part(12, 16),
        part(16, 20),
        part(20, 32)
    )
}

/// RFC 3339 UTC for a Unix time (days-to-civil, H. Hinnant).
fn timestamp(epoch: i64) -> String {
    let days = epoch.div_euclid(86_400);
    let secs = epoch.rem_euclid(86_400);
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        secs % 3600 / 60,
        secs % 60
    )
}
