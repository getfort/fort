//! The release manifest as the checkout holds it: `fort_config::manifest::EMBEDDED`, read from the
//! source file (xtask never links the product crates). [`check_pinned`] refuses a release while the
//! probe image, the signing key or a `[profiles]` hash is missing (card Notes), and
//! [`scan_images`] finds any image reference that is not pinned by digest (SEC-009). The format is
//! design/11 §2.2's, unchanged.

use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use toml::{Table, Value};

use super::build::Arch;
use super::exec::refuse;
use crate::fsutil;
use crate::report::{Finding, Result};

/// The file that holds `EMBEDDED`.
pub const MANIFEST_RS: &str = "crates/fort-config/src/manifest.rs";

const MARK: &str = "pub const EMBEDDED: &str = r#\"";

/// The provider kinds `[profiles]` must name (design/08 `ProviderKind`).
pub const PROFILE_KINDS: [&str; 6] = [
    "anthropic",
    "openai",
    "openai-compatible",
    "bedrock",
    "vertex",
    "azure-openai",
];

/// The registries whose references [`scan_images`] checks.
const REGISTRIES: [&str; 5] = [
    "ghcr.io/",
    "nvcr.io/",
    "docker.io/",
    "quay.io/",
    "registry.",
];

/// A pinned gateway tarball.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gateway {
    /// Its manifest key, e.g. `openshell.gateway.x86_64`.
    pub key: String,
    /// Its architecture.
    pub arch: Arch,
    /// Its `https://` URL.
    pub url: String,
    /// Its SHA-256, 64 lowercase hex.
    pub sha256: String,
}

/// An image pinned by digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    /// Its manifest key, e.g. `fort.images.probe`.
    pub key: &'static str,
    /// `registry/name`.
    pub repo: String,
    /// The 64 hex characters after `sha256:`.
    pub hex: String,
}

impl Image {
    /// `repo@sha256:<hex>`.
    pub fn reference(&self) -> String {
        format!("{}@sha256:{}", self.repo, self.hex)
    }
}

/// What the release steps read from the manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pinned {
    /// `fort_version`.
    pub fort_version: String,
    /// `openshell.version`.
    pub openshell_version: String,
    /// Both gateway tarballs.
    pub gateways: Vec<Gateway>,
    /// The supervisor, sandbox runtime, default and probe images.
    pub images: Vec<Image>,
    /// `signing.minisign_pubkey`, when present.
    pub pubkey: Option<String>,
}

/// Reads `EMBEDDED` from the checkout at `root`.
pub fn embedded(root: &Path) -> Result<String> {
    let src = fsutil::read(&root.join(MANIFEST_RS))?;
    extract_embedded(&src)
        .map(str::to_owned)
        .map_err(|e| refuse("manifest", format!("{MANIFEST_RS}: {e}")))
}

/// The text of the one `EMBEDDED` raw string in `src`.
pub fn extract_embedded(src: &str) -> std::result::Result<&str, String> {
    let mut found = src.match_indices(MARK);
    let (Some((at, _)), None) = (found.next(), found.next()) else {
        return Err("expected exactly one `pub const EMBEDDED: &str = r#\"…\"#;`".to_owned());
    };
    let start = at + MARK.len();
    let rest = src.get(start..).unwrap_or("");
    match rest.find("\"#") {
        Some(end) if rest.get(end + 2..).is_some_and(|r| r.starts_with(';')) => {
            Ok(rest.get(..end).unwrap_or(""))
        }
        _ => Err("the EMBEDDED raw string is not closed by `\"#;`".to_owned()),
    }
}

fn parse(text: &str) -> std::result::Result<Table, String> {
    text.parse::<Table>()
        .map_err(|e| format!("release manifest is not valid TOML: {}", e.message()))
}

fn get<'a>(table: &'a Table, path: &str) -> Option<&'a Value> {
    let mut parts = path.split('.');
    let mut value = table.get(parts.next()?)?;
    for part in parts {
        value = value.as_table()?.get(part)?;
    }
    Some(value)
}

fn string(table: &Table, path: &str) -> std::result::Result<String, String> {
    get(table, path)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| format!("{path} is missing"))
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `repo@sha256:<64 lowercase hex>` only (the product parser's rule).
fn pinned(reference: &str) -> Option<(String, String)> {
    let (repo, hex) = reference.split_once("@sha256:")?;
    let repo_ok = !repo.is_empty() && !repo.contains(['@', ' ', '"']);
    (repo_ok && is_hex64(hex)).then(|| (repo.to_owned(), hex.to_owned()))
}

const IMAGE_KEYS: [&str; 4] = [
    "openshell.images.supervisor",
    "openshell.images.sandbox_runtime",
    "openshell.images.default_image",
    "fort.images.probe",
];

/// Reads the values the release steps need; any missing or unpinned value refuses.
pub fn read(text: &str) -> std::result::Result<Pinned, String> {
    let table = parse(text)?;
    let mut gateways = Vec::new();
    for arch in [Arch::X86_64, Arch::Aarch64] {
        let key = format!("openshell.gateway.{}", arch.name());
        let url = string(&table, &format!("{key}.url"))?;
        let sha256 = string(&table, &format!("{key}.sha256"))?;
        if !is_hex64(&sha256) {
            return Err(format!("{key}.sha256 is not 64 lowercase hex"));
        }
        gateways.push(Gateway {
            key,
            arch,
            url,
            sha256,
        });
    }
    let mut images = Vec::new();
    for key in IMAGE_KEYS {
        let reference = string(&table, key)?;
        let (repo, hex) =
            pinned(&reference).ok_or_else(|| format!("{key} is not pinned by digest"))?;
        images.push(Image { key, repo, hex });
    }
    Ok(Pinned {
        fort_version: string(&table, "fort_version")?,
        openshell_version: string(&table, "openshell.version")?,
        gateways,
        images,
        pubkey: pubkey(text),
    })
}

/// `signing.minisign_pubkey`, when the manifest parses and has one.
pub fn pubkey(text: &str) -> Option<String> {
    parse(text)
        .ok()
        .and_then(|t| string(&t, "signing.minisign_pubkey").ok())
}

/// Every reason the manifest is not ready to release (card Notes, OPS-006).
pub fn check_pinned(text: &str) -> Vec<Finding> {
    let refuse = |message: String| Finding::new("RELEASE", message).at(MANIFEST_RS);
    let table = match parse(text) {
        Ok(table) => table,
        Err(e) => return vec![refuse(e)],
    };
    let mut out = Vec::new();
    if let Err(e) = read(text) {
        out.push(refuse(e));
    }
    match string(&table, "signing.minisign_pubkey") {
        Err(e) => out.push(refuse(e)),
        Ok(key) => {
            let raw = STANDARD.decode(key.trim()).unwrap_or_default();
            if raw.len() != 42 || !raw.starts_with(b"Ed") {
                out.push(refuse(
                    "signing.minisign_pubkey does not decode to 42 bytes starting with `Ed`"
                        .to_owned(),
                ));
            }
        }
    }
    for kind in PROFILE_KINDS {
        let hash = string(&table, &format!("profiles.{kind}")).unwrap_or_default();
        if !hash.strip_prefix("sha256:").is_some_and(is_hex64) {
            out.push(refuse(format!("profiles.{kind} is missing")));
        }
    }
    out
}

const BOUNDARY: [char; 10] = [' ', '\t', '"', '\'', '`', '(', '[', ',', '=', '{'];
const TOKEN_END: [char; 11] = [' ', '\t', '"', '\'', '`', ',', ')', ']', '}', ';', '\\'];

/// Every image reference in `text` that is not pinned by `@sha256:<64 hex>` (SEC-009): any token
/// starting with a known registry, and every Dockerfile `FROM` other than `scratch` or an earlier
/// stage. A purl's `repository_url=` qualifier names a repository, not an image, and is skipped.
pub fn scan_images(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut stages: Vec<String> = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.len() > 5
            && trimmed
                .get(..5)
                .is_some_and(|f| f.eq_ignore_ascii_case("FROM "))
        {
            from_line(trimmed.get(5..).unwrap_or(""), &mut stages, &mut out);
            continue;
        }
        for registry in REGISTRIES {
            for (at, _) in line.match_indices(registry) {
                let before = line.get(..at).unwrap_or("");
                let boundary = before.chars().last().is_none_or(|c| BOUNDARY.contains(&c));
                if !boundary || before.ends_with("repository_url=") {
                    continue;
                }
                let rest = line.get(at..).unwrap_or("");
                let token = rest.split(TOKEN_END).next().unwrap_or(rest);
                if pinned(token).is_none() {
                    out.push(token.to_owned());
                }
            }
        }
    }
    out
}

fn from_line(rest: &str, stages: &mut Vec<String>, out: &mut Vec<String>) {
    let mut words = rest.split_whitespace().filter(|w| !w.starts_with("--"));
    let Some(image) = words.next() else {
        out.push("FROM".to_owned());
        return;
    };
    let ok = image == "scratch" || stages.iter().any(|s| s == image) || pinned(image).is_some();
    if !ok {
        out.push(format!("FROM {image}"));
    }
    if words.next().is_some_and(|w| w.eq_ignore_ascii_case("AS")) {
        stages.extend(words.next().map(str::to_owned));
    }
}
