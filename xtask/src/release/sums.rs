//! `SHA256SUMS`: one `<64 hex>  <name>` line per release file, sorted, in `sha256sum` format, and
//! the shape of its `minisign -S -l` signature (design/11 §2.2). The signature check itself is
//! `minisign -V`; [`check_legacy`] only refuses a prehashed signature or one by another key.

use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};

use crate::report::{Finding, Result, XtaskError};

/// The checksum file.
pub const SUMS: &str = "SHA256SUMS";
/// Its signature.
pub const MINISIG: &str = "SHA256SUMS.minisig";

/// Lowercase hex SHA-256 of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest: [u8; 32] = Sha256::digest(bytes).into();
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

/// Writes `dir/SHA256SUMS` over `names` (sorted).
pub fn write(dir: &Path, names: &[String]) -> Result<()> {
    let mut sorted = names.to_vec();
    sorted.sort();
    let mut text = String::new();
    for name in sorted {
        let path = dir.join(&name);
        let bytes = fs::read(&path).map_err(XtaskError::io(&path))?;
        let _ = writeln!(text, "{}  {name}", sha256_hex(&bytes));
    }
    let path = dir.join(SUMS);
    fs::write(&path, text).map_err(XtaskError::io(&path))
}

/// Parses `SHA256SUMS`: every line `<64 hex>  <name>` with a name from `layout`, none twice, none
/// absolute or with `..`, and every layout name present.
pub fn read(
    text: &str,
    layout: &[String],
) -> std::result::Result<Vec<(String, String)>, Vec<Finding>> {
    let finding = |m: String| Finding::new("OPS-006", m).at(SUMS);
    let mut out = Vec::new();
    let mut bad = Vec::new();
    let mut seen = BTreeSet::new();
    for (n, line) in text.lines().enumerate() {
        let Some((hex, name)) = line.split_once("  ") else {
            bad.push(finding(format!("line {} is not `<sha256>  <name>`", n + 1)));
            continue;
        };
        let hex_ok = hex.len() == 64 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !hex_ok {
            bad.push(finding(format!("line {}: `{hex}` is not a SHA-256", n + 1)));
        } else if name.starts_with('/') || name.split('/').any(|p| p == "..") {
            bad.push(finding(format!(
                "line {}: `{name}` is absolute or has `..`",
                n + 1
            )));
        } else if !layout.iter().any(|l| l == name) {
            bad.push(finding(format!(
                "line {}: `{name}` is not in the release layout",
                n + 1
            )));
        } else if !seen.insert(name.to_owned()) {
            bad.push(finding(format!("line {}: `{name}` is listed twice", n + 1)));
        } else {
            out.push((hex.to_owned(), name.to_owned()));
        }
    }
    for name in layout.iter().filter(|l| !seen.contains(*l)) {
        bad.push(finding(format!("`{name}` is not listed")));
    }
    if bad.is_empty() { Ok(out) } else { Err(bad) }
}

/// Every mismatch between `dir` and its `SHA256SUMS`: changed, missing and extra files. `extra`
/// names files that may sit beside the layout (the signature).
pub fn check(dir: &Path, layout: &[String], extra: &[&str]) -> Result<Vec<Finding>> {
    let path = dir.join(SUMS);
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(e) => {
            return Ok(vec![
                Finding::new("OPS-006", format!("cannot read: {e}")).at(SUMS),
            ]);
        }
    };
    let lines = match read(&text, layout) {
        Ok(lines) => lines,
        Err(findings) => return Ok(findings),
    };
    let mut out = Vec::new();
    for (hex, name) in &lines {
        let file = dir.join(name);
        match fs::symlink_metadata(&file) {
            Ok(meta) if meta.is_file() => {
                let bytes = fs::read(&file).map_err(XtaskError::io(&file))?;
                if sha256_hex(&bytes) != *hex {
                    out.push(
                        Finding::new("OPS-006", "SHA-256 differs from SHA256SUMS").at(name.clone()),
                    );
                }
            }
            _ => {
                out.push(Finding::new("OPS-006", "missing or not a regular file").at(name.clone()));
            }
        }
    }
    for entry in fs::read_dir(dir).map_err(XtaskError::io(dir))? {
        let name = entry
            .map_err(XtaskError::io(dir))?
            .file_name()
            .to_string_lossy()
            .into_owned();
        let known = name == SUMS || extra.contains(&name.as_str()) || layout.contains(&name);
        if !known {
            out.push(Finding::new("OPS-006", "is not part of the release layout").at(name));
        }
    }
    Ok(out)
}

/// The key id of a minisign public key (`Ed` + 8-byte id + 32-byte key, base64).
pub fn key_id(pubkey: &str) -> std::result::Result<[u8; 8], String> {
    let raw = STANDARD
        .decode(pubkey.trim())
        .map_err(|e| format!("public key: {e}"))?;
    match raw.as_slice() {
        [b'E', b'd', rest @ ..] if rest.len() == 40 => rest
            .get(..8)
            .and_then(|id| <[u8; 8]>::try_from(id).ok())
            .ok_or_else(|| "public key: no key id".to_owned()),
        _ => Err("public key does not decode to 42 bytes starting with `Ed`".to_owned()),
    }
}

/// Refuses a signature that is not a legacy (`Ed`) minisign signature by `pubkey`'s key id.
pub fn check_legacy(minisig: &str, pubkey: &str) -> Vec<Finding> {
    let finding = |m: String| vec![Finding::new("OPS-006", m).at(MINISIG)];
    let trusted = match key_id(pubkey) {
        Ok(id) => id,
        Err(e) => return finding(format!("trusted key: {e}")),
    };
    let line = minisig.lines().nth(1).unwrap_or("");
    let raw = STANDARD.decode(line.trim()).unwrap_or_default();
    if raw.len() != 74 {
        return finding("the signature line does not decode to 74 bytes".to_owned());
    }
    match raw.get(..2) {
        Some(b"Ed") => {}
        Some(b"ED") => {
            return finding("prehashed (`ED`) signature; sign with `minisign -S -l`".to_owned());
        }
        _ => return finding("not a minisign signature".to_owned()),
    }
    if raw.get(2..10) != Some(trusted.as_slice()) {
        return finding("signed by another key: its key id is not the trusted key's".to_owned());
    }
    Vec::new()
}
