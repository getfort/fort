//! The fake model server's CA, and the supervisor image that trusts it. A sandbox's proxy makes
//! its upstream TLS connections from the sandbox's SUPERVISOR container and checks the provider's
//! certificate against that image's own trust store (`SSL_CERT_FILE=/etc/ssl/certs/
//! ca-certificates.crt`), not the sandbox image's and not the host's ("invalid peer certificate:
//! `UnknownIssuer`" otherwise). A suite that carries the marker `tests/e2e/<suite>/model-ca`
//! therefore gets, per run:
//!
//! - a CA made fresh (`<run>/model-ca/ca.pem` and `ca.key`; the key goes nowhere else), under
//!   which the suite starts its fake model server (`FORT_E2E_RUN`);
//! - a supervisor image derived from the manifest's pinned one, with that certificate and nothing
//!   else added to its trust bundle (a multi-stage build, since the supervisor image has no
//!   shell). It is saved with the other local images, and the suite points the INSTALLED
//!   `gateway.toml` at it and restarts the gateway before any sandbox exists. The manifest and
//!   the shipped binaries are never touched.
//!
//! Before the run, xtask checks what it built (`verify`): the derived image's layers are exactly
//! the pinned base's layers plus one, and that one extra layer holds only the system CA bundle
//! file (and its parent directories). A build that differs is an error and no run starts.
//! `images.json` then records, for every run, `supervisor_derived` (true when a derived image was
//! used) and `supervisor_image` and, when `supervisor_derived` is true, `supervisor_base` (the
//! manifest's pinned supervisor it was built from), `ca_layer` (the result of that check) and
//! `supervisor_proof {derived, image, base_layers, derived_layers, extra_layer,
//! extra_layer_files}`. `supervisor_image` is the supervisor the run was set up to use, recorded at
//! staging (the derived image's reference when `supervisor_derived` is true, so equal to
//! `supervisor_proof.image`; the manifest's pin when it is false, null if there is none), not one
//! observed at run time. These fields are an interface to M20a's `release e2e-result` (#212,
//! SPA-275), whose rule is the M20a card's in `docs/build-plan.md` (it refuses the evidence unless
//! `supervisor_derived` is false and `supervisor_image` is the manifest's pin, or it is true,
//! `supervisor_base` is the manifest's pinned supervisor, `supervisor_image` equals
//! `supervisor_proof.image` and `ca_layer` is true; a missing or unreadable record refuses;
//! COORDINATOR DECISION, <https://github.com/spawningpool/fort/pull/407#issuecomment-7009718492>).
//! This module says nothing more about how the gate reads them.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;

use super::stage::e2e;
use crate::cmd;
use crate::report::{Result, XtaskError};

/// The marker file, in `tests/e2e/<suite>/`, that asks for the CA and the derived image.
pub const MARKER: &str = "model-ca";
/// The folder in the run folder that holds `ca.pem`, `ca.key` and the image's build context.
pub const RUN_DIR: &str = "model-ca";
/// The name the derived image is saved and pinned under (`localhost/fort-e2e/supervisor`, like
/// every local image of a run).
pub const IMAGE_NAME: &str = "supervisor";
/// The image whose shell and `cat` merge the bundle (the same pin the suites' own images use).
const MERGE_BASE: &str = "python:3.12-slim-bookworm@sha256:6a0e06f5ba0b373d051aabd3fffb9b873f27f9a2a3a14bcbe37dee6f0e3bbc70";
/// The trust bundle the supervisor reads.
pub const BUNDLE: &str = "/etc/ssl/certs/ca-certificates.crt";

/// What the derived image adds to the base's layers, as `verify` found it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// How many layers the pinned base has.
    pub base_layers: usize,
    /// How many layers the derived image has: one more.
    pub derived_layers: usize,
    /// The extra layer's diff ID.
    pub extra_layer: String,
    /// The files in the extra layer: only the system CA bundle.
    pub files: Vec<String>,
    /// The extra layer changes the CA bundle and nothing else.
    pub ca_layer: bool,
}

/// What was derived: the pinned supervisor image and the digest of the image built from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Derived {
    /// The manifest's pinned reference, `<repo>@sha256:<hex>`.
    pub base: String,
    /// The derived image's digest, `sha256:<hex>`.
    pub digest: String,
    /// The reference it is pinned and saved under, `localhost/fort-e2e/supervisor@<digest>`; what a suite
    /// writes into the installed `gateway.toml`.
    pub image: String,
    /// What the check of its layers found.
    pub verified: Verified,
}

/// The Dockerfile of the derived image over `base`: the base's bundle with `ca.pem` appended,
/// copied over the same path in an otherwise unchanged copy of the base.
pub fn dockerfile(base: &str) -> String {
    format!(
        "FROM {base} AS supervisor\n\
         FROM {MERGE_BASE} AS merge\n\
         COPY --from=supervisor {BUNDLE} /bundle.crt\n\
         COPY ca.pem /ca.pem\n\
         RUN cat /ca.pem >> /bundle.crt\n\
         FROM {base}\n\
         COPY --from=merge /bundle.crt {BUNDLE}\n"
    )
}

/// The `openssl` arguments that make the CA: a P-256 key with no passphrase and a certificate
/// good for two days.
pub fn openssl_args(key: &Path, cert: &Path) -> Vec<String> {
    [
        "req",
        "-x509",
        "-newkey",
        "ec",
        "-pkeyopt",
        "ec_paramgen_curve:P-256",
        "-nodes",
        "-days",
        "2",
        "-subj",
        "/CN=fort-e2e model server CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout",
    ]
    .map(str::to_owned)
    .into_iter()
    .chain([
        key.to_string_lossy().into_owned(),
        "-out".to_owned(),
        cert.to_string_lossy().into_owned(),
    ])
    .collect()
}

/// Whether `suite` carries the marker: a regular file. A directory, a symlink or anything else
/// there is an error, never a quiet "no".
pub fn wanted(root: &Path, suite: &str) -> Result<bool> {
    let marker = root.join("tests/e2e").join(suite).join(MARKER);
    match std::fs::symlink_metadata(&marker) {
        Ok(meta) if meta.is_file() => Ok(true),
        Ok(_) => Err(e2e(format!(
            "{} must be a regular file (not a directory or a symlink)",
            marker.display()
        ))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(XtaskError::io(&marker)(e)),
    }
}

/// Makes the run's CA and builds the supervisor image derived from `supervisor` (the manifest's
/// pinned reference) with it. `None` for a suite with no marker.
pub fn stage(
    root: &Path,
    run_dir: &Path,
    suite: &str,
    supervisor: &str,
) -> Result<Option<Derived>> {
    if !wanted(root, suite)? {
        return Ok(None);
    }
    let dir = run_dir.join(RUN_DIR);
    let context = dir.join("supervisor");
    std::fs::create_dir_all(&context).map_err(XtaskError::io(&context))?;
    let (key, cert) = (dir.join("ca.key"), dir.join("ca.pem"));
    cmd::stdout(Command::new("openssl").args(openssl_args(&key, &cert)))?;
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))
        .map_err(XtaskError::io(&key))?;
    std::fs::copy(&cert, context.join("ca.pem")).map_err(XtaskError::io(&cert))?;
    let file = context.join("Dockerfile");
    std::fs::write(&file, dockerfile(supervisor)).map_err(XtaskError::io(&file))?;
    cmd::stdout(Command::new("docker").args(["pull", supervisor]))?;
    let tag = fort_e2e::local_image::tag(IMAGE_NAME);
    cmd::stdout(
        Command::new("docker")
            .args(["build", "-t", &tag, "-f"])
            .arg(&file)
            .arg(&context),
    )?;
    let id = cmd::stdout(
        Command::new("docker").args(["image", "inspect", "--format", "{{.Id}}", &tag]),
    )?;
    let digest = id.trim().to_owned();
    let pinned = fort_e2e::local_image::pinned(IMAGE_NAME, &digest);
    if !cmd::output(Command::new("docker").args(["image", "inspect", &pinned]))?
        .status
        .success()
    {
        return Err(e2e(format!(
            "{pinned} does not resolve locally (the image ID is not a manifest digest)"
        )));
    }
    let verified = verify(supervisor, &pinned, &dir)?;
    Ok(Some(Derived {
        base: supervisor.to_owned(),
        digest,
        image: pinned,
        verified,
    }))
}

/// The bundle's path as a layer lists it.
fn bundle_entry() -> &'static str {
    BUNDLE.trim_start_matches('/')
}

/// One entry of a layer archive: its type (`tar -tv`'s first character: `-` file, `d` directory,
/// `l` symlink, `h` hardlink) and its path.
pub type LayerEntry = (char, String);

/// The layer check, over the layer IDs of the base and of the derived image and the entries
/// of the derived image's last layer: the derived layers are the base's plus exactly one, and
/// that layer holds the CA bundle as a regular file once and nothing else but that file's parent
/// directories (a symlink or hardlink, at the bundle's path or anywhere, is refused).
pub fn check_layers(
    base: &[String],
    derived: &[String],
    entries: &[LayerEntry],
) -> std::result::Result<Verified, String> {
    if derived.len() != base.len() + 1 {
        return Err(format!(
            "the derived image has {} layers, the base {} (one more is expected)",
            derived.len(),
            base.len()
        ));
    }
    if !derived.starts_with(base) {
        return Err("the derived image's first layers are not the base's".to_owned());
    }
    let bundle = bundle_entry();
    let mut files = Vec::new();
    for (kind, raw) in entries {
        let name = raw.trim_start_matches("./").trim_end_matches('/');
        if name.is_empty() {
            if *kind == 'd' {
                continue;
            }
            return Err(format!(
                "an entry of the extra layer has no name (type `{kind}`)"
            ));
        }
        if *kind == 'd' && bundle.starts_with(&format!("{name}/")) {
            continue;
        }
        if *kind == '-' && name == bundle {
            files.push(name.to_owned());
            continue;
        }
        return Err(format!(
            "the extra layer also holds `{raw}` (type `{kind}`), or holds the bundle as something other than a regular file"
        ));
    }
    if files.len() != 1 {
        return Err(format!(
            "the extra layer holds the CA bundle {} times (once is expected)",
            files.len()
        ));
    }
    Ok(Verified {
        base_layers: base.len(),
        derived_layers: derived.len(),
        extra_layer: derived.last().cloned().unwrap_or_default(),
        files,
        ca_layer: true,
    })
}

/// The layer IDs of a local image, bottom first.
fn layer_ids(image: &str) -> Result<Vec<String>> {
    let out = cmd::stdout(Command::new("docker").args([
        "image",
        "inspect",
        "--format",
        "{{json .RootFS.Layers}}",
        image,
    ]))?;
    serde_json::from_str(out.trim()).map_err(|e| e2e(format!("layers of {image}: {e}")))
}

/// The path of the last layer in the `manifest.json` of a `docker save` archive.
pub fn last_layer_path(manifest: &[u8]) -> std::result::Result<String, String> {
    let doc: serde_json::Value = serde_json::from_slice(manifest).map_err(|e| e.to_string())?;
    doc.get(0)
        .and_then(|image| image.get("Layers"))
        .and_then(serde_json::Value::as_array)
        .and_then(|layers| layers.last())
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "manifest.json lists no layers".to_owned())
}

/// The entries in a `tar -tv` listing: the type character and the path. A symlink's target
/// (` -> `) and a hardlink's (` link to `) are not part of the path, and are only looked for in
/// entries of that type. A line with fewer than six fields (mode, owner, size, date, time, name),
/// or a name that is empty (but for a directory, whose `./` has none), is an error: the check
/// must not pass over something it could not read.
pub fn parse_listing(listing: &str) -> std::result::Result<Vec<LayerEntry>, String> {
    let mut entries = Vec::new();
    for line in listing.lines().filter(|l| !l.trim().is_empty()) {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let kind = line.chars().next().unwrap_or(' ');
        let Some(rest) = fields.get(5..).filter(|r| !r.is_empty()) else {
            return Err(format!("unreadable entry in the extra layer: `{line}`"));
        };
        let joined = rest.join(" ");
        let name = match kind {
            'l' => joined.split(" -> ").next().unwrap_or_default(),
            'h' => joined.split(" link to ").next().unwrap_or_default(),
            _ => joined.as_str(),
        };
        if name.is_empty() && kind != 'd' {
            return Err(format!("an entry of the extra layer has no name: `{line}`"));
        }
        entries.push((kind, name.to_owned()));
    }
    Ok(entries)
}

/// Lists a layer archive (`tar -tv`), whether or not it is gzip-compressed.
fn list_layer(bytes: &[u8]) -> Result<Vec<LayerEntry>> {
    use std::io::Write as _;
    use std::process::Stdio;
    let flag = if bytes.starts_with(&[0x1f, 0x8b]) {
        "-tvzf"
    } else {
        "-tvf"
    };
    let mut child = Command::new("tar")
        .args([flag, "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| e2e(format!("tar: {e}")))?;
    let mut stdin = child.stdin.take().ok_or_else(|| e2e("tar has no stdin"))?;
    let data = bytes.to_vec();
    let feeder = std::thread::spawn(move || {
        let _ = stdin.write_all(&data);
    });
    let out = child
        .wait_with_output()
        .map_err(|e| e2e(format!("tar: {e}")))?;
    let _ = feeder.join();
    if !out.status.success() {
        return Err(e2e(format!(
            "tar -t of the extra layer: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    parse_listing(&String::from_utf8_lossy(&out.stdout)).map_err(e2e)
}

/// An image's run configuration and platform: `docker image inspect`'s `.Config` (without
/// `Image`, the parent a build records), `.Os` and `.Architecture`.
fn image_config(image: &str) -> Result<serde_json::Value> {
    let out = cmd::stdout(Command::new("docker").args([
        "image",
        "inspect",
        "--format",
        r#"{"config":{{json .Config}},"os":"{{.Os}}","arch":"{{.Architecture}}"}"#,
        image,
    ]))?;
    config_doc(&out).map_err(|e| e2e(format!("config of {image}: {e}")))
}

/// The inspect output of `image_config` as a document without the one field that is the
/// build's own (`config.Image`, the parent image of the container a build ran in). An output
/// without a `config` object, `os` and `arch` is an error: nothing would then be compared.
pub fn config_doc(raw: &str) -> std::result::Result<serde_json::Value, String> {
    let mut doc: serde_json::Value = serde_json::from_str(raw.trim()).map_err(|e| e.to_string())?;
    let has = |k: &str| doc.get(k).is_some_and(|v| !v.is_null());
    if !(doc.get("config").is_some_and(serde_json::Value::is_object) && has("os") && has("arch")) {
        return Err("no config, os and arch in the inspect output".to_owned());
    }
    if let Some(config) = doc.get_mut("config").and_then(|c| c.as_object_mut()) {
        config.remove("Image");
    }
    Ok(doc)
}

/// The derived image's configuration and platform are the base's: an ENV, ENTRYPOINT, CMD, USER,
/// WORKDIR, label or port change adds no layer, so the layer check alone would let it through.
/// History and creation time may differ.
pub fn check_config(
    base: &serde_json::Value,
    derived: &serde_json::Value,
) -> std::result::Result<(), String> {
    if base == derived {
        Ok(())
    } else {
        Err(format!(
            "the derived image's configuration differs from the base's (base {base}, derived {derived})"
        ))
    }
}

/// Checks the image `image` (the pinned reference), built over `base`, with [`check_layers`] and
/// [`check_config`]: its layers from `docker image inspect`, the entries of its last layer from a
/// `docker save` archive under `dir`.
pub fn verify(base: &str, image: &str, dir: &Path) -> Result<Verified> {
    check_config(&image_config(base)?, &image_config(image)?).map_err(e2e)?;
    let (base_ids, derived_ids) = (layer_ids(base)?, layer_ids(image)?);
    let archive = dir.join("derived.tar");
    cmd::stdout(
        Command::new("docker")
            .args(["save", "-o"])
            .arg(&archive)
            .arg(image),
    )?;
    let read = |member: &str| -> Result<Vec<u8>> {
        let out = cmd::output(Command::new("tar").arg("-xOf").arg(&archive).arg(member))?;
        if !out.status.success() {
            return Err(e2e(format!(
                "tar -xOf {member}: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        Ok(out.stdout)
    };
    let found = last_layer_path(&read("manifest.json")?)
        .map_err(|e| e2e(format!("{image}: {e}")))
        .and_then(|path| list_layer(&read(&path)?));
    let _ = std::fs::remove_file(&archive);
    check_layers(&base_ids, &derived_ids, &found?).map_err(|e| {
        e2e(format!(
            "the derived supervisor image is not the base plus the CA: {e}"
        ))
    })
}

/// Removes what only the run needed and nothing else should keep: the CA's private key and the
/// image's build context (the run folder is uploaded as a CI artefact). The certificate stays.
pub fn cleanup(run_dir: &Path) {
    let dir = run_dir.join(RUN_DIR);
    let _ = std::fs::remove_file(dir.join("ca.key"));
    let _ = std::fs::remove_dir_all(dir.join("supervisor"));
}

/// [`stage`] over the manifest's pinned supervisor, with the derived image added to `locals`
/// (so it is saved and loaded like the other local images).
pub fn add(
    root: &Path,
    run_dir: &Path,
    suite: &str,
    manifest: &toml::Table,
    locals: &mut std::collections::BTreeMap<String, String>,
) -> Result<Option<Derived>> {
    let pinned = manifest_pin(manifest);
    if wanted(root, suite)? && !pinned.is_some_and(fort_e2e::supervisor::is_digest_pinned) {
        return Err(e2e(format!(
            "suite `{suite}` asks for a derived supervisor image (`tests/e2e/{suite}/{MARKER}`), but the manifest has no `[openshell.images] supervisor` pinned by a full `@sha256:` digest"
        )));
    }
    let derived = stage(root, run_dir, suite, pinned.unwrap_or_default())?;
    if let Some(d) = &derived {
        locals.insert(IMAGE_NAME.to_owned(), d.digest.clone());
    }
    Ok(derived)
}

/// The manifest's pinned supervisor image, if it has one.
pub fn manifest_pin(manifest: &toml::Table) -> Option<&str> {
    super::stage::text(manifest, &["openshell", "images", "supervisor"])
}

/// Adds the supervisor fields to the run's `images.json` (see the module docs):
/// `supervisor_derived` and `supervisor_image` always (the image that ran: the derived image's
/// pinned reference, or the manifest's pin when nothing was derived, `null` when there is none), and
/// the rest only for a derived image.
pub fn record(run_dir: &Path, derived: Option<&Derived>, manifest: &toml::Table) -> Result<()> {
    let path = run_dir.join("images.json");
    let text = std::fs::read_to_string(&path).map_err(XtaskError::io(&path))?;
    let mut doc: serde_json::Value =
        serde_json::from_str(&text).map_err(|e| e2e(format!("images.json: {e}")))?;
    let object = doc
        .as_object_mut()
        .ok_or_else(|| e2e("images.json is not an object"))?;
    object.insert("supervisor_derived".to_owned(), derived.is_some().into());
    let ran = derived.map(|d| d.image.as_str()).or(manifest_pin(manifest));
    object.insert("supervisor_image".to_owned(), ran.into());
    if let Some(derived) = derived {
        object.insert("supervisor_base".to_owned(), derived.base.clone().into());
        object.insert("ca_layer".to_owned(), derived.verified.ca_layer.into());
        object.insert(
            "supervisor_proof".to_owned(),
            serde_json::json!({
                "derived": derived.digest,
                "image": derived.image,
                "base_layers": derived.verified.base_layers,
                "derived_layers": derived.verified.derived_layers,
                "extra_layer": derived.verified.extra_layer,
                "extra_layer_files": derived.verified.files,
            }),
        );
    }
    let out = serde_json::to_string_pretty(&doc).map_err(|e| e2e(e.to_string()))?;
    std::fs::write(&path, out).map_err(XtaskError::io(&path))
}

#[cfg(test)]
#[path = "modelca_tests.rs"]
mod tests;
