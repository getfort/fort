//! `BundleSource` and the policy repo layout rules (design/01 §2.1): which paths are part of a
//! bundle, which are ignored (and never read), and the bundle limits of `schema_version: 1`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

use fort_core::policy_ir::RepoPath;

use crate::diag::{DiagCode, Diagnostic};
use crate::source::normalize::normalize;
use crate::source::tar::{TarEntry, split_path};

/// At most this many included files per bundle.
pub const MAX_FILES: usize = 2_000;
/// At most this many bytes of normalised content per bundle.
pub const MAX_BUNDLE_BYTES: usize = 4 << 20;
/// At most this many bytes of normalised content per file (E0106).
pub const MAX_FILE_BYTES: usize = 256 << 10;
/// At most this many projects per bundle.
pub const MAX_PROJECTS: usize = 50;
/// At most this many bytes per included path (E0304).
pub const MAX_PATH_BYTES: usize = 255;
/// Per project: at most 100 agents, 50 tool servers and 100 rulesets.
const MAX_PER_PROJECT: [(&str, usize); 3] =
    [("agents", 100), ("tool-servers", 50), ("rulesets", 100)];
/// A raw file over this cannot normalise to `MAX_FILE_BYTES` (CRLF → LF at most halves it),
/// so it is refused without being read.
const MAX_RAW_FILE_BYTES: u64 = 2 * MAX_FILE_BYTES as u64 + 4;

/// Where a bundle comes from.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BundleSource {
    /// A policy repo directory on disk (CLI).
    Dir(PathBuf),
    /// A bundle tar as `PolicyService.Apply`/`Validate` receive it; re-canonicalised and refused
    /// unless byte-identical (`bundle_not_canonical`, design/01 §2.3).
    Tar(Vec<u8>),
}

/// One included file with its normalised content.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BundleFile {
    /// Repo-relative, `/` separators.
    pub path: RepoPath,
    /// Normalised content (design/01 §2.3 step 2).
    pub content: String,
}

/// Why an included file was not read.
type Refused = (DiagCode, &'static str);

const TOO_LARGE: Refused = (DiagCode::E0106, "file is larger than 256 KiB");
const SPECIAL: Refused = (
    DiagCode::E0302,
    "symlinks, devices and FIFOs are not allowed",
);

/// What the layout says about one path component.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    /// An included file.
    Include,
    /// A directory whose entries are classified in turn.
    Walk,
    /// Not part of the bundle; never read.
    Ignore,
    /// An error.
    Reject(DiagCode, &'static str),
}

/// Classifies `name` inside the directory `parent` (components from the repo root).
fn classify(parent: &[&str], name: &str, is_dir: bool) -> Class {
    if name.starts_with('.') {
        return Class::Ignore;
    }
    if name.is_empty() {
        return unexpected(name, is_dir);
    }
    match (parent, is_dir) {
        ([], true) => match name {
            "projects" => Class::Walk,
            "docs" => Class::Ignore,
            "tests" => Class::Reject(DiagCode::E0302, "`tests/` is reserved"),
            "roles" | "rbac" | "bindings" => Class::Reject(
                DiagCode::E0702,
                "roles and bindings are not part of a policy bundle",
            ),
            _ => unexpected(name, true),
        },
        ([], false) if name == "fort.yaml" => Class::Include,
        ([], false)
            if ["README", "LICENSE", "NOTICE"]
                .iter()
                .any(|p| name.starts_with(p))
                || ext(name) == Some("md") =>
        {
            Class::Ignore
        }
        (["projects"], true) => Class::Walk,
        (["projects", _], true) if matches!(name, "agents" | "tool-servers" | "rulesets") => {
            Class::Walk
        }
        (["projects", _], false) if name == "project.yaml" => Class::Include,
        (["projects", _], false) if ext(name) == Some("md") => Class::Ignore,
        (["projects", _, "agents" | "tool-servers" | "rulesets"], false)
            if ext(name) == Some("yaml") =>
        {
            Class::Include
        }
        _ => unexpected(name, is_dir),
    }
}

/// The extension, compared case-sensitively: an upper-case name breaks the path rules anyway.
fn ext(name: &str) -> Option<&str> {
    name.rsplit_once('.').map(|(_, ext)| ext)
}

fn unexpected(name: &str, is_dir: bool) -> Class {
    if is_dir {
        Class::Reject(DiagCode::E0301, "unexpected directory")
    } else if ext(name) == Some("yml") {
        Class::Reject(DiagCode::E0301, "unexpected file: only `.yaml` is accepted")
    } else {
        Class::Reject(DiagCode::E0301, "unexpected file")
    }
}

/// Whether an included path follows the path rules (E0304).
fn path_ok(path: &str) -> bool {
    let mut bytes = path.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b".-_/".contains(&b))
        && path.len() <= MAX_PATH_BYTES
        && path.split('/').all(|segment| !segment.is_empty())
        && split_path(path).is_some()
}

/// Collects included files and layout diagnostics.
#[derive(Default)]
struct Collector {
    files: Vec<BundleFile>,
    diags: Vec<Diagnostic>,
    folded: BTreeSet<String>,
    /// Every `projects/<p>/` directory seen, even one holding only ignored files or nothing:
    /// each needs its `project.yaml`.
    projects: BTreeSet<String>,
    count: usize,
    bytes: usize,
}

impl Collector {
    fn reject(&mut self, path: &str, code: DiagCode, message: &str) {
        let file = RepoPath::new(path).ok();
        let message = if file.is_some() {
            message.to_owned()
        } else {
            format!("{message}: {path:?}")
        };
        self.diags.push(Diagnostic::file_error(code, file, message));
    }

    fn over_limit(&self) -> bool {
        self.count > MAX_FILES || self.bytes > MAX_BUNDLE_BYTES
    }

    /// Adds one included file; `raw` is read only while the bundle is within its limits.
    fn include(&mut self, path: &str, raw: impl FnOnce() -> Result<Vec<u8>, Refused>) {
        if !path_ok(path) {
            return self.reject(
                path,
                DiagCode::E0304,
                "path breaks the path rules (`^[a-z0-9][a-z0-9._/-]*$`, at most 255 bytes)",
            );
        }
        if !self.folded.insert(path.to_ascii_lowercase()) {
            return self.reject(
                path,
                DiagCode::E0304,
                "path appears twice (after ASCII case-folding)",
            );
        }
        self.count += 1;
        if self.over_limit() {
            return;
        }
        let raw = match raw() {
            Ok(raw) => raw,
            Err((code, why)) => return self.reject(path, code, why),
        };
        let Some(content) = normalize(&raw) else {
            return self.reject(
                path,
                DiagCode::E0105,
                "file is not valid UTF-8, or starts with two byte-order marks",
            );
        };
        if content.len() > MAX_FILE_BYTES {
            return self.reject(path, DiagCode::E0106, "file is larger than 256 KiB");
        }
        self.bytes += content.len();
        match RepoPath::new(path) {
            Ok(path) => self.files.push(BundleFile { path, content }),
            Err(_) => self.reject(path, DiagCode::E0304, "path breaks the path rules"),
        }
    }

    /// Bundle-wide checks: limits and required files.
    fn finish(mut self) -> Result<Vec<BundleFile>, Vec<Diagnostic>> {
        if self.over_limit() {
            let message = format!(
                "bundle is too large: at most {MAX_FILES} files and {} MiB of content",
                MAX_BUNDLE_BYTES >> 20
            );
            self.diags
                .push(Diagnostic::file_error(DiagCode::E0106, None, message));
        }
        // Every included path, read or not, so a refused or unread file is not also "missing".
        let paths = std::mem::take(&mut self.folded);
        let dirs = std::mem::take(&mut self.projects);
        let mut projects: BTreeMap<&str, BTreeMap<&str, usize>> =
            dirs.iter().map(|p| (p.as_str(), BTreeMap::new())).collect();
        for path in &paths {
            let parts: Vec<&str> = path.split('/').collect();
            if let ["projects", project, rest @ ..] = parts.as_slice() {
                let counts = projects.entry(project).or_default();
                if let [dir, _] = rest {
                    *counts.entry(dir).or_default() += 1;
                }
            }
        }
        let mut missing = Vec::new();
        if !paths.contains("fort.yaml") {
            missing.push("fort.yaml".to_owned());
        }
        for (project, counts) in &projects {
            let required = format!("projects/{project}/project.yaml");
            if !paths.contains(required.as_str()) {
                missing.push(required);
            }
            for (dir, max) in MAX_PER_PROJECT {
                if counts.get(dir).is_some_and(|&n| n > max) {
                    let message =
                        format!("project {project} has more than {max} files in `{dir}/`");
                    self.diags
                        .push(Diagnostic::file_error(DiagCode::E0106, None, message));
                }
            }
        }
        if projects.len() > MAX_PROJECTS {
            let message = format!("bundle has more than {MAX_PROJECTS} projects");
            self.diags
                .push(Diagnostic::file_error(DiagCode::E0106, None, message));
        }
        for path in missing {
            self.reject(&path, DiagCode::E0303, "required file is missing");
        }
        if self.diags.is_empty() {
            self.files
                .sort_by(|a, b| a.path.as_str().cmp(b.path.as_str()));
            Ok(self.files)
        } else {
            Err(crate::diag::finish(self.diags))
        }
    }

    /// Walks `dir` (`rel` = its components from the repo root).
    fn walk(&mut self, dir: &Path, rel: &mut Vec<String>) {
        let Ok(entries) = fs::read_dir(dir) else {
            return self.reject(&rel.join("/"), DiagCode::E0303, "cannot read directory");
        };
        for entry in entries {
            let Ok(entry) = entry else {
                return self.reject(&rel.join("/"), DiagCode::E0303, "cannot read directory");
            };
            let name = entry.file_name();
            if name.as_encoded_bytes().first() == Some(&b'.') {
                continue;
            }
            let Some(name) = name.to_str() else {
                let path = format!("{}/{}", rel.join("/"), name.to_string_lossy());
                self.reject(
                    path.trim_start_matches('/'),
                    DiagCode::E0304,
                    "path is not UTF-8",
                );
                continue;
            };
            let parent: Vec<&str> = rel.iter().map(String::as_str).collect();
            let path = [parent.as_slice(), &[name]].concat().join("/");
            let full = entry.path();
            let Ok(meta) = fs::symlink_metadata(&full) else {
                self.reject(&path, DiagCode::E0303, "cannot read file");
                continue;
            };
            let kind = meta.file_type();
            match classify(&parent, name, kind.is_dir()) {
                Class::Ignore => {}
                Class::Include if !kind.is_file() => self.include(&path, || Err(SPECIAL)),
                _ if !kind.is_dir() && !kind.is_file() => self.reject(&path, SPECIAL.0, SPECIAL.1),
                Class::Reject(code, why) => self.reject(&path, code, why),
                Class::Walk => {
                    if parent == ["projects"] {
                        self.projects.insert(name.to_owned());
                    }
                    rel.push(name.to_owned());
                    self.walk(&full, rel);
                    rel.pop();
                }
                Class::Include => self.include(&path, || {
                    if hard_linked(&meta) {
                        return Err((DiagCode::E0302, "hard-linked files are not allowed"));
                    }
                    if meta.len() > MAX_RAW_FILE_BYTES {
                        return Err(TOO_LARGE);
                    }
                    read_bounded(&full, &meta)
                }),
            }
        }
    }
}

/// Reads the regular file `meta` describes, at most `MAX_RAW_FILE_BYTES`. The path is checked
/// again through the open handle: it may have been swapped for a symlink or another file, or
/// have grown, since `meta` was read.
fn read_bounded(path: &Path, meta: &fs::Metadata) -> Result<Vec<u8>, Refused> {
    let unreadable = |_| (DiagCode::E0303, "cannot read file");
    let file = fs::File::open(path).map_err(unreadable)?;
    let now = file.metadata().map_err(unreadable)?;
    if !now.is_file() || !same_file(meta, &now) || hard_linked(&now) {
        return Err(SPECIAL);
    }
    let mut raw = Vec::new();
    file.take(MAX_RAW_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(unreadable)?;
    if raw.len() as u64 > MAX_RAW_FILE_BYTES {
        return Err(TOO_LARGE);
    }
    Ok(raw)
}

#[cfg(unix)]
fn same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    (a.dev(), a.ino()) == (b.dev(), b.ino())
}

#[cfg(not(unix))]
fn same_file(_: &fs::Metadata, _: &fs::Metadata) -> bool {
    true
}

#[cfg(unix)]
fn hard_linked(meta: &fs::Metadata) -> bool {
    std::os::unix::fs::MetadataExt::nlink(meta) > 1
}

#[cfg(not(unix))]
fn hard_linked(_: &fs::Metadata) -> bool {
    false
}

/// Reads the included files of a policy repo directory, sorted by path.
pub(crate) fn read_dir(root: &Path) -> Result<Vec<BundleFile>, Vec<Diagnostic>> {
    if !fs::metadata(root).is_ok_and(|m| m.is_dir()) {
        let message = "the policy repo is not a readable directory";
        return Err(vec![Diagnostic::file_error(DiagCode::E0303, None, message)]);
    }
    let mut c = Collector::default();
    c.walk(root, &mut Vec::new());
    c.finish()
}

/// Applies the layout to the entries of a tar, sorted by path. Entries the layout ignores are
/// dropped (so the re-emitted tar differs and the input is not canonical).
pub(crate) fn read_entries(entries: Vec<TarEntry>) -> Result<Vec<BundleFile>, Vec<Diagnostic>> {
    let mut c = Collector::default();
    for TarEntry { path, data } in entries {
        let Ok(path) = String::from_utf8(path) else {
            c.diags.push(Diagnostic::file_error(
                DiagCode::E0304,
                None,
                "path is not UTF-8",
            ));
            continue;
        };
        let parts: Vec<&str> = path.split('/').collect();
        let Some((name, dirs)) = parts.split_last() else {
            continue;
        };
        if let ["projects", project, ..] = dirs
            && classify(&["projects"], project, true) == Class::Walk
        {
            c.projects.insert((*project).to_owned());
        }
        let mut class = Class::Walk;
        for (i, dir) in dirs.iter().enumerate() {
            class = classify(dirs.get(..i).unwrap_or_default(), dir, true);
            if class != Class::Walk {
                break;
            }
        }
        if class == Class::Walk {
            class = classify(dirs, name, false);
        }
        match class {
            Class::Include => c.include(&path, || Ok(data)),
            Class::Reject(code, why) => c.reject(&path, code, why),
            Class::Walk | Class::Ignore => {}
        }
    }
    c.finish()
}

#[cfg(test)]
#[path = "layout_tests.rs"]
mod tests;
