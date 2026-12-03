//! The reviewed query ownership records (SPA-484) and their binding to xtask's inventory.
//!
//! Each call is owned by the database its repository handle actually reaches (state, ledger or
//! both), declared in `crates/fort-store/query-metadata/*.json` by review, never inferred. The
//! records are bound to a fingerprint of the whole store source context, so any source change
//! invalidates them until they are reviewed again.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

/// Where the ownership records live, relative to the repository root.
pub const MANIFEST_DIR: &str = "crates/fort-store/query-metadata";
/// The context fingerprint record inside [`MANIFEST_DIR`].
pub const CONTEXT_FILE: &str = "context.json";
const STORE: &str = "crates/fort-store";
const TREES: &[&str] = &["src", "tests", "examples"];

/// One of the store's two databases.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Db {
    /// `state.db`.
    State,
    /// `ledger.db`.
    Ledger,
}

impl Db {
    /// Its migration set's directory name.
    pub const fn dir(self) -> &'static str {
        match self {
            Self::State => "state",
            Self::Ledger => "ledger",
        }
    }
}

/// The database(s) a call's handle reaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Owner {
    /// Only state.
    State,
    /// Only ledger.
    Ledger,
    /// A helper parameterized by either handle; validated on both.
    Both,
}

impl Owner {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "state" => Some(Self::State),
            "ledger" => Some(Self::Ledger),
            "both" => Some(Self::Both),
            _ => None,
        }
    }

    /// The databases to describe the call on.
    pub const fn dbs(self) -> &'static [Db] {
        match self {
            Self::State => &[Db::State],
            Self::Ledger => &[Db::Ledger],
            Self::Both => &[Db::State, Db::Ledger],
        }
    }
}

/// One inventoried call, as xtask reports it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Call {
    /// Source file, relative to the repository root.
    pub path: String,
    /// Position among the file's query macro calls.
    pub ordinal: u64,
    /// Line of the macro name.
    pub line: u64,
    /// The exact SQL the macro hashes.
    pub sql: String,
    /// The query file a `query_file!` reads.
    pub file: Option<String>,
}

impl Call {
    /// The offline metadata key: SHA-256 of the SQL's UTF-8 bytes, lower-case hex.
    pub fn hash(&self) -> String {
        sha256_hex(self.sql.as_bytes())
    }

    /// `path:line`, for diagnostics.
    pub fn at(&self) -> String {
        format!("{}:{}", self.path, self.line)
    }
}

/// Lower-case hex SHA-256.
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex(&Sha256::digest(bytes))
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    bytes.iter().fold(String::with_capacity(64), |mut out, b| {
        let _ = write!(out, "{b:02x}");
        out
    })
}

/// Parses the inventory JSON xtask writes on stdin.
pub fn parse_inventory(text: &str) -> Result<Vec<Call>, String> {
    let value: Value = serde_json::from_str(text).map_err(|e| format!("inventory: {e}"))?;
    let calls = value
        .get("calls")
        .and_then(Value::as_array)
        .ok_or("inventory: no `calls` array")?;
    calls
        .iter()
        .map(|c| {
            let text = |k: &str| c.get(k).and_then(Value::as_str).map(str::to_owned);
            let num = |k: &str| c.get(k).and_then(Value::as_u64);
            Ok(Call {
                path: text("path").ok_or("inventory: a call has no path")?,
                ordinal: num("ordinal").ok_or("inventory: a call has no ordinal")?,
                line: num("line").ok_or("inventory: a call has no line")?,
                sql: text("sql").ok_or("inventory: a call has no sql")?,
                file: text("file"),
            })
        })
        .collect()
}

/// One reviewed ownership record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    /// The call's source file.
    pub path: String,
    /// The call's ordinal in that file.
    pub ordinal: u64,
    /// The SQL hash the review saw.
    pub hash: String,
    /// The owning database(s).
    pub owner: Owner,
    /// The record's manifest file, for diagnostics.
    pub group: String,
}

/// The ownership records and the context fingerprint they were reviewed against.
#[derive(Clone, Debug, Default)]
pub struct Manifest {
    /// SHA-256 of the reviewed store source context.
    pub context: String,
    /// Every record, from every group file.
    pub records: Vec<Record>,
}

/// Loads [`MANIFEST_DIR`]: the context record and every group file. Every malformed file,
/// unknown key or owner is an error, never a skipped record.
pub fn load_manifest(root: &Path) -> Result<Manifest, Vec<String>> {
    let dir = root.join(MANIFEST_DIR);
    let mut errors = Vec::new();
    let mut manifest = Manifest::default();
    let mut files: Vec<PathBuf> = match std::fs::read_dir(&dir) {
        Ok(entries) => entries.filter_map(|e| e.ok().map(|e| e.path())).collect(),
        Err(e) => return Err(vec![format!("{MANIFEST_DIR}: {e}")]),
    };
    files.sort();
    for path in files {
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let read = std::fs::read_to_string(&path).map_err(|e| e.to_string());
        let parsed =
            read.and_then(|t| serde_json::from_str::<Value>(&t).map_err(|e| e.to_string()));
        let Some(object) = parsed.as_ref().ok().and_then(Value::as_object) else {
            errors.push(format!(
                "{MANIFEST_DIR}/{name}: not a JSON object ({:?})",
                parsed.err()
            ));
            continue;
        };
        if name == CONTEXT_FILE {
            match context_of(object) {
                Some(c) => manifest.context = c,
                None => errors.push(format!(
                    "{MANIFEST_DIR}/{name}: expected {{\"version\": 1, \"context\": \"<sha256>\"}}"
                )),
            }
        } else if path.extension().is_some_and(|e| e == "json") {
            group(&name, object, &mut manifest.records, &mut errors);
        } else {
            errors.push(format!(
                "{MANIFEST_DIR}/{name}: only JSON records belong here"
            ));
        }
    }
    if manifest.context.is_empty() && errors.is_empty() {
        errors.push(format!("{MANIFEST_DIR}/{CONTEXT_FILE}: missing"));
    }
    if errors.is_empty() {
        Ok(manifest)
    } else {
        Err(errors)
    }
}

fn context_of(object: &Map<String, Value>) -> Option<String> {
    let keys: BTreeSet<&str> = object.keys().map(String::as_str).collect();
    let version = object.get("version").and_then(Value::as_u64);
    let context = object.get("context").and_then(Value::as_str)?;
    (keys == BTreeSet::from(["context", "version"]) && version == Some(1) && is_hash(context))
        .then(|| context.to_owned())
}

fn group(name: &str, object: &Map<String, Value>, out: &mut Vec<Record>, errors: &mut Vec<String>) {
    let at = format!("{MANIFEST_DIR}/{name}");
    let keys: BTreeSet<&str> = object.keys().map(String::as_str).collect();
    let evidence = object.get("evidence").and_then(Value::as_str).unwrap_or("");
    let calls = object.get("calls").and_then(Value::as_array);
    if keys != BTreeSet::from(["calls", "evidence"]) || evidence.trim().is_empty() {
        errors.push(format!(
            "{at}: expected exactly a non-empty \"evidence\" and \"calls\""
        ));
        return;
    }
    for call in calls.into_iter().flatten() {
        let Some(c) = call.as_object() else {
            errors.push(format!("{at}: a call record is not an object"));
            continue;
        };
        let keys: BTreeSet<&str> = c.keys().map(String::as_str).collect();
        let text = |k: &str| c.get(k).and_then(Value::as_str);
        let record = (|| {
            if keys != BTreeSet::from(["hash", "ordinal", "owner", "path"]) {
                return None;
            }
            let hash = text("hash").filter(|h| is_hash(h))?;
            Some(Record {
                path: text("path")?.to_owned(),
                ordinal: c.get("ordinal").and_then(Value::as_u64)?,
                hash: hash.to_owned(),
                owner: Owner::parse(text("owner")?)?,
                group: name.to_owned(),
            })
        })();
        match record {
            Some(r) => out.push(r),
            None => errors.push(format!(
                "{at}: malformed call record {call} (path, ordinal, hash, owner state|ledger|both)"
            )),
        }
    }
}

fn is_hash(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// SHA-256 of the store's source context: every `.rs` file under the store's `src/`, `tests/`
/// and `examples/`, its `Cargo.toml` and every query file, in sorted relative-path order, each as
/// `path NUL length bytes`. The ownership records are not part of it.
pub fn context_fingerprint(root: &Path, calls: &[Call]) -> Result<String, String> {
    let mut files = BTreeSet::new();
    files.insert(format!("{STORE}/Cargo.toml"));
    for tree in TREES {
        rust_files(root, &format!("{STORE}/{tree}"), &mut files)?;
    }
    files.extend(calls.iter().filter_map(|c| c.file.clone()));
    let mut hasher = Sha256::new();
    for rel in &files {
        let bytes = std::fs::read(root.join(rel)).map_err(|e| format!("{rel}: {e}"))?;
        hasher.update(rel.as_bytes());
        hasher.update([0]);
        hasher.update(u64::try_from(bytes.len()).unwrap_or(u64::MAX).to_le_bytes());
        hasher.update(&bytes);
    }
    Ok(hex(&hasher.finalize()))
}

fn rust_files(root: &Path, rel: &str, out: &mut BTreeSet<String>) -> Result<(), String> {
    let dir = root.join(rel);
    if !dir.is_dir() {
        return Ok(());
    }
    for entry in std::fs::read_dir(&dir).map_err(|e| format!("{rel}: {e}"))? {
        let entry = entry.map_err(|e| format!("{rel}: {e}"))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        let kind = entry
            .file_type()
            .map_err(|e| format!("{rel}/{name}: {e}"))?;
        let child = format!("{rel}/{name}");
        if kind.is_symlink() {
            return Err(format!(
                "{child}: a symbolic link in the store source context"
            ));
        } else if kind.is_dir() {
            rust_files(root, &child, out)?;
        } else if Path::new(&name).extension().is_some_and(|e| e == "rs") {
            out.insert(child);
        }
    }
    Ok(())
}

/// A call with its reviewed owner.
#[derive(Clone, Debug)]
pub struct Bound {
    /// The call.
    pub call: Call,
    /// Its owner.
    pub owner: Owner,
}

/// Exactly one record per call, matching its SQL hash, and no record without a call.
pub fn bind(calls: &[Call], records: &[Record]) -> (Vec<Bound>, Vec<String>) {
    let mut errors = Vec::new();
    let mut by_call: BTreeMap<(&str, u64), &Record> = BTreeMap::new();
    for r in records {
        if by_call.insert((r.path.as_str(), r.ordinal), r).is_some() {
            errors.push(format!(
                "{}#{}: two ownership records ({})",
                r.path, r.ordinal, r.group
            ));
        }
    }
    let mut bound = Vec::new();
    for call in calls {
        match by_call.remove(&(call.path.as_str(), call.ordinal)) {
            None => errors.push(format!("{} (#{}, {}): no reviewed owner", call.at(), call.ordinal, call.hash())),
            Some(r) if r.hash != call.hash() => errors.push(format!(
                "{} (#{}): the reviewed record names hash {} but the SQL hashes to {}; review its owner again",
                call.at(), call.ordinal, r.hash, call.hash()
            )),
            Some(r) => bound.push(Bound { call: call.clone(), owner: r.owner }),
        }
    }
    for ((path, ordinal), r) in by_call {
        errors.push(format!(
            "{path}#{ordinal}: an ownership record ({}) for no call",
            r.group
        ));
    }
    (bound, errors)
}
