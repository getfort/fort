//! The public API names no driver type or backend concept (ARC-009, folded ARC-014) and has no
//! query code outside `sqlite` (ARC-010). `cargo xtask check` runs the authoritative
//! `cargo public-api` denylist (`arc_014_no_driver_types`); this catches a slip in the
//! repository, type and conformance sources before that step runs.

use std::path::Path;

const API_DIRS: &[&str] = &["src/repos", "src/types", "src/conformance"];
const API_FILES: &[&str] = &[
    "src/error.rs",
    "src/types.rs",
    "src/maintenance.rs",
    "src/lib.rs",
];
const DENIED: &[&str] = &[
    "sqlx",
    "libsqlite3_sys",
    "rowid",
    "pragma",
    "Connection",
    "Transaction",
];

fn code_lines(path: &Path) -> Vec<(String, String)> {
    let text = std::fs::read_to_string(path).unwrap();
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("//"))
        .map(|l| (path.display().to_string(), l.to_owned()))
        .collect()
}

#[test]
fn arc_009_api_sources_name_no_driver() {
    // contract: ARC-009, ARC-010
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files: Vec<_> = API_FILES.iter().map(|f| root.join(f)).collect();
    for dir in API_DIRS {
        collect_sources(&root.join(dir), &mut files);
    }
    assert!(files.len() > 20, "{files:?}");
    let hits: Vec<_> = files
        .iter()
        .flat_map(|f| code_lines(f))
        .filter(|(_, l)| DENIED.iter().any(|d| l.contains(d)))
        .collect();
    assert!(hits.is_empty(), "driver names in the store API: {hits:#?}");
}

fn collect_sources(dir: &Path, files: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_sources(&path, files);
        } else {
            files.push(path);
        }
    }
}

#[test]
fn arc_009_nested_api_sources_are_checked() {
    // contract: ARC-009, ARC-010
    let root = std::env::temp_dir().join(format!("fort-api-scan-{}", ulid::Ulid::generate()));
    let nested = root.join("nested");
    std::fs::create_dir_all(&nested).unwrap();
    let source = nested.join("leak.rs");
    std::fs::write(&source, "pub type Driver = sqlx::Connection;\n").unwrap();
    let mut files = Vec::new();
    collect_sources(&root, &mut files);
    assert_eq!(files, vec![source]);
    assert!(
        files
            .iter()
            .flat_map(|f| code_lines(f))
            .any(|(_, line)| { DENIED.iter().any(|denied| line.contains(denied)) })
    );
    std::fs::remove_dir_all(root).unwrap();
}
