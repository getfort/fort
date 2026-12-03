use super::{MAX_FILES, MAX_PROJECTS, read_bounded, read_entries};
use crate::diag::DiagCode;
use crate::source::tar::TarEntry;

const ROOT: (&str, &str) = ("fort.yaml", "kind: Bundle\n");
const PROJECT: (&str, &str) = ("projects/p/project.yaml", "kind: Project\n");

fn entries(files: &[(&str, &str)]) -> Vec<TarEntry> {
    files
        .iter()
        .map(|(p, d)| TarEntry {
            path: p.as_bytes().to_vec(),
            data: d.as_bytes().to_vec(),
        })
        .collect()
}

/// The `(code, file)` of each diagnostic.
fn errs(files: &[(&str, &str)]) -> Vec<(DiagCode, Option<String>)> {
    read_entries(entries(files))
        .unwrap_err()
        .into_iter()
        .map(|d| (d.code, d.file.map(|f| f.as_str().to_owned())))
        .collect()
}

fn included(files: &[(&str, &str)]) -> Vec<String> {
    read_entries(entries(files))
        .unwrap()
        .into_iter()
        .map(|f| f.path.as_str().to_owned())
        .collect()
}

fn one(path: &str) -> Vec<(DiagCode, Option<String>)> {
    errs(&[ROOT, PROJECT, (path, "x: 1\n")])
}

fn at(code: DiagCode, path: &str) -> Vec<(DiagCode, Option<String>)> {
    vec![(code, Some(path.to_owned()))]
}

#[test]
fn pol_001_included_and_ignored_paths() {
    // contract: POL-001 (design/01 §2.1: ignored files are not in the bundle)
    let files = [
        ("projects/p/rulesets/r.yaml", "x\n"),
        ROOT,
        ("README.md", "x"),
        ("README", "x"),
        ("LICENSE-APACHE", "x"),
        ("NOTICE", "x"),
        ("CHANGES.md", "x"),
        ("docs/x.yaml", "x"),
        (".github/workflows/ci.yml", "x"),
        ("projects/.hidden/x", "x"),
        ("projects/p/.keep", "x"),
        ("projects/p/notes.md", "x"),
        ("projects/p/agents/.a.yaml", "x"),
        ("projects/p/agents/a.yaml", "x\n"),
        ("projects/p/tool-servers/s.yaml", "x\n"),
        PROJECT,
    ];
    assert_eq!(
        included(&files),
        [
            "fort.yaml",
            "projects/p/agents/a.yaml",
            "projects/p/project.yaml",
            "projects/p/rulesets/r.yaml",
            "projects/p/tool-servers/s.yaml",
        ]
    );
}

#[test]
fn pol_001_unexpected_files_and_reserved_directories() {
    // contract: POL-001, POL-011 (E0301, E0302, E0702)
    assert_eq!(
        one("projects/p/agents/a.yml"),
        at(DiagCode::E0301, "projects/p/agents/a.yml")
    );
    assert_eq!(one("fort.yml"), at(DiagCode::E0301, "fort.yml"));
    assert_eq!(one("notes.txt"), at(DiagCode::E0301, "notes.txt"));
    assert_eq!(one("projects/x.md"), at(DiagCode::E0301, "projects/x.md"));
    assert_eq!(
        one("projects/p/agents/sub/a.yaml"),
        at(DiagCode::E0301, "projects/p/agents/sub/a.yaml")
    );
    assert_eq!(
        one("projects/p/other/a.yaml"),
        at(DiagCode::E0301, "projects/p/other/a.yaml")
    );
    assert_eq!(
        one("projects/p/agents/a.md"),
        at(DiagCode::E0301, "projects/p/agents/a.md")
    );
    assert_eq!(one("src/x.yaml"), at(DiagCode::E0301, "src/x.yaml"));
    assert_eq!(one("tests/x.yaml"), at(DiagCode::E0302, "tests/x.yaml"));
    for dir in ["roles", "rbac", "bindings"] {
        let path = format!("{dir}/admin.yaml");
        assert_eq!(one(&path), at(DiagCode::E0702, &path));
    }
}

#[test]
fn pol_001_path_rules() {
    // contract: POL-001 (E0304: charset, 255 bytes, case-folded uniqueness, ustar split)
    assert_eq!(
        one("projects/p/agents/A.yaml"),
        at(DiagCode::E0304, "projects/p/agents/A.yaml")
    );
    assert_eq!(
        one("projects/p/agents/a b.yaml"),
        at(DiagCode::E0304, "projects/p/agents/a b.yaml")
    );
    let long = format!("projects/p/agents/{}.yaml", "a".repeat(95));
    assert_eq!(included(&[ROOT, PROJECT, (&long, "x\n")]).len(), 3);
    let too_long_name = format!("projects/p/agents/{}.yaml", "a".repeat(96));
    assert_eq!(one(&too_long_name), at(DiagCode::E0304, &too_long_name));
    let over_255 = format!("projects/{}/agents/a.yaml", "p".repeat(240));
    assert_eq!(errs(&[ROOT, (&over_255, "x\n")])[0].0, DiagCode::E0304);
    let dup = errs(&[ROOT, PROJECT, ROOT]);
    assert_eq!(dup, at(DiagCode::E0304, "fort.yaml"));
    // An empty segment never reaches the bundle: an empty name is an unexpected entry.
    assert_eq!(
        errs(&[ROOT, PROJECT, ("projects//project.yaml", "x\n")])[0].0,
        DiagCode::E0301
    );
    assert_eq!(one("projects/p//agents/a.yaml")[0].0, DiagCode::E0301);
    let bad = read_entries(vec![TarEntry {
        path: b"\xff.yaml".to_vec(),
        data: Vec::new(),
    }]);
    assert_eq!(bad.unwrap_err()[0].code, DiagCode::E0304);
}

#[test]
fn pol_001_required_files() {
    // contract: POL-001 (E0303)
    assert_eq!(errs(&[PROJECT]), at(DiagCode::E0303, "fort.yaml"));
    assert_eq!(
        errs(&[ROOT, ("projects/q/agents/a.yaml", "x\n")]),
        at(DiagCode::E0303, "projects/q/project.yaml")
    );
    assert_eq!(included(&[ROOT]), ["fort.yaml"]);
    // A project directory holding only ignored files still needs its project.yaml (a tar has
    // no directory entries, so an empty directory can only be seen in a directory source).
    assert_eq!(
        errs(&[ROOT, ("projects/q/README.md", "x")]),
        at(DiagCode::E0303, "projects/q/project.yaml")
    );
    assert_eq!(
        errs(&[ROOT, ("projects/q/.keep", "")]),
        at(DiagCode::E0303, "projects/q/project.yaml")
    );
    assert_eq!(
        included(&[ROOT, ("projects/.q/README.md", "x")]),
        ["fort.yaml"]
    );
}

#[test]
fn pol_001_content_must_be_utf8_and_small() {
    // contract: POL-001 (E0105, E0106)
    let bad = read_entries(vec![TarEntry {
        path: b"fort.yaml".to_vec(),
        data: b"a: \xff\n".to_vec(),
    }]);
    assert_eq!(bad.unwrap_err()[0].code, DiagCode::E0105);
    let big = "x".repeat(256 << 10);
    assert_eq!(
        errs(&[(ROOT.0, &format!("{big}\n"))]),
        at(DiagCode::E0106, "fort.yaml")
    );
    let crlf = "x\r\n".repeat(128 << 10);
    assert_eq!(
        included(&[(ROOT.0, &crlf[..crlf.len() - 2])]),
        ["fort.yaml"]
    );
}

#[test]
fn pol_001_bundle_limits() {
    // contract: POL-001 (2,000 files, 4 MiB, 50 projects, per-project counts)
    let agents: Vec<(String, &str)> = (0..=100)
        .map(|i| (format!("projects/p/agents/a{i}.yaml"), "x\n"))
        .collect();
    let mut files: Vec<(&str, &str)> = agents.iter().map(|(p, d)| (p.as_str(), *d)).collect();
    files.extend([ROOT, PROJECT]);
    assert_eq!(errs(&files), [(DiagCode::E0106, None)]);
    files.remove(0);
    assert_eq!(included(&files).len(), 102);

    let projects: Vec<String> = (0..=MAX_PROJECTS)
        .map(|i| format!("projects/p{i}/project.yaml"))
        .collect();
    let mut files: Vec<(&str, &str)> = projects.iter().map(|p| (p.as_str(), "x\n")).collect();
    files.push(ROOT);
    assert_eq!(errs(&files), [(DiagCode::E0106, None)]);

    let many: Vec<String> = (0..MAX_FILES)
        .map(|i| format!("projects/p{}/rulesets/r{i}.yaml", i / 100))
        .collect();
    let mut files: Vec<(&str, &str)> = many.iter().map(|p| (p.as_str(), "x\n")).collect();
    files.push(ROOT);
    let found = errs(&files);
    assert!(found.contains(&(DiagCode::E0106, None)), "{found:?}");

    let chunk = format!("{}\n", "x".repeat((200 << 10) - 1));
    let big: Vec<String> = (0..21)
        .map(|i| format!("projects/p/rulesets/r{i}.yaml"))
        .collect();
    let mut files: Vec<(&str, &str)> = big.iter().map(|p| (p.as_str(), chunk.as_str())).collect();
    files.extend([ROOT, PROJECT]);
    assert_eq!(errs(&files), [(DiagCode::E0106, None)]);
    files.drain(..2);
    assert_eq!(included(&files).len(), 21);
}

#[test]
fn pol_001_a_file_swapped_after_its_check_is_refused() {
    // contract: POL-001 (the open handle must be the file the walk checked, and stay bounded)
    let dir = std::env::temp_dir().join(format!("fort-layout-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (a, b) = (dir.join("a.yaml"), dir.join("b.yaml"));
    std::fs::write(&a, b"x: 1\n").unwrap();
    std::fs::write(&b, b"y: 2\n").unwrap();
    let meta_a = std::fs::symlink_metadata(&a).unwrap();
    assert_eq!(read_bounded(&a, &meta_a).unwrap(), b"x: 1\n");
    if cfg!(unix) {
        assert_eq!(read_bounded(&b, &meta_a).unwrap_err().0, DiagCode::E0302);
    }
    std::fs::write(&a, vec![b'x'; 600 << 10]).unwrap();
    assert_eq!(read_bounded(&a, &meta_a).unwrap_err().0, DiagCode::E0106);
    std::fs::remove_dir_all(&dir).unwrap();
}
