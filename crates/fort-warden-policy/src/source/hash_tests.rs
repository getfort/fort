use proptest::prelude::*;

use super::{MAX_TAR_BYTES, canonical_bundle};
use crate::diag::DiagCode;
use crate::source::layout::{BundleSource, read_entries};
use crate::source::tar::{self, TarEntry};

const FILES: [(&str, &[u8]); 3] = [
    ("fort.yaml", b"kind: Bundle\n"),
    ("projects/p/agents/a.yaml", b"kind: Agent\n"),
    ("projects/p/project.yaml", b"kind: Project\n"),
];

fn canonical() -> Vec<u8> {
    tar::write(FILES).unwrap()
}

fn code(bytes: Vec<u8>) -> DiagCode {
    let d = canonical_bundle(&BundleSource::Tar(bytes)).unwrap_err();
    assert_eq!(d.len(), 1, "{d:?}");
    d[0].code
}

#[test]
fn pol_001_canonical_tar_round_trips() {
    // contract: POL-001
    let tar = canonical();
    let b = canonical_bundle(&BundleSource::Tar(tar.clone())).unwrap();
    assert_eq!(b.tar, tar);
    assert_eq!(b.files.len(), 3);
    assert_eq!(b.files[1].content, "kind: Agent\n");
    let again = canonical_bundle(&BundleSource::Tar(b.tar.clone())).unwrap();
    assert_eq!(again.hash, b.hash);
}

#[test]
fn pol_001_e_non_canonical_tars_are_refused() {
    // contract: POL-001 (T-POL-001-e: re-ordered / mtime ≠ 0 / pax header ⇒ bundle_not_canonical)
    let reordered = tar::write(FILES.iter().rev().copied()).unwrap();
    assert_eq!(code(reordered), DiagCode::E0306);

    let mut mtime = canonical();
    mtime[136..147].copy_from_slice(b"14677256120");
    assert_eq!(code(mtime), DiagCode::E0306);

    let pax_record = b"30 mtime=1467725612.000000000\n";
    let mut pax = tar::write([("fort.yaml", pax_record.as_slice())]).unwrap();
    pax.truncate(1024);
    pax[156] = b'x';
    pax.extend_from_slice(&canonical());
    assert_eq!(code(pax), DiagCode::E0306);

    let mut mode = canonical();
    mode[100..108].copy_from_slice(b"0000755\0");
    assert_eq!(code(mode), DiagCode::E0306);

    let crlf = tar::write([
        ("fort.yaml", b"kind: Bundle\r\n".as_slice()),
        ("projects/p/project.yaml", b"kind: Project\n"),
    ])
    .unwrap();
    assert_eq!(code(crlf), DiagCode::E0306);

    let with_readme = tar::write([("README.md", b"x\n".as_slice()), FILES[0]]).unwrap();
    assert_eq!(code(with_readme), DiagCode::E0306);

    let mut trailing = canonical();
    trailing.extend_from_slice(&[0; 512]);
    assert_eq!(code(trailing), DiagCode::E0306);
    let mut garbage = canonical();
    garbage.push(1);
    assert_eq!(code(garbage), DiagCode::E0306);
    assert_eq!(code(Vec::new()), DiagCode::E0306);
}

#[test]
fn pol_001_tar_layout_errors_win_over_not_canonical() {
    // contract: POL-001
    let tar = tar::write([("fort.yml", b"x\n".as_slice())]).unwrap();
    let d = canonical_bundle(&BundleSource::Tar(tar)).unwrap_err();
    let codes: Vec<_> = d.iter().map(|d| d.code).collect();
    assert_eq!(codes, [DiagCode::E0303, DiagCode::E0301]);
}

#[test]
fn pol_001_oversized_tar_is_refused_unread() {
    // contract: POL-001
    assert_eq!(code(vec![0; MAX_TAR_BYTES + 1]), DiagCode::E0106);
}

proptest! {
    #[test]
    fn pol_001_what_the_cli_emits_the_server_accepts(
        contents in prop::collection::vec(any::<String>(), 3),
    ) {
        // contract: POL-001 (a directory's canonical tar is itself canonical: same bytes, same hash)
        let paths = ["fort.yaml", "projects/p/agents/a.yaml", "projects/p/project.yaml"];
        let entries = paths
            .iter()
            .zip(&contents)
            .map(|(p, c)| TarEntry { path: p.as_bytes().to_vec(), data: c.clone().into_bytes() })
            .collect();
        if let Ok(files) = read_entries(entries) {
            let tar = tar::write(files.iter().map(|f| (f.path.as_str(), f.content.as_bytes()))).unwrap();
            let b = canonical_bundle(&BundleSource::Tar(tar.clone())).unwrap();
            prop_assert_eq!(b.tar, tar);
            prop_assert_eq!(b.files, files);
        }
    }

    #[test]
    fn pol_001_any_tar_bytes_are_refused_or_canonical(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
        // contract: POL-001 (never panics; anything accepted re-emits to itself)
        if let Ok(b) = canonical_bundle(&BundleSource::Tar(bytes.clone())) {
            prop_assert_eq!(b.tar, bytes);
        }
    }
}
