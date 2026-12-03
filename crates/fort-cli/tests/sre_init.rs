//! `fort init --example sre` (SPA-361, folded into M17c): it writes exactly
//! `examples/sre/policy`, embedded at build time, and the result validates with the real local
//! compiler (Cedar). The `demo.sh --ci` overlay copy validates too (design/14 §3.4, R82).

#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use std::path::{Path, PathBuf};

use support::{config_dir, copy, run, scratch};

fn examples() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/sre")
}

/// Every file under `root` with its bytes, sorted by `/`-separated relative path.
fn tree(root: &Path) -> Vec<(String, Vec<u8>)> {
    fn walk(root: &Path, dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, out);
            } else {
                let rel = path.strip_prefix(root).unwrap().to_str().unwrap();
                out.push((rel.replace('\\', "/"), std::fs::read(&path).unwrap()));
            }
        }
    }
    let mut out = Vec::new();
    walk(root, root, &mut out);
    out.sort();
    out
}

#[tokio::test]
async fn sre_init_writes_the_example() {
    // contract: SRE-007 (the policy `fort init --example sre` writes validates with no warning)
    let cfg = config_dir();
    let dir = scratch("sre-init");
    let d = dir.display();
    let r = run(&cfg, &format!("init {d} --example sre"), "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);

    // Exactly the shipped files, byte for byte: a file added to examples/sre/policy but not
    // embedded fails here.
    let written = tree(&dir);
    let shipped = tree(&examples().join("policy"));
    let names = |t: &[(String, Vec<u8>)]| t.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>();
    assert_eq!(names(&written), names(&shipped));
    assert!(
        written == shipped,
        "embedded files differ from examples/sre/policy"
    );

    let r = run(&cfg, &format!("policy validate {d}"), "", None).await;
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    assert!(r.out.contains("0 errors, 0 warnings"), "{}", r.out);

    // Not over existing files, unless --force.
    let again = format!("init {d} --example sre");
    assert_eq!(run(&cfg, &again, "", None).await.code, 1);
    let force = format!("init {d} --example sre --force");
    assert_eq!(run(&cfg, &force, "", None).await.code, 0);
}

#[tokio::test]
async fn sre_overlay_validates_with_cli() {
    // contract: SRE-007 (the overlaid copy `demo.sh --ci` applies validates too, R82)
    let cfg = config_dir();
    let dir = scratch("sre-overlay");
    copy(&examples().join("policy"), &dir);
    copy(&examples().join("ci/policy"), &dir);
    let r = run(
        &cfg,
        &format!("policy validate {}", dir.display()),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    assert!(r.out.contains("0 errors, 0 warnings"), "{}", r.out);
}
