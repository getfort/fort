//! The guide's policy examples compile, and its links resolve (M20b).

#![allow(clippy::unwrap_used, clippy::panic)]

mod docs_support;
mod support;

use std::path::{Path, PathBuf};

use docs_support::{fences, guide_files, links, root};
use support::{config_dir, run};

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        let (src, dst) = (e.path(), to.join(e.file_name()));
        if src.is_dir() {
            copy_tree(&src, &dst);
        } else {
            std::fs::copy(&src, &dst).unwrap();
        }
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fort-docs-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

#[tokio::test]
async fn docs_policy_examples_compile() {
    // The example repository itself is valid.
    let base = root().join("docs/guide/examples/first-agent");
    let cfg = config_dir();
    let r = run(
        &cfg,
        &format!("policy validate {}", base.display()),
        "",
        None,
    )
    .await;
    assert_eq!(
        r.code, 0,
        "docs/guide/examples/first-agent:\n{}{}",
        r.out, r.err
    );

    // Each guide file's `yaml policy-example` blocks, on top of a copy of it, compile together.
    let mut checked = 0;
    for (file, text) in guide_files() {
        let blocks = fences(&text, "yaml policy-example");
        if blocks.is_empty() {
            continue;
        }
        let dir = scratch(&file.replace('/', "_"));
        copy_tree(&base, &dir);
        for (line, body) in &blocks {
            let first = body.lines().next().unwrap_or("");
            let Some(path) = first.strip_prefix("# file: ") else {
                panic!("{file}:{line}: a policy example starts with `# file: <path>`");
            };
            let target = dir.join(path.trim());
            std::fs::create_dir_all(target.parent().unwrap()).unwrap();
            std::fs::write(&target, body).unwrap();
            checked += 1;
        }
        let r = run(
            &cfg,
            &format!("policy validate {}", dir.display()),
            "",
            None,
        )
        .await;
        assert_eq!(
            r.code, 0,
            "{file}: the policy examples do not compile:\n{}{}",
            r.out, r.err
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    assert!(checked > 0, "the guide has no policy examples");
}

#[test]
fn docs_links_resolve() {
    let mut bad = Vec::new();
    let mut checked = 0_usize;
    for (file, text) in guide_files() {
        let dir = Path::new(&file).parent().unwrap().to_owned();
        for (line, target) in links(&text) {
            if target.starts_with("http://")
                || target.starts_with("https://")
                || target.starts_with("mailto:")
                || target.starts_with('#')
            {
                continue;
            }
            let path = target.split('#').next().unwrap();
            checked += 1;
            if !root().join(&dir).join(path).exists() {
                bad.push(format!("{file}:{line}: {target}"));
            }
        }
    }
    assert!(
        checked > 0,
        "no relative link was checked: the guide was not read"
    );
    assert!(
        bad.is_empty(),
        "links to files that do not exist:\n{}",
        bad.join("\n")
    );
}
