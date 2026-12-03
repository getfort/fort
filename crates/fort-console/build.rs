//! Rebuilds fort-console whenever `console/dist` appears, changes or goes away, so the embedded
//! console (`src/assets.rs`) always matches the last `cargo xtask console build`. While
//! `console/dist` is missing, Cargo reruns this on every build, so the first build after it
//! appears picks it up (design/17 §2.5's "build the console, then rebuild fortd").
//!
//! It also refuses to embed a demo build: a `dist` holding the demo seed's marker fails the
//! build, even when `cargo xtask console build`'s scan failed and left that `dist` on disk.

use std::path::Path;

/// `DEMO_MARKER` of `console/src/demo/seed.ts`, as xtask's `dist_scan` looks for it.
const DEMO_MARKER: &[u8] = b"__FORT_DEMO_SEED__";
const DIST: &str = "../../console/dist";

fn main() {
    println!("cargo::rerun-if-changed={DIST}");
    let dist = Path::new(DIST);
    if !dist.exists() {
        return;
    }
    let mut found = Vec::new();
    if let Err(e) = scan(dist, &mut found) {
        println!("cargo::error=cannot read {DIST} to check it for the demo seed: {e}");
    }
    for file in found {
        println!(
            "cargo::error={} contains the demo seed; demo builds are never embedded: run cargo xtask console build",
            file.display()
        );
    }
}

/// Every file under `dir` that contains the marker.
fn scan(dir: &Path, found: &mut Vec<std::path::PathBuf>) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        if path.is_dir() {
            scan(&path, found)?;
        } else if std::fs::read(&path)?
            .windows(DEMO_MARKER.len())
            .any(|w| w == DEMO_MARKER)
        {
            found.push(path);
        }
    }
    Ok(())
}
