use super::*;

const SHA: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn pin(url: &str, sha: &str) -> String {
    format!(
        "tag = \"v0.0.0\"\n[x86_64]\nurl = \"{url}\"\nsha256 = \"{sha}\"\n[aarch64]\nurl = \"{UNPUBLISHED}\"\nsha256 = \"{UNPUBLISHED}\"\n"
    )
}

#[test]
fn upgrade_from_published_archive() {
    let url =
        "https://github.com/getfort/fort/releases/download/v0.0.0/fort-0.0.0-x86_64-linux.tar.gz";
    let a = archive(&pin(url, SHA), "x86_64").unwrap();
    assert_eq!(
        (a.tag.as_str(), a.url.as_str(), a.sha256.as_str()),
        ("v0.0.0", url, SHA)
    );
}

#[test]
fn upgrade_refuses_unpublished_or_bad_pins() {
    // Before the release the pin is a placeholder: the check refuses, it never downloads.
    let err = archive(&pin("https://x/a.tar.gz", SHA), "aarch64").unwrap_err();
    assert!(err.to_string().contains("not published"), "{err}");
    for (url, sha) in [
        ("https://x/a.tar.gz", &SHA[..63]),
        ("https://x/a.tar.gz", &SHA.to_uppercase()[..]),
        ("http://x/a.tar.gz", SHA),
    ] {
        assert!(archive(&pin(url, sha), "x86_64").is_err(), "{url} {sha}");
    }
    assert!(archive("tag = \"v0.0.0\"\n", "x86_64").is_err());
}

#[test]
fn upgrade_shipped_pin_is_the_published_release() {
    // The checked-in pin names v0.0.0's published archive for each architecture (RELEASING).
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let text = std::fs::read_to_string(root.join(FROM)).unwrap();
    for arch in ["x86_64", "aarch64"] {
        let a = archive(&text, arch).unwrap();
        assert_eq!(a.tag, "v0.0.0");
        let name = format!("/v0.0.0/fort-0.0.0-{arch}-linux.tar.gz");
        assert!(a.url.ends_with(&name), "{arch}: {}", a.url);
    }
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("fort-previous-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn upgrade_archive_has_one_directory() {
    let dir = scratch("one");
    assert!(unpacked_dir(&dir).is_err());
    std::fs::create_dir(dir.join("fort-0.0.0-x86_64-linux")).unwrap();
    assert_eq!(
        unpacked_dir(&dir).unwrap(),
        dir.join("fort-0.0.0-x86_64-linux")
    );
    std::fs::create_dir(dir.join("other")).unwrap();
    assert!(unpacked_dir(&dir).is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn upgrade_other_suites_stage_nothing() {
    let dir = scratch("other");
    assert_eq!(stage(&dir, &dir, "control").unwrap(), None);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn upgrade_cached_archive_is_still_checked() {
    // A copy waiting in CACHE is used instead of a download (the URL does not resolve), and its
    // sha256 must still be the pin's.
    let root = scratch("cache");
    let cache = root.join(CACHE);
    std::fs::create_dir_all(&cache).unwrap();
    let name = "fort-0.0.0-x86_64-linux.tar.gz";
    std::fs::write(cache.join(name), b"archive").unwrap();
    let good = sha256(&cache.join(name)).unwrap();
    let url = format!("https://fort-e2e.invalid/v0.0.0/{name}");
    let to = root.join("fort.tar.gz");
    let a = archive(&pin(&url, &good), "x86_64").unwrap();
    fetch(&root, &a, &to).unwrap();
    assert_eq!(std::fs::read(&to).unwrap(), b"archive");
    let a = archive(&pin(&url, SHA), "x86_64").unwrap();
    let err = fetch(&root, &a, &to).unwrap_err();
    assert!(err.to_string().contains("is not"), "{err}");
}

#[test]
fn upgrade_previous_images_leave_out_the_probe() {
    let manifest: toml::Table = r#"
[openshell.images]
supervisor = "ghcr.io/nvidia/openshell/supervisor@sha256:aa"
sandbox_runtime = "ghcr.io/nvidia/openshell/sandbox@sha256:bb"
[fort.images]
probe = "ghcr.io/getfort/fort-probe@sha256:cc"
"#
    .parse()
    .unwrap();
    assert_eq!(
        previous_images(&manifest),
        [
            "ghcr.io/nvidia/openshell/supervisor@sha256:aa",
            "ghcr.io/nvidia/openshell/sandbox@sha256:bb"
        ]
    );
}
