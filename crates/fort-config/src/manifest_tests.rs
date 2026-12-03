use std::path::Path;

use super::*;

/// The embedded manifest with `old` replaced by `new` (which must occur once).
fn edited(old: &str, new: &str) -> String {
    assert_eq!(EMBEDDED.matches(old).count(), 1, "{old}");
    EMBEDDED.replacen(old, new, 1)
}

const SUPERVISOR: &str = "ghcr.io/nvidia/openshell/supervisor@sha256:f1ec231b5dbe5b6a40c33acb2ac847995aabb959a56134ef6d7d7aa4f43199d3";
const PROBE: &str = "ghcr.io/getfort/fort-probe@sha256:dd9739549857c96cc486f25fe052a0192c4005d32b33972e2756c6efba7f1c5f";
const HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn manifest_embedded_parses() {
    let m = Manifest::embedded().unwrap();
    assert_eq!(m.openshell.version, "0.1.9");
    assert_eq!(m.openshell.commit, "ce58cf8");
    assert_eq!(m.openshell.supervisor.to_string(), SUPERVISOR);
    let x86 = m.gateway(Arch::X86_64);
    assert!(x86.url.ends_with("x86_64-unknown-linux-gnu.tar.gz"));
    assert_eq!(
        x86.sha256.to_string(),
        "c32085d64ccef037121c0e87bee1a57d6e886d77f77bb8b260cb08f0a6cce6a3"
    );
    assert!(
        m.gateway(Arch::Aarch64)
            .url
            .ends_with("aarch64-unknown-linux-gnu.tar.gz")
    );
}

#[test]
fn manifest_matches_crate_version() {
    assert_eq!(
        Manifest::embedded().unwrap().fort_version,
        env!("CARGO_PKG_VERSION")
    );
}

/// The highest `NNNN_*.sql` number under `dir`.
fn highest_migration(dir: &Path) -> u32 {
    std::fs::read_dir(dir)
        .unwrap()
        .filter_map(|e| {
            let name = e.unwrap().file_name().into_string().unwrap();
            name.strip_suffix(".sql")?.split('_').next()?.parse().ok()
        })
        .max()
        .unwrap()
}

#[test]
fn manifest_schema_matches_migrations() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../fort-store/migrations");
    let m = Manifest::embedded().unwrap();
    assert_eq!(m.schema_state, highest_migration(&root.join("state")));
    assert_eq!(m.schema_ledger, highest_migration(&root.join("ledger")));
}

#[test]
fn ops_006_manifest_refuses_tag_only_image() {
    // contract: OPS-006
    // contract: SEC-009
    let short = &SUPERVISOR[..SUPERVISOR.len() - 1];
    let upper = SUPERVISOR.replace("f1ec231b", "F1EC231B");
    for bad in [
        "ghcr.io/nvidia/openshell/supervisor:0.1.9",
        short,
        upper.as_str(),
        "supervisor@sha256:f1ec231b5dbe5b6a40c33acb2ac847995aabb959a56134ef6d7d7aa4f43199d3",
    ] {
        let text = edited(SUPERVISOR, bad);
        assert_eq!(
            Manifest::parse(&text),
            Err(ManifestError::Invalid {
                key: "openshell.images.supervisor"
            }),
            "{bad}"
        );
    }
}

#[test]
fn manifest_refuses_bad_sha256() {
    let good = "c32085d64ccef037121c0e87bee1a57d6e886d77f77bb8b260cb08f0a6cce6a3";
    for bad in [
        &good[1..],
        "",
        "6ED6A6AFF420C65250082CC1DB48DC6271A6F5EEC0E0068133566FFAE4AA788B",
    ] {
        let text = edited(good, bad);
        assert_eq!(
            Manifest::parse(&text),
            Err(ManifestError::Invalid {
                key: "openshell.gateway.x86_64"
            })
        );
    }
}

#[test]
fn manifest_refuses_unknown_key() {
    let text = format!("{EMBEDDED}\nextra = 1\n");
    assert!(matches!(
        Manifest::parse(&text),
        Err(ManifestError::Toml(_))
    ));
    let text = edited(
        "commit  = \"ce58cf8\"",
        "commit  = \"ce58cf8\"\ntag = \"x\"",
    );
    assert!(matches!(
        Manifest::parse(&text),
        Err(ManifestError::Toml(_))
    ));
}

#[test]
fn manifest_refuses_http_url() {
    let text = edited(
        "url    = \"https://github.com/ai-openshell/openshell/releases/download/v0.1.9/openshell-gateway-aarch64",
        "url    = \"http://github.com/ai-openshell/openshell/releases/download/v0.1.9/openshell-gateway-aarch64",
    );
    assert_eq!(
        Manifest::parse(&text),
        Err(ManifestError::Invalid {
            key: "openshell.gateway.aarch64"
        })
    );
}

/// The embedded manifest without its `[profiles]` table (it runs to the next blank line).
fn without_profiles() -> String {
    let start = EMBEDDED.find("[profiles]\n").unwrap();
    let end = start + EMBEDDED[start..].find("\n\n").unwrap();
    format!("{}{}", &EMBEDDED[..start], &EMBEDDED[end..])
}

/// `text` without its `[fort.images]` table (it runs to the next blank line).
fn without_images(text: &str) -> String {
    let start = text.find("[fort.images]\n").unwrap();
    let end = start + text[start..].find("\n\n").unwrap();
    format!("{}{}", &text[..start], &text[end..])
}

/// `text` without its `[signing]` table (the header and its one key line).
fn without_signing(text: &str) -> String {
    let start = text.find("[signing]\n").unwrap();
    let key_end = start + "[signing]\n".len();
    let end = key_end + text[key_end..].find('\n').unwrap() + 1;
    format!("{}{}", &text[..start], &text[end..])
}

#[test]
fn manifest_embedded_is_fully_pinned() {
    let m = Manifest::embedded().unwrap();
    assert_eq!(
        m.probe_image.as_ref().map(ToString::to_string).as_deref(),
        Some(PROBE),
        "the `probe-0.0.0` index digest (release prep, SPA-275)"
    );
    let kinds: Vec<&str> = m.profiles.keys().map(String::as_str).collect();
    let mut want = PROFILE_KINDS.to_vec();
    want.sort_unstable();
    assert_eq!(kinds, want, "every template hash (M10a)");
    assert_eq!(
        m.minisign_pubkey.as_deref(),
        Some("RWTiMP386swjjC20bckE/hsY/5SrZiTAfoBA0LbTd7O7ZHL+kL08yhFz"),
        "the owner's release key (M20a)"
    );
    // design/11 §2.2's exact form, once M20a fills the probe.
    let base = without_signing(&without_images(&without_profiles()));
    let text = format!(
        "{base}\n[fort.images]\nprobe = \"ghcr.io/getfort/fort-probe@sha256:{HEX}\"\n\n\
         [profiles]\nanthropic = \"sha256:{HEX}\"\nazure-openai = \"sha256:{HEX}\"\n\n\
         [signing]\nminisign_pubkey = \"RWSabc\"\n"
    );
    let m = Manifest::parse(&text).unwrap();
    let probe = m.probe_image.unwrap();
    assert_eq!(probe.reference(), "ghcr.io/getfort/fort-probe");
    assert_eq!(m.profiles.len(), 2);
    assert_eq!(m.profiles["anthropic"].to_string(), HEX);
    assert_eq!(m.minisign_pubkey.as_deref(), Some("RWSabc"));
}

#[test]
fn manifest_refuses_unprefixed_profile_hash() {
    for bad in [
        HEX.to_owned(),
        format!("sha512:{HEX}"),
        "sha256:".to_owned(),
    ] {
        let text = format!("{}\n[profiles]\nopenai = \"{bad}\"\n", without_profiles());
        assert_eq!(
            Manifest::parse(&text),
            Err(ManifestError::Invalid { key: "profiles" }),
            "{bad}"
        );
    }
    let text = format!(
        "{}\n[profiles]\ngemini = \"sha256:{HEX}\"\n",
        without_profiles()
    );
    assert_eq!(
        Manifest::parse(&text),
        Err(ManifestError::Invalid { key: "profiles" })
    );
}

#[test]
fn manifest_refuses_bad_probe_image() {
    let text = edited(PROBE, "ghcr.io/getfort/fort-probe:latest");
    assert_eq!(
        Manifest::parse(&text),
        Err(ManifestError::Invalid {
            key: "fort.images.probe"
        })
    );
}
