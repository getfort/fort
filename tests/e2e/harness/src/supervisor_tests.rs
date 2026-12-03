//! `gateway.toml`'s supervisor image line: only that line changes.

use std::os::unix::fs::PermissionsExt as _;

use super::{
    is_digest_pinned, put_back, refuse_leftover, restore_file, switch_wanted, with_supervisor_image,
};

const TOML: &str = "[openshell.drivers.docker]\n\
socket_path             = \"/var/run/docker.sock\"\n\
supervisor_image        = \"ghcr.io/nvidia/openshell/supervisor@sha256:aa\"\n\
allow_driver_config     = false\n";

#[test]
fn only_the_supervisor_image_line_changes() {
    let image = format!("localhost/fort-e2e/supervisor@sha256:{}", "bb".repeat(32));
    let got = with_supervisor_image(TOML, &image).unwrap();
    let (old, new): (Vec<&str>, Vec<&str>) = (TOML.lines().collect(), got.lines().collect());
    assert_eq!(old.len(), new.len());
    for (o, n) in old.iter().zip(&new) {
        if o.starts_with("supervisor_image") {
            assert_eq!(*n, format!("supervisor_image        = \"{image}\""));
        } else {
            assert_eq!(o, n);
        }
    }
    assert!(got.ends_with('\n'), "the file's ending is kept");
}

#[test]
fn a_file_without_exactly_one_supervisor_image_line_is_refused() {
    let image = format!("localhost/fort-e2e/supervisor@sha256:{}", "ab".repeat(32));
    assert!(with_supervisor_image("[a]\nx = 1\n", &image).is_none());
    let twice = format!("{TOML}supervisor_image = \"again\"\n");
    assert!(with_supervisor_image(&twice, &image).is_none());
    // A key that only starts with the name is not the line.
    assert!(with_supervisor_image("supervisor_image_pull_policy = \"x\"\n", &image).is_none());
    // The one-line file with a pinned image is edited, so the refusals above are about the lines.
    assert!(with_supervisor_image(TOML, &image).is_some());
}

#[test]
fn the_derived_supervisor_is_selected_by_digest_never_by_tag() {
    // contract: SEC-009
    let hex = "ab".repeat(32);
    let pinned = crate::local_image::pinned("supervisor", &format!("sha256:{hex}"));
    let got = with_supervisor_image(TOML, &pinned).unwrap();
    assert!(got.contains(&format!("supervisor_image        = \"{pinned}\"")));
    assert!(pinned.contains("@sha256:"));
    // The tag form is refused: the line is not edited at all.
    assert!(with_supervisor_image(TOML, &crate::local_image::tag("supervisor")).is_none());
    assert!(with_supervisor_image(TOML, "localhost/fort-e2e/supervisor").is_none());
}

#[test]
fn only_a_full_digest_reference_counts_as_pinned() {
    // contract: SEC-009
    let hex = "ab".repeat(32);
    assert!(is_digest_pinned(&format!(
        "localhost/fort-e2e/supervisor@sha256:{hex}"
    )));
    for bad in [
        "localhost/fort-e2e/supervisor:local".to_owned(),
        "localhost/fort-e2e/supervisor@sha256:abc".to_owned(),
        format!("localhost/fort-e2e/supervisor@sha256:{}", "AB".repeat(32)),
        format!("localhost/fort-e2e/supervisor@sha256:{hex}:tag"),
        format!("localhost/fort-e2e/supervisor@sha256:{hex}x"),
        format!("@sha256:{hex}"),
        String::new(),
    ] {
        assert!(!is_digest_pinned(&bad), "{bad}");
    }
}

#[test]
fn a_backup_left_by_a_killed_run_is_put_back_before_install_and_never_overwritten() {
    // The helpers only: that `ctx::install` calls `restore_stale_backup` before `fort up` is wiring
    // this test does not run (the suite itself, on a disposable machine, does).
    let dir = std::env::temp_dir().join(format!("fort-supervisor-bak-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (backup, toml) = (
        dir.join("gateway.toml.supervisor-orig"),
        dir.join("gateway.toml"),
    );
    std::fs::write(&toml, "derived file").unwrap();
    // Nothing left: both are fine and the file is untouched.
    restore_file(&backup, &toml).unwrap();
    refuse_leftover(&backup).unwrap();
    assert_eq!(std::fs::read_to_string(&toml).unwrap(), "derived file");
    // A leftover from a killed run: the switch refuses to save over it...
    std::fs::write(&backup, "the original").unwrap();
    assert!(refuse_leftover(&backup).is_err());
    assert_eq!(std::fs::read_to_string(&backup).unwrap(), "the original");
    // ...and the step before `fort up` puts it back over the file and removes it.
    restore_file(&backup, &toml).unwrap();
    assert_eq!(std::fs::read_to_string(&toml).unwrap(), "the original");
    assert!(!backup.exists());
    refuse_leftover(&backup).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn only_a_boolean_supervisor_derived_is_read_and_anything_else_is_an_error() {
    use serde_json::json;
    assert!(switch_wanted(&json!({"supervisor_derived": true})).unwrap());
    assert!(!switch_wanted(&json!({"supervisor_derived": false})).unwrap());
    for bad in [
        json!({}),
        json!({"supervisor_derived": null}),
        json!({"supervisor_derived": "true"}),
        json!({"supervisor_derived": 1}),
        json!({"supervisor_derived": {"image": "x"}}),
        json!([]),
    ] {
        let err = switch_wanted(&bad).unwrap_err().to_string();
        assert!(err.contains("supervisor_derived"), "{bad}: {err}");
    }
}

#[test]
fn a_restore_keeps_the_files_own_mode() {
    // The installed file's mode is not the backup's (a new file, the default mode): writing the
    // bytes back keeps it, as D09 needs (M18d VM run 12, where `fs::copy` changed it). The
    // owner stays by the same path (the file is opened, not replaced); the test is not root.
    let dir = std::env::temp_dir().join(format!("fort-supervisor-mode-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (backup, toml) = (dir.join("backup"), dir.join("gateway.toml"));
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
    std::fs::write(&toml, "derived").unwrap();
    std::fs::set_permissions(&toml, std::fs::Permissions::from_mode(0o640)).unwrap();
    std::fs::write(&backup, "the original").unwrap();
    std::fs::set_permissions(&backup, std::fs::Permissions::from_mode(0o644)).unwrap();
    put_back(&backup, &toml).unwrap();
    assert_eq!(
        (
            std::fs::read_to_string(&toml).unwrap().as_str(),
            mode(&toml)
        ),
        ("the original", 0o640)
    );
    // The stale-backup path goes through the same write.
    std::fs::write(&toml, "derived").unwrap();
    restore_file(&backup, &toml).unwrap();
    assert_eq!(
        (
            std::fs::read_to_string(&toml).unwrap().as_str(),
            mode(&toml)
        ),
        ("the original", 0o640)
    );
    let _ = std::fs::remove_dir_all(&dir);
}
