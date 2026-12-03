//! The commands and the refusal check of the widening-apply helpers (contract: API-013).

use serde_json::json;

use super::{first_str, needs_pre_approval, own_apply_argv, pre_approve_argv, readable_copy};

// contract: API-013
#[test]
fn a_pre_approval_is_the_persons_own_command() {
    assert_eq!(
        pre_approve_argv("ada", "/opt/fort/fort", "/tmp/b"),
        [
            "sudo",
            "-u",
            "ada",
            "/opt/fort/fort",
            "apply",
            "--pre-approve",
            "/tmp/b"
        ]
    );
}

// contract: API-013
#[test]
fn the_persons_own_apply_confirms_but_never_skips_the_sign_in() {
    let a = own_apply_argv("ada", "/f", "/b", true);
    assert_eq!(a[a.len() - 3..], ["--yes", "--wait", "/b"]);
    assert!(!a.iter().any(|x| x == "--pre-approve"));
    assert_eq!(
        own_apply_argv("ada", "/f", "/b", false).last().unwrap(),
        "/b"
    );
}

// contract: API-013
#[test]
fn only_the_unavailable_refusal_asks_for_a_pre_approval() {
    let refusal = "this apply widens what agents may do; a human must pre-approve it first\n\
                   have a human run `fort apply --pre-approve /tmp/b`, then run this again";
    assert!(needs_pre_approval(refusal));
    assert!(!needs_pre_approval("permission denied"));
    assert!(!needs_pre_approval(
        "the diff is too large to confirm; split the change"
    ));
}

#[test]
fn the_pin_and_whoami_ids_are_found_wherever_they_nest() {
    let pin = json!({"contexts": [{"ca_fingerprint": "ab:cd"}]});
    assert_eq!(first_str(&pin, "ca_fingerprint"), Some("ab:cd"));
    let who = json!({"principal": {"kind": "user", "id": "01J"}});
    assert_eq!(first_str(&who["principal"], "id"), Some("01J"));
    assert_eq!(first_str(&who, "missing"), None);
}

// contract: API-013 (a person applies a bundle the run folder holds: on a hosted runner that
// folder is under a home directory the person cannot enter)
#[test]
fn a_bundle_a_person_applies_is_copied_where_any_user_can_read_it() {
    use std::os::unix::fs::PermissionsExt as _;
    let base = std::env::temp_dir().join(format!("fort-e2e-readable-{}", std::process::id()));
    let (src, root) = (base.join("run/enforcement/bundle-x"), base.join("shared"));
    std::fs::create_dir_all(src.join("projects/e2e")).unwrap();
    std::fs::write(src.join("fort.yaml"), "one").unwrap();
    std::fs::write(src.join("projects/e2e/project.yaml"), "two").unwrap();
    // The source is private to its owner, as a home directory is.
    std::fs::set_permissions(&src, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::set_permissions(
        src.join("fort.yaml"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let copy = readable_copy(src.to_str().unwrap(), &root).unwrap();
    let copy = std::path::Path::new(&copy);
    assert!(copy.starts_with(&root) && copy != src);
    assert_eq!(
        std::fs::read_to_string(copy.join("fort.yaml")).unwrap(),
        "one"
    );
    assert_eq!(
        std::fs::read_to_string(copy.join("projects/e2e/project.yaml")).unwrap(),
        "two"
    );
    let mode = |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode();
    for dir in [&root, copy, &copy.join("projects/e2e")] {
        assert_eq!(
            mode(dir) & 0o005,
            0o005,
            "{}: readable and enterable",
            dir.display()
        );
    }
    assert_eq!(
        mode(&copy.join("fort.yaml")) & 0o004,
        0o004,
        "files are readable"
    );
    // A second call has the source's present content, not the first copy's.
    std::fs::write(src.join("fort.yaml"), "three").unwrap();
    let again = readable_copy(src.to_str().unwrap(), &root).unwrap();
    assert_eq!(std::path::Path::new(&again), copy);
    assert_eq!(
        std::fs::read_to_string(copy.join("fort.yaml")).unwrap(),
        "three"
    );
    let _ = std::fs::remove_dir_all(&base);
}
