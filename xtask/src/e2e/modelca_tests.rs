//! The model CA's `openssl` command, the derived supervisor image's Dockerfile and its record.

use std::path::Path;

use super::{
    BUNDLE, Derived, MARKER, RUN_DIR, Verified, add, check_config, check_layers, cleanup,
    config_doc, dockerfile, last_layer_path, openssl_args, parse_listing, record, stage, wanted,
};

const BASE: &str = "ghcr.io/nvidia/openshell/supervisor@sha256:abababababababababababababababababababababababababababababababab";

#[test]
fn the_ca_is_made_without_a_passphrase_and_for_two_days() {
    let args = openssl_args(Path::new("/run/m/ca.key"), Path::new("/run/m/ca.pem"));
    assert!(args.contains(&"-nodes".to_owned()));
    assert!(args.windows(2).any(|w| w == ["-days", "2"]));
    assert!(args.windows(2).any(|w| w == ["-keyout", "/run/m/ca.key"]));
    assert!(args.windows(2).any(|w| w == ["-out", "/run/m/ca.pem"]));
    assert!(
        args.iter()
            .any(|a| a == "basicConstraints=critical,CA:TRUE")
    );
}

#[test]
fn the_derived_supervisor_is_the_pinned_one_plus_the_ca_in_its_bundle_and_nothing_else() {
    let text = dockerfile(BASE);
    // The base is the pinned reference, used for the bundle's source and as the final image.
    assert_eq!(text.matches(BASE).count(), 2, "{text}");
    let steps: Vec<&str> = text.lines().filter(|l| !l.starts_with("FROM")).collect();
    assert_eq!(
        steps,
        [
            "COPY --from=supervisor /etc/ssl/certs/ca-certificates.crt /bundle.crt",
            "COPY ca.pem /ca.pem",
            "RUN cat /ca.pem >> /bundle.crt",
            "COPY --from=merge /bundle.crt /etc/ssl/certs/ca-certificates.crt",
        ],
        "one certificate appended to the base's bundle, copied back over it: no other change"
    );
    assert!(text.contains(BUNDLE));
    // The last stage is the base itself: its entrypoint, user and environment are unchanged.
    assert!(
        text.lines()
            .rev()
            .nth(1)
            .unwrap()
            .starts_with("FROM ghcr.io/nvidia")
    );
}

#[test]
fn a_suite_without_a_marker_gets_no_ca_and_a_bad_marker_is_an_error() {
    let dir = std::env::temp_dir().join(format!("fort-modelca-{}", std::process::id()));
    let (root, run) = (dir.join("root"), dir.join("run"));
    std::fs::create_dir_all(root.join("tests/e2e/plain")).unwrap();
    std::fs::create_dir_all(root.join(format!("tests/e2e/dirmarker/{MARKER}"))).unwrap();
    std::fs::create_dir_all(&run).unwrap();
    assert!(!wanted(&root, "plain").unwrap());
    assert_eq!(stage(&root, &run, "plain", BASE).unwrap(), None);
    assert!(!run.join("model-ca").exists(), "no marker, no CA");
    assert!(
        stage(&root, &run, "dirmarker", BASE).is_err(),
        "a directory is not a marker"
    );
    std::fs::write(root.join(format!("tests/e2e/plain/{MARKER}")), "").unwrap();
    assert!(wanted(&root, "plain").unwrap());
    let _ = std::fs::remove_dir_all(&dir);
}

/// A manifest that pins the supervisor to [`BASE`].
fn manifest() -> toml::Table {
    format!("[openshell.images]\nsupervisor = \"{BASE}\"\n")
        .parse()
        .unwrap()
}

fn ids(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("sha256:{i:064x}")).collect()
}

/// Layer entries from names: a trailing `/` is a directory, anything else a regular file.
fn lines(names: &[&str]) -> Vec<(char, String)> {
    names
        .iter()
        .map(|n| (if n.ends_with('/') { 'd' } else { '-' }, (*n).to_owned()))
        .collect()
}

#[test]
fn the_derived_image_is_the_base_plus_one_layer_that_holds_only_the_bundle() {
    let (base, mut derived) = (ids(3), ids(3));
    derived.push("sha256:ffff".to_owned());
    let bundle = "etc/ssl/certs/ca-certificates.crt";
    let entries = lines(&["etc/", "etc/ssl/", "etc/ssl/certs/", bundle]);
    let v = check_layers(&base, &derived, &entries).unwrap();
    assert_eq!((v.base_layers, v.derived_layers), (3, 4));
    assert_eq!(v.extra_layer, "sha256:ffff");
    assert_eq!(v.files, [bundle]);
    assert!(v.ca_layer);
    // The same with `./` names.
    assert!(
        check_layers(
            &base,
            &derived,
            &lines(&["./etc/", "./etc/ssl/certs/ca-certificates.crt"])
        )
        .is_ok()
    );
}

#[test]
fn any_other_derived_image_is_refused() {
    let base = ids(3);
    let with_extra = |n: usize| {
        let mut d = ids(3);
        d.extend((0..n).map(|i| format!("sha256:{:064x}", 100 + i)));
        d
    };
    let ok = lines(&["etc/ssl/certs/ca-certificates.crt"]);
    // Two extra layers, or none.
    assert!(check_layers(&base, &with_extra(2), &ok).is_err());
    assert!(check_layers(&base, &with_extra(0), &ok).is_err());
    // A different base layer underneath.
    let mut changed = with_extra(1);
    changed[1] = "sha256:other".to_owned();
    assert!(check_layers(&base, &changed, &ok).is_err());
    // The extra layer also changes another file, or a directory that is not a parent of the
    // bundle, or lacks the bundle, or has it twice.
    let derived = with_extra(1);
    let other = lines(&["etc/ssl/certs/ca-certificates.crt", "usr/bin/supervisor"]);
    assert!(check_layers(&base, &derived, &other).is_err());
    let dir = lines(&["usr/", "etc/ssl/certs/ca-certificates.crt"]);
    assert!(check_layers(&base, &derived, &dir).is_err());
    assert!(check_layers(&base, &derived, &lines(&["etc/", "etc/ssl/"])).is_err());
    let twice = lines(&[
        "etc/ssl/certs/ca-certificates.crt",
        "./etc/ssl/certs/ca-certificates.crt",
    ]);
    assert!(check_layers(&base, &derived, &twice).is_err());
}

#[test]
fn the_last_layer_is_read_from_the_saved_manifest() {
    let manifest = br#"[{"Config":"c.json","Layers":["blobs/sha256/aa","blobs/sha256/bb"]}]"#;
    assert_eq!(last_layer_path(manifest).unwrap(), "blobs/sha256/bb");
    assert!(last_layer_path(b"[{\"Layers\":[]}]").is_err());
    assert!(last_layer_path(b"not json").is_err());
}

#[test]
fn the_ca_key_and_the_build_context_are_removed_at_the_end_of_a_run() {
    let dir = std::env::temp_dir().join(format!("fort-modelca-clean-{}", std::process::id()));
    let ca = dir.join(RUN_DIR);
    std::fs::create_dir_all(ca.join("supervisor")).unwrap();
    for f in ["ca.key", "ca.pem", "supervisor/Dockerfile"] {
        std::fs::write(ca.join(f), "x").unwrap();
    }
    cleanup(&dir);
    assert!(!ca.join("ca.key").exists() && !ca.join("supervisor").exists());
    assert!(ca.join("ca.pem").exists(), "the certificate stays");
    cleanup(&dir.join("absent"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_run_records_the_base_the_digest_the_pinned_reference_and_the_layer_check() {
    // contract: SEC-009 (the derived supervisor is recorded and selected by `@sha256:` reference)
    let dir = std::env::temp_dir().join(format!("fort-modelca-rec-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("images.json"),
        r#"{"images":{"agent":"sha256:aa"},"manifest_rewritten":false}"#,
    )
    .unwrap();
    let hex = "cd".repeat(32);
    let derived = Derived {
        base: BASE.to_owned(),
        digest: format!("sha256:{hex}"),
        image: format!("localhost/fort-e2e/supervisor@sha256:{hex}"),
        verified: Verified {
            base_layers: 3,
            derived_layers: 4,
            extra_layer: "sha256:ffff".to_owned(),
            files: vec!["etc/ssl/certs/ca-certificates.crt".to_owned()],
            ca_layer: true,
        },
    };
    record(&dir, Some(&derived), &manifest()).unwrap();
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("images.json")).unwrap()).unwrap();
    assert_eq!(doc["supervisor_derived"], true);
    assert_eq!(doc["supervisor_image"], derived.image, "the image that ran");
    assert_eq!(doc["supervisor_base"], BASE);
    assert!(
        doc["supervisor_base"]
            .as_str()
            .unwrap()
            .contains("@sha256:")
    );
    assert_eq!(doc["ca_layer"], true);
    let proof = &doc["supervisor_proof"];
    assert_eq!(proof["derived"], derived.digest);
    assert_eq!(proof["image"], derived.image);
    assert!(proof["image"].as_str().unwrap().contains("@sha256:"));
    assert_eq!(proof["base_layers"], 3);
    assert_eq!(proof["derived_layers"], 4);
    assert_eq!(proof["extra_layer"], "sha256:ffff");
    assert_eq!(
        proof["extra_layer_files"][0],
        "etc/ssl/certs/ca-certificates.crt"
    );
    assert_eq!(
        doc["manifest_rewritten"], false,
        "the manifest is never touched"
    );
    assert_eq!(doc["images"]["agent"], "sha256:aa", "the rest is kept");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_symlink_or_hardlink_in_the_extra_layer_is_refused() {
    let (base, mut derived) = (ids(2), ids(2));
    derived.push("sha256:ffff".to_owned());
    let bundle = "etc/ssl/certs/ca-certificates.crt".to_owned();
    for kind in ['l', 'h'] {
        let entries = [('d', "etc/ssl/certs/".to_owned()), (kind, bundle.clone())];
        assert!(check_layers(&base, &derived, &entries).is_err(), "{kind}");
    }
    let elsewhere = [('-', bundle.clone()), ('l', "usr/bin/x".to_owned())];
    assert!(check_layers(&base, &derived, &elsewhere).is_err());
    // A regular file at the bundle's path passes.
    assert!(check_layers(&base, &derived, &[('-', bundle)]).is_ok());
}

#[test]
fn a_tar_listing_gives_types_and_paths_without_link_targets() {
    let listing = "\
drwxr-xr-x 0/0               0 2026-11-19 07:00 etc/ssl/certs/
-rw-r--r-- 0/0          211234 2026-11-19 07:00 etc/ssl/certs/ca-certificates.crt
lrwxrwxrwx 0/0               0 2026-11-19 07:00 etc/ssl/cert.pem -> certs/ca-certificates.crt
hrw-r--r-- 0/0               0 2026-11-19 07:00 etc/b link to etc/a
";
    assert_eq!(
        parse_listing(listing).unwrap(),
        [
            ('d', "etc/ssl/certs/".to_owned()),
            ('-', "etc/ssl/certs/ca-certificates.crt".to_owned()),
            ('l', "etc/ssl/cert.pem".to_owned()),
            ('h', "etc/b".to_owned()),
        ]
    );
}

#[test]
fn a_derived_image_with_another_configuration_is_refused() {
    let base = serde_json::json!({
        "config": {"Env": ["A=1"], "Entrypoint": ["/supervisor"], "User": "0", "Cmd": null},
        "os": "linux",
        "arch": "amd64",
    });
    assert!(check_config(&base, &base.clone()).is_ok());
    for (what, edit) in [
        (
            "ENV",
            serde_json::json!({"config": {"Env": ["A=1", "B=2"]}}),
        ),
        (
            "ENTRYPOINT",
            serde_json::json!({"config": {"Entrypoint": ["/bin/sh"]}}),
        ),
        ("USER", serde_json::json!({"config": {"User": "1000"}})),
        ("platform", serde_json::json!({"arch": "arm64"})),
    ] {
        let mut derived = base.clone();
        for (k, v) in edit.as_object().unwrap() {
            match (derived.get_mut(k), v.as_object()) {
                (Some(old), Some(change)) if old.is_object() => {
                    for (ck, cv) in change {
                        old[ck] = cv.clone();
                    }
                }
                _ => derived[k] = v.clone(),
            }
        }
        assert!(check_config(&base, &derived).is_err(), "{what}");
    }
}

#[test]
fn a_listing_that_cannot_be_read_is_an_error() {
    // Too few fields, a name that is empty, and a link marker only matters for a link.
    assert!(parse_listing("-rw-r--r-- 0/0 12 2026-11-19\n").is_err());
    assert!(parse_listing("-rw-r--r-- 0/0 12 2026-11-19 07:00\n").is_err());
    assert!(parse_listing("lrwxrwxrwx 0/0 0 2026-11-19 07:00\n").is_err());
    // An empty name is allowed for a directory only (the `./` root).
    assert_eq!(
        parse_listing("drwxr-xr-x 0/0 0 2026-11-19 07:00 ./\n").unwrap(),
        [('d', "./".to_owned())]
    );
    // ` -> ` in a regular file's name is part of the name, not a link target.
    assert_eq!(
        parse_listing("-rw-r--r-- 0/0 1 2026-11-19 07:00 etc/a -> b\n").unwrap(),
        [('-', "etc/a -> b".to_owned())]
    );
    // An unnamed non-directory fails the layer check too.
    let (base, mut derived) = (ids(1), ids(1));
    derived.push("sha256:ffff".to_owned());
    let nameless = [
        ('-', String::new()),
        ('-', "etc/ssl/certs/ca-certificates.crt".to_owned()),
    ];
    assert!(check_layers(&base, &derived, &nameless).is_err());
}

#[test]
fn the_inspect_output_is_read_without_the_builds_own_image_field() {
    let raw = r#"{"config":{"Hostname":"","Env":["PATH=/usr/bin"],"Image":"sha256:parent","Cmd":null,"User":"0"},"os":"linux","arch":"amd64"}
"#;
    let doc = config_doc(raw).unwrap();
    assert!(
        doc["config"].get("Image").is_none(),
        "the parent image is not compared"
    );
    assert_eq!(doc["config"]["Env"][0], "PATH=/usr/bin");
    assert_eq!(
        (doc["os"].as_str(), doc["arch"].as_str()),
        (Some("linux"), Some("amd64"))
    );
    // The same configuration built over another parent compares equal; another Env does not.
    let other_parent = raw.replace("sha256:parent", "sha256:other");
    assert!(check_config(&doc, &config_doc(&other_parent).unwrap()).is_ok());
    let other_env = raw.replace("PATH=/usr/bin", "PATH=/tmp");
    assert!(check_config(&doc, &config_doc(&other_env).unwrap()).is_err());
    // Output that holds nothing to compare is an error, not an empty match.
    assert!(config_doc("not json").is_err());
    assert!(config_doc(r#"{"os":"linux","arch":"amd64"}"#).is_err());
    assert!(config_doc(r#"{"config":null,"os":"linux","arch":"amd64"}"#).is_err());
    assert!(
        config_doc(r#"{"config":{},"os":"","arch":"amd64"}"#).is_ok(),
        "an empty os string is still a field"
    );
}

#[test]
fn a_run_that_derived_nothing_records_that_explicitly() {
    let dir = std::env::temp_dir().join(format!("fort-modelca-none-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("images.json"), r#"{"manifest_rewritten":false}"#).unwrap();
    record(&dir, None, &manifest()).unwrap();
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.join("images.json")).unwrap()).unwrap();
    assert_eq!(
        doc["supervisor_derived"], false,
        "a missing record would be refused"
    );
    assert!(doc.get("supervisor_base").is_none() && doc.get("ca_layer").is_none());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_marked_suite_whose_manifest_has_no_pinned_supervisor_fails_before_the_ca_is_made() {
    let root = std::env::temp_dir().join(format!("fort-modelca-pin-{}", std::process::id()));
    let run = root.join("run");
    std::fs::create_dir_all(root.join("tests/e2e/marked")).unwrap();
    std::fs::write(root.join(format!("tests/e2e/marked/{MARKER}")), "").unwrap();
    let mut locals = std::collections::BTreeMap::new();
    for manifest in [
        "",
        "[openshell.images]\nsupervisor = \"ghcr.io/nvidia/openshell/supervisor:latest\"\n",
        "[openshell.images]\nsupervisor = \"ghcr.io/nvidia/openshell/supervisor@sha256:abc\"\n",
    ] {
        let table: toml::Table = manifest.parse().unwrap();
        let err = add(&root, &run, "marked", &table, &mut locals).unwrap_err();
        assert!(err.to_string().contains("supervisor"), "{err}");
    }
    assert!(!run.join(RUN_DIR).exists(), "no CA was made");
    assert!(locals.is_empty());
    // A suite without the marker needs no pin.
    let none = add(&root, &run, "plain", &toml::Table::new(), &mut locals).unwrap();
    assert!(none.is_none());
    let _ = std::fs::remove_dir_all(&root);
}
