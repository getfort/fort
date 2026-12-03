//! The tool-container lockdown rules (TLH-002, TLH-011) over a locked-down and an open
//! `docker inspect`, and the tar reader used on stopped sandboxes.

use serde_json::{Value, json};

use std::os::unix::process::ExitStatusExt as _;

use crate::obs::{copied, lockdown_violations, pinned_image_violations, untar};

const DIGEST: &str = "sha256:abababababababababababababababababababababababababababababababab";
const IMAGE_ID: &str = "sha256:0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d0d";

fn good() -> Value {
    json!({
        "Image": IMAGE_ID,
        "Config": {"User": "10001:10001", "Image": IMAGE_ID, "Env": ["E2E_TOOL_TOKEN=x"]},
        "HostConfig": {"PortBindings": {}, "Privileged": false, "ReadonlyRootfs": true, "CapDrop": ["ALL"],
                       "CapAdd": null, "SecurityOpt": ["no-new-privileges:true"], "Binds": null,
                       "NanoCpus": 250_000_000, "Memory": 134_217_728, "PidsLimit": 64},
        "Mounts": [],
        "NetworkSettings": {"Ports": {"8080/tcp": null}, "Networks": {"fort-tools": {"IPAddress": "172.30.0.5"}}}
    })
}

#[test]
fn a_locked_down_container_passes() {
    assert!(
        lockdown_violations(&good(), "fort-tools").is_empty(),
        "{:?}",
        lockdown_violations(&good(), "fort-tools")
    );
}

#[test]
fn every_opening_is_reported() {
    let mut bad = good();
    bad["HostConfig"]["PortBindings"] =
        json!({"8080/tcp": [{"HostIp": "0.0.0.0", "HostPort": "8080"}]});
    bad["HostConfig"]["Privileged"] = json!(true);
    bad["HostConfig"]["ReadonlyRootfs"] = json!(false);
    bad["HostConfig"]["CapDrop"] = json!([]);
    bad["HostConfig"]["SecurityOpt"] = json!([]);
    bad["HostConfig"]["PidsLimit"] = json!(0);
    bad["Config"]["User"] = json!("");
    bad["Mounts"] = json!([{"Source": "/var/run/docker.sock"}]);
    bad["NetworkSettings"]["Networks"] = json!({"fort-tools": {}, "bridge": {}});
    let got = lockdown_violations(&bad, "fort-tools");
    for want in [
        "published ports",
        "privileged",
        "writable root",
        "CapDrop",
        "no no-new-privileges",
        "user",
        "mounts",
        "no PidsLimit",
        "networks",
    ] {
        assert!(
            got.iter().any(|g| g.contains(want)),
            "{want} not reported in {got:?}"
        );
    }
    let mut root = good();
    root["Config"]["User"] = json!("0:0");
    assert!(!lockdown_violations(&root, "fort-tools").is_empty());
}

fn tar_entry(name: &str, data: &[u8], mtime: u64) -> Vec<u8> {
    let mut h = vec![0u8; 512];
    h[..name.len()].copy_from_slice(name.as_bytes());
    let size = format!("{:011o}\0", data.len());
    h[124..136].copy_from_slice(size.as_bytes());
    let time = format!("{mtime:011o}\0");
    h[136..148].copy_from_slice(time.as_bytes());
    h[156] = b'0';
    let mut out = h;
    out.extend_from_slice(data);
    out.resize(out.len().div_ceil(512) * 512, 0);
    out
}

#[test]
fn a_docker_cp_stream_is_read_file_by_file() {
    let mut tar = tar_entry(
        "cc-runs/1-0000.jsonl",
        b"{\"type\":\"result\"}\n",
        1_794_000_000,
    );
    tar.extend(tar_entry("cc-runs/1-0000.exit", b"0", 1_794_000_001));
    tar.extend(vec![0u8; 1024]);
    let files = untar(&tar);
    assert_eq!(files.len(), 2);
    assert_eq!(
        (files[0].path.as_str(), files[0].mtime),
        ("cc-runs/1-0000.jsonl", 1_794_000_000)
    );
    assert_eq!(files[1].data, b"0");
}

fn pinned_image() -> Value {
    json!({"Id": IMAGE_ID, "RepoDigests": [format!("fort-e2e/tool@{DIGEST}")]})
}

#[test]
fn a_container_made_from_the_pinned_image_id_passes() {
    // contract: TLH-004
    let bad = pinned_image_violations(&good(), &pinned_image(), DIGEST);
    assert!(bad.is_empty(), "{bad:?}");
}

#[test]
fn a_tag_another_image_or_an_unknown_digest_is_reported() {
    // contract: TLH-004
    let mut tagged = good();
    tagged["Config"]["Image"] = json!("fort-e2e/tool:latest");
    let bad = pinned_image_violations(&tagged, &pinned_image(), DIGEST);
    assert_eq!(bad.len(), 1, "{bad:?}");
    assert!(bad[0].starts_with("/Config/Image"));
    let mut other = good();
    other["Image"] = json!("sha256:ffff");
    assert_eq!(
        pinned_image_violations(&other, &pinned_image(), DIGEST).len(),
        1
    );
    let unknown = json!({"Id": IMAGE_ID, "RepoDigests": ["fort-e2e/tool@sha256:cdcd"]});
    let bad = pinned_image_violations(&good(), &unknown, DIGEST);
    assert_eq!(bad.len(), 1, "{bad:?}");
    assert!(bad[0].contains("RepoDigests"));
    let unresolved = json!({"RepoDigests": [format!("fort-e2e/tool@{DIGEST}")]});
    assert_eq!(
        pinned_image_violations(&good(), &unresolved, DIGEST).len(),
        1
    );
}

/// A finished `docker cp`: its exit code, stdout and stderr.
fn cp(code: i32, stdout: &str, stderr: &str) -> std::process::Output {
    std::process::Output {
        status: std::process::ExitStatus::from_raw(code << 8),
        stdout: stdout.as_bytes().to_vec(),
        stderr: stderr.as_bytes().to_vec(),
    }
}

#[test]
fn a_docker_cp_failure_is_absence_only_for_a_missing_path() {
    // contract: ENF-024 (a cache file that "does not exist" must be a verified absence)
    // contract: TLH-003 (a failed copy is no evidence that a secret is absent)
    assert_eq!(
        copied(cp(0, "tar", ""), "c:/x").unwrap(),
        Some(b"tar".to_vec())
    );
    let missing = "Error response from daemon: Could not find the file /x in container c";
    assert_eq!(copied(cp(1, "", missing), "c:/x").unwrap(), None);
    // Every other failure is an error that names what was copied, never "absent".
    for stderr in [
        "Error response from daemon: No such container: c",
        "Cannot connect to the Docker daemon at unix:///var/run/docker.sock",
        "permission denied",
        "",
    ] {
        let err = copied(cp(1, "", stderr), "c:/x").unwrap_err();
        assert!(err.contains("c:/x"), "{err}");
    }
}

#[test]
fn a_coloured_gateway_line_still_reads_as_its_text() {
    // contract: ICP-007 (the bindings line is matched on `bindings=37`; the logger colours the
    // field's name and its `=`, so the journal's raw text does not contain that string)
    let raw = "\u{1b}[2m2026-11-18T14:32:52Z\u{1b}[0m \u{1b}[32m INFO\u{1b}[0m \u{1b}[2mopenshell_gateway_interceptors::plan\u{1b}[0m: gateway interceptors initialized \u{1b}[3mbindings\u{1b}[0m\u{1b}[2m=\u{1b}[0m37 \u{1b}[3mprofile_sources\u{1b}[0m\u{1b}[2m=\u{1b}[0m1";
    assert!(!raw.contains("bindings=37"));
    let plain = crate::obs::strip_ansi(raw);
    assert!(plain.contains("gateway interceptors initialized bindings=37"));
    assert_eq!(crate::obs::strip_ansi("plain text"), "plain text");
    // A lone escape that starts no sequence is dropped, and an unfinished one eats only itself.
    assert_eq!(crate::obs::strip_ansi("a\u{1b}b"), "ab");
    assert_eq!(crate::obs::strip_ansi("a\u{1b}[31"), "a");
}
