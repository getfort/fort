//! The container DNS probes ask prohibited names the stub must record (contract: ARC-006).

use super::{after_install, before_install, query_printf};
use crate::selftest::{Expect, is_probe_name, post_install, pre_install, query_script};

const IMAGE: &str = "nvcr.io/nvidia/base/ubuntu@sha256:1";

#[test]
fn a_query_is_encoded_label_by_label() {
    assert_eq!(
        query_printf("a.bc"),
        "\\x12\\x34\\x01\\x00\\x00\\x01\\x00\\x00\\x00\\x00\\x00\\x00\\x01a\\x02bc\\x00\\x00\\x01\\x00\\x01"
    );
    // The same packet the host probes send (Python's `query_script` builds it byte by byte).
    let script = query_script("1.1.1.1", "a.bc", false);
    assert!(script.contains("'a.bc'.split('.')"));
}

#[test]
fn every_container_dns_path_asks_a_prohibited_name_and_needs_its_record() {
    // contract: ARC-006
    let mut all = before_install(IMAGE);
    all.extend(after_install(IMAGE));
    let labels: Vec<&str> = all.iter().map(|p| p.label.as_str()).collect();
    for path in [
        "lookup from a container on docker0",
        "direct DNS query from a container on bridge",
        "embedded-resolver lookup from a container on a user-defined bridge",
        "direct DNS query from a container on a user-defined bridge",
        "direct DNS query from a container on fort-tools",
        "embedded-resolver lookup from a container on fort-tools",
    ] {
        assert!(
            labels.iter().any(|l| l.ends_with(path)),
            "{path}: {labels:?}"
        );
    }
    for p in &all {
        let Expect::Name(asked) = &p.expect else {
            panic!("{} must require the stub's record of its name", p.label);
        };
        assert!(is_probe_name(asked), "{asked}");
    }
    // Each asks its own name, so one record can't satisfy two probes.
    let mut names: Vec<_> = all
        .iter()
        .filter_map(|p| match &p.expect {
            Expect::Name(n) => Some(n.clone()),
            _ => None,
        })
        .collect();
    names.sort();
    names.dedup();
    assert_eq!(names.len(), all.len());
    // They are part of the self-test before and after the install.
    let pre: Vec<String> = pre_install(IMAGE, 10)
        .into_iter()
        .map(|p| p.label)
        .collect();
    let post: Vec<String> = post_install(IMAGE, 990, 991)
        .into_iter()
        .map(|p| p.label)
        .collect();
    for p in before_install(IMAGE) {
        assert!(pre.contains(&p.label), "{}", p.label);
    }
    for p in after_install(IMAGE) {
        assert!(post.contains(&p.label), "{}", p.label);
    }
}

#[test]
fn the_throwaway_bridge_is_always_removed() {
    let p = super::container_on_new_bridge(IMAGE, "x", false);
    let script = p.argv.last().unwrap();
    assert!(script.contains("docker network create"));
    assert!(script.contains("trap 'docker network rm"), "{script}");
    assert!(script.contains(" EXIT"));
}
