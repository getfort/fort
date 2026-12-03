//! A poll can clear only the cause whose observation stayed current.
use super::*;

fn info(governed: bool) -> RuntimeInfo {
    RuntimeInfo {
        runtime: "openshell",
        version: "0.1.5".to_owned(),
        compute_driver: "docker".to_owned(),
        extensions: vec![],
        governed,
        missing: if governed {
            vec![]
        } else {
            vec!["fort".to_owned()]
        },
    }
}

#[test]
fn rtm_010_old_poll_cannot_clear_newer_global_sighting() {
    // contract: RTM-010
    let mut state = State::new();
    let old = state.poll_epoch();
    state.global_sighting();
    state.finish_poll(old, &Ok(info(true)), &Ok(false));
    assert_eq!(state.snapshot.global_policy_active, Some(true));
}

#[test]
fn rtm_007_old_positive_info_cannot_clear_newer_loss() {
    // contract: RTM-007
    let mut state = State::new();
    let old = state.poll_epoch();
    state.info(&Ok(info(false)));
    state.finish_poll(old, &Ok(info(true)), &Ok(false));
    assert!(state.loss);
    assert!(!state.snapshot.governed);
    assert_eq!(
        state.snapshot.global_policy_active,
        Some(false),
        "independent fresh global absence is still knowledge"
    );
}

#[test]
fn enf_011_known_negative_info_can_complete_knowledge_without_allowing() {
    // contract: ENF-011
    let mut state = State::new();
    let epoch = state.poll_epoch();
    let answer = Ok(info(false));
    state.info(&answer);
    state.finish_poll(epoch, &answer, &Ok(false));
    assert!(state.known(), "known restrictive is different from unknown");
    assert!(state.loss);
    assert!(!state.snapshot.governed);
}

#[test]
fn rtm_010_repeated_positive_sighting_invalidates_an_older_false_poll() {
    // contract: RTM-010
    let mut state = State::new();
    state.global_sighting();
    let old = state.poll_epoch();
    state.global_sighting();
    state.finish_poll(old, &Ok(info(true)), &Ok(false));
    assert_eq!(state.snapshot.global_policy_active, Some(true));
    assert_eq!(
        state.pending.len(),
        1,
        "deduplicate the edge, never its observation epoch"
    );
}

fn kinds(state: &State) -> Vec<&'static str> {
    state
        .pending
        .iter()
        .map(|(_, b)| match b {
            EntryBody::RuntimeConnected(_) => "connected",
            EntryBody::RuntimeDisconnected(_) => "disconnected",
            EntryBody::RuntimeNotGoverned(_) => "not_governed",
            EntryBody::GlobalPolicyDetected(_) => "detected",
            EntryBody::GlobalPolicyCleared(_) => "cleared",
            _ => "other",
        })
        .collect()
}

fn unavailable() -> RuntimeError {
    RuntimeError::Unavailable {
        retry_after: std::time::Duration::ZERO,
    }
}

#[test]
fn rtm_007_first_answer_is_a_connected_edge_before_its_not_governed_edge() {
    // contract: RTM-007
    let mut state = State::new();
    state.info(&Ok(info(false)));
    assert_eq!(kinds(&state), ["connected", "not_governed"]);
    assert_eq!(
        state.link_counts(),
        (1, 0),
        "the first connect is no reconnect"
    );
    state.info(&Ok(info(false)));
    assert_eq!(
        kinds(&state).len(),
        2,
        "the same answer again queues nothing"
    );
}

#[test]
fn rtm_010_link_edges_follow_the_info_answers_and_count_reconnects() {
    // contract: RTM-010
    let mut state = State::new();
    state.info(&Ok(info(true)));
    state.info(&Err(unavailable()));
    state.info(&Err(RuntimeError::Timeout));
    state.info(&Ok(info(true)));
    assert_eq!(kinds(&state), ["connected", "disconnected", "connected"]);
    assert_eq!(state.link_counts(), (2, 1));
    let EntryBody::RuntimeDisconnected(d) = &state.pending[1].1 else {
        panic!("disconnected");
    };
    assert_eq!(
        d.error_code, "unavailable",
        "a change of tag while down is no new edge"
    );
}

#[test]
fn enf_011_a_write_refusal_flips_connected_but_makes_no_edge() {
    // contract: ENF-011
    let mut state = State::new();
    state.info(&Ok(info(true)));
    state.unknown();
    assert!(!state.snapshot.connected);
    assert_eq!(kinds(&state), ["connected"]);
    assert_eq!(state.link_counts(), (1, 0));
    state.info(&Ok(info(true)));
    assert_eq!(
        kinds(&state),
        ["connected"],
        "the reported link never went down"
    );
}

#[test]
fn rtm_010_the_disconnect_tag_is_fixed_and_never_carries_error_text() {
    // contract: RTM-010
    let secret = "token=s3cr3t".to_owned();
    let all = [
        (unavailable(), "unavailable"),
        (
            RuntimeError::Rejected {
                reason: fort_core::runtime::RejectReason {
                    code: "INVALID_ARGUMENT".to_owned(),
                    message: secret.clone(),
                },
            },
            "rejected",
        ),
        (
            RuntimeError::Denied {
                reason: secret.clone(),
            },
            "denied",
        ),
        (RuntimeError::NotFound, "not_found"),
        (RuntimeError::AlreadyExists, "already_exists"),
        (RuntimeError::Conflict, "conflict"),
        (RuntimeError::Timeout, "timeout"),
        (
            RuntimeError::NotGoverned {
                missing: vec![secret.clone()],
            },
            "not_governed",
        ),
        (
            RuntimeError::Protocol {
                detail: secret.clone(),
            },
            "protocol",
        ),
        (
            RuntimeError::NotImplemented { what: "x" },
            "not_implemented",
        ),
    ];
    for (err, want) in all {
        let mut state = State::new();
        state.info(&Err(err));
        let EntryBody::RuntimeDisconnected(d) = &state.pending[0].1 else {
            panic!("disconnected");
        };
        assert_eq!(d.error_code, want);
        assert!(!d.error_code.contains("s3cr3t"));
    }
}

#[test]
fn enf_011_only_the_restriction_edges_gate_admission() {
    // contract: ENF-011
    let mut state = State::new();
    state.info(&Ok(info(true)));
    assert!(
        !state.gating_pending(),
        "a connected edge never holds admission"
    );
    state.info(&Err(unavailable()));
    assert!(!state.gating_pending());
    state.info(&Ok(info(false)));
    assert!(state.gating_pending(), "not_governed does");
    assert!(state.edge_pending(edges::EdgeKind::Governance));
    assert!(!state.edge_pending(edges::EdgeKind::Global));
}

#[test]
fn enf_011_an_oversized_answer_is_queued_bounded_and_sealable() {
    // contract: ENF-011
    let mut huge = info(false);
    huge.version = "v".repeat(10_000);
    huge.missing = (0..1_000)
        .map(|i| format!("{i}{}", "m".repeat(500)))
        .collect();
    let mut state = State::new();
    state.info(&Ok(huge));
    let EntryBody::RuntimeConnected(c) = &state.pending[0].1 else {
        panic!("connected");
    };
    assert!(c.gateway_version.len() <= 128);
    let EntryBody::RuntimeNotGoverned(n) = &state.pending[1].1 else {
        panic!("not_governed");
    };
    assert!(n.missing.len() <= 64 && n.missing.iter().all(|m| m.len() <= 128));
    assert!(!state.overflow);
}

#[test]
fn enf_011_a_body_that_cannot_be_sealed_falls_back_to_its_own_kind() {
    // contract: ENF-011
    use fort_core::ledger::payload::RuntimeConnected;
    let body = EntryBody::RuntimeConnected(RuntimeConnected {
        gateway_version: "v".repeat(1_000_000),
        extensions: vec![],
    });
    let sealed = edges::sealed(body).expect("a fallback of the same kind");
    let EntryBody::RuntimeConnected(c) = sealed else {
        panic!("the kind is kept");
    };
    assert!(c.gateway_version.is_empty());
}
