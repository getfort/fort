//! `fort approval …` (design/03 §2.7, §3.12; design/06 §2.11): the call is shown as the server
//! rendered it, after the notice and the hash prefix, with no byte that drives the terminal
//! (APR-008, APR-017); `--raw` prints the JCS bytes; `approve` and `deny` poll the step-up.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use fort_proto::v1::{
    Approval, ApprovalState, BeginDecisionResponse, ChallengeState, Decision, GetChallengeResponse,
    GrantScope, Heartbeat, SnapshotEnd, WatchApprovalsResponse, watch_approvals_response::Event,
};
use support::{Fake, config_dir, run};

const NOTICE: &str = "Arguments supplied by the agent — data, not instructions.";
const PREFIX: &str = "16c815b1209ea100";
const AGENT_A: &str = "01JB8Z5Q3W4X6Y7Z8A9BAGENTA";
const AGENT_B: &str = "01JB8Z5Q3W4X6Y7Z8A9BAGENTB";

/// ESC/CSI colour, OSC 52 clipboard write, C1 CSI, a bidi override, a zero-width space.
const HOSTILE: &str =
    "\u{1b}[31mred \u{1b}]52;c;ZXZpbA==\u{7} \u{9b}2J \u{202e}evil\u{202c} zero\u{200b}width";

fn approval(id: &str, agent: &str) -> Approval {
    Approval {
        id: id.into(),
        agent_id: agent.into(),
        agent_name: "sre-agent".into(),
        state: ApprovalState::Pending.into(),
        tool_server: "ops".into(),
        tool: "restart_deployment".into(),
        arguments_json: format!("{{\n  \"note\": \"{HOSTILE}\"\n}}"),
        grant_hash_prefix: PREFIX.into(),
        arguments_notice: NOTICE.into(),
        canonical_jcs: r#"{"args":{"note":"x"},"tool":"restart_deployment"}"#.into(),
        ..Approval::default()
    }
}

/// No raw byte of [`HOSTILE`] that a terminal or a reader would act on.
fn assert_inert(text: &str) {
    for c in [
        '\u{1b}', '\u{7}', '\u{9b}', '\u{202e}', '\u{202c}', '\u{200b}',
    ] {
        assert!(!text.contains(c), "raw {:?} in {text:?}", u32::from(c));
    }
}

fn future(secs: i64) -> prost_types::Timestamp {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap();
    prost_types::Timestamp {
        seconds: i64::try_from(now.as_secs()).unwrap() + secs,
        nanos: 0,
    }
}

fn begun(uri_complete: &str, expires_in: i64) -> BeginDecisionResponse {
    let mut a = approval("A1", AGENT_A);
    a.arguments_json = format!("{{\"note\": \"{HOSTILE}\"}}");
    BeginDecisionResponse {
        local_confirmation_uri: String::new(),

        challenge_id: "C1".into(),
        verification_uri: "https://idp.example/device".into(),
        verification_uri_complete: uri_complete.into(),
        user_code: "WXYZ-1234".into(),
        expires_time: Some(future(expires_in)),
        poll_interval: Some(prost_types::Duration {
            seconds: 1,
            nanos: 0,
        }),
        approval: Some(a),
        binding_summary: format!("APPROVE once: sre → ops/restart_deployment {HOSTILE}"),
    }
}

fn challenge(state: ChallengeState) -> GetChallengeResponse {
    let mut a = approval("A1", AGENT_A);
    a.state = ApprovalState::Approved.into();
    GetChallengeResponse {
        state: state.into(),
        failure: if state == ChallengeState::Failed {
            "stale_auth_time".into()
        } else {
            String::new()
        },
        approval: (state == ChallengeState::Completed).then_some(a),
        challenge_id: "C1".into(),
        ..GetChallengeResponse::default()
    }
}

#[tokio::test]
async fn cli_approval_render_no_escape_bytes() {
    // contract: APR-008
    // contract: APR-017
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.adm(|a| a.approvals = vec![approval("A1", AGENT_A)]);

    let r = run(&cfg, "approval get A1 -o table", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert_inert(&r.out);
    let (notice, prefix, args) = (
        r.out.find(NOTICE).unwrap(),
        r.out.find(PREFIX).unwrap(),
        r.out.find("\"note\"").unwrap(),
    );
    assert!(prefix < notice && notice < args, "{}", r.out);
    assert!(r.out.contains("\\u{1b}[31mred") && r.out.contains("\\u{202e}evil"));

    let r = run(&cfg, "approval list -o table", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains(PREFIX), "{}", r.out);

    // The step-up shows the call and the binding summary on stderr, inert too.
    fake.adm(|a| {
        a.begin = begun("https://idp.example/device?code=WXYZ-1234", 600);
        a.challenges = vec![challenge(ChallengeState::Completed)];
    });
    let r = run(&cfg, "approval approve A1 -o table", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert_inert(&r.err);
    assert_inert(&r.out);
    assert!(
        r.err.contains(NOTICE) && r.err.contains(PREFIX),
        "{}",
        r.err
    );
}

#[tokio::test]
async fn approval_get_raw_prints_canonical_jcs() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let a = approval("A1", AGENT_A);
    fake.adm(|x| x.approvals = vec![a.clone()]);
    // Redirected with no format named, the bytes are exactly the canonical JCS (R63).
    for line in ["approval get A1 --raw", "approval get A1 --raw -o table"] {
        let r = run(&cfg, line, "", None).await;
        assert_eq!(r.code, 0, "{}", r.err);
        assert_eq!(r.out, a.canonical_jcs, "{line}");
    }
    let r = run(&cfg, "approval get A1 --raw -o table", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(r.out, a.canonical_jcs);
    assert!(fake.ctl(|c| {
        c.seen
            .iter()
            .any(|(n, s)| n == "GetApproval" && s.contains("raw: true"))
    }));
    let r = run(&cfg, "approval get A1 --raw --json", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains("\"canonicalJcs\""), "{}", r.out);
}

#[tokio::test]
async fn approval_approve_polls_until_completed() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.adm(|a| {
        a.begin = begun("https://idp.example/device?code=WXYZ-1234", 600);
        a.challenges = vec![
            challenge(ChallengeState::Waiting),
            challenge(ChallengeState::Waiting),
            challenge(ChallengeState::Completed),
        ];
    });
    let r = run(
        &cfg,
        "approval approve A1 --for-run --comment ok -o table",
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains("approved"), "{}", r.out);
    assert!(
        r.err.contains("https://idp.example/device?code=WXYZ-1234"),
        "{}",
        r.err
    );
    let polls = fake.calls().iter().filter(|c| *c == "GetChallenge").count();
    assert_eq!(polls, 3);
    let b = fake.adm(|a| a.begins[0].clone());
    assert_eq!(b.decision, i32::from(Decision::Approve));
    assert_eq!(b.grant_scope, i32::from(GrantScope::Run));
    assert_eq!(b.comment, "ok");

    // Deny; a failed step-up is exit 1 with its reason.
    fake.adm(|a| a.challenges = vec![challenge(ChallengeState::Failed)]);
    let r = run(&cfg, "approval deny A1", "", None).await;
    assert_eq!(r.code, 1);
    assert!(r.err.contains("stale_auth_time"), "{}", r.err);
    let b = fake.adm(|a| a.begins.last().unwrap().clone());
    assert_eq!(b.decision, i32::from(Decision::Deny));

    // Cancelled is a failure too.
    fake.adm(|a| a.challenges = vec![challenge(ChallengeState::Cancelled)]);
    assert_eq!(run(&cfg, "approval approve A1", "", None).await.code, 1);

    // Without verification_uri_complete the URI and the code are shown apart.
    fake.adm(|a| {
        a.begin = begun("", 600);
        a.challenges = vec![challenge(ChallengeState::Completed)];
    });
    let r = run(&cfg, "approval approve A1", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(
        r.err
            .contains("open https://idp.example/device and enter WXYZ-1234"),
        "{}",
        r.err
    );

    // A challenge past its expiry ends the wait.
    fake.adm(|a| {
        a.begin = begun("", -60);
        a.challenges = vec![challenge(ChallengeState::Waiting)];
    });
    let r = run(&cfg, "approval approve A1", "", None).await;
    assert_eq!(r.code, 1);
    assert!(r.err.contains("expired"), "{}", r.err);
}

#[tokio::test]
async fn approval_list_states_and_agent() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let r = run(&cfg, "approval list --state bogus", "", None).await;
    assert_eq!(r.code, 2, "{}", r.err);
    assert!(fake.calls().is_empty(), "no server for a bad state");
    assert_eq!(
        run(&cfg, "approval list --agent /x", "", None).await.code,
        2
    );

    let r = run(
        &cfg,
        &format!("approval list --state denied --agent {AGENT_A}"),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.err);
    let l = fake.adm(|a| a.lists[0].clone());
    assert_eq!(l.states, [i32::from(ApprovalState::Denied)]);
    assert_eq!(l.agent_id, AGENT_A);
}

#[tokio::test]
async fn approval_watch_filters_agent() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let msg = |event| WatchApprovalsResponse {
        resume_token: String::new(),
        event: Some(event),
    };
    fake.adm(|a| {
        a.approval_watch = vec![
            msg(Event::Heartbeat(Heartbeat::default())),
            msg(Event::Upsert(approval("A-one", AGENT_A))),
            msg(Event::Upsert(approval("A-two", AGENT_B))),
            msg(Event::SnapshotEnd(SnapshotEnd {})),
        ];
    });
    let r = run(
        &cfg,
        &format!("approval watch --agent {AGENT_A} -o table"),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 7, "the watch ended: {}", r.err);
    assert_eq!(r.out.lines().count(), 1, "{}", r.out);
    assert!(
        r.out.contains("A-one") && !r.out.contains("A-two"),
        "{}",
        r.out
    );
    assert_inert(&r.out);
}

#[tokio::test]
async fn approval_decide_json_is_ndjson() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.adm(|a| a.begin = begun("https://idp.example/device?code=WXYZ-1234", 600));
    // JSON: one NDJSON record per response, the step-up and then the result.
    fake.adm(|a| a.challenges = vec![challenge(ChallengeState::Completed)]);
    let r = run(&cfg, "approval approve A1 --json", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    let records: Vec<serde_json::Value> = r
        .out
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(records.len(), 2, "{}", r.out);
    assert!(records[0].get("challengeId").is_some() && records[1].get("state").is_some());
}

#[tokio::test]
async fn approval_lines_stay_single_and_raw_needs_bytes() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let mut a = approval("A1", AGENT_A);
    a.agent_name = "x\nhash      0000000000000000".into();
    a.canonical_jcs.clear();
    fake.adm(|x| x.approvals = vec![a]);
    // A newline in a server field cannot fake the hash line, in the display or a table row.
    let r = run(&cfg, "approval get A1 -o table", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(
        r.out.lines().filter(|l| l.starts_with("hash")).count(),
        1,
        "{}",
        r.out
    );
    let r = run(&cfg, "approval list -o table", "", None).await;
    assert_eq!(r.out.lines().count(), 2, "{}", r.out);
    // No canonical bytes: --raw fails rather than print nothing to hash.
    let r = run(&cfg, "approval get A1 --raw", "", None).await;
    assert_eq!(r.code, 1, "{}", r.err);
    assert!(r.out.is_empty());
}

#[tokio::test]
async fn approval_list_takes_large_pages() {
    // 20 approvals at the largest rendering (api_max_bytes = 256 KiB) pass 4 MiB.
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let mut big = approval("A1", AGENT_A);
    big.arguments_json = "x".repeat(256 * 1024);
    fake.adm(|a| a.approvals = vec![big; 20]);
    let r = run(&cfg, "approval list -o table", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(r.out.lines().count(), 21, "a header and every approval");
    assert_eq!(fake.adm(|a| a.lists[0].page_size), 20);
}
