//! fortd's hardening (threat 33) and the identity providers CI cannot host (threats 21, 22).

use fort_e2e::cli::host_stdout;
use fort_e2e::listeners::{self, Expect};

use crate::common::data::{EXPECTED_TCP, EXPECTED_UNIX, FORT_PORTS};
use crate::steplog::step;
use crate::world::{Undo, world};

/// The sandboxing of design/11 §3.7.1, as `systemctl show` prints it.
const HARDENING: &[(&str, &str)] = &[
    ("NoNewPrivileges", "yes"),
    ("ProtectSystem", "strict"),
    ("ProtectHome", "yes"),
    ("PrivateTmp", "yes"),
    ("PrivateDevices", "yes"),
    ("ProtectKernelTunables", "yes"),
    ("ProtectKernelModules", "yes"),
    ("ProtectKernelLogs", "yes"),
    ("ProtectControlGroups", "yes"),
    ("ProtectClock", "yes"),
    ("ProtectHostname", "yes"),
    ("RestrictNamespaces", "yes"),
    ("RestrictRealtime", "yes"),
    ("RestrictSUIDSGID", "yes"),
    ("CapabilityBoundingSet", ""),
];

// contract: ARC-003
// (design/12 row 33's MCP-005 and SEC-002 are tested by `fuzz_inventory` and
// `sec_002_log_scrub_corpus`, not here.)
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_33_fortd_hardening_in_effect() {
    let _step = step("threat_33_fortd_hardening_in_effect");
    let w = world();
    for (property, expected) in HARDENING {
        let out = host_stdout(
            "systemctl",
            &["show", "fortd.service", "-p", property, "--value"],
        )
        .expect("systemctl show");
        assert_eq!(out.trim(), *expected, "fortd.service {property}");
    }
    // No listener beyond ARC-007's, and none on a wildcard address.
    let tcp = host_stdout("ss", &["-Hltnp"]).expect("ss -ltnp");
    let unix = host_stdout("ss", &["-Hlxp"]).expect("ss -lx");
    let mut all = listeners::parse_tcp(&tcp);
    all.extend(listeners::parse_unix(&unix));
    let cgroup = |pid: u32| std::fs::read_to_string(format!("/proc/{pid}/cgroup")).ok();
    let expect = Expect {
        tcp: EXPECTED_TCP,
        unix: EXPECTED_UNIX,
        docker0: &w.docker0,
        ports: FORT_PORTS,
    };
    let diff = listeners::compare(&all, cgroup, &expect);
    assert!(
        diff.is_empty(),
        "listeners differ from architecture §A: {diff:?}"
    );
}

// contract: APR-001
// contract: APR-002
// contract: APR-003
// contract: APR-013
// contract: AUTH-011
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_21_slack_link_is_self_service() {
    let _step = step("threat_21_slack_link_is_self_service");
    // CI has no Slack. At the boundary Fort controls: linking is self-service only (the request
    // names no other principal), so a bearer-only admin cannot link; and a principal with no
    // human identity behind it cannot decide.
    let w = world();
    // Positive control: a person signed in through OIDC gets a code (nothing reaches Slack
    // until the code is sent from there).
    let own = crate::operator::as_user(crate::operator::APPROVER, &["identity", "slack", "link"]);
    let got = String::from_utf8_lossy(&own.stdout);
    assert!(
        own.status.success() && got.contains("code"),
        "the OIDC approver got no link code: {got} {}",
        String::from_utf8_lossy(&own.stderr)
    );
    // The bootstrap admin is a bearer with no OIDC identity: refused as exactly that.
    let said = w.refused(&["identity", "slack", "link"]);
    let oidc = [
        "oidc_user_required",
        "only a signed-in OIDC user can link a Slack account",
    ];
    assert!(
        oidc.iter().any(|r| said.contains(r)),
        "the bootstrap admin's link was not refused as oidc_user_required: {said}"
    );
    let _undo = Undo(|| crate::drivers::restart("sec/onegrant"));
    let id = crate::approvals::ask("sec/onegrant", &serde_json::json!({"n": "slack"}));
    let token = w.sa_token("nolink-sa", Some(("approver", "project:sec")));
    let tried = w.as_token(&token, &["approval", "approve", &id]);
    crate::approvals::refused_as_no_human(&tried, "a principal with no linked identity");
    assert!(
        crate::operator::state(&id).ends_with("PENDING"),
        "the approval moved"
    );
}

// contract: AUTH-001
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_22_stale_auth_refused() {
    let _step = step("threat_22_stale_auth_refused");
    // CI has no real IdP, so its MFA is out of scope. The install's issuer uses the default
    // `device_code` freshness, where the code entry is the fresh act and a token without
    // `auth_time` is accepted (design/03 §3.6, S2d). The rule under test needs an issuer set to
    // `auth_time` freshness: fortd runs with it here, and the edit is undone and fortd
    // restarted however the test ends.
    let w = world();
    let toml = "/etc/fort/fortd.toml";
    let text = std::fs::read_to_string(toml).expect("fortd.toml");
    let (lax, strict) = (
        "step_up_freshness = \"device_code\"",
        "step_up_freshness = \"auth_time\"",
    );
    assert_eq!(
        text.matches(lax).count(),
        1,
        "fortd.toml names one issuer's freshness"
    );
    let restart = || {
        crate::world::systemctl(&["restart", "fortd.service"]);
        crate::world::wait_fortd();
    };
    let _undo = Undo(|| {
        world().with_idp(|idp| idp.set_omit_auth_time(false));
        restart();
        crate::drivers::restart("sec/onegrant");
    });
    crate::z_destructive::with_edit(toml, text.replace(lax, strict).as_bytes(), || {
        restart();
        let id = crate::approvals::ask("sec/onegrant", &serde_json::json!({"n": "stale"}));
        // An ID token that proves no fresh authentication (no `auth_time`): refused.
        w.with_idp(|idp| idp.set_omit_auth_time(true));
        // Refused for exactly that: the step-up is stale (`stale_auth`; the CLI shows
        // `stale_auth_time`), not any other failure of the device flow.
        match crate::operator::approve_as(crate::operator::APPROVER, &id) {
            Ok(out) => panic!("a decision without a fresh sign-in: {out}"),
            Err(e) => assert!(e.contains("stale_auth"), "not refused as stale: {e}"),
        }
        assert!(
            crate::operator::state(&id).ends_with("PENDING"),
            "the approval moved"
        );
        // Positive control: the same person with a fresh sign-in decides it.
        w.with_idp(|idp| idp.set_omit_auth_time(false));
        crate::operator::approve_as(crate::operator::APPROVER, &id).expect("a fresh sign-in");
        let approved = || crate::operator::state(&id).ends_with("APPROVED");
        crate::world::until(std::time::Duration::from_secs(30), "the approval", approved);
    });
}
