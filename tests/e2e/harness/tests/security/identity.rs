//! Identities and trust on the CLI's side (design/12 threats 24, 25, 27): a revoked token is
//! refused, a service account cannot lift itself to admin, and a changed CA stops the CLI.
//! The expired-token half of threat 24 is in `zz_clock`.

use crate::steplog::step;
use crate::world::{refused_at_compile, token_in, world};

fn token_id_in(list: &str, description: &str) -> String {
    let v: serde_json::Value = serde_json::from_str(list).expect("token list json");
    let items = v
        .as_array()
        .cloned()
        .or_else(|| v.get("tokens").and_then(|t| t.as_array().cloned()))
        .unwrap_or_default();
    items
        .iter()
        .find(|t| t.to_string().contains(description))
        .and_then(|t| {
            t.get("id")
                .or_else(|| t.get("token_id"))
                .and_then(|i| i.as_str())
        })
        .unwrap_or_else(|| panic!("no token described {description} in {list}"))
        .to_owned()
}

// contract: AUTH-002
// contract: AUTH-009
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_24_stolen_token_limits() {
    let _step = step("threat_24_stolen_token_limits");
    let w = world();
    w.ok(&["identity", "sa", "create", "stolen-sa"]);
    let issued = w.ok(&[
        "identity",
        "token",
        "issue",
        "stolen-sa",
        "--ttl",
        "2h",
        "--description",
        "stolen",
    ]);
    let token = token_in(&issued);
    // The token works until it is revoked ... (`whoami` needs only a sign-in; `status` needs
    // `system:read`, which this service account does not hold).
    let whoami = |t: &str| w.as_token(t, &["whoami"]).status.code();
    assert_eq!(whoami(&token), Some(0), "a fresh token is accepted");
    let list = w.ok(&[
        "identity",
        "token",
        "list",
        "--principal",
        "stolen-sa",
        "--json",
    ]);
    w.ok(&["identity", "token", "revoke", &token_id_in(&list, "stolen")]);
    // ... and refused at once after, as unauthenticated (exit 3).
    assert_eq!(whoami(&token), Some(3), "a revoked token");
    widening_needs_step_up();
}

/// A project-admin token cannot widen what agents may do without a fresh human step-up.
fn widening_needs_step_up() {
    let w = world();
    w.ok(&[
        "role",
        "bind",
        "admin",
        "--sa",
        "stolen-sa",
        "--scope",
        "project:sec",
    ]);
    let narrow = token_in(&w.ok(&["identity", "token", "issue", "stolen-sa", "--ttl", "1h"]));
    let applied = || {
        w.ok(&["agent", "get", "sec/stopme", "--json"])
            .contains("\"widen\"")
    };
    let dir = w.run.join("policy-widen");
    let _ = std::fs::remove_dir_all(&dir);
    let from = w.run.join("policy-sec");
    fort_e2e::cli::host_stdout(
        "cp",
        &["-r", &from.to_string_lossy(), &dir.to_string_lossy()],
    )
    .expect("cp");
    let file = dir.join("projects/sec/agents/stopme.yaml");
    let widened = std::fs::read_to_string(&file).expect("stopme")
        + "      - { id: widen, tools: [guarded], outcome: allow }\n";
    std::fs::write(&file, widened).expect("widen");
    // Positive control: the token may apply in `sec` (its dry run of the widening passes).
    // A project admin reads the active bundle for their project (`GetActiveBundle` with
    // `project = p`, design/05; SPA-621 fixed the global-only scope VM run 8 hit).
    let dir = dir.to_string_lossy();
    let dry = w.as_token(&narrow, &["apply", "--dry-run", &dir]);
    assert!(dry.status.success(), "the token's dry run: {dry:?}");
    // The refusal is the step-up one: a service account cannot sign in (`step_up_unavailable`),
    // so the CLI exits 6 and names `fort apply --pre-approve` for a human.
    let out = w.as_token(&narrow, &["apply", "--yes", &dir]);
    let said = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        (out.status.code(), said.contains("fort apply --pre-approve")),
        (Some(6), true),
        "a stolen token's widening was not refused for its step-up: {said}"
    );
    assert!(!applied(), "the widening was applied");
}

// contract: POL-011
// contract: RBAC-006
// contract: RBAC-007
// contract: RBAC-008
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_25_role_escalation_refused() {
    let _step = step("threat_25_role_escalation_refused");
    let w = world();
    // Roles inside a bundle (E0702); the same bundle without them compiles.
    refused_at_compile(
        "roles",
        "egress: []\nroles: [admin]\n",
        "egress: []\n",
        "E0702",
    );
    // A token holding only identities:manage, against an admin service account.
    let role = "name: id-manager\npermissions: [identities:manage]\n";
    let role = w.private_file("id-manager.yaml", role);
    w.ok(&["role", "put", &role.to_string_lossy()]);
    for (sa, r) in [("esc-sa", "id-manager"), ("big-sa", "admin")] {
        w.ok(&["identity", "sa", "create", sa]);
        w.ok(&["role", "bind", r, "--sa", sa, "--scope", "global"]);
    }
    let esc = token_in(&w.ok(&["identity", "token", "issue", "esc-sa", "--ttl", "1h"]));
    // Positive control: the token does what identities:manage allows.
    let made = w.as_token(&esc, &["identity", "sa", "create", "esc-made"]);
    assert!(
        made.status.success(),
        "identities:manage creates a service account: {made:?}"
    );
    let wider = w.private_file("wider.yaml", "name: wider\npermissions: [agents:*]\n");
    let wider = wider.to_string_lossy();
    w.ok(&["identity", "principal", "disable", "big-sa"]);
    for args in [
        &[
            "role", "bind", "admin", "--sa", "esc-sa", "--scope", "global",
        ][..],
        &["role", "put", &wider],
        &["identity", "token", "issue", "big-sa", "--ttl", "1h"],
        &["identity", "principal", "enable", "big-sa"],
    ] {
        let got = w.as_token(&esc, args).status.code();
        assert_eq!(
            got,
            Some(4),
            "an identities:manage token: {}",
            args.join(" ")
        );
    }
}

// contract: AUTH-003
#[test]
#[ignore = "runs only through cargo xtask e2e on a disposable machine"]
fn threat_27_cli_refuses_changed_ca() {
    let _step = step("threat_27_cli_refuses_changed_ca");
    let w = world();
    // An OS user of its own signs in with a token, so the bootstrap context is never touched.
    let token = w.sa_token("trust-sa", Some(("viewer", "project:sec")));
    let _ = std::process::Command::new("useradd")
        .args(["--create-home", "trust"])
        .output();
    let file = w.private_file("trust-token", &token);
    let login = |extra: &[&str]| {
        let mut argv: Vec<String> = ["sudo", "-u", "trust", &w.fort, "login", "--token-stdin"]
            .map(str::to_owned)
            .to_vec();
        argv.extend(extra.iter().map(|a| (*a).to_owned()));
        w.run_from_file(&argv, &file)
    };
    assert!(login(&[]).status.success(), "the first login");
    // `whoami`: a viewer in `sec` holds no `system:read`, which `status` needs.
    let status = || {
        crate::operator::as_user("trust", &["whoami"])
            .status
            .success()
    };
    assert!(status(), "a call with the pinned CA");
    // The pin now names another CA: the CLI refuses until the user resets trust. The pin is
    // `contexts.<context>.ca_fingerprint` in `config.toml` (TrustStore::pinned); the copy in
    // the credentials file is not the pin, and editing it only makes the context look signed
    // in again (VM run 21). 64 zeros is a valid fingerprint that names no CA.
    let config = "/home/trust/.config/fort/config.toml";
    let text = std::fs::read_to_string(config).expect("the CLI's config.toml");
    let mut swapped = 0;
    let edited: Vec<String> = text
        .lines()
        .map(|l| match l.split_once('=') {
            Some((k, _)) if k.trim() == "ca_fingerprint" => {
                swapped += 1;
                format!("{} = \"{}\"", k.trim_end(), "0".repeat(64))
            }
            _ => l.to_owned(),
        })
        .collect();
    assert_eq!(swapped, 1, "config.toml pins one CA: {text}");
    std::fs::write(config, edited.join("\n") + "\n").expect("swap the pin");
    // Refused for exactly that (AUTH-003), not any other failure after the edit.
    let refused = crate::operator::as_user("trust", &["whoami"]);
    let said = String::from_utf8_lossy(&refused.stderr);
    assert!(
        !refused.status.success()
            && said.contains("does not match the pinned")
            && said.contains("--reset-trust"),
        "the CLI's refusal of a server whose CA is not the pinned one: {said}"
    );
    assert!(
        login(&["--reset-trust"]).status.success(),
        "login --reset-trust"
    );
    assert!(status(), "a call after --reset-trust");
}
