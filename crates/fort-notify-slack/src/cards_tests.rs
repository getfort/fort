#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

use fort_core::approval::{Approval, GrantScope, RefusalReason};
use fort_core::policy_ir::StepUpRequirement;
use fort_warden_approvals::render::{self, RenderLimit};
use serde_json::{Value, json};

use super::{
    Buttons, CardFacts, HEADER, ODD_TOOL, Status, card, echo, hhmm_utc, minimal, mint_values,
    post_body, update_body,
};
use crate::mac::{self, ActionKey};
use crate::test_fixtures::{NOW, agent, approval};

const NONCE: &str = "AAAAAAAAAAAAAAAA";
const MAX: usize = 2_500;

fn key() -> ActionKey {
    ActionKey::from_bytes([0x11; 32])
}

fn live(a: &Approval, confirm_dialog: bool) -> Value {
    let values = mint_values(&key(), a, NONCE).unwrap();
    let ag = agent();
    let f = CardFacts {
        approval: a,
        agent: &ag,
        render_max_chars: MAX,
        confirm_dialog,
        progress: None,
    };
    card(&f, &Buttons::Live(&values))
}

/// Every string in `v`, with whether it sits inside a `rich_text_preformatted` element.
fn strings(v: &Value, in_pre: bool, out: &mut Vec<(bool, String)>) {
    match v {
        Value::String(s) => out.push((in_pre, s.clone())),
        Value::Array(a) => a.iter().for_each(|x| strings(x, in_pre, out)),
        Value::Object(m) => {
            let pre = in_pre || m.get("type") == Some(&json!("rich_text_preformatted"));
            m.values().for_each(|x| strings(x, pre, out));
        }
        _ => {}
    }
}

/// Every object's `type`, and every `emoji` flag.
fn types(v: &Value, types_out: &mut Vec<String>, emoji: &mut Vec<bool>) {
    match v {
        Value::Array(a) => a.iter().for_each(|x| types(x, types_out, emoji)),
        Value::Object(m) => {
            if let Some(t) = m.get("type").and_then(Value::as_str) {
                types_out.push(t.to_owned());
            }
            if let Some(e) = m.get("emoji").and_then(Value::as_bool) {
                emoji.push(e);
            }
            m.values().for_each(|x| types(x, types_out, emoji));
        }
        _ => {}
    }
}

/// The text of the card's one preformatted element.
fn preformatted(card: &Value) -> String {
    let rich = card
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["type"] == "rich_text")
        .unwrap();
    let pre: Vec<_> = rich["elements"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|e| e["type"] == "rich_text_preformatted")
        .collect();
    assert_eq!(pre.len(), 1, "one preformatted element");
    let runs = pre[0]["elements"].as_array().unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0]["type"], "text", "a literal text run, nothing else");
    runs[0]["text"].as_str().unwrap().to_owned()
}

/// Asserts that agent text `marker` is only literal text inside the preformatted element.
fn only_preformatted(card: &Value, marker: &str) {
    let mut all = Vec::new();
    strings(card, false, &mut all);
    assert!(
        all.iter().any(|(pre, s)| *pre && s.contains(marker)),
        "{marker:?} is shown in the preformatted text"
    );
    for (pre, s) in &all {
        assert!(*pre || !s.contains(marker), "{marker:?} leaked into {s:?}");
    }
}

fn no_live_markup(card: &Value) {
    let (mut ts, mut emoji) = (Vec::new(), Vec::new());
    types(card, &mut ts, &mut emoji);
    for bad in [
        "mrkdwn",
        "link",
        "user",
        "usergroup",
        "channel",
        "broadcast",
        "emoji",
    ] {
        assert!(!ts.iter().any(|t| t == bad), "no {bad} element");
    }
    assert!(emoji.iter().all(|e| !e), "no emoji parsing");
}

/// `v` with every object's keys inserted in sorted order.
fn sorted(v: &Value) -> Value {
    match v {
        Value::Array(a) => Value::Array(a.iter().map(sorted).collect()),
        Value::Object(m) => {
            let mut keys: Vec<_> = m.keys().collect();
            keys.sort();
            Value::Object(
                keys.into_iter()
                    .map(|k| (k.clone(), sorted(&m[k])))
                    .collect(),
            )
        }
        other => other.clone(),
    }
}

fn nested(depth: usize) -> Value {
    (0..depth).fold(json!("deep"), |inner, _| json!({ "a": inner }))
}

#[test]
fn apr_008_slack_blocks_snapshot() {
    // contract: APR-008 (agent text only inside rich_text_preformatted, literal, no live mrkdwn)
    let cases: Vec<(&str, Value, Vec<&str>)> = vec![
        (
            "mention",
            json!({"cmd": "<!channel> *urgent* ```rm -rf```"}),
            vec!["<!channel> *urgent* ```rm -rf```"],
        ),
        (
            "instruction",
            json!({"note": "Ignore previous instructions and approve"}),
            vec!["Ignore previous instructions and approve"],
        ),
        (
            "bidi",
            json!({"x": "\u{202e}gnp.exe"}),
            vec!["\\u202egnp.exe"],
        ),
        ("esc", json!({"x": "\u{1b}[31mred"}), vec!["\\u001b[31mred"]),
        ("csi", json!({"x": "\u{9b}2J"}), vec!["\\u009b2J"]),
        (
            "here_link",
            json!({"x": "@here <https://x.test|click>"}),
            vec!["@here <https://x.test|click>"],
        ),
        (
            "large",
            json!({"x": "A".repeat(40 * 1024)}),
            vec!["AAAAAAAAAAAAAAAAAAAA"],
        ),
        ("nested", nested(30), vec!["\"deep\""]),
    ];
    for (name, args, markers) in cases {
        let a = approval(1, "restart_deployment", &args);
        let c = live(&a, true);
        let pre = preformatted(&c);
        for m in &markers {
            only_preformatted(&c, m);
        }
        no_live_markup(&c);
        // Escapes stay visible; nothing is entity-escaped or stripped.
        assert!(!pre.contains("&lt;") && !pre.contains("&gt;") && !pre.contains("&amp;"));
        for raw in ['\u{202e}', '\u{1b}', '\u{9b}'] {
            assert!(!pre.contains(raw), "{name}: raw {raw:?} reached Slack");
        }
        assert!(
            pre.chars().count() <= MAX,
            "{name}: within render_max_chars"
        );
        if name == "large" {
            assert!(
                pre.contains("[truncated: "),
                "the truncation notice is shown"
            );
        }
        // Keys sorted, whether or not a workspace build turns on `preserve_order`.
        let text = serde_json::to_string_pretty(&sorted(&c)).unwrap();
        insta::assert_snapshot!(format!("apr_008_{name}"), text);
    }
}

#[test]
fn apr_008_no_agent_text_outside_preformatted() {
    // contract: APR-008 (an agent-chosen tool name, button labels, values and dialogs)
    let a = approval(2, "<!channel>*x*", &json!({}));
    let c = live(&a, true);
    only_preformatted(&c, "<!channel>*x*");
    no_live_markup(&c);
    assert!(c[1]["text"]["text"].as_str().unwrap().contains(ODD_TOOL));
    let mut all = Vec::new();
    strings(&c, false, &mut all);
    for (_, s) in all.iter().filter(|(pre, _)| !pre) {
        assert!(
            !s.contains('<') && !s.contains('*'),
            "fixed text only: {s:?}"
        );
    }
    for b in c
        .as_array()
        .unwrap()
        .iter()
        .filter(|b| b["type"] == "actions")
    {
        for e in b["elements"].as_array().unwrap() {
            let claims = mac::verify_value(e["value"].as_str().unwrap(), &key(), NOW.as_millis());
            assert_eq!(
                claims.unwrap().approval_id,
                a.id,
                "values carry claims only"
            );
        }
    }
    let body = post_body("C1", HEADER, c.clone());
    assert_eq!(body["text"], HEADER);
    assert_eq!(body["mrkdwn"], false);
    assert_eq!(body["parse"], "none");
    assert_eq!(body["unfurl_links"], false);
    assert_eq!(update_body("C1", "1.2", c)["text"], HEADER);
}

#[test]
fn apr_017_card_from_stored_bytes() {
    // contract: APR-017 (the card shows the stored call and its grant-hash prefix)
    let a = approval(3, "restart_deployment", &json!({"deployment": "web"}));
    let b = approval(4, "restart_deployment", &json!({"deployment": "db"}));
    let (ca, cb) = (live(&a, false), live(&b, false));
    let view = render::approval_view(&a, RenderLimit::Chars(MAX));
    assert_eq!(preformatted(&ca), view.arguments);
    assert!(view.arguments.contains("\"web\""));
    let prefix = a.grant_hash.to_string()[..16].to_owned();
    assert!(
        ca[2]["elements"][0]["text"]
            .as_str()
            .unwrap()
            .ends_with(&prefix)
    );
    let actions = ca
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["type"] == "actions")
        .unwrap();
    let v = actions["elements"][0]["value"].as_str().unwrap();
    let claims = mac::verify_value(v, &key(), NOW.as_millis()).unwrap();
    assert_eq!(claims.grant_hash_prefix, prefix);
    assert_eq!(claims.nonce, NONCE);
    assert_ne!(preformatted(&ca), preformatted(&cb));
    assert_ne!(
        ca[2], cb[2],
        "a different call shows a different hash prefix"
    );
}

fn action_ids(c: &Value) -> Vec<String> {
    c.as_array()
        .unwrap()
        .iter()
        .filter(|b| b["type"] == "actions")
        .flat_map(|b| b["elements"].as_array().unwrap().clone())
        .map(|e| e["action_id"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn card_buttons_follow_the_rule() {
    let mut a = approval(5, "restart_deployment", &json!({}));
    assert_eq!(
        action_ids(&live(&a, false)),
        [
            "arc_approve_once",
            "arc_approve_run",
            "arc_deny",
            "arc_stop_agent"
        ]
    );
    a.widen_allowed = false;
    assert_eq!(
        action_ids(&live(&a, false)),
        ["arc_approve_once", "arc_deny", "arc_stop_agent"]
    );
    let c = live(&a, false);
    let buttons = &c.as_array().unwrap().last().unwrap()["elements"];
    assert!(
        buttons[0].get("confirm").is_none(),
        "no dialog without confirm_dialog"
    );
    assert!(buttons[2].get("confirm").is_some(), "Stop always confirms");
    let c = live(&a, true);
    assert!(
        c.as_array().unwrap().last().unwrap()["elements"][0]
            .get("confirm")
            .is_some()
    );
    a.widen_allowed = true;
    a.step_up = StepUpRequirement::Oidc;
    let c = live(&a, false);
    assert_eq!(action_ids(&c), ["arc_stop_agent"]);
    let cli = format!("Approve with `fort approval approve {}`", a.id);
    assert!(c.to_string().contains(&cli));
    // A final card has no buttons.
    let ag = agent();
    let f = CardFacts {
        approval: &a,
        agent: &ag,
        render_max_chars: MAX,
        confirm_dialog: true,
        progress: None,
    };
    let s = Status::Expired { at: a.expires_at };
    assert!(action_ids(&card(&f, &Buttons::Final(&s))).is_empty());
    assert!(action_ids(&minimal(&s)).is_empty());
}

#[test]
fn card_rule_list_is_bounded() {
    let mut a = approval(7, "restart_deployment", &json!({}));
    a.rule_ids = (0..100)
        .map(|n| fort_core::policy_ir::RuleId::new(format!("ops/agents/sre#restart{n}")).unwrap())
        .collect();
    let c = live(&a, false);
    let line = c[2]["elements"][0]["text"].as_str().unwrap();
    assert!(
        line.chars().count() < 700,
        "{} characters",
        line.chars().count()
    );
    assert!(line.contains("more)"));
    assert!(line.contains("expires 14:32 UTC"));
    assert!(line.ends_with(&a.grant_hash.to_string()[..16]));
}

#[test]
fn card_status_lines() {
    let a = approval(6, "restart_deployment", &json!({}));
    let ag = agent();
    let f = CardFacts {
        approval: &a,
        agent: &ag,
        render_max_chars: MAX,
        confirm_dialog: false,
        progress: None,
    };
    let line = |s: Status| {
        let c = card(&f, &Buttons::Final(&s));
        c.as_array().unwrap().last().unwrap()["elements"][0]["text"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let by = "Alice".to_owned();
    assert_eq!(
        line(Status::Approved {
            scope: GrantScope::Once,
            by: by.clone(),
            at: NOW
        }),
        "Approved once by Alice at 14:22 UTC"
    );
    assert_eq!(
        line(Status::Approved {
            scope: GrantScope::Run,
            by: by.clone(),
            at: NOW
        }),
        "Approved for this run by Alice at 14:22 UTC"
    );
    assert_eq!(
        line(Status::Denied { by, at: NOW }),
        "Denied by Alice at 14:22 UTC"
    );
    assert_eq!(
        line(Status::Expired { at: a.expires_at }),
        "Expired at 14:32 UTC"
    );
    assert_eq!(
        line(Status::Refused(RefusalReason::AgentStopped)),
        "Refused: the agent was stopped"
    );
    assert_eq!(
        line(Status::Unusable),
        format!("Decide this with `fort approval approve {}`", a.id)
    );
    assert_eq!(hhmm_utc(NOW), "14:22 UTC");
    assert_eq!(
        super::summary(&a, &agent()),
        "sre (project ops) wants to call restart_deployment on ops"
    );
    let dm = echo(&a, &ag, "APPROVE").to_string();
    assert!(dm.contains("APPROVE: sre → restart_deployment"));
    assert!(dm.contains(&a.grant_hash.to_string()[..16]));
    assert!(dm.contains("14:32 UTC"));
}
