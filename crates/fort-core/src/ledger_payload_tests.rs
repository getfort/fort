use std::collections::BTreeSet;
use std::str::FromStr;

use proptest::prelude::*;
use serde_json::{Value, json};

use super::{EntryBody, EntryKind, RESERVED_KINDS};

/// One full sample per kind, every optional field present (`ledger_payload/fixtures.json`).
fn fixtures() -> Vec<Value> {
    serde_json::from_str(include_str!("ledger_payload/fixtures.json")).unwrap()
}

fn body(v: &Value) -> Result<EntryBody, serde_json::Error> {
    serde_json::from_value(v.clone())
}

/// Objects whose keys are data (maps, free JSON), not field names.
const FREE_KEYS: &[&str] = &["arguments", "labels", "counts_by_code", "counts_by_reason"];

/// JSON pointers of every object that is a struct (not a free map) inside `v`.
fn struct_objects(v: &Value, at: &str, out: &mut Vec<String>) {
    match v {
        Value::Object(map) => {
            out.push(at.to_owned());
            for (k, child) in map {
                if !FREE_KEYS.contains(&k.as_str()) {
                    struct_objects(child, &format!("{at}/{k}"), out);
                }
            }
        }
        Value::Array(items) => {
            for (i, child) in items.iter().enumerate() {
                struct_objects(child, &format!("{at}/{i}"), out);
            }
        }
        _ => {}
    }
}

/// JSON pointers of every leaf (scalar) inside `v`, and of every object member.
fn leaves(v: &Value, at: &str, out: &mut Vec<String>) {
    match v {
        Value::Object(map) => map.iter().for_each(|(k, c)| {
            out.push(format!("{at}/{k}"));
            leaves(c, &format!("{at}/{k}"), out);
        }),
        Value::Array(items) => items
            .iter()
            .enumerate()
            .for_each(|(i, c)| leaves(c, &format!("{at}/{i}"), out)),
        _ => {}
    }
}

/// The kinds of design/04 §2.3, read from the doc itself (R59): the backticked names in the
/// first column of §2.3's tables (only the kind of an `identity_changed`/`role_changed` row,
/// not its `change` value), plus `ocsf`, `loss` and `purge`, named in §2.3's prose.
fn design_04_kinds() -> BTreeSet<String> {
    let doc = include_str!("../../../docs/design/04-evidence-ledger.md");
    let start = doc.find("### 2.3 Entry kinds").unwrap();
    let end = start + doc[start..].find("### 2.4").unwrap();
    let mut kinds: BTreeSet<String> = ["ocsf", "loss", "purge"].map(String::from).into();
    for row in doc[start..end].lines().filter(|l| l.starts_with("| `")) {
        let cell = row.split('|').nth(1).unwrap();
        let names: Vec<&str> = cell.split('`').skip(1).step_by(2).collect();
        let take =
            if cell.contains(" / `") && names.first().is_some_and(|n| n.ends_with("_changed")) {
                1
            } else {
                names.len()
            };
        for name in names.into_iter().take(take) {
            if name
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
            {
                kinds.insert(name.to_owned());
            }
        }
    }
    kinds
}

// contract: LED-009 (the variant list equals design/04 §2.3's kind list)
#[test]
fn led_009_catalogue_exhaustive() {
    let doc = design_04_kinds();
    let ours: BTreeSet<String> = EntryKind::ALL
        .iter()
        .map(|k| k.as_str().to_owned())
        .collect();
    assert_eq!(ours.len(), EntryKind::ALL.len(), "duplicate kind");
    assert_eq!(ours, doc);
    for name in &doc {
        let kind = EntryKind::from_str(name).unwrap();
        assert_eq!(kind.as_str(), name);
        assert_eq!(serde_json::to_value(kind).unwrap(), json!(name));
    }
}

/// `identity_changed` and `role_changed` values besides the fixtures' (one per `change`).
fn change_variants() -> Vec<Value> {
    let (p, t, b) = (
        "01JB2K70000000000000000008",
        "01JB2K70000000000000000015",
        "01JB2K70000000000000000013",
    );
    let by = format!("principal:{p}");
    let ids = |change: &str| json!({"change": change, "by": by, "principal_id": p});
    let mut out: Vec<Value> = ["principal_disabled"].iter().map(|c| ids(c)).collect();
    let extra = [
        json!({"change": "principal_enabled", "target_roles": ["admin"]}),
        json!({"change": "service_account_created", "name": "ci-bot", "revoked_tokens": [], "removed_bindings": []}),
        json!({"change": "service_account_deleted", "name": "ci-bot", "revoked_tokens": [t], "removed_bindings": [b]}),
        json!({"change": "token_issued", "token_id": t, "prefix": "abcdefgh23", "expires_at_ms": 1_792_659_605_250_i64,
               "description": "ci", "target_roles": ["operator"]}),
        json!({"change": "token_revoked", "token_id": t, "prefix": "abcdefgh23"}),
        json!({"change": "slack_linked", "slack_team_id": "T0123", "slack_user_id": "U0456"}),
        json!({"change": "slack_unlinked", "slack_team_id": "T0123", "slack_user_id": "U0456"}),
        json!({"change": "bootstrap_admin_created", "token_id": t, "expires_at_ms": 0}),
        json!({"change": "break_glass_admin_issued", "token_id": t, "expires_at_ms": 0, "peer_uid": 0}),
    ];
    for e in extra {
        let mut v = ids("");
        v.as_object_mut()
            .unwrap()
            .extend(e.as_object().unwrap().clone());
        out.push(v);
    }
    let mut bodies: Vec<Value> = out
        .into_iter()
        .map(|p| json!({"kind": "identity_changed", "payload": p}))
        .collect();
    for p in [
        json!({"change": "role_put", "by": by, "name": "auditor", "permissions": ["ledger:read"], "previous_permissions": []}),
        json!({"change": "role_deleted", "by": by, "name": "auditor", "previous_permissions": ["ledger:read"]}),
        json!({"change": "binding_removed", "by": by, "binding_id": b, "subject": {"kind": "user", "principal_id": p},
               "role": "viewer", "scope": "global"}),
        json!({"change": "binding_added", "by": by, "binding_id": b, "subject": {"kind": "oidc", "issuer": "https://idp", "subject": "s"},
               "role": "viewer", "scope": "global"}),
        json!({"change": "binding_added", "by": by, "binding_id": b, "subject": {"kind": "service_account", "principal_id": p},
               "role": "viewer", "scope": "global"}),
    ] {
        bodies.push(json!({"kind": "role_changed", "payload": p}));
    }
    bodies
}

#[test]
fn every_kind_has_one_fixture() {
    let kinds: Vec<String> = fixtures()
        .iter()
        .map(|f| f["kind"].as_str().unwrap().to_owned())
        .collect();
    let unique: BTreeSet<&str> = kinds.iter().map(String::as_str).collect();
    assert_eq!(unique.len(), kinds.len(), "duplicate fixture");
    let catalogue: BTreeSet<&str> = EntryKind::ALL.iter().map(|k| k.as_str()).collect();
    assert_eq!(unique, catalogue);
}

#[test]
fn fixtures_round_trip_through_json() {
    for f in fixtures().into_iter().chain(change_variants()) {
        let b = body(&f).unwrap_or_else(|e| panic!("{}: {e}", f["kind"]));
        assert_eq!(b.kind().as_str(), f["kind"]);
        assert_eq!(EntryKind::from_str(b.kind().as_str()).unwrap(), b.kind());
        assert_eq!(serde_json::to_value(&b).unwrap(), f, "{}", f["kind"]);
    }
}

// contract: LED-009 (every payload, and every struct inside it, rejects an unknown field)
#[test]
fn led_009_payloads_reject_unknown_fields() {
    for f in fixtures().into_iter().chain(change_variants()) {
        let mut objects = Vec::new();
        struct_objects(&f, "", &mut objects);
        for at in objects {
            let mut bad = f.clone();
            bad.pointer_mut(&at)
                .and_then(Value::as_object_mut)
                .unwrap()
                .insert("x_unknown".into(), json!(1));
            assert!(
                body(&bad).is_err(),
                "{} accepts an unknown field at {at:?}",
                f["kind"]
            );
        }
    }
}

// contract: LED-009 (reserved names are not kinds)
#[test]
fn led_009_reserved_kinds_are_rejected() {
    for name in RESERVED_KINDS {
        assert!(EntryKind::from_str(name).is_err(), "{name}");
        assert!(
            body(&json!({"kind": name, "payload": {}})).is_err(),
            "{name}"
        );
    }
    for dropped in [
        "restarted",
        "stopped",
        "deleted",
        "sandbox_exited",
        "grant_consumed",
        "stop_engaged",
    ] {
        assert!(EntryKind::from_str(dropped).is_err(), "{dropped}");
    }
}

#[test]
fn absent_optionals_are_omitted_and_null_is_refused() {
    for f in fixtures().into_iter().chain(change_variants()) {
        let mut nulled = f.clone();
        let mut members = Vec::new();
        leaves(&f["payload"], "/payload", &mut members);
        for at in members {
            let (parent, key) = at.rsplit_once('/').unwrap();
            let mut trial = nulled.clone();
            if let Some(obj) = trial.pointer_mut(parent).and_then(Value::as_object_mut) {
                obj.remove(key);
                if body(&trial).is_ok() {
                    nulled = trial;
                    let mut null = f.clone();
                    *null.pointer_mut(&at).unwrap() = Value::Null;
                    assert!(body(&null).is_err(), "{} accepts null at {at}", f["kind"]);
                }
            }
        }
        let b = body(&nulled).unwrap();
        let text = serde_json::to_string(&b).unwrap();
        assert!(!text.contains("null"), "{}: {text}", f["kind"]);
    }
}

/// Every integer of an entry must survive RFC 8785, which writes numbers as doubles.
#[test]
fn integers_beyond_2_pow_53_are_refused() {
    for f in fixtures().into_iter().chain(change_variants()) {
        let mut members = Vec::new();
        leaves(&f, "", &mut members);
        for at in members {
            if f.pointer(&at).is_some_and(Value::is_i64) {
                for n in [json!(1_u64 << 53), json!(-(1_i64 << 53)), json!(u64::MAX)] {
                    let mut big = f.clone();
                    *big.pointer_mut(&at).unwrap() = n.clone();
                    assert!(body(&big).is_err(), "{} accepts {n} at {at}", f["kind"]);
                }
            }
        }
    }
}

/// Applies `seed`'s mutation to the member at `at` (drop it, or replace a leaf with `text` or a
/// number); keeps the result only if the payload still parses.
fn mutate(root: &mut Value, at: &str, seed: u64, text: &str) {
    let mut trial = root.clone();
    match seed % 4 {
        0 => return,
        1 => {
            let Some((parent, key)) = at.rsplit_once('/') else {
                return;
            };
            if let Some(obj) = trial.pointer_mut(parent).and_then(Value::as_object_mut) {
                obj.remove(key);
            }
        }
        2 => match trial.pointer_mut(at) {
            Some(v @ Value::String(_)) => *v = json!(text),
            _ => return,
        },
        _ => {
            // Small, JSON-safe, or any u64 (refused above 2^53 - 1, so the mutation is undone).
            let n = match (seed >> 2) % 3 {
                0 => (seed >> 4) % 256,
                1 => (seed >> 11) & ((1 << 53) - 1),
                _ => seed,
            };
            match trial.pointer_mut(at) {
                Some(v @ Value::Number(_)) => *v = json!(n),
                _ => return,
            }
        }
    }
    if body(&trial).is_ok() {
        *root = trial;
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Every payload type in each case, with optional fields dropped and free strings and
    /// numbers varied, round-trips through `serde_json` and through JCS deterministically.
    #[test]
    fn ledger_payload_jcs_roundtrip(
        seeds in prop::collection::vec(any::<u64>(), 1..24),
        texts in prop::collection::vec("\\PC{0,24}", 1..8),
    ) {
        for (k, fixture) in fixtures().into_iter().chain(change_variants()).enumerate() {
            let mut value = fixture;
            let mut members = Vec::new();
            leaves(&value["payload"], "/payload", &mut members);
            for (i, at) in members.iter().enumerate() {
                let seed = seeds[(i + k) % seeds.len()];
                mutate(&mut value, at, seed, &texts[(i + k) % texts.len()]);
            }
            let typed = body(&value).unwrap();
            let json = serde_json::to_vec(&typed).unwrap();
            prop_assert_eq!(&serde_json::from_slice::<EntryBody>(&json).unwrap(), &typed);
            let jcs = serde_jcs::to_vec(&typed).unwrap();
            let back: EntryBody = serde_json::from_slice(&jcs).unwrap();
            prop_assert_eq!(&back, &typed);
            prop_assert_eq!(serde_jcs::to_vec(&back).unwrap(), jcs);
        }
    }
}

#[test]
fn true_flags_and_call_arguments_validate() {
    let mut f = fixtures()
        .into_iter()
        .find(|f| f["kind"] == "tool_call_decided")
        .unwrap();
    f["payload"]["grant_consumed_without_allow"] = json!(false);
    assert!(body(&f).is_err());
    f["payload"]["grant_consumed_without_allow"] = json!(true);
    assert!(body(&f).is_ok());
    for bad in [
        json!([1]),
        json!("x"),
        json!({"a": [9_007_199_254_740_992_u64]}),
    ] {
        f["payload"]["items"][0]["call"]["arguments"] = bad.clone();
        assert!(body(&f).is_err(), "{bad}");
    }
}

#[test]
fn call_arguments_survive_jcs_or_are_refused() {
    use super::CallArguments;
    for ok in [
        json!({"n": 1.5}),
        json!({"n": 9_007_199_254_740_991_u64}),
        json!({"n": -9_007_199_254_740_991_i64}),
        json!({"x": [1e15, "s", null]}),
    ] {
        let args = CallArguments::new(ok.clone()).unwrap();
        let jcs = serde_jcs::to_vec(&args).unwrap();
        // An integral double comes back as an integer: the same JCS bytes, so the same hash.
        let back: CallArguments = serde_json::from_slice(&jcs).unwrap();
        assert_eq!(serde_jcs::to_vec(&back).unwrap(), jcs, "{ok}");
    }
    for bad in [
        json!({"n": 1e16}),
        json!({"n": 9_007_199_254_740_992.0}),
        json!({"n": -1e17}),
        json!({"n": 1.5e19}),
        json!({"n": 2e19}),
    ] {
        assert!(CallArguments::new(bad.clone()).is_err(), "{bad}");
    }
    let mut deep = json!(1);
    for _ in 0..200 {
        deep = json!([deep]);
    }
    assert!(CallArguments::new(json!({"d": deep})).is_err());
    let secret = CallArguments::new(json!({"api_token": "sk-SECRET"})).unwrap();
    assert!(!format!("{secret:?}").contains("sk-SECRET"));
}

#[test]
fn stop_targets_follow_their_scope() {
    let stop = |scope: &str, target: &str| {
        body(&json!({"kind": "stop_applied", "payload": {
            "stop_id": "01JB2K70000000000000000005", "scope": scope, "target": target, "via": "api"}}))
    };
    let agent = "01JB2K70000000000000000006";
    for (scope, target, consistent) in [
        ("all", "*", true),
        ("agent", agent, true),
        ("all", agent, false),
        ("agent", "*", false),
    ] {
        match stop(scope, target).unwrap() {
            EntryBody::StopApplied(s) => {
                assert_eq!(s.is_consistent(), consistent, "{scope} {target}");
            }
            other => panic!("{other:?}"),
        }
    }
    assert!(stop("agent", &agent.to_lowercase()).is_err());
    assert!(stop("agent", "everyone").is_err());
}

#[test]
fn stop_reasons_are_read_back_only_as_sanitized() {
    let stop = |reason: &str| {
        body(&json!({"kind": "stop_applied", "payload": {
            "stop_id": "01JB2K70000000000000000005", "scope": "all", "target": "*", "via": "cli",
            "reason": reason}}))
    };
    assert!(stop("incident 42").is_ok());
    assert!(stop("rm\u{202e}txt").is_err());
    assert!(stop(&"x".repeat(257)).is_err());
    assert!(stop("").is_err());
}
