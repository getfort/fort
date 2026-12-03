//! The offline verifier against real signed exports (design/04 §3.10, §7.2; LED-003, LED-009,
//! LED-015).

// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

#[path = "support/export.rs"]
mod export;
#[path = "support/files.rs"]
mod files;

use std::ops::Range;
use std::sync::OnceLock;

use ed25519_dalek::SigningKey;
use export::{AGENT, Export, TestLedger, genesis, key, public_key, sid, signed};
use files::{TempDir, archive, header};
use fort_core::ledger::{Hash32, Seq};
use fort_ledger::verify::{Severity, VerifyError, VerifyReport, verify, verify_tar_bytes};
use fort_ledger::{jcs, keys};
use proptest::prelude::*;
use serde_json::{Value, json};

type Outcome = Result<VerifyReport, VerifyError>;

fn run(e: &Export) -> Outcome {
    verify_tar_bytes(&e.tar().0, &[public_key()], None)
}

fn run_against(e: &Export, base: &Export) -> Outcome {
    let dir = TempDir::new();
    base.write_dir(&dir.0);
    verify_tar_bytes(&e.tar().0, &[public_key()], Some(&dir.0))
}

/// `valid=… [code stream seq, …]`, sorted; streams shortened to `system`/`agent`.
fn summary(r: &Outcome) -> String {
    let Ok(r) = r else {
        return format!("{r:?}");
    };
    let short = |s: &fort_core::ledger::StreamId| {
        if s.as_str() == "system" {
            "system"
        } else {
            "agent"
        }
    };
    let seq = |n: Option<u64>| n.map_or("-".to_owned(), |n| n.to_string());
    let line = |f: &fort_ledger::verify::Finding| {
        format!(
            "{} {} {}",
            f.code,
            f.stream.as_ref().map_or("-", short),
            seq(f.seq)
        )
    };
    let mut v: Vec<String> = r.findings().iter().map(line).collect();
    v.sort();
    format!("valid={} [{}]", r.is_valid(), v.join(", "))
}

/// The distinct codes at or above `at_least`, sorted.
fn codes(r: &VerifyReport, at_least: Severity) -> Vec<String> {
    let mut v: Vec<String> = r
        .findings()
        .iter()
        .filter(|f| f.severity() <= at_least)
        .map(|f| f.code.clone())
        .collect();
    v.sort();
    v.dedup();
    v
}

fn errors(r: &VerifyReport) -> Vec<String> {
    codes(r, Severity::Error)
}

fn warnings(r: &VerifyReport) -> Vec<String> {
    codes(r, Severity::Warn)
}

fn earlier() -> TestLedger {
    TestLedger::earlier(1)
}

fn damaged(f: impl FnOnce(&mut Export)) -> Export {
    let mut e = TestLedger::standard().export();
    f(&mut e);
    e
}

#[test]
fn verify_findings_snapshot() {
    // contract: LED-015
    let clean = run(&TestLedger::standard().export()).unwrap();
    assert!(clean.is_valid(), "{}", summary(&Ok(clean.clone())));
    assert_eq!(codes(&clean, Severity::Info), ["loss_recorded"]);

    let edit = |f: fn(&mut Vec<String>)| run(&damaged(|e| e.edit(&Export::entries_file(AGENT), f)));
    let mut fork = earlier();
    fork.agent_loss();
    fork.checkpoint(AGENT);
    let (old, new) = (earlier().export(), TestLedger::standard().export());
    let cases = [
        ("gap", edit(|l| drop(l.remove(1)))),
        ("reorder", edit(|l| l.swap(1, 2))),
        ("duplicate", edit(|l| l.insert(2, l[1].clone()))),
        (
            "tamper",
            edit(|l| l[0] = l[0].replacen(r#""verdict":"deny""#, r#""verdict":"allow""#, 1)),
        ),
        ("truncate_last_line", edit(|l| drop(l.pop()))),
        (
            "drop_last_file",
            run(&damaged(|e| {
                drop(e.files.remove(&Export::entries_file(AGENT)));
            })),
        ),
        ("checkpoint_beyond_entries", run(&beyond())),
        (
            "drop_checkpoint",
            run(&damaged(|e| {
                e.edit(&Export::checkpoints_file(AGENT), |l| drop(l.remove(0)));
                e.reseal();
            })),
        ),
        ("rollback", run_against(&old, &new)),
        ("fork", run_against(&new, &fork.export())),
    ];
    for (name, r) in &cases {
        assert!(!r.as_ref().unwrap().is_valid(), "{name} must be invalid");
    }
    let text: Vec<String> = cases
        .iter()
        .map(|(name, r)| format!("{name}: {}", summary(r)))
        .collect();
    insta::assert_snapshot!(text.join("\n"));
}

/// The standard export with a validly signed checkpoint at seq 9 of a 4-entry stream.
fn beyond() -> Export {
    let l = TestLedger::standard();
    let line = l.signed_checkpoint(AGENT, Seq::new(9).unwrap(), Hash32::ZERO);
    let mut e = l.export();
    let text = String::from_utf8(jcs::to_vec(&line).unwrap()).unwrap();
    e.edit(&Export::checkpoints_file(AGENT), |l| l.push(text));
    e.reseal();
    e
}

#[test]
fn led_009_verifier_rejects_unknown_field_and_kind() {
    // contract: LED-009
    // Each bad entry is sealed into a consistent, re-signed export, so only the entry checks fire.
    let mut tainted = TestLedger::decision_body();
    tainted["taint"] = json!({});
    let unknown_kind =
        json!({"actor": {"kind": "runtime"}, "kind": "provenance_note", "payload": {}});
    for (bad, want) in [(tainted, "unknown_field"), (unknown_kind, "unknown_kind")] {
        let mut l = earlier();
        l.push_raw(AGENT, bad);
        l.checkpoint(AGENT);
        let r = run(&l.export()).unwrap();
        assert!(!r.is_valid());
        assert_eq!(errors(&r), [want], "{}", summary(&Ok(r.clone())));
    }
    let spaced = damaged(|e| {
        e.edit(&Export::entries_file(AGENT), |l| {
            l[0] = l[0].replacen("{\"entry\":", "{\"entry\": ", 1);
        });
        e.reseal();
    });
    let r = run(&spaced).unwrap();
    assert!(!r.is_valid());
    assert_eq!(errors(&r), ["non_canonical_entry"]);
    // A canonical line that is not an entry object, with the manifest count left at 4.
    let null_line = damaged(|e| {
        e.edit(&Export::entries_file(AGENT), |l| l.push("null".to_owned()));
        e.reseal();
        e.manifest["streams"][0]["entries"]["count"] = json!(4);
        e.resign();
    });
    assert_eq!(errors(&run(&null_line).unwrap()), ["unknown_field"]);
}

#[test]
fn verify_accepts_project_created() {
    // contract: LED-009 (design/04 §2.3: `project_created` is a `system` kind, M24a)
    let created = json!({
        "actor": {"kind": "principal", "principal_id": "01JB2K70000000000000000008", "via": "api"},
        "kind": "project_created",
        "payload": {"project_id": "01JB2K70000000000000000009", "name": "sre"},
    });
    let mut l = earlier();
    l.push("system", created);
    l.checkpoint("system");
    let r = run(&l.export()).unwrap();
    assert!(r.is_valid(), "{}", summary(&Ok(r.clone())));
    assert!(errors(&r).is_empty());
}

#[test]
fn verify_accepts_quorum_kinds() {
    // contract: LED-009 (design/04 §2.3: the two-person approval kinds are v1 kinds)
    let step_up = json!({"method": "slack", "slack_user_id": "U123"});
    let recorded = json!({
        "actor": {"kind": "principal", "principal_id": "01JB2K70000000000000000008", "via": "slack"},
        "kind": "approval_decision_recorded",
        "payload": {"approval_id": "01JB2K70000000000000000002", "decision": "approve",
            "scope": "once", "required_approvals": 2, "step_up": step_up},
    });
    let voided = json!({
        "actor": {"kind": "system"},
        "kind": "approval_decision_voided",
        "payload": {"approval_id": "01JB2K70000000000000000002",
            "principal_id": "01JB2K70000000000000000008", "reason": "policy_changed"},
    });
    let mut l = earlier();
    l.push(AGENT, recorded);
    l.push(AGENT, voided);
    l.checkpoint(AGENT);
    let r = run(&l.export()).unwrap();
    assert!(r.is_valid(), "{}", summary(&Ok(r.clone())));
    assert!(errors(&r).is_empty());
}

#[test]
fn led_003_checkpoint_signature_verifies_with_pubkey_only() {
    // contract: LED-003
    let dir = TempDir::new();
    TestLedger::standard().export().write_dir(&dir.0);
    let pk = keys::parse_public_key(&key().public_key_file_text()).unwrap();
    let r = verify(&dir.0, &[pk], None).unwrap();
    assert!(
        r.is_valid() && r.checkpoints_checked() == 3,
        "{}",
        summary(&Ok(r.clone()))
    );

    let flipped = damaged(|e| {
        e.edit(&Export::checkpoints_file(AGENT), |l| {
            let at = l[0].len() - 3;
            let c = if &l[0][at..=at] == "0" { "1" } else { "0" };
            l[0].replace_range(at..=at, c);
        });
        e.reseal();
    });
    assert_eq!(
        errors(&run(&flipped).unwrap()),
        ["checkpoint_signature_invalid"]
    );

    let other = SigningKey::from_bytes(&[7; 32]).verifying_key();
    assert_eq!(
        errors(&verify(&dir.0, &[other], None).unwrap()),
        ["key_not_trusted"]
    );
}

fn standard_tar() -> &'static (Vec<u8>, Vec<Range<usize>>) {
    static TAR: OnceLock<(Vec<u8>, Vec<Range<usize>>)> = OnceLock::new();
    TAR.get_or_init(|| TestLedger::standard().export().tar())
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn led_015_verify_never_panics_on_mutations(at in any::<prop::sample::Index>(), x in 1u8.., kind in 0u8..3) {
        // contract: LED-015
        let (tar, unchecked) = standard_tar();
        let i = at.index(tar.len());
        let mut bytes = tar.clone();
        match kind {
            0 => bytes[i] ^= x,
            1 => bytes.truncate(i),
            _ => bytes.insert(i, x),
        }
        let r = verify_tar_bytes(&bytes, &[public_key()], None);
        if kind == 0 && r.as_ref().is_ok_and(VerifyReport::is_valid) {
            prop_assert!(unchecked.iter().any(|u| u.contains(&i)), "flip at {i} passed");
        }
    }
}

#[test]
fn verify_scenarios_dir_tar_and_keys() {
    let e = TestLedger::standard().export();
    let dir = TempDir::new();
    e.write_dir(&dir.0);
    let (tar, _) = e.tar();
    let tar_file = dir.0.join("export.tar");
    std::fs::write(&tar_file, &tar).unwrap();
    let from_dir = verify(&dir.0, &[public_key()], None).unwrap();
    assert_eq!(from_dir, verify(&tar_file, &[public_key()], None).unwrap());
    assert_eq!(
        from_dir,
        verify_tar_bytes(&tar, &[public_key()], None).unwrap()
    );
    let per_stream: Vec<(&str, u64, u64, u64)> = from_dir
        .streams()
        .iter()
        .map(|s| {
            (
                &s.stream_id.as_str()[..5],
                s.entries,
                s.checkpoints,
                s.loss_total,
            )
        })
        .collect();
    assert_eq!(per_stream, [("agent", 4, 2, 12), ("syste", 3, 1, 0)]);

    let keyless = verify_tar_bytes(&tar, &[], None).unwrap();
    assert!(keyless.is_valid());
    assert_eq!(warnings(&keyless), ["unanchored_keys"]);
}

#[test]
fn verify_scenarios_purge() {
    let purged = |edit: fn(&mut Value), forge: fn(&mut Value)| {
        let mut l = TestLedger::standard();
        let p = l.purge_with(AGENT, 2, edit, forge);
        l.checkpoint(AGENT);
        let anchor = json!({"kind": "purge", "seq": p.get()});
        run(&l.export_of(&[("system", 1, genesis()), (AGENT, 3, anchor)])).unwrap()
    };
    let r = purged(|_| {}, |_| {});
    assert!(r.is_valid(), "{}", summary(&Ok(r)));
    let forged = purged(|_| {}, |v| v["purged"]["from_seq"] = json!(2));
    assert_eq!(errors(&forged), ["purge_invalid"]);
    // Correctly signed, but its prior purge is an exported `tool_call_decided`.
    let not_a_purge = purged(|v| v["prior_purge"] = json!({"seq": 4}), |_| {});
    assert_eq!(errors(&not_a_purge), ["purge_invalid"]);

    // A second purge must start right after the first one's boundary (2): 3..=6, not 4..=6.
    let ledger = |from: u64, prior: bool| {
        let mut l = TestLedger::standard();
        let first = l.purge_with(AGENT, 2, |_| {}, |_| {});
        l.checkpoint(AGENT);
        l.agent_decision();
        l.checkpoint(AGENT);
        let edit = move |v: &mut Value| {
            v["purged"]["from_seq"] = json!(from);
            v["entries_deleted"] = json!(7 - from);
            if prior {
                v["prior_purge"] = json!({"seq": first.get()});
            }
        };
        let last = l.purge_with(AGENT, 6, edit, |_| {});
        l.checkpoint(AGENT);
        (l, first, last)
    };
    let second = |from: u64, prior: bool| {
        let (l, first, _) = ledger(from, prior);
        let anchor = json!({"kind": "purge", "seq": first.get()});
        run(&l.export_of(&[("system", 1, genesis()), (AGENT, 3, anchor)])).unwrap()
    };
    assert!(
        second(3, true).is_valid(),
        "{}",
        summary(&Ok(second(3, true)))
    );
    assert_eq!(errors(&second(4, true)), ["purge_invalid"]);
    assert_eq!(
        errors(&second(4, false)),
        ["purge_invalid"],
        "omitting prior_purge does not skip the check"
    );

    // With the first purge entry itself purged, the second's cumulative range (1..=6) still
    // covers a baseline checkpoint at seq 2.
    let (l, _, last) = ledger(3, true);
    let anchor = json!({"kind": "purge", "seq": last.get()});
    let e = l.export_of(&[("system", 1, genesis()), (AGENT, last.get(), anchor)]);
    let dir = TempDir::new();
    let file = dir.0.join("checkpoints.jsonl");
    let cps = &l.export().files[&Export::checkpoints_file(AGENT)];
    let at_2 = cps.split_inclusive(|b| *b == b'\n').next().unwrap();
    std::fs::write(&file, at_2).unwrap();
    let r = verify_tar_bytes(&e.tar().0, &[public_key()], Some(&file)).unwrap();
    assert!(
        r.is_valid() && warnings(&r).is_empty(),
        "{}",
        summary(&Ok(r))
    );
}

#[test]
fn verify_scenarios_purge_boundary_fork() {
    // A correctly signed boundary from another fork contradicts the exported entry at 2, and
    // the exported checkpoint at 2 when the entry is not exported.
    let mut l = TestLedger::standard();
    let fork = signed(&l.signed_checkpoint(AGENT, Seq::new(2).unwrap(), Hash32::ZERO));
    let fork = serde_json::to_value(fork).unwrap();
    let edit = move |v: &mut Value| {
        v["boundary"]["hash"] = json!(Hash32::ZERO.to_string());
        v["boundary"]["checkpoint"] = fork;
    };
    l.purge_with(AGENT, 2, edit, |_| {});
    l.checkpoint(AGENT);
    let from_cp = json!({"kind": "checkpoint", "seq": 2});
    for e in [
        l.export(),
        l.export_of(&[("system", 1, genesis()), (AGENT, 3, from_cp)]),
    ] {
        assert_eq!(errors(&run(&e).unwrap()), ["purge_invalid"]);
    }
}

#[test]
fn verify_scenarios_baselines() {
    let (old, new) = (earlier().export(), TestLedger::standard().export());
    let dir = TempDir::new();
    let file = dir.0.join("checkpoints.jsonl");
    std::fs::write(&file, &new.files[&Export::checkpoints_file(AGENT)]).unwrap();
    let r = verify_tar_bytes(&old.tar().0, &[public_key()], Some(&file)).unwrap();
    assert_eq!(errors(&r), ["baseline_rollback"]);
    assert!(
        run_against(&new, &old).unwrap().is_valid(),
        "a later export passes its earlier baseline"
    );

    // Owner question 3: an older export epoch is a rollback; a newer one is only a warning.
    let epoch2 = TestLedger::standard_epoch(2).export();
    assert_eq!(
        errors(&run_against(&new, &epoch2).unwrap()),
        ["baseline_rollback"]
    );
    let r = run_against(&epoch2, &new).unwrap();
    assert!(r.is_valid() && warnings(&r).contains(&"baseline_unverifiable".to_owned()));

    // A baseline holding two signed checkpoints that give agent seq 4 different heads.
    let mut other = earlier();
    other.agent_loss();
    other.agent_loss();
    other.checkpoint(AGENT);
    let conflict = [&new, &other.export()]
        .map(|e| e.files[&Export::checkpoints_file(AGENT)].clone())
        .concat();
    std::fs::write(&file, conflict).unwrap();
    let r = verify_tar_bytes(&old.tar().0, &[public_key()], Some(&file));
    assert!(
        matches!(r, Err(VerifyError::Read { .. })),
        "{}",
        summary(&r)
    );

    let bad = dir.0.join("bad.jsonl");
    std::fs::write(&bad, b"{\"not\":\"a checkpoint\"}\n").unwrap();
    assert!(matches!(
        verify_tar_bytes(&old.tar().0, &[], Some(&bad)),
        Err(VerifyError::Read { .. })
    ));
}

#[test]
fn verify_scenarios_key_windows() {
    // Owner question 4. An agent-only export does not carry the key's introduction: warn only.
    let r = run(&TestLedger::standard().export_of(&[(AGENT, 1, genesis())])).unwrap();
    assert!(r.is_valid(), "{}", summary(&Ok(r.clone())));
    assert_eq!(warnings(&r), ["unanchored_keys"]);

    // A checkpoint signed after the key's retirement, of a system head before it.
    let mut l = TestLedger::empty();
    l.system_entries();
    l.retire_key();
    l.clock += 10_000;
    let (seq, _, head) = l.chains[&sid("system")].entries[2].clone();
    let cp = l.signed_checkpoint("system", seq, head);
    l.chains
        .get_mut(&sid("system"))
        .unwrap()
        .checkpoints
        .push(cp);
    let found = errors(&run(&l.export()).unwrap());
    assert!(
        found.contains(&"checkpoint_signature_invalid".to_owned()),
        "{found:?}"
    );

    // keys.json hides a retirement that the exported history records.
    let mut l = TestLedger::standard();
    l.retire_key();
    l.retired = None;
    l.agent_decision();
    l.checkpoint(AGENT);
    assert_eq!(
        errors(&run(&l.export()).unwrap()),
        ["checkpoint_signature_invalid"]
    );

    // A retired key whose retirement is not in the export fails closed.
    let mut l = TestLedger::standard();
    l.retire_key();
    let r = run(&l.export_of(&[(AGENT, 1, genesis())])).unwrap();
    assert_eq!(errors(&r), ["checkpoint_signature_invalid"]);
}

#[test]
fn verify_refuses_unsafe_or_unreadable_archives() {
    let good = archive(&[("a.json", b"{}")]);
    let mut bad_sum = good.clone();
    bad_sum[0] = b'b';
    let link = [header("a", 0, b'2'), vec![0; 1024]].concat();
    let manifest = |m: &[u8]| archive(&[("manifest.json", m)]);
    let cases = [
        good[..513].to_vec(),
        good[..100].to_vec(),
        bad_sum,
        link,
        archive(&[("../a", b"")]),
        archive(&[("/a", b"")]),
        archive(&[("a", b"1"), ("a", b"2")]),
        vec![7; 2000],
        good,
        manifest(br#"{"format":"x","format_version":1}"#),
    ];
    for (i, case) in cases.iter().enumerate() {
        let r = verify_tar_bytes(case, &[], None);
        assert!(
            matches!(r, Err(VerifyError::Read { .. })),
            "case {i}: {}",
            summary(&r)
        );
    }
    let v1_garbage = manifest(br#"{"format":"fort-ledger-export","format_version":1}"#);
    let r = verify_tar_bytes(&v1_garbage, &[], None).unwrap();
    assert_eq!(errors(&r), ["manifest_signature_invalid"]);
    assert!(!r.is_valid());
}
