//! `fort policy diff` names its baseline honestly (SPA-518, design/01 §2.12): a first apply has
//! no active bundle, and the two separately observed baselines of `--from active` are shown
//! apart when they differ. Classification, counts and exit codes stay those of the shared report.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

mod support;

use std::path::{Path, PathBuf};

use fort_proto::v1::{
    BundleDiff, BundleFormat, BundleSource, ChangeKind, Diagnostic, DiagnosticSeverity,
    DiffBundleResponse, GetActiveBundleResponse, ObjectChange, RuntimeEffect,
};
use serde_json::{Value, json};
use support::{AGENT, Fake, Run, config_dir, edited, example, run, run_broken_stdout, scratch};
use tonic::Code;

/// A compiled fixture: its directory, tar and real prefixed identities.
struct Side {
    dir: PathBuf,
    tar: Vec<u8>,
    bundle: String,
    ir: String,
}

fn prefixed(v: &Value) -> String {
    let h = v.as_str().unwrap();
    if h.starts_with("sha256:") {
        h.to_owned()
    } else {
        format!("sha256:{h}")
    }
}

async fn compiled(cfg: &Path, dir: PathBuf) -> Side {
    let out = scratch("emit");
    let line = format!(
        "policy compile {} --emit bundle,ir --out {}",
        dir.display(),
        out.display()
    );
    assert_eq!(run(cfg, &line, "", None).await.code, 0);
    let ir: Value =
        serde_json::from_str(&std::fs::read_to_string(out.join("ir.json")).unwrap()).unwrap();
    let tar = std::fs::read(out.join("bundle.tar")).unwrap();
    Side {
        dir,
        tar,
        bundle: prefixed(&ir["bundle_hash"]),
        ir: prefixed(&ir["ir_hash"]),
    }
}

/// `GetActiveBundle` answers with `side`'s source, reporting `reported` as its hash.
#[allow(
    clippy::unnecessary_wraps,
    reason = "the fake's `active` script is an Option"
)]
fn active(side: &Side, reported: &str) -> Option<GetActiveBundleResponse> {
    Some(GetActiveBundleResponse {
        bundle_hash: reported.to_owned(),
        source: Some(BundleSource {
            format: BundleFormat::Tar.into(),
            archive: side.tar.clone(),
        }),
        ..GetActiveBundleResponse::default()
    })
}

/// `DiffBundle` reports runtime effects over `over` (empty: the server has no active bundle).
fn effects(over: &str) -> DiffBundleResponse {
    DiffBundleResponse {
        active_bundle_hash: over.to_owned(),
        diff: Some(BundleDiff {
            agents: vec![ObjectChange {
                kind: ChangeKind::Added.into(),
                project: "sre".into(),
                name: "sre-agent".into(),
                sections: Vec::new(),
                effect: RuntimeEffect::Create.into(),
            }],
            ..BundleDiff::default()
        }),
        diagnostics: vec![Diagnostic {
            code: "W0001".into(),
            severity: DiagnosticSeverity::Warning.into(),
            message: "a server warning".into(),
            ..Diagnostic::default()
        }],
        ..DiffBundleResponse::default()
    }
}

async fn diff(cfg: &Path, to: &Side, extra: &str) -> Run {
    run(
        cfg,
        &format!("policy diff --to {} {extra}", to.dir.display()),
        "",
        None,
    )
    .await
}

fn json_of(r: &Run) -> Value {
    serde_json::from_str(&r.out).unwrap_or_else(|e| panic!("{e}: {}{}", r.out, r.err))
}

/// The policy RPCs made, in order.
fn policy_calls(fake: &Fake) -> Vec<String> {
    fake.calls()
        .into_iter()
        .filter(|c| c == "GetActiveBundle" || c == "DiffBundle")
        .collect()
}

/// Fixture A's first apply: exactly these classified changes, in order.
fn assert_first_apply(v: &Value) {
    let got: Vec<(String, String)> = v["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| {
            (
                c["code"].as_str().unwrap().to_owned(),
                c["class"].as_str().unwrap().to_owned(),
            )
        })
        .collect();
    let want = [("D101", "widening"), ("D130", "other"), ("D170", "other")];
    assert_eq!(
        got,
        want.map(|(c, k)| (c.to_owned(), k.to_owned())),
        "{v:#}"
    );
    assert_eq!(v["widenings"], 1);
    assert_eq!(v["semantic_change"], true);
    assert!(
        v["changes"]
            .as_array()
            .unwrap()
            .iter()
            .all(|c| c["message"].is_string())
    );
}

#[tokio::test]
async fn policy_diff_no_active_human_and_json() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let a = compiled(&cfg, example("a")).await;
    fake.ctl(|c| c.diff = effects(""));
    let r = diff(&cfg, &a, "--format json").await;
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    let v = json_of(&r);
    assert_eq!(v["from"], json!({"bundle_hash": null, "ir_hash": null}));
    assert_eq!(v["to"], json!({"bundle_hash": a.bundle, "ir_hash": a.ir}));
    assert_first_apply(&v);
    assert!(
        v.get("baseline_mismatch").is_none(),
        "absent/absent observations agree"
    );
    assert_eq!(policy_calls(&fake), ["GetActiveBundle", "DiffBundle"]);

    let r = diff(&cfg, &a, "").await;
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    assert!(
        r.out.contains(&format!(
            "3 changes, 1 widening — no active bundle → {}",
            a.bundle
        )),
        "{}",
        r.out
    );
    for code in ["D101", "D130", "D170"] {
        assert_eq!(
            r.out.matches(&format!("  {code} ")).count(),
            1,
            "{code}: {}",
            r.out
        );
    }
    assert!(
        !r.out.contains(&a.ir) && !r.out.contains("sha256:0000"),
        "no borrowed identity: {}",
        r.out
    );
}

#[tokio::test]
async fn policy_diff_no_active_runtime_heading() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let a = compiled(&cfg, example("a")).await;
    fake.ctl(|c| c.diff = effects(""));
    let r = diff(&cfg, &a, "").await;
    assert!(
        r.out
            .contains("RUNTIME EFFECTS (server, no active bundle)\n"),
        "{}",
        r.out
    );
    assert!(
        !r.out.contains("over )") && !r.out.contains("over \n"),
        "{}",
        r.out
    );
    assert!(
        r.out.contains("agent sre/sre-agent") && r.out.contains("a server warning"),
        "{}",
        r.out
    );
    // A present baseline keeps its observed hash in the heading.
    fake.ctl(|c| {
        c.active = active(&a, &a.bundle);
        c.diff = effects(&a.bundle);
    });
    let r = diff(&cfg, &a, "").await;
    assert!(
        r.out
            .contains(&format!("RUNTIME EFFECTS (server, over {})", a.bundle)),
        "{}",
        r.out
    );
}

#[tokio::test]
async fn policy_diff_present_baseline_preserved() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let a = compiled(&cfg, example("a")).await;
    let b = compiled(
        &cfg,
        edited(
            "a",
            AGENT,
            "restart: on_failure",
            "restart: on_failure # comment",
        ),
    )
    .await;
    assert_ne!(a.bundle, b.bundle);
    assert_eq!(a.ir, b.ir, "a comment changes the bundle, not the IR");
    for (to, flag) in [(&a, ""), (&b, ""), (&b, "--fail-on-widening")] {
        fake.ctl(|c| {
            c.active = active(&a, &a.bundle);
            c.diff = effects(&a.bundle);
        });
        let r = diff(&cfg, to, &format!("--format json {flag}")).await;
        assert_eq!(r.code, 0, "{}{}", r.out, r.err);
        let v = json_of(&r);
        assert_eq!(v["from"], json!({"bundle_hash": a.bundle, "ir_hash": a.ir}));
        assert_eq!(v["to"], json!({"bundle_hash": to.bundle, "ir_hash": to.ir}));
        assert_eq!(
            (v["changes"].as_array().unwrap().len(), &v["widenings"]),
            (0, &json!(0))
        );
        let keys: std::collections::BTreeSet<&str> =
            v.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "changes",
                "from",
                "semantic_change",
                "server",
                "to",
                "widenings"
            ]
            .into()
        );
    }
}

#[tokio::test]
async fn policy_diff_local_and_offline_preserved() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let a = compiled(&cfg, example("a")).await;
    let b = compiled(
        &cfg,
        edited(
            "a",
            AGENT,
            "restart: on_failure",
            "restart: on_failure # comment",
        ),
    )
    .await;
    for offline in ["--offline", ""] {
        fake.ctl(|c| c.diff = effects(""));
        let r = diff(
            &cfg,
            &b,
            &format!("--from {} --format json {offline}", a.dir.display()),
        )
        .await;
        assert_eq!(r.code, 0, "{}{}", r.out, r.err);
        let v = json_of(&r);
        assert_eq!(
            v["from"],
            json!({"bundle_hash": a.bundle, "ir_hash": a.ir}),
            "local sides keep real hashes"
        );
        assert!(v.get("baseline_mismatch").is_none() && v.get("baseline_observations").is_none());
        assert_eq!(v.get("server").is_some(), offline.is_empty());
    }
    assert_eq!(
        policy_calls(&fake),
        ["DiffBundle"],
        "no GetActiveBundle for a local side; none offline"
    );
    let r = diff(&cfg, &b, &format!("--from {}", a.dir.display())).await;
    assert!(!r.out.contains("warning: the baselines"), "{}", r.out);
}

/// One row of the disagreement matrix: (active answer, runtime hash, exits normal/flagged).
async fn disagreement(
    cfg: &Path,
    fake: &Fake,
    a: &Side,
    row: (Option<GetActiveBundleResponse>, &str, [u8; 2]),
    want: &Value,
) {
    let (answer, runtime, exits) = row;
    for (flag, exit) in [("", exits[0]), ("--fail-on-widening", exits[1])] {
        fake.ctl(|c| {
            c.active.clone_from(&answer);
            c.diff = effects(runtime);
            c.seen.clear();
        });
        let r = diff(cfg, a, &format!("--format json {flag}")).await;
        assert_eq!(r.code, exit, "{flag}: {}{}", r.out, r.err);
        let v = json_of(&r);
        assert_eq!(v["baseline_mismatch"], true, "{v:#}");
        assert_eq!(v["baseline_observations"], *want, "{v:#}");
        assert_eq!(v["to"], json!({"bundle_hash": a.bundle, "ir_hash": a.ir}));
        let h = diff(cfg, a, flag).await;
        assert!(
            h.out
                .contains("warning: the baselines were observed separately and differ"),
            "{}",
            h.out
        );
        assert!(
            !h.out.contains("atomic") && !h.out.contains("snapshot"),
            "{}",
            h.out
        );
    }
}

fn observations(semantic: Option<&str>, reported: Option<&str>, runtime: Option<&str>) -> Value {
    json!({
        "semantic": {"source": "GetActiveBundle.source (compiled locally)", "bundle_hash": semantic, "reported_bundle_hash": reported},
        "runtime": {"source": "DiffBundle.active_bundle_hash", "bundle_hash": runtime},
    })
}

#[tokio::test]
async fn policy_diff_snapshot_disagreement() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let a = compiled(&cfg, example("a")).await;
    let b = "sha256:".to_owned() + &"b".repeat(64);
    let (ha, hb) = (a.bundle.as_str(), b.as_str());
    let rows = [
        ((None, ha, [1, 2]), observations(None, None, Some(ha))),
        (
            (active(&a, ha), "", [0, 0]),
            observations(Some(ha), Some(ha), None),
        ),
        (
            (active(&a, ha), hb, [0, 0]),
            observations(Some(ha), Some(ha), Some(hb)),
        ),
        (
            (active(&a, hb), ha, [0, 0]),
            observations(Some(ha), Some(hb), Some(ha)),
        ),
    ];
    for (row, want) in rows {
        disagreement(&cfg, &fake, &a, row, &want).await;
    }
    let made: Vec<String> = fake.ctl(|c| c.seen.iter().map(|(n, _)| n.clone()).collect());
    assert_eq!(
        made.iter().filter(|n| *n == "GetActiveBundle").count(),
        2,
        "one read per run: {made:?}"
    );
    // Matching observations name no mismatch.
    fake.ctl(|c| {
        c.active = active(&a, ha);
        c.diff = effects(ha);
    });
    let v = json_of(&diff(&cfg, &a, "--format json").await);
    assert!(v.get("baseline_mismatch").is_none() && v.get("baseline_observations").is_none());
}

#[tokio::test]
async fn policy_diff_first_apply_widenings_preserved() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let a = compiled(&cfg, example("a")).await;
    fake.ctl(|c| c.diff = effects(""));
    assert_eq!(diff(&cfg, &a, "").await.code, 1);
    let r = diff(&cfg, &a, "--fail-on-widening --format json").await;
    assert_eq!(r.code, 2, "{}{}", r.out, r.err);
    assert_first_apply(&json_of(&r));
    let p = scratch("init-p");
    assert_eq!(
        run(&cfg, &format!("init {}", p.display()), "", None)
            .await
            .code,
        0
    );
    let p = compiled(&cfg, p).await;
    for flag in ["", "--fail-on-widening"] {
        let r = diff(&cfg, &p, &format!("--format json {flag}")).await;
        assert_eq!(r.code, 1, "{flag}: {}{}", r.out, r.err);
        let v = json_of(&r);
        let codes: Vec<&str> = v["changes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c["code"].as_str().unwrap())
            .collect();
        assert_eq!((codes, &v["widenings"]), (vec!["D170"], &json!(0)));
    }
}

#[tokio::test]
async fn policy_diff_error_exit_codes() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let a = compiled(&cfg, example("a")).await;
    let x = edited("a", AGENT, "restart: on_failure", "restart: sometimes");
    let x_side = Side {
        dir: x.clone(),
        tar: Vec::new(),
        bundle: String::new(),
        ir: String::new(),
    };
    let x_target = Side {
        dir: x.clone(),
        tar: Vec::new(),
        bundle: String::new(),
        ir: String::new(),
    };
    let (xs, ad) = (x.display().to_string(), a.dir.display().to_string());
    // An invalid side is 3, before any later RPC.
    assert_eq!(diff(&cfg, &x_target, "").await.code, 3);
    assert_eq!(
        run(
            &cfg,
            &format!("policy diff --to {ad} --from {xs}"),
            "",
            None
        )
        .await
        .code,
        3
    );
    fake.ctl(|c| c.diff_invalid = Some(Vec::new()));
    assert_eq!(diff(&cfg, &a, "").await.code, 3);
    fake.ctl(|c| c.diff_invalid = None);
    // X as the active source is an invalid side too, not a first apply.
    let x_tar =
        fort_warden_policy::canonical_bundle(&fort_warden_policy::BundleSource::Dir(x.clone()))
            .unwrap()
            .tar;
    let x_active = Side {
        tar: x_tar,
        ..x_side
    };
    fake.ctl(|c| c.active = active(&x_active, "sha256:x"));
    assert_eq!(diff(&cfg, &a, "").await.code, 3);
    assert_eq!(
        policy_calls(&fake).last().map(String::as_str),
        Some("GetActiveBundle"),
        "no DiffBundle after it"
    );
    fake.ctl(|c| c.active = None);
    // Anything that could not run is 4, never a first apply or a report.
    for (rpc, code) in [
        ("GetActiveBundle", Code::Unavailable),
        ("GetActiveBundle", Code::PermissionDenied),
        ("DiffBundle", Code::Unavailable),
    ] {
        fake.ctl(|c| {
            c.fail.clear();
            c.fail.insert(rpc, code);
        });
        let r = diff(&cfg, &a, "--format json").await;
        assert_eq!(r.code, 4, "{rpc} {code:?}: {}{}", r.out, r.err);
        assert!(r.out.is_empty(), "no report: {}", r.out);
    }
    fake.ctl(|c| {
        c.fail.clear();
        c.active = Some(GetActiveBundleResponse::default());
    });
    assert_eq!(
        diff(&cfg, &a, "").await.code,
        4,
        "an active bundle without source"
    );
    assert_eq!(
        run(&cfg, &format!("policy diff --to {ad}/missing"), "", None)
            .await
            .code,
        4
    );
    assert_eq!(
        run(&cfg, &format!("policy diff --to {ad} --offline"), "", None)
            .await
            .code,
        4
    );
    fake.ctl(|c| c.active = None);
    assert_eq!(
        run_broken_stdout(&cfg, &format!("policy diff --to {ad}"))
            .await
            .code,
        4
    );
}
