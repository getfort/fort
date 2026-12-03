//! `fort policy …` and `fort init` (design/01 §2.12, R68): the local compiler, the exit codes
//! of `validate` and `diff`, and what `compile`, `hash` and `init` write.

#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]

mod support;

use std::path::Path;

use fort_proto::v1::{
    BundleDiff, BundleFormat, BundleSource, ChangeKind, Diagnostic, DiagnosticSeverity,
    DiffBundleResponse, GetActiveBundleResponse, ObjectChange, RuntimeEffect,
};
use fort_warden_policy::BundleSource as Src;
use serde_json::Value;
use support::{AGENT, Fake, config_dir, edited, example, run, scratch};

#[tokio::test]
async fn policy_validate_exit_codes() {
    let cfg = config_dir();
    let a = example("a").display().to_string();
    let r = run(&cfg, &format!("policy validate {a}"), "", None).await;
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    assert!(r.out.contains("0 errors, 0 warnings"), "{}", r.out);

    let r = run(
        &cfg,
        &format!("policy validate {a} --format json"),
        "",
        None,
    )
    .await;
    let v: Value = serde_json::from_str(&r.out).unwrap();
    assert_eq!(v["ok"], true);
    assert!(v["bundle_hash"].as_str().unwrap().starts_with("sha256:"));
    assert!(v["ir_hash"].as_str().unwrap().starts_with("sha256:"));

    // A warning passes, and fails under --strict.
    let warn = edited(
        "a",
        AGENT,
        "LOG_LEVEL: info",
        "LOG_LEVEL: info\n  GITHUB_TOKEN: hunter2-never-printed\n  \"API_TOKEN\": \"a,hunter2-quoted\"\n  \"PRIVATE_\\u004bEY\": hunter2-escaped",
    );
    let w = warn.display();
    let r = run(&cfg, &format!("policy validate {w}"), "", None).await;
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);
    assert!(r.out.contains("warning[POL-W0101]"), "{}", r.out);
    // The excerpt shows the line, never the value (SEC-002).
    assert!(
        r.out.contains("not shown: the line may hold a secret"),
        "{}",
        r.out
    );
    assert!(!r.out.contains("hunter2"), "{}", r.out);
    let r = run(&cfg, &format!("policy validate {w} --strict"), "", None).await;
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);

    // An error: the annotated form, then exit 1.
    let bad = edited("a", AGENT, "restart: on_failure", "restart: sometimes");
    let r = run(
        &cfg,
        &format!("policy validate {}", bad.display()),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    assert!(r.out.contains("error[POL-E"), "{}", r.out);
    assert!(r.out.contains(&format!("--> {AGENT}:")), "{}", r.out);
    assert!(r.out.contains("(not valid)"), "{}", r.out);
    // -q: nothing on stdout, the errors still on stderr.
    let quiet = format!("-q policy validate {}", bad.display());
    let r = run(&cfg, &quiet, "", None).await;
    assert_eq!((r.code, r.out.as_str()), (1, ""), "{}", r.err);
    assert!(r.err.contains("error[POL-"), "{}", r.err);

    // It could not run: 4, never 1 (design/01 §2.12).
    let gone = scratch("missing");
    let r = run(
        &cfg,
        &format!("policy validate {}", gone.display()),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 4, "{}{}", r.out, r.err);
}

#[tokio::test]
async fn policy_hash_matches_compiler() {
    // The card's acceptance check, on a fixture until examples/sre/policy lands (M17c).
    let a = example("a");
    let want = fort_warden_policy::bundle_hash(&Src::Dir(a.clone())).unwrap();
    let r = run(
        &config_dir(),
        &format!("policy hash {}", a.display()),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(r.out, format!("sha256:{want}\n"));
    // -q prints nothing on success.
    let r = run(
        &config_dir(),
        &format!("-q policy hash {}", a.display()),
        "",
        None,
    )
    .await;
    assert_eq!((r.code, r.out.as_str()), (0, ""));
}

#[tokio::test]
async fn policy_compile_emits_files() {
    let cfg = config_dir();
    let out = scratch("out");
    let line = format!(
        "policy compile {} --emit ir,cedar,runtime,bundle --out {}",
        example("a").display(),
        out.display()
    );
    let r = run(&cfg, &line, "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    for f in [
        "bundle.tar",
        "bundle.sha256",
        "ir.json",
        "runtime/sre/sre-agent.json",
    ] {
        assert!(out.join(f).is_file(), "{f}");
    }
    let tar = std::fs::read(out.join("bundle.tar")).unwrap();
    let hash = fort_warden_policy::bundle_hash(&Src::Tar(tar)).unwrap();
    let sha = std::fs::read_to_string(out.join("bundle.sha256")).unwrap();
    assert!(sha.starts_with(&format!("sha256:{hash}")), "{sha}");
    let cedar = std::fs::read_dir(&out)
        .unwrap()
        .filter(|e| {
            e.as_ref()
                .unwrap()
                .path()
                .extension()
                .is_some_and(|x| x == "cedar")
        })
        .count();
    assert!(cedar >= 1, "Cedar policies written");
    let ir: Value = serde_json::from_slice(&std::fs::read(out.join("ir.json")).unwrap()).unwrap();
    assert!(ir.is_object());

    let bad = format!(
        "policy compile {} --emit ir,pdf --out {}",
        example("a").display(),
        out.display()
    );
    assert_eq!(run(&cfg, &bad, "", None).await.code, 2);
}

#[tokio::test]
async fn policy_diff_offline_exit_codes() {
    let cfg = config_dir();
    let (a, b) = (example("a"), example("b"));
    let diff = |from: &Path, to: &Path, extra: &str| {
        format!(
            "policy diff --offline --from {} --to {} {extra}",
            from.display(),
            to.display()
        )
    };
    assert_eq!(run(&cfg, &diff(&a, &a, ""), "", None).await.code, 0);
    let r = run(&cfg, &diff(&b, &a, ""), "", None).await;
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    assert!(r.out.contains("WIDENINGS"), "{}", r.out);
    let r = run(&cfg, &diff(&b, &a, "--fail-on-widening"), "", None).await;
    assert_eq!(r.code, 2, "{}{}", r.out, r.err);
    let r = run(&cfg, &diff(&b, &a, "--format json"), "", None).await;
    let v: Value = serde_json::from_str(&r.out).unwrap();
    assert_eq!(v["semantic_change"], true);
    assert!(v["widenings"].as_u64().unwrap() >= 1);

    // Either side invalid: 3. A missing side could not run: 4.
    let bad = edited("a", AGENT, "restart: on_failure", "restart: sometimes");
    assert_eq!(run(&cfg, &diff(&a, &bad, ""), "", None).await.code, 3);
    assert_eq!(run(&cfg, &diff(&bad, &a, ""), "", None).await.code, 3);
    assert_eq!(
        run(&cfg, &diff(&scratch("none"), &a, ""), "", None)
            .await
            .code,
        4
    );
    // --offline needs a local `from`. diff has no usage code (2 means widenings): 4.
    let r = run(
        &cfg,
        &format!("policy diff --offline --to {}", a.display()),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 4, "{}", r.err);
    // A mistyped flag too; validate keeps its usage code 2.
    assert_eq!(run(&cfg, "policy diff --bogus", "", None).await.code, 4);
    assert_eq!(run(&cfg, "policy validate --bogus", "", None).await.code, 2);
}

#[tokio::test]
async fn policy_diff_active_uses_server() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let out = scratch("tar");
    let line = format!(
        "policy compile {} --emit bundle,ir --out {}",
        example("b").display(),
        out.display()
    );
    assert_eq!(run(&cfg, &line, "", None).await.code, 0);
    let archive = std::fs::read(out.join("bundle.tar")).unwrap();
    let ir: Value =
        serde_json::from_str(&std::fs::read_to_string(out.join("ir.json")).unwrap()).unwrap();
    let raw = ir["bundle_hash"].as_str().unwrap();
    let b_hash = if raw.starts_with("sha256:") {
        raw.to_owned()
    } else {
        format!("sha256:{raw}")
    };
    fake.ctl(|c| {
        c.active = Some(GetActiveBundleResponse {
            bundle_hash: b_hash.clone(),
            source: Some(BundleSource {
                format: BundleFormat::Tar.into(),
                archive,
            }),
            ..GetActiveBundleResponse::default()
        });
        c.diff = DiffBundleResponse {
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
            active_bundle_hash: b_hash.clone(),
            ..DiffBundleResponse::default()
        };
    });
    let r = run(
        &cfg,
        &format!("policy diff --to {}", example("a").display()),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    assert!(
        r.out
            .contains(&format!("RUNTIME EFFECTS (server, over {b_hash})")),
        "{}",
        r.out
    );
    assert!(
        r.out.contains(&format!("— {b_hash} → sha256:")),
        "{}",
        r.out
    );
    assert!(
        !r.out.contains("warning: the baselines"),
        "matching observations: {}",
        r.out
    );
    assert!(r.out.contains("sre/sre-agent"), "{}", r.out);
    let calls = fake.calls();
    assert!(calls.contains(&"GetActiveBundle".to_owned()), "{calls:?}");
    assert!(calls.contains(&"DiffBundle".to_owned()), "{calls:?}");
    let seen = fake.ctl(|c| c.seen.clone());
    assert!(
        seen.iter()
            .any(|(n, d)| n == "GetActiveBundle" && d.contains("include_source: true")),
        "{seen:?}"
    );
}

#[tokio::test]
async fn policy_init_writes_valid_repo() {
    let cfg = config_dir();
    let dir = scratch("init");
    let d = dir.display();
    let r = run(&cfg, &format!("init {d}"), "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(dir.join("fort.yaml").is_file());
    assert!(dir.join("projects/main/project.yaml").is_file());
    let r = run(&cfg, &format!("policy validate {d}"), "", None).await;
    assert_eq!(r.code, 0, "{}{}", r.out, r.err);

    // Not over existing files, unless --force.
    assert_eq!(run(&cfg, &format!("init {d}"), "", None).await.code, 1);
    assert_eq!(
        run(&cfg, &format!("init {d} --force"), "", None).await.code,
        0
    );

    // The SRE example is embedded (SPA-361); crates/fort-cli/tests/sre_init.rs checks its files.
    let sre = scratch("sre");
    let r = run(
        &cfg,
        &format!("init {} --example sre", sre.display()),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.err);
}

#[tokio::test]
async fn policy_show_writes_large_source() {
    // A bundle source over tonic's default 4 MiB answer limit (fort-api allows bundle + 1 MiB).
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let archive: Vec<u8> = (0..5 * 1024 * 1024u32).map(|i| (i % 251) as u8).collect();
    fake.ctl(|c| {
        c.active = Some(GetActiveBundleResponse {
            bundle_hash: "aaaa".into(),
            source: Some(BundleSource {
                format: BundleFormat::Tar.into(),
                archive: archive.clone(),
            }),
            ..GetActiveBundleResponse::default()
        });
    });
    let out = scratch("active.tar");
    let line = format!("policy show --source {} -o json", out.display());
    let r = run(&cfg, &line, "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(std::fs::read(&out).unwrap(), archive);
    assert!(
        !r.out.contains("archive"),
        "the source is not printed: {}",
        &r.out[..200.min(r.out.len())]
    );
    let mode =
        std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&out).unwrap().permissions());
    assert_eq!(mode & 0o777, 0o600);
    // Never over an existing file.
    assert_eq!(run(&cfg, &line, "", None).await.code, 1);
}

#[tokio::test]
async fn policy_diff_online_checks_server() {
    // A local --from, online: the server still checks `to` and reports its effects.
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let (a, b) = (example("a"), example("b"));
    let line = format!("policy diff --from {} --to {}", b.display(), a.display());
    let r = run(&cfg, &line, "", None).await;
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    assert!(r.out.contains("RUNTIME EFFECTS"), "{}", r.out);
    assert!(fake.calls().contains(&"DiffBundle".to_owned()));

    // Its server-only checks refuse `to`: an invalid side (3), with the diagnostics.
    fake.ctl(|c| {
        c.diff_invalid = Some(vec![Diagnostic {
            severity: DiagnosticSeverity::Error.into(),
            code: "POL-E0404".into(),
            message: "provider `anthropic` is not registered".into(),
            file: "projects/sre/agents/sre-agent.yaml".into(),
            line: 16,
            column: 1,
            path: String::new(),
        }]);
    });
    let r = run(&cfg, &line, "", None).await;
    assert_eq!(r.code, 3, "{}{}", r.out, r.err);
    assert!(r.err.contains("error[POL-E0404]"), "{}", r.err);
    // --offline never asks the server.
    let before = fake.calls().len();
    let off = format!(
        "policy diff --offline --from {} --to {}",
        b.display(),
        a.display()
    );
    assert_eq!(run(&cfg, &off, "", None).await.code, 1);
    assert_eq!(fake.calls().len(), before);
}
