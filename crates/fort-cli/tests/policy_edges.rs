//! `fort policy …` and `fort apply` at the edges: unreadable and odd inputs, secrets in
//! excerpts, what the server may leave out, and which exit code each gets.

#![allow(clippy::unwrap_used, clippy::panic)]

mod support;

use fort_proto::v1::{
    BundleDiff, ChangeKind, DiffBundleResponse, GetActiveBundleResponse, ObjectChange,
    RuntimeEffect,
};
use support::{AGENT, Fake, config_dir, edited, example, run, scratch};

#[tokio::test]
async fn policy_refuses_a_fifo_and_hides_values_under_secret_keys() {
    let cfg = config_dir();
    let fifo = scratch("fifo");
    assert!(
        std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success()
    );
    let r = run(
        &cfg,
        &format!("policy validate {}", fifo.display()),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 4, "{}", r.err);
    assert!(
        r.err.contains("neither a directory nor a bundle file"),
        "{}",
        r.err
    );

    // An error on a value line under a secret key never shows that line.
    let bad = edited(
        "a",
        AGENT,
        "LOG_LEVEL: info",
        "LOG_LEVEL: info\n  DB_PASSWORD:\n    - hunter2-under-key",
    );
    let r = run(
        &cfg,
        &format!("policy validate {}", bad.display()),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 1, "{}{}", r.out, r.err);
    assert!(!r.out.contains("hunter2"), "{}", r.out);
}

#[tokio::test]
async fn policy_show_without_source_fails() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.ctl(|c| {
        c.active = Some(GetActiveBundleResponse {
            bundle_hash: "aaaa".into(),
            ..GetActiveBundleResponse::default()
        });
    });
    let out = scratch("none.tar");
    let r = run(
        &cfg,
        &format!("policy show --source {}", out.display()),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 1, "{}", r.err);
    assert!(!out.exists());
}

#[tokio::test]
async fn policy_unreadable_file_is_io() {
    use std::os::unix::fs::PermissionsExt as _;
    // A repository file that cannot be read is I/O (exit 4), not an invalid policy (1 or 3).
    let cfg = config_dir();
    let dir = edited("a", AGENT, "LOG_LEVEL: info", "LOG_LEVEL: info");
    let file = dir.join(AGENT);
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read(&file).is_ok() {
        return; // running as root: permissions do not stop the read
    }
    let r = run(
        &cfg,
        &format!("policy validate {}", dir.display()),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 4, "{}{}", r.out, r.err);
    assert!(r.err.contains("cannot read"), "{}", r.err);
    let a = example("a");
    let line = format!(
        "policy diff --offline --from {} --to {}",
        a.display(),
        dir.display()
    );
    assert_eq!(run(&cfg, &line, "", None).await.code, 4);
    // apply and hash: I/O is 1 in design/06 §2.11 (4 there means permission denied), never 6.
    assert_eq!(
        run(&cfg, &format!("policy hash {}", dir.display()), "", None)
            .await
            .code,
        1
    );
    assert_eq!(
        run(&cfg, &format!("apply {}", dir.display()), "", None)
            .await
            .code,
        1
    );
}

#[tokio::test]
async fn policy_init_and_show_edges() {
    use std::os::unix::fs::PermissionsExt as _;
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    // `init` into a directory it cannot read: exit 1, nothing written.
    let locked = scratch("locked");
    std::fs::create_dir_all(&locked).unwrap();
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
    if std::fs::read_dir(&locked).is_err() {
        assert_eq!(
            run(&cfg, &format!("init {}", locked.display()), "", None)
                .await
                .code,
            1
        );
    }
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(!locked.join("fort.yaml").exists());

    // `show --source` over an existing file fails before any call.
    let taken = scratch("taken.tar");
    std::fs::write(&taken, b"x").unwrap();
    let before = fake.calls().len();
    let r = run(
        &cfg,
        &format!("policy show --source {}", taken.display()),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 1, "{}", r.err);
    assert_eq!(fake.calls().len(), before, "no call was made");
    // A failed download leaves no partial file behind.
    let fresh = scratch("fresh.tar");
    let r = run(
        &cfg,
        &format!("policy show --source {}", fresh.display()),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 5, "nothing applied: {}", r.err);
    assert!(!fresh.exists());
}

#[tokio::test]
async fn policy_diff_server_edges() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    // diff from an active bundle the server sends no source for: 4, not 3.
    fake.ctl(|c| {
        c.active = Some(GetActiveBundleResponse {
            bundle_hash: "aaaa".into(),
            ..GetActiveBundleResponse::default()
        });
        c.diff = DiffBundleResponse {
            diff: Some(BundleDiff {
                agents: vec![ObjectChange {
                    kind: ChangeKind::Added.into(),
                    project: "p\u{1b}]52;c;aGk=\u{7}".into(),
                    name: "x".into(),
                    sections: Vec::new(),
                    effect: RuntimeEffect::Create.into(),
                }],
                ..BundleDiff::default()
            }),
            ..DiffBundleResponse::default()
        };
    });
    let a = example("a").display().to_string();
    assert_eq!(
        run(&cfg, &format!("policy diff --to {a}"), "", None)
            .await
            .code,
        4
    );
    // The server's text in the diff report is cleaned.
    let r = run(&cfg, &format!("policy diff --from {a} --to {a}"), "", None).await;
    assert!(
        !r.out.contains('\u{1b}') && r.out.contains("\\u{1b}"),
        "{}",
        r.out
    );

    // A bundle over 16 MiB is invalid input: apply 6.
    let big = scratch("big.tar");
    std::fs::write(&big, vec![0u8; 16 * 1024 * 1024 + 1]).unwrap();
    assert_eq!(
        run(&cfg, &format!("apply {}", big.display()), "", None)
            .await
            .code,
        6
    );
}
