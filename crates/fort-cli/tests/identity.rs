//! `fort identity …`, `fort role …` and `fort system …` (design/05, design/06 §2.11): an issued
//! token is printed once on stdout, names resolve to ids, role files are strict, every subject
//! kind binds.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use fort_proto::v1::subject::Kind;
use fort_proto::v1::{GroupRef, OidcSubject, Principal, PrincipalKind, Project};
use support::{Fake, config_dir, run, scratch};

const SA_ID: &str = "01JB8Z5Q3W4X6Y7Z8A9BSERVCE";
const USER_ID: &str = "01JB8Z5Q3W4X6Y7Z8A9BMEMBR0";
const TOKEN: &str = "arc_pat_ISSUED_MARKER_abcdefghijklmnopqrstuvwxyz";

fn service_account() -> Principal {
    Principal {
        id: SA_ID.into(),
        kind: PrincipalKind::ServiceAccount.into(),
        name: "ci".into(),
        ..Principal::default()
    }
}

#[tokio::test]
async fn identity_token_issue_prints_once() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    assert_eq!(
        run(&cfg, "identity token issue ci --ttl soon", "", None)
            .await
            .code,
        2
    );
    assert!(fake.calls().is_empty());
    fake.adm(|a| {
        a.principals = vec![service_account()];
        a.token = TOKEN.into();
    });
    let r = run(&cfg, "identity token issue ci --ttl 30d -o table", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(r.out.matches(TOKEN).count(), 1, "{}", r.out);
    assert!(!r.err.contains(TOKEN));
    let issued = fake.adm(|a| a.issues[0].clone());
    assert_eq!(issued.service_account_id, SA_ID);
    assert_eq!(issued.ttl.unwrap().seconds, 30 * 86_400);

    let r = run(&cfg, "identity token issue ci -q", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(r.out, format!("{TOKEN}\n"));
    assert!(r.err.is_empty());
    let r = run(&cfg, "identity token issue ci --json", "", None).await;
    assert_eq!(r.out.matches(TOKEN).count(), 1, "{}", r.out);
    assert!(!r.err.contains(TOKEN));
}

#[tokio::test]
async fn identity_resolves_service_account() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    fake.adm(|a| a.principals = vec![service_account()]);
    assert_eq!(
        run(&cfg, "identity sa delete nosuch", "", None).await.code,
        5
    );
    assert_eq!(run(&cfg, "identity sa delete ci", "", None).await.code, 0);
    assert_eq!(
        run(
            &cfg,
            &format!("identity principal disable {USER_ID}"),
            "",
            None
        )
        .await
        .code,
        0
    );
    let seen = fake.ctl(|c| c.seen.clone());
    assert!(
        seen.iter()
            .any(|(n, s)| n == "DeleteServiceAccount" && s.contains(SA_ID))
    );
    assert!(
        seen.iter()
            .any(|(n, s)| n == "DisablePrincipal" && s.contains(USER_ID))
    );
    let r = run(&cfg, "identity slack link -o table", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains("ABCD2345"), "{}", r.out);
}

#[tokio::test]
async fn role_put_file_strict() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let file = |name: &str, text: &str| {
        let p = scratch(name);
        std::fs::write(&p, text).unwrap();
        p.display().to_string()
    };
    let unknown = file(
        "unknown.yaml",
        "name: ops\npermissions: [agents:read]\nextra: 1\n",
    );
    let r = run(&cfg, &format!("role put {unknown}"), "", None).await;
    assert_eq!(r.code, 2, "{}", r.err);
    assert!(
        r.err.contains(":3:") && r.err.contains("extra"),
        "{}",
        r.err
    );
    let typed = file("typed.yaml", "name: ops\npermissions: agents:read\n");
    assert_eq!(
        run(&cfg, &format!("role put {typed}"), "", None).await.code,
        2
    );
    let binary = scratch("binary.yaml");
    std::fs::write(&binary, [0xff, 0xfe, b'\n']).unwrap();
    let r = run(&cfg, &format!("role put {}", binary.display()), "", None).await;
    assert_eq!(r.code, 2, "not text is a bad file: {}", r.err);
    let null = file(
        "null.yaml",
        "name: ops\npermissions: [agents:read]\ndescription: null\n",
    );
    assert_eq!(
        run(&cfg, &format!("role put {null}"), "", None).await.code,
        2
    );
    assert!(fake.calls().is_empty());

    let good = file(
        "good.yaml",
        "name: ops\ndescription: On call\npermissions:\n  - agents:read\n  - agents:stop\n",
    );
    let r = run(&cfg, &format!("role put {good}"), "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    let role = fake.adm(|a| a.puts[0].role.clone().unwrap());
    assert_eq!(role.name, "ops");
    assert_eq!(role.description, "On call");
    assert_eq!(role.permissions, ["agents:read", "agents:stop"]);
}

#[tokio::test]
async fn role_bind_subjects() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    for bad in [
        "role bind ops --user bob --scope global",
        "role bind ops --group sre --scope global",
        "role bind ops --oidc corp/ --scope global",
        "role bind ops --user 01JB8Z5Q3W4X6Y7Z8A9BMEMBR0 --scope everywhere",
    ] {
        assert_eq!(run(&cfg, bad, "", None).await.code, 2, "{bad}");
    }
    assert!(fake.calls().is_empty());
    fake.adm(|a| a.principals = vec![service_account()]);
    fake.ctl(|c| {
        c.projects = vec![Project {
            id: "01JB8Z5Q3W4X6Y7Z8A9BPROJ00".into(),
            name: "sre".into(),
            ..Project::default()
        }];
    });
    for line in [
        format!("role bind ops --user {USER_ID} --scope global"),
        "role bind ops --oidc corp/alice@example.com --scope global".to_owned(),
        "role bind ops --group corp/sre --scope project:sre".to_owned(),
        "role bind ops --sa ci --scope global".to_owned(),
    ] {
        let r = run(&cfg, &line, "", None).await;
        assert_eq!(r.code, 0, "{line}: {}", r.err);
    }
    let binds = fake.adm(|a| a.binds.clone());
    let kind = |i: usize| {
        binds[i]
            .binding
            .clone()
            .unwrap()
            .subject
            .unwrap()
            .kind
            .unwrap()
    };
    assert_eq!(kind(0), Kind::UserId(USER_ID.into()));
    let oidc = OidcSubject {
        issuer_name: "corp".into(),
        subject: "alice@example.com".into(),
    };
    assert_eq!(kind(1), Kind::Oidc(oidc));
    let group = GroupRef {
        issuer_name: "corp".into(),
        name: "sre".into(),
    };
    assert_eq!(kind(2), Kind::Group(group));
    assert_eq!(
        binds[2].binding.clone().unwrap().scope,
        "project:01JB8Z5Q3W4X6Y7Z8A9BPROJ00"
    );
    assert_eq!(kind(3), Kind::ServiceAccountId(SA_ID.into()));
}

#[tokio::test]
async fn system_info_stats() {
    let cfg = config_dir();
    let _fake = Fake::signed_in(&cfg).await;
    let r = run(&cfg, "system info -o table", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(
        r.out.contains("governed") && r.out.contains("yes"),
        "{}",
        r.out
    );
    let r = run(&cfg, "system stats -o table", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    let pending = r
        .out
        .lines()
        .find(|l| l.starts_with("approvals pending"))
        .unwrap();
    assert!(pending.ends_with(" 2"), "{}", r.out);
}

#[tokio::test]
async fn ids_are_accepted_in_either_case() {
    // Core parses ids case-insensitively; the CLI sends the canonical (uppercase) form.
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    let lower = USER_ID.to_ascii_lowercase();
    let r = run(
        &cfg,
        &format!("role bind ops --user {lower} --scope global"),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.err);
    let kind = fake.adm(|a| {
        a.binds[0]
            .binding
            .clone()
            .unwrap()
            .subject
            .unwrap()
            .kind
            .unwrap()
    });
    assert_eq!(kind, Kind::UserId(USER_ID.into()));
    let r = run(
        &cfg,
        &format!("identity principal disable {lower}"),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.err);
    let seen = fake.ctl(|c| c.seen.clone());
    assert!(
        seen.iter()
            .any(|(n, s)| n == "DisablePrincipal" && s.contains(USER_ID))
    );
    assert!(
        !seen.iter().any(|(n, _)| n == "ListPrincipals"),
        "an id needs no lookup"
    );
}
