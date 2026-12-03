//! `fort provider …` (design/08 §2.2): a secret never comes from argv and never appears in
//! output (PRV-004); each kind's flags and mode; header-only rotation; delete.

#![allow(clippy::unwrap_used, clippy::panic, clippy::indexing_slicing)]

mod support;

use std::io::IsTerminal as _;

use fort_proto::v1::{
    CredentialMode, Provider, RegisterHeader, RegisterProviderRequest, RotateProviderResponse,
    RotationKind, SandboxRotationOutcome, SecretField, register_provider_request,
    rotate_provider_request,
};
use support::{Fake, config_dir, run, scratch};

const AWS_CHILD: &str = "FORT_CLI_PRV_AWS_CHILD";

/// The header and each field's value a `RegisterProvider` stream carried.
fn received(parts: &[RegisterProviderRequest]) -> (RegisterHeader, Vec<(i32, Vec<u8>)>) {
    let mut header = None;
    let mut fields: Vec<(i32, Vec<u8>)> = Vec::new();
    for (i, p) in parts.iter().enumerate() {
        match p.msg.clone().unwrap() {
            register_provider_request::Msg::Header(h) => {
                assert_eq!(i, 0, "one header, first");
                header = Some(h);
            }
            register_provider_request::Msg::Secret(s) => {
                assert!(
                    i > 0 && s.chunk.len() <= 16 * 1024,
                    "part {i}: {} bytes",
                    s.chunk.len()
                );
                match fields.last_mut() {
                    Some((f, v)) if *f == s.field => v.extend(s.chunk),
                    _ => fields.push((s.field, s.chunk.to_vec())),
                }
            }
        }
    }
    (header.unwrap(), fields)
}

fn param(h: &RegisterHeader, key: &str) -> Option<prost_types::value::Kind> {
    h.params.as_ref()?.fields.get(key)?.kind.clone()
}

/// Every value `add` and `rotate` take is a path, a variable name, a URL, an id or a name.
fn assert_no_value_argument() {
    let cmd = fort_cli::command();
    let provider = cmd.find_subcommand("provider").unwrap();
    let globals: Vec<String> = cmd
        .get_arguments()
        .map(|a| a.get_id().to_string())
        .collect();
    let names = [
        "kind",
        "name",
        "api_key_file",
        "api_key_env",
        "base_url",
        "auth",
        "key_env",
        "base_url_env",
        "allowed_ip",
        "endpoint",
        "api_version",
        "region",
        "role_arn",
        "external_id",
        "session_name",
        "project_id",
        "service_account_key_file",
    ];
    let flags = ["api_key_stdin", "fips", "source_keys_env", "static_keys"];
    for sub in ["add", "rotate"] {
        for a in provider.find_subcommand(sub).unwrap().get_arguments() {
            let id = a.get_id().to_string();
            if globals.contains(&id) || id == "help" {
                continue;
            }
            if flags.contains(&id.as_str()) {
                assert!(
                    matches!(a.get_action(), clap::ArgAction::SetTrue),
                    "{sub} --{id}"
                );
            } else {
                assert!(
                    names.contains(&id.as_str()),
                    "{sub} --{id} could carry a secret"
                );
            }
        }
    }
}

#[tokio::test]
async fn prv_secret_never_argv() {
    // contract: PRV-004
    assert_no_value_argument();
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    support::set_context_project(&cfg, "p");
    let marker = "sk-ant-MARKER-never-printed";
    let mut value = marker.as_bytes().to_vec();
    value.extend((0..40_000u32).map(|i| b'a' + u8::try_from(i % 26).unwrap()));
    let file = scratch("api-key");
    std::fs::write(&file, &value).unwrap();

    let r = run(
        &cfg,
        &format!("provider add anthropic --api-key-file {}", file.display()),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(!r.out.contains(marker) && !r.err.contains(marker));
    let path = std::env::var("PATH").unwrap();
    let r = run(
        &cfg,
        "provider add openai --api-key-env PATH -o table",
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(!r.out.contains(&path) && !r.err.contains(&path));

    let regs = fake.adm(|a| a.registers.clone());
    let (h, fields) = received(&regs[0]);
    assert_eq!(h.name, "anthropic");
    assert_eq!(h.mode, i32::from(CredentialMode::ApiKey));
    assert_eq!(fields, [(i32::from(SecretField::ApiKey), value)]);
    assert_eq!(received(&regs[1]).1[0].1, path.as_bytes());

    if !std::io::stdin().is_terminal() {
        let r = run(
            &cfg,
            "provider add anthropic --name a2 --api-key-stdin",
            marker,
            None,
        )
        .await;
        assert_eq!(r.code, 0, "{}", r.err);
        assert!(!r.out.contains(marker) && !r.err.contains(marker));
        let regs = fake.adm(|a| a.registers.clone());
        assert_eq!(received(&regs[2]).1[0].1, marker.as_bytes());
    }
}

#[tokio::test]
async fn provider_add_kinds() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    support::set_context_project(&cfg, "p");
    // Decision 1a: no source is exit 2, before any connection; so is another kind's flag.
    for line in [
        "provider add anthropic",
        "provider add anthropic --region us-east-1 --api-key-env PATH",
        "provider add bedrock --region us-east-1 --role-arn a",
        "provider add bedrock --name b --region us-east-1",
        "provider add openai-compatible --name c --base-url https://llm.internal --auth none --api-key-env PATH",
        "provider add openai-compatible --name c --base-url ftp://llm --api-key-env PATH",
    ] {
        let r = run(&cfg, line, "", None).await;
        assert_eq!(r.code, 2, "{line}: {}", r.err);
    }
    assert!(fake.calls().is_empty(), "{:?}", fake.calls());

    let line = "provider add bedrock --name b --region us-east-1 --role-arn arn:aws:iam::1:role/r";
    assert_eq!(run(&cfg, line, "", None).await.code, 0);
    let line =
        "provider add openai-compatible --name c --base-url https://llm.example.com --auth none";
    assert_eq!(run(&cfg, line, "", None).await.code, 0);

    let marker = "MARKER-private-key";
    let key = scratch("sa.json");
    // Larger than any small first buffer: the whole key arrives intact.
    let body = "A".repeat(20 * 1024);
    let pem = format!("-----BEGIN PRIVATE KEY-----\n{marker}{body}\n-----END PRIVATE KEY-----\n");
    let json = serde_json::json!({"type": "service_account", "client_email": "sa@p.iam.gserviceaccount.com", "private_key": pem});
    std::fs::write(&key, json.to_string()).unwrap();
    // A key file without its e-mail, or not a service account's, is refused before connecting.
    let half = scratch("half.json");
    for bad in [
        serde_json::json!({"type": "service_account", "private_key": "MARKER"}),
        serde_json::json!({"type": "authorized_user", "client_email": "a@b", "private_key": "MARKER"}),
    ] {
        std::fs::write(&half, bad.to_string()).unwrap();
        let line = format!(
            "provider add vertex --name v --project-id p --region us-east5 --service-account-key-file {}",
            half.display()
        );
        assert_eq!(run(&cfg, &line, "", None).await.code, 2, "{bad}");
    }
    let line = format!(
        "provider add vertex --name v --project-id p --region us-east5 --service-account-key-file {}",
        key.display()
    );
    let r = run(&cfg, &line, "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(!r.out.contains(marker) && !r.err.contains(marker));

    let regs = fake.adm(|a| a.registers.clone());
    let (h, fields) = received(&regs[0]);
    assert_eq!(h.mode, i32::from(CredentialMode::AwsAssumeRole));
    assert!(fields.is_empty() && param(&h, "role_arn").is_some());
    let (h, fields) = received(&regs[1]);
    assert_eq!(h.mode, i32::from(CredentialMode::None));
    assert!(fields.is_empty());
    let (h, fields) = received(&regs[2]);
    assert_eq!(h.mode, i32::from(CredentialMode::GcpServiceAccount));
    let email = prost_types::value::Kind::StringValue("sa@p.iam.gserviceaccount.com".into());
    assert_eq!(param(&h, "client_email"), Some(email));
    assert_eq!(
        fields,
        [(i32::from(SecretField::GcpPrivateKey), pem.into_bytes())]
    );
}

#[tokio::test]
async fn provider_aws_keys_from_env() {
    if std::env::var_os(AWS_CHILD).is_none() {
        // The keys come from the CLI's own environment: run this test again with them set.
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["provider_aws_keys_from_env", "--exact", "--nocapture"])
            .env(AWS_CHILD, "1")
            .env("AWS_ACCESS_KEY_ID", "AKIAMARKER")
            .env("AWS_SECRET_ACCESS_KEY", "secret-MARKER")
            .env("AWS_SESSION_TOKEN", "token-MARKER")
            .status()
            .unwrap();
        assert!(child.success());
        return;
    }
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    support::set_context_project(&cfg, "p");
    let r = run(
        &cfg,
        "provider add bedrock --name s --region us-east-1 --static-keys",
        "",
        None,
    )
    .await;
    assert!(r.err.contains("long-lived AWS keys"), "{}", r.err);
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(!r.out.contains("MARKER") && !r.err.contains("MARKER"));
    let line = "provider add bedrock --name k --region us-east-1 --role-arn arn:aws:iam::1:role/r --source-keys-env";
    assert_eq!(run(&cfg, line, "", None).await.code, 0);
    let regs = fake.adm(|a| a.registers.clone());
    let want = vec![
        (
            i32::from(SecretField::AwsAccessKeyId),
            b"AKIAMARKER".to_vec(),
        ),
        (
            i32::from(SecretField::AwsSecretAccessKey),
            b"secret-MARKER".to_vec(),
        ),
        (
            i32::from(SecretField::AwsSessionToken),
            b"token-MARKER".to_vec(),
        ),
    ];
    let (h, fields) = received(&regs[0]);
    assert_eq!(h.mode, i32::from(CredentialMode::AwsStaticKeys));
    assert_eq!(fields, want);
    let (h, fields) = received(&regs[1]);
    assert_eq!(h.mode, i32::from(CredentialMode::AwsAssumeRoleSourceKeys));
    assert_eq!(fields, want);
}

#[tokio::test]
async fn provider_rotate_and_delete() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    support::set_context_project(&cfg, "p");
    assert_eq!(
        run(&cfg, "provider rotate b --region us-east-1", "", None)
            .await
            .code,
        2
    );
    fake.adm(|a| {
        a.rotate = RotateProviderResponse {
            kind: RotationKind::RefreshReconfigure.into(),
            sandboxes: vec![SandboxRotationOutcome {
                agent: "sre/sre-agent".into(),
                sandbox_id: "sbx-1".into(),
                state: "ready".into(),
            }],
            restarted_agents: vec!["sre/sre-agent".into()],
            ..RotateProviderResponse::default()
        };
    });
    // Header only: a re-mint or a role change of an assume-role provider (design/08 §3.3).
    let r = run(
        &cfg,
        "provider rotate b --role-arn arn:aws:iam::1:role/new -o table",
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(
        r.out.contains("refresh-reconfigure") && r.out.contains("sbx-1"),
        "{}",
        r.out
    );
    assert!(
        !r.out.contains("revoked"),
        "a refresh keeps its source: {}",
        r.out
    );
    let rot = fake.adm(|a| a.rotates[0].clone());
    assert_eq!(rot.len(), 1, "a header and no secret");
    let Some(rotate_provider_request::Msg::Header(h)) = rot[0].msg.clone() else {
        panic!("no header");
    };
    assert_eq!(h.name, "b");
    assert!(h.params.unwrap().fields.contains_key("role_arn"));

    fake.adm(|a| {
        a.providers = vec![Provider {
            name: "b".into(),
            status: "ready".into(),
            credential_env: vec!["AWS_BEARER".into()],
            ..Provider::default()
        }];
    });
    let r = run(&cfg, "provider get b -o table", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(r.out.contains("AWS_BEARER"), "{}", r.out);
    let r = run(&cfg, "provider delete b --yes", "", None).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert!(fake.calls().contains(&"DeleteProvider".to_owned()));
}

#[tokio::test]
async fn provider_rotation_advice() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    support::set_context_project(&cfg, "p");
    fake.adm(|a| {
        a.rotate.sandboxes = vec![SandboxRotationOutcome {
            agent: "sre/sre-agent".into(),
            sandbox_id: "sbx-1".into(),
            state: "ready".into(),
        }];
    });
    // A static replacement may retire the old key only when every sandbox is ready.
    for (state, revocable) in [("ready", true), ("pending", false)] {
        fake.adm(|a| {
            a.rotate.kind = RotationKind::StaticUpdate.into();
            a.rotate.sandboxes[0].state = state.into();
        });
        let r = run(
            &cfg,
            "provider rotate b --api-key-env PATH -o table",
            "",
            None,
        )
        .await;
        assert_eq!(r.code, 0, "{}", r.err);
        assert_eq!(r.out.contains("can be revoked"), revocable, "{}", r.out);
    }
    fake.adm(|a| a.rotate.sandboxes.clear());
    let r = run(
        &cfg,
        "provider rotate b --api-key-env PATH -o table",
        "",
        None,
    )
    .await;
    assert!(
        !r.out.contains("can be revoked"),
        "no sandbox is not every sandbox"
    );
}

#[tokio::test]
async fn provider_key_input_edges() {
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    // No project anywhere: exit 2 before any secret is read or anything is sent.
    let r = run(&cfg, "provider add anthropic --api-key-env PATH", "", None).await;
    assert_eq!(r.code, 2, "{}", r.err);
    assert!(fake.calls().is_empty());
    support::set_context_project(&cfg, "p");
    // A value typed where the variable's name belongs is never echoed.
    let r = run(
        &cfg,
        "provider add anthropic --api-key-env sk-ant-TYPED-VALUE",
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 2);
    assert!(!r.err.contains("sk-ant-TYPED-VALUE"), "{}", r.err);
    // One trailing newline (an editor's, or `echo`'s) is not part of the key.
    let file = scratch("key-crlf");
    std::fs::write(&file, "sk-file\r\n").unwrap();
    let r = run(
        &cfg,
        &format!("provider add anthropic --api-key-file {}", file.display()),
        "",
        None,
    )
    .await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(
        received(&fake.adm(|a| a.registers[0].clone())).1[0].1,
        b"sk-file"
    );
    if !std::io::stdin().is_terminal() {
        let r = run(
            &cfg,
            "provider add openai --api-key-stdin",
            "sk-piped\n",
            None,
        )
        .await;
        assert_eq!(r.code, 0, "{}", r.err);
        assert_eq!(
            received(&fake.adm(|a| a.registers[1].clone())).1[0].1,
            b"sk-piped"
        );
    }
}

#[tokio::test]
async fn provider_add_no_key_flag_no_terminal() {
    // No terminal (`stdin_tty` is false): the usage error, before anything is read or sent.
    let cfg = config_dir();
    let fake = Fake::signed_in(&cfg).await;
    support::set_context_project(&cfg, "p");
    let r = run(&cfg, "provider add anthropic", "sk-from-a-pipe\n", None).await;
    assert_eq!(r.code, 2, "{}", r.err);
    assert!(
        r.err.contains("give the API key with --api-key-file PATH"),
        "{}",
        r.err
    );
    assert!(!r.err.contains("API key: "), "{}", r.err);
    assert!(fake.calls().is_empty());
}

#[test]
fn provider_help_says_where_keys_come_from() {
    let cmd = fort_cli::command();
    let provider = cmd.find_subcommand("provider").unwrap();
    let help = |name: &str| {
        provider
            .find_subcommand(name)
            .unwrap()
            .clone()
            .render_long_help()
            .to_string()
    };
    let add = help("add");
    assert!(
        add.contains("asks for the API key at a hidden prompt"),
        "{add}"
    );
    let rotate = help("rotate");
    for flag in ["--api-key-file", "--api-key-env", "--api-key-stdin"] {
        assert!(rotate.contains(flag), "{rotate}");
    }
    assert!(rotate.contains("rotate never asks"), "{rotate}");
}
