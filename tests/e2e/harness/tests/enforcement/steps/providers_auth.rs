//! Where the supervisor places an Anthropic key (M26a; owner decision `3B` on #442). Since
//! OpenShell v0.1.8 (#4886) a key is substituted only where its provider profile says. The
//! default provider places it as `x-api-key` (Claude Code's header), so a client that sends the
//! placeholder as `Authorization: Bearer` never gets the real key. A provider registered with
//! `--auth bearer` places it there (the Python anthropic library's header, M0 L-I12).

use crate::ctx::Ctx;
use crate::fixtures;
use crate::util::{Res, ensure, random_hex};

const MESSAGES: &str = "https://api.anthropic.com/v1/messages";
const BODY: &str =
    r#"{"model":"claude-e2e","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}"#;

/// `probe.py http POST` to Messages with the placeholder as `Authorization: Bearer` and a fresh
/// marker header; the probe's answer and whether the fake saw the marker.
fn bearer_post(ctx: &Ctx, agent: &str) -> Res<(super::Probe, bool)> {
    let marker = format!("e2e-bearer-{}", random_hex(6)?);
    let marker_header = format!("x-e2e-marker={marker}");
    let args = [
        "http",
        "POST",
        MESSAGES,
        "--header",
        "authorization=Bearer $ANTHROPIC_API_KEY",
        "--header",
        "content-type=application/json",
        "--header",
        "anthropic-version=2023-06-01",
        "--header",
        &marker_header,
        "--body",
        BODY,
    ];
    let p = super::probe(ctx, agent, &args)?;
    Ok((p, ctx.fakes.model.saw(&marker)))
}

/// `prv_anthropic_default_refuses_bearer_key`: the default (`x-api-key`) provider never puts its
/// key into a client's `Authorization: Bearer` header. Whether the request is refused or reaches
/// the fake with the placeholder is recorded; either way the real key is never sent there.
pub fn prv_anthropic_default_refuses_bearer_key(ctx: &mut Ctx) -> Res<()> {
    // contract: PRV-002
    let (p, reached) = bearer_post(ctx, "prov")?;
    // Positive control: the request was sent and answered, by the proxy or by the fake.
    ensure(
        p.status.is_some() || reached,
        format!("the probe's request got no answer ({:?})", p.errno),
    )?;
    let bearer = format!("Bearer {}", ctx.keys.claude);
    ensure(
        !ctx.fakes.model.saw(&bearer),
        "the default provider sent its key as Authorization: Bearer",
    )?;
    // The outcome is evidence for the v0.1.9 re-check (L-I12), not a pass condition.
    eprintln!(
        "== e2e: default provider, Bearer client: status {:?}, errno {:?}, reached the fake: {reached}",
        p.status, p.errno
    );
    Ok(())
}

/// `prv_anthropic_bearer_provider_reaches`: `claude-b`, registered with `--auth bearer`, gets
/// its real key to the model API as `Authorization: Bearer`, and `provb`'s environment holds
/// only the placeholder. `provb` and `claude-b` are removed afterwards, so the later catalogue
/// checks see the suite's usual providers.
pub fn prv_anthropic_bearer_provider_reaches(ctx: &mut Ctx) -> Res<()> {
    // contract: PRV-002
    fixtures::register_ok(ctx, "claude-b")?;
    fixtures::apply(ctx, fixtures::BEARER)?;
    ctx.wait_all_ready()?;
    let checked = bearer_reaches(ctx);
    // Put the suite back whatever the checks said; the first error is returned.
    let back = fixtures::apply(ctx, fixtures::V2).and_then(|()| {
        ctx.fort_ok(&[
            "provider",
            "delete",
            "claude-b",
            "--project",
            crate::ctx::PROJECT,
            "--yes",
        ])
        .map(drop)
    });
    checked.and(back)
}

fn bearer_reaches(ctx: &Ctx) -> Res<()> {
    let env = super::probe(ctx, "provb", &["env"])?;
    let placeholder = env.raw["env"]["ANTHROPIC_API_KEY"]
        .as_str()
        .unwrap_or_default()
        .to_owned();
    let (p, reached) = bearer_post(ctx, "provb")?;
    ensure(
        reached,
        format!(
            "the request never reached the fake ({:?} {:?})",
            p.status, p.errno
        ),
    )?;
    // What the fake did see instead, as yes/no only: never a value (SEC-002).
    let saw = |v: &str| ctx.fakes.model.saw(v);
    let seen = format!(
        "status {:?}; the fake saw: the placeholder as Bearer {}, the bare placeholder {}, \
         the bearer key bare {}, claude's key as Bearer {}, claude's key bare {}",
        p.status,
        saw(&format!("Bearer {placeholder}")),
        saw(&placeholder),
        saw(&ctx.keys.claude_bearer),
        saw(&format!("Bearer {}", ctx.keys.claude)),
        saw(&ctx.keys.claude),
    );
    ensure(
        saw(&format!("Bearer {}", ctx.keys.claude_bearer)),
        format!("the fake never saw the real key as Authorization: Bearer ({seen})"),
    )?;
    ensure(
        placeholder.starts_with("openshell:resolve:env:"),
        "provb's ANTHROPIC_API_KEY is not a placeholder",
    )?;
    ensure(
        !env.raw.to_string().contains(&ctx.keys.claude_bearer),
        "the real key is in provb's environment",
    )
}
