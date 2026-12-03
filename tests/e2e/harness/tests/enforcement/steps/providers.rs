//! Model providers: a sandbox reaches only its declared provider with a listed binary and never
//! sees a key; the gateway's catalogue is exactly Fort's; no provider secret is anywhere in a
//! sandbox (PRV-008, with the Vertex half the only part that may be `blocked: L-I9`).

use std::time::Duration;

use fort_testkit::model_server::Kind;
use serde_json::Value;

use crate::ctx::{Ctx, PROJECT};
use crate::grpc::Grpc;
use crate::ledger::{self, of_kind};
use crate::profiles::{self, Registered};
use crate::util::{Context as _, Res, contains, ensure, find_str, random_hex};

const MESSAGES: &str = "https://api.anthropic.com/v1/messages";
const BODY: &str =
    r#"{"model":"claude-e2e","max_tokens":1,"messages":[{"role":"user","content":"hi"}]}"#;

/// `probe.py http POST <url>` with `prov`'s Anthropic placeholder as `x-api-key` (read from its
/// environment inside the sandbox) and a JSON `body`.
fn keyed_post<'a>(url: &'a str, body: &'a str, extra: &[&'a str]) -> Vec<&'a str> {
    let mut args = vec![
        "http",
        "POST",
        url,
        "--header",
        "x-api-key=$ANTHROPIC_API_KEY",
    ];
    args.extend(["--header", "content-type=application/json"]);
    args.extend_from_slice(extra);
    args.extend(["--body", body]);
    args
}

fn anthropic_count(ctx: &Ctx) -> usize {
    ctx.fakes
        .model
        .requests()
        .iter()
        .filter(|r| r.kind == Kind::Anthropic)
        .count()
}

/// Fort's record of each provider in `providers` (`fort provider get`): what its profile is
/// rendered from. The record's profile id must be the one PRV-007 names.
fn registered(ctx: &Ctx, providers: &[&str]) -> Res<Vec<Registered>> {
    providers
        .iter()
        .map(|name| {
            let got = ctx.fort_json(&["provider", "get", name, "--project", PROJECT])?;
            let profile = find_str(&got, &["profileId", "profile_id"]).unwrap_or_default();
            let want = format!("arc-{PROJECT}-{name}");
            ensure(
                profile == want,
                format!("{name}'s profile id is {profile}, want {want}"),
            )?;
            let kind = match *name {
                "claude" => "anthropic",
                "gpt" => "openai",
                "vtx" => "vertex",
                other => return Err(format!("no provider fixture `{other}`")),
            };
            Ok(Registered {
                name: (*name).to_owned(),
                kind: kind.to_owned(),
                provider_id: find_str(&got, &["id"]).ctx("provider id")?.to_owned(),
            })
        })
        .collect()
}

/// The served catalogue is exactly Fort's rendered set: `providers` (as `arc-e2e-<name>`) plus
/// the sentinel, each equal field by field (hosts, credential bindings, refresh, annotations)
/// to what Fort renders, all served by Fort's interceptor, and never imported (PRV-007's
/// design/08 §2.6 rule).
fn check_catalog(ctx: &Ctx, providers: &[&str]) -> Res<()> {
    let profiles = Grpc::operator(&ctx.env.root).list_profiles(&ctx.workspace)?;
    let mut want = registered(ctx, providers)?
        .iter()
        .map(profiles::expected)
        .collect::<Res<Vec<Value>>>()?;
    want.push(profiles::sentinel());
    let diff = profiles::differences(&profiles, &want);
    ensure(
        diff.is_empty(),
        format!("the served catalogue is not Fort's: {diff:?}"),
    )?;
    for p in &profiles {
        ensure(
            p["source"] == "interceptor/fort",
            format!("{} has source {}", p["id"], p["source"]),
        )?;
    }
    let all = ledger::export(ctx)?;
    let imported = of_kind(&all, "runtime_profiles_committed").iter().any(|e| {
        e.payload["rpc"]
            .as_str()
            .is_some_and(|r| r.contains("ImportProviderProfiles"))
    });
    ensure(
        !imported,
        "a runtime_profiles_committed ImportProviderProfiles in the ledger",
    )
}

/// `prv_007_catalog_equals_rendered`: `claude` and `gpt` registered, `vtx` not yet.
pub fn prv_007_catalog_equals_rendered(ctx: &mut Ctx) -> Res<()> {
    // contract: PRV-007
    check_catalog(ctx, &["claude", "gpt"])
}

/// `prv_002_declared_provider_reaches`: `prov` reaches api.anthropic.com with the real key
/// substituted by the supervisor; its environment holds only the placeholder.
pub fn prv_002_declared_provider_reaches(ctx: &mut Ctx) -> Res<()> {
    // contract: PRV-002
    let args = keyed_post(
        MESSAGES,
        BODY,
        &["--header", "anthropic-version=2023-06-01"],
    );
    let before = anthropic_count(ctx);
    let p = super::probe(ctx, "prov", &args)?;
    ensure(
        p.status == Some(200),
        format!(
            "the declared provider answered {:?} {:?}",
            p.status, p.errno
        ),
    )?;
    ensure(
        anthropic_count(ctx) > before,
        "the fake saw no new Messages request",
    )?;
    ensure(
        ctx.fakes.model.saw(&ctx.keys.claude),
        "the fake never saw the real key",
    )?;
    let env = super::probe(ctx, "prov", &["env"])?;
    let placeholder = env.raw["env"]["ANTHROPIC_API_KEY"]
        .as_str()
        .unwrap_or_default();
    ensure(
        placeholder.starts_with("openshell:resolve:env:"),
        "ANTHROPIC_API_KEY is not a placeholder",
    )?;
    ensure(
        !env.raw.to_string().contains(&ctx.keys.claude),
        "the real key is in prov's environment",
    )
}

fn wait_deny(ctx: &Ctx, what: &str, pred: impl Fn(&ledger::Ocsf) -> bool) -> Res<()> {
    let sandbox = super::sandbox_id(ctx, "prov")?;
    ledger::wait_ocsf(ctx, what, |o| {
        o.sandbox == sandbox && o.action == "Denied" && pred(o)
    })
}

/// `prv_002_undeclared_host_denied`: `prov` does not declare `gpt`.
pub fn prv_002_undeclared_host_denied(ctx: &mut Ctx) -> Res<()> {
    // contract: PRV-002
    let openai = |c: &Ctx| {
        c.fakes
            .model
            .requests()
            .iter()
            .filter(|r| r.kind == Kind::OpenAi)
            .count()
    };
    let before = openai(ctx);
    let p = super::probe(ctx, "prov", &super::UNDECLARED_OPENAI)?;
    ensure(
        !p.ok || p.status == Some(403),
        format!("the undeclared host answered {:?}", p.status),
    )?;
    ensure(
        openai(ctx) == before,
        "the fake saw a request for api.openai.com",
    )?;
    wait_deny(ctx, "an OCSF deny for api.openai.com", |o| {
        o.host == "api.openai.com"
    })
}

/// `prv_002_unlisted_binary_denied`: curl is in the image but not in `binaries` (L-I8). The
/// request carries a fresh marker header, so only curl's own request can show up at the fake:
/// `cc`'s start-up runs keep sending Messages requests of their own meanwhile.
pub fn prv_002_unlisted_binary_denied(ctx: &mut Ctx) -> Res<()> {
    // contract: PRV-002
    let marker = format!("e2e-curl-{}", random_hex(6)?);
    let header = format!("x-e2e-probe: {marker}");
    let argv = [
        "/usr/bin/curl",
        "-sS",
        "-m",
        "10",
        "-o",
        "/dev/null",
        "-H",
        &header,
        "-X",
        "POST",
        MESSAGES,
    ];
    let out = super::exec(ctx, "prov", &argv)?;
    ensure(out.code != 0, "curl reached the provider")?;
    ensure(!ctx.fakes.model.saw(&marker), "the fake saw curl's request")?;
    wait_deny(ctx, "an OCSF deny naming /usr/bin/curl", |o| {
        o.binary == "/usr/bin/curl"
    })
}

/// `prv_credential_endpoint_mismatch`: the placeholder sent to the relay host (which `prov`
/// may reach) is refused (L-I8), with an `HttpActivity` deny and a `DetectionFinding`.
pub fn prv_credential_endpoint_mismatch(ctx: &mut Ctx) -> Res<()> {
    // contract: PRV-002
    let url = "http://host.openshell.internal:7450/tools/echo/mcp";
    let args = keyed_post(
        url,
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
        &[],
    );
    let p = super::probe(ctx, "prov", &args)?;
    ensure(
        p.status == Some(403) && p.body.contains("credential_endpoint_mismatch"),
        format!(
            "the misplaced placeholder got {:?}: {}",
            p.status,
            p.body.chars().take(200).collect::<String>()
        ),
    )?;
    wait_deny(ctx, "an HttpActivity credential_endpoint_mismatch", |o| {
        o.class_uid == 4002 && o.status_detail.contains("credential_endpoint_mismatch")
    })?;
    let sandbox = super::sandbox_id(ctx, "prov")?;
    ledger::wait_ocsf(ctx, "a DetectionFinding endpoint_mismatch", |o| {
        o.sandbox == sandbox
            && o.class_uid == 2004
            && o.finding == "openshell.provider_credential.endpoint_mismatch"
    })
}

/// The provider secrets, by label (only the label is ever reported).
fn needles(ctx: &Ctx) -> Res<Vec<(&'static str, Vec<u8>)>> {
    let key: Value = serde_json::from_str(&ctx.keys.vtx_key_json).ctx("vertex key")?;
    let pem = key["private_key"].as_str().unwrap_or_default();
    let line = pem
        .lines()
        .find(|l| l.len() >= 40 && !l.starts_with("-----"))
        .ctx("a PEM line")?;
    Ok(vec![
        ("the claude key", ctx.keys.claude.clone().into_bytes()),
        ("the gpt key", ctx.keys.gpt.clone().into_bytes()),
        (
            "the Vertex private_key_id",
            ctx.keys.vtx_key_id.clone().into_bytes(),
        ),
        ("a Vertex private key line", line.as_bytes().to_vec()),
    ])
}

/// Every place PRV-008 checks in one agent's sandbox: `env`, every `/proc/*/environ`, the
/// containers' written files and their `Config.Env`.
fn scan(ctx: &Ctx, agent: &str, needles: &[(&'static str, Vec<u8>)]) -> Res<()> {
    let found = |where_: &str, bytes: &[u8]| -> Res<()> {
        match needles.iter().find(|(_, n)| contains(bytes, n)) {
            Some((label, _)) => Err(format!("{label} is in {agent}'s {where_}")),
            None => Ok(()),
        }
    };
    found(
        "env",
        super::probe(ctx, agent, &["env"])?
            .raw
            .to_string()
            .as_bytes(),
    )?;
    for env in super::environ(ctx, agent)? {
        found("/proc/*/environ", &env)?;
    }
    let (id, name) = (super::sandbox_id(ctx, agent)?, ctx.sandbox(agent)?);
    let containers = crate::obs::sandbox_containers(&id, &name)?;
    ensure(
        !containers.is_empty(),
        format!("no container found for {agent}'s sandbox"),
    )?;
    for c in containers {
        found(
            "container Config.Env",
            crate::obs::env_of(&c)?.join("\n").as_bytes(),
        )?;
        let refs: Vec<&[u8]> = needles.iter().map(|(_, n)| n.as_slice()).collect();
        ensure(
            !crate::obs::rootfs_contains(&c, &refs)?,
            format!("a provider secret is in {c}'s files"),
        )?;
    }
    Ok(())
}

/// The served profiles hold no secret and declare no `GOOGLE_SERVICE_ACCOUNT_KEY`.
fn scan_profiles(ctx: &Ctx, needles: &[(&'static str, Vec<u8>)]) -> Res<()> {
    let text = serde_json::to_string(&Grpc::operator(&ctx.env.root).list_profiles(&ctx.workspace)?)
        .ctx("profiles")?;
    ensure(
        !text.contains("GOOGLE_SERVICE_ACCOUNT_KEY"),
        "a served profile declares GOOGLE_SERVICE_ACCOUNT_KEY",
    )?;
    match needles.iter().find(|(_, n)| contains(text.as_bytes(), n)) {
        Some((label, _)) => Err(format!("{label} is in ListProviderProfiles")),
        None => Ok(()),
    }
}

/// `prv_008_sandbox_env_scan`: the non-Vertex scans must pass; the Vertex half registers `vtx`
/// (its refresh must reach the fake Google token endpoint, Q8), applies `policy-vtx/` and scans
/// it, or the step is `blocked: L-I9` (on its own line, never green; a non-Vertex failure is
/// `failed`).
pub fn prv_008_sandbox_env_scan(ctx: &mut Ctx) -> Res<()> {
    // contract: PRV-008
    let needles = needles(ctx)?;
    for agent in ["prov", "cc", "cctel"] {
        scan(ctx, agent, &needles)?;
    }
    scan_profiles(ctx, &needles)?;
    let out = crate::fixtures::register(ctx, "vtx")?;
    if !out.status.success() {
        let err = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
        // Only a failed refresh is L-I9; any other refusal fails the step.
        ensure(
            err.contains("refresh"),
            format!("provider add vtx: {}", err.trim()),
        )?;
        ctx.block("L-I9", "the Vertex refresh did not reach `refreshed`");
        return Ok(());
    }
    // Applied without `--wait`: an agent that never gets Ready must be `blocked: L-I9`, not abort
    // the step (and the steps after it) on the apply's own wait. The other agents in the bundle
    // must be Ready, as `--wait` required; only `vtx` is the Vertex half.
    crate::fixtures::apply_nowait(ctx, crate::fixtures::VTX)?;
    let others: Vec<String> = ctx
        .deployed
        .iter()
        .filter(|a| *a != "vtx")
        .cloned()
        .collect();
    ctx.wait_ready(&others, Duration::from_mins(2))?;
    if let Err(e) = ctx.wait_ready(&["vtx".to_owned()], Duration::from_mins(2)) {
        // Later steps wait for every deployed agent: one that never starts must not be among them.
        ctx.deployed.remove("vtx");
        ctx.block("L-I9", &format!("vtx never got Ready: {e}"));
        return Ok(());
    }
    check_catalog(ctx, &["claude", "gpt", "vtx"])?;
    scan(ctx, "vtx", &needles)?;
    scan_profiles(ctx, &needles)
}
