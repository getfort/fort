//! The tool host and the relay: locked-down tool containers pinned by digest, the tool secret
//! only in its container, and a relay that refuses a missing or replayed attestation and
//! listens only on docker0:7450.

use std::fmt::Write as _;
use std::io::{Read as _, Write as _};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::ctx::{Ctx, PROJECT};
use crate::driver::Outcome;
use crate::fixtures::{self, tool_state};
use crate::grpc::Grpc;
use crate::ledger;
use crate::obs::{containers, env_of, inspect, lockdown_violations, pinned_image_violations};
use crate::util::{Context as _, Res, contains, ensure, now_ms, random_hex};

/// The running tool containers.
fn running_tools() -> Res<Vec<(String, Value)>> {
    crate::obs::running("arc-tool-")
}

/// `tlh_e2e_container_inspect`: every tool container is locked down (TLH-002, TLH-011).
pub fn tlh_e2e_container_inspect(_ctx: &mut Ctx) -> Res<()> {
    // contract: TLH-002
    // contract: TLH-011
    let tools = running_tools()?;
    ensure(!tools.is_empty(), "no running tool container")?;
    for (name, v) in &tools {
        let bad = lockdown_violations(v, "fort-tools");
        ensure(bad.is_empty(), format!("{name}: {bad:?}"))?;
    }
    Ok(())
}

/// `tlh_e2e_env_scan`: the tool secret is in its tool container and nowhere else.
pub fn tlh_e2e_env_scan(ctx: &mut Ctx) -> Res<()> {
    // contract: TLH-003
    let marker = ctx.keys.tool_token.clone();
    let tools = running_tools()?;
    let echo = super::echo_container()?;
    ensure(
        env_of(&echo.0)?
            .iter()
            .any(|e| e == &format!("E2E_TOOL_TOKEN={marker}")),
        "the token is not in echo's env",
    )?;
    let tool_names: Vec<&String> = tools.iter().map(|(n, _)| n).collect();
    let all = crate::util::stdout("docker", &["ps", "-a", "--format", "{{.Names}}"])?;
    for c in all
        .lines()
        .filter(|c| !c.starts_with("arc-tool-") && !tool_names.iter().any(|t| t == c))
    {
        ensure(
            !env_of(c)?.iter().any(|e| e.contains(&marker)),
            format!("the tool token is in {c}'s env"),
        )?;
    }
    let grpc = Grpc::operator(&ctx.env.root);
    for agent in ctx.deployed.clone() {
        // Every process's environment (the probe's own included), in every image: `drv` runs
        // the driver image, which answers with `driver.py environ`.
        for env in super::environ(ctx, &agent)? {
            ensure(
                !contains(&env, marker.as_bytes()),
                format!("the tool token is in {agent}'s /proc/*/environ"),
            )?;
        }
        let (id, name) = (super::sandbox_id(ctx, &agent)?, ctx.sandbox(&agent)?);
        for c in crate::obs::sandbox_containers(&id, &name)? {
            ensure(
                !crate::obs::rootfs_contains(&c, &[marker.as_bytes()])?,
                format!("the tool token is in {c}'s files"),
            )?;
        }
        let got = format!("{:?}", grpc.get_sandbox(&ctx.workspace, &name)?);
        ensure(
            !got.contains(&marker),
            format!("the tool token is in GetSandbox {agent}"),
        )?;
    }
    let providers = grpc.list_providers(&ctx.workspace)?.to_string();
    ensure(
        !providers.contains(&marker),
        "the tool token is in ListProviders",
    )
}

/// `tlh_e2e_digest_pinned`: `echo` runs the pinned digest; a digest no registry has never
/// becomes a container and the server is shown failed; re-applying `policy-v2/` removes it.
pub fn tlh_e2e_digest_pinned(ctx: &mut Ctx) -> Res<()> {
    // contract: TLH-004
    let want = ctx.images["tool"].clone();
    let digest = want
        .rsplit_once('@')
        .map(|(_, d)| d.to_owned())
        .ctx("tool digest")?;
    let echo = super::echo_container()?;
    // The pinned reference resolved here, as the tool host resolves it before creating.
    let bad = pinned_image_violations(&echo.1, &inspect(&want)?, &digest);
    ensure(
        bad.is_empty(),
        format!("echo is not pinned to {want}: {bad:?}"),
    )?;
    fixtures::apply(ctx, fixtures::BADPIN)
        .or_else(|e| if e.contains("badpin") { Ok(()) } else { Err(e) })?;
    let start = Instant::now();
    while start.elapsed() < Duration::from_mins(1) {
        let made = containers(&format!("arc-tool-{PROJECT}-badpin"))?;
        ensure(
            made.is_empty(),
            format!("a container for the unpinned digest: {made:?}"),
        )?;
        std::thread::sleep(Duration::from_secs(2));
    }
    let state = tool_state(ctx, "badpin")?;
    ensure(
        state.ends_with("FAILED"),
        format!("badpin is {state}, not failed"),
    )?;
    fixtures::apply(ctx, fixtures::V2)?;
    fixtures::wait_removed(ctx, "badpin")
}

/// One plain HTTP/1.1 POST (or GET) from the host: status and body.
pub fn http(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> Res<(u16, String)> {
    let mut s = TcpStream::connect(addr).ctx(&format!("connect {addr}"))?;
    s.set_read_timeout(Some(Duration::from_secs(10)))
        .ctx("timeout")?;
    let mut head = format!("{method} {path} HTTP/1.1\r\n");
    let has = |n: &str| headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(n));
    if !has("host") {
        let _ = write!(head, "Host: {addr}\r\n");
    }
    for (k, v) in headers
        .iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("connection"))
    {
        let _ = write!(head, "{k}: {v}\r\n");
    }
    if !has("content-length") {
        let _ = write!(head, "Content-Length: {}\r\n", body.len());
    }
    head.push_str("Connection: close\r\n\r\n");
    s.write_all(head.as_bytes()).ctx("write")?;
    s.write_all(body).ctx("write body")?;
    let mut raw = Vec::new();
    let _ = s.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .split(' ')
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ctx("an HTTP status")?;
    Ok((
        status,
        text.split_once("\r\n\r\n")
            .map(|(_, b)| b.to_owned())
            .unwrap_or_default(),
    ))
}

/// One allowed governed call from `drv`, captured on the way to the relay; a redacted summary
/// (methods, paths, header names) is kept in the artefacts, the capture itself is not.
fn capture_governed(ctx: &Ctx, marker: &str) -> Res<crate::pcap::RawRequest> {
    let file = ctx.artefact("relay.pcap")?;
    let capture = crate::pcap::Capture::start(&file)?;
    let script = super::script(ctx, "governed_call")?;
    let report = super::drive(ctx, "drv", &script, &[("marker", marker)]);
    let requests = capture.finish(&file);
    let _ = std::fs::remove_file(&file);
    ensure(
        report?.one("governed")?.outcome == Outcome::Allowed,
        "the captured call was not allowed",
    )?;
    let requests = requests?;
    let summary: Vec<Value> = requests
        .iter()
        .map(|r| {
            let names: Vec<&String> = r.headers.iter().map(|(k, _)| k).collect();
            json!({"method": r.method, "path": r.path, "headers": names})
        })
        .collect();
    std::fs::write(
        ctx.artefact("relay-requests.json")?,
        Value::Array(summary).to_string(),
    )
    .ctx("capture summary")?;
    requests
        .into_iter()
        .find(|r| {
            r.path == "/tools/echo/mcp"
                && r.header("x-fort-attest").is_some()
                && contains(&r.body, marker.as_bytes())
        })
        .ctx("the captured attested call")
}

/// `tlh_e2e_relay_without_and_replayed_attestation`: no attestation → 401 missing; one
/// allowed call captured and resent within 5 s → 401 replay; it was forwarded exactly once.
pub fn tlh_e2e_relay_without_and_replayed_attestation(ctx: &mut Ctx) -> Res<()> {
    // contract: TLH-001
    // contract: TLH-006
    let relay = format!("{}:7450", ctx.docker0);
    let mcp = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#;
    let ct = vec![("Content-Type".to_owned(), "application/json".to_owned())];
    // A host peer is accepted (L-D2, L-J4 fallback), so the refusal is the attestation's.
    let (status, body) = http(&relay, "POST", "/tools/echo/mcp", &ct, mcp)?;
    ensure(
        status == 401 && body.contains("relay_attest_missing"),
        format!("no attestation: {status} {body}"),
    )?;
    let since = now_ms();
    let drv_id = super::agent_id(ctx, "drv")?;
    let marker = format!("replay-{}", random_hex(6)?);
    let call = capture_governed(ctx, &marker)?;
    let (status, body) = http(&relay, &call.method, &call.path, &call.headers, &call.body)?;
    ensure(
        status == 401 && body.contains("relay_attest_replay"),
        format!("the replay got {status} {body}"),
    )?;
    let forwarded = super::forwarded(since, &drv_id, "echo")?;
    ensure(
        forwarded == 1,
        format!("the tool server saw {forwarded} echo call(s) from drv, want 1"),
    )?;
    for reason in ["attest_missing", "attest_replay"] {
        ledger::wait_for(
            ctx,
            &format!("relay_rejected {reason}"),
            Duration::from_secs(30),
            |all| {
                ledger::of_kind(all, "relay_rejected")
                    .iter()
                    .any(|e| e.payload["reason"] == reason)
            },
        )?;
    }
    Ok(())
}

/// `tlh_e2e_relay_listener`: exactly one product listener on 7450, on docker0's address, owned
/// by fortd; nothing there answers 2xx without an attestation.
pub fn tlh_e2e_relay_listener(ctx: &mut Ctx) -> Res<()> {
    // contract: TLH-013
    let ss = crate::util::stdout("ss", &["-Hltnp"])?;
    let on_7450: Vec<_> = fort_e2e::listeners::parse_tcp(&ss)
        .into_iter()
        .filter(|l| l.addr.ends_with(":7450"))
        .collect();
    let [one] = on_7450.as_slice() else {
        return Err(format!("listeners on 7450: {on_7450:?}"));
    };
    ensure(
        one.addr == format!("{}:7450", ctx.docker0),
        format!("the relay listens on {}", one.addr),
    )?;
    let fortd = one.pids.iter().any(|p| {
        std::fs::read_to_string(format!("/proc/{p}/cgroup"))
            .is_ok_and(|c| c.contains("fortd.service"))
    });
    ensure(fortd, "the relay's listener is not fortd's")?;
    let relay = format!("{}:7450", ctx.docker0);
    for path in ["/", "/tools/echo/mcp"] {
        let (status, _) = http(&relay, "GET", path, &[], b"")?;
        ensure(
            !(200..300).contains(&status),
            format!("GET {path} without attestation answered {status}"),
        )?;
    }
    Ok(())
}
