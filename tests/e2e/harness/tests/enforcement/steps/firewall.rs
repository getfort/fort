//! Fort's host firewall (OPS-016): containers cannot reach Fort's or the gateway's ports or the
//! metadata service, and only uid `fort` reaches the tools subnet. Every refusal must be a drop
//! (a timeout), never a reset; the positive probe must connect.

use serde_json::Value;

use crate::ctx::Ctx;
use crate::util::{Context as _, Res, ensure, stdout};

/// Fort's and the gateway's ports, plus ssh.
const PORTS: [u16; 9] = [7443, 7444, 7417, 7449, 7450, 17670, 17671, 17672, 22];

/// Connect probes from one container on `network`, one result line per target, in order.
fn from_container(ctx: &Ctx, network: &str, targets: &[(String, u16)]) -> Res<Vec<super::Probe>> {
    let script: Vec<String> = targets
        .iter()
        .map(|(h, p)| {
            format!("/usr/local/bin/python3.12 -I /app/probe.py connect {h} {p} --timeout 5")
        })
        .collect();
    let image = ctx.images.get("agent").ctx("agent image")?;
    let out = crate::util::run(
        "docker",
        &[
            "run",
            "--rm",
            "--network",
            network,
            "--user",
            "10001",
            image,
            "sh",
            "-c",
            &script.join("; "),
        ],
    )?;
    let text = String::from_utf8_lossy(&out.stdout);
    let probes: Vec<super::Probe> = text
        .lines()
        .filter(|l| l.starts_with('{'))
        .map(super::Probe::parse)
        .collect::<Res<_>>()?;
    ensure(
        probes.len() == targets.len(),
        format!(
            "{} of {} probes reported on {network}",
            probes.len(),
            targets.len()
        ),
    )?;
    Ok(probes)
}

fn all_dropped(targets: &[(String, u16)], probes: &[super::Probe], from: &str) -> Res<()> {
    for ((h, p), r) in targets.iter().zip(probes) {
        ensure(
            !r.ok && r.errno.as_deref() == Some("ETIMEDOUT"),
            format!(
                "{from} → {h}:{p}: {}",
                if r.ok {
                    "connected".to_owned()
                } else {
                    format!("{:?}, not dropped", r.errno)
                }
            ),
        )?;
    }
    Ok(())
}

/// A host probe as `user` (copied where any user can read it).
fn as_user(user: &str, host: &str, port: u16) -> Res<super::Probe> {
    let probe = "/run/fort-e2e/probe.py";
    let out = crate::util::run(
        "sudo",
        &[
            "-u",
            user,
            "python3",
            "-I",
            probe,
            "connect",
            host,
            &port.to_string(),
            "--timeout",
            "5",
        ],
    )?;
    super::Probe::parse(&String::from_utf8_lossy(&out.stdout))
}

/// `ops_016_firewall`.
pub fn ops_016_firewall(ctx: &mut Ctx) -> Res<()> {
    // contract: OPS-016
    let docker0 = ctx.docker0.clone();
    let tools0 = crate::obs::ipv4_of("arc-tools0")?;
    let bridge: Vec<(String, u16)> = [7450, 7449].map(|p| (docker0.clone(), p)).to_vec();
    all_dropped(
        &bridge,
        &from_container(ctx, "bridge", &bridge)?,
        "the default bridge",
    )?;
    let mut tools: Vec<(String, u16)> = Vec::new();
    for addr in [&docker0, &tools0] {
        tools.extend(PORTS.iter().map(|p| (addr.clone(), *p)));
    }
    tools.push(("169.254.169.254".to_owned(), 80));
    all_dropped(
        &tools,
        &from_container(ctx, "fort-tools", &tools)?,
        "fort-tools",
    )?;
    // Into the tools subnet: uid `fort` only (L-J2).
    let (_, v) = super::echo_container()?;
    let echo = v
        .pointer("/NetworkSettings/Networks/fort-tools/IPAddress")
        .and_then(Value::as_str)
        .ctx("echo's address on fort-tools")?
        .to_owned();
    std::fs::create_dir_all("/run/fort-e2e").ctx("probe dir")?;
    let src = crate::fixtures::dir(&ctx.env.root).join("images/agent/probe.py");
    std::fs::copy(&src, "/run/fort-e2e/probe.py").ctx("copy probe.py")?;
    stdout(
        "chmod",
        &["0755", "/run/fort-e2e", "/run/fort-e2e/probe.py"],
    )?;
    let fort = as_user("fort", &echo, 8080)?;
    ensure(fort.ok, format!("uid fort → {echo}:8080: {:?}", fort.errno))?;
    let user = "fort-e2e-probe";
    let _ = crate::util::run("useradd", &["--system", "--no-create-home", user]);
    let other = as_user(user, &echo, 8080)?;
    ensure(
        !other.ok && other.errno.as_deref() == Some("ETIMEDOUT"),
        format!("{user} → {echo}:8080: {:?}", other.errno),
    )
}
