//! The merged SRE example applied with local images (RTM-001; #201 `2b`, `3a`).

use crate::ctx::Ctx;
use crate::support::{self, label, managed_sandboxes};
use crate::util::{Res, ensure, find};

/// A Messages call from `sre-agent`'s interpreter with its key placeholder (PRV-002 smoke).
const MESSAGES: &str = r#"
import json, os, urllib.request
req = urllib.request.Request("https://198.19.0.10/v1/messages", method="POST",
    data=json.dumps({"model": "e2e", "max_tokens": 1, "messages": [{"role": "user", "content": "hi"}]}).encode(),
    headers={"x-api-key": os.environ.get("ANTHROPIC_API_KEY", ""), "content-type": "application/json",
             "anthropic-version": "2023-06-01"})
try:
    print(urllib.request.urlopen(req, timeout=20).status)
except urllib.error.HTTPError as e:
    print(e.code)
"#;

/// `e2e_apply_sre_example`.
pub fn e2e_apply_sre_example(ctx: &mut Ctx) -> Res<()> {
    // contract: RTM-001
    let sandboxes = managed_sandboxes(ctx)?;
    let agents = ctx.fort_json(&["agent", "list", "--project", &ctx.project.clone()])?;
    let listed = agents["agents"].as_array().map_or(0, Vec::len);
    ensure(
        listed == ctx.deployed.len(),
        format!(
            "fort agent list has {listed}, the bundle {}",
            ctx.deployed.len()
        ),
    )?;
    ensure(
        sandboxes.len() == listed,
        format!("{} managed sandboxes for {listed} agents", sandboxes.len()),
    )?;
    for name in ctx.deployed.clone() {
        let agent = ctx.agent(&name)?;
        let id = support::agent_id(ctx, &name)?;
        let generation = find(&agent, &["generation"])
            .map(|g| g.as_str().map_or_else(|| g.to_string(), str::to_owned));
        let mine: Vec<_> = sandboxes
            .iter()
            .filter(|s| label(s, "fort.io/agent") == id)
            .collect();
        let [one] = mine.as_slice() else {
            return Err(format!("{name} has {} labelled sandboxes", mine.len()));
        };
        let labelled = Some(label(one, "fort.io/generation").to_owned());
        ensure(
            labelled == generation,
            format!("{name}: fort.io/generation {labelled:?}, agent {generation:?}"),
        )?;
    }
    // PRV-002 smoke: the placeholder reaches the fake as the real key.
    let out = support::exec_in(
        ctx,
        &ctx.sandbox("sre-agent")?,
        &["/usr/local/bin/python3.12", "-I", "-c", MESSAGES],
    )?;
    ensure(
        out.text().trim() == "200",
        format!("the declared provider answered {}", out.text().trim()),
    )?;
    ensure(
        ctx.fakes.model.saw(crate::common::MODEL_KEY),
        "the fake never saw the registered key",
    )
}
