//! The merged SRE example as a test fixture (RTM-001; #201 `2b`, `3a`): `examples/sre/policy`
//! with `examples/sre/ci/policy` laid over it file by file (`demo.sh --ci`'s rule, R82), the
//! placeholder digests swapped for this run's local images, the fake model's address, and the
//! driver agents added. The repository's example is never edited.

use std::path::{Path, PathBuf};

use crate::ctx::Ctx;
use crate::util::{Context as _, Res, ensure, random_hex};

const PLACEHOLDER: &str =
    "@sha256:0000000000000000000000000000000000000000000000000000000000000000";
/// The example's images, by repository, and the local image each becomes.
const IMAGES: [(&str, &str); 2] = [
    ("ghcr.io/spawningpool/fort-examples/sre-agent", "sre-agent"),
    ("ghcr.io/spawningpool/fort-examples/ops-tools", "ops-tools"),
];

/// Which `drv` this render carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variant {
    /// `drv` as the fixture has it.
    Base,
    /// `drv` with one `rest` egress entry, `e2e-v2.invalid:443`, never contacted (L-G4).
    DrvV2,
}

/// One extra driver-image agent: its name and, for `drv-stp`, the start-up script.
#[derive(Debug, Clone)]
pub struct Extra {
    pub name: String,
    pub script: Option<String>,
}

fn copy_tree(src: &Path, dst: &Path) -> Res<()> {
    std::fs::create_dir_all(dst).ctx("mkdir")?;
    for entry in std::fs::read_dir(src)
        .ctx(&format!("read {}", src.display()))?
        .flatten()
    {
        let (from, to) = (entry.path(), dst.join(entry.file_name()));
        if from.is_dir() {
            copy_tree(&from, &to)?;
        } else {
            std::fs::copy(&from, &to).ctx("copy")?;
        }
    }
    Ok(())
}

/// The `drv.yaml` template filled for one agent.
pub fn agent_yaml(
    template: &str,
    name: &str,
    image: &str,
    script: Option<&str>,
    v2: bool,
) -> String {
    let env = script.map_or_else(
        || "{}".to_owned(),
        |s| format!("{{ DRIVER_SCRIPT_JSON: '{s}' }}"),
    );
    let egress = if v2 {
        "\n  - { name: e2e-v2, host: e2e-v2.invalid, ports: [443], access: read-only }".to_owned()
    } else {
        "[]".to_owned()
    };
    template
        .replace("${NAME}", name)
        .replace("${IMAGE_DRIVER}", image)
        .replace("${ENV}", &env)
        .replace("${EGRESS}", &egress)
}

/// The example's text with this run's images and the fake model's address (M18a's address).
pub fn localise(text: &str, images: &dyn Fn(&str) -> Option<String>) -> Res<String> {
    let mut out = text.to_owned();
    for (repo, local) in IMAGES {
        let from = format!("{repo}{PLACEHOLDER}");
        if out.contains(&from) {
            out = out.replace(&from, &images(local).ctx(local)?);
        }
    }
    let fake = format!("https://{}", fort_e2e::install::FAKE_MODEL_ADDR);
    let lines: Vec<String> = out
        .lines()
        .map(|l| match l.split_once("ANTHROPIC_BASE_URL:") {
            Some((indent, _)) => format!("{indent}ANTHROPIC_BASE_URL: {fake}"),
            None => l.to_owned(),
        })
        .collect();
    ensure(
        !lines.iter().any(|l| l.contains(PLACEHOLDER)),
        "an image digest is still a placeholder",
    )?;
    Ok(lines.join("\n") + "\n")
}

/// Renders the SRE fixture for `project` with `variant` and `extras`; the bundle directory.
pub fn render_sre(ctx: &Ctx, project: &str, variant: Variant, extras: &[Extra]) -> Res<PathBuf> {
    let out = ctx.artefact(&format!("bundle-{project}-{}", random_hex(3)?))?;
    let examples = ctx.env.root.join("examples/sre");
    copy_tree(&examples.join("policy"), &out)?;
    copy_tree(&examples.join("ci/policy"), &out)?;
    let dir = out.join("projects").join(project);
    if project != "sre" {
        std::fs::rename(out.join("projects/sre"), &dir).ctx("rename project")?;
    }
    let images = |n: &str| ctx.images.get(n).cloned();
    for sub in ["", "agents", "tool-servers", "rulesets"] {
        for entry in std::fs::read_dir(dir.join(sub))
            .ctx("render dir")?
            .flatten()
            .filter(|e| e.path().is_file())
        {
            let text = std::fs::read_to_string(entry.path()).ctx("fixture")?;
            let text = if sub.is_empty() {
                text.replace("name: sre\n", &format!("name: {project}\n"))
            } else {
                text
            };
            std::fs::write(entry.path(), localise(&text, &images)?).ctx("rendered fixture")?;
        }
    }
    let template =
        std::fs::read_to_string(ctx.env.root.join("tests/e2e/control/fixtures/drv.yaml"))
            .ctx("drv.yaml")?;
    let driver = ctx.images.get("driver").ctx("driver image")?;
    let mut agents = vec![Extra {
        name: "drv".to_owned(),
        script: None,
    }];
    agents.extend(extras.iter().cloned());
    for a in &agents {
        let yaml = agent_yaml(
            &template,
            &a.name,
            driver,
            a.script.as_deref(),
            a.name == "drv" && variant == Variant::DrvV2,
        );
        std::fs::write(dir.join("agents").join(format!("{}.yaml", a.name)), yaml)
            .ctx("agent yaml")?;
    }
    Ok(out)
}

/// Applies a rendered bundle (`fort apply --yes --wait`) and makes its agents the deployed set.
pub fn apply(ctx: &mut Ctx, bundle: &Path, project: &str) -> Res<()> {
    ctx.apply_ok(&["apply", "--yes", "--wait", &bundle.to_string_lossy()])?;
    ctx.deployed = std::fs::read_dir(bundle.join("projects").join(project).join("agents"))
        .ctx("rendered agents")?
        .flatten()
        .filter_map(|e| Some(e.path().file_stem()?.to_string_lossy().into_owned()))
        .collect();
    Ok(())
}

/// Re-renders the current project with `variant` and the current extras, and applies it;
/// `wait` adds `--wait`.
pub fn redeploy(ctx: &mut Ctx, variant: Variant, wait: bool) -> Res<()> {
    let project = ctx.project.clone();
    let bundle = render_sre(ctx, &project, variant, &ctx.extras.clone())?;
    if wait {
        return apply(ctx, &bundle, &project);
    }
    ctx.apply_ok(&["apply", "--yes", &bundle.to_string_lossy()])?;
    ctx.deployed
        .extend(ctx.extras.iter().map(|e| e.name.clone()));
    Ok(())
}
