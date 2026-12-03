//! The gates `assemble` reads and the release notes it writes. Every suite on both
//! architectures must have an accepted e2e result for this `release.toml` in `<dist>/gates/`
//! ([`super::e2e_result`]). While `prv_008_sandbox_env_scan` is `blocked: L-I9`, Google Vertex is
//! held back (#213 `M18b-PRV008 a`): the notes say it isn't supported and why, and a support matrix
//! that lists it refuses the release.

use std::fmt::Write as _;
use std::path::Path;

use super::build::Arch;
use super::e2e_result::Gate;
use super::sums::sha256_hex;
use super::workflow::SUITES;
use crate::report::{Finding, Result, XtaskError};

/// The release notes in the layout.
pub const FILE: &str = "RELEASE-NOTES.md";
/// M20b's support-matrix page (the path is confirmed when M20b lands).
pub const SUPPORT_MATRIX: &str = "docs/guide/support-matrix.md";

const PROVIDERS: [&str; 6] = [
    "Anthropic",
    "OpenAI",
    "OpenAI-compatible",
    "Amazon Bedrock",
    "Azure OpenAI",
    "Google Vertex",
];

/// Every suite × architecture gate, for this `release.toml` and exactly the `fort` and `fortd` in
/// `dist/<arch>`; whether any holds Vertex back.
pub fn gates(dist: &Path, embedded: &str) -> Result<(Vec<Finding>, bool)> {
    let want = sha256_hex(embedded.as_bytes());
    let mut out = Vec::new();
    let mut vertex = false;
    let mut tested = Vec::new();
    for arch in Arch::ALL {
        let sha = |bin: &str| -> Result<String> {
            let path = dist.join(arch.name()).join(bin);
            std::fs::read(&path)
                .map(|b| sha256_hex(&b))
                .map_err(XtaskError::io(&path))
        };
        tested.push((arch, sha("fort")?, sha("fortd")?));
    }
    for suite in SUITES {
        for (arch, fort, fortd) in &tested {
            let name = format!("gates/{suite}-{}.json", arch.name());
            let at = |m: &str| Finding::new("RELEASE", m).at(name.clone());
            let Ok(text) = std::fs::read_to_string(dist.join(&name)) else {
                out.push(at(
                    "missing: this suite has no accepted e2e result on the tag",
                ));
                continue;
            };
            match serde_json::from_str::<Gate>(&text) {
                Ok(g)
                    if g.suite == suite
                        && g.arch == arch.name()
                        && g.release_toml_sha256 == want
                        && &g.fort_sha256 == fort
                        && &g.fortd_sha256 == fortd =>
                {
                    vertex |= g.vertex_blocked;
                }
                Ok(g) if &g.fort_sha256 != fort || &g.fortd_sha256 != fortd => {
                    out.push(at(&format!(
                        "{suite} on {} tested other binaries than dist/{}/fort and fortd",
                        arch.name(),
                        arch.name()
                    )));
                }
                Ok(_) => out.push(at("is for another suite, architecture or release.toml")),
                Err(e) => out.push(at(&format!("is not a gate result: {e}"))),
            }
        }
    }
    Ok((out, vertex))
}

/// The release notes.
pub fn render(version: &str, vertex_blocked: bool) -> String {
    let mut text = format!("# Fort {version}\n\nSupported model providers:\n\n");
    for provider in PROVIDERS
        .iter()
        .filter(|p| !(vertex_blocked && p.contains("Vertex")))
    {
        let _ = writeln!(text, "- {provider}");
    }
    if vertex_blocked {
        text.push_str("\nGoogle Vertex is not supported in this release: its token refresh through the gateway is not yet verified end to end (L-I9).\n");
    }
    text.push_str(UPGRADE);
    text
}

/// Who may be barred from approving after an upgrade to schema 13, and how to clear it (SPA-636,
/// coordinator decision on #441).
const UPGRADE: &str = "\n## After upgrading\n\n\
Fort now remembers who made each agent's last widening, and bars that person from approving the \
agent's calls (APR-003). For an agent that existed before the upgrade, Fort works this out from \
the applies it has stored. Where those cannot show whether an apply changed the agent, Fort keeps \
its people barred: everyone who applied or pre-approved an apply that carried a widening proof \
since the agent's last widening Fort can prove may be barred from approving that agent. A \
widening apply of that agent, made and pre-approved by someone else, clears it.\n\n\
A local account made before the upgrade has no person recorded. It cannot approve until root \
records one with `sudo fort admin local attest <principal id> --person <email>`, and while such \
an account is barred for an agent, no local account can approve that agent's calls.\n";

/// Lines that name Vertex as supported.
fn lists_vertex(text: &str) -> bool {
    text.lines()
        .any(|l| l.contains("Vertex") && !l.contains("not supported"))
}

/// While Vertex is held back, neither the notes nor the support matrix may list it.
pub fn check_vertex(root: &Path, notes: &str, vertex_blocked: bool) -> Result<Vec<Finding>> {
    if !vertex_blocked {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let matrix = root.join(SUPPORT_MATRIX);
    if matrix.exists() && lists_vertex(&crate::fsutil::read(&matrix)?) {
        out.push(
            Finding::new("RELEASE", "lists Google Vertex while it is blocked (L-I9)")
                .at(SUPPORT_MATRIX),
        );
    }
    if lists_vertex(notes) {
        out.push(
            Finding::new("RELEASE", "lists Google Vertex while it is blocked (L-I9)").at(FILE),
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    // The notes say who an upgrade to schema 13 may bar and how to clear it (SPA-636).
    #[test]
    fn notes_say_who_an_upgrade_may_bar() {
        let text = super::render("1.0.0", false);
        assert!(text.contains("## After upgrading"), "{text}");
        assert!(
            text.contains("made and pre-approved by someone else, clears it"),
            "{text}"
        );
        assert!(text.contains("fort admin local attest"), "{text}");
    }
}
