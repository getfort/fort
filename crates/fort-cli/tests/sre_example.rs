//! The SRE example's files, as an onboarding on a real host needs them (SPA-494): the agent
//! image's working folder belongs to the user the image runs as, and the CI overlay leaves the
//! provider's environment variables to the provider.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::path::PathBuf;

fn examples() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/sre")
}

/// The words of every instruction line of a Dockerfile, in order, without comments or blanks.
fn instructions(text: &str) -> Vec<Vec<&str>> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.split_whitespace().collect())
        .collect()
}

#[test]
fn sre_002_agent_workdir_belongs_to_the_image_user() {
    // contract: SRE-002 (the agent image runs as uid 10001 and OpenShell refuses an image whose
    // working directory that user cannot use)
    let text = std::fs::read_to_string(examples().join("agent/Dockerfile")).unwrap();
    let lines = instructions(&text);
    let workdir = lines
        .iter()
        .rfind(|w| w.first() == Some(&"WORKDIR"))
        .and_then(|w| w.get(1))
        .expect("the image has a WORKDIR");
    let (user_at, user) = lines
        .iter()
        .enumerate()
        .rfind(|(_, w)| w.first() == Some(&"USER"))
        .map(|(i, w)| (i, w[1]))
        .expect("the image sets a USER");
    let uid = user.split(':').next().unwrap();
    let owned = lines[..user_at].iter().any(|w| {
        w.first() == Some(&"RUN")
            && w.contains(&"chown")
            && w.iter().any(|a| a.starts_with(uid))
            && w.contains(workdir)
    });
    assert!(
        owned,
        "no `RUN chown {uid} {workdir}` before `USER {user}`: the sandbox user cannot use the working directory"
    );
}

/// The keys under the `env:` block of an agent policy file.
fn env_keys(text: &str) -> Vec<String> {
    let mut keys = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        if line.trim_end() == "env:" {
            inside = true;
        } else if inside && line.starts_with("  ") && !line.trim_start().starts_with('#') {
            let key = line.trim_start().split(':').next().unwrap_or_default();
            keys.push(key.to_owned());
        } else if inside && !line.starts_with("  ") && !line.trim().is_empty() {
            inside = false;
        }
    }
    keys
}

#[test]
fn sre_007_ci_overlay_leaves_provider_variables_to_the_provider() {
    // contract: SRE-007 (a registered provider sets ANTHROPIC_BASE_URL and ANTHROPIC_API_KEY;
    // an agent that sets either is refused with POL-E0605)
    let path = examples().join("ci/policy/projects/sre/agents/sre-agent.yaml");
    let keys = env_keys(&std::fs::read_to_string(path).unwrap());
    assert!(!keys.is_empty(), "the overlay's env block was not read");
    for owned in ["ANTHROPIC_BASE_URL", "ANTHROPIC_API_KEY"] {
        assert!(!keys.iter().any(|k| k == owned), "the overlay sets {owned}");
    }
}
