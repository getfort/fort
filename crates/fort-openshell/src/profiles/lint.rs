//! The lint every profile Fort serves passes (design/08 §7.1; PRV-001, PRV-003, PRV-008). It
//! re-reads the YAML (`saphyr-parser` events; no anchors, aliases, tags or second document), so
//! it checks what OpenShell will see, not what the renderer meant.

use fort_core::provider::{AZURE_SUFFIXES, ProviderKind, RenderedProfile};
use saphyr_parser::{Event, Parser};

/// Hosts no profile may name: vendor telemetry and login endpoints (design/08 §7.1).
pub const DENY_HOSTS: [&str; 8] = [
    "statsig.anthropic.com",
    "sentry.io",
    "*.sentry.io",
    "http-intake.logs.us5.datadoghq.com",
    "chatgpt.com",
    "ab.chatgpt.com",
    "auth.openai.com",
    "events.telemetry.data.nvidia.com",
];

/// A lint rule a profile breaks.
#[derive(thiserror::Error, Debug, Clone, Copy, PartialEq, Eq)]
#[error("provider profile fails lint rule {rule}")]
pub struct LintError {
    /// The rule.
    pub rule: &'static str,
}

const fn fail(rule: &'static str) -> LintError {
    LintError { rule }
}

/// The profile-id rule (design/08 §2.6, M0 L-I3): `arc-…`, at most 64 of `a-z 0-9 -`.
pub(crate) fn id_ok(id: &str) -> bool {
    id.len() <= 64
        && id.starts_with("arc-")
        && id.len() > 4
        && id
            .bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
}

/// A loaded YAML node.
#[derive(Debug)]
pub(crate) enum Node {
    Map(Vec<(String, Node)>),
    Seq(Vec<Node>),
    Str(String),
}

impl Node {
    fn get(&self, k: &str) -> Option<&Node> {
        match self {
            Node::Map(e) => e.iter().find(|(key, _)| key == k).map(|(_, v)| v),
            _ => None,
        }
    }

    fn str(&self) -> Option<&str> {
        match self {
            Node::Str(s) => Some(s),
            _ => None,
        }
    }

    fn seq(&self) -> &[Node] {
        match self {
            Node::Seq(v) => v,
            _ => &[],
        }
    }
}

enum Frame {
    Seq(Vec<Node>),
    Map(Vec<(String, Node)>, Option<String>),
}

/// One document's tree; `None` for anything outside the subset Fort renders.
pub(crate) fn load(text: &str) -> Option<Node> {
    let (mut stack, mut root, mut docs) = (Vec::<Frame>::new(), None, 0);
    for ev in Parser::new_from_str(text) {
        let node = match ev.ok()?.0 {
            Event::DocumentStart(_) => {
                docs += 1;
                if docs > 1 {
                    return None;
                }
                continue;
            }
            Event::Alias(_) => return None,
            Event::Scalar(t, _, anchor, tag) => {
                if anchor != 0 || tag.is_some() {
                    return None;
                }
                Node::Str(t.into_owned())
            }
            Event::SequenceStart(anchor, tag) | Event::MappingStart(anchor, tag)
                if anchor != 0 || tag.is_some() =>
            {
                return None;
            }
            Event::SequenceStart(..) => {
                stack.push(Frame::Seq(Vec::new()));
                continue;
            }
            Event::MappingStart(..) => {
                stack.push(Frame::Map(Vec::new(), None));
                continue;
            }
            Event::SequenceEnd | Event::MappingEnd => match stack.pop()? {
                Frame::Seq(v) => Node::Seq(v),
                Frame::Map(e, None) => Node::Map(e),
                Frame::Map(_, Some(_)) => return None,
            },
            _ => continue,
        };
        match stack.last_mut() {
            None if root.is_none() => root = Some(node),
            None => return None,
            Some(Frame::Seq(v)) => v.push(node),
            Some(Frame::Map(e, key)) => match key.take() {
                Some(k) => e.push((k, node)),
                None => match node {
                    Node::Str(k) if e.iter().all(|(seen, _)| *seen != k) => *key = Some(k),
                    _ => return None, // a non-string or repeated key
                },
            },
        }
    }
    root
}

/// Whether `host` fits `kind`'s host grammar (design/08 §2.6).
fn host_fits(kind: ProviderKind, host: &str) -> bool {
    let labels = |h: &str, n: usize| h.split('.').count() == n;
    match kind {
        ProviderKind::Anthropic => host == "api.anthropic.com",
        ProviderKind::Openai => host == "api.openai.com",
        ProviderKind::AzureOpenai => AZURE_SUFFIXES.iter().any(|s| {
            host.strip_suffix(s)
                .is_some_and(|r| r.ends_with('.') && labels(r.trim_end_matches('.'), 1))
        }),
        ProviderKind::Bedrock => ["bedrock-runtime.", "bedrock-runtime-fips."]
            .iter()
            .any(|p| {
                host.strip_prefix(p)
                    .and_then(|r| r.strip_suffix(".amazonaws.com"))
                    .is_some_and(|r| labels(r, 1))
            }),
        ProviderKind::Vertex => {
            matches!(
                host,
                "aiplatform.googleapis.com"
                    | "aiplatform.us.rep.googleapis.com"
                    | "aiplatform.eu.rep.googleapis.com"
            ) || host
                .strip_suffix("-aiplatform.googleapis.com")
                .is_some_and(|l| labels(l, 1))
        }
        ProviderKind::OpenaiCompatible => !host.is_empty(),
    }
}

/// Every rule of design/08 §7.1's `prv_001_profile_lint` on `p`, rendered for `kind`.
pub fn lint(p: &RenderedProfile, kind: ProviderKind) -> Result<(), LintError> {
    let root = load(&p.yaml).ok_or(fail("yaml"))?;
    let id = root.get("id").and_then(Node::str);
    if id != Some(p.id.as_str()) || !id_ok(&p.id) {
        return Err(fail("id"));
    }
    match root.get("binaries") {
        Some(Node::Seq(b)) if b.is_empty() => {}
        _ => return Err(fail("binaries")), // PRV-003
    }
    if root.get("discovery").is_some() {
        return Err(fail("discovery"));
    }
    let endpoints = root.get("endpoints").map(Node::seq).unwrap_or_default();
    if endpoints.is_empty() {
        return Err(fail("endpoints"));
    }
    for e in endpoints {
        let host = e.get("host").and_then(Node::str).ok_or(fail("host"))?;
        if host.contains('*') {
            return Err(fail("wildcard host"));
        }
        if DENY_HOSTS.contains(&host) || host.ends_with(".sentry.io") {
            return Err(fail("deny-listed host"));
        }
        if !host_fits(kind, host) {
            return Err(fail("host grammar"));
        }
    }
    credentials(root.get("credentials").map(Node::seq).unwrap_or_default())
}

/// Static credentials carry `stable_placeholder: true`; refresh-managed ones are exempt (their
/// own `refresh`, or named by another's `refresh.additional_outputs`). No credential may inject
/// Vertex key material (PRV-008).
fn credentials(creds: &[Node]) -> Result<(), LintError> {
    let name = |c: &Node| {
        c.get("name")
            .and_then(Node::str)
            .unwrap_or_default()
            .to_owned()
    };
    let mut minted = Vec::new();
    for c in creds {
        let outputs = c.get("refresh").and_then(|r| r.get("additional_outputs"));
        for o in outputs.map(Node::seq).unwrap_or_default() {
            let target = o
                .get("credential")
                .and_then(Node::str)
                .ok_or(fail("additional_outputs"))?;
            if !creds.iter().any(|c| name(c) == target) {
                return Err(fail("additional_outputs"));
            }
            minted.push(target.to_owned());
        }
    }
    for c in creds {
        let n = name(c);
        let envs = c.get("env_vars").map(Node::seq).unwrap_or_default();
        if n == "service_account_key"
            || envs
                .iter()
                .any(|e| e.str() == Some("GOOGLE_SERVICE_ACCOUNT_KEY"))
        {
            return Err(fail("vertex key material")); // PRV-008
        }
        let managed = c.get("refresh").is_some() || minted.contains(&n);
        let stable = c.get("stable_placeholder").and_then(Node::str) == Some("true");
        if !managed && !stable {
            return Err(fail("stable_placeholder"));
        }
    }
    Ok(())
}
