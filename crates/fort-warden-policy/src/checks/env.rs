//! Environment name checks: E0605, W0101 (design/01 §2.4.3, §3.4), over agent env, tool-server
//! env and credential env names.

use std::sync::LazyLock;

use fort_core::policy_ir::{EnvName, RepoPath};
use regex::Regex;

use super::hosts::report;
use crate::compile::CompileEnv;
use crate::diag::{DiagCode, DiagOrigin, Diagnostic};
use crate::schema::SchemaBundle;
use crate::yaml::{Span, Spanned};

const RESERVED_PREFIXES: &[&str] = &["OPENSHELL_", "FORT_"];

/// Matched in any case.
const PROXY_NAMES: &[&str] = &["HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY"];

/// The trust-store and loader names.
const RESERVED_NAMES: &[&str] = &[
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "NODE_EXTRA_CA_CERTS",
    "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
];

/// The placeholder OpenShell's credential broker resolves.
const PLACEHOLDER: &str = "openshell:resolve:";

static SECRET_LIKE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)(secret|token|passw|api_?key|private_?key|credential)").ok());

/// Why `name` is reserved, if it is.
fn reserved(name: &str, env: &CompileEnv) -> Option<&'static str> {
    if RESERVED_PREFIXES.iter().any(|p| name.starts_with(p)) {
        return Some("uses a reserved prefix (OPENSHELL_, FORT_)");
    }
    if PROXY_NAMES.iter().any(|p| p.eq_ignore_ascii_case(name)) {
        return Some("is a proxy variable OpenShell sets");
    }
    if RESERVED_NAMES.contains(&name) {
        return Some("is a trust-store or loader variable");
    }
    env.provider_env_names
        .iter()
        .any(|p| p.as_str() == name)
        .then_some("is a provider credential variable")
}

/// One env entry: its name, and its value if it has one.
type Entry<'a> = (&'a Spanned<EnvName>, Option<&'a Spanned<String>>);

fn entries(b: &SchemaBundle) -> Vec<(&RepoPath, Entry<'_>)> {
    let mut out = Vec::new();
    for docs in b.projects.values() {
        for a in docs.agents.values() {
            out.extend(a.doc.env.iter().map(|(k, v)| (&a.file, (k, Some(v)))));
        }
        for s in docs.tool_servers.values() {
            out.extend(s.doc.env.iter().map(|(k, v)| (&s.file, (k, Some(v)))));
            out.extend(s.doc.credentials.iter().map(|c| (&s.file, (&c.env, None))));
        }
    }
    out
}

/// E0605 for a reserved name or a placeholder value; W0101 for a name that looks like a secret.
pub(crate) fn check(b: &SchemaBundle, env: &CompileEnv) -> Vec<Diagnostic> {
    let mut out = Vec::new();
    let error = |file, span: Span, message: String| {
        report(
            DiagCode::E0605,
            (file, span),
            message,
            None,
            DiagOrigin::Local,
        )
    };
    for (file, (name, value)) in entries(b) {
        let n = name.value.as_str();
        if let Some(why) = reserved(n, env) {
            out.push(error(file, name.span, format!("env name `{n}` {why}")));
        }
        if let Some(v) = value.filter(|v| v.value.contains(PLACEHOLDER)) {
            let message = format!("env `{n}` holds an OpenShell placeholder (`{PLACEHOLDER}`)");
            out.push(error(file, v.span, message));
        }
        // A credential's name is meant to hold a secret; only plain values are linted.
        let secret_like = SECRET_LIKE.as_ref().is_none_or(|r| r.is_match(n));
        if value.is_some() && secret_like {
            let message = format!(
                "env name `{n}` looks like a secret; put secrets in providers or tool credentials"
            );
            out.push(report(
                DiagCode::W0101,
                (file, name.span),
                message,
                None,
                DiagOrigin::Local,
            ));
        }
    }
    out
}
