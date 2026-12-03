//! What `fort policy` prints: diagnostics in design/01 §2.12's annotated form, and the diff
//! report with the server's runtime effects.

use std::collections::HashMap;
use std::fmt::Write as _;

use fort_proto::v1::{ChangeKind, DiagnosticSeverity, DiffBundleResponse, RuntimeEffect};
use fort_warden_policy::{BundleSource as Src, DiagOrigin, Diagnostic, Severity, canonical_bundle};
use serde_json::{Value, json};

use super::diff_view::{DiffView, Mismatch};
use crate::cmd::bundle::short;
use crate::output::clean;
use crate::{CliError, Sink};

/// One diagnostic, local or the server's, as printed.
pub(super) struct Finding {
    pub(super) error: bool,
    code: String,
    message: String,
    file: String,
    line: u32,
    column: u32,
    end: Option<u32>,
    help: Option<String>,
    server: bool,
}

impl Finding {
    pub(super) fn local(d: &Diagnostic, strict: bool) -> Self {
        Self {
            error: d.severity == Severity::Error || strict,
            code: d.code.to_string(),
            message: d.message.clone(),
            file: d.file.as_ref().map(ToString::to_string).unwrap_or_default(),
            line: d.line,
            column: d.column,
            end: (d.end_line == d.line).then_some(d.end_column),
            help: d.help.clone(),
            server: d.origin == DiagOrigin::Server,
        }
    }

    pub(super) fn remote(d: &fort_proto::v1::Diagnostic, strict: bool) -> Self {
        Self {
            error: d.severity != i32::from(DiagnosticSeverity::Warning) || strict,
            code: d.code.clone(),
            message: d.message.clone(),
            file: d.file.clone(),
            line: d.line,
            column: d.column,
            end: None,
            help: None,
            server: true,
        }
    }

    pub(super) fn json(&self) -> Value {
        json!({
            "severity": if self.error { "error" } else { "warning" },
            "code": self.code, "message": self.message, "file": self.file,
            "line": self.line, "column": self.column, "help": self.help,
            "origin": if self.server { "server" } else { "local" },
        })
    }

    /// design/01 §2.12's annotated form, with the source line from `files`. Every text from
    /// the policy or the server goes through `clean`.
    pub(super) fn human(&self, files: &HashMap<String, String>) -> String {
        let kind = if self.error { "error" } else { "warning" };
        let mut s = format!("{kind}[{}]: {}\n", clean(&self.code), clean(&self.message));
        let file = clean(&self.file);
        if !self.file.is_empty() && self.line == 0 {
            let _ = writeln!(s, "  --> {file}");
        } else if !self.file.is_empty() {
            let _ = writeln!(s, "  --> {file}:{}:{}", self.line, self.column);
            let lines: Vec<&str> = files
                .get(&self.file)
                .map(|t| t.lines().collect())
                .unwrap_or_default();
            let at = usize::try_from(self.line)
                .ok()
                .and_then(|l| l.checked_sub(1));
            let n = self.line.to_string();
            let pad = " ".repeat(n.len());
            let text = at.and_then(|at| lines.get(at));
            let hidden =
                self.code == "POL-W0101" || at.is_some_and(|at| may_show_secret(&lines, at));
            if text.is_some() && hidden {
                let _ = writeln!(s, "{pad} |\n{n} | (not shown: the line may hold a secret)");
            } else if let Some(text) = text {
                let _ = writeln!(s, "{pad} |\n{n} | {}", clean(text));
                if self.column > 0 {
                    // A column past the line (a server's, say) is clamped to it.
                    let len = u32::try_from(text.chars().count()).unwrap_or(u32::MAX);
                    let lead = (self.column - 1).min(len);
                    let width = self
                        .end
                        .map_or(1, |e| e.saturating_sub(self.column))
                        .clamp(1, len.saturating_sub(lead).max(1));
                    let lead = " ".repeat(usize::try_from(lead).unwrap_or(0));
                    let marks = "^".repeat(usize::try_from(width).unwrap_or(1));
                    let _ = writeln!(s, "{pad} | {lead}{marks}");
                }
            }
        }
        if let Some(h) = &self.help {
            let _ = writeln!(s, "   = help: {}", clean(h));
        }
        s
    }
}

/// Words that mark a secret: the compiler's W0101 words (SEC-002).
const SECRET_WORDS: [&str; 8] = [
    "secret",
    "token",
    "passw",
    "apikey",
    "api_key",
    "privatekey",
    "private_key",
    "credential",
];

/// Whether a source line may hold a secret: it has a W0101 word, or an escape that may spell
/// one in a way the raw text hides (`"API_\u0054OKEN"`). A value can take any YAML form
/// (quoted keys, flow maps, commas), so the whole line counts.
fn may_hold_secret(line: &str) -> bool {
    let line = line.to_ascii_lowercase();
    line.contains('\\') || SECRET_WORDS.iter().any(|w| line.contains(w))
}

/// Whether the excerpt of line `at` (0-based) may show a secret: the line itself, or a line
/// above it up to and including its parent (the nearest one indented less), may hold one. A
/// value can sit under its key (`KEY:` then `- value`, `? KEY` then `: value`, `KEY: |`).
fn may_show_secret(lines: &[&str], at: usize) -> bool {
    let indent = |l: &str| l.len() - l.trim_start().len();
    let Some(own) = lines.get(at).map(|l| indent(l)) else {
        return false;
    };
    for line in lines.iter().take(at + 1).rev() {
        if may_hold_secret(line) {
            return true;
        }
        if !line.trim().is_empty() && indent(line) < own {
            return false;
        }
    }
    false
}

/// The server's warnings of an apply or a diff, in the annotated form (no excerpt).
pub(crate) fn print_server_diagnostics(
    sink: &Sink,
    diags: &[fort_proto::v1::Diagnostic],
) -> Result<(), CliError> {
    for d in diags {
        write(sink, &Finding::remote(d, false).human(&HashMap::new()))?;
    }
    Ok(())
}

/// The diagnostics a server refused a bundle with (`BUNDLE_INVALID`), in `policy validate`'s two
/// forms (SPA-615): the annotated form with the source line on `err`, or, with `json`, its JSON
/// document (`ok`, `bundle_hash`, `ir_hash`, `diagnostics`, each as `Finding::json`) on `out`.
/// `errors_only` (`-q`) leaves out the annotated form's warnings, as `policy validate -q` does.
pub(crate) fn print_refusal(
    (out, err): (&Sink, &Sink),
    diags: &[fort_proto::v1::Diagnostic],
    src: &Src,
    (json, errors_only): (bool, bool),
) -> Result<(), CliError> {
    if json {
        let hash = fort_warden_policy::bundle_hash(src)
            .ok()
            .map(|h| format!("sha256:{h}"));
        let v = json!({
            "ok": false,
            "bundle_hash": hash,
            "ir_hash": Value::Null,
            "diagnostics": diags
                .iter()
                .map(|d| Finding::remote(d, false).json())
                .collect::<Vec<_>>(),
        });
        return write(out, &format!("{v:#}\n"));
    }
    let files = files_of(src);
    for f in diags.iter().map(|d| Finding::remote(d, false)) {
        if f.error || !errors_only {
            write(err, &f.human(&files))?;
        }
    }
    Ok(())
}

pub(super) fn write(sink: &Sink, text: &str) -> Result<(), CliError> {
    let mut w = sink
        .lock()
        .map_err(|_| CliError::Internal("output lock poisoned"))?;
    w.write_all(text.as_bytes())
        .and_then(|()| w.flush())
        .map_err(|_| CliError::Internal("cannot write output"))
}

/// The bundle's files as the compiler read them, for the source lines.
pub(super) fn files_of(src: &Src) -> HashMap<String, String> {
    canonical_bundle(src)
        .map(|b| {
            b.files
                .into_iter()
                .map(|f| (f.path.to_string(), f.content))
                .collect()
        })
        .unwrap_or_default()
}

/// Prints `diags` in the annotated form to `sink` (`apply` and `compile` errors).
pub(crate) fn print_diagnostics(
    sink: &Sink,
    diags: &[Diagnostic],
    src: &Src,
) -> Result<(), CliError> {
    let files = files_of(src);
    for d in diags {
        write(sink, &Finding::local(d, false).human(&files))?;
    }
    Ok(())
}

pub(super) fn plural(n: usize, word: &str) -> String {
    format!("{n} {word}{}", if n == 1 { "" } else { "s" })
}

pub(super) fn human_diff(view: &DiffView<'_>) -> String {
    use fort_warden_policy::diff::ChangeClass;
    let (r, server) = (view.report, view.server);
    let mut out = String::new();
    for (class, title) in [
        (ChangeClass::Widening, "WIDENINGS"),
        (ChangeClass::Narrowing, "NARROWINGS"),
        (ChangeClass::Other, "OTHER CHANGES"),
    ] {
        let changes: Vec<_> = r.changes.iter().filter(|c| c.class == class).collect();
        let _ = writeln!(out, "{title} ({})", changes.len());
        for c in changes {
            let scope = match (&c.project, &c.agent) {
                (Some(p), Some(a)) => format!("{p}/{a}"),
                (Some(p), None) => p.to_string(),
                _ => "bundle".to_owned(),
            };
            let _ = write!(out, "  {} {}: {}", c.code, clean(&scope), clean(&c.message));
            if let Some(f) = &c.file {
                let _ = write!(out, " ({}:{}:{})", clean(f.as_ref()), c.line, c.column);
            }
            out.push('\n');
        }
    }
    if let Some(s) = server {
        out.push_str(&effects(s));
    }
    let _ = writeln!(
        out,
        "{}, {} — {} → sha256:{}",
        plural(r.changes.len(), "change"),
        plural(
            usize::try_from(r.widenings).unwrap_or(usize::MAX),
            "widening"
        ),
        view.baseline_hash().as_deref().unwrap_or(NO_ACTIVE),
        r.to.bundle_hash
    );
    if let Some(m) = view.mismatch() {
        out.push_str(&mismatch(&m));
    }
    out
}

const NO_ACTIVE: &str = "no active bundle";

/// Which baseline each part describes, when the two reads named different ones. They were made
/// separately; no cause or order between them is claimed.
fn mismatch(m: &Mismatch) -> String {
    let name = |h: &Option<String>| {
        h.as_deref()
            .map_or(NO_ACTIVE.to_owned(), |h| clean(h).into_owned())
    };
    let mut out = format!(
        "warning: the baselines were observed separately and differ: the changes above and the \
         exit code compare against the active bundle GetActiveBundle returned ({}); the runtime \
         effects are the server's DiffBundle answer over {}.\n",
        name(&m.semantic),
        name(&m.runtime)
    );
    if m.reported.is_some() && m.reported != m.semantic {
        let _ = writeln!(
            out,
            "warning: GetActiveBundle reported {} for a source that compiles to {}.",
            name(&m.reported),
            name(&m.semantic)
        );
    }
    out
}

/// The server's runtime effects of the change, and its warnings.
fn effects(s: &DiffBundleResponse) -> String {
    let mut out = String::new();
    let d = s.diff.clone().unwrap_or_default();
    if s.active_bundle_hash.is_empty() {
        let _ = writeln!(out, "RUNTIME EFFECTS (server, {NO_ACTIVE})");
    } else {
        let _ = writeln!(
            out,
            "RUNTIME EFFECTS (server, over {})",
            clean(&s.active_bundle_hash)
        );
    }
    for (kind, list) in [
        ("project", d.projects),
        ("agent", d.agents),
        ("tool server", d.tool_servers),
    ] {
        for c in list {
            let what = ChangeKind::try_from(c.kind).map_or("?", |k| k.as_str_name());
            let effect = RuntimeEffect::try_from(c.effect).map_or("?", |e| e.as_str_name());
            let _ = writeln!(
                out,
                "  {kind} {}/{}  {}  {}",
                clean(&c.project),
                clean(&c.name),
                short(what),
                short(effect)
            );
        }
    }
    for d in &s.diagnostics {
        out.push_str(&Finding::remote(d, false).human(&HashMap::new()));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_column_past_the_line_is_clamped() {
        let f = Finding {
            error: true,
            code: "POL-E0101".into(),
            message: "m".into(),
            file: "f.yaml".into(),
            line: 1,
            column: u32::MAX,
            end: None,
            help: None,
            server: true,
        };
        let files = HashMap::from([("f.yaml".to_owned(), "kind: Agent".to_owned())]);
        let text = f.human(&files);
        assert!(text.contains("kind: Agent"), "{text}");
        assert!(text.lines().all(|l| l.len() < 64), "{text}");
    }
}
