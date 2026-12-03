//! CON-005 (design/17 §3.8, C-14): the built console references no origin but its own. Scans
//! every file of `console/dist`:
//! - absolute `http`, `https`, `ws` and `wss` URLs must start with a `console/urls.allow` entry
//!   that has a path, or equal one that has none;
//! - protocol-relative URLs (`//host…` after a quote, `=`, `(` or `,`) are refused in every file;
//! - no HTML file has an inline `<script>`, a `<style>` element, a `style` or `on…` event-handler
//!   attribute, or a `javascript:` URL;
//! - URLs written with escaped slashes (`https:\/\/…`) are found too;
//! - no file contains the demo seed's marker (demo code must not reach a production build).

use std::path::Path;

use crate::fsutil;
use crate::report::{Finding, Result, XtaskError};

/// The marker `console/src/demo` writes at start-up (`DEMO_MARKER` in `seed.ts`).
pub const DEMO_MARKER: &str = "__FORT_DEMO_SEED__";

const CONTRACT: &str = "CON-005";
const SCHEMES: &[&str] = &["http://", "https://", "ws://", "wss://"];

/// Scans the built `dist` folder against the allowlist text (`console/urls.allow`).
pub fn scan(dist: &Path, allow_text: &str) -> Result<Vec<Finding>> {
    let (allow, mut findings) = parse_allow(allow_text);
    if !dist.join("index.html").is_file() {
        findings.push(
            Finding::new(CONTRACT, "missing; the build did not produce the SPA shell")
                .at("index.html"),
        );
    }
    for path in all_files(dist)? {
        let rel = fsutil::rel(dist, &path);
        let bytes = std::fs::read(&path).map_err(XtaskError::io(&path))?;
        // `\/` is how JSON and some minifiers write `/`; scan the unescaped text.
        let text = String::from_utf8_lossy(&bytes).replace("\\/", "/");
        for url in absolute_urls(&text) {
            if !allow.iter().any(|a| a.allows(&url)) {
                findings.push(
                    Finding::new(
                        CONTRACT,
                        format!("absolute URL not in console/urls.allow: {url}"),
                    )
                    .at(rel.clone()),
                );
            }
        }
        for url in protocol_relative(&text) {
            findings.push(
                Finding::new(CONTRACT, format!("protocol-relative URL: {url}")).at(rel.clone()),
            );
        }
        let ext = path
            .extension()
            .map(|e| e.to_string_lossy().to_ascii_lowercase())
            .unwrap_or_default();
        if matches!(ext.as_str(), "html" | "htm") {
            findings.extend(html_rules(&text).into_iter().map(|f| f.at(rel.clone())));
        }
        if text.contains(DEMO_MARKER) {
            findings.push(
                Finding::new(
                    CONTRACT,
                    format!(
                        "contains the demo seed ({DEMO_MARKER}); demo code must not reach a production build"
                    ),
                )
                .at(rel),
            );
        }
    }
    findings.sort();
    findings.dedup();
    Ok(findings)
}

/// One `console/urls.allow` entry.
enum Allowed {
    /// An entry with a path: any URL starting with it.
    Prefix(String),
    /// An entry with no path (`http://localhost`): that exact URL only, so it can't match a
    /// longer host name or a port.
    Exact(String),
}

impl Allowed {
    fn allows(&self, url: &str) -> bool {
        match self {
            Self::Prefix(prefix) => url.starts_with(prefix.as_str()),
            Self::Exact(exact) => url == exact,
        }
    }
}

/// Allowlist entries (blank and `#` lines skipped). Each must be an absolute `http(s)` URL.
fn parse_allow(text: &str) -> (Vec<Allowed>, Vec<Finding>) {
    let mut allow = Vec::new();
    let mut findings = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let rest = line
            .strip_prefix("https://")
            .or_else(|| line.strip_prefix("http://"))
            .unwrap_or("");
        let host = rest.split('/').next().unwrap_or("");
        let valid_host = !host.is_empty()
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':'));
        if !valid_host {
            findings.push(
                Finding::new(
                    CONTRACT,
                    format!("entry must be an absolute http(s) URL: {line}"),
                )
                .at("console/urls.allow"),
            );
        } else if rest.contains('/') {
            allow.push(Allowed::Prefix(line.to_owned()));
        } else {
            allow.push(Allowed::Exact(line.to_owned()));
        }
    }
    (allow, findings)
}

/// Characters that end a URL inside JS, CSS or HTML text.
fn ends_url(c: char) -> bool {
    c.is_whitespace()
        || matches!(
            c,
            '"' | '\'' | '`' | ')' | '(' | '<' | '>' | '\\' | ',' | ';' | '{' | '}'
        )
}

fn absolute_urls(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    let mut out = Vec::new();
    for scheme in SCHEMES {
        let mut from = 0;
        while let Some(i) = lower.get(from..).and_then(|s| s.find(scheme)) {
            let start = from + i;
            // A scheme that is the tail of a longer word (`news://`) is not this scheme.
            let prev = lower.get(..start).and_then(|s| s.chars().next_back());
            let rest = text.get(start..).unwrap_or("");
            let len = rest.find(ends_url).unwrap_or(rest.len());
            if !prev.is_some_and(|c| c.is_ascii_alphanumeric()) {
                out.push(rest.get(..len).unwrap_or(rest).to_owned());
            }
            from = start + scheme.len();
        }
    }
    out
}

/// `//host…` URLs: a `//` right after a quote, backtick, `=`, `(` or `,` (spaces allowed between)
/// and followed by an authority: a host name (with or without dots), an IPv4 address, or an IPv6
/// literal in brackets, as in `src="//cdn.x/a.js"`, `import("//cdn")`, `url( //203.0.113.10/a)`
/// or a later `srcset` entry. Minified bundles carry no `//` comments.
fn protocol_relative(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (i, _) in text.match_indices("//") {
        let before = text
            .get(..i)
            .map(str::trim_end)
            .and_then(|s| s.chars().next_back());
        if !before.is_some_and(|c| matches!(c, '"' | '\'' | '`' | '=' | '(' | ',')) {
            continue;
        }
        let rest = text.get(i..).unwrap_or("");
        let starts_authority = rest
            .get(2..)
            .and_then(|a| a.chars().next())
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '[');
        if starts_authority {
            let len = rest.find(ends_url).unwrap_or(rest.len());
            out.push(rest.get(..len).unwrap_or(rest).to_owned());
        }
    }
    out
}

/// Rules for every HTML file (CSP `script-src 'self'; style-src 'self'`, design/17 §3.8).
fn html_rules(html: &str) -> Vec<Finding> {
    let lower = html.to_ascii_lowercase();
    let mut findings = Vec::new();
    for tag in tags(&lower, "<script") {
        if !has_attr(tag, "src") {
            findings.push(Finding::new(CONTRACT, "inline <script> without src"));
        }
    }
    if !tags(&lower, "<style").is_empty() {
        findings.push(Finding::new(CONTRACT, "<style> element"));
    }
    if lower.contains("javascript:") {
        findings.push(Finding::new(CONTRACT, "javascript: URL"));
    }
    let mut from = 0;
    while let Some(i) = lower.get(from..).and_then(|s| s.find('<')) {
        let start = from + i;
        let end = lower
            .get(start..)
            .and_then(|s| s.find('>'))
            .map_or(lower.len(), |e| start + e);
        let tag = lower.get(start..end).unwrap_or("");
        if has_attr(tag, "style") {
            findings.push(Finding::new(CONTRACT, "inline style attribute"));
        }
        if has_event_handler(tag) {
            findings.push(Finding::new(CONTRACT, "inline event handler attribute"));
        }
        from = end.max(start + 1);
    }
    findings
}

/// Whether the (lower-case) tag text has an `on<event>=` attribute.
fn has_event_handler(tag: &str) -> bool {
    tag.match_indices("on").any(|(i, _)| {
        let before = tag.get(..i).and_then(|s| s.chars().next_back());
        let name: String = tag
            .get(i + 2..)
            .unwrap_or("")
            .chars()
            .take_while(char::is_ascii_lowercase)
            .collect();
        let after = tag.get(i + 2 + name.len()..).map(str::trim_start);
        before.is_some_and(char::is_whitespace)
            && !name.is_empty()
            && after.is_some_and(|a| a.starts_with('='))
    })
}

/// The opening tags named `open` (`<script`), up to their `>`.
fn tags<'a>(lower: &'a str, open: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(i) = lower.get(from..).and_then(|s| s.find(open)) {
        let start = from + i;
        let after = lower
            .get(start + open.len()..)
            .and_then(|s| s.chars().next());
        let end = lower
            .get(start..)
            .and_then(|s| s.find('>'))
            .map_or(lower.len(), |e| start + e);
        if after.is_some_and(|c| c.is_whitespace() || c == '>' || c == '/') {
            out.push(lower.get(start..end).unwrap_or(""));
        }
        from = end.max(start + 1);
    }
    out
}

/// Whether the (lower-case) tag text has the attribute `name` (`name=` after whitespace).
fn has_attr(tag: &str, name: &str) -> bool {
    tag.match_indices(name).any(|(i, _)| {
        let before = tag.get(..i).and_then(|s| s.chars().next_back());
        let after = tag.get(i + name.len()..).map(str::trim_start);
        before.is_some_and(char::is_whitespace) && after.is_some_and(|a| a.starts_with('='))
    })
}

/// Every file under `dir`, sorted, with nothing skipped (unlike [`fsutil::files`], which skips
/// hidden and build directories at its top). A symbolic link is an error.
pub(crate) fn all_files(dir: &Path) -> Result<Vec<std::path::PathBuf>> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(next) = stack.pop() {
        if !next.is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(&next).map_err(XtaskError::io(&next))? {
            let entry = entry.map_err(XtaskError::io(&next))?;
            let path = entry.path();
            let kind = entry.file_type().map_err(XtaskError::io(&path))?;
            if kind.is_symlink() {
                return Err(XtaskError::Symlink(path));
            } else if kind.is_dir() {
                stack.push(path);
            } else {
                out.push(path);
            }
        }
    }
    out.sort();
    Ok(out)
}
