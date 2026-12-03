//! Output (design/06 §2.11): `json` is the proto3 JSON of the response message (camelCase,
//! default values omitted) and streams print NDJSON; `yaml` is the same value as block YAML;
//! `table` is aligned columns each command fills. `-q` prints nothing on success.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::sync::LazyLock;

use prost_reflect::{DescriptorPool, DynamicMessage};
use serde_json::Value;

use crate::{CliError, OutputFormat, Sink};

/// The `fort.v1` descriptors `build.rs` writes to `OUT_DIR` (generated build output, not a
/// repository file), embedded with tonic's macro for exactly that.
static POOL: LazyLock<Option<DescriptorPool>> = LazyLock::new(|| {
    DescriptorPool::decode(&tonic::include_file_descriptor_set!("fort_v1_descriptor")[..]).ok()
});

fn pool() -> Result<&'static DescriptorPool, CliError> {
    POOL.as_ref().ok_or(CliError::Internal(
        "embedded proto descriptors do not decode",
    ))
}

/// A generated message with its full proto name. `fort-proto`'s types do not implement
/// `prost::Name`, and the orphan rule forbids implementing that trait here, so the CLI keeps
/// its own; `proto_names!` lists the types it prints.
pub trait ProtoName: prost::Message + Default {
    /// `fort.v1.HealthResponse`.
    const FULL_NAME: &'static str;
}

macro_rules! proto_names {
    ($($ty:ident),* $(,)?) => {
        $(impl ProtoName for fort_proto::v1::$ty {
            const FULL_NAME: &'static str = concat!("fort.v1.", stringify!($ty));
        })*
        /// Every name `proto_names!` lists, for the test that they all resolve.
        #[cfg(test)]
        pub(crate) const PROTO_NAMES: &[&str] = &[$(concat!("fort.v1.", stringify!($ty))),*];
    };
}

proto_names!(
    GetAuthConfigResponse,
    GetRuntimeInfoResponse,
    GetStatsResponse,
    HealthResponse,
    RunProbeResponse,
    WhoAmIResponse,
    ApplyBundleResponse,
    GetApplyStepUpResponse,
    DiffBundleResponse,
    GetActiveBundleResponse,
    ValidateBundleResponse,
    ExplainAgentResponse,
    AgentCard,
    ListProjectsResponse,
    GetProjectResponse,
    CreateProjectResponse,
    ListAgentsResponse,
    GetAgentResponse,
    WatchAgentsResponse,
    RestartAgentResponse,
    StopAgentResponse,
    StopAllResponse,
    ReleaseAgentResponse,
    ReleaseAllResponse,
    ListToolServersResponse,
    GetToolServerResponse,
    GetToolLogsResponse,
    RestartToolResponse,
    ListToolSecretsResponse,
    PutToolSecretResponse,
    DeleteToolSecretResponse,
    ListApprovalsResponse,
    GetApprovalResponse,
    WatchApprovalsResponse,
    BeginDecisionResponse,
    GetChallengeResponse,
    QueryLedgerResponse,
    ListStreamsResponse,
    GetCheckpointResponse,
    VerifyRangeResponse,
    AcceptHeadsResponse,
    ListProvidersResponse,
    GetProviderResponse,
    RegisterProviderResponse,
    RotateProviderResponse,
    DeleteProviderResponse,
    ListPrincipalsResponse,
    DisablePrincipalResponse,
    EnablePrincipalResponse,
    CreateServiceAccountResponse,
    DeleteServiceAccountResponse,
    IssueTokenResponse,
    ListTokensResponse,
    RevokeTokenResponse,
    LinkSlackUserResponse,
    UnlinkSlackUserResponse,
    ListRolesResponse,
    PutRoleResponse,
    DeleteRoleResponse,
    BindRoleResponse,
    ListRoleBindingsResponse,
    UnbindRoleResponse,
);

/// The proto3 JSON value of `msg`.
pub fn json_value<M: ProtoName>(msg: &M) -> Result<Value, CliError> {
    let desc = pool()?
        .get_message_by_name(M::FULL_NAME)
        .ok_or(CliError::Internal("message missing from the descriptors"))?;
    let dynamic = DynamicMessage::decode(desc, msg.encode_to_vec().as_slice())
        .map_err(|_| CliError::Internal("message does not decode"))?;
    serde_json::to_value(&dynamic).map_err(|_| CliError::Internal("message does not serialise"))
}

/// `s` with every character that could drive the terminal or hide from a reader shown as
/// `\u{1b}`, so text from a server, an identity provider or a file cannot write the clipboard
/// (OSC 52), retitle the window, reorder what is shown or carry text nobody sees: C0 but
/// newline and tab, DEL, C1, and design/03 §3.12 step 2's bidi, zero-width and invisible set.
pub fn clean(s: &str) -> Cow<'_, str> {
    if !s.chars().any(hidden) {
        return Cow::Borrowed(s);
    }
    let mut out = String::with_capacity(s.len() + 8);
    for c in s.chars() {
        if hidden(c) {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// [`clean`] that also escapes newlines and tabs: for a value that must stay on its line (a
/// table cell, a header field, a stream row), so it cannot fake a line or a row of its own.
pub fn clean_line(s: &str) -> Cow<'_, str> {
    let cleaned = clean(s);
    if !cleaned.contains(['\n', '\t']) {
        return cleaned;
    }
    Cow::Owned(cleaned.replace('\n', "\\u{a}").replace('\t', "\\u{9}"))
}

/// Whether [`clean`] escapes `c` (design/03 §3.12 step 2).
fn hidden(c: char) -> bool {
    (c.is_control() && c != '\n' && c != '\t')
        || matches!(
            u32::from(c),
            0xAD | 0x34F
                | 0x61C
                | 0x115F..=0x1160
                | 0x17B4..=0x17B5
                | 0x180B..=0x180F
                | 0x200B..=0x200F
                | 0x2028..=0x202E
                | 0x2060..=0x206F
                | 0x3164
                | 0xFE00..=0xFE0F
                | 0xFEFF
                | 0xFFA0
                | 0xFFF9..=0xFFFB
                | 0x1_D173..=0x1_D17A
                | 0xE_0000..=0xE_0FFF
        )
}

/// Serialised JSON with every [`clean`] character inside its strings written as a `\uXXXX`
/// escape (`serde_json` escapes only C0): the same value, but no C1, bidi or zero-width
/// character reaches the terminal. Only strings can hold them, so the text stays valid JSON.
fn json_inert(text: &str) -> Cow<'_, str> {
    if !text.chars().any(hidden) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 16);
    for c in text.chars() {
        if hidden(c) {
            let mut units = [0u16; 2];
            for u in c.encode_utf16(&mut units) {
                let _ = write!(out, "\\u{u:04x}");
            }
        } else {
            out.push(c);
        }
    }
    Cow::Owned(out)
}

/// Aligned columns.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Table {
    headers: Vec<String>,
    rows: Vec<Vec<String>>,
}

impl Table {
    /// A table with these column headers.
    pub fn new(headers: &[&str]) -> Self {
        Self {
            headers: headers.iter().map(|h| (*h).to_owned()).collect(),
            rows: Vec::new(),
        }
    }

    /// Adds a row; missing cells are blank, extra cells are dropped.
    #[must_use]
    pub fn row<I, S>(mut self, cells: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut row: Vec<String> = cells
            .into_iter()
            .map(|c| clean_line(&c.into()).into_owned())
            .collect();
        row.resize(self.headers.len(), String::new());
        self.rows.push(row);
        self
    }

    /// The table as text, the header in bold when `color`.
    pub fn render(&self, color: bool) -> String {
        let mut widths: Vec<usize> = self.headers.iter().map(|h| h.chars().count()).collect();
        for row in &self.rows {
            for (w, cell) in widths.iter_mut().zip(row) {
                *w = (*w).max(cell.chars().count());
            }
        }
        let line = |cells: &[String]| {
            let mut s = String::new();
            for (cell, w) in cells.iter().zip(&widths) {
                let _ = write!(s, "{cell:<w$}  ");
            }
            s.trim_end().to_owned()
        };
        let mut out = String::new();
        let header = line(&self.headers);
        if color {
            let _ = writeln!(out, "\x1b[1m{header}\x1b[0m");
        } else {
            let _ = writeln!(out, "{header}");
        }
        for row in &self.rows {
            let _ = writeln!(out, "{}", line(row));
        }
        out
    }
}

/// Prints command results in the chosen format.
pub struct Printer {
    format: OutputFormat,
    quiet: bool,
    color: bool,
    out: Sink,
}

impl Printer {
    /// A printer to `out`.
    pub fn new(format: OutputFormat, quiet: bool, color: bool, out: Sink) -> Self {
        Self {
            format,
            quiet,
            color,
            out,
        }
    }

    fn write(&self, text: &str) -> Result<(), CliError> {
        if self.quiet {
            return Ok(());
        }
        let mut out = self
            .out
            .lock()
            .map_err(|_| CliError::Internal("output lock poisoned"))?;
        out.write_all(text.as_bytes())
            .and_then(|()| out.flush())
            .map_err(|_| CliError::Internal("cannot write output"))
    }

    /// Whether results print as a table.
    pub fn is_table(&self) -> bool {
        self.format == OutputFormat::Table
    }

    /// One response: its JSON/YAML, or the table `table` builds.
    pub fn message<M: ProtoName>(
        &self,
        msg: &M,
        table: impl FnOnce(&M) -> Table,
    ) -> Result<(), CliError> {
        match self.format {
            OutputFormat::Table => self.write(&table(msg).render(self.color)),
            _ => self.value(&json_value(msg)?, &Table::default()),
        }
    }

    /// A JSON value (several responses together), or `table`.
    pub fn value(&self, value: &Value, table: &Table) -> Result<(), CliError> {
        match self.format {
            OutputFormat::Table => self.write(&table.render(self.color)),
            OutputFormat::Json => {
                let text = serde_json::to_string_pretty(value)
                    .map_err(|_| CliError::Internal("value does not serialise"))?;
                self.write(&format!("{}\n", json_inert(&text)))
            }
            OutputFormat::Yaml => self.write(&yaml(value)),
        }
    }

    /// One message of a stream: an NDJSON line, a `---` YAML document, or a table row's text.
    pub fn stream_item<M: ProtoName>(
        &self,
        msg: &M,
        row: impl FnOnce(&M) -> String,
    ) -> Result<(), CliError> {
        match self.format {
            OutputFormat::Table => self.write(&format!("{}\n", clean_line(&row(msg)))),
            OutputFormat::Json => {
                let text = serde_json::to_string(&json_value(msg)?)
                    .map_err(|_| CliError::Internal("value does not serialise"))?;
                self.write(&format!("{}\n", json_inert(&text)))
            }
            OutputFormat::Yaml => self.write(&format!("---\n{}", yaml(&json_value(msg)?))),
        }
    }

    /// A plain line in table mode; JSON and YAML print `value` (a result with no message).
    pub fn line_or_value(&self, line: &str, value: &Value) -> Result<(), CliError> {
        match self.format {
            OutputFormat::Table => self.write(&format!("{}\n", clean(line))),
            _ => self.value(value, &Table::default()),
        }
    }

    /// A plain line in table mode (e.g. `signed in as …`); JSON and YAML print the message.
    pub fn line_or<M: ProtoName>(&self, line: &str, msg: &M) -> Result<(), CliError> {
        match self.format {
            OutputFormat::Table => self.write(&format!("{}\n", clean(line))),
            _ => self.value(&json_value(msg)?, &Table::default()),
        }
    }
}

/// `value` as block-style YAML.
pub fn yaml(value: &Value) -> String {
    let mut out = String::new();
    match value {
        Value::Object(m) if !m.is_empty() => emit_map(m, 0, &mut out),
        Value::Array(a) if !a.is_empty() => emit_seq(a, 0, &mut out),
        other => {
            let _ = writeln!(out, "{}", scalar(other));
        }
    }
    out
}

fn emit_map(m: &serde_json::Map<String, Value>, indent: usize, out: &mut String) {
    for (i, (k, v)) in m.iter().enumerate() {
        // The first key of a sequence item continues the `- ` line.
        if i > 0 || indent == 0 || !out.ends_with("- ") {
            push_indent(indent, out);
        }
        let _ = write!(out, "{}:", key(k));
        emit_child(v, indent, out);
    }
}

fn emit_seq(a: &[Value], indent: usize, out: &mut String) {
    for v in a {
        push_indent(indent, out);
        out.push('-');
        match v {
            Value::Object(m) if !m.is_empty() => {
                out.push(' ');
                emit_map(m, indent + 2, out);
            }
            Value::Array(inner) if !inner.is_empty() => {
                out.push('\n');
                emit_seq(inner, indent + 2, out);
            }
            other => {
                let _ = writeln!(out, " {}", scalar(other));
            }
        }
    }
}

fn emit_child(v: &Value, indent: usize, out: &mut String) {
    match v {
        Value::Object(m) if !m.is_empty() => {
            out.push('\n');
            emit_map(m, indent + 2, out);
        }
        Value::Array(a) if !a.is_empty() => {
            out.push('\n');
            emit_seq(a, indent, out);
        }
        other => {
            let _ = writeln!(out, " {}", scalar(other));
        }
    }
}

fn push_indent(indent: usize, out: &mut String) {
    out.extend(std::iter::repeat_n(' ', indent));
}

fn scalar(v: &Value) -> String {
    match v {
        Value::Null => "null".to_owned(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => quote(s),
        Value::Object(_) => "{}".to_owned(),
        Value::Array(_) => "[]".to_owned(),
    }
}

/// A mapping key: plain when it is an identifier (every proto3 JSON field name is), else quoted.
fn key(k: &str) -> String {
    let ident = k.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if ident
        && !matches!(
            k.to_ascii_lowercase().as_str(),
            "true" | "false" | "null" | "yes" | "no" | "on" | "off" | "y" | "n"
        )
    {
        k.to_owned()
    } else {
        quote(k)
    }
}

/// Every string value is double-quoted, so YAML never reads one back as another type (`.nan`,
/// `0b10`, dates, `yes`, …). Characters outside YAML's printable set (C0, DEL, C1, U+FFFE/F) are
/// `\uXXXX` escapes, which YAML forbids literally even inside double quotes.
fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            c if printable(c) && !hidden(c) => out.push(c),
            c if u32::from(c) > 0xFFFF => {
                let _ = write!(out, "\\U{:08X}", u32::from(c));
            }
            c => {
                let _ = write!(out, "\\u{:04X}", u32::from(c));
            }
        }
    }
    out.push('"');
    out
}

/// YAML 1.2's `c-printable`, minus the characters `quote` escapes by name.
fn printable(c: char) -> bool {
    matches!(c, '\u{20}'..='\u{7E}' | '\u{A0}'..='\u{D7FF}' | '\u{E000}'..='\u{FFFD}')
        || u32::from(c) >= 0x1_0000
}

#[cfg(test)]
#[path = "output_tests.rs"]
mod tests;
