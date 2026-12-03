//! `Diagnostic` and the `DiagCode` table (design/01 §2.11).

use std::fmt;

use fort_core::policy_ir::RepoPath;

/// Declares the diagnostic codes; `Display` is `POL-<code>`.
macro_rules! diag_codes {
    ($($code:ident => $doc:literal,)+) => {
        /// A diagnostic code of design/01 §2.11; `Display` is `POL-<code>`, e.g. `POL-E0601`.
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub enum DiagCode {
            $(#[doc = $doc] $code,)+
        }

        impl DiagCode {
            /// Every code, in table order.
            pub const ALL: &'static [Self] = &[$(Self::$code,)+];

            /// The bare code, e.g. `E0601`.
            pub const fn as_str(self) -> &'static str {
                match self {
                    $(Self::$code => stringify!($code),)+
                }
            }
        }
    };
}

diag_codes! {
    E0001 => "More than 200 errors; output truncated.",
    E0101 => "YAML invalid.",
    E0102 => "Duplicate key.",
    E0103 => "Anchor, alias or merge key.",
    E0104 => "Explicit tag.",
    E0105 => "Not UTF-8.",
    E0106 => "Too large.",
    E0107 => "Too deep.",
    E0201 => "Unknown field (POL-002).",
    E0202 => "Missing required field.",
    E0203 => "Wrong type or explicit null.",
    E0204 => "Invalid value or format.",
    E0205 => "Out of range.",
    E0206 => "`name` differs from the file stem.",
    E0207 => "`kind` differs from the directory kind.",
    E0208 => "Duplicate name or id, or egress binaries not a subset.",
    E0209 => "Reserved project name (`fort-` prefix).",
    E0210 => "Reserved project name (`default`, OpenShell's built-in workspace).",
    E0301 => "Unexpected file.",
    E0302 => "Link or reserved directory.",
    E0303 => "Missing required file.",
    E0304 => "Path rules.",
    E0305 => "Bad `schema_version`.",
    E0306 => "Bundle tar is not canonical (`bundle_not_canonical`).",
    E0401 => "Unknown tool server in the project.",
    E0403 => "Unknown ruleset.",
    E0404 => "Provider not registered in the project (server).",
    E0405 => "Tool pattern matches no declared tool.",
    E0406 => "Ruleset `server` differs from the tool-access entry.",
    E0407 => "Tool secret not found (server).",
    E0501 => "Invalid JSON path.",
    E0502 => "Invalid or oversized regex or glob (POL-015).",
    E0503 => "Operator count, operand kind mix, or operator/kind mismatch.",
    E0504 => "Conflicting value kinds for one path of one tool.",
    E0505 => "Invalid or reserved reason slug.",
    E0506 => "`ask` options on a non-ask rule, or out of range.",
    E0507 => "Operator not allowed on a `[*]` path; `each` without `[*]`.",
    E0601 => "Egress overlaps a governed tool-server backend (POL-007).",
    E0602 => "A provider's endpoints overlap a governed backend (server, POL-007).",
    E0603 => "Egress overlaps a provider host (POL-013).",
    E0604 => "Egress protocol not allowed (POL-014).",
    E0605 => "Reserved env name or prefix, or placeholder value.",
    E0606 => "Egress or a provider endpoint overlaps the tools subnet, docker0 or a listener (server).",
    E0607 => "Egress to loopback, link-local, metadata or reserved names.",
    E0608 => "Two declared providers share an env name (server, PRV-006).",
    E0701 => "Reserved key (POL-012, POL-020).",
    E0702 => "Roles or bindings in the bundle (POL-011).",
    E0901 => "Generated engine artefacts failed validation: a compiler bug.",
    W0101 => "Env name looks like a secret.",
    W0204 => "Binary pattern is a glob.",
    W0406 => "Tool access with no allow or ask rule.",
    W0602 => "Predicate-free allow rule on a `destructive` tool.",
    W0603 => "Egress hostname resolved into a backend CIDR at apply time (server).",
}

impl fmt::Display for DiagCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "POL-{}", self.as_str())
    }
}

/// One finding of the compiler. Diagnostics are sorted by `(file, line, column, code)` and
/// deduplicated.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Diagnostic {
    /// The code.
    pub code: DiagCode,
    /// Error or warning.
    pub severity: Severity,
    /// Repo-relative, `/` separators; `None` for a bundle-level finding.
    pub file: Option<RepoPath>,
    /// 1-based over normalised content; 0 for a bundle-level finding.
    pub line: u32,
    /// 1-based, in Unicode scalar values; 0 for a bundle-level finding.
    pub column: u32,
    /// End line.
    pub end_line: u32,
    /// End column.
    pub end_column: u32,
    /// One sentence, no trailing period.
    pub message: String,
    /// A hint.
    pub help: Option<String>,
    /// The contract it enforces, e.g. `POL-007`.
    pub contract: Option<&'static str>,
    /// Related spans.
    pub related: Vec<RelatedSpan>,
    /// Which side checked it.
    pub origin: DiagOrigin,
}

impl Diagnostic {
    /// A bundle-level error with no position.
    pub fn bundle_error(code: DiagCode, message: impl Into<String>, origin: DiagOrigin) -> Self {
        Self {
            code,
            severity: Severity::Error,
            file: None,
            line: 0,
            column: 0,
            end_line: 0,
            end_column: 0,
            message: message.into(),
            help: None,
            contract: None,
            related: Vec::new(),
            origin,
        }
    }

    /// An error about a whole file (`file` set) or the bundle (`None`), with no position.
    pub fn file_error(code: DiagCode, file: Option<RepoPath>, message: impl Into<String>) -> Self {
        Self {
            file,
            ..Self::bundle_error(code, message, DiagOrigin::Local)
        }
    }

    /// An error at a span of `file`: 1-based lines and columns over normalised content.
    pub fn at(
        code: DiagCode,
        file: &RepoPath,
        (line, column): (u32, u32),
        (end_line, end_column): (u32, u32),
        message: impl Into<String>,
    ) -> Self {
        Self {
            line,
            column,
            end_line,
            end_column,
            ..Self::file_error(code, Some(file.clone()), message)
        }
    }
}

/// At most this many errors are reported; the rest become one `E0001`.
pub const MAX_ERRORS: usize = 200;

/// Sorts diagnostics by `(file, line, column, code)`, drops duplicates, and keeps at most
/// [`MAX_ERRORS`] errors, adding `E0001` when some were dropped (design/01 §2.11).
pub fn finish(mut diags: Vec<Diagnostic>) -> Vec<Diagnostic> {
    fn key(d: &Diagnostic) -> (Option<&str>, u32, u32, DiagCode, &str) {
        let file = d.file.as_ref().map(RepoPath::as_str);
        (file, d.line, d.column, d.code, &d.message)
    }
    diags.sort_by(|a, b| key(a).cmp(&key(b)));
    diags.dedup();
    let mut errors = 0;
    let before = diags.len();
    diags.retain(|d| {
        errors += usize::from(d.severity == Severity::Error);
        d.severity == Severity::Warning || errors <= MAX_ERRORS
    });
    if diags.len() < before {
        let message = format!("more than {MAX_ERRORS} errors; output truncated");
        // A bundle-level E0001 sorts first: no file, line 0, the lowest code.
        diags.insert(
            0,
            Diagnostic::bundle_error(DiagCode::E0001, message, DiagOrigin::Local),
        );
    }
    diags
}

/// How bad a finding is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Rejects the bundle.
    Error,
    /// Reported; `--strict` turns it into an error.
    Warning,
}

/// A span a diagnostic points to besides its own.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelatedSpan {
    /// The file.
    pub file: RepoPath,
    /// 1-based line.
    pub line: u32,
    /// 1-based column.
    pub column: u32,
    /// What is there.
    pub message: String,
}

/// Where a check ran.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DiagOrigin {
    /// Locally (CLI or daemon).
    Local,
    /// Only on the server (needs `ServerCompileEnv`).
    Server,
}
