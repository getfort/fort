//! `projects/<p>/tool-servers/<s>.yaml` (design/01 §2.4.4; information agreed with design/10
//! §2.1). Secret existence (E0407), reserved env names (E0605) and backend overlaps (POL-007)
//! are M02c's; `egress` here and credential `as` are reserved (POL-020).

use std::collections::BTreeSet;
use std::time::Duration;

use fort_core::policy_ir::{
    BackendTarget, EnvName, HealthCheck, ImageRef, McpOptions, McpVersion, SecretName, ServerName,
    ToolName, ToolResources,
};

use super::common::{Ctx, Fields, all, optional};
use super::reserved::Place;
use super::values::{EnvMap, argv, cpus, description, env_map, host, image, kind, name, ports};
use crate::diag::DiagCode;
use crate::yaml::{Spanned, Value};

/// A tool server.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ToolServerDoc {
    /// Equal to the file stem; appears in `/tools/<name>/mcp`.
    pub(crate) name: Spanned<ServerName>,
    /// At most 1024 characters.
    pub(crate) description: String,
    /// Digest-pinned (TLH-004).
    pub(crate) image: Spanned<ImageRef>,
    /// A tool secret of kind `registry`.
    pub(crate) registry_auth: Option<Spanned<SecretName>>,
    /// Default 8080.
    pub(crate) listen_port: u16,
    /// Default `/mcp`.
    pub(crate) listen_path: String,
    /// Empty = the image entrypoint.
    pub(crate) command: Vec<String>,
    /// Arguments.
    pub(crate) args: Vec<String>,
    /// `uid:gid`; root only with `allow_root` (TLH-011).
    pub(crate) run_as: Option<(u32, u32)>,
    /// Default false.
    pub(crate) allow_root: bool,
    /// Non-secret environment.
    pub(crate) env: EnvMap,
    /// 0–16 secrets injected as environment variables.
    pub(crate) credentials: Vec<Credential>,
    /// Required, may be empty; drives POL-007.
    pub(crate) backends: Vec<Backend>,
    /// Defaults 0.5 CPU, 256 MiB, 256 PIDs.
    pub(crate) resources: ToolResources,
    /// Default TCP connect.
    pub(crate) health: HealthCheck,
    /// MCP revisions and body limit.
    pub(crate) mcp: McpOptions,
    /// Default 120 s.
    pub(crate) response_headers_timeout: Duration,
    /// 1–256 declared tools with unique names (POL-023).
    pub(crate) tools: Vec<ToolDecl>,
}

/// A `credentials[]` entry.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Credential {
    /// A tool secret of the project.
    pub(crate) secret: Spanned<SecretName>,
    /// The variable it lands in; not also in `env`.
    pub(crate) env: Spanned<EnvName>,
}

/// A `backends[]` entry.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Backend {
    /// Exactly one of `host` and `cidr`.
    pub(crate) target: Spanned<BackendTarget>,
    /// `None` = all ports.
    pub(crate) ports: Option<BTreeSet<u16>>,
}

/// A `tools[]` entry.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct ToolDecl {
    /// The tool's name.
    pub(crate) name: Spanned<ToolName>,
    /// Display only, at most 1024 characters.
    pub(crate) description: String,
    /// Lint hint (W0602).
    pub(crate) destructive: bool,
}

const KNOWN: &[&str] = &[
    "kind",
    "name",
    "description",
    "image",
    "registry_auth",
    "listen",
    "transport",
    "command",
    "args",
    "run_as",
    "allow_root",
    "env",
    "credentials",
    "backends",
    "resources",
    "health",
    "mcp",
    "timeouts",
    "tools",
];

/// Shapes a tool-server document whose file stem is `stem`.
pub(crate) fn tool_server(
    cx: &mut Ctx<'_>,
    v: &Spanned<Value>,
    stem: &str,
) -> Option<ToolServerDoc> {
    let f = cx.fields(v, "", Place::Mapping, KNOWN)?;
    kind(cx, &f);
    let name = name(cx, &f, stem, ServerName::new);
    let description = description(cx, &f, 1024);
    let image = image(cx, &f);
    let registry_auth = optional(f.get("registry_auth"), |r| {
        cx.newtype(r, "registry_auth", SecretName::new)
    });
    let listen = listen(cx, &f);
    let command = optional(f.get("command"), |c| argv(cx, c, "command", 0));
    let args = optional(f.get("args"), |a| argv(cx, a, "args", 0));
    let allow_root = optional(f.get("allow_root"), |a| cx.boolean(a, "allow_root"));
    // An invalid `allow_root` already failed the document; do not also blame `run_as`.
    let root_ok = allow_root != Ok(None) && allow_root != Ok(Some(false));
    let run_as = optional(f.get("run_as"), |r| run_as(cx, r, root_ok));
    let env = env_map(cx, &f);
    let credentials = optional(f.get("credentials"), |c| {
        let items = cx.seq(c, "credentials", 0, 16);
        all(items, |c| credential(cx, c))
    });
    let backends = f.req(cx, "backends").and_then(|b| {
        // No count limit beyond the file size: the design sets none.
        let items = cx.seq(b, "backends", 0, usize::MAX);
        all(items, |b| backend(cx, b))
    });
    let tools = f.req(cx, "tools").and_then(|t| {
        let items = cx.seq(t, "tools", 1, 256);
        all(items, |t| tool(cx, t))
    });
    let (resources, health) = (resources(cx, &f), health(cx, &f));
    let (mcp, timeout) = (mcp(cx, &f), timeouts(cx, &f));
    if let (Some(env), Ok(Some(creds))) = (&env, &credentials) {
        check_credentials(cx, env, creds);
    }
    if let Some(tools) = &tools {
        let names = tools.iter().map(|t| (t.name.value.as_str(), t.name.span));
        cx.unique("tool", names);
    }
    let (listen_port, listen_path) = listen?;
    Some(ToolServerDoc {
        name: name?,
        description: description?,
        image: image?,
        registry_auth: registry_auth.ok()?,
        listen_port,
        listen_path,
        command: command.ok()?.unwrap_or_default(),
        args: args.ok()?.unwrap_or_default(),
        run_as: run_as.ok()?,
        allow_root: allow_root.ok()?.unwrap_or(false),
        env: env?,
        credentials: credentials.ok()?.unwrap_or_default(),
        backends: backends?,
        resources: resources?,
        health: health?,
        mcp: mcp?,
        response_headers_timeout: timeout?,
        tools: tools?,
    })
}

/// A credential's variable is unique and not also in `env`.
fn check_credentials(cx: &mut Ctx<'_>, env: &EnvMap, creds: &[Credential]) {
    for c in creds {
        if env.iter().any(|(k, _)| k.value == c.env.value) {
            let message = format!(
                "`{}` is set by a credential and must not also be in `env`",
                c.env.value
            );
            cx.error(c.env.span, DiagCode::E0204, message);
        }
    }
    let names = creds.iter().map(|c| (c.env.value.as_str(), c.env.span));
    cx.unique("credential env", names);
}

/// A container path, `^/[A-Za-z0-9._~/-]{0,255}$`.
fn http_path(cx: &mut Ctx<'_>, v: &Spanned<Value>, key: &str) -> Option<String> {
    let s = cx.string(v, key)?;
    let ok = s.starts_with('/')
        && s.len() <= 256
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._~/-".contains(&c));
    if ok {
        Some(s.to_owned())
    } else {
        cx.error(
            v.span,
            DiagCode::E0204,
            format!("invalid `{key}`: must match ^/[A-Za-z0-9._~/-]{{0,255}}$"),
        );
        None
    }
}

/// `listen` (default port 8080, path `/mcp`) and `transport` (only `streamable-http` in v0).
fn listen(cx: &mut Ctx<'_>, f: &Fields<'_>) -> Option<(u16, String)> {
    let transport = optional(f.get("transport"), |t| {
        cx.one_of(t, "transport", &[("streamable-http", ())])
    });
    let Some(v) = f.get("listen") else {
        return transport.ok().map(|_| (8080, "/mcp".to_owned()));
    };
    let l = cx.fields(v, "listen", Place::Mapping, &["port", "path"])?;
    let port = l
        .get("port")
        .map_or(Some(8080), |p| cx.int_in(p, "port", 1, 65_535));
    let path = l
        .get("path")
        .map_or(Some("/mcp".to_owned()), |p| http_path(cx, p, "path"));
    transport.ok()?;
    Some((u16::try_from(port?).ok()?, path?))
}

/// `run_as: "uid:gid"`; uid or gid 0 is root and needs `allow_root: true` (TLH-011).
fn run_as(cx: &mut Ctx<'_>, v: &Spanned<Value>, allow_root: bool) -> Option<(u32, u32)> {
    let s = cx.string(v, "run_as")?;
    let id = |t: &str| {
        (!t.is_empty()
            && t.len() <= 10
            && t.bytes().all(|c| c.is_ascii_digit())
            && (t == "0" || !t.starts_with('0')))
        .then(|| t.parse::<u32>().ok())
        .flatten()
    };
    let Some((uid, gid)) = s.split_once(':').and_then(|(u, g)| Some((id(u)?, id(g)?))) else {
        cx.error(
            v.span,
            DiagCode::E0204,
            "invalid `run_as`: must be \"uid:gid\" in decimal",
        );
        return None;
    };
    if (uid == 0 || gid == 0) && !allow_root {
        cx.error(
            v.span,
            DiagCode::E0204,
            "`run_as` uses root (0); set `allow_root: true` to allow it",
        );
        return None;
    }
    Some((uid, gid))
}

fn credential(cx: &mut Ctx<'_>, v: &Spanned<Value>) -> Option<Credential> {
    let c = cx.fields(v, "credentials", Place::Credential, &["secret", "env"])?;
    let secret = c
        .req(cx, "secret")
        .and_then(|s| cx.newtype(s, "secret", SecretName::new));
    let env = c
        .req(cx, "env")
        .and_then(|e| cx.newtype(e, "env", EnvName::new));
    Some(Credential {
        secret: secret?,
        env: env?,
    })
}

fn backend(cx: &mut Ctx<'_>, v: &Spanned<Value>) -> Option<Backend> {
    let b = cx.fields(v, "backends", Place::Mapping, &["host", "cidr", "ports"])?;
    let target = match (b.get("host"), b.get("cidr")) {
        (Some(h), None) => host(cx, h, "host").map(|h| Spanned {
            value: BackendTarget::Host(h.value),
            span: h.span,
        }),
        (None, Some(c)) => cx.newtype(c, "cidr", |s| s.parse()).map(|c| Spanned {
            value: BackendTarget::Cidr(c.value),
            span: c.span,
        }),
        (Some(_), Some(c)) => {
            cx.error(
                c.span,
                DiagCode::E0204,
                "a backend takes exactly one of `host` and `cidr`",
            );
            None
        }
        (None, None) => {
            cx.error(b.span, DiagCode::E0202, "a backend needs `host` or `cidr`");
            None
        }
    };
    let ports = optional(b.get("ports"), |p| ports(cx, p));
    Some(Backend {
        target: target?,
        ports: ports.ok()?,
    })
}

/// `resources`: `cpus` 0.1–16.0 (0.5), `memory_mb` 32–65536 (256), `pids` 16–4096 (256).
fn resources(cx: &mut Ctx<'_>, f: &Fields<'_>) -> Option<ToolResources> {
    let mut out = ToolResources {
        cpus_milli: 500,
        memory_mb: 256,
        pids: 256,
    };
    let Some(v) = f.get("resources") else {
        return Some(out);
    };
    let r = cx.fields(
        v,
        "resources",
        Place::Mapping,
        &["cpus", "memory_mb", "pids"],
    )?;
    let cpus = r.get("cpus").map(|c| cpus(cx, c, (100, 16_000)));
    let memory = r
        .get("memory_mb")
        .map(|m| cx.int_in(m, "memory_mb", 32, 65_536));
    let pids = r.get("pids").map(|p| cx.int_in(p, "pids", 16, 4096));
    if let Some(c) = cpus {
        out.cpus_milli = c?;
    }
    if let Some(m) = memory {
        out.memory_mb = u32::try_from(m?).ok()?;
    }
    if let Some(p) = pids {
        out.pids = u32::try_from(p?).ok()?;
    }
    Some(out)
}

fn health(cx: &mut Ctx<'_>, f: &Fields<'_>) -> Option<HealthCheck> {
    let Some(v) = f.get("health") else {
        return Some(HealthCheck::Tcp);
    };
    let h = cx.fields(v, "health", Place::Mapping, &["path"])?;
    match h.get("path") {
        Some(p) => http_path(cx, p, "path").map(|path| HealthCheck::Http { path }),
        None => Some(HealthCheck::Tcp),
    }
}

fn mcp(cx: &mut Ctx<'_>, f: &Fields<'_>) -> Option<McpOptions> {
    let mut out = McpOptions {
        versions: [
            McpVersion::V2025_03_26,
            McpVersion::V2025_06_18,
            McpVersion::V2025_11_25,
        ]
        .into(),
        max_body_bytes: 1 << 20,
    };
    let Some(v) = f.get("mcp") else {
        return Some(out);
    };
    let m = cx.fields(v, "mcp", Place::Mapping, &["versions", "max_body_bytes"])?;
    let options = [
        ("2025-03-26", McpVersion::V2025_03_26),
        ("2025-06-18", McpVersion::V2025_06_18),
        ("2025-11-25", McpVersion::V2025_11_25),
        ("2026-07-28", McpVersion::V2026_07_28),
    ];
    let versions = m.get("versions").map(|vs| {
        let items = cx.seq(vs, "versions", 1, options.len());
        let versions = all(items, |v| {
            Some((cx.one_of(v, "versions", &options)?, v.span))
        })?;
        let mut set = BTreeSet::new();
        for (version, span) in versions {
            if !set.insert(version) {
                cx.error(span, DiagCode::E0208, "duplicate MCP version");
                return None;
            }
        }
        Some(set)
    });
    let body = m
        .get("max_body_bytes")
        .map(|b| cx.int_in(b, "max_body_bytes", 1024, 1 << 20));
    if let Some(vs) = versions {
        out.versions = vs?;
    }
    if let Some(b) = body {
        out.max_body_bytes = u32::try_from(b?).ok()?;
    }
    Some(out)
}

fn timeouts(cx: &mut Ctx<'_>, f: &Fields<'_>) -> Option<Duration> {
    let Some(v) = f.get("timeouts") else {
        return Some(Duration::from_mins(2));
    };
    let t = cx.fields(v, "timeouts", Place::Mapping, &["response_headers_secs"])?;
    let secs = t
        .get("response_headers_secs")
        .map_or(Some(120), |s| cx.int_in(s, "response_headers_secs", 1, 600));
    Some(Duration::from_secs(u64::try_from(secs?).ok()?))
}

fn tool(cx: &mut Ctx<'_>, v: &Spanned<Value>) -> Option<ToolDecl> {
    let t = cx.fields(
        v,
        "tools",
        Place::Mapping,
        &["name", "description", "destructive"],
    )?;
    let name = t
        .req(cx, "name")
        .and_then(|n| cx.newtype(n, "name", ToolName::new));
    let description = description(cx, &t, 1024);
    let destructive = t
        .get("destructive")
        .map_or(Some(false), |d| cx.boolean(d, "destructive"));
    Some(ToolDecl {
        name: name?,
        description: description?,
        destructive: destructive?,
    })
}
