//! Raw calls to the OpenShell gateway with grpcurl and the vendored protos (Q4): no product
//! change, and no OpenShell type outside `fort-openshell` (ARC-001). The test process runs it
//! as root, unguarded. Responses are proto JSON; a streamed response is several JSON values.

use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::Command;

use serde_json::{Value, json};

use crate::util::{Context as _, Res, b64decode, random_hex};

/// fortd's operator client certificate and key (fort-config `keys`).
pub const OPERATOR_CERT: &str = "/var/lib/fort/keys/openshell-operator.pem";
/// The operator key.
pub const OPERATOR_KEY: &str = "/var/lib/fort/keys/openshell-operator.key";
/// The gateway's CA (server and client).
pub const GATEWAY_CA: &str = "/etc/openshell/tls/ca.pem";
/// The gateway's gRPC address (gateway.toml `bind_address`).
pub const GATEWAY: &str = "127.0.0.1:17670";

/// A gRPC status that is not OK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    /// The canonical name (`PermissionDenied`).
    pub code: String,
    pub message: String,
}

impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.code, self.message)
    }
}

/// What `ExecSandbox` returned.
#[derive(Debug, Clone, Default)]
pub struct ExecOut {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub code: i32,
}

impl ExecOut {
    /// Stdout as text.
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }
}

/// One client identity against the gateway.
pub struct Grpc {
    cert: PathBuf,
    key: PathBuf,
    protos: PathBuf,
}

const NAMES: [&str; 17] = [
    "OK",
    "Canceled",
    "Unknown",
    "InvalidArgument",
    "DeadlineExceeded",
    "NotFound",
    "AlreadyExists",
    "PermissionDenied",
    "ResourceExhausted",
    "FailedPrecondition",
    "Aborted",
    "OutOfRange",
    "Unimplemented",
    "Internal",
    "Unavailable",
    "DataLoss",
    "Unauthenticated",
];

/// The status in grpcurl's output for a failed call. grpcurl v1.9.4 writes it to stderr
/// (`cmd/grpcurl/grpcurl.go`, end of `main`): with `-format-error` as the indented JSON of
/// `google.rpc.Status` (`code` a number, `message`, `details`); without it as text
/// (`ERROR:\n  Code: …\n  Message: …`). Stdout holds only response messages, so a stream that
/// failed after some messages is never mistaken for its status; `_stdout` is kept for callers.
pub fn parse_status(_stdout: &str, stderr: &str) -> Option<Status> {
    json_status(stderr).or_else(|| text_status(stderr))
}

/// The last JSON object on stderr (starting a line) that carries a status `code`.
fn json_status(stderr: &str) -> Option<Status> {
    let mut found = None;
    let mut at = 0;
    for line in stderr.split_inclusive('\n') {
        let start = at + (line.len() - line.trim_start().len());
        at += line.len();
        if !line.trim_start().starts_with('{') {
            continue;
        }
        let rest = stderr.get(start..)?;
        let Some(Ok(v)) = serde_json::Deserializer::from_str(rest)
            .into_iter::<Value>()
            .next()
        else {
            continue;
        };
        let code = match v.get("code") {
            Some(Value::Number(n)) => NAMES.get(usize::try_from(n.as_u64()?).ok()?)?,
            Some(Value::String(name)) => NAMES.iter().find(|c| code_matches(c, name))?,
            _ => continue,
        };
        let message = v.get("message").and_then(Value::as_str).unwrap_or_default();
        found = Some(Status {
            code: (*code).to_owned(),
            message: message.to_owned(),
        });
    }
    found
}

/// `PermissionDenied` matches `PermissionDenied` and `PERMISSION_DENIED`.
fn code_matches(canonical: &str, name: &str) -> bool {
    canonical == name || canonical.to_ascii_uppercase() == name.replace('_', "")
}

/// grpcurl's text form: `Code:` and `Message:` lines.
fn text_status(stderr: &str) -> Option<Status> {
    let field = |name: &str| {
        stderr
            .lines()
            .find_map(|l| l.trim().strip_prefix(name).map(|v| v.trim().to_owned()))
    };
    Some(Status {
        code: field("Code:")?,
        message: field("Message:").unwrap_or_default(),
    })
}

/// Every JSON value in grpcurl's output, in order.
pub fn parse_stream(stdout: &str) -> Res<Vec<Value>> {
    serde_json::Deserializer::from_str(stdout)
        .into_iter::<Value>()
        .map(|v| v.ctx("grpcurl output"))
        .collect()
}

/// `ExecSandbox`'s events joined: stdout and stderr chunks (base64 bytes) and the exit code
/// (absent when 0, proto JSON omits defaults).
pub fn exec_out(events: &[Value]) -> Res<ExecOut> {
    let mut out = ExecOut {
        code: -1,
        ..ExecOut::default()
    };
    for e in events {
        if let Some(d) = e.pointer("/stdout/data").and_then(Value::as_str) {
            out.stdout.extend(b64decode(d)?);
        }
        if let Some(d) = e.pointer("/stderr/data").and_then(Value::as_str) {
            out.stderr.extend(b64decode(d)?);
        }
        if let Some(x) = e.get("exit") {
            let code = x
                .get("exitCode")
                .or_else(|| x.get("exit_code"))
                .and_then(Value::as_i64);
            out.code = i32::try_from(code.unwrap_or(0)).unwrap_or(-1);
        }
    }
    Ok(out)
}

impl Grpc {
    /// fortd's own operator certificate (read as root).
    pub fn operator(root: &std::path::Path) -> Self {
        Self::with(root, OPERATOR_CERT.into(), OPERATOR_KEY.into())
    }

    /// Another client certificate.
    pub fn with(root: &std::path::Path, cert: PathBuf, key: PathBuf) -> Self {
        Self {
            cert,
            key,
            protos: root.join("third_party/openshell/proto"),
        }
    }

    /// One call: its response messages, or the status the gateway answered.
    pub fn call(&self, method: &str, body: &Value) -> Res<Result<Vec<Value>, Status>> {
        let out = Command::new("grpcurl")
            .arg("-cacert")
            .arg(GATEWAY_CA)
            .arg("-cert")
            .arg(&self.cert)
            .arg("-key")
            .arg(&self.key)
            .arg("-import-path")
            .arg(&self.protos)
            .args([
                "-proto",
                "openshell.proto",
                "-format-error",
                "-max-time",
                "120",
                "-d",
            ])
            .arg(body.to_string())
            .args([GATEWAY, &format!("openshell.v1.OpenShell/{method}")])
            .output()
            .ctx("grpcurl")?;
        let (so, se) = (
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
        );
        if out.status.success() {
            return Ok(Ok(parse_stream(&so)?));
        }
        // A failure grpcurl could not express as a status (TLS, connection) is the caller's
        // to judge: it is never mistaken for a refusal.
        parse_status(&so, &se)
            .map(Err)
            .ctx(&format!("grpcurl {method}: {}", se.trim()))
    }

    /// A call that must succeed; its first message.
    pub fn ok(&self, method: &str, body: &Value) -> Res<Value> {
        match self.call(method, body)? {
            Ok(mut msgs) if !msgs.is_empty() => Ok(msgs.swap_remove(0)),
            Ok(_) => Ok(json!({})),
            Err(s) => Err(format!("{method}: {s}")),
        }
    }

    /// Runs `argv` in a sandbox (`ExecSandbox` is not interceptable; design/07 §3).
    pub fn exec(
        &self,
        ws: &str,
        sandbox: &str,
        argv: &[&str],
        env: &[(&str, &str)],
    ) -> Res<ExecOut> {
        let env: serde_json::Map<String, Value> = env
            .iter()
            .map(|(k, v)| ((*k).to_owned(), json!(v)))
            .collect();
        let body = json!({"workspaceScope": {"workspace": ws}, "sandbox": sandbox,
                          "command": argv, "environment": env, "noLoginShell": true,
                          "executionTimeout": "180s"});
        match self.call("ExecSandbox", &body)? {
            Ok(events) => exec_out(&events),
            Err(s) => Err(format!("ExecSandbox in {sandbox}: {s}")),
        }
    }

    /// `ListProviderProfiles`, every page.
    pub fn list_profiles(&self, ws: &str) -> Res<Vec<Value>> {
        let (mut all, mut token) = (Vec::new(), String::new());
        loop {
            let body = json!({"workspaceScope": {"workspace": ws}, "pageToken": token});
            let page = self.ok("ListProviderProfiles", &body)?;
            all.extend(page["profiles"].as_array().cloned().unwrap_or_default());
            page["nextPageToken"]
                .as_str()
                .unwrap_or_default()
                .clone_into(&mut token);
            if token.is_empty() {
                return Ok(all);
            }
        }
    }

    /// The gateway's info (operator principal).
    pub fn gateway_info(&self) -> Res<Value> {
        self.ok("GetGatewayInfo", &json!({}))
    }

    /// A per-sandbox read: `GetSandboxPolicyStatus` (its current policy revision) or
    /// `GetDraftPolicy` (the advisor's chunks).
    pub fn sandbox_read(&self, method: &str, ws: &str, sandbox: &str) -> Res<Value> {
        let body = json!({"workspaceScope": {"workspace": ws}, "sandbox": sandbox});
        self.ok(method, &body)
    }

    /// `GetSandbox`.
    pub fn get_sandbox(&self, ws: &str, name: &str) -> Res<Result<Vec<Value>, Status>> {
        self.call(
            "GetSandbox",
            &json!({"workspaceScope": {"workspace": ws}, "name": name}),
        )
    }

    /// `ListProviders`.
    pub fn list_providers(&self, ws: &str) -> Res<Value> {
        self.ok(
            "ListProviders",
            &json!({"workspaceScope": {"workspace": ws}}),
        )
    }

    /// The admissible parts of a live sandbox's spec (its template and policy), for raw writes
    /// that must reach the interceptor's intent check: the policy's Fort entry names a live
    /// deployment, so the middleware's `ValidateConfig` accepts it whatever the order.
    pub fn live_spec(&self, ws: &str, sandbox: &str) -> Res<Value> {
        match self.get_sandbox(ws, sandbox)? {
            Ok(msgs) => admissible_spec(&msgs),
            Err(s) => Err(format!("GetSandbox {sandbox}: {s}")),
        }
    }

    /// [`create_sandbox_body`] with a fresh request id: everything the guard checks before the
    /// intent passes, and no intent of fortd's covers it.
    pub fn create_sandbox(
        &self,
        ws: &str,
        name: &str,
        spec: &Value,
    ) -> Res<Result<Vec<Value>, Status>> {
        let body = create_sandbox_body(ws, name, spec, &random_uuid()?);
        self.call("CreateSandbox", &body)
    }

    /// [`policy_update_body`] of `spec`'s policy on `sandbox`, with a fresh request id.
    pub fn update_config(
        &self,
        ws: &str,
        sandbox: &str,
        spec: &Value,
    ) -> Res<Result<Vec<Value>, Status>> {
        let body = policy_update_body(ws, sandbox, &spec["policy"], &random_uuid()?);
        self.call("UpdateConfig", &body)
    }
}

/// The template and policy of a `GetSandbox` answer's `sandbox.spec`; both must be there.
pub fn admissible_spec(msgs: &[Value]) -> Res<Value> {
    let spec = msgs
        .first()
        .and_then(|m| m.pointer("/sandbox/spec"))
        .ctx("GetSandbox sandbox.spec")?;
    let part = |k: &str| {
        spec.get(k)
            .filter(|v| v.is_object())
            .cloned()
            .ctx(&format!("sandbox.spec.{k}"))
    };
    Ok(json!({"template": part("template")?, "policy": part("policy")?}))
}

/// A `CreateSandbox` that passes every validate check before the intent (design/07 §3.4; the
/// guard's order: pinned operator, `requestId`, Fort's managed-by label, a policy with exactly
/// one fail-closed Fort entry, no workload template, no service exposure, no attachment wait).
pub fn create_sandbox_body(ws: &str, name: &str, spec: &Value, request_id: &str) -> Value {
    json!({"workspaceScope": {"workspace": ws}, "name": name, "requestId": request_id,
           "labels": {"fort.io/managed-by": "fortd"},
           "spec": {"template": spec["template"], "policy": spec["policy"]}})
}

/// A sandbox-scope `UpdateConfig` carrying only `policy` (not a setting, merge or global write),
/// with a request id: the guard reaches the intent check (design/07 §3.4 row 18).
pub fn policy_update_body(ws: &str, sandbox: &str, policy: &Value, request_id: &str) -> Value {
    json!({"workspaceScope": {"workspace": ws}, "sandbox": sandbox, "requestId": request_id,
           "policy": policy})
}

/// A lowercase hyphenated version-4 UUID (RFC 9562 variant) from 16 bytes.
pub fn uuid_v4(mut b: [u8; 16]) -> String {
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let hex = b.iter().fold(String::with_capacity(32), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    });
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

/// A fresh request id, so the gateway's at-most-once admission never replays an earlier answer.
pub fn random_uuid() -> Res<String> {
    let hex = random_hex(16)?;
    let mut b = [0u8; 16];
    for (i, slot) in b.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).ctx("random bytes")?;
    }
    Ok(uuid_v4(b))
}
