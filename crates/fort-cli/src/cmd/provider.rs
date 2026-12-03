//! `fort provider …` (design/08 §2.2, design/06 §2.11; R44). Secret values are never
//! argument values (PRV-004): they come from a file, an environment variable or stdin, are read
//! before connecting into buffers wiped on drop, and travel only in the `RegisterProvider` and
//! `RotateProvider` client streams.

mod params;

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, Subcommand, ValueEnum};
use fort_proto::v1::provider_service_client::ProviderServiceClient;
use fort_proto::v1::register_provider_request::Msg as RegisterMsg;
use fort_proto::v1::rotate_provider_request::Msg as RotateMsg;
use fort_proto::v1::{
    self as pb, CredentialMode, DeleteProviderRequest, GetProviderRequest, ListProvidersRequest,
    ListProvidersResponse, Provider, RegisterHeader, RegisterProviderRequest,
    RegisterProviderResponse, RotateHeader, RotateProviderRequest, RotateProviderResponse,
    RotationKind, SecretPart,
};
use serde_json::{Map, Value};
use tonic::codegen::tokio_stream;
use tonic::transport::Channel;
use zeroize::Zeroizing;

use crate::client::Conn;
use crate::cmd::bundle::{confirm, connect, failed, request_id};
use crate::cmd::login::{printer, settings};
use crate::cmd::prompt::{StdTerminal, Terminal};
use crate::cmd::secret::Chunks;
use crate::cmd::system::when;
use crate::output::Table;
use crate::{CliError, Ctx, GlobalArgs, Settings, exit};

/// Added to `--timeout` for `provider add` and `rotate` (SPA-625), as `fort apply` adds its own:
/// the server may wait up to 90 s + `refresh_ready_timeout_secs` first (add: create, refresh and
/// a compensating delete; rotate: register + rotation + refresh; 180 s at the defaults), because
/// OpenShell refreshes a credential only on a 60 s sweep. The default deadline (210 s)
/// so outlasts the server only while the refresh wait is under 120 s: a
/// `providers.refresh_ready_timeout_secs` of 120 s or more needs a larger `--timeout`, or the
/// CLI may exit 7 while the server still finishes or compensates (design/08 §2.2;
/// `deadline_tests` derives the 120 from these constants).
const PROVIDER_EXTRA: Duration = Duration::from_mins(3);

/// The per-call deadline for `c` under `--timeout` `timeout`.
fn call_deadline(timeout: Duration, c: &ProviderCmd) -> Duration {
    match c {
        ProviderCmd::Add { .. } | ProviderCmd::Rotate { .. } => timeout + PROVIDER_EXTRA,
        ProviderCmd::List | ProviderCmd::Get { .. } | ProviderCmd::Delete { .. } => timeout,
    }
}

/// `fort provider …`.
#[derive(Subcommand, Debug)]
pub enum ProviderCmd {
    /// List providers.
    List,
    /// Show one provider and its refresh state.
    Get {
        /// The provider's name.
        #[arg(value_name = "NAME")]
        name: String,
    },
    /// Register a provider.
    ///
    /// With no key flag, on a terminal, it asks for the API key at a hidden prompt.
    Add {
        /// Its kind.
        #[arg(value_enum, value_name = "KIND")]
        kind: ProviderKind,
        /// Its name (default: the kind, for anthropic and openai).
        #[arg(long, value_name = "NAME")]
        name: Option<String>,
        /// Kind-specific settings and the credential source.
        #[command(flatten)]
        settings: ProviderSettings,
    },
    /// Replace a provider's credential.
    ///
    /// A new key comes from --api-key-file, --api-key-env or --api-key-stdin; rotate never
    /// asks for it. With no key flag it refreshes the credential or changes the role.
    Rotate {
        /// The provider's name.
        #[arg(value_name = "NAME")]
        name: String,
        /// The new credential's source, as for add.
        #[command(flatten)]
        settings: ProviderSettings,
    },
    /// Delete a provider.
    Delete {
        /// The provider's name.
        #[arg(value_name = "NAME")]
        name: String,
        /// Delete without asking.
        #[arg(long)]
        yes: bool,
    },
}

/// `fort provider add <KIND>`.
#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderKind {
    /// Anthropic.
    Anthropic,
    /// OpenAI.
    Openai,
    /// Any OpenAI-compatible endpoint.
    OpenaiCompatible,
    /// Azure OpenAI.
    AzureOpenai,
    /// Amazon Bedrock.
    Bedrock,
    /// Google Vertex AI.
    Vertex,
}

/// Kind-specific flags of `add` and `rotate` (design/08 §2.2).
#[derive(Args, Debug, Default)]
pub struct ProviderSettings {
    /// Read the API key from this file (one trailing newline is dropped).
    #[arg(long, value_name = "PATH")]
    pub api_key_file: Option<PathBuf>,
    /// Read the API key from this environment variable.
    #[arg(long, value_name = "VAR")]
    pub api_key_env: Option<String>,
    /// Read the API key from stdin (one trailing newline is dropped).
    #[arg(long)]
    pub api_key_stdin: bool,
    /// openai-compatible: the endpoint's base URL.
    #[arg(long, value_name = "URL")]
    pub base_url: Option<String>,
    /// How the key is sent. openai-compatible: `bearer`, `header:<name>` or `none`; anthropic:
    /// `x-api-key` (the default, what Claude Code sends) or `bearer` (what the Python library
    /// sends).
    #[arg(long, value_name = "bearer|header:NAME|none|x-api-key")]
    pub auth: Option<String>,
    /// openai-compatible: the variable the agent reads its key from.
    #[arg(long, value_name = "VAR")]
    pub key_env: Option<String>,
    /// openai-compatible: the variable the agent reads the base URL from.
    #[arg(long, value_name = "VAR")]
    pub base_url_env: Option<String>,
    /// openai-compatible: addresses the endpoint may resolve to.
    #[arg(long, value_name = "CIDR")]
    pub allowed_ip: Vec<String>,
    /// azure-openai: `https://<resource>.openai.azure.com`.
    #[arg(long, value_name = "URL")]
    pub endpoint: Option<String>,
    /// azure-openai: API version.
    #[arg(long, value_name = "V")]
    pub api_version: Option<String>,
    /// bedrock, vertex: regions.
    #[arg(long, value_name = "REGION")]
    pub region: Vec<String>,
    /// bedrock: FIPS endpoints.
    #[arg(long)]
    pub fips: bool,
    /// bedrock: role to assume.
    #[arg(long, value_name = "ARN")]
    pub role_arn: Option<String>,
    /// bedrock: external id for the role.
    #[arg(long, value_name = "X")]
    pub external_id: Option<String>,
    /// bedrock: session name for the role.
    #[arg(long, value_name = "S")]
    pub session_name: Option<String>,
    /// bedrock: source keys from AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY.
    #[arg(long)]
    pub source_keys_env: bool,
    /// bedrock: store those keys as static credentials.
    #[arg(long)]
    pub static_keys: bool,
    /// vertex: the GCP project.
    #[arg(long, value_name = "GCP_PROJECT")]
    pub project_id: Option<String>,
    /// vertex: service-account key file.
    #[arg(long, value_name = "PATH")]
    pub service_account_key_file: Option<PathBuf>,
}

impl ProviderCmd {
    /// The command's name as typed.
    pub fn path(&self) -> &'static str {
        match self {
            Self::List => "provider list",
            Self::Get { .. } => "provider get",
            Self::Add { .. } => "provider add",
            Self::Rotate { .. } => "provider rotate",
            Self::Delete { .. } => "provider delete",
        }
    }
}

fn client(ch: Channel) -> ProviderServiceClient<Channel> {
    ProviderServiceClient::new(ch)
}

/// Runs `fort provider …`.
pub async fn run(c: &ProviderCmd, g: &GlobalArgs, ctx: &Ctx) -> Result<(), CliError> {
    let (s, prepared) = prepare(c, g, ctx).await?;
    let out = printer(&s, ctx);
    let project = s.project.clone().unwrap_or_default();
    if let ProviderCmd::Delete { name, yes: false } = c
        && !confirm(ctx, &format!("Delete provider `{name}`?")).await?
    {
        return Err(failed(exit::ERROR, "not deleted"));
    }
    let mut conn = connect(&s, ctx).await?;
    conn.set_timeout(call_deadline(s.timeout, c));
    match (c, prepared) {
        (ProviderCmd::List, _) => {
            let all = list(&mut conn, project).await?;
            out.message(&all, |r| table(&r.providers))
        }
        (ProviderCmd::Get { name }, _) => {
            let msg = GetProviderRequest {
                project,
                name: name.clone(),
            };
            let got = conn
                .unary(msg, |ch, r| async move { client(ch).get_provider(r).await })
                .await?;
            out.message(&got, |r| details(r.provider.as_ref()))
        }
        (ProviderCmd::Add { kind, name, .. }, Some((params, mode, secrets))) => {
            let header = RegisterHeader {
                project,
                name: default_name(*kind, name.as_ref())?,
                kind: i32::from(proto_kind(*kind)),
                mode: i32::from(mode),
                params: Some(to_struct(params)),
                request_id: request_id()?,
            };
            let got = register(&mut conn, header, secrets).await?;
            out.message(&got, |r| details(r.provider.as_ref()))
        }
        (ProviderCmd::Rotate { name, .. }, Some((params, _, secrets))) => {
            let got = rotate(&mut conn, (project, name.clone()), params, secrets).await?;
            out.message(&got, rotated)
        }
        (ProviderCmd::Delete { name, .. }, _) => {
            let msg = DeleteProviderRequest {
                project,
                name: name.clone(),
                request_id: request_id()?,
            };
            let got = conn
                .unary(
                    msg,
                    |ch, r| async move { client(ch).delete_provider(r).await },
                )
                .await?;
            out.line_or(&format!("deleted provider {name}"), &got)
        }
        _ => Err(CliError::Internal("provider command not prepared")),
    }
}

/// `--static-keys` stores long-lived AWS keys (design/08 §3.2): said on stderr every time.
fn static_keys_warning(f: &ProviderSettings, ctx: &Ctx) {
    if f.static_keys {
        ctx.note(
            "warning: --static-keys stores long-lived AWS keys; prefer --role-arn, \
             which hands sandboxes only short-lived credentials",
        );
    }
}

/// Every flag checked, the project known and every secret read, before connecting.
async fn prepare(
    c: &ProviderCmd,
    g: &GlobalArgs,
    ctx: &Ctx,
) -> Result<(Settings, Option<params::Prepared>), CliError> {
    // Both stdin and stderr must be terminals for the key to be asked for (SPA-501).
    let term: Arc<dyn Terminal> = Arc::new(StdTerminal::of(ctx));
    let plan = match c {
        ProviderCmd::Add {
            kind,
            settings,
            name,
        } => {
            default_name(*kind, name.as_ref())?;
            Some((
                params::build(*kind, settings, term.interactive())?,
                settings,
                true,
            ))
        }
        ProviderCmd::Rotate { settings, .. } => {
            Some((params::rotation(settings)?, settings, false))
        }
        _ => None,
    };
    let s = settings(g, ctx)?;
    // Every provider lives in a project; without one, say so before any secret is read.
    if !matches!(c, ProviderCmd::List) && s.project.is_none() {
        return Err(CliError::Usage(
            "give --project, or set a project in the context".to_owned(),
        ));
    }
    let prepared = match plan {
        Some((plan, flags, typed)) => {
            static_keys_warning(flags, ctx);
            Some(params::read(ctx, plan, typed, &term).await?)
        }
        None => None,
    };
    Ok((s, prepared))
}

/// Every provider of `project`, page by page.
async fn list(conn: &mut Conn, project: String) -> Result<ListProvidersResponse, CliError> {
    let mut all = ListProvidersResponse::default();
    loop {
        let msg = ListProvidersRequest {
            project: project.clone(),
            page_size: 0,
            page_token: std::mem::take(&mut all.next_page_token),
        };
        let page = conn
            .unary(
                msg,
                |ch, r| async move { client(ch).list_providers(r).await },
            )
            .await?;
        all.providers.extend(page.providers);
        all.next_page_token = page.next_page_token;
        if all.next_page_token.is_empty() {
            return Ok(all);
        }
    }
}

/// `RegisterProvider`: the header, then each secret field in parts (PRV-004).
async fn register(
    conn: &mut Conn,
    header: RegisterHeader,
    secrets: Vec<(i32, Zeroizing<Vec<u8>>)>,
) -> Result<RegisterProviderResponse, CliError> {
    let first = RegisterProviderRequest {
        msg: Some(RegisterMsg::Header(header)),
    };
    let part = |field, chunk| RegisterProviderRequest {
        msg: Some(RegisterMsg::Secret(SecretPart { field, chunk })),
    };
    let parts = Chunks::new(first, secrets, part);
    conn.unary(parts, |ch, r| async move {
        client(ch)
            .register_provider(r.map(tokio_stream::iter))
            .await
    })
    .await
}

/// `RotateProvider`: the header (only the parameters given), then whichever secret fields were
/// given.
async fn rotate(
    conn: &mut Conn,
    (project, name): (String, String),
    params: Map<String, Value>,
    secrets: Vec<(i32, Zeroizing<Vec<u8>>)>,
) -> Result<RotateProviderResponse, CliError> {
    let header = RotateHeader {
        project,
        name,
        params: (!params.is_empty()).then(|| to_struct(params)),
        request_id: request_id()?,
    };
    let first = RotateProviderRequest {
        msg: Some(RotateMsg::Header(header)),
    };
    let part = |field, chunk| RotateProviderRequest {
        msg: Some(RotateMsg::Secret(SecretPart { field, chunk })),
    };
    let parts = Chunks::new(first, secrets, part);
    conn.unary(parts, |ch, r| async move {
        client(ch).rotate_provider(r.map(tokio_stream::iter)).await
    })
    .await
}

/// `--name`, or the kind's own name for anthropic and openai.
fn default_name(kind: ProviderKind, name: Option<&String>) -> Result<String, CliError> {
    match (name, kind) {
        (Some(n), _) => Ok(n.clone()),
        (None, ProviderKind::Anthropic) => Ok("anthropic".to_owned()),
        (None, ProviderKind::Openai) => Ok("openai".to_owned()),
        (None, _) => Err(CliError::Usage("this kind needs --name".to_owned())),
    }
}

fn proto_kind(k: ProviderKind) -> pb::ProviderKind {
    match k {
        ProviderKind::Anthropic => pb::ProviderKind::Anthropic,
        ProviderKind::Openai => pb::ProviderKind::Openai,
        ProviderKind::OpenaiCompatible => pb::ProviderKind::OpenaiCompatible,
        ProviderKind::AzureOpenai => pb::ProviderKind::AzureOpenai,
        ProviderKind::Bedrock => pb::ProviderKind::Bedrock,
        ProviderKind::Vertex => pb::ProviderKind::Vertex,
    }
}

/// JSON to `google.protobuf.Struct`.
fn to_struct(m: Map<String, Value>) -> prost_types::Struct {
    prost_types::Struct {
        fields: m.into_iter().map(|(k, v)| (k, to_value(v))).collect(),
    }
}

fn to_value(v: Value) -> prost_types::Value {
    use prost_types::value::Kind;
    let kind = match v {
        Value::Null => Kind::NullValue(0),
        Value::Bool(b) => Kind::BoolValue(b),
        Value::Number(n) => Kind::NumberValue(n.as_f64().unwrap_or(0.0)),
        Value::String(s) => Kind::StringValue(s),
        Value::Array(a) => Kind::ListValue(prost_types::ListValue {
            values: a.into_iter().map(to_value).collect(),
        }),
        Value::Object(m) => Kind::StructValue(to_struct(m)),
    };
    prost_types::Value { kind: Some(kind) }
}

/// `PROVIDER_KIND_OPENAI_COMPATIBLE` → `openai-compatible`.
fn name_of(full: &str, prefix: &str) -> String {
    full.trim_start_matches(prefix)
        .to_ascii_lowercase()
        .replace('_', "-")
}

fn kind_name(p: &Provider) -> String {
    let k = pb::ProviderKind::try_from(p.kind).map_or("?", |k| k.as_str_name());
    name_of(k, "PROVIDER_KIND_")
}

fn mode_name(p: &Provider) -> String {
    let m = CredentialMode::try_from(p.mode).map_or("?", |m| m.as_str_name());
    name_of(m, "CREDENTIAL_MODE_")
}

fn table(list: &[Provider]) -> Table {
    list.iter().fold(
        Table::new(&["NAME", "KIND", "STATUS", "MODE", "REFERENCED BY"]),
        |t, p| {
            t.row([
                p.name.clone(),
                kind_name(p),
                p.status.clone(),
                mode_name(p),
                p.referenced_by.join(", "),
            ])
        },
    )
}

/// One provider: its state and the names of its variables, never a value.
fn details(p: Option<&Provider>) -> Table {
    let Some(p) = p else {
        return Table::new(&["FIELD", "VALUE"]);
    };
    Table::new(&["FIELD", "VALUE"])
        .row(["name", p.name.as_str()])
        .row(["kind".to_owned(), kind_name(p)])
        .row(["mode".to_owned(), mode_name(p)])
        .row(["status", p.status.as_str()])
        .row(["recovery", p.recovery.as_str()])
        .row([
            "credential expires".to_owned(),
            when(p.credential_expires_at.as_ref()),
        ])
        .row(["credential env".to_owned(), p.credential_env.join(", ")])
        .row(["config env".to_owned(), p.config_env.join(", ")])
        .row(["referenced by".to_owned(), p.referenced_by.join(", ")])
        .row(["rotated".to_owned(), when(p.rotated_at.as_ref())])
}

/// What a rotation did, per sandbox; the old key may go only when every sandbox has the new one.
fn rotated(r: &RotateProviderResponse) -> Table {
    let kind = RotationKind::try_from(r.kind).map_or("?", |k| k.as_str_name());
    let mut t = Table::new(&["SANDBOX", "AGENT", "STATE"]);
    for s in &r.sandboxes {
        t = t.row([s.sandbox_id.clone(), s.agent.clone(), s.state.clone()]);
    }
    let note = rotation_note(r);
    t.row([
        format!("rotation {}", name_of(kind, "ROTATION_KIND_")),
        r.restarted_agents.join(", "),
        note.to_owned(),
    ])
}

/// What the operator may do next. Only a static replacement retires the old credential, and
/// only once every sandbox has the new one (design/08 §3.3); a refresh keeps its source.
fn rotation_note(r: &RotateProviderResponse) -> &'static str {
    let all_ready = !r.sandboxes.is_empty() && r.sandboxes.iter().all(|s| s.state == "ready");
    match RotationKind::try_from(r.kind) {
        Ok(RotationKind::StaticUpdate) if all_ready => {
            "every sandbox has the new credential; the old one can be revoked"
        }
        Ok(RotationKind::StaticUpdate) => "keep the old credential until every sandbox is ready",
        Ok(RotationKind::RefreshRotate) => {
            "fresh credentials were minted; the source credentials stay in use"
        }
        Ok(RotationKind::RefreshReconfigure) => {
            "the refresh was reconfigured; the agents using it were restarted"
        }
        _ => "",
    }
}

#[cfg(test)]
#[path = "provider/deadline_tests.rs"]
mod deadline_tests;
