//! `fort identity …` (design/05, design/06 §2.11). A principal or service account is named by
//! its id (a ULID) or, for a service account, by its name. An issued token is printed once, on
//! stdout, and nowhere else.

use clap::Subcommand;
use fort_config::ConfigDuration;
use fort_proto::v1::identity_service_client::IdentityServiceClient;
use fort_proto::v1::{
    CreateServiceAccountRequest, DeleteServiceAccountRequest, DisablePrincipalRequest,
    EnablePrincipalRequest, IssueTokenRequest, IssueTokenResponse, LinkSlackUserRequest,
    ListPrincipalsRequest, ListPrincipalsResponse, ListTokensRequest, ListTokensResponse,
    Principal, PrincipalKind, RevokeTokenRequest, TokenInfo, UnlinkSlackUserRequest,
};
use tonic::Code;
use tonic::transport::Channel;

use crate::client::Conn;
use crate::cmd::bundle::connect;
use crate::cmd::login::{printer, settings};
use crate::cmd::system::when;
use crate::output::{Printer, Table, clean};
use crate::{CliError, Ctx, GlobalArgs, OutputFormat};

/// `fort identity …`.
#[derive(Subcommand, Debug)]
pub enum IdentityCmd {
    /// List principals.
    Principals,
    /// Disable or enable a principal.
    #[command(subcommand)]
    Principal(PrincipalCmd),
    /// Service accounts.
    #[command(subcommand)]
    Sa(SaCmd),
    /// Local tokens.
    #[command(subcommand)]
    Token(TokenCmd),
    /// Link your Slack user, or unlink one.
    #[command(subcommand)]
    Slack(SlackCmd),
}

/// `fort identity principal …`.
#[derive(Subcommand, Debug)]
pub enum PrincipalCmd {
    /// Disable a principal.
    Disable {
        /// The principal.
        #[arg(value_name = "PRINCIPAL")]
        principal: String,
    },
    /// Enable a principal.
    Enable {
        /// The principal.
        #[arg(value_name = "PRINCIPAL")]
        principal: String,
    },
}

/// `fort identity sa …`.
#[derive(Subcommand, Debug)]
pub enum SaCmd {
    /// Create a service account.
    Create {
        /// Its name.
        #[arg(value_name = "NAME")]
        name: String,
        /// Display name.
        #[arg(long, value_name = "TEXT")]
        display: Option<String>,
    },
    /// Delete a service account.
    Delete {
        /// The service account.
        #[arg(value_name = "SA")]
        sa: String,
    },
}

/// `fort identity token …`.
#[derive(Subcommand, Debug)]
pub enum TokenCmd {
    /// Issue a token for a service account; printed once.
    Issue {
        /// The service account.
        #[arg(value_name = "SERVICE-ACCOUNT")]
        service_account: String,
        /// Lifetime.
        #[arg(long, value_name = "DURATION")]
        ttl: Option<String>,
        /// What it is for.
        #[arg(long, value_name = "TEXT")]
        description: Option<String>,
    },
    /// List tokens.
    List {
        /// Only this principal's tokens.
        #[arg(long, value_name = "PRINCIPAL")]
        principal: Option<String>,
    },
    /// Revoke a token.
    Revoke {
        /// The token id.
        #[arg(value_name = "ID")]
        id: String,
    },
}

/// `fort identity slack …`.
#[derive(Subcommand, Debug)]
pub enum SlackCmd {
    /// Print a one-time code to send from Slack (AUTH-011).
    Link,
    /// Unlink your Slack user, or another principal's.
    Unlink {
        /// The principal (default: you).
        #[arg(value_name = "PRINCIPAL")]
        principal: Option<String>,
    },
}

impl IdentityCmd {
    /// The command's name as typed.
    pub fn path(&self) -> &'static str {
        match self {
            Self::Principals => "identity principals",
            Self::Principal(PrincipalCmd::Disable { .. }) => "identity principal disable",
            Self::Principal(PrincipalCmd::Enable { .. }) => "identity principal enable",
            Self::Sa(SaCmd::Create { .. }) => "identity sa create",
            Self::Sa(SaCmd::Delete { .. }) => "identity sa delete",
            Self::Token(TokenCmd::Issue { .. }) => "identity token issue",
            Self::Token(TokenCmd::List { .. }) => "identity token list",
            Self::Token(TokenCmd::Revoke { .. }) => "identity token revoke",
            Self::Slack(SlackCmd::Link) => "identity slack link",
            Self::Slack(SlackCmd::Unlink { .. }) => "identity slack unlink",
        }
    }
}

pub(crate) fn client(ch: Channel) -> IdentityServiceClient<Channel> {
    IdentityServiceClient::new(ch)
}

/// Runs `fort identity …`.
pub async fn run(c: &IdentityCmd, g: &GlobalArgs, ctx: &Ctx) -> Result<(), CliError> {
    let ttl = match c {
        IdentityCmd::Token(TokenCmd::Issue { ttl: Some(t), .. }) => Some(parse_ttl(t)?),
        _ => None,
    };
    let s = settings(g, ctx)?;
    let out = printer(&s, ctx);
    let mut conn = connect(&s, ctx).await?;
    match c {
        IdentityCmd::Principals => {
            let all = principals(&mut conn).await?;
            out.message(&all, |r| principal_table(&r.principals))
        }
        IdentityCmd::Principal(_) | IdentityCmd::Sa(_) => accounts(c, &mut conn, &out).await,
        IdentityCmd::Token(t) => token(t, ttl, &mut conn, &out, (s.format, s.quiet), ctx).await,
        IdentityCmd::Slack(SlackCmd::Link) => {
            let got = conn
                .unary(LinkSlackUserRequest {}, |ch, r| async move {
                    client(ch).link_slack_user(r).await
                })
                .await?;
            let text = format!(
                "code     {}\nexpires  {}\n{}",
                got.code,
                when(got.expires_time.as_ref()),
                got.instructions
            );
            out.line_or(&text, &got)
        }
        IdentityCmd::Slack(SlackCmd::Unlink { principal }) => {
            let principal_id = match principal {
                Some(x) => resolve(&mut conn, x).await?,
                None => String::new(),
            };
            let msg = UnlinkSlackUserRequest { principal_id };
            let got = conn
                .unary(
                    msg,
                    |ch, r| async move { client(ch).unlink_slack_user(r).await },
                )
                .await?;
            out.message(&got, |r| principal_table(r.principal.as_slice()))
        }
    }
}

/// `principal disable|enable` and `sa create|delete`.
async fn accounts(c: &IdentityCmd, conn: &mut Conn, out: &Printer) -> Result<(), CliError> {
    match c {
        IdentityCmd::Principal(PrincipalCmd::Disable { principal }) => {
            let principal_id = resolve(conn, principal).await?;
            let msg = DisablePrincipalRequest { principal_id };
            let got = conn
                .unary(
                    msg,
                    |ch, r| async move { client(ch).disable_principal(r).await },
                )
                .await?;
            out.message(&got, |r| principal_table(r.principal.as_slice()))
        }
        IdentityCmd::Principal(PrincipalCmd::Enable { principal }) => {
            let principal_id = resolve(conn, principal).await?;
            let msg = EnablePrincipalRequest { principal_id };
            let got = conn
                .unary(
                    msg,
                    |ch, r| async move { client(ch).enable_principal(r).await },
                )
                .await?;
            out.message(&got, |r| principal_table(r.principal.as_slice()))
        }
        IdentityCmd::Sa(SaCmd::Create { name, display }) => {
            let msg = CreateServiceAccountRequest {
                name: name.clone(),
                display: display.clone().unwrap_or_default(),
            };
            let got = conn
                .unary(msg, |ch, r| async move {
                    client(ch).create_service_account(r).await
                })
                .await?;
            out.message(&got, |r| principal_table(r.principal.as_slice()))
        }
        IdentityCmd::Sa(SaCmd::Delete { sa }) => {
            let principal_id = resolve(conn, sa).await?;
            let msg = DeleteServiceAccountRequest { principal_id };
            let got = conn
                .unary(msg, |ch, r| async move {
                    client(ch).delete_service_account(r).await
                })
                .await?;
            out.message(&got, |r| principal_table(r.principal.as_slice()))
        }
        _ => Err(CliError::Internal("not an account command")),
    }
}

/// `--ttl 90d`.
fn parse_ttl(t: &str) -> Result<prost_types::Duration, CliError> {
    let d = t
        .parse::<ConfigDuration>()
        .map(ConfigDuration::get)
        .ok()
        .filter(|d| !d.is_zero())
        .ok_or_else(|| CliError::Usage(format!("invalid --ttl `{t}`: e.g. `90d`, `12h`")))?;
    Ok(prost_types::Duration {
        seconds: i64::try_from(d.as_secs()).unwrap_or(i64::MAX),
        nanos: 0,
    })
}

async fn token(
    t: &TokenCmd,
    ttl: Option<prost_types::Duration>,
    conn: &mut Conn,
    p: &Printer,
    (format, quiet): (OutputFormat, bool),
    ctx: &Ctx,
) -> Result<(), CliError> {
    match t {
        TokenCmd::Issue {
            service_account,
            description,
            ..
        } => {
            let service_account_id = resolve(conn, service_account).await?;
            let msg = IssueTokenRequest {
                service_account_id,
                ttl,
                description: description.clone().unwrap_or_default(),
            };
            let got = conn
                .unary(msg, |ch, r| async move { client(ch).issue_token(r).await })
                .await?;
            if format == OutputFormat::Table || quiet {
                return print_token(&got, quiet, ctx);
            }
            p.message(&got, |_| Table::default())
        }
        TokenCmd::List { principal } => {
            let principal_id = match principal {
                Some(x) => resolve(conn, x).await?,
                None => String::new(),
            };
            let mut all = ListTokensResponse::default();
            loop {
                let msg = ListTokensRequest {
                    principal_id: principal_id.clone(),
                    page_size: 0,
                    page_token: std::mem::take(&mut all.next_page_token),
                };
                let page = conn
                    .unary(msg, |ch, r| async move { client(ch).list_tokens(r).await })
                    .await?;
                all.tokens.extend(page.tokens);
                all.next_page_token = page.next_page_token;
                if all.next_page_token.is_empty() {
                    break;
                }
            }
            p.message(&all, |r| token_table(&r.tokens))
        }
        TokenCmd::Revoke { id } => {
            let msg = RevokeTokenRequest {
                token_id: id.clone(),
            };
            let got = conn
                .unary(msg, |ch, r| async move { client(ch).revoke_token(r).await })
                .await?;
            p.message(&got, |r| token_table(r.info.as_slice()))
        }
    }
}

/// The issued token, once, on stdout: `-q` prints it bare for a script to capture.
fn print_token(got: &IssueTokenResponse, quiet: bool, ctx: &Ctx) -> Result<(), CliError> {
    let info = got.info.clone().unwrap_or_default();
    let text = if quiet {
        format!("{}\n", got.token)
    } else {
        format!(
            "token    {}\nid       {}\nexpires  {}\nThis token is shown only once.\n",
            got.token,
            info.id,
            when(info.expires_time.as_ref())
        )
    };
    let mut out = ctx
        .out
        .lock()
        .map_err(|_| CliError::Internal("output lock poisoned"))?;
    out.write_all(clean(&text).as_bytes())
        .and_then(|()| out.flush())
        .map_err(|_| CliError::Internal("cannot write output"))
}

/// Every principal, page by page.
async fn principals(conn: &mut Conn) -> Result<ListPrincipalsResponse, CliError> {
    let mut all = ListPrincipalsResponse::default();
    loop {
        let msg = ListPrincipalsRequest {
            page_size: 0,
            page_token: std::mem::take(&mut all.next_page_token),
        };
        let page = conn
            .unary(
                msg,
                |ch, r| async move { client(ch).list_principals(r).await },
            )
            .await?;
        all.principals.extend(page.principals);
        all.next_page_token = page.next_page_token;
        if all.next_page_token.is_empty() {
            return Ok(all);
        }
    }
}

/// `s` as a canonical (uppercase) id when it is one, parsed as core parses ids (either case).
pub(crate) fn canonical_id(s: &str) -> Option<String> {
    s.parse::<fort_core::ids::PrincipalId>()
        .ok()
        .map(|id| id.to_string())
}

/// A principal id: a ULID as is, else a service account's name (exit 5 when none has it).
pub(crate) async fn resolve(conn: &mut Conn, spec: &str) -> Result<String, CliError> {
    if let Some(id) = canonical_id(spec) {
        return Ok(id);
    }
    let sa = i32::from(PrincipalKind::ServiceAccount);
    principals(conn)
        .await?
        .principals
        .into_iter()
        .find(|p| p.kind == sa && p.name == spec)
        .map(|p| p.id)
        .ok_or_else(|| CliError::Rpc {
            code: Code::NotFound,
            message: format!("no service account `{spec}`"),
        })
}

fn kind_name(p: &Principal) -> String {
    PrincipalKind::try_from(p.kind)
        .map_or("?", |k| k.as_str_name())
        .trim_start_matches("PRINCIPAL_KIND_")
        .to_ascii_lowercase()
        .replace('_', " ")
}

fn principal_table(list: &[Principal]) -> Table {
    list.iter().fold(
        Table::new(&["ID", "KIND", "NAME", "OIDC", "DISABLED", "LAST SEEN"]),
        |t, p| {
            let name = if p.name.is_empty() {
                &p.display
            } else {
                &p.name
            };
            let oidc = if p.oidc_subject.is_empty() {
                String::new()
            } else {
                format!("{}/{}", p.oidc_issuer, p.oidc_subject)
            };
            t.row([
                p.id.clone(),
                kind_name(p),
                name.clone(),
                oidc,
                if p.disabled { "yes" } else { "no" }.to_owned(),
                when(p.last_seen_time.as_ref()),
            ])
        },
    )
}

fn token_table(list: &[TokenInfo]) -> Table {
    list.iter().fold(
        Table::new(&[
            "ID",
            "PRINCIPAL",
            "PREFIX",
            "DESCRIPTION",
            "EXPIRES",
            "REVOKED",
        ]),
        |t, k| {
            t.row([
                k.id.clone(),
                k.principal_id.clone(),
                k.prefix.clone(),
                k.description.clone(),
                when(k.expires_time.as_ref()),
                when(k.revoked_time.as_ref()),
            ])
        },
    )
}
