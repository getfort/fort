//! `fort project` (design/06 §2.11).

use std::time::Duration;

use clap::Subcommand;
use fort_config::ConfigDuration;
use fort_proto::v1::project_service_client::ProjectServiceClient;
use fort_proto::v1::{
    CreateProjectRequest, CreateProjectResponse, GetProjectRequest, ListProjectsRequest,
    ListProjectsResponse, Project, ProjectState,
};
use tokio::time::Instant;

use crate::client::Conn;
use crate::cmd::bundle::{connect, failed, request_id, short};
use crate::cmd::login::{printer, settings};
use crate::output::{Printer, Table};
use crate::{CliError, Ctx, GlobalArgs, exit};

/// `--wait-timeout`'s default.
const WAIT_TIMEOUT: Duration = Duration::from_mins(10);
/// How often `--wait` asks.
const POLL: Duration = Duration::from_millis(250);

/// `fort project …`.
#[derive(Subcommand, Debug)]
pub enum ProjectCmd {
    /// List projects.
    List {
        /// Include deleted projects.
        #[arg(long)]
        include_deleted: bool,
    },
    /// Create an empty project before its first apply, so providers and tool secrets can be
    /// registered for it first. Wait for READY (`--wait`) before registering a provider.
    Create {
        /// The project's name: lower-case letters, digits and `-`, at most 19 characters;
        /// names starting with `fort-` are reserved, and so is `default` (OpenShell's own).
        #[arg(value_name = "NAME")]
        name: String,
        /// Return when the project is READY (exit 7 on timeout).
        #[arg(long)]
        wait: bool,
        /// How long `--wait` waits (default 10m).
        #[arg(long, value_name = "DURATION", requires = "wait")]
        wait_timeout: Option<String>,
    },
    /// Show one project.
    Get {
        /// Project id or name.
        #[arg(value_name = "PROJECT")]
        project: String,
        /// Include a deleted project.
        #[arg(long)]
        include_deleted: bool,
    },
}

impl ProjectCmd {
    /// The command's name as typed.
    pub fn path(&self) -> &'static str {
        match self {
            Self::List { .. } => "project list",
            Self::Create { .. } => "project create",
            Self::Get { .. } => "project get",
        }
    }
}

/// Runs `fort project …`.
pub async fn run(c: &ProjectCmd, g: &GlobalArgs, ctx: &Ctx) -> Result<(), CliError> {
    let limit = wait_limit(c)?;
    let s = settings(g, ctx)?;
    let p = printer(&s, ctx);
    let mut conn = connect(&s, ctx).await?;
    match c {
        ProjectCmd::Create { name, wait, .. } => create(&mut conn, &p, name, *wait, limit).await,
        ProjectCmd::List { include_deleted } => {
            let mut all = ListProjectsResponse::default();
            loop {
                let msg = ListProjectsRequest {
                    page_size: 0,
                    page_token: std::mem::take(&mut all.next_page_token),
                    include_deleted: *include_deleted,
                };
                let page = conn
                    .unary(msg, |ch, req| async move {
                        ProjectServiceClient::new(ch).list_projects(req).await
                    })
                    .await?;
                all.projects.extend(page.projects);
                all.next_page_token = page.next_page_token;
                if all.next_page_token.is_empty() {
                    break;
                }
            }
            p.message(&all, |r| table(&r.projects))
        }
        // GetProject answers a deleted project too; without --include-deleted it is not found.
        ProjectCmd::Get {
            project,
            include_deleted,
        } => {
            let msg = GetProjectRequest {
                project: project.clone(),
            };
            let got = conn
                .unary(msg, |ch, req| async move {
                    ProjectServiceClient::new(ch).get_project(req).await
                })
                .await?;
            let deleted = got
                .project
                .as_ref()
                .is_some_and(|p| p.state == i32::from(ProjectState::Deleted));
            if deleted && !include_deleted {
                return Err(CliError::Rpc {
                    code: tonic::Code::NotFound,
                    message: format!("project `{project}` is deleted; --include-deleted shows it"),
                });
            }
            p.message(&got, |r| table(r.project.as_slice()))
        }
    }
}

/// `fort project create`: the project, and with `wait` the READY one.
async fn create(
    conn: &mut Conn,
    p: &Printer,
    name: &str,
    wait: bool,
    limit: Duration,
) -> Result<(), CliError> {
    let msg = CreateProjectRequest {
        name: name.to_owned(),
        request_id: request_id()?,
    };
    let made = conn
        .unary(msg, |ch, req| async move {
            ProjectServiceClient::new(ch).create_project(req).await
        })
        .await?;
    if !wait {
        return p.message(&made, |r| table(r.project.as_slice()));
    }
    let id = made.project.map(|p| p.id).unwrap_or_default();
    let ready = until_ready(conn, &id, limit).await?;
    let done = CreateProjectResponse {
        project: Some(ready),
    };
    p.message(&done, |r| table(r.project.as_slice()))
}

/// `--wait-timeout`, 10 minutes by default; a bad value is a usage error before anything is sent.
fn wait_limit(c: &ProjectCmd) -> Result<Duration, CliError> {
    let ProjectCmd::Create { wait_timeout, .. } = c else {
        return Ok(WAIT_TIMEOUT);
    };
    match wait_timeout.as_deref() {
        None => Ok(WAIT_TIMEOUT),
        Some(t) => t
            .parse::<ConfigDuration>()
            .map(ConfigDuration::get)
            .map_err(|_| CliError::Usage(format!("invalid --wait-timeout `{t}`"))),
    }
}

/// Asks `GetProject` until the project is READY. One that is being deleted will never be, and
/// one not READY by `limit` is exit 7: each ask is cut off at that deadline too, so a slow
/// answer cannot make the wait longer than `--wait-timeout`.
async fn until_ready(conn: &mut Conn, id: &str, limit: Duration) -> Result<Project, CliError> {
    let end = Instant::now() + limit;
    let late = |what: &str| CliError::Rpc {
        code: tonic::Code::DeadlineExceeded,
        message: format!("project `{what}` was not READY in time"),
    };
    loop {
        let msg = GetProjectRequest {
            project: id.to_owned(),
        };
        let ask = conn.unary(msg, |ch, req| async move {
            ProjectServiceClient::new(ch).get_project(req).await
        });
        let got = tokio::time::timeout_at(end, ask)
            .await
            .map_err(|_| late(id))??;
        let project = got.project.unwrap_or_default();
        match ProjectState::try_from(project.state) {
            Ok(ProjectState::Ready) => return Ok(project),
            Ok(ProjectState::Deleting | ProjectState::Deleted) => {
                let what = format!("project `{}` is being deleted", project.name);
                return Err(failed(exit::ERROR, what));
            }
            _ => {}
        }
        if Instant::now() >= end {
            return Err(late(&project.name));
        }
        tokio::time::sleep(POLL).await;
    }
}

fn table(projects: &[Project]) -> Table {
    projects.iter().fold(
        Table::new(&["NAME", "STATE", "AGENTS", "TOOL SERVERS", "ID"]),
        |t, p| {
            let state = ProjectState::try_from(p.state).map_or("?", |s| s.as_str_name());
            t.row([
                p.name.clone(),
                short(state.trim_start_matches("PROJECT_STATE_")),
                p.agent_count.to_string(),
                p.tool_server_count.to_string(),
                p.id.clone(),
            ])
        },
    )
}
