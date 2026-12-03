//! `fort role …` (design/05, design/06 §2.11). `role put` reads a role file in the policy
//! repository's strict YAML dialect (decision 2a): `name`, `permissions` and an optional
//! `description`, nothing else.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use clap::{ArgGroup, Subcommand};
use fort_core::policy_ir::RepoPath;
use fort_proto::v1::subject::Kind;
use fort_proto::v1::{
    BindRoleRequest, DeleteRoleRequest, GroupRef, ListRoleBindingsRequest,
    ListRoleBindingsResponse, ListRolesRequest, OidcSubject, PutRoleRequest, Role, RoleBinding,
    Subject, UnbindRoleRequest,
};
use fort_warden_policy::yaml::{Spanned, Value};

use crate::client::Conn;
use crate::cmd::bundle::{connect, failed};
use crate::cmd::identity::{canonical_id, client, resolve};
use crate::cmd::ledger::project_id;
use crate::cmd::login::{printer, settings};
use crate::output::Table;
use crate::{CliError, Ctx, GlobalArgs, exit};

/// `fort role …`.
#[derive(Subcommand, Debug)]
pub enum RoleCmd {
    /// List roles.
    List,
    /// Create or replace a custom role from a YAML file.
    Put {
        /// The role file.
        #[arg(value_name = "FILE.yaml")]
        file: PathBuf,
    },
    /// Delete a custom role.
    Delete {
        /// The role.
        #[arg(value_name = "NAME")]
        name: String,
    },
    /// Bind a role to a subject at a scope.
    #[command(group(ArgGroup::new("subject").required(true).args(["user", "oidc", "group", "sa"])))]
    Bind {
        /// The role.
        #[arg(value_name = "ROLE")]
        role: String,
        /// A principal.
        #[arg(long, value_name = "PRINCIPAL")]
        user: Option<String>,
        /// An OIDC subject.
        #[arg(long, value_name = "ISSUER-NAME/SUBJECT")]
        oidc: Option<String>,
        /// An IdP group (always with its issuer, RBAC-010).
        #[arg(long, value_name = "ISSUER-NAME/GROUP")]
        group: Option<String>,
        /// A service account.
        #[arg(long, value_name = "SERVICE-ACCOUNT")]
        sa: Option<String>,
        /// `global` or `project:<p>`.
        #[arg(long, value_name = "global|project:P", required = true)]
        scope: String,
    },
    /// List role bindings.
    Bindings,
    /// Remove a role binding.
    Unbind {
        /// The binding id.
        #[arg(value_name = "BINDING-ID")]
        binding_id: String,
    },
}

impl RoleCmd {
    /// The command's name as typed.
    pub fn path(&self) -> &'static str {
        match self {
            Self::List => "role list",
            Self::Put { .. } => "role put",
            Self::Delete { .. } => "role delete",
            Self::Bind { .. } => "role bind",
            Self::Bindings => "role bindings",
            Self::Unbind { .. } => "role unbind",
        }
    }
}

/// The largest role file (the dialect's own file limit is 256 KiB).
const MAX_ROLE_FILE: u64 = 256 * 1024;

/// Runs `fort role …`.
pub async fn run(c: &RoleCmd, g: &GlobalArgs, ctx: &Ctx) -> Result<(), CliError> {
    let role = check(c)?;
    let s = settings(g, ctx)?;
    let out = printer(&s, ctx);
    let mut conn = connect(&s, ctx).await?;
    match c {
        RoleCmd::List => {
            let got = conn
                .unary(ListRolesRequest {}, |ch, r| async move {
                    client(ch).list_roles(r).await
                })
                .await?;
            out.message(&got, |r| roles(&r.roles))
        }
        RoleCmd::Put { .. } => {
            let msg = PutRoleRequest {
                role,
                create_only: false,
            };
            let got = conn
                .unary(msg, |ch, r| async move { client(ch).put_role(r).await })
                .await?;
            out.message(&got, |r| roles(r.role.as_slice()))
        }
        RoleCmd::Delete { name } => {
            let msg = DeleteRoleRequest { name: name.clone() };
            let got = conn
                .unary(msg, |ch, r| async move { client(ch).delete_role(r).await })
                .await?;
            out.line_or(&format!("deleted role {name}"), &got)
        }
        RoleCmd::Bind { .. } => {
            let binding = binding(c, &mut conn).await?;
            let msg = BindRoleRequest {
                binding: Some(binding),
            };
            let got = conn
                .unary(msg, |ch, r| async move { client(ch).bind_role(r).await })
                .await?;
            out.message(&got, |r| bindings(r.binding.as_slice()))
        }
        RoleCmd::Bindings => {
            let project = match &s.project {
                Some(x) => project_id(&mut conn, x).await?,
                None => String::new(),
            };
            let all = list_bindings(&mut conn, project).await?;
            out.message(&all, |r| bindings(&r.bindings))
        }
        RoleCmd::Unbind { binding_id } => {
            let msg = UnbindRoleRequest {
                binding_id: binding_id.clone(),
            };
            let got = conn
                .unary(msg, |ch, r| async move { client(ch).unbind_role(r).await })
                .await?;
            out.line_or(&format!("removed binding {binding_id}"), &got)
        }
    }
}

/// Input checked before connecting: the role file read and parsed, the subject and scope.
fn check(c: &RoleCmd) -> Result<Option<Role>, CliError> {
    let role = match c {
        RoleCmd::Put { file } => Some(role_file(file)?),
        RoleCmd::Bind {
            user,
            oidc,
            group,
            scope,
            ..
        } => {
            check_bind(user.as_deref(), oidc.as_deref(), group.as_deref())?;
            scope_project(scope)?;
            None
        }
        _ => None,
    };
    Ok(role)
}

/// Every binding (of `project` when set), page by page.
async fn list_bindings(
    conn: &mut Conn,
    project: String,
) -> Result<ListRoleBindingsResponse, CliError> {
    let mut all = ListRoleBindingsResponse::default();
    loop {
        let msg = ListRoleBindingsRequest {
            project: project.clone(),
            page_size: 0,
            page_token: std::mem::take(&mut all.next_page_token),
        };
        let page = conn
            .unary(msg, |ch, r| async move {
                client(ch).list_role_bindings(r).await
            })
            .await?;
        all.bindings.extend(page.bindings);
        all.next_page_token = page.next_page_token;
        if all.next_page_token.is_empty() {
            return Ok(all);
        }
    }
}

/// `issuer/rest`, split at the first `/`; both parts non-empty (RBAC-010 for groups).
fn issuer_and(flag: &str, v: &str) -> Result<(String, String), CliError> {
    v.split_once('/')
        .filter(|(a, b)| !a.is_empty() && !b.is_empty())
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
        .ok_or_else(|| {
            CliError::Usage(format!(
                "{flag} takes ISSUER-NAME/{}, got `{v}`",
                flag_tail(flag)
            ))
        })
}

fn flag_tail(flag: &str) -> &'static str {
    if flag == "--group" {
        "GROUP"
    } else {
        "SUBJECT"
    }
}

/// `bind`'s subject flags, checked before connecting.
fn check_bind(user: Option<&str>, oidc: Option<&str>, group: Option<&str>) -> Result<(), CliError> {
    if let Some(u) = user.filter(|u| canonical_id(u).is_none()) {
        return Err(CliError::Usage(format!(
            "--user takes a principal id (see `fort identity principals`), got `{u}`"
        )));
    }
    oidc.map(|o| issuer_and("--oidc", o)).transpose()?;
    group.map(|o| issuer_and("--group", o)).transpose()?;
    Ok(())
}

/// The binding `bind` asks for: its subject and its scope, resolved to ids.
async fn binding(c: &RoleCmd, conn: &mut Conn) -> Result<RoleBinding, CliError> {
    let RoleCmd::Bind {
        role,
        user,
        oidc,
        group,
        sa,
        scope,
    } = c
    else {
        return Err(CliError::Internal("not a bind"));
    };
    let kind = match (user, oidc, group, sa) {
        (Some(u), ..) => Kind::UserId(canonical_id(u).unwrap_or_else(|| u.clone())),
        (_, Some(o), ..) => {
            let (issuer_name, subject) = issuer_and("--oidc", o)?;
            Kind::Oidc(OidcSubject {
                issuer_name,
                subject,
            })
        }
        (_, _, Some(g), _) => {
            let (issuer_name, name) = issuer_and("--group", g)?;
            Kind::Group(GroupRef { issuer_name, name })
        }
        (_, _, _, Some(a)) => Kind::ServiceAccountId(resolve(conn, a).await?),
        _ => {
            return Err(CliError::Usage(
                "give --user, --oidc, --group or --sa".to_owned(),
            ));
        }
    };
    let scope = match scope_project(scope)? {
        None => "global".to_owned(),
        Some(p) => format!("project:{}", project_id(conn, p).await?),
    };
    Ok(RoleBinding {
        role: role.clone(),
        scope,
        subject: Some(Subject { kind: Some(kind) }),
        ..RoleBinding::default()
    })
}

/// `--scope`: `global` (`None`) or `project:<p>` (`Some(p)`).
fn scope_project(scope: &str) -> Result<Option<&str>, CliError> {
    match scope {
        "global" => Ok(None),
        other => other
            .strip_prefix("project:")
            .filter(|p| !p.is_empty())
            .map(Some)
            .ok_or_else(|| {
                CliError::Usage(format!(
                    "--scope takes `global` or `project:<p>`, got `{other}`"
                ))
            }),
    }
}

fn invalid(file: &Path, line: u32, what: &str) -> CliError {
    CliError::Usage(format!("{}:{line}: {what}", file.display()))
}

/// A role from `file`: a regular file in the strict dialect, with only the three keys.
fn role_file(file: &Path) -> Result<Role, CliError> {
    let cannot = || failed(exit::ERROR, format!("cannot read `{}`", file.display()));
    if !std::fs::metadata(file).map_err(|_| cannot())?.is_file() {
        return Err(failed(
            exit::ERROR,
            format!("`{}` is not a regular file", file.display()),
        ));
    }
    let mut bytes = Vec::new();
    std::fs::File::open(file)
        .and_then(|f| f.take(MAX_ROLE_FILE + 1).read_to_end(&mut bytes))
        .map_err(|_| cannot())?;
    // A file that is not text is a bad file (exit 2), not one that cannot be read.
    let text = String::from_utf8(bytes).map_err(|_| invalid(file, 1, "not UTF-8 text"))?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MAX_ROLE_FILE {
        return Err(failed(
            exit::INVALID,
            "the role file is larger than 256 KiB",
        ));
    }
    let name = file
        .file_name()
        .and_then(|n| n.to_str())
        .and_then(|n| RepoPath::new(n).ok())
        .or_else(|| RepoPath::new("role.yaml").ok())
        .ok_or(CliError::Internal("role file path"))?;
    let doc = fort_warden_policy::yaml::parse(&name, &text).map_err(|diags| {
        let first = diags.first();
        invalid(
            file,
            first.map_or(0, |d| d.line),
            first.map_or("not valid YAML", |d| d.message.as_str()),
        )
    })?;
    role_of(file, &doc)
}

/// The role a parsed file holds: `name`, `permissions`, an optional `description`.
fn role_of(file: &Path, doc: &Spanned<Value>) -> Result<Role, CliError> {
    let Value::Map(entries) = &doc.value else {
        return Err(invalid(
            file,
            doc.span.start.line,
            "a role file is a mapping",
        ));
    };
    let mut role = Role::default();
    let (mut named, mut listed) = (false, false);
    for (k, v) in entries {
        let line = k.span.start.line;
        match (k.value.as_str(), &v.value) {
            ("name", Value::String(n)) => {
                role.name.clone_from(n);
                named = true;
            }
            ("description", Value::String(d)) => role.description.clone_from(d),
            ("permissions", Value::Seq(items)) => {
                role.permissions = items
                    .iter()
                    .map(|i| permission(file, i))
                    .collect::<Result<_, _>>()?;
                listed = true;
            }
            ("name" | "description", other) => {
                return Err(invalid(
                    file,
                    line,
                    &format!("`{}` must be a string, not a {}", k.value, other.kind()),
                ));
            }
            ("permissions", other) => {
                return Err(invalid(
                    file,
                    line,
                    &format!("`permissions` must be a list, not a {}", other.kind()),
                ));
            }
            (key, _) => return Err(invalid(file, line, &format!("unknown key `{key}`"))),
        }
    }
    if !named || !listed {
        return Err(invalid(file, 1, "a role needs `name` and `permissions`"));
    }
    Ok(role)
}

fn permission(file: &Path, item: &Spanned<Value>) -> Result<String, CliError> {
    match &item.value {
        Value::String(p) => Ok(p.clone()),
        other => Err(invalid(
            file,
            item.span.start.line,
            &format!("a permission is a string, not a {}", other.kind()),
        )),
    }
}

fn roles(list: &[Role]) -> Table {
    list.iter().fold(
        Table::new(&["NAME", "BUILTIN", "PERMISSIONS", "DESCRIPTION"]),
        |t, r| {
            t.row([
                r.name.clone(),
                if r.builtin { "yes" } else { "no" }.to_owned(),
                r.permissions.join(", "),
                r.description.clone(),
            ])
        },
    )
}

fn subject_text(s: Option<&Subject>) -> String {
    match s.and_then(|s| s.kind.as_ref()) {
        Some(Kind::UserId(u)) => format!("user {u}"),
        Some(Kind::Oidc(o)) => format!("oidc {}/{}", o.issuer_name, o.subject),
        Some(Kind::Group(g)) => format!("group {}/{}", g.issuer_name, g.name),
        Some(Kind::ServiceAccountId(a)) => format!("sa {a}"),
        None => String::new(),
    }
}

fn bindings(list: &[RoleBinding]) -> Table {
    list.iter().fold(
        Table::new(&["ID", "ROLE", "SUBJECT", "SCOPE", "STALE"]),
        |t, b| {
            t.row([
                b.id.clone(),
                b.role.clone(),
                subject_text(b.subject.as_ref()),
                b.scope.clone(),
                if b.stale { "yes" } else { "no" }.to_owned(),
            ])
        },
    )
}
