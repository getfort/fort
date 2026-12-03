//! `fort admin ops-account create` (M25d, design/18 §6): a service account with a long-lived
//! token for the person who runs the install's tooling, delivered to the invoking user's private
//! credential file. Root only, under the lifecycle lock, every step fail-closed:
//! it never overwrites a credential file, never turns an existing account (such as
//! `bootstrap-admin`) into a long-lived token, never overwrites a role, and revokes or deletes
//! what it made when a later step fails. The token is never printed.

use std::collections::BTreeSet;
use std::io::Write;
use std::time::Duration;

use fort_authn::bootstrap::{BootstrapApi, Created, LocalContext, deliver as deliver_token};
use fort_authn::tokens::{TTL_MAX, TTL_MIN};
use fort_core::PrincipalId;
use fort_core::identity::{Permission, ServiceAccountName, role_grants_at_project_scope};

use super::finish::ca_fingerprint;
use super::local_cmd::{base, parse_role};
use super::{UpCtx, UpError};

/// The preset's role name.
pub const PROVISIONER: &str = "local-provisioner";
/// What the provisioner preset holds: set up and run an install's projects, agents, tools,
/// policy and providers, and read the ledger. No `approvals:decide`: it never approves.
pub const PROVISIONER_PERMISSIONS: [&str; 10] = [
    "projects:read",
    "projects:create",
    "agents:read",
    "agents:create",
    "tools:read",
    "tools:manage",
    "policy:read",
    "policy:apply",
    "providers:read",
    "providers:manage",
];
const LEDGER_READ: &str = "ledger:read";

/// `--ttl 90d`. A token lives for what `IssueToken` allows, and the command uses its own
/// constants (not copies): a lifetime it would refuse is refused here, before an account exists,
/// because a deleted service account's name stays taken and a retry would find it in use.
fn parse_ttl(t: &str) -> Result<Duration, UpError> {
    t.parse::<fort_config::ConfigDuration>()
        .map(fort_config::ConfigDuration::get)
        .ok()
        .filter(|d| (TTL_MIN..=TTL_MAX).contains(d))
        .ok_or_else(|| {
            UpError::Usage(format!(
                "invalid --ttl `{t}`: between {}h and {}d, e.g. `90d`, `12h`",
                TTL_MIN.as_secs() / 3_600,
                TTL_MAX.as_secs() / 86_400
            ))
        })
}

/// `--preset`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preset {
    /// [`PROVISIONER`].
    Provisioner,
}

/// What `create` was asked for.
#[derive(Clone, Debug)]
pub struct Request {
    /// The account name.
    pub name: String,
    /// `ROLE[@SCOPE]` as typed.
    pub roles: Vec<String>,
    /// `--preset`.
    pub preset: Option<Preset>,
    /// `--ttl` as typed (`90d`).
    pub ttl: String,
    /// The credentials context the token is written to.
    pub context: String,
}

fn permission_set() -> BTreeSet<String> {
    PROVISIONER_PERMISSIONS
        .iter()
        .chain(std::iter::once(&LEDGER_READ))
        .map(|p| (*p).to_owned())
        .collect()
}

fn failed(what: impl std::fmt::Display) -> UpError {
    UpError::Failed(format!("ops-account: {what}"))
}

/// A context name is a file name: lowercase letters, digits and dashes only.
fn check_context(c: &str) -> Result<(), UpError> {
    let ok = (1..=32).contains(&c.len())
        && c.starts_with(|ch: char| ch.is_ascii_lowercase())
        && c.chars()
            .all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-');
    if ok {
        Ok(())
    } else {
        Err(UpError::Usage(
            "--context: use lowercase letters, digits and dashes, a letter first".into(),
        ))
    }
}

/// The preset role holds exactly the preset's permissions, nothing more and nothing less.
async fn preset_is_exact(rpc: &dyn super::ops_rpc::OpsAccountRpc) -> Result<(), UpError> {
    let held = rpc
        .role_permissions(PROVISIONER)
        .await
        .map_err(|e| failed(e.0.as_str()))?;
    match held {
        Some(p) if p == permission_set() => Ok(()),
        Some(_) => Err(failed(format!(
            "the role {PROVISIONER} exists with other permissions than the preset; \
             nothing was created. Remove the role or use --role without --preset"
        ))),
        None => Err(failed(format!("the role {PROVISIONER} is missing"))),
    }
}

/// Deletes `id` after a failed step; the original error stays the one reported.
async fn undo(rpc: &dyn super::ops_rpc::OpsAccountRpc, id: &PrincipalId, why: UpError) -> UpError {
    match rpc.delete_account(id).await {
        Ok(()) => why,
        Err(e) => UpError::Failed(format!(
            "{why}; the account {id} could not be removed: {}",
            e.0
        )),
    }
}

/// What `create` checked before any call.
struct Plan {
    name: ServiceAccountName,
    ttl: Duration,
    roles: Vec<(String, String)>,
}

/// The usage checks: every one before the lock, the home or any call.
fn plan(req: &Request) -> Result<Plan, UpError> {
    let name = ServiceAccountName::new(req.name.clone()).map_err(|_| {
        UpError::Usage("account name: use lowercase letters, digits and dashes".into())
    })?;
    check_context(&req.context)?;
    let ttl = parse_ttl(&req.ttl)?;
    let mut roles = req
        .roles
        .iter()
        .map(|r| parse_role(r))
        .collect::<Result<Vec<_>, _>>()?;
    if req.preset == Some(Preset::Provisioner) {
        roles.push((PROVISIONER.to_owned(), "global".to_owned()));
    }
    if roles.is_empty() {
        return Err(UpError::Usage(
            "give at least one --role or a --preset".into(),
        ));
    }
    Ok(Plan { name, ttl, roles })
}

/// Every binding is one `bind` will accept, checked before anything is created: a bind that
/// failed afterwards would delete the account, and a deleted account's name stays taken, so a
/// typo would cost the name. The role and the project exist, and at a project scope the role
/// grants something there, by the same function `bind` uses (`fort-core`), so the two cannot
/// drift. A permission this CLI cannot parse fails closed. Only the preset role's own existence
/// is skipped (this command makes it below, from its own permissions); its project scope is
/// checked like any other.
async fn check_targets(
    rpc: &dyn super::ops_rpc::OpsAccountRpc,
    plan: &Plan,
    preset: bool,
) -> Result<(), UpError> {
    let refused = |what: String| failed(format!("{what}; nothing was created"));
    let rpc_err = |e: super::admin::AdminError| failed(e.0.as_str());
    for (role, scope) in &plan.roles {
        let held = if preset && role == PROVISIONER {
            permission_set()
        } else {
            rpc.role_permissions(role)
                .await
                .map_err(rpc_err)?
                .ok_or_else(|| refused(format!("the role `{role}` does not exist")))?
        };
        let Some(id) = scope.strip_prefix("project:") else {
            continue;
        };
        let perms = held
            .iter()
            .map(|p| p.parse::<Permission>())
            .collect::<Result<BTreeSet<_>, _>>()
            .map_err(|_| {
                refused(format!(
                    "the role `{role}` holds a permission this fort does not know"
                ))
            })?;
        if !role_grants_at_project_scope(&perms) {
            return Err(refused(format!(
                "the role `{role}` grants nothing at a project scope"
            )));
        }
        if !rpc.project_exists(id).await.map_err(rpc_err)? {
            return Err(refused(format!("the project `{id}` does not exist")));
        }
    }
    Ok(())
}

/// Steps 2 to 4: the name is free, the preset role is exactly the preset, the account is created
/// with only the roles asked for, and the preset is checked again before any token exists.
async fn make_account(ctx: &UpCtx<'_>, req: &Request, plan: &Plan) -> Result<PrincipalId, UpError> {
    let rpc = ctx
        .admin
        .ops_rpc()
        .ok_or_else(|| failed("fortd offers no account calls"))?;
    let accounts: &dyn BootstrapApi = ctx.admin;
    let taken = || failed(format!("the account {} already exists", plan.name));
    if accounts
        .find_service_account(&plan.name)
        .await
        .map_err(failed)?
        .is_some()
    {
        return Err(taken());
    }
    check_targets(rpc, plan, req.preset.is_some()).await?;
    if req.preset.is_some() {
        let mut permissions = PROVISIONER_PERMISSIONS.to_vec();
        permissions.push(LEDGER_READ);
        rpc.create_role_if_absent(
            PROVISIONER,
            "Sets up and runs a Fort install; never approves",
            &permissions,
        )
        .await
        .map_err(|e| failed(e.0.as_str()))?;
        preset_is_exact(rpc).await?;
    }
    let id = match accounts
        .create_service_account(&plan.name)
        .await
        .map_err(failed)?
    {
        Created::New(id) => id,
        Created::NameTaken => return Err(taken()),
    };
    for (role, scope) in &plan.roles {
        if let Err(e) = rpc.bind_role(&id, role, scope).await {
            return Err(undo(rpc, &id, failed(e.0.as_str())).await);
        }
    }
    // A holder of `roles:manage` could widen the role after the first check.
    if req.preset.is_some()
        && let Err(e) = preset_is_exact(rpc).await
    {
        return Err(undo(rpc, &id, e).await);
    }
    Ok(id)
}

/// What a failed delivery left behind.
struct Lost<'a> {
    name: &'a str,
    id: &'a PrincipalId,
    cause: &'a str,
    /// Its tokens were revoked.
    revoked: bool,
    /// The account was deleted after a failed revoke (`None`: not tried).
    removed: Option<bool>,
    /// A credential file that is still on disk.
    file: Option<&'a std::path::Path>,
}

/// The text for a delivery that failed: what is undone, and for what is not, what is still
/// valid and the command that ends it. It never claims a revocation that did not happen.
fn delivery_failed(l: &Lost<'_>) -> UpError {
    let state = if l.revoked {
        format!(
            "the token was revoked; the account {} ({}) exists with its roles but no token",
            l.name, l.id
        )
    } else if l.removed == Some(true) {
        format!(
            "the token could not be revoked, so the account {} ({}) was deleted with its tokens",
            l.name, l.id
        )
    } else {
        format!(
            "the token could NOT be revoked and the account {} ({}) could not be deleted: the token stays valid until it expires. \
             Once fortd answers, run `sudo fort --socket identity sa delete {}` (root needs --socket: it is the break-glass path)",
            l.name, l.id, l.id
        )
    };
    let file = l.file.map_or_else(String::new, |f| {
        format!(
            "; a credential file is still on disk at {}: remove it",
            f.display()
        )
    });
    failed(format!(
        "the token could not be delivered ({}); {state}{file}",
        l.cause
    ))
}

/// Undoes what a failed delivery left: the token is revoked, else its account is deleted with
/// its tokens, and what could not be undone is named.
async fn after_failed_delivery(
    ctx: &UpCtx<'_>,
    name: &ServiceAccountName,
    id: &PrincipalId,
    cause: &str,
    file: &std::path::Path,
) -> UpError {
    let accounts: &dyn BootstrapApi = ctx.admin;
    let revoked = accounts.revoke_tokens(id).await;
    let removed = match (&revoked, ctx.admin.ops_rpc()) {
        (Err(_), Some(rpc)) => Some(rpc.delete_account(id).await),
        _ => None,
    };
    delivery_failed(&Lost {
        name: name.as_str(),
        id,
        cause,
        revoked: revoked.is_ok(),
        removed: removed.as_ref().map(Result::is_ok),
        file: std::fs::symlink_metadata(file).is_ok().then_some(file),
    })
}

/// `fort admin ops-account create`.
pub fn create(ctx: &UpCtx<'_>, req: &Request, out: &mut dyn Write) -> Result<(), UpError> {
    let plan = plan(req)?;
    let b = base(ctx, "admin ops-account create")?;
    // Before any call: an unusable home, and an existing credential file, refuse.
    fort_authn::bootstrap::prepare_dirs(b.user).map_err(failed)?;
    let file = b
        .user
        .config_dir
        .join("credentials")
        .join(format!("{}.json", req.context));
    if std::fs::symlink_metadata(&file).is_ok() {
        return Err(failed(format!(
            "{} exists; it is never overwritten (choose another --context)",
            file.display()
        )));
    }
    let local = LocalContext {
        server: format!("{}:7443", b.record.api_addr),
        ca_fingerprint: ca_fingerprint(ctx)?,
    };
    let accounts: &dyn BootstrapApi = ctx.admin;
    ctx.rt.block_on(async {
        let id = make_account(ctx, req, &plan).await?;
        let name = &plan.name;
        // The token, then its delivery; a failed delivery revokes it.
        let token = match accounts
            .issue_token(
                &id,
                plan.ttl,
                "operational account (fort admin ops-account)",
            )
            .await
        {
            Ok((token, _)) => token,
            Err(e) => {
                let rpc = ctx.admin.ops_rpc().ok_or_else(|| failed(e.to_string()))?;
                return Err(undo(rpc, &id, failed(e)).await);
            }
        };
        let path = match deliver_token(b.user, &local, &token, &req.context) {
            Ok(p) => p,
            Err(e) => {
                return Err(after_failed_delivery(ctx, name, &id, &e.to_string(), &file).await);
            }
        };
        let days = plan.ttl.as_secs() / 86_400;
        let _ = writeln!(
            out,
            "operational account {name} ({id}): token written to {} (context {}, {days} days)",
            path.display(),
            req.context
        );
        Ok(())
    })
}
