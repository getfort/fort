//! `fort admin local create` and `fort admin local reset` (M25d, design/18 §6): the root-only
//! commands that add a person or issue a new temporary password. Both run the same sequence as
//! `fort up`'s S21 (`local_delivery::deliver`) under the lifecycle lock, so two commands never
//! interleave stage, file write and finalise, and an unfinished `fort up` does not block the
//! recovery it needs.

use std::io::Write;

use fort_authn::bootstrap::InvokingUser;
use fort_config::install_record::InstallRecord;
use fort_core::PrincipalId;
use fort_core::local_auth::{LocalPerson, LocalUsername};

use super::local_delivery::{Delivered, deliver, sign_in_url};
use super::local_rpc::{LocalRpc, StageRequest};
use super::{UpCtx, UpError, params};
use crate::ops::lifecycle::Lock;

/// What every root-only account command holds once it passed its checks.
pub(crate) struct Base<'a> {
    /// Held until the command ends.
    pub(crate) _lock: Lock,
    /// Who ran `sudo`.
    pub(crate) user: &'a InvokingUser,
    /// The recorded install.
    pub(crate) record: InstallRecord,
}

/// Root, the lifecycle lock (an unfinished `fort up` does not block it), an installed Fort and
/// the invoking user. Every refusal is before any call.
pub(crate) fn base<'a>(ctx: &'a UpCtx<'_>, what: &str) -> Result<Base<'a>, UpError> {
    if ctx.sys.euid() != 0 {
        return Err(UpError::Failed(format!(
            "run `sudo fort {what}`: it needs root"
        )));
    }
    let lock = Lock::take(&ctx.layout, true)?;
    let record = params::load_record(&ctx.layout)?
        .ok_or_else(|| UpError::Failed("Fort is not installed; run `fort up`".into()))?;
    let user = ctx
        .user
        .as_ref()
        .ok_or_else(|| UpError::Failed("cannot determine the user who ran `sudo`".into()))?;
    Ok(Base {
        _lock: lock,
        user,
        record,
    })
}

/// What a local-account command needs once it holds the lock.
pub(crate) struct Setup<'a> {
    /// The lock, the user and the record.
    pub(crate) base: Base<'a>,
    /// fortd's local-account calls.
    pub(crate) rpc: &'a dyn LocalRpc,
    /// The console's local sign-in page.
    pub(crate) sign_in: String,
}

/// [`base`], plus local accounts on and the console they sign in through.
pub(crate) fn setup<'a>(ctx: &'a UpCtx<'_>, what: &str) -> Result<Setup<'a>, UpError> {
    let base = base(ctx, what)?;
    let inputs = base.record.inputs.as_ref();
    if inputs.is_none_or(|i| i.local_auth.is_none()) {
        return Err(UpError::Failed(
            "local accounts are off: run `sudo fort up --local-auth` first".into(),
        ));
    }
    let public_url = inputs
        .and_then(|i| i.console.as_ref())
        .map(|c| c.public_url.clone())
        .ok_or_else(|| {
            UpError::Failed("local accounts need the console, which is not on".into())
        })?;
    let rpc = ctx
        .admin
        .local_rpc()
        .ok_or_else(|| UpError::Failed("local account: fortd offers no local accounts".into()))?;
    Ok(Setup {
        base,
        rpc,
        sign_in: sign_in_url(&public_url),
    })
}

/// `ROLE` or `ROLE@SCOPE` (`global` when no scope) as the `(role, scope)` the API takes.
pub(crate) fn parse_role(text: &str) -> Result<(String, String), UpError> {
    let usage = || {
        UpError::Usage(format!(
            "--role `{text}`: use ROLE or ROLE@SCOPE, where SCOPE is `global` or `project:<id>`"
        ))
    };
    let (role, scope) = text.split_once('@').unwrap_or((text, "global"));
    let scope_ok = scope == "global"
        || scope
            .strip_prefix("project:")
            .is_some_and(|p| !p.is_empty());
    if role.is_empty() || !scope_ok || scope.contains('@') {
        return Err(usage());
    }
    Ok((role.to_owned(), scope.to_owned()))
}

fn written(out: &mut dyn Write, d: Delivered, sign_in: &str) -> Result<(), UpError> {
    match d {
        Delivered::Written {
            principal,
            username,
            path,
            expires,
        } => {
            let _ = writeln!(
                out,
                "local account {username} ({principal}): temporary password written to {}",
                path.display()
            );
            let _ = writeln!(
                out,
                "  sign in at {sign_in} before {expires}; the person chooses a new password at first sign-in"
            );
            Ok(())
        }
        Delivered::CredentialsRevoked(id) => {
            let _ = writeln!(
                out,
                "the account is disabled: its credentials were revoked and no password was issued. \
                 Enable it, then run `sudo fort admin local reset {id}` again"
            );
            Ok(())
        }
        Delivered::AdminExists | Delivered::NeedsReissue(_) => Err(UpError::Failed(
            "local account: unexpected answer from fortd".into(),
        )),
    }
}

/// `fort admin local create <username> --person <email> --role <role>[@scope]…`.
pub fn create(
    ctx: &UpCtx<'_>,
    username: &str,
    person: &str,
    roles: &[String],
    out: &mut dyn Write,
) -> Result<(), UpError> {
    let name = LocalUsername::new(username.to_owned()).map_err(|_| {
        UpError::Usage(
            "username: use 2 to 63 characters, a lowercase letter first, then lowercase letters, digits and dashes"
                .into(),
        )
    })?;
    let person = parse_person(person)?;
    let bindings = roles
        .iter()
        .map(|r| parse_role(r))
        .collect::<Result<Vec<_>, _>>()?;
    if bindings.is_empty() {
        return Err(UpError::Usage("give at least one --role".into()));
    }
    let s = setup(ctx, "admin local create")?;
    let req = StageRequest::Create {
        username: name.to_string(),
        person: person.to_string(),
        bindings,
    };
    let d = deliver(&ctx.rt, s.base.user, s.rpc, req, &s.sign_in)?;
    written(out, d, &s.sign_in)
}

/// `fort admin local reset <principal-id>`.
pub fn reset(ctx: &UpCtx<'_>, principal: &str, out: &mut dyn Write) -> Result<(), UpError> {
    let id: PrincipalId = principal
        .parse()
        .map_err(|_| UpError::Usage(format!("`{principal}` is not a principal id")))?;
    let s = setup(ctx, "admin local reset")?;
    let d = deliver(
        &ctx.rt,
        s.base.user,
        s.rpc,
        StageRequest::Reissue { principal: id },
        &s.sign_in,
    )?;
    written(out, d, &s.sign_in)
}

/// `--person`: an email address, lowercased as typed (SPA-636).
fn parse_person(person: &str) -> Result<LocalPerson, UpError> {
    LocalPerson::parse_typed(person).map_err(|_| {
        UpError::Usage(format!(
            "--person `{person}`: give the email address of the person the account is for"
        ))
    })
}

/// `fort admin local attest <principal-id> --person <email>` (SPA-636): records the person of
/// an account made before Fort kept one, so it can confirm approvals and applies.
pub fn attest(
    ctx: &UpCtx<'_>,
    principal: &str,
    person: &str,
    out: &mut dyn Write,
) -> Result<(), UpError> {
    let id: PrincipalId = principal
        .parse()
        .map_err(|_| UpError::Usage(format!("`{principal}` is not a principal id")))?;
    let person = parse_person(person)?;
    let s = setup(ctx, "admin local attest")?;
    ctx.rt
        .block_on(s.rpc.attest(&id, person.as_str()))
        .map_err(|e| UpError::Failed(format!("local account {id}: {}", e.0)))?;
    // The address is not printed back: output may end up in a log (SEC-002).
    let _ = writeln!(out, "local account {id}: person recorded");
    Ok(())
}
