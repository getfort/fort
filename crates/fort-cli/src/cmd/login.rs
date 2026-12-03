//! `fort login`, `logout` and `whoami` (design/05 §2.3, design/06 §2.11, R40). A login saves
//! the credential and the CA pin only after `WhoAmI` succeeded with the new bearer.

use std::io::BufRead as _;

use clap::Args;
use fort_authn::client::{
    BearerKind, ClientError, Credential, DeviceLogin, Fingerprint, LoginIssuer, TrustDecision,
};
use fort_core::identity::PrincipalId;
use fort_proto::v1::identity_service_client::IdentityServiceClient;
use fort_proto::v1::system_service_client::SystemServiceClient;
use fort_proto::v1::{AuthIssuer, GetAuthConfigRequest, WhoAmIRequest, WhoAmIResponse};

use crate::client::{Conn, store};
use crate::output::{Printer, Table};
use crate::trust::Mode;
use crate::{CliError, Ctx, GlobalArgs, Settings};

/// `fort login`.
#[derive(Args, Debug)]
pub struct LoginArgs {
    /// Configured OIDC issuer to sign in with.
    #[arg(long, value_name = "NAME")]
    pub issuer: Option<String>,
    /// Forget the pinned CA fingerprint and pin the server's current one.
    #[arg(long)]
    pub reset_trust: bool,
    /// Read a service-account token from stdin instead of signing in.
    #[arg(long)]
    pub token_stdin: bool,
    /// Print the sign-in URL and code instead of opening a browser.
    #[arg(long)]
    pub no_browser: bool,
    /// Pin this CA fingerprint instead of trusting on first use.
    #[arg(long, value_name = "SHA256")]
    pub ca_fingerprint: Option<String>,
}

/// The settings of this invocation, from the flags and `config.toml`.
pub(crate) fn settings(g: &GlobalArgs, ctx: &Ctx) -> Result<Settings, CliError> {
    let cfg = store(ctx)?.load_config()?;
    Settings::resolve(g, &cfg, ctx.is_tty)
}

pub(crate) fn printer(s: &Settings, ctx: &Ctx) -> Printer {
    Printer::new(s.format, s.quiet, s.color, ctx.out.clone())
}

/// `fort login`.
pub async fn login(args: &LoginArgs, g: &GlobalArgs, ctx: &Ctx) -> Result<(), CliError> {
    let s = settings(g, ctx)?;
    if s.socket {
        return Err(CliError::Usage(
            "`fort login` signs in over TLS; the admin socket needs no login".to_owned(),
        ));
    }
    let mode = Mode::Login {
        expected: args.ca_fingerprint.clone(),
        reset_trust: args.reset_trust,
    };
    let (conn, decision) = Conn::open(ctx, &s, &mode).await?;
    let ca = conn
        .ca()
        .ok_or(CliError::Internal("a TLS login without a CA"))?;
    let (cred, who, issuer) = if args.token_stdin {
        let cred = Credential::Token {
            token: zeroize::Zeroizing::new(read_token(ctx).await?),
        };
        let (who, _) = who_am_i(conn.with_credential(cred.clone())).await?;
        (cred, who, None)
    } else {
        device_login(conn, args, ctx).await?
    };
    save(ctx, &s, &cred, decision, ca, issuer)?;
    let p = who.principal.clone().unwrap_or_default();
    let shown = if p.display.is_empty() {
        p.name.clone()
    } else {
        p.display.clone()
    };
    printer(&s, ctx).line_or(&format!("signed in as {shown} ({})", p.id), &who)
}

/// Saves a login. The credential is written bound to `ca` (`save_bound`): a reader uses it only
/// over a connection that trusted that CA, so no reader pairs it with another server, whatever
/// the moment it reads at (owner decision on #109, option 1). The steps:
/// 1. under the config lock, it re-checks the trust decision against the pin as it is now (a
///    stale one changes nothing) and writes this login's pin, server and issuer;
/// 2. then it writes the bound credential.
///
/// If step 2 fails, step 1 is undone while the context still holds this login's pin. A
/// `FORT_TOKEN` credential, which the store never writes, is refused before step 1.
pub(crate) fn save(
    ctx: &Ctx,
    s: &Settings,
    cred: &Credential,
    decision: TrustDecision,
    ca: Fingerprint,
    issuer: Option<String>,
) -> Result<(), CliError> {
    if let (Some(env), Credential::Token { token }) = (&ctx.fort_token, cred)
        && env.as_str() == token.as_str()
    {
        return Err(CliError::Usage(
            "this token is FORT_TOKEN, which is never written to disk; unset it to save it"
                .to_owned(),
        ));
    }
    let store = store(ctx)?;
    let mut previous = None;
    store.update_config(|cfg| {
        let c = cfg.contexts.entry(s.context.clone()).or_default();
        let pinned = c
            .ca_fingerprint
            .as_deref()
            .map(Fingerprint::parse)
            .transpose()?;
        let current = match decision {
            TrustDecision::Trusted => pinned == Some(ca),
            TrustDecision::Pin(new) => pinned.is_none() && new == ca,
            TrustDecision::Replace { old, new } => pinned == Some(old) && new == ca,
        };
        if !current {
            return Err(ClientError::TrustMismatch {
                pinned: pinned.map_or_else(|| "none".to_owned(), |p| p.to_string()),
                presented: ca.to_string(),
            });
        }
        previous = Some(c.clone());
        c.ca_fingerprint = Some(ca.to_string());
        c.server.clone_from(&s.server);
        if issuer.is_some() {
            c.issuer = issuer;
        }
        Ok(())
    })?;
    if let Err(e) = store.save_bound(&s.context, cred, ca) {
        let mine = Some(ca.to_string());
        let _ = store.update_config(|cfg| {
            if let (Some(c), Some(p)) = (cfg.contexts.get_mut(&s.context), previous)
                && c.ca_fingerprint == mine
            {
                *c = p;
            }
            Ok(())
        });
        return Err(e.into());
    }
    Ok(())
}

/// One `arc_pat_<10>_<52>` token from stdin (design/05 §2.4). The blocking read runs on its own
/// thread, so Ctrl-C (`run_args`'s `select!`) still ends the command while stdin is silent; the
/// thread is left behind and ends with the process.
async fn read_token(ctx: &Ctx) -> Result<String, CliError> {
    let mut stdin = std::mem::replace(
        &mut *ctx
            .stdin
            .lock()
            .map_err(|_| CliError::Internal("stdin lock poisoned"))?,
        Box::new(std::io::empty()),
    );
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
        let mut line = String::new();
        let _ = tx.send(stdin.read_line(&mut line).map(|_| line));
    });
    let line = rx
        .await
        .map_err(|_| CliError::Internal("stdin reader ended"))?
        .map_err(|_| CliError::Usage("cannot read a token from stdin".to_owned()))?;
    let token = line.trim();
    if token.is_empty() {
        return Err(CliError::Usage("no token on stdin".to_owned()));
    }
    if !is_local_token(token) {
        return Err(CliError::Usage(
            "stdin does not hold a service-account token (arc_pat_…)".to_owned(),
        ));
    }
    Ok(token.to_owned())
}

/// `^arc_pat_[a-z2-7]{10}_[a-z2-7]{52}$`.
pub(crate) fn is_local_token(t: &str) -> bool {
    let b32 = |s: &str, n: usize| {
        s.len() == n
            && s.bytes()
                .all(|c| c.is_ascii_lowercase() || (b'2'..=b'7').contains(&c))
    };
    t.strip_prefix("arc_pat_")
        .and_then(|r| r.split_once('_'))
        .is_some_and(|(prefix, secret)| b32(prefix, 10) && b32(secret, 52))
}

async fn who_am_i(mut conn: Conn) -> Result<(WhoAmIResponse, Conn), CliError> {
    let who = conn
        .unary(WhoAmIRequest {}, |ch, req| async move {
            IdentityServiceClient::new(ch).who_am_i(req).await
        })
        .await?;
    Ok((who, conn))
}

/// The issuer to sign in with: `--issuer`, else the default one.
fn pick_issuer(issuers: &[AuthIssuer], wanted: Option<&str>) -> Result<LoginIssuer, CliError> {
    let chosen = match wanted {
        Some(w) => issuers
            .iter()
            .find(|i| i.name == w)
            .ok_or_else(|| CliError::Usage(format!("the server has no OIDC issuer named `{w}`")))?,
        None => issuers
            .iter()
            .find(|i| i.default)
            .or_else(|| issuers.first())
            .ok_or_else(|| {
                CliError::Usage(
                    "the server has no OIDC issuer; use `fort login --token-stdin`".to_owned(),
                )
            })?,
    };
    // Owner decision on #109 (Q2): the server says which token is the bearer.
    let bearer = match chosen.bearer.as_str() {
        "" | "id_token" => BearerKind::IdToken,
        "access_token" => BearerKind::AccessToken,
        _ => {
            return Err(CliError::Usage(
                "the server announced an unknown bearer kind for this issuer".to_owned(),
            ));
        }
    };
    Ok(LoginIssuer {
        name: chosen.name.clone(),
        issuer: chosen.issuer.clone(),
        client_id: chosen.client_id.clone(),
        scopes: chosen.scopes.clone(),
        bearer,
    })
}

async fn device_login(
    mut conn: Conn,
    args: &LoginArgs,
    ctx: &Ctx,
) -> Result<(Credential, WhoAmIResponse, Option<String>), CliError> {
    let auth = conn
        .unary(GetAuthConfigRequest {}, |ch, req| async move {
            SystemServiceClient::new(ch).get_auth_config(req).await
        })
        .await?;
    let issuer = pick_issuer(&auth.issuers, args.issuer.as_deref())?;
    let pending = DeviceLogin::new(issuer.clone())?.start().await?;
    ctx.note(&format!(
        "To sign in, open {} and enter the code {}",
        pending.verification_uri, pending.user_code
    ));
    if ctx.browser && !args.no_browser {
        open_browser(
            pending
                .verification_uri_complete
                .as_deref()
                .unwrap_or(&pending.verification_uri),
        );
    }
    let tokens = pending.wait().await?;
    let bearer = tokens
        .bearer(issuer.bearer)
        .ok_or_else(|| CliError::Client {
            message: "the identity provider returned no token of the configured kind".to_owned(),
            exit: crate::exit::ERROR,
        })?
        .to_owned();
    let token = zeroize::Zeroizing::new(bearer);
    let (who, _) = who_am_i(conn.with_credential(Credential::Token { token })).await?;
    let principal: PrincipalId = who
        .principal
        .as_ref()
        .and_then(|p| p.id.parse().ok())
        .ok_or(CliError::Internal("WhoAmI returned no principal id"))?;
    let cred = tokens.into_credential(&issuer, principal, ctx.clock.now())?;
    Ok((cred, who, Some(issuer.name)))
}

/// Opens `url` with the desktop's opener; failure is ignored (the URL is already printed).
fn open_browser(url: &str) {
    let opener = if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    let _ = std::process::Command::new(opener)
        .arg(url)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

/// `fort logout`: deletes this context's credential file; revokes nothing.
pub fn logout(g: &GlobalArgs, ctx: &Ctx) -> Result<(), CliError> {
    let s = settings(g, ctx)?;
    store(ctx)?.delete(&s.context)?;
    if !s.quiet {
        ctx.note(&format!("signed out of context `{}`", s.context));
    }
    Ok(())
}

/// `fort whoami`.
pub async fn whoami(g: &GlobalArgs, ctx: &Ctx) -> Result<(), CliError> {
    let s = settings(g, ctx)?;
    let (conn, _) = Conn::open(ctx, &s, &Mode::Verify).await?;
    let (who, _) = who_am_i(conn.with_cached(ctx, &s).await?).await?;
    printer(&s, ctx).message(&who, whoami_table)
}

fn whoami_table(who: &WhoAmIResponse) -> Table {
    let p = who.principal.clone().unwrap_or_default();
    let groups: Vec<String> = who
        .groups
        .iter()
        .map(|g| format!("{}/{}", g.issuer_name, g.name))
        .collect();
    let bindings: Vec<String> = who
        .bindings
        .iter()
        .map(|b| format!("{}@{}", b.role, b.scope))
        .collect();
    Table::new(&["FIELD", "VALUE"])
        .row(["id".to_owned(), p.id])
        .row(["display".to_owned(), p.display])
        .row(["groups".to_owned(), groups.join(", ")])
        .row(["bindings".to_owned(), bindings.join(", ")])
}

#[cfg(test)]
#[path = "login_tests.rs"]
mod tests;
