//! The principal behind a verified token (design/05 §3.1 steps 7–8): find it by `(iss, sub)`,
//! or create it just in time with one `identity_changed{principal_created, via: jit}` record.

use std::time::Duration;

use fort_core::actor::ActorRef;
use fort_core::identity::{PrincipalId, PrincipalKind};
use fort_core::ledger::{Actor, LedgerDraft, StreamId};
use fort_core::ledger_payload::{
    EntryBody, IdentityChanged, PrincipalCreated, PrincipalKindName, PrincipalVia,
};
use fort_core::time::TimestampMs;
use fort_store::error::StoreError;
use fort_store::repos::IdentityRepo;
use fort_store::types::{NewUser, OrgId, Principal, UserSeen};
use serde_json::Value;

use super::groups::Groups;
use super::validate::Verified;
use crate::AuthnError;
use crate::config::IssuerSettings;

/// `last_seen_at` is rewritten at most this often when the groups are unchanged.
const TOUCH_EVERY: Duration = Duration::from_mins(5);
/// Longest stored display name, in characters.
const MAX_DISPLAY: usize = 128;

/// Why no principal was resolved.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ResolveError {
    /// state.db did not answer (`Busy`, `Io`, `Full`): the only case a recently verified caller
    /// may be used for (design/05 §4).
    StoreDown,
    /// The principal is disabled (or not a user): refused, and dropped from the outage cache.
    Disabled(PrincipalId),
    /// Anything else, every other store error included: refused.
    Refused(AuthnError),
}

impl From<ResolveError> for AuthnError {
    fn from(e: ResolveError) -> Self {
        match e {
            ResolveError::StoreDown => AuthnError::Unavailable,
            ResolveError::Disabled(_) => AuthnError::Disabled,
            ResolveError::Refused(a) => a,
        }
    }
}

/// Store failures make authentication unavailable, never successful (fail closed). Only an
/// outage is [`ResolveError::StoreDown`]; a corrupt, too-new or unfinished store is not.
fn unavailable(e: &StoreError) -> ResolveError {
    match e {
        StoreError::Busy | StoreError::Io | StoreError::Full => ResolveError::StoreDown,
        _ => ResolveError::Refused(AuthnError::Unavailable),
    }
}

/// The enabled principal for `v`, created on first login. A placeholder made before the first
/// login is claimed then: it takes the IdP's display, sanitised as for a new user, once
/// (design/05 §3.1 step 7, SPA-288). A store failure there fails the sign-in.
pub(crate) async fn resolve(
    repo: &dyn IdentityRepo,
    org: &OrgId,
    v: &Verified,
    s: &IssuerSettings,
    groups: &Groups,
    now: TimestampMs,
) -> Result<PrincipalId, ResolveError> {
    let found = repo
        .find_user_by_oidc(org, &s.issuer, &v.sub)
        .await
        .map_err(|e| unavailable(&e))?;
    let p = match found {
        Some(p) => p,
        None => create(repo, org, v, s, now).await?,
    };
    if p.disabled_at.is_some() || p.kind != PrincipalKind::User {
        return Err(ResolveError::Disabled(p.id));
    }
    if p.placeholder {
        repo.claim_placeholder(&p.id, &display(v, s))
            .await
            .map_err(|e| unavailable(&e))?;
    }
    let seen = groups.to_store();
    let stale = p
        .last_seen_at
        .is_none_or(|t| now.duration_since(t).is_none_or(|d| d >= TOUCH_EVERY));
    if stale || seen.as_ref().is_some_and(|g| *g != p.groups) {
        repo.touch_user(
            &p.id,
            &UserSeen {
                at: now,
                groups: seen,
            },
        )
        .await
        .map_err(|e| unavailable(&e))?;
    }
    Ok(p.id)
}

async fn create(
    repo: &dyn IdentityRepo,
    org: &OrgId,
    v: &Verified,
    s: &IssuerSettings,
    now: TimestampMs,
) -> Result<Principal, ResolveError> {
    let user = NewUser {
        id: PrincipalId::from_ulid(ulid::Ulid::generate()),
        org_id: org.clone(),
        iss: s.issuer.clone(),
        sub: v.sub.clone(),
        display: display(v, s),
        placeholder: false,
        created_by: ActorRef::system(),
        now,
    };
    let rec = record(&user).map_err(|()| ResolveError::Refused(AuthnError::Unavailable))?;
    match repo.create_user(&user, rec).await {
        Ok(p) => Ok(p),
        // Two first logins raced: the other one created it.
        Err(StoreError::Constraint(_)) => repo
            .find_user_by_oidc(org, &s.issuer, &v.sub)
            .await
            .map_err(|e| unavailable(&e))?
            .ok_or(ResolveError::Refused(AuthnError::Unavailable)),
        Err(e) => Err(unavailable(&e)),
    }
}

/// `display_claim` if it is a string, else `sub`; control, bidi and zero-width characters dropped
/// (no spoofed names in approval views), at most 128 characters. Display only, never used for
/// authorisation.
fn display(v: &Verified, s: &IssuerSettings) -> String {
    let raw = match v.claims.get(&s.display_claim) {
        Some(Value::String(d)) if !d.trim().is_empty() => d.as_str(),
        _ => v.sub.as_str(),
    };
    raw.chars()
        .filter(|c| !hidden(*c))
        .take(MAX_DISPLAY)
        .collect()
}

/// Control characters, and the format characters that reorder or hide text.
fn hidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{FEFF}')
        || ('\u{200B}'..='\u{200F}').contains(&c)
        || ('\u{202A}'..='\u{202E}').contains(&c)
        || ('\u{2060}'..='\u{206F}').contains(&c)
}

fn record(u: &NewUser) -> Result<LedgerDraft, ()> {
    let body = EntryBody::IdentityChanged(IdentityChanged::PrincipalCreated(PrincipalCreated {
        by: ActorRef::system(),
        principal_id: u.id,
        kind: PrincipalKindName::Human,
        oidc_issuer: Some(u.iss.clone()),
        oidc_subject: Some(u.sub.clone()),
        name: None,
        display: u.display.clone(),
        via: PrincipalVia::Jit,
    }));
    let stream = StreamId::new("system").map_err(|_| ())?;
    LedgerDraft::new(stream, u.now, Actor::System {}, None, body).map_err(|_| ())
}
