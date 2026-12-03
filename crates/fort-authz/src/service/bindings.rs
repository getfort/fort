//! Role bindings: bind, unbind and list (design/05 §2.12, §3.8, §3.9; RBAC-007, RBAC-008,
//! RBAC-010). Every check runs before any write (design/05 §3.10): resolving a subject writes
//! nothing, and an unseen OIDC subject's placeholder is created only once the bind will happen.

use std::collections::BTreeSet;

use fort_core::identity::{BindingId, Caller, GroupKey, IssuerUrl, PrincipalKind, RoleName, Scope};
use fort_core::{PrincipalId, ProjectId};
use fort_store::types::{BindOutcome, Binding, BindingFilter, BindingSubject, NewBinding, NewUser};

use super::{After, IdentityService, Res, ServiceError, live};
use crate::catalogue::role_grants_at_project_scope;
use crate::guards::{self, AdminChange};
use crate::records::Change;
use crate::targets::GLOBAL_PROBE;

/// At most this many bindings (design/05 §2.12).
const MAX_BINDINGS: usize = 10_000;

/// A binding's subject as a request names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubjectInput {
    /// An existing user.
    User(PrincipalId),
    /// A user by configured issuer name and `sub`; resolved, or created as a placeholder.
    Oidc {
        /// The configured issuer's name.
        issuer_name: String,
        /// The `sub` claim.
        subject: String,
    },
    /// An IdP group of a configured issuer.
    Group {
        /// The configured issuer's name.
        issuer_name: String,
        /// The group.
        name: String,
    },
    /// An existing service account.
    ServiceAccount(PrincipalId),
}

/// A listed binding, and whether its project is gone (it then matches nothing).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaleBinding {
    /// The binding.
    pub binding: Binding,
    /// Bound to a deleted project.
    pub stale: bool,
}

/// A resolved subject: known, or a placeholder user still to be created.
enum Resolved {
    Known(BindingSubject),
    NewPlaceholder(IssuerUrl, String),
}

fn invalid(field: &'static str, reason: &'static str) -> ServiceError {
    ServiceError::Invalid { field, reason }
}

impl IdentityService {
    /// The URL of the configured issuer `name`; an unknown name is `unknown_issuer`.
    fn issuer(&self, name: &str, field: &'static str) -> Res<IssuerUrl> {
        let found = self.d.auth.oidc.issuers.iter().find(|i| i.name == name);
        let url = found.ok_or_else(|| invalid(field, "unknown_issuer"))?;
        IssuerUrl::new(url.issuer.clone()).map_err(|_| invalid(field, "unknown_issuer"))
    }

    /// The configured name of issuer `url`, or the URL itself for an issuer since removed
    /// from the configuration (M07e decision 2).
    pub fn issuer_name(&self, url: &IssuerUrl) -> String {
        let found = self
            .d
            .auth
            .oidc
            .issuers
            .iter()
            .find(|i| i.issuer == url.as_str());
        found.map_or_else(|| url.as_str().to_owned(), |i| i.name.clone())
    }

    async fn resolve(&self, s: &SubjectInput) -> Res<Resolved> {
        let principal = |id: PrincipalId, kind| async move {
            match self.d.repo.get_principal(&id).await? {
                Some(p) if p.kind == kind => {
                    Ok(Resolved::Known(BindingSubject::Principal { id, kind }))
                }
                _ => Err(ServiceError::NotFound),
            }
        };
        match s {
            SubjectInput::User(id) => match self.d.repo.get_principal(id).await? {
                Some(p) if p.kind.is_human() => Ok(Resolved::Known(BindingSubject::Principal {
                    id: *id,
                    kind: p.kind,
                })),
                _ => Err(ServiceError::NotFound),
            },
            SubjectInput::ServiceAccount(id) => principal(*id, PrincipalKind::ServiceAccount).await,
            SubjectInput::Group { issuer_name, name } => {
                let issuer = self.issuer(issuer_name, "binding.subject.group.issuer_name")?;
                let g = GroupKey::new(issuer, name.clone())
                    .map_err(|_| invalid("binding.subject.group.name", "invalid_group"))?;
                Ok(Resolved::Known(BindingSubject::Group(g)))
            }
            SubjectInput::Oidc {
                issuer_name,
                subject,
            } => {
                let iss = self.issuer(issuer_name, "binding.subject.oidc.issuer_name")?;
                if subject.is_empty() || subject.len() > 255 {
                    return Err(invalid("binding.subject.oidc.subject", "invalid_subject"));
                }
                match self
                    .d
                    .repo
                    .find_user_by_oidc(&self.d.org, &iss, subject)
                    .await?
                {
                    Some(p) => Ok(Resolved::Known(BindingSubject::Principal {
                        id: p.id,
                        kind: PrincipalKind::User,
                    })),
                    None => Ok(Resolved::NewPlaceholder(iss, subject.clone())),
                }
            }
        }
    }

    /// `BindRole`. Every check comes before any write; a repeat of an existing binding returns
    /// it with no write (decision 3).
    pub async fn bind(
        &self,
        caller: &Caller,
        subject: &SubjectInput,
        role: &str,
        scope: Scope,
    ) -> Res<Binding> {
        let role = RoleName::new(role).map_err(|_| ServiceError::NotFound)?;
        self.mutate(async || {
            let resolved = self.resolve(subject).await?;
            let perms: BTreeSet<_> = self
                .d
                .repo
                .list_roles(&self.d.org)
                .await?
                .into_iter()
                .find(|r| r.name == role)
                .ok_or(ServiceError::NotFound)?
                .permissions
                .into_iter()
                .collect();
            let snap = self.d.repo.authz_snapshot(&self.d.org).await?;
            if let Scope::Project(p) = scope {
                if p != GLOBAL_PROBE && !snap.projects.contains(&p) {
                    return Err(ServiceError::NotFound);
                }
                if !role_grants_at_project_scope(&perms) {
                    return Err(invalid(
                        "binding.scope",
                        "role_grants_nothing_at_project_scope",
                    ));
                }
            }
            guards::bind_role(&self.d.authz, caller, &perms, &scope)?;
            if let Resolved::Known(s) = &resolved
                && let Some(b) = self.existing(s, &role, scope).await?
            {
                return Ok((b, After::nothing()));
            }
            if snap.bindings.len() >= MAX_BINDINGS {
                return Err(ServiceError::Precondition("binding_limit"));
            }
            self.backlog_ok().await?;
            let change = self.change(caller);
            let subject = match resolved {
                Resolved::Known(s) => s,
                Resolved::NewPlaceholder(iss, sub) => self.placeholder(&change, iss, sub).await?,
            };
            let b = NewBinding {
                id: BindingId::from_ulid(ulid::Ulid::generate()),
                org_id: self.d.org.clone(),
                role: role.clone(),
                scope,
                subject,
                created_by: change.by()?,
                now: change.at,
            };
            let rec = change.binding_added(&draft_binding(&b))?;
            match self.d.repo.insert_binding(&b, rec).await? {
                BindOutcome::Created(b) => Ok((b, After::rebuild())),
                BindOutcome::Existing(b) => Ok((b, After::nothing())),
            }
        })
        .await
    }

    /// The binding `(subject, role, scope)`, if it exists.
    async fn existing(
        &self,
        subject: &BindingSubject,
        role: &RoleName,
        scope: Scope,
    ) -> Res<Option<Binding>> {
        let f = BindingFilter {
            org: self.d.org.clone(),
            subject: Some(subject.clone()),
            role: Some(role.clone()),
            scope: Some(scope),
        };
        Ok(self.d.repo.list_bindings(&f).await?.into_iter().next())
    }

    /// Creates the placeholder user of an unseen OIDC subject, with its record. Runs only once
    /// every check of the bind has passed.
    async fn placeholder(
        &self,
        change: &Change<'_>,
        iss: IssuerUrl,
        sub: String,
    ) -> Res<BindingSubject> {
        let u = NewUser {
            id: PrincipalId::from_ulid(ulid::Ulid::generate()),
            org_id: self.d.org.clone(),
            iss,
            sub,
            display: String::new(),
            placeholder: true,
            created_by: change.by()?,
            now: change.at,
        };
        let rec = change.principal_created(&u)?;
        let p = self.d.repo.create_user(&u, rec).await?;
        Ok(BindingSubject::Principal {
            id: p.id,
            kind: PrincipalKind::User,
        })
    }

    /// `UnbindRole`, under the last-admin check (RBAC-007): the check and the delete hold the
    /// identity lock, so two concurrent unbinds can't both pass.
    pub async fn unbind(&self, caller: &Caller, id: &BindingId) -> Res<()> {
        self.mutate(async || {
            let binding = self.binding(id).await?;
            self.last_admin(AdminChange::Unbind(*id)).await?;
            let rec = self.change(caller).binding_removed(&binding)?;
            self.backlog_ok().await?;
            self.d.repo.delete_binding(id, rec).await?;
            Ok(((), After::rebuild()))
        })
        .await
    }

    /// One binding.
    pub async fn binding(&self, id: &BindingId) -> Res<Binding> {
        let f = BindingFilter {
            org: self.d.org.clone(),
            subject: None,
            role: None,
            scope: None,
        };
        let all = self.d.repo.list_bindings(&f).await?;
        all.into_iter()
            .find(|b| b.id == *id)
            .ok_or(ServiceError::NotFound)
    }

    /// Every binding, or those scoped to `project`, by id, each marked stale when its project
    /// is gone.
    pub async fn list_bindings(&self, project: Option<ProjectId>) -> Res<Vec<StaleBinding>> {
        let snap = self.d.repo.authz_snapshot(&self.d.org).await?;
        let projects: BTreeSet<ProjectId> = snap.projects.iter().copied().collect();
        let mut out: Vec<StaleBinding> = snap
            .bindings
            .into_iter()
            .filter(|b| project.is_none_or(|p| b.scope == Scope::Project(p)))
            .map(|b| StaleBinding {
                stale: !live(&b.scope, &projects),
                binding: b,
            })
            .collect();
        out.sort_by_key(|b| b.binding.id);
        Ok(out)
    }
}

/// The row a new binding will have, for its record.
fn draft_binding(b: &NewBinding) -> Binding {
    Binding {
        id: b.id,
        org_id: b.org_id.clone(),
        role: b.role.clone(),
        scope: b.scope,
        subject: b.subject.clone(),
        created_at: b.now,
        created_by: b.created_by.clone(),
    }
}
