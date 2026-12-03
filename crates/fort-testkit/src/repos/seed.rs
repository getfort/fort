//! What a migrated database starts with, and direct seeding for fixtures.

use fort_core::OrgId;
use fort_core::identity::{Permission, RoleName};
use fort_store::types::Role;

use super::{FakeStore, State};
use crate::fixtures::RbacFixture;

/// The built-in roles of migration 0001 (`state/0001_initial.sql`), permissions space-separated;
/// `builtin_roles_match_the_migration` keeps the two equal.
pub(crate) const BUILTIN_ROLES: &[(&str, &str, &str)] = &[
    (
        "admin",
        "All permissions",
        "agents:create agents:delete agents:read agents:restart agents:stop approvals:decide \
         approvals:read identities:manage identities:read ledger:export ledger:read policy:apply \
         policy:read projects:create projects:delete projects:read providers:manage \
         providers:read roles:manage system:admin system:read tools:manage tools:read",
    ),
    (
        "operator",
        "Operate agents, tools and policy",
        "agents:create agents:delete agents:read agents:restart agents:stop approvals:decide \
         approvals:read ledger:read policy:apply policy:read projects:read providers:read \
         tools:manage tools:read",
    ),
    (
        "approver",
        "Decide approvals",
        "agents:read approvals:decide approvals:read ledger:read projects:read tools:read",
    ),
    (
        "viewer",
        "Read everything",
        "agents:read approvals:read identities:read ledger:read policy:read projects:read \
         providers:read system:read tools:read",
    ),
];

impl State {
    /// A store as migration 0001 leaves it: the built-in roles of the default org.
    pub(crate) fn migrated() -> Self {
        let mut s = Self::default();
        for (name, description, perms) in BUILTIN_ROLES {
            let Ok(role_name) = RoleName::new(*name) else {
                continue;
            };
            let role = Role {
                name: role_name,
                description: (*description).to_owned(),
                permissions: perms
                    .split_whitespace()
                    .filter_map(|p| p.parse::<Permission>().ok())
                    .collect(),
                builtin: true,
            };
            s.roles.insert((OrgId::default(), (*name).to_owned()), role);
        }
        s
    }
}

impl FakeStore {
    /// Inserts the fixture's projects, principals, custom roles and bindings directly, as test
    /// data rather than units of work: no outbox rows are written.
    pub fn seed(&self, f: &RbacFixture) -> Result<(), fort_store::StoreError> {
        // Setup, not a call under test: it takes no queued fault.
        self.write_unfaulted(|s| {
            for p in &f.projects {
                s.projects.insert(p.id, p.clone());
            }
            for r in &f.roles {
                s.roles
                    .insert((OrgId::default(), r.name.as_str().to_owned()), r.clone());
            }
            for p in &f.principals {
                if let Some(row) = &p.principal {
                    s.principals.insert(row.id, row.clone());
                }
                for b in &p.bindings {
                    s.bindings.insert(b.id, b.clone());
                }
            }
            Ok(())
        })
    }
}
