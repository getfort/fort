//! The test world's permission table: `approvals:decide` by principal or by group, and a hook
//! that runs while a decision is being checked.

use std::collections::HashMap;
use std::sync::Mutex;

use fort_core::PrincipalId;
use fort_core::identity::{
    AuthzTarget, Caller, CallerPrincipal, GroupKey, Permission, PermissionCheck, ProjectSet,
};

/// Who holds `approvals:decide` where: directly by principal (`.0`), or through a group the
/// caller presents (`.2`).
#[derive(Default)]
pub(crate) struct Perms(
    pub Mutex<HashMap<PrincipalId, ProjectSet>>,
    pub Mutex<Option<Hook>>,
    pub Mutex<HashMap<GroupKey, ProjectSet>>,
);

/// Runs once, on the check after `skip` more checks (something that happens while a decision
/// is being checked).
pub(crate) struct Hook {
    pub skip: u32,
    pub run: Box<dyn FnOnce() + Send>,
}

impl PermissionCheck for Perms {
    fn check(&self, c: &Caller, perm: Permission, target: AuthzTarget) -> bool {
        let CallerPrincipal::Principal { id, .. } = c.principal else {
            return false;
        };
        let mut hook = self.1.lock().unwrap();
        match hook.take() {
            Some(h) if h.skip == 0 => (h.run)(),
            Some(mut h) => {
                h.skip -= 1;
                *hook = Some(h);
            }
            None => {}
        }
        drop(hook);
        let (Permission::ApprovalsDecide, AuthzTarget::Project(p)) = (perm, target) else {
            return false;
        };
        let direct = self
            .0
            .lock()
            .unwrap()
            .get(&id)
            .is_some_and(|s| s.contains(&p));
        let groups = self.2.lock().unwrap();
        direct
            || c.groups
                .iter()
                .any(|g| groups.get(g).is_some_and(|s| s.contains(&p)))
    }
    fn allowed_projects(&self, _: &Caller, _: Permission) -> ProjectSet {
        ProjectSet::Some(std::collections::BTreeSet::new())
    }
}
