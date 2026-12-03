use fort_core::identity::{AuthVia, CallerPrincipal, Scope};
use fort_store::repos::IdentityRepo;
use fort_store::types::{BindingFilter, BindingSubject};

use super::rbac_matrix;
use crate::FakeStore;

#[test]
fn the_matrix_has_every_principal_of_design_05() {
    let f = rbac_matrix().unwrap();
    let names: Vec<&str> = f.principals.iter().map(|p| p.name).collect();
    let want = [
        "alice", "bob", "carol", "ci", "boot", "dave", "erin", "frank", "gina", "henry", "bg",
    ];
    assert_eq!(names, want);
    let alice = f.get("alice").unwrap();
    let p1 = f.sre().unwrap();
    assert_eq!(alice.bindings.len(), 1);
    assert_eq!(alice.bindings[0].scope, Scope::Project(p1));
    assert!(matches!(
        alice.bindings[0].subject,
        BindingSubject::Group(_)
    ));
    assert!(
        f.get("dave")
            .unwrap()
            .principal
            .as_ref()
            .unwrap()
            .disabled_at
            .is_some()
    );
    assert!(matches!(
        f.get("ci").unwrap().caller.via,
        AuthVia::LocalToken { .. }
    ));
    let bg = f.get("bg").unwrap();
    assert_eq!(
        (bg.caller.principal, bg.principal.as_ref()),
        (CallerPrincipal::BreakGlass, None)
    );
    assert_ne!(f.sre(), f.support());
}

#[tokio::test]
async fn seeding_makes_the_rows_readable_through_the_traits() {
    let f = rbac_matrix().unwrap();
    let s = FakeStore::new();
    s.seed(&f).unwrap();
    let org = fort_core::OrgId::default();
    let snapshot = s.authz_snapshot(&org).await.unwrap();
    assert_eq!(snapshot.projects.len(), 2);
    let bindings = f.principals.iter().map(|p| p.bindings.len()).sum::<usize>();
    assert_eq!(snapshot.bindings.len(), bindings);
    assert!(
        snapshot
            .roles
            .iter()
            .any(|r| r.name.as_str() == "ledger-auditor")
    );
    let filter = BindingFilter {
        org,
        subject: None,
        role: None,
        scope: None,
    };
    assert_eq!(s.list_bindings(&filter).await.unwrap().len(), bindings);
    let boot = f.get("boot").unwrap().principal.as_ref().unwrap().id;
    let holders = s
        .admin_holders(&filter.org, fort_core::TimestampMs::from_millis(0))
        .await
        .unwrap();
    assert_eq!(holders.principals, vec![boot]);
}
