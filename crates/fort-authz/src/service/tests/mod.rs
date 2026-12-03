//! `IdentityService` tests (M07e2), over `FakeStore` and the crate's `SetEngine`: `changes` for
//! the write path (records, backlog, rebuild, evictions, the disabled set), `guards` for the
//! checks that run under the write lock (last admin, break-glass records, binding limits),
//! `oidc_outage` for a disable reaching the OIDC outage cache (SPA-322).

mod changes;
mod guards;
mod local;
mod oidc_outage;
mod support;

use support::harness;

/// M07e3 runs every change in a spawned task, so each change's future must be `Send`.
#[tokio::test]
async fn service_changes_are_send() {
    fn send<T: Send>(_: T) {}
    let h = harness().await;
    let (c, id, s) = (h.admin(), h.id("erin"), fort_core::identity::Scope::Global);
    let subject = crate::service::SubjectInput::User(id);
    // Never polled: nothing runs.
    send(h.svc.create_service_account(&c, "x", ""));
    send(h.svc.delete_service_account(&c, &id));
    send(h.svc.disable(&c, &id));
    send(h.svc.enable(&c, &id));
    send(h.svc.issue_token(&c, &id, None, String::new()));
    let token = fort_core::identity::TokenId::from_ulid(ulid::Ulid::nil());
    send(h.svc.revoke_token(&c, &token));
    send(h.svc.put_role(&c, "r", "", &[]));
    send(h.svc.delete_role(&c, "r"));
    send(h.svc.bind(&c, &subject, "viewer", s));
    send(h.svc.unbind(&c, &h.binding_of("bob").id));
    send(h.svc.unlink_slack(&c, &id));
    send(h.svc.start());
}
