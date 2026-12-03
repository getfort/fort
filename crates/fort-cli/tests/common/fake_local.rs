//! The local-account half of the fake admin socket (M25d): `StageLocalAccount` and
//! `FinalizeLocalDelivery` over an in-memory account list, and the role and account calls
//! `ops-account create` makes. Passwords are plain strings here, so a test can assert they
//! appear nowhere but in the delivery file.

#![allow(dead_code, clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};

use fort_cli::ops::up::admin::AdminError;
use fort_cli::ops::up::local_rpc::{
    Delivery, DeliveryState, FinalizeError, Finalized, LocalRpc, STALE_EPOCH_REASON, StageRequest,
    Staged, StagedAccount,
};
use fort_cli::ops::up::ops_rpc::OpsAccountRpc;
use fort_core::ids::PrincipalId;
use tonic::async_trait;
use zeroize::Zeroizing;

use super::FakeAdmin;

/// What the fake knows about one local account.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FakeLocal {
    pub id: PrincipalId,
    pub username: String,
    pub roles: Vec<(String, String)>,
    pub epoch: i64,
    pub active: bool,
    pub disabled: bool,
    pub password: String,
    /// The person finished setup (a later epoch): `ACTIVE` in the state call.
    pub completed: bool,
}

#[derive(Debug, Default)]
pub struct LocalState {
    pub accounts: Vec<FakeLocal>,
    /// An administrator exists that this fake did not create (an OIDC admin).
    pub foreign_admin: bool,
    pub fail_finalize: bool,
    /// When set, `GetLocalDeliveryState` answers this instead of reading the account.
    pub state_answer: Option<Result<Delivery, String>>,
    pub state_calls: u32,
    /// `delete_account` fails.
    pub fail_delete: bool,
    pub stages: u32,
    pub finalizes: u32,
    /// Every call, in order: `stage:<mode>`, `finalize`, `role:<name>`, `bind:<role>@<scope>`,
    /// `delete`.
    pub calls: Vec<String>,
    pub roles: BTreeMap<String, BTreeSet<String>>,
    /// The ids of the projects that exist.
    pub projects: BTreeSet<String>,
    pub bound: Vec<(PrincipalId, String, String)>,
    pub deleted: Vec<PrincipalId>,
    /// After the first bind, the preset role gains this permission (a `roles:manage` holder).
    pub widen_on_bind: Option<String>,
    pub next: u64,
}

fn id(n: u64) -> PrincipalId {
    PrincipalId::parse_upper(&format!("01H{n:023}")).unwrap()
}

fn err(what: &str) -> AdminError {
    AdminError(what.to_owned())
}

#[async_trait]
impl LocalRpc for FakeAdmin {
    async fn stage(&self, req: StageRequest) -> Result<Staged, AdminError> {
        let mut s = self.state.lock().unwrap();
        s.stages_called(&req);
        let l = &mut s.local;
        l.next += 1;
        let n = l.next;
        let password = format!("TEMPPW-{n}-ZYXWVUTSRQPNMKJHGFEDCBA9876543210");
        let expires_ms = 1_792_832_405_250;
        match req {
            StageRequest::Bootstrap { username } => {
                if l.foreign_admin || l.accounts.iter().any(|a| a.active && is_admin(a)) {
                    return Ok(Staged::AdminExists);
                }
                if let Some(p) = l.accounts.iter().find(|a| !a.active && is_admin(a)) {
                    return Ok(Staged::NeedsReissue(p.id));
                }
                let a = FakeLocal {
                    id: id(n),
                    username: username.clone(),
                    roles: vec![("admin".into(), "global".into())],
                    epoch: 1,
                    active: false,
                    disabled: false,
                    password: password.clone(),
                    completed: false,
                };
                Ok(staged(l, a, expires_ms))
            }
            StageRequest::Create {
                username, bindings, ..
            } => {
                if l.accounts.iter().any(|a| a.username == username) {
                    return Err(err("AlreadyExists: that username is taken"));
                }
                let a = FakeLocal {
                    id: id(n),
                    username,
                    roles: bindings,
                    epoch: 1,
                    active: false,
                    disabled: false,
                    password: password.clone(),
                    completed: false,
                };
                Ok(staged(l, a, expires_ms))
            }
            StageRequest::Reissue { principal } => {
                let a = l
                    .accounts
                    .iter_mut()
                    .find(|a| a.id == principal)
                    .ok_or_else(|| err("NotFound"))?;
                a.epoch += 1;
                if a.disabled {
                    a.password = String::new();
                    return Ok(Staged::CredentialsRevoked(a.id));
                }
                a.active = false;
                a.completed = false;
                a.password = password;
                let account = StagedAccount {
                    principal: a.id,
                    username: a.username.clone(),
                    epoch: a.epoch,
                    expires_ms,
                    password: Zeroizing::new(a.password.clone()),
                };
                Ok(Staged::Account(account))
            }
        }
    }

    async fn finalize(
        &self,
        principal: &PrincipalId,
        epoch: i64,
    ) -> Result<Finalized, FinalizeError> {
        let mut s = self.state.lock().unwrap();
        s.local.finalizes += 1;
        s.local.calls.push("finalize".into());
        if s.local.fail_finalize {
            return Err(FinalizeError::other("injected: connection lost"));
        }
        let Some(a) = s.local.accounts.iter_mut().find(|a| a.id == *principal) else {
            return Err(FinalizeError {
                code: Some(tonic::Code::NotFound),
                reason: String::new(),
                text: err("NotFound"),
            });
        };
        if a.epoch == epoch && !a.active {
            a.active = true;
            return Ok(Finalized::Activated);
        }
        if a.epoch == epoch && a.active && !a.completed {
            return Ok(Finalized::AlreadyActive);
        }
        Err(FinalizeError {
            code: Some(tonic::Code::FailedPrecondition),
            reason: STALE_EPOCH_REASON.into(),
            text: err("FailedPrecondition: this account's delivery is not pending at that epoch"),
        })
    }

    async fn delivery_state(&self, principal: &PrincipalId) -> Result<Delivery, AdminError> {
        let mut s = self.state.lock().unwrap();
        s.local.state_calls += 1;
        s.local.calls.push("state".into());
        if let Some(answer) = s.local.state_answer.clone() {
            return answer.map_err(|e| err(&e));
        }
        let Some(a) = s.local.accounts.iter().find(|a| a.id == *principal) else {
            return Ok(Delivery {
                state: DeliveryState::NotFound,
                epoch: 0,
            });
        };
        let state = if a.disabled {
            DeliveryState::Disabled
        } else if a.completed {
            DeliveryState::Active
        } else if a.active {
            DeliveryState::SetupRequired
        } else {
            DeliveryState::DeliveryPending
        };
        Ok(Delivery {
            state,
            epoch: a.epoch,
        })
    }
}

fn is_admin(a: &FakeLocal) -> bool {
    a.roles.iter().any(|(r, s)| r == "admin" && s == "global")
}

fn staged(l: &mut LocalState, a: FakeLocal, expires_ms: i64) -> Staged {
    let out = StagedAccount {
        principal: a.id,
        username: a.username.clone(),
        epoch: a.epoch,
        expires_ms,
        password: Zeroizing::new(a.password.clone()),
    };
    l.accounts.push(a);
    Staged::Account(out)
}

impl super::AdminState {
    fn stages_called(&mut self, req: &StageRequest) {
        self.local.stages += 1;
        let mode = match req {
            StageRequest::Bootstrap { .. } => "bootstrap",
            StageRequest::Create { .. } => "create",
            StageRequest::Reissue { .. } => "reissue",
        };
        self.local.calls.push(format!("stage:{mode}"));
    }
}

#[async_trait]
impl OpsAccountRpc for FakeAdmin {
    async fn role_permissions(&self, name: &str) -> Result<Option<BTreeSet<String>>, AdminError> {
        // The four built-in roles always exist, as on a real install.
        if ["admin", "operator", "approver", "viewer"].contains(&name) {
            let held = ["projects:read", "agents:read", "system:read"];
            return Ok(Some(held.iter().map(|p| (*p).to_owned()).collect()));
        }
        Ok(self.state.lock().unwrap().local.roles.get(name).cloned())
    }

    async fn project_exists(&self, id: &str) -> Result<bool, AdminError> {
        Ok(self.state.lock().unwrap().local.projects.contains(id))
    }

    async fn create_role_if_absent(
        &self,
        name: &str,
        _description: &str,
        permissions: &[&str],
    ) -> Result<bool, AdminError> {
        let mut s = self.state.lock().unwrap();
        s.local.calls.push(format!("role:{name}"));
        if s.local.roles.contains_key(name) {
            return Ok(false);
        }
        let set = permissions.iter().map(|p| (*p).to_owned()).collect();
        s.local.roles.insert(name.to_owned(), set);
        Ok(true)
    }

    async fn bind_role(&self, id: &PrincipalId, role: &str, scope: &str) -> Result<(), AdminError> {
        let mut s = self.state.lock().unwrap();
        s.local.calls.push(format!("bind:{role}@{scope}"));
        s.local.bound.push((*id, role.to_owned(), scope.to_owned()));
        if let Some(extra) = s.local.widen_on_bind.take()
            && let Some(r) = s.local.roles.get_mut("local-provisioner")
        {
            r.insert(extra);
        }
        Ok(())
    }

    async fn delete_account(&self, id: &PrincipalId) -> Result<(), AdminError> {
        let mut s = self.state.lock().unwrap();
        s.local.calls.push("delete".into());
        if s.local.fail_delete {
            return Err(err("injected: connection lost"));
        }
        s.local.deleted.push(*id);
        Ok(())
    }
}
