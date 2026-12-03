//! Providers (design/08 §2.4, §3.1). Every provider write carries exactly its op's id (D5), and
//! each call makes at most one write: a refresh is configured as its own op through
//! `rotate_provider(RefreshReconfigure)` (owner decision E4 (b)). Secrets leave their wrapper
//! only into the request, and every call that sends one scrubs its errors and logs with it
//! (RTM-005, SEC-002).

use std::collections::{BTreeMap, HashMap};

use fort_core::policy_ir::EnvName;
use fort_core::provider::{
    ProviderName, ProviderRef, ProviderRegistration, ProviderRotation, ProviderRuntimeStatus,
    RefreshConfig, RefreshRecovery, RefreshStrategy, RotationReport, SecretString,
};
use fort_core::runtime::{DeleteOutcome, OpId, RuntimeError, WorkspaceRef};
use fort_core::write_intent::WriteKind;
use zeroize::{Zeroize, Zeroizing};

use super::OpenShellRuntime;
use super::observe::{self, protocol};
use super::provider_waits::{await_receipts, await_refreshed};
use super::retry::{Call, run};
use super::sandbox::scope;
use super::workspace::rejected;
use crate::pb::openshell::datamodel::v1 as dm;
use crate::pb::openshell::v1;

/// A provider write's RPC and intent kind.
type Rpc = (&'static str, WriteKind);
const CREATE: Rpc = ("CreateProvider", WriteKind::CreateProvider);
const ROTATE: Rpc = (
    "RotateProviderCredential",
    WriteKind::RotateProviderCredential,
);
const UPDATE: Rpc = ("UpdateProvider", WriteKind::UpdateProvider);
const CONFIGURE: Rpc = (
    "ConfigureProviderRefresh",
    WriteKind::ConfigureProviderRefresh,
);
const DELETE: Rpc = ("DeleteProvider", WriteKind::DeleteProvider);

/// Why `register_provider` refuses a refresh (E4 (b)).
const REFRESH_OWN_OP: &str =
    "refresh is configured as its own op: rotate_provider(RefreshReconfigure)";

/// A request whose secret values are zeroised when it drops. The clones tonic encodes are out of
/// our reach (a documented limit).
struct Wiped<R>(R, fn(&mut R) -> &mut HashMap<String, String>);

impl<R> Drop for Wiped<R> {
    fn drop(&mut self) {
        (self.1)(&mut self.0)
            .values_mut()
            .for_each(Zeroize::zeroize);
    }
}

fn target(w: &WorkspaceRef, name: &str) -> String {
    format!("{w}/{name}")
}

/// The provider write `rpc` of `name` under `op` with intent `kind` (provider intents carry no
/// fingerprint), scrubbing with `secrets`.
fn write(
    rt: &OpenShellRuntime,
    (rpc, kind): Rpc,
    w: &WorkspaceRef,
    name: &str,
    op: OpId,
    secrets: Vec<Zeroizing<String>>,
) -> Call {
    let mut call =
        Call::write(rt, rpc, op, target(w, name)).intent(kind, w.as_str(), name, String::new());
    call.secrets = secrets;
    call
}

/// D5: a call's `request_id` must be its op.
fn same_op(request_id: OpId, op: OpId) -> Result<(), RuntimeError> {
    if request_id == op {
        Ok(())
    } else {
        Err(rejected("INVALID_ARGUMENT", "request_id differs from op"))
    }
}

/// The exposed values by name, and copies to scrub with.
fn exposed<K: AsRef<str>>(
    m: &BTreeMap<K, SecretString>,
) -> (HashMap<String, String>, Vec<Zeroizing<String>>) {
    let map = m
        .iter()
        .map(|(k, v)| (k.as_ref().to_owned(), v.expose().to_owned()))
        .collect();
    let copies = m.values().map(|v| Zeroizing::new(v.expose().to_owned()));
    (map, copies.collect())
}

/// `CreateProvider` with the caller's labels unchanged (D16); a refresh is refused (E4 (b)).
pub(super) async fn register_provider(
    rt: &OpenShellRuntime,
    w: &WorkspaceRef,
    p: ProviderRegistration,
    op: OpId,
) -> Result<ProviderRef, RuntimeError> {
    if p.refresh.is_some() {
        return Err(rejected("INVALID_ARGUMENT", REFRESH_OWN_OP));
    }
    same_op(p.request_id, op)?;
    let name = p.name.as_str();
    let (credentials, secrets) = exposed(&p.credentials);
    let provider = dm::Provider {
        metadata: Some(dm::ObjectMeta {
            name: name.to_owned(),
            labels: p.labels.clone().into_iter().collect(),
            ..Default::default()
        }),
        r#type: p.profile_id.clone(),
        credentials,
        ..Default::default()
    };
    let req = Wiped(
        v1::CreateProviderRequest {
            workspace_scope: scope(w.as_str()),
            provider: Some(provider),
            request_id: op.to_string(),
        },
        |r| &mut r.provider.get_or_insert_with(Default::default).credentials,
    );
    let call = write(rt, CREATE, w, name, op, secrets);
    run(rt, &call, |mut c| {
        let r = req.0.clone();
        async move { c.create_provider(r).await }
    })
    .await?;
    Ok(ProviderRef {
        name: p.name.clone(),
        profile_id: p.profile_id.clone(),
    })
}

/// A static rotation (read-modify-write, D14), a re-mint, or a new refresh configuration; the
/// refresh kinds wait for `refreshed` (D2, D12).
pub(super) async fn rotate_provider(
    rt: &OpenShellRuntime,
    w: &WorkspaceRef,
    r: ProviderRotation,
    op: OpId,
) -> Result<RotationReport, RuntimeError> {
    match r {
        ProviderRotation::Static {
            name,
            credentials,
            request_id,
        } => {
            same_op(request_id, op)?;
            rotate_static(rt, w, &name, &credentials, op).await
        }
        ProviderRotation::RefreshRotate {
            name,
            credential_key,
            request_id,
        } => {
            same_op(request_id, op)?;
            let req = v1::RotateProviderCredentialRequest {
                workspace_scope: scope(w.as_str()),
                provider: name.to_string(),
                credential_key: credential_key.to_string(),
                request_id: op.to_string(),
            };
            let call = write(rt, ROTATE, w, name.as_str(), op, Vec::new());
            run(rt, &call, |mut c| {
                let r = req.clone();
                async move { c.rotate_provider_credential(r).await }
            })
            .await?;
            await_refreshed(rt, w, &name, credential_key.as_str()).await?;
            Ok(RotationReport::default())
        }
        ProviderRotation::RefreshReconfigure {
            name,
            refresh,
            request_id,
        } => {
            same_op(request_id, op)?;
            configure(rt, w, &name, &refresh, op).await?;
            await_refreshed(rt, w, &name, refresh.credential_key.as_str()).await?;
            Ok(RotationReport::default())
        }
    }
}

/// `GetProvider`, keep every user-authored field, replace only the credentials, `UpdateProvider`,
/// then wait on the sandbox receipts.
async fn rotate_static(
    rt: &OpenShellRuntime,
    w: &WorkspaceRef,
    name: &ProviderName,
    credentials: &BTreeMap<EnvName, SecretString>,
    op: OpId,
) -> Result<RotationReport, RuntimeError> {
    let get = v1::GetProviderRequest {
        workspace_scope: scope(w.as_str()),
        name: name.to_string(),
    };
    let call = Call::read(rt, "GetProvider", target(w, name.as_str()));
    let found = run(rt, &call, |mut c| {
        let r = get.clone();
        async move { c.get_provider(r).await }
    })
    .await?;
    let mut provider = found
        .provider
        .ok_or_else(|| protocol("GetProvider returned no provider"))?;
    // The gateway owns id, workspace, resource version and timestamps: sending them back would
    // change a resumed op's payload.
    let meta = provider.metadata.take().unwrap_or_default();
    provider.metadata = Some(dm::ObjectMeta {
        name: name.to_string(),
        labels: meta.labels,
        annotations: meta.annotations,
        ..Default::default()
    });
    provider.credential_handles.clear();
    let (creds, secrets) = exposed(credentials);
    provider.credentials = creds;
    let req = Wiped(
        v1::UpdateProviderRequest {
            workspace_scope: scope(w.as_str()),
            provider: Some(provider),
            request_id: op.to_string(),
            ..Default::default()
        },
        |r| &mut r.provider.get_or_insert_with(Default::default).credentials,
    );
    let call = write(rt, UPDATE, w, name.as_str(), op, secrets);
    let resp = run(rt, &call, |mut c| {
        let r = req.0.clone();
        async move { c.update_provider(r).await }
    })
    .await?;
    await_receipts(rt, w, name, &resp.target_receipts).await
}

/// `ConfigureProviderRefresh`: material plus the exposed secret material; a key in both is
/// refused locally.
async fn configure(
    rt: &OpenShellRuntime,
    w: &WorkspaceRef,
    name: &ProviderName,
    refresh: &RefreshConfig,
    op: OpId,
) -> Result<(), RuntimeError> {
    if refresh
        .secret_material
        .keys()
        .any(|k| refresh.material.contains_key(k))
    {
        return Err(rejected(
            "INVALID_ARGUMENT",
            "a material key is both secret and not",
        ));
    }
    let (mut material, secrets) = exposed(&refresh.secret_material);
    material.extend(refresh.material.clone());
    let strategy = match refresh.strategy {
        RefreshStrategy::AwsStsAssumeRole => {
            v1::ProviderCredentialRefreshStrategy::AwsStsAssumeRole
        }
        RefreshStrategy::GoogleServiceAccountJwt => {
            v1::ProviderCredentialRefreshStrategy::GoogleServiceAccountJwt
        }
    };
    let req = Wiped(
        v1::ConfigureProviderRefreshRequest {
            workspace_scope: scope(w.as_str()),
            provider: name.to_string(),
            credential_key: refresh.credential_key.to_string(),
            strategy: strategy.into(),
            material,
            secret_material_keys: refresh.secret_material.keys().cloned().collect(),
            expiration_time: None,
            request_id: op.to_string(),
        },
        |r| &mut r.material,
    );
    let call = write(rt, CONFIGURE, w, name.as_str(), op, secrets);
    run(rt, &call, |mut c| {
        let r = req.0.clone();
        async move { c.configure_provider_refresh(r).await }
    })
    .await?;
    Ok(())
}

/// `DeleteProvider`; still attached is `FAILED_PRECONDITION`, so `Rejected`.
pub(super) async fn delete_provider(
    rt: &OpenShellRuntime,
    w: &WorkspaceRef,
    name: &ProviderName,
    op: OpId,
) -> Result<DeleteOutcome, RuntimeError> {
    let req = v1::DeleteProviderRequest {
        workspace_scope: scope(w.as_str()),
        name: name.to_string(),
        allow_missing: true,
        request_id: op.to_string(),
    };
    let call = write(rt, DELETE, w, name.as_str(), op, Vec::new());
    let resp = run(rt, &call, |mut c| {
        let r = req.clone();
        async move { c.delete_provider(r).await }
    })
    .await?;
    observe::deletion(resp.outcome)
}

/// `GetProvider`'s labels; `None` when the workspace has no such provider.
pub(super) async fn provider_labels(
    rt: &OpenShellRuntime,
    w: &WorkspaceRef,
    name: &ProviderName,
) -> Result<Option<BTreeMap<String, String>>, RuntimeError> {
    let get = v1::GetProviderRequest {
        workspace_scope: scope(w.as_str()),
        name: name.to_string(),
    };
    let call = Call::read(rt, "GetProvider", target(w, name.as_str()));
    let found = run(rt, &call, |mut c| {
        let r = get.clone();
        async move { c.get_provider(r).await }
    })
    .await;
    match found {
        Ok(found) => {
            let meta = found.provider.and_then(|p| p.metadata);
            Ok(Some(
                meta.map(|m| m.labels)
                    .unwrap_or_default()
                    .into_iter()
                    .collect(),
            ))
        }
        Err(RuntimeError::NotFound) => Ok(None),
        Err(e) => Err(e),
    }
}

/// The refresh state: the worst entry wins; its structured code, never `last_error` text.
pub(super) async fn provider_status(
    rt: &OpenShellRuntime,
    w: &WorkspaceRef,
    name: &ProviderName,
) -> Result<ProviderRuntimeStatus, RuntimeError> {
    let resp = refresh_status(rt, w, name, "").await?;
    Ok(worst(&resp))
}

/// `GetProviderRefreshStatus` for `key` (empty: every credential).
pub(super) async fn refresh_status(
    rt: &OpenShellRuntime,
    w: &WorkspaceRef,
    name: &ProviderName,
    key: &str,
) -> Result<Vec<v1::ProviderCredentialRefreshStatus>, RuntimeError> {
    let req = v1::GetProviderRefreshStatusRequest {
        workspace_scope: scope(w.as_str()),
        provider: name.to_string(),
        credential_key: key.to_owned(),
    };
    let call = Call::read(rt, "GetProviderRefreshStatus", target(w, name.as_str()));
    let resp = run(rt, &call, |mut c| {
        let r = req.clone();
        async move { c.get_provider_refresh_status(r).await }
    })
    .await?;
    Ok(resp.credentials)
}

/// The recovery action; an unknown one is `Investigate` (fail closed).
pub(super) fn recovery(action: i32) -> Option<RefreshRecovery> {
    use v1::ProviderCredentialRefreshRecoveryAction as A;
    match A::try_from(action) {
        Ok(A::Unspecified) => None,
        Ok(A::Retry) => Some(RefreshRecovery::Retry),
        Ok(A::Reauthorize) => Some(RefreshRecovery::Reauthorize),
        Ok(A::FixConfiguration) => Some(RefreshRecovery::FixConfiguration),
        Ok(A::Investigate) | Err(_) => Some(RefreshRecovery::Investigate),
    }
}

/// `Investigate` > `FixConfiguration` > `Reauthorize` > `Retry` > none; no entries is healthy.
pub(super) fn worst(entries: &[v1::ProviderCredentialRefreshStatus]) -> ProviderRuntimeStatus {
    let rank = |r: Option<RefreshRecovery>| match r {
        None => 0,
        Some(RefreshRecovery::Retry) => 1,
        Some(RefreshRecovery::Reauthorize) => 2,
        Some(RefreshRecovery::FixConfiguration) => 3,
        Some(RefreshRecovery::Investigate) => 4,
    };
    entries
        .iter()
        .max_by_key(|e| rank(recovery(e.recovery_action)))
        .map(|e| ProviderRuntimeStatus {
            recovery: recovery(e.recovery_action),
            failure_code: Some(e.failure_code.clone()).filter(|c| !c.is_empty()),
        })
        .unwrap_or_default()
}
