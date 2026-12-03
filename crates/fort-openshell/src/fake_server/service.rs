//! `openshell.v1.OpenShell` for the fake: the RPCs `OpenShellRuntime` calls (design/06
//! §3.12.5, `GetProvider` included), the provider-refresh RPCs behind the `Runtime` provider methods (design/08
//! §2.4) and `LintProviderProfiles` (M10c); every other RPC answers `UNIMPLEMENTED` (generated default stubs). Each write runs:
//! operator check → scripted fault → `request_id` admission → validate interceptor → effect →
//! post-commit interceptor (not on a replay) → recording.

use std::sync::Arc;

use prost::Message;
use tonic::{Request, Response, Status};

use super::hold::HoldMode;
use super::requests::WriteReq;
use super::state::{Admit, World, digest};
use super::{InterceptPhase, RecordedRequest, Shared, reads, tls};
use crate::pb::openshell::datamodel::v1 as dm;
use crate::pb::openshell::sandbox::v1 as sb;
use crate::pb::openshell::v1;
use dm::workspace_selector::Selection;

type Answer<T> = Result<Response<T>, Status>;

/// The service; clones share the world.
#[derive(Clone)]
pub(crate) struct Service(pub Arc<Shared>);

/// The named workspace of a selector (every request needs one).
pub(crate) fn scope(sel: Option<&dm::WorkspaceSelector>) -> Result<String, Status> {
    match sel.and_then(|s| s.selection.as_ref()) {
        Some(Selection::Workspace(w)) if !w.is_empty() => Ok(w.clone()),
        _ => Err(Status::invalid_argument(
            "workspace_scope must name a workspace",
        )),
    }
}

impl Service {
    pub(crate) fn world(&self) -> std::sync::MutexGuard<'_, World> {
        self.0
            .world
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn read<T, R>(
        &self,
        rpc: &str,
        req: &Request<T>,
        f: impl FnOnce(&mut World, &T) -> Result<R, Status>,
    ) -> Answer<R> {
        tls::authorize(req, &self.0.authorization)?;
        let mut world = self.world();
        if let Some(s) = world.take_fault(rpc) {
            return Err(s);
        }
        f(&mut world, req.get_ref()).map(Response::new)
    }

    async fn write<Req: WriteReq, Resp: Message + Default>(
        &self,
        req: Request<Req>,
        apply: impl FnOnce(&mut World, &str, &Req) -> Result<Resp, Status>,
    ) -> Answer<Resp> {
        let caller = tls::authorize(&req, &self.0.authorization)?;
        let r = req.into_inner();
        let (ws, record) = r.record()?;
        let mut without_id = r.clone();
        without_id.clear_id();
        let request_name = format!("openshell.v1.{}", Req::REQUEST);
        let d = digest(Req::RPC, &request_name, &without_id);
        // As v0.1.5 orders it (`multiplex.rs` before `mutation_replay::run`): interceptors run
        // before the request_id is claimed, so a denied call claims nothing and every replay
        // is validated again. The replay table is only read here, for the recording.
        {
            let mut world = self.world();
            let fault = world.take_fault(Req::RPC);
            let replayed = fault.is_none() && world.replayed(r.request_id(), d).is_some();
            world.requests.push(RecordedRequest { replayed, ..record });
            if let Some(status) = fault {
                return Err(status);
            }
        }
        if Req::INTERCEPTABLE && self.world().extension_expired {
            return Err(Status::permission_denied(
                "gateway interceptor 'fort' failed closed: extension bearer token has expired",
            ));
        }
        let interceptor = self.0.interceptor.as_ref().filter(|_| Req::INTERCEPTABLE);
        if let Some(i) = interceptor {
            self.note(InterceptPhase::Validate, Req::RPC);
            i.validate(Req::RPC, &request_name, &r.encode_to_vec(), &caller)
                .await?;
        }
        let admitted = self.world().admit(r.request_id(), d)?;
        if let Some(h) = self.0.holds.take(Req::RPC, HoldMode::BeforeApply) {
            h.wait().await?;
        }
        if let Admit::Replay(bytes) = admitted {
            return Resp::decode(bytes.as_slice())
                .map(Response::new)
                .map_err(|_| Status::internal("stored answer does not decode"));
        }
        // Admitted again under the lock that applies it: a concurrent retry of the same
        // request_id that committed meanwhile is answered from the replay table, so an op has
        // exactly one effect and one post-commit.
        let resp = {
            let mut world = self.world();
            if let Some(bytes) = world.replayed(r.request_id(), d) {
                return Resp::decode(bytes.as_slice())
                    .map(Response::new)
                    .map_err(|_| Status::internal("stored answer does not decode"));
            }
            let resp = apply(&mut world, &ws, &r)?;
            world.remember(r.request_id(), d, &resp);
            resp
        };
        if let Some(h) = self.0.holds.take(Req::RPC, HoldMode::AfterApply) {
            h.wait().await?;
        }
        if let Some(i) = interceptor.filter(|i| i.has_post_commit()) {
            self.note(InterceptPhase::PostCommitStarted, Req::RPC);
            let name = format!("openshell.v1.{}", Req::RESPONSE);
            i.post_commit(Req::RPC, &name, &resp.encode_to_vec(), &caller)
                .await;
            self.note(InterceptPhase::PostCommitDone, Req::RPC);
        }
        Ok(Response::new(resp))
    }

    fn note(&self, phase: InterceptPhase, rpc: &str) {
        self.world().intercepts.push((rpc.to_owned(), phase));
    }
}

fn sandbox_response(sandbox: v1::Sandbox) -> v1::SandboxResponse {
    v1::SandboxResponse {
        sandbox: Some(sandbox),
        ..Default::default()
    }
}

/// `StopSandbox` / `StartSandbox` (not interceptable).
fn set_phase(
    world: &mut World,
    ws: &str,
    name: &str,
    phase: v1::SandboxPhase,
) -> Result<v1::SandboxResponse, Status> {
    let sbx = world.sandbox(ws, name)?;
    sbx.phase = phase;
    sbx.touched(ws, name);
    Ok(sandbox_response(sbx.to_pb(ws, name)))
}

#[tonic::async_trait]
impl v1::open_shell_server::OpenShell for Service {
    async fn get_gateway_info(
        &self,
        req: Request<v1::GetGatewayInfoRequest>,
    ) -> Answer<v1::GetGatewayInfoResponse> {
        self.read("GetGatewayInfo", &req, |w, _| Ok(w.info.clone()))
    }

    async fn create_workspace(
        &self,
        req: Request<v1::CreateWorkspaceRequest>,
    ) -> Answer<v1::CreateWorkspaceResponse> {
        self.write(req, |w, _, r| reads::create_workspace(w, r))
            .await
    }

    async fn get_workspace(
        &self,
        req: Request<v1::GetWorkspaceRequest>,
    ) -> Answer<v1::GetWorkspaceResponse> {
        self.read("GetWorkspace", &req, |w, r| {
            reads::get_workspace(w, &r.name)
        })
    }

    async fn delete_workspace(
        &self,
        req: Request<v1::DeleteWorkspaceRequest>,
    ) -> Answer<v1::DeleteWorkspaceResponse> {
        self.write(req, |w, ws, r| {
            let outcome = w.delete_workspace(ws, r.allow_missing)?;
            Ok(v1::DeleteWorkspaceResponse {
                outcome: outcome.into(),
            })
        })
        .await
    }

    async fn create_sandbox(
        &self,
        req: Request<v1::CreateSandboxRequest>,
    ) -> Answer<v1::SandboxResponse> {
        self.write(req, |w, ws, r| {
            Ok(sandbox_response(w.create_sandbox(ws, r)?))
        })
        .await
    }

    async fn get_sandbox(
        &self,
        req: Request<v1::GetSandboxRequest>,
    ) -> Answer<v1::SandboxResponse> {
        self.read("GetSandbox", &req, |w, r| {
            let ws = scope(r.workspace_scope.as_ref())?;
            Ok(sandbox_response(
                w.sandbox(&ws, &r.name)?.to_pb(&ws, &r.name),
            ))
        })
    }

    async fn list_sandboxes(
        &self,
        req: Request<v1::ListSandboxesRequest>,
    ) -> Answer<v1::ListSandboxesResponse> {
        self.read("ListSandboxes", &req, |w, r| reads::list_sandboxes(w, r))
    }

    async fn stop_sandbox(
        &self,
        req: Request<v1::StopSandboxRequest>,
    ) -> Answer<v1::SandboxResponse> {
        self.write(req, |w, ws, r| {
            set_phase(w, ws, &r.name, v1::SandboxPhase::Stopped)
        })
        .await
    }

    async fn start_sandbox(
        &self,
        req: Request<v1::StartSandboxRequest>,
    ) -> Answer<v1::SandboxResponse> {
        self.write(req, |w, ws, r| {
            set_phase(w, ws, &r.name, v1::SandboxPhase::Ready)
        })
        .await
    }

    async fn delete_sandbox(
        &self,
        req: Request<v1::DeleteSandboxRequest>,
    ) -> Answer<v1::DeleteSandboxResponse> {
        self.write(req, reads::delete_sandbox).await
    }

    async fn update_config(
        &self,
        req: Request<v1::UpdateConfigRequest>,
    ) -> Answer<v1::UpdateConfigResponse> {
        self.write(req, World::update_config).await
    }

    async fn get_sandbox_policy_status(
        &self,
        req: Request<v1::GetSandboxPolicyStatusRequest>,
    ) -> Answer<v1::GetSandboxPolicyStatusResponse> {
        self.read("GetSandboxPolicyStatus", &req, reads::policy_status)
    }

    async fn get_sandbox_config(
        &self,
        req: Request<sb::GetSandboxConfigRequest>,
    ) -> Answer<sb::GetSandboxConfigResponse> {
        self.read("GetSandboxConfig", &req, reads::sandbox_config)
    }

    async fn list_sandbox_policies(
        &self,
        req: Request<v1::ListSandboxPoliciesRequest>,
    ) -> Answer<v1::ListSandboxPoliciesResponse> {
        self.read("ListSandboxPolicies", &req, reads::list_policies)
    }

    async fn create_provider(
        &self,
        req: Request<v1::CreateProviderRequest>,
    ) -> Answer<v1::ProviderResponse> {
        self.write(req, |w, ws, r| {
            w.workspace_exists(ws)?;
            w.providers
                .create(ws, r.provider.clone().unwrap_or_default())
        })
        .await
    }

    async fn update_provider(
        &self,
        req: Request<v1::UpdateProviderRequest>,
    ) -> Answer<v1::ProviderResponse> {
        self.write(req, reads::update_provider).await
    }

    async fn get_provider(
        &self,
        req: Request<v1::GetProviderRequest>,
    ) -> Answer<v1::ProviderResponse> {
        self.read("GetProvider", &req, |w, r| {
            w.providers
                .get(&scope(r.workspace_scope.as_ref())?, &r.name)
        })
    }

    async fn delete_provider(
        &self,
        req: Request<v1::DeleteProviderRequest>,
    ) -> Answer<v1::DeleteProviderResponse> {
        self.write(req, |w, ws, r| {
            let attached = w
                .sandboxes
                .iter()
                .any(|((sw, _), s)| sw == ws && s.spec.providers.contains(&r.name));
            if attached {
                return Err(Status::failed_precondition(format!(
                    "provider '{}' is still attached to a sandbox",
                    r.name
                )));
            }
            let outcome = w.providers.delete(ws, &r.name, r.allow_missing)?;
            Ok(v1::DeleteProviderResponse {
                outcome: outcome.into(),
            })
        })
        .await
    }

    async fn list_providers(
        &self,
        req: Request<v1::ListProvidersRequest>,
    ) -> Answer<v1::ListProvidersResponse> {
        self.read("ListProviders", &req, |w, r| {
            let providers = w.providers.list(&scope(r.workspace_scope.as_ref())?);
            Ok(v1::ListProvidersResponse {
                providers,
                next_page_token: String::new(),
            })
        })
    }

    async fn configure_provider_refresh(
        &self,
        req: Request<v1::ConfigureProviderRefreshRequest>,
    ) -> Answer<v1::ConfigureProviderRefreshResponse> {
        self.write(req, |w, ws, r| {
            let status = Some(w.providers.configure_refresh(ws, r)?);
            Ok(v1::ConfigureProviderRefreshResponse { status })
        })
        .await
    }

    async fn rotate_provider_credential(
        &self,
        req: Request<v1::RotateProviderCredentialRequest>,
    ) -> Answer<v1::RotateProviderCredentialResponse> {
        self.write(req, |w, ws, r| {
            let status = Some(w.providers.rotate(ws, &r.provider, &r.credential_key)?);
            Ok(v1::RotateProviderCredentialResponse { status })
        })
        .await
    }

    async fn get_provider_refresh_status(
        &self,
        req: Request<v1::GetProviderRefreshStatusRequest>,
    ) -> Answer<v1::GetProviderRefreshStatusResponse> {
        self.read("GetProviderRefreshStatus", &req, |w, r| {
            let ws = scope(r.workspace_scope.as_ref())?;
            let credentials = w
                .providers
                .refresh_status(&ws, &r.provider, &r.credential_key)?;
            Ok(v1::GetProviderRefreshStatusResponse { credentials })
        })
    }

    async fn get_sandbox_provider_status(
        &self,
        req: Request<v1::GetSandboxProviderStatusRequest>,
    ) -> Answer<v1::GetSandboxProviderStatusResponse> {
        self.read("GetSandboxProviderStatus", &req, |w, r| {
            let ws = scope(r.workspace_scope.as_ref())?;
            let id = w.sandbox(&ws, &r.sandbox)?.id.clone();
            let target = (r.sandbox.as_str(), id.as_str());
            let status = Some(
                w.providers
                    .readiness(&ws, target, &r.provider, &r.receipt_id)?,
            );
            Ok(v1::GetSandboxProviderStatusResponse { status })
        })
    }

    async fn lint_provider_profiles(
        &self,
        req: Request<v1::LintProviderProfilesRequest>,
    ) -> Answer<v1::LintProviderProfilesResponse> {
        if let Some(h) = self
            .0
            .holds
            .take("LintProviderProfiles", HoldMode::BeforeApply)
        {
            h.wait().await?;
        }
        // Platform profiles omit the scope; a named workspace is accepted too.
        self.read("LintProviderProfiles", &req, |w, r| {
            Ok(w.providers.lint(&r.profiles))
        })
    }

    async fn watch_sandbox(&self, req: Request<v1::WatchSandboxRequest>) -> Answer<super::Events> {
        self.read("WatchSandbox", &req, reads::watch)
    }
}
