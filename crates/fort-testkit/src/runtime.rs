//! `FakeRuntime`: the `Runtime` trait in memory (design/06 §7.1). Sandboxes, workspaces,
//! providers and policy revisions live in one shared world; every call is recorded with the
//! injected clock's time; faults are scripted per method (`fail_next`); new sandboxes stay
//! `Provisioning` for N `tick`s; the `oob_*` helpers change the world the way an operator acting
//! outside Fort would (drift, RTM-009, RTM-010), without a recorded call.

use std::collections::BTreeMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll};

use async_trait::async_trait;
use fort_core::Clock;
use fort_core::provider::{
    ProviderName, ProviderRef, ProviderRegistration, ProviderRotation, ProviderRuntimeStatus,
    RotationReport, SandboxCredentialState,
};
use fort_core::runtime::{
    AdoptedSandbox, AgentDeployment, BoxStream, DeleteOutcome, OpId, PolicyObservation,
    PolicyRevision, ProjectRuntimeSpec, Runtime, RuntimeError, RuntimeEvent, RuntimeInfo,
    SandboxObservation, SandboxPhase, SandboxRef, WorkspaceRef,
};

mod calls;
mod control;
mod script;
mod watch;
mod world;

pub use calls::{Call, CallLog, RuntimeMethod};

pub use world::sandbox_name;
use world::{Answer, Phase, World, policy_hash};

/// The in-memory runtime. Clones share one world.
#[derive(Clone)]
pub struct FakeRuntime {
    world: Arc<Mutex<World>>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for FakeRuntime {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FakeRuntime")
    }
}

fn sbx_target(s: &SandboxRef) -> String {
    format!("{}/{}", s.workspace.as_str(), s.name.as_str())
}

fn rotation_name(p: &ProviderRotation) -> &ProviderName {
    match p {
        ProviderRotation::Static { name, .. }
        | ProviderRotation::RefreshRotate { name, .. }
        | ProviderRotation::RefreshReconfigure { name, .. } => name,
    }
}

/// An op id answered before with a different kind of answer.
fn reused() -> RuntimeError {
    RuntimeError::Protocol {
        detail: "op id reused for another write".to_owned(),
    }
}

fn rejected(message: &str) -> RuntimeError {
    RuntimeError::Rejected {
        reason: fort_core::runtime::RejectReason {
            code: "INVALID_ARGUMENT".to_owned(),
            message: message.to_owned(),
        },
    }
}

fn deleted(a: &Answer) -> Result<DeleteOutcome, RuntimeError> {
    match a {
        Answer::Deleted(d) => Ok(*d),
        _ => Err(reused()),
    }
}

fn done(a: &Answer) -> Result<(), RuntimeError> {
    match a {
        Answer::Done => Ok(()),
        _ => Err(reused()),
    }
}

impl FakeRuntime {
    /// A healthy, governed runtime with no workspaces, timed by `clock`.
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            world: Arc::new(Mutex::new(World::default())),
            clock,
        }
    }

    fn world(&self) -> MutexGuard<'_, World> {
        self.world.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Records the call, waits the configured latency, and applies a scripted fault.
    async fn enter(
        &self,
        method: RuntimeMethod,
        target: String,
        op: Option<OpId>,
    ) -> Result<(), RuntimeError> {
        let at = self.clock.now();
        let latency = self.world().latency;
        if !latency.is_zero() {
            tokio::time::sleep(latency).await;
        }
        self.world().enter(Call {
            method,
            target,
            op,
            at,
        })
    }

    /// One write: recorded, then answered from the op's first answer when the op id was
    /// admitted before (OpenShell's `request_id` replay rule, RTM-006); otherwise `apply` runs,
    /// its answer is kept for replays, and a queued `After` fault may still lose it.
    async fn write(
        &self,
        method: RuntimeMethod,
        target: String,
        op: OpId,
        apply: impl FnOnce(&mut World) -> Result<Answer, RuntimeError> + Send,
    ) -> Result<Answer, RuntimeError> {
        self.enter(method, target.clone(), Some(op)).await?;
        let mut world = self.world();
        if let Some((m, t, first)) = world.answers.get(&op) {
            // The same op id on another write is a caller bug, never a replay.
            return if (*m, t) == (method, &target) {
                Ok(first.clone())
            } else {
                Err(reused())
            };
        }
        let answer = apply(&mut world)?;
        world.publish();
        world.answers.insert(op, (method, target, answer.clone()));
        world.fault(method, Phase::After)?;
        Ok(answer)
    }
}

/// A stream over events already known.
struct Events(std::vec::IntoIter<RuntimeEvent>);

impl futures_core::Stream for Events {
    type Item = RuntimeEvent;

    fn poll_next(mut self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<RuntimeEvent>> {
        Poll::Ready(self.0.next())
    }
}

#[async_trait]
impl Runtime for FakeRuntime {
    async fn info(&self) -> Result<RuntimeInfo, RuntimeError> {
        self.enter(RuntimeMethod::Info, String::new(), None).await?;
        Ok(self.world().info.clone())
    }

    async fn global_policy_active(&self) -> Result<bool, RuntimeError> {
        self.enter(RuntimeMethod::GlobalPolicyActive, String::new(), None)
            .await?;
        Ok(self.world().global_policy)
    }

    async fn ensure_project(
        &self,
        p: &ProjectRuntimeSpec,
        op: OpId,
    ) -> Result<WorkspaceRef, RuntimeError> {
        let name = p.name.as_str().to_owned();
        let answer = self.write(RuntimeMethod::EnsureProject, name, op, |world| {
            let w = WorkspaceRef::new(p.name.as_str()).map_err(|_| rejected("workspace name"))?;
            world.workspaces.insert(w.clone());
            Ok(Answer::Workspace(w))
        });
        match answer.await? {
            Answer::Workspace(w) => Ok(w),
            _ => Err(reused()),
        }
    }

    async fn delete_project(
        &self,
        w: &WorkspaceRef,
        op: OpId,
    ) -> Result<DeleteOutcome, RuntimeError> {
        let answer = self.write(
            RuntimeMethod::DeleteProject,
            w.as_str().to_owned(),
            op,
            |world| {
                // design/06 D15 removes agents and providers first; a workspace that still
                // holds either is refused, as OpenShell refuses it.
                let busy = world.sandboxes.keys().any(|(ws, _)| ws == w)
                    || world.providers.keys().any(|(ws, _)| ws == w);
                if busy {
                    return Err(RuntimeError::Rejected {
                        reason: fort_core::runtime::RejectReason {
                            code: "FAILED_PRECONDITION".to_owned(),
                            message: "workspace not empty".to_owned(),
                        },
                    });
                }
                Ok(Answer::Deleted(if world.workspaces.remove(w) {
                    DeleteOutcome::Completed
                } else {
                    DeleteOutcome::AlreadyAbsent
                }))
            },
        );
        deleted(&answer.await?)
    }

    async fn create_agent(
        &self,
        d: &AgentDeployment,
        w: &WorkspaceRef,
        op: OpId,
    ) -> Result<SandboxObservation, RuntimeError> {
        let name = sandbox_name(d.agent.id, d.generation);
        let target = format!(
            "{}/{}",
            w.as_str(),
            name.as_ref().map_or("", |n| n.as_str())
        );
        let answer = self.write(RuntimeMethod::CreateAgent, target, op, |world| {
            if !world.workspaces.contains(w) {
                return Err(RuntimeError::NotFound);
            }
            if name.is_some_and(|n| world.sandboxes.contains_key(&(w.clone(), n))) {
                return Err(RuntimeError::AlreadyExists);
            }
            world.create(d, w, op).map(Answer::Sandbox)
        });
        match answer.await? {
            Answer::Sandbox(obs) => Ok(obs),
            _ => Err(reused()),
        }
    }

    async fn get_agent(&self, s: &SandboxRef) -> Result<Option<SandboxObservation>, RuntimeError> {
        self.enter(RuntimeMethod::GetAgent, sbx_target(s), None)
            .await?;
        let key = (s.workspace.clone(), s.name.clone());
        Ok(self.world().sandboxes.get(&key).map(|x| x.obs.clone()))
    }

    async fn update_policy(
        &self,
        s: &SandboxRef,
        d: &AgentDeployment,
        expected_resource_version: u64,
        op: OpId,
    ) -> Result<PolicyRevision, RuntimeError> {
        let answer = self.write(RuntimeMethod::UpdatePolicy, sbx_target(s), op, |world| {
            let deferring = world.defer_stopped_loads;
            let sbx = world.sandbox(s)?;
            if sbx.obs.resource_version != expected_resource_version {
                return Err(RuntimeError::Conflict);
            }
            Ok(Answer::Revision(
                if deferring && sbx.obs.phase == SandboxPhase::Stopped {
                    sbx.queue(policy_hash(d))
                } else {
                    sbx.load(policy_hash(d))
                },
            ))
        });
        match answer.await? {
            Answer::Revision(r) => Ok(r),
            _ => Err(reused()),
        }
    }

    async fn policy_status(&self, s: &SandboxRef) -> Result<PolicyObservation, RuntimeError> {
        self.enter(RuntimeMethod::PolicyStatus, sbx_target(s), None)
            .await?;
        let mut world = self.world();
        let global = world.global_policy;
        world
            .sandbox(s)?
            .policy(global)
            .ok_or(RuntimeError::NotFound)
    }

    async fn stop(&self, s: &SandboxRef, op: OpId) -> Result<(), RuntimeError> {
        let answer = self.write(RuntimeMethod::Stop, sbx_target(s), op, |world| {
            // A stopped sandbox does not come back by itself: drop any pending recovery.
            let sbx = world.sandbox(s)?;
            sbx.script.clear();
            sbx.set_phase(SandboxPhase::Stopped);
            Ok(Answer::Done)
        });
        done(&answer.await?)
    }

    async fn start(&self, s: &SandboxRef, op: OpId) -> Result<(), RuntimeError> {
        let answer = self.write(RuntimeMethod::Start, sbx_target(s), op, |world| {
            let sbx = world.sandbox(s)?;
            sbx.load_pending();
            sbx.set_phase(SandboxPhase::Ready);
            Ok(Answer::Done)
        });
        done(&answer.await?)
    }

    async fn delete(&self, s: &SandboxRef, op: OpId) -> Result<DeleteOutcome, RuntimeError> {
        let answer = self.write(RuntimeMethod::Delete, sbx_target(s), op, |world| {
            let key = (s.workspace.clone(), s.name.clone());
            Ok(Answer::Deleted(match world.sandboxes.remove(&key) {
                Some(_) => DeleteOutcome::Completed,
                None => DeleteOutcome::AlreadyAbsent,
            }))
        });
        deleted(&answer.await?)
    }

    async fn register_provider(
        &self,
        w: &WorkspaceRef,
        p: ProviderRegistration,
        op: OpId,
    ) -> Result<ProviderRef, RuntimeError> {
        let target = format!("{}/{}", w.as_str(), p.name.as_str());
        let answer = self.write(RuntimeMethod::RegisterProvider, target, op, |world| {
            let key = (w.clone(), p.name.clone());
            if !world.workspaces.contains(w) {
                return Err(RuntimeError::NotFound);
            }
            if world.providers.contains_key(&key) {
                return Err(RuntimeError::AlreadyExists);
            }
            let names = p.credentials.keys().map(|k| k.as_str().to_owned());
            world.credential_names.insert(key.clone(), names.collect());
            let r = ProviderRef {
                name: p.name.clone(),
                profile_id: p.profile_id.clone(),
            };
            world.provider_labels.insert(key.clone(), p.labels.clone());
            world.providers.insert(key, r.clone());
            Ok(Answer::Provider(r))
        });
        // `p` and its secret values are dropped with this call; nothing of the values is kept.
        match answer.await? {
            Answer::Provider(r) => Ok(r),
            _ => Err(reused()),
        }
    }

    async fn rotate_provider(
        &self,
        w: &WorkspaceRef,
        p: ProviderRotation,
        op: OpId,
    ) -> Result<RotationReport, RuntimeError> {
        let name = rotation_name(&p).clone();
        let target = format!("{}/{}", w.as_str(), name.as_str());
        let answer = self.write(RuntimeMethod::RotateProvider, target, op, |world| {
            if !world.providers.contains_key(&(w.clone(), name.clone())) {
                return Err(RuntimeError::NotFound);
            }
            if let ProviderRotation::Static { credentials, .. } = &p {
                let names = credentials.keys().map(|k| k.as_str().to_owned()).collect();
                world
                    .credential_names
                    .insert((w.clone(), name.clone()), names);
            }
            let attached = world.sandboxes.iter().filter(|((ws, _), s)| {
                ws == w && s.obs.providers.iter().any(|x| x == name.as_str())
            });
            let sandboxes = attached
                .filter_map(|(_, s)| {
                    Some((s.obs.sandbox.id.clone()?, SandboxCredentialState::Ready))
                })
                .collect();
            Ok(Answer::Rotation(RotationReport { sandboxes }))
        });
        match answer.await? {
            Answer::Rotation(r) => Ok(r),
            _ => Err(reused()),
        }
    }

    async fn delete_provider(
        &self,
        w: &WorkspaceRef,
        name: &ProviderName,
        op: OpId,
    ) -> Result<DeleteOutcome, RuntimeError> {
        let target = format!("{}/{}", w.as_str(), name.as_str());
        let answer = self.write(RuntimeMethod::DeleteProvider, target, op, |world| {
            let key = (w.clone(), name.clone());
            world.credential_names.remove(&key);
            world.provider_labels.remove(&key);
            Ok(Answer::Deleted(match world.providers.remove(&key) {
                Some(_) => DeleteOutcome::Completed,
                None => DeleteOutcome::AlreadyAbsent,
            }))
        });
        deleted(&answer.await?)
    }

    async fn provider_labels(
        &self,
        w: &WorkspaceRef,
        name: &ProviderName,
    ) -> Result<Option<BTreeMap<String, String>>, RuntimeError> {
        self.enter(
            RuntimeMethod::ProviderLabels,
            format!("{}/{}", w.as_str(), name.as_str()),
            None,
        )
        .await?;
        let key = (w.clone(), name.clone());
        let world = self.world();
        Ok(world
            .providers
            .contains_key(&key)
            .then(|| world.provider_labels.get(&key).cloned().unwrap_or_default()))
    }

    async fn provider_status(
        &self,
        w: &WorkspaceRef,
        name: &ProviderName,
    ) -> Result<ProviderRuntimeStatus, RuntimeError> {
        self.enter(
            RuntimeMethod::ProviderStatus,
            format!("{}/{}", w.as_str(), name.as_str()),
            None,
        )
        .await?;
        let known = self
            .world()
            .providers
            .contains_key(&(w.clone(), name.clone()));
        if known {
            Ok(ProviderRuntimeStatus::default())
        } else {
            Err(RuntimeError::NotFound)
        }
    }

    /// The sandbox's current state, then every change live (a snapshot per new resource
    /// version, scripted platform and lag events) until the sandbox goes (`Ended { NotFound }`)
    /// or the test ends it; only `Ended` for an unknown sandbox or a scripted fault.
    fn watch(&self, s: &SandboxRef) -> BoxStream<'static, RuntimeEvent> {
        let at = self.clock.now();
        let mut world = self.world();
        let call = Call {
            method: RuntimeMethod::Watch,
            target: sbx_target(s),
            op: None,
            at,
        };
        let key = (s.workspace.clone(), s.name.clone());
        let ended = |error| Box::pin(Events(vec![RuntimeEvent::Ended { error }].into_iter()));
        if let Err(e) = world.enter(call) {
            return ended(Some(e));
        }
        let Some(obs) = world.sandboxes.get(&key).map(|sbx| sbx.obs.clone()) else {
            return ended(Some(RuntimeError::NotFound));
        };
        Box::pin(watch::Live(world.watchers.subscribe(key, &obs)))
    }

    async fn adopt(&self) -> Result<Vec<AdoptedSandbox>, RuntimeError> {
        self.enter(RuntimeMethod::Adopt, String::new(), None)
            .await?;
        let world = self.world();
        let labelled = world.sandboxes.values().filter(|s| {
            // As the adapter selects them: managed by fortd, whether or not the labels name
            // an agent and a generation (a malformed sandbox is listed with `None`s).
            s.obs.labels.contains_key("fort.io/agent")
                || s.obs.labels.get("fort.io/managed-by").map(String::as_str) == Some("fortd")
        });
        Ok(labelled
            .map(|s| {
                let label = |k: &str| s.obs.labels.get(k).map(String::as_str);
                AdoptedSandbox {
                    observation: s.obs.clone(),
                    agent: label("fort.io/agent").and_then(|v| v.parse().ok()),
                    generation: label("fort.io/generation")
                        .and_then(|v| v.parse::<u64>().ok())
                        .and_then(|g| fort_core::Generation::new(g).ok()),
                }
            })
            .collect())
    }
}

#[cfg(test)]
#[path = "runtime_tests.rs"]
mod tests;
