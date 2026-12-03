//! The identity every probe flow checks before it acts on a sandbox's name (M08e2c): OpenShell
//! reads and deletes by workspace and name and ignores the sandbox id, so a same-name replacement
//! must never be deleted, never finalize the old run, and never be recorded as it.

use fort_core::runtime::{
    ApplyId, PolicyLoadStatus, PolicyObservation, SandboxObservation, SandboxPhase, SandboxRef,
    WorkspaceRef,
};
use fort_core::{AgentId, BundleHash, Generation, SandboxId};
use fort_store::types::{RuntimeOp, SandboxRecord};

use super::Run;
use super::enforcer::discovery;
use super::probe_run::Revision;
use super::settle::OBSERVE_BUDGET;
use crate::{ReconcileError, ReconcilerDeps};

fn refused(what: &str) -> ReconcileError {
    super::ops::missing(what)
}

/// What a probe sandbox must be before a flow acts on its name: OpenShell reads and deletes by
/// workspace and name and ignores the id, so every probe flow checks the identity itself. The
/// generic part is the executor's own shared predicate ([`discovery`], #191): `holds` for the
/// exact sandbox id, `listing` for the managed-by, agent and generation labels as the adapter
/// reads them, and `created_by` for a create's ownership (agent, generation, workspace and name,
/// op id). What is the probe's own is added here: the run's canonical `fort.io/probe` label and a
/// create's bundle and apply provenance.
#[derive(Clone, Debug)]
pub(crate) struct Expected {
    run: ApplyId,
    id: SandboxId,
    agent: AgentId,
    generation: Generation,
    workspace: WorkspaceRef,
    /// The create op and the bundle it deployed, for a sandbox seen right after its create.
    create: Option<(RuntimeOp, BundleHash)>,
}

impl Expected {
    /// The mapped sandbox of `run`.
    pub(crate) fn of(run: ApplyId, sbx: &SandboxRecord) -> Self {
        Self {
            run,
            id: sbx.sandbox_id.clone(),
            agent: sbx.agent_id,
            generation: sbx.generation,
            workspace: sbx.workspace.clone(),
            create: None,
        }
    }

    /// The same, as just created by `op` (the op the row was linked under), deploying `bundle`.
    pub(crate) fn of_create(
        run: ApplyId,
        sbx: &SandboxRecord,
        op: RuntimeOp,
        bundle: BundleHash,
    ) -> Self {
        Self {
            create: Some((op, bundle)),
            ..Self::of(run, sbx)
        }
    }

    /// The observation is this exact sandbox of this run: its id ([`discovery::holds`]), its
    /// managed-by, agent and generation labels ([`discovery::listing`]) and its run label
    /// (compared as run ids, so any letter case matches; one that is no run id never does), and
    /// for a create its ownership ([`discovery::created_by`]), bundle and apply.
    pub(crate) fn proves(&self, o: &SandboxObservation) -> bool {
        let Some(listed) = discovery::listing(o.clone()) else {
            return false;
        };
        let note = |k: &str| o.annotations.get(k).map(String::as_str);
        let created = self.create.as_ref().is_none_or(|(op, bundle)| {
            discovery::created_by(&listed, op, &self.workspace)
                && note("fort.io/bundle-hash") == Some(bundle.prefixed().as_str())
                && note("fort.io/apply-id").and_then(|v| v.parse::<ApplyId>().ok())
                    == Some(self.run)
        });
        discovery::holds(Some(o), &self.id) == Some(true)
            && listed.agent == Some(self.agent)
            && listed.generation == Some(self.generation)
            && o.labels
                .get("fort.io/probe")
                .and_then(|v| v.parse::<ApplyId>().ok())
                == Some(self.run)
            && created
    }

    /// The loaded revision is this run's. Provenance naming this run's create op, bundle and
    /// apply establishes it. A revision with none (or only some of the keys) is accepted only as
    /// the sandbox's own first revision, [`FIRST_REVISION`], and only if every key it does carry
    /// is this run's: a later revision that does not positively name the run was loaded by
    /// someone else, and its readiness is never this run's.
    pub(crate) fn proves_policy(&self, p: &PolicyObservation) -> bool {
        let Some((op, bundle)) = self.create.as_ref() else {
            return true;
        };
        let get = |k: &str| p.provenance.get(k).map(String::as_str);
        let op_ok = get("fort.io/op-id").map(|v| v == op.id.to_string());
        let bundle_ok = get("fort.io/bundle-hash").map(|v| v == bundle.prefixed());
        let apply_ok = get("fort.io/apply-id").map(|v| v.parse::<ApplyId>().ok() == Some(self.run));
        let keys = [op_ok, bundle_ok, apply_ok];
        let named = keys.iter().all(|k| *k == Some(true));
        let contradicted = keys.contains(&Some(false));
        named || (!contradicted && p.latest.version == FIRST_REVISION)
    }
}

/// The version of the revision a sandbox is created with.
const FIRST_REVISION: u32 = 1;

/// What the runtime shows under a mapped probe sandbox's name.
pub(super) enum Seen {
    /// Nothing: the sandbox is gone.
    Absent,
    /// The mapped sandbox, with this run's identity.
    Ours,
    /// Another sandbox holds the name: the mapped one is gone, and this one is not ours to touch.
    Replaced,
    /// The mapped sandbox, but not carrying this run's identity: not ours to delete.
    Mislabelled,
}

/// Reads the sandbox fresh by name and says what it is. A failed read is an error (fail closed).
pub(super) async fn identify(
    deps: &ReconcilerDeps,
    expected: &Expected,
    sbx: &SandboxRecord,
) -> Result<Seen, ReconcileError> {
    // Bounded like the executor's reads: a read that outlasts it is the removal's deadline
    // (nothing is sent), not a hang.
    let sref = sandbox_ref(sbx);
    let seen = crate::beat::within(tokio::time::timeout(
        OBSERVE_BUDGET,
        deps.runtime.get_agent(&sref),
    ))
    .await
    .map_err(|_| ReconcileError::Deadline)??;
    // The shared answer ([`discovery::holds`]): `Some(false)` is gone or replaced; `None` names no
    // id, so nothing can be told and nothing is sent or settled (fail closed).
    Ok(
        match (discovery::holds(seen.as_ref(), &expected.id), seen) {
            (Some(false), None) => Seen::Absent,
            (Some(false), Some(_)) => Seen::Replaced,
            (Some(true), Some(o)) if expected.proves(&o) => Seen::Ours,
            (Some(true), _) => Seen::Mislabelled,
            (None, _) => return Err(refused("a probe sandbox's answer names no sandbox id")),
        },
    )
}

/// Whether a create's sandbox is Ready with its policy loaded, as this run's: `Ok(None)` while it
/// is not yet (or cannot be read), `Err` for a sandbox in an error phase, or one that is another
/// sandbox, another run's or another create's: its readiness is never this run's.
pub(crate) async fn ready(
    deps: &ReconcilerDeps,
    expected: &Expected,
    sbx: &SandboxRecord,
) -> Result<Option<(Revision, SandboxObservation)>, ReconcileError> {
    let sref = sandbox_ref(sbx);
    let Ok(Some(obs)) = crate::beat::within(deps.runtime.get_agent(&sref)).await else {
        return Ok(None);
    };
    if !expected.proves(&obs) {
        return Err(refused("a probe sandbox is not the one this run created"));
    }
    match obs.phase {
        SandboxPhase::Ready => {}
        SandboxPhase::Error | SandboxPhase::Completed | SandboxPhase::Deleting => {
            return Err(refused("a probe sandbox did not become ready"));
        }
        _ => return Ok(None),
    }
    let Ok(policy) = crate::beat::within(deps.runtime.policy_status(&sref)).await else {
        return Ok(None);
    };
    if !expected.proves_policy(&policy) {
        return Err(refused("a probe sandbox's policy is not this run's"));
    }
    if policy.latest.status != PolicyLoadStatus::Loaded {
        return Ok(None);
    }
    let revision = Revision {
        version: u64::from(policy.latest.version),
        policy_hash: policy.latest.policy_hash,
    };
    Ok(Some((revision, obs)))
}

/// The runtime's reference to a probe sandbox row.
fn sandbox_ref(sbx: &SandboxRecord) -> SandboxRef {
    Run::sandbox_ref(sbx)
}
