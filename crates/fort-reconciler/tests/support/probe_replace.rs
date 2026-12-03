//! A same-name sandbox that is not the mapped one (M08e2c): what OpenShell does when the
//! original disappears and another takes its workspace and name. OpenShell deletes and reads by
//! name, so every probe flow must check the sandbox's identity itself.

use fort_core::AgentId;
use fort_core::runtime::{OpId, SandboxObservation, SandboxPhase, SandboxRef};
use fort_testkit::FakeRuntime;

use super::probe_world::ProbeWorld;

/// How the replacement differs from the original, beyond its sandbox id.
#[derive(Clone, Copy, Debug)]
pub enum Swap {
    /// Nothing else: another sandbox id, the same labels.
    OtherId,
    /// Another generation label.
    WrongGeneration,
    /// Another agent's label.
    OtherAgent,
    /// No run annotation, so the label stand-in gives it no `fort.io/probe` label.
    NoRunLabel,
}

/// Replaces the live sandbox of `name` out of band by `how`, the original gone. Returns it.
pub async fn replace(w: &ProbeWorld, name: &str, how: Swap) -> SandboxObservation {
    let (at, obs) = replacement(w, name, how).await;
    swap(&w.x.runtime.inner, &at, &obs);
    obs
}

/// The original goes and `obs` takes its name, out of band.
pub fn swap(runtime: &FakeRuntime, at: &SandboxRef, obs: &SandboxObservation) {
    runtime.oob_delete(at).unwrap();
    runtime.oob_add(obs.clone());
}

/// What [`replace`] would put under `name` by `how`, and where, without doing it (for a closure
/// that lands it at an exact point of a flow).
pub async fn replacement(
    w: &ProbeWorld,
    name: &str,
    how: Swap,
) -> (SandboxRef, SandboxObservation) {
    let row = w.live(name).await.expect("a live sandbox");
    let at = SandboxRef {
        workspace: row.workspace.clone(),
        name: row.name.clone(),
        id: None,
    };
    let mut obs =
        w.x.runtime
            .inner
            .sandboxes()
            .into_iter()
            .find(|o| o.sandbox.name == row.name)
            .expect("the sandbox in the runtime");
    obs.sandbox.id = Some(fort_core::SandboxId::new("replacement-sbx").unwrap());
    obs.phase = SandboxPhase::Ready;
    obs.annotations.insert(
        "fort.io/op-id".to_owned(),
        OpId::from_random([9; 16]).to_string(),
    );
    match how {
        Swap::OtherId => {}
        Swap::WrongGeneration => {
            obs.labels
                .insert("fort.io/generation".to_owned(), "7".to_owned());
        }
        Swap::OtherAgent => {
            let other = AgentId::from_ulid(ulid::Ulid::from_parts(77, 7));
            obs.labels
                .insert("fort.io/agent".to_owned(), other.to_string());
        }
        Swap::NoRunLabel => {
            obs.annotations.remove("fort.io/apply-id");
        }
    }
    (at, obs)
}
