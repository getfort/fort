//! `fort apply --wait`: what counts as done for each agent the apply changes (impl-plan
//! `wait_settled`; design/06 §2.11, §3.4, §3.5).
//!
//! A changed agent settles in RUNNING, STOPPED or COMPLETED at the applied bundle only once
//! its live sandbox runs the applied intent (`deployed_intent_hash == intent_hash`, both
//! non-empty; SPA-460). FAILED or CRASHED before settlement needs the applied bundle and a
//! moved counter; after settlement, any FAILED or CRASHED at the applied bundle fails it.

use std::collections::HashMap;
use std::time::Duration;

use fort_proto::v1::agent_service_client::AgentServiceClient;
use fort_proto::v1::{
    Agent, AgentState, ApplyBundleResponse, GetAgentRequest, RuntimeEffect, StopScope,
    watch_agents_response::Event,
};
use tonic::{Code, Streaming};

use super::failed;
use crate::client::Conn;
use crate::cmd::agent::next_event;
use crate::{CliError, exit};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Effect {
    Create,
    Recreate,
    Update,
    Delete,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Settled,
    Failed,
    Superseded,
}

/// One agent the apply changes, and the evidence seen so far (impl-plan `wait_settled`).
struct Target {
    name: String,
    project: String,
    effect: Effect,
    /// Known from the snapshot, or learnt from a CREATE's first upsert.
    id: Option<String>,
    /// The bundle that last changed it before this apply.
    old_bundle: Option<String>,
    /// The counters of the last upsert that still carried the old intent.
    generation: u64,
    policy_version: u32,
    outcome: Option<Outcome>,
}

impl Target {
    fn label(&self) -> String {
        format!("{}/{}", self.project, self.name)
    }

    /// Still watched: not yet settled, or settled and able to fail or be superseded later. An
    /// agent that settles and then crashes while another still deploys fails the wait
    /// (design/06 §4).
    fn open(&self) -> bool {
        matches!(self.outcome, None | Some(Outcome::Settled))
    }

    /// An upsert of this target's agent. A settled target only ever moves to failed or
    /// superseded. A FAILED or CRASHED upsert at the applied bundle after settlement fails
    /// it, whatever the counters or the deployed hash say: it settled on this bundle, and
    /// the agent stays down until someone acts (design/06 §3.5, §4).
    fn observe(&mut self, a: &Agent, bundle: &str) {
        let was = self.outcome;
        self.judge(a, bundle);
        if was == Some(Outcome::Settled)
            && !matches!(self.outcome, Some(Outcome::Failed | Outcome::Superseded))
        {
            let down = matches!(state_of(a), AgentState::Failed | AgentState::Crashed);
            self.outcome = if self.effect != Effect::Delete && down && a.bundle_hash == bundle {
                Some(Outcome::Failed)
            } else {
                was
            };
        }
    }

    /// The evidence of one upsert, with `bundle` the applied bundle's hash.
    fn judge(&mut self, a: &Agent, bundle: &str) {
        let state = state_of(a);
        if self.effect == Effect::Delete {
            if state == AgentState::Deleted {
                self.outcome = Some(Outcome::Settled);
            }
            return;
        }
        // Only a removal ends in DELETED; DELETING is a normal step of a recreate.
        if state == AgentState::Deleted {
            self.outcome = Some(Outcome::Superseded);
            return;
        }
        if a.bundle_hash != bundle {
            if self.old_bundle.as_deref() == Some(a.bundle_hash.as_str()) {
                // Before the commit: a recovery here only moves the baseline.
                self.generation = a.generation;
                self.policy_version = a.policy_version;
            } else {
                self.outcome = Some(Outcome::Superseded);
            }
            return;
        }
        if state == AgentState::Stopped && a.stop_scope != i32::from(StopScope::Unspecified) {
            self.outcome = Some(Outcome::Settled);
            return;
        }
        // A failure needs a moved counter, so an older generation's failure that never
        // settled does not count; success needs the live sandbox on the applied intent.
        let moved = match self.effect {
            Effect::Create => a.generation >= 1,
            Effect::Recreate => a.generation > self.generation,
            Effect::Update | Effect::Delete => {
                a.policy_version > self.policy_version || a.generation > self.generation
            }
        };
        self.outcome = match state {
            AgentState::Running | AgentState::Stopped | AgentState::Completed if deployed(a) => {
                Some(Outcome::Settled)
            }
            AgentState::Failed | AgentState::Crashed if moved => Some(Outcome::Failed),
            _ => None,
        };
    }

    /// Whether `a` is this target's agent; a CREATE takes the first new id with its name.
    fn claims(&mut self, a: &Agent, before: &HashMap<String, Agent>) -> bool {
        if !self.open() || self.project != a.project_name || self.name != a.name {
            return false;
        }
        match &self.id {
            Some(id) => *id == a.id,
            None if self.effect == Effect::Create && before.contains_key(&a.id) => false,
            None => {
                self.id = Some(a.id.clone());
                true
            }
        }
    }
}

fn state_of(a: &Agent) -> AgentState {
    AgentState::try_from(a.state).unwrap_or(AgentState::Unspecified)
}

/// The live sandbox runs the desired intent. An empty `deployed_intent_hash` is no live
/// sandbox, or a daemon older than SPA-353: not settled.
fn deployed(a: &Agent) -> bool {
    !a.intent_hash.is_empty() && a.deployed_intent_hash == a.intent_hash
}

fn targets(done: &ApplyBundleResponse, before: &HashMap<String, Agent>) -> Vec<Target> {
    let changes = done
        .diff
        .as_ref()
        .map(|d| d.agents.as_slice())
        .unwrap_or_default();
    let mut out = Vec::new();
    for c in changes {
        let effect = match RuntimeEffect::try_from(c.effect) {
            Ok(RuntimeEffect::Create) => Effect::Create,
            Ok(RuntimeEffect::Recreate) => Effect::Recreate,
            Ok(RuntimeEffect::UpdateInPlace) => Effect::Update,
            Ok(RuntimeEffect::Delete) => Effect::Delete,
            _ => continue,
        };
        let old = (effect != Effect::Create)
            .then(|| {
                before
                    .values()
                    .find(|a| a.project_name == c.project && a.name == c.name)
            })
            .flatten();
        out.push(Target {
            name: c.name.clone(),
            project: c.project.clone(),
            effect,
            id: old.map(|a| a.id.clone()),
            old_bundle: old.map(|a| a.bundle_hash.clone()),
            generation: old.map_or(0, |a| a.generation),
            policy_version: old.map_or(0, |a| a.policy_version),
            outcome: None,
        });
    }
    out
}

/// `--wait`: reads the watch opened before the apply until every changed agent settled,
/// failed or was taken over by a later apply. A broken stream ends the wait; it never resumes.
pub(super) async fn wait_settled(
    conn: &mut Conn,
    mut stream: Streaming<fort_proto::v1::WatchAgentsResponse>,
    before: &[Agent],
    done: &ApplyBundleResponse,
    timeout: Duration,
) -> Result<(), CliError> {
    let before: HashMap<String, Agent> = before.iter().map(|a| (a.id.clone(), a.clone())).collect();
    let mut targets = targets(done, &before);
    let bundle = done.bundle_hash.as_str();
    let follow = async {
        while targets.iter().any(|t| t.outcome.is_none()) {
            match next_event(&mut stream).await? {
                Event::Upsert(a) => {
                    for t in targets.iter_mut().filter(|t| t.open()) {
                        if t.claims(&a, &before) {
                            t.observe(&a, bundle);
                        }
                    }
                }
                Event::RemovedAgentId(id) => gone(conn, &mut targets, &id).await?,
                Event::SnapshotEnd(_) | Event::Heartbeat(_) => {}
            }
        }
        Ok::<(), CliError>(())
    };
    let followed = tokio::time::timeout(timeout, follow).await;
    let timed_out = followed.is_err();
    followed.unwrap_or(Ok(()))?;
    let list = |o: Option<Outcome>| {
        let names: Vec<String> = targets
            .iter()
            .filter(|t| t.outcome == o)
            .map(Target::label)
            .collect();
        names.join(", ")
    };
    // design/06 §4: name every failed agent, also when the wait timed out.
    let mut why = Vec::new();
    for (o, text) in [
        (None, "timed out waiting for"),
        (Some(Outcome::Failed), "failed:"),
        (Some(Outcome::Superseded), "superseded by a later apply:"),
    ] {
        let names = list(o);
        if !names.is_empty() && (o.is_some() || timed_out) {
            why.push(format!("{text} {names}"));
        }
    }
    if why.is_empty() {
        Ok(())
    } else {
        Err(failed(exit::ERROR, why.join("; ")))
    }
}

/// `removed_agent_id`: it left the filter or the caller's authorisation, so `GetAgent` says
/// whether it was deleted.
async fn gone(conn: &mut Conn, targets: &mut [Target], id: &str) -> Result<(), CliError> {
    let Some(t) = targets
        .iter_mut()
        .find(|t| t.open() && t.id.as_deref() == Some(id))
    else {
        return Ok(());
    };
    let msg = GetAgentRequest {
        agent_id: id.to_owned(),
    };
    let got = conn
        .unary(msg, |ch, req| async move {
            AgentServiceClient::new(ch).get_agent(req).await
        })
        .await;
    let deleted = match got {
        Ok(r) => r
            .agent
            .is_some_and(|a| a.state == i32::from(AgentState::Deleted)),
        Err(CliError::Rpc {
            code: Code::NotFound,
            ..
        }) => true,
        Err(e) => return Err(e),
    };
    if deleted {
        t.outcome = Some(if t.effect == Effect::Delete {
            Outcome::Settled
        } else {
            Outcome::Superseded
        });
    }
    Ok(())
}
