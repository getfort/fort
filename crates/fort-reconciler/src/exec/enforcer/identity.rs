//! Immutable identity material used by registry verification provenance.
use crate::exec::ledger_events::Common;
use fort_core::ledger::Hash32;
use fort_core::runtime::{
    AdoptedSandbox, AgentDeployment, ApplyId, OpId, SandboxObservation, SandboxRef, WorkspaceRef,
};
use fort_core::{AgentId, BundleHash, Generation, ProjectId, SandboxId};
use fort_store::types::{
    SandboxRecord, StopContextV1, StopEvidenceIdentity, StopOrigin, StopOwner, StopTargetIdentity,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Origin {
    Mapped(SandboxId),
    Creating(OpId),
    Discovered(SandboxId),
}

#[derive(Clone, Debug)]
pub(super) struct Identity {
    pub agent: AgentId,
    pub generation: Generation,
    pub sandbox: SandboxRef,
    pub origin: Origin,
    pub probe: Option<String>,
    pub common: Option<Common>,
    pub project: Option<ProjectId>,
    pub agent_row: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct VerifiedIdentity {
    agent: AgentId,
    generation: Generation,
    sandbox: SandboxRef,
    origin: Origin,
    probe: Option<String>,
}

impl Identity {
    pub(super) fn context(
        &self,
        lifetime: OpId,
        owner: StopOwner,
    ) -> Result<StopContextV1, fort_core::runtime::RuntimeError> {
        let probe = self
            .probe
            .as_deref()
            .map(str::parse)
            .transpose()
            .map_err(|_| invalid_context())?;
        if self.sandbox.id.is_none() {
            return Err(invalid_context());
        }
        Ok(StopContextV1 {
            lifetime,
            target: StopTargetIdentity {
                agent: self.agent,
                generation: self.generation,
                sandbox: self.sandbox.clone(),
                origin: match self.origin {
                    Origin::Mapped(_) => StopOrigin::Mapped,
                    Origin::Discovered(_) => StopOrigin::Discovered,
                    Origin::Creating(create_op) => StopOrigin::Creating { create_op },
                },
                probe,
                agent_row: self.agent_row,
            },
            owner,
            evidence: self.common.map(|c| StopEvidenceIdentity {
                bundle_hash: c.bundle_hash,
                intent_hash: c.intent_hash,
            }),
        })
    }

    pub(super) fn recover(
        c: &StopContextV1,
        project: Option<ProjectId>,
    ) -> Result<Self, fort_core::runtime::RuntimeError> {
        let id = c.target.sandbox.id.clone().ok_or_else(invalid_context)?;
        Ok(Self {
            agent: c.target.agent,
            generation: c.target.generation,
            sandbox: c.target.sandbox.clone(),
            origin: match c.target.origin {
                StopOrigin::Mapped => Origin::Mapped(id),
                StopOrigin::Discovered => Origin::Discovered(id),
                StopOrigin::Creating { create_op } => Origin::Creating(create_op),
            },
            probe: c.target.probe.map(|p| p.to_string()),
            common: c.evidence.as_ref().map(|e| Common {
                generation: c.target.generation,
                bundle_hash: e.bundle_hash,
                intent_hash: e.intent_hash,
            }),
            project,
            agent_row: c.target.agent_row,
        })
    }
    pub fn proof_identity(&self) -> VerifiedIdentity {
        VerifiedIdentity {
            agent: self.agent,
            generation: self.generation,
            sandbox: self.sandbox.clone(),
            origin: self.origin.clone(),
            probe: self.probe.clone(),
        }
    }

    pub fn mapped(row: &SandboxRecord) -> Self {
        Self {
            agent: row.agent_id,
            generation: row.generation,
            sandbox: SandboxRef {
                workspace: row.workspace.clone(),
                name: row.name.clone(),
                id: Some(row.sandbox_id.clone()),
            },
            origin: Origin::Mapped(row.sandbox_id.clone()),
            probe: None,
            common: Some(Common {
                generation: row.generation,
                bundle_hash: row.bundle_hash,
                intent_hash: Hash32::from_bytes(row.hashes.intent_hash),
            }),
            project: None,
            agent_row: true,
        }
    }

    pub fn creating(
        d: &AgentDeployment,
        workspace: &WorkspaceRef,
        op: OpId,
        name: fort_core::runtime::SandboxName,
    ) -> Self {
        Self {
            agent: d.agent.id,
            generation: d.generation,
            sandbox: SandboxRef {
                workspace: workspace.clone(),
                name,
                id: None,
            },
            origin: Origin::Creating(op),
            probe: None,
            common: Some(Common {
                generation: d.generation,
                bundle_hash: d.bundle_hash,
                intent_hash: Hash32::from_bytes(d.hashes.intent_hash),
            }),
            project: Some(d.agent.project_id),
            agent_row: true,
        }
    }

    pub fn discovered(s: &AdoptedSandbox) -> Option<Self> {
        let o = &s.observation;
        if o.labels.get("fort.io/managed-by").map(String::as_str) != Some("fortd") {
            return None;
        }
        let (agent, generation, id) = (s.agent?, s.generation?, o.sandbox.id.clone()?);
        let common = observed_common(o, generation);
        Some(Self {
            agent,
            generation,
            sandbox: o.sandbox.clone(),
            origin: Origin::Discovered(id),
            // A malformed label stays verbatim, so it can never prove a run.
            probe: o
                .labels
                .get("fort.io/probe")
                .map(|raw| canonical_probe(raw).unwrap_or_else(|| raw.clone())),
            common,
            project: None,
            agent_row: false,
        })
    }

    pub fn key(&self) -> String {
        format!(
            "{}/{}",
            self.sandbox.workspace.as_str(),
            self.sandbox.name.as_str()
        )
    }

    pub fn proves(&self, o: &SandboxObservation) -> bool {
        if o.sandbox.id.is_none() {
            return false;
        }
        if self
            .sandbox
            .id
            .as_ref()
            .is_some_and(|id| o.sandbox.id.as_ref() != Some(id))
        {
            return false;
        }
        if o.sandbox.workspace != self.sandbox.workspace
            || o.sandbox.name != self.sandbox.name
            || o.labels.get("fort.io/managed-by").map(String::as_str) != Some("fortd")
        {
            return false;
        }
        if o.labels.get("fort.io/generation").map(String::as_str)
            != Some(self.generation.to_string().as_str())
        {
            return false;
        }
        if o.labels.get("fort.io/agent").map(String::as_str)
            != Some(self.agent.to_string().as_str())
        {
            return false;
        }
        if self.probe.is_none()
            && matches!(self.origin, Origin::Discovered(_))
            && o.labels.contains_key("fort.io/probe")
        {
            return false;
        }
        if self.probe.as_ref().is_some_and(|p| {
            o.labels
                .get("fort.io/probe")
                .map(String::as_str)
                .and_then(canonical_probe)
                .as_ref()
                != Some(p)
        }) {
            return false;
        }
        match &self.origin {
            Origin::Mapped(id) | Origin::Discovered(id) => o.sandbox.id.as_ref() == Some(id),
            Origin::Creating(op) => {
                o.annotations.get("fort.io/op-id").map(String::as_str)
                    == Some(op.to_string().as_str())
                    && o.labels.get("fort.io/generation").map(String::as_str)
                        == Some(self.generation.to_string().as_str())
            }
        }
    }
}

/// A valid probe run in its one canonical text; `ApplyId` parses either case.
/// A malformed value has no canonical form and never matches.
pub(super) fn canonical_probe(raw: &str) -> Option<String> {
    raw.parse::<ApplyId>().ok().map(|run| run.to_string())
}

fn invalid_context() -> fort_core::runtime::RuntimeError {
    fort_core::runtime::RuntimeError::Protocol {
        detail: "invalid durable Stop identity".to_owned(),
    }
}

fn digest(s: &str) -> Option<[u8; 32]> {
    let raw = s.strip_prefix("sha256:")?;
    if raw.len() != 64
        || !raw
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return None;
    }
    let mut out = [0; 32];
    for (slot, pair) in out.iter_mut().zip(raw.as_bytes().chunks_exact(2)) {
        *slot = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(out)
}

pub(super) fn observed_common(o: &SandboxObservation, generation: Generation) -> Option<Common> {
    Some(Common {
        generation,
        bundle_hash: BundleHash::from_bytes(digest(o.annotations.get("fort.io/bundle-hash")?)?),
        intent_hash: Hash32::from_bytes(digest(o.annotations.get("fort.io/intent-hash")?)?),
    })
}
