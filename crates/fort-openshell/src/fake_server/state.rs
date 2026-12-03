//! The fake gateway's world: workspaces, sandboxes and their policy revisions, the
//! `request_id` replay table, scripted faults and the recordings. Every rule here is one the
//! M0 spike observed on OpenShell v0.1.5 (the ids in the comments).

use std::collections::{BTreeMap, HashMap, VecDeque};

use sha2::{Digest, Sha256};
use tonic::{Code, Status};

use super::providers::Providers;
use super::watch::Hub;
use super::{InterceptPhase, RecordedRequest, tls};
use crate::pb::openshell::datamodel::v1 as dm;
use crate::pb::openshell::sandbox::v1 as sb;
use crate::pb::openshell::v1;

/// Longest workspace or sandbox name (`MAX_ROUTABLE_NAME_LEN`; L-B4).
const MAX_NAME: usize = 19;

/// One sandbox.
pub(crate) struct Sbx {
    pub id: String,
    pub labels: HashMap<String, String>,
    pub annotations: HashMap<String, String>,
    pub spec: v1::SandboxSpec,
    pub phase: v1::SandboxPhase,
    pub restart_count: u32,
    pub exit_code: Option<i32>,
    pub conditions: Vec<v1::SandboxCondition>,
    pub current_policy_version: u32,
    pub revisions: Vec<v1::SandboxPolicyRevision>,
    pub resource_version: u64,
    pub hub: Hub,
}

impl Sbx {
    pub fn to_pb(&self, workspace: &str, name: &str) -> v1::Sandbox {
        v1::Sandbox {
            metadata: Some(dm::ObjectMeta {
                id: self.id.clone(),
                name: name.to_owned(),
                labels: self.labels.clone(),
                resource_version: self.resource_version,
                annotations: self.annotations.clone(),
                workspace: workspace.to_owned(),
                ..Default::default()
            }),
            spec: Some(self.spec.clone()),
            status: Some(v1::SandboxStatus {
                conditions: self.conditions.clone(),
                phase: self.phase.into(),
                current_policy_version: self.current_policy_version,
                exit_code: self.exit_code,
                restart_count: self.restart_count,
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    /// A change: new resource version, and a snapshot to every watcher.
    pub fn touched(&mut self, workspace: &str, name: &str) {
        self.resource_version = self.resource_version.saturating_add(1);
        let pb = self.to_pb(workspace, name);
        self.hub.snapshot(pb);
    }

    fn latest_policy(&self) -> Option<&sb::SandboxPolicy> {
        self.revisions.last().and_then(|r| r.policy.as_ref())
    }
}

/// Everything the fake knows.
#[derive(Default)]
pub(crate) struct World {
    pub workspaces: BTreeMap<String, HashMap<String, String>>,
    pub sandboxes: BTreeMap<(String, String), Sbx>,
    pub providers: Providers,
    replay: HashMap<String, ([u8; 32], Option<Vec<u8>>)>,
    faults: BTreeMap<String, VecDeque<Status>>,
    pub requests: Vec<RecordedRequest>,
    pub intercepts: Vec<(String, InterceptPhase)>,
    pub info: v1::GetGatewayInfoResponse,
    pub global_policy: Option<v1::SandboxPolicyRevision>,
    /// The global status answers OK with no revision at all (a malformed answer).
    pub global_policy_headless: bool,
    /// The gateway's own extension credential has expired (M0 L-A12): every interceptor-bound
    /// write fails before the interceptor is called; unbound ones still run.
    pub extension_expired: bool,
    /// The `active_version` a global status answers (0, as on the real gateway, unless a test
    /// sets it).
    pub global_active_version: u32,
    next_id: u64,
    /// Makes this server's ids (and so its watch cursor spaces) differ from any other's.
    salt: [u8; 32],
}

/// What `admit` decided about a `request_id`.
pub(crate) enum Admit {
    /// First use, or no id: do the work.
    New,
    /// Seen with the same payload: answer the stored bytes, change nothing (L-G3).
    Replay(Vec<u8>),
}

/// `sha256(rpc ‖ canonical JSON of the request without its request_id)`: map fields are
/// encoded in hash order, so the bytes of two equal requests may differ; the JSON's keys are
/// sorted (the encoded bytes only if the message is unknown to the descriptor set).
pub(crate) fn digest(
    rpc: &str,
    full_name: &str,
    request_without_id: &impl prost::Message,
) -> [u8; 32] {
    let bytes = request_without_id.encode_to_vec();
    let canonical =
        super::json::to_json(full_name, &bytes, false).map(|v| super::json::canonical(&v));
    let mut h = Sha256::new();
    h.update(rpc.as_bytes());
    h.update([0]);
    h.update(canonical.map_or(bytes, String::into_bytes));
    h.finalize().into()
}

pub(crate) fn check_name(name: &str) -> Result<(), Status> {
    let b = name.as_bytes();
    let ok = (1..=MAX_NAME).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        && b.first() != Some(&b'-')
        && b.last() != Some(&b'-');
    ok.then_some(()).ok_or_else(|| {
        Status::invalid_argument(format!(
            "name '{name}' must be a DNS-1123 label of at most {MAX_NAME} characters"
        ))
    })
}

fn check_metadata(
    labels: &HashMap<String, String>,
    annotations: &HashMap<String, String>,
) -> Result<(), Status> {
    let label_ok = |v: &String| {
        v.len() <= 63
            && v.bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"_.-".contains(&c))
    };
    if !labels.values().all(label_ok) {
        return Err(Status::invalid_argument(
            "label value is not a valid label value",
        ));
    }
    let reserved = annotations
        .keys()
        .any(|k| k.starts_with("internal.openshell.ai/"));
    if annotations.len() > 128 || reserved || annotations.values().any(|v| v.len() > 8192) {
        return Err(Status::invalid_argument(
            "annotations are invalid or reserved",
        ));
    }
    Ok(())
}

impl World {
    /// The `request_id` rule (L-G3, and v0.1.5's `grpc/mutation_replay.rs`): a new id is
    /// claimed before it is applied; the same payload again is the stored success, or, while the
    /// claim has none (its apply failed or is still running), `REQUEST_OUTCOME_UNCERTAIN`
    /// (SPA-620); another payload is refused.
    pub fn admit(&mut self, request_id: &str, digest: [u8; 32]) -> Result<Admit, Status> {
        if request_id.is_empty() {
            return Ok(Admit::New);
        }
        match self.replay.get(request_id) {
            None => {
                self.replay.insert(request_id.to_owned(), (digest, None));
                Ok(Admit::New)
            }
            Some((d, Some(bytes))) if *d == digest => Ok(Admit::Replay(bytes.clone())),
            Some((d, None)) if *d == digest => Err(uncertain()),
            Some(_) => Err(mismatch()),
        }
    }

    /// The stored success of `request_id` with this payload, if its claim has one.
    pub fn replayed(&self, request_id: &str, digest: [u8; 32]) -> Option<Vec<u8>> {
        match self.replay.get(request_id) {
            Some((d, Some(bytes))) if *d == digest && !request_id.is_empty() => Some(bytes.clone()),
            _ => None,
        }
    }

    /// Stores a successful answer for replay, resolving the claim.
    pub fn remember(&mut self, request_id: &str, digest: [u8; 32], answer: &impl prost::Message) {
        if !request_id.is_empty() {
            self.replay.insert(
                request_id.to_owned(),
                (digest, Some(answer.encode_to_vec())),
            );
        }
    }

    pub fn script_fault(&mut self, rpc: &str, status: &Status, n: u32) {
        let q = self.faults.entry(rpc.to_owned()).or_default();
        // The details too: a fault can carry the gateway's `ErrorInfo` (SPA-620).
        q.extend((0..n).map(|_| {
            Status::with_details(
                status.code(),
                status.message(),
                status.details().to_vec().into(),
            )
        }));
    }

    pub fn take_fault(&mut self, rpc: &str) -> Option<Status> {
        self.faults.get_mut(rpc).and_then(VecDeque::pop_front)
    }

    /// A world whose ids are unique to this server instance.
    pub fn new() -> Self {
        static SERVERS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SERVERS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let mut h = Sha256::new();
        h.update(n.to_be_bytes());
        h.update(nanos.to_be_bytes());
        h.update(std::process::id().to_be_bytes());
        Self {
            salt: h.finalize().into(),
            ..Self::default()
        }
    }

    pub fn new_id(&mut self) -> String {
        self.next_id = self.next_id.saturating_add(1);
        let hash = Sha256::digest([&self.salt[..], &self.next_id.to_be_bytes()].concat());
        let h = tls::hex(&hash);
        let part = |r: std::ops::Range<usize>| h.get(r).unwrap_or_default().to_owned();
        format!(
            "{}-{}-4{}-8{}-{}",
            part(0..8),
            part(8..12),
            part(13..16),
            part(17..20),
            part(20..32)
        )
    }

    pub fn workspace_exists(&self, ws: &str) -> Result<(), Status> {
        if self.workspaces.contains_key(ws) {
            Ok(())
        } else {
            Err(Status::not_found(format!("workspace '{ws}' not found")))
        }
    }

    pub fn sandbox(&mut self, ws: &str, name: &str) -> Result<&mut Sbx, Status> {
        self.sandboxes
            .get_mut(&(ws.to_owned(), name.to_owned()))
            .ok_or_else(|| Status::not_found(format!("sandbox '{name}' not found")))
    }

    /// `DeleteWorkspace` refuses a workspace that still holds sandboxes (L-B5).
    pub fn delete_workspace(
        &mut self,
        name: &str,
        allow_missing: bool,
    ) -> Result<v1::DeletionOutcome, Status> {
        if !self.workspaces.contains_key(name) {
            return if allow_missing {
                Ok(v1::DeletionOutcome::AlreadyAbsent)
            } else {
                Err(Status::not_found(format!("workspace '{name}' not found")))
            };
        }
        if self.sandboxes.keys().any(|(w, _)| w == name) || self.providers.any_in(name) {
            return Err(Status::failed_precondition(
                "workspace still contains resources: sandbox, sandbox policy",
            ));
        }
        self.workspaces.remove(name);
        Ok(v1::DeletionOutcome::Completed)
    }

    /// `CreateSandbox`: revision 1 exists at once, `PENDING`, with empty provenance; the
    /// create annotations stay on the sandbox's metadata only (L-G1).
    pub fn create_sandbox(
        &mut self,
        ws: &str,
        req: &v1::CreateSandboxRequest,
    ) -> Result<v1::Sandbox, Status> {
        self.workspace_exists(ws)?;
        check_name(&req.name)?;
        check_metadata(&req.labels, &req.annotations)?;
        let key = (ws.to_owned(), req.name.clone());
        if self.sandboxes.contains_key(&key) {
            return Err(Status::already_exists(format!(
                "sandbox '{}' already exists",
                req.name
            )));
        }
        let spec = req.spec.clone().unwrap_or_default();
        let revision = v1::SandboxPolicyRevision {
            version: 1,
            policy_hash: policy_hash(spec.policy.as_ref()),
            status: v1::PolicyStatus::Pending.into(),
            policy: spec.policy.clone(),
            ..Default::default()
        };
        let id = self.new_id();
        let sbx = Sbx {
            hub: Hub::new(&id),
            id,
            labels: req.labels.clone(),
            annotations: req.annotations.clone(),
            spec,
            phase: v1::SandboxPhase::Provisioning,
            restart_count: 0,
            exit_code: None,
            conditions: Vec::new(),
            current_policy_version: 0,
            revisions: vec![revision],
            resource_version: 1,
        };
        let pb = sbx.to_pb(ws, &req.name);
        self.sandboxes.insert(key, sbx);
        Ok(pb)
    }

    /// `UpdateConfig` of one sandbox's policy (L-G1, L-G4).
    pub fn update_config(
        &mut self,
        ws: &str,
        req: &v1::UpdateConfigRequest,
    ) -> Result<v1::UpdateConfigResponse, Status> {
        if req.global {
            return self.update_global_config(req);
        }
        let policy = req
            .policy
            .clone()
            .ok_or_else(|| Status::invalid_argument("policy is required"))?;
        let sbx = self.sandbox(ws, &req.sandbox)?;
        if req.expected_resource_version != 0
            && req.expected_resource_version != sbx.resource_version
        {
            return Err(Status::new(Code::Aborted, "resource version conflict"));
        }
        live_change_allowed(sbx.latest_policy(), &policy)?;
        let version = sbx
            .revisions
            .last()
            .map_or(1, |r| r.version.saturating_add(1));
        for r in &mut sbx.revisions {
            if r.status == i32::from(v1::PolicyStatus::Pending) {
                r.status = v1::PolicyStatus::Superseded.into();
            }
        }
        let provenance: HashMap<String, String> = req
            .annotations
            .iter()
            .filter(|(k, _)| !k.starts_with("internal."))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        sbx.annotations.extend(provenance.clone());
        let hash = policy_hash(Some(&policy));
        sbx.revisions.push(v1::SandboxPolicyRevision {
            version,
            policy_hash: hash.clone(),
            status: v1::PolicyStatus::Pending.into(),
            policy: Some(policy),
            provenance,
            ..Default::default()
        });
        sbx.touched(ws, &req.sandbox);
        Ok(v1::UpdateConfigResponse {
            version,
            policy_hash: hash,
            annotations: sbx.annotations.clone(),
            ..Default::default()
        })
    }
}

/// On a live sandbox, a `process` change and a removed read-write path are refused; added
/// filesystem paths are accepted (and later reported `LOADED` though not enforced) (L-G4).
fn live_change_allowed(
    old: Option<&sb::SandboxPolicy>,
    new: &sb::SandboxPolicy,
) -> Result<(), Status> {
    let Some(old) = old else { return Ok(()) };
    if old.process != new.process {
        return Err(Status::invalid_argument(
            "process policy cannot be changed on a live sandbox (applied at startup)",
        ));
    }
    let kept = new
        .filesystem
        .as_ref()
        .map(|f| f.read_write.as_slice())
        .unwrap_or_default();
    let removed = old
        .filesystem
        .iter()
        .flat_map(|f| &f.read_write)
        .find(|p| !kept.contains(p));
    match removed {
        Some(p) => Err(Status::invalid_argument(format!(
            "filesystem read_write path '{p}' cannot be removed on a live sandbox"
        ))),
        None => Ok(()),
    }
}

/// The gateway's policy hash: `sha256` of the policy's canonical JSON (sorted keys), lowercase
/// hex, so equal policies hash equally whatever order their maps were filled in.
pub(crate) fn policy_hash(policy: Option<&sb::SandboxPolicy>) -> String {
    let bytes = policy
        .map(prost::Message::encode_to_vec)
        .unwrap_or_default();
    let canonical = super::json::to_json("openshell.sandbox.v1.SandboxPolicy", &bytes, false)
        .map(|v| super::json::canonical(&v));
    tls::hex(&Sha256::digest(canonical.map_or(bytes, String::into_bytes)))
}

/// The answer to a `request_id` reused with another payload (L-G3).
fn mismatch() -> Status {
    Status::failed_precondition("request_id was already used with a different payload")
}

/// v0.1.5's answer to a `request_id` claimed and never confirmed (`rpc_error::failed_precondition`
/// with its `ErrorInfo`).
fn uncertain() -> Status {
    let details = tonic_types::ErrorDetails::with_error_info(
        "REQUEST_OUTCOME_UNCERTAIN",
        "openshell.nvidia.com",
        HashMap::new(),
    );
    <Status as tonic_types::StatusExt>::with_error_details(
        tonic::Code::FailedPrecondition,
        "request is admitted but has no confirmed replayable success; reconcile effects before \
         starting a new request",
        details,
    )
}
