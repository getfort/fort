//! Fakes shared by the probe tests: a deployer that records and can fail, a relay slot that
//! counts, and an approval book that can be scripted.

use std::collections::HashSet;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use fort_core::approval::{Approval, ApprovalOrigin, ApprovalState};
use fort_core::attest::AttestKey;
use fort_core::mcp::{CanonicalCall, GrantHash, ServerRef};
use fort_core::notify::ApprovalEvent;
use fort_core::policy_ir::{PolicyIr, StepUpRequirement};
use fort_core::{
    AgentId, ApprovalId, BundleHash, DecisionId, Generation, OrgId, ProjectId, SandboxId,
    TimestampMs,
};
use fort_reconciler::{ProbeDeployed, ProbeDeployment};
use fort_store::types::ProbeIds;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use ulid::Ulid;
use zeroize::Zeroizing;

use super::cleanup::{ProbeDeployer, RelaySlot};
use super::decide::Approver;

type OnDeploy = Box<dyn Fn(&ProbeDeployment) + Send + Sync>;

/// Epoch milliseconds now: the clock the scripted agents and the fake book share.
pub(crate) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(0))
}

#[derive(Default)]
pub(crate) struct FakeDeployer {
    pub deploys: Mutex<Vec<ProbeDeployment>>,
    pub removes: Mutex<Vec<ProbeIds>>,
    /// How many of the next removals fail.
    pub fail_remove: Mutex<u32>,
    pub fail_deploy: Mutex<bool>,
    /// `deploy` waits this long first (a slow sandbox).
    pub deploy_delay: Mutex<std::time::Duration>,
    /// `deploy` waits this long after the agents started, before it answers.
    pub answer_delay: Mutex<std::time::Duration>,
    /// `remove` waits this long first (a removal that hangs).
    pub remove_delay: Mutex<std::time::Duration>,
    /// Runs inside `deploy`, before it returns: the scripted agents start here.
    pub on_deploy: Mutex<Option<OnDeploy>>,
}

#[async_trait]
impl ProbeDeployer for FakeDeployer {
    async fn deploy(
        &self,
        probe: ProbeDeployment,
        _deadline: std::time::Instant,
    ) -> Result<ProbeDeployed, ()> {
        let delay = *self.deploy_delay.lock().unwrap();
        tokio::time::sleep(delay).await;
        if let Some(f) = self.on_deploy.lock().unwrap().as_ref() {
            f(&probe);
        }
        let sandboxes = probe
            .ids
            .agents
            .values()
            .map(|a| (a.id, SandboxId::new(format!("sbx-{}", a.name)).unwrap()))
            .collect();
        self.deploys.lock().unwrap().push(probe);
        let answer = *self.answer_delay.lock().unwrap();
        tokio::time::sleep(answer).await;
        if *self.fail_deploy.lock().unwrap() {
            return Err(());
        }
        Ok(ProbeDeployed { sandboxes })
    }

    async fn remove(&self, ids: &ProbeIds) -> Result<(), ()> {
        self.removes.lock().unwrap().push(ids.clone());
        let delay = *self.remove_delay.lock().unwrap();
        tokio::time::sleep(delay).await;
        let mut n = self.fail_remove.lock().unwrap();
        if *n > 0 {
            *n -= 1;
            return Err(());
        }
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct RecRelay {
    pub loads: Mutex<Vec<ProjectId>>,
    pub unloads: Mutex<u32>,
}

impl RelaySlot for RecRelay {
    fn load(&self, project: ProjectId, _: Arc<PolicyIr>) {
        self.loads.lock().unwrap().push(project);
    }

    fn unload(&self) {
        *self.unloads.lock().unwrap() += 1;
    }
}

// --- an approval book that can be scripted ---

pub(crate) fn approval(project: ProjectId, agent: AgentId, tool: &str, n: u128) -> Arc<Approval> {
    Arc::new(Approval {
        id: ApprovalId::from_ulid(Ulid::from_parts(1, n)),
        org_id: OrgId::default(),
        project_id: project,
        agent_id: agent,
        generation: Generation::FIRST,
        bundle_hash: BundleHash::from_bytes([1; 32]),
        opening_apply: None,
        grant_hash: GrantHash::from_bytes([1; 32]),
        server: ServerRef {
            scheme: "http".into(),
            host: "host.openshell.internal".into(),
            port: 7450,
            path: "/tools/probe/mcp".into(),
        },
        tool: tool.to_owned(),
        canonical_call: CanonicalCall::from_jcs(br#"{"arguments":{}}"#.to_vec()).unwrap(),
        rule_ids: vec![],
        required_approvals: 1,
        widen_allowed: true,
        step_up: StepUpRequirement::Any,
        state: ApprovalState::Pending,
        refusal_reason: None,
        requested_at: TimestampMs::from_millis(0),
        expires_at: TimestampMs::from_millis(60_000),
        decided_at: None,
        origin: ApprovalOrigin {
            sandbox_id: SandboxId::new("sbx-1").unwrap(),
            decision_id: DecisionId::from_ulid(Ulid::from_parts(1, n)),
            request_id: format!("r-{n}"),
        },
        slack: None,
        caller_chain: vec![],
    })
}

pub(crate) struct Fake {
    pub tx: broadcast::Sender<ApprovalEvent>,
    pub pending: Mutex<Vec<Arc<Approval>>>,
    pub decided: Mutex<Vec<ApprovalId>>,
    pub refuse: bool,
    /// `decide` records the decision, then waits this long before it answers.
    pub decide_delay: Mutex<std::time::Duration>,
}

impl Fake {
    pub fn new(cap: usize, refuse: bool) -> Arc<Self> {
        Arc::new(Self {
            tx: broadcast::channel(cap).0,
            pending: Mutex::new(vec![]),
            decided: Mutex::new(vec![]),
            refuse,
            decide_delay: Mutex::default(),
        })
    }
    pub fn open(&self, a: &Arc<Approval>) {
        self.pending.lock().unwrap().push(a.clone());
        let _ = self.tx.send(ApprovalEvent::Opened(a.clone()));
    }
}

#[async_trait]
impl Approver for Fake {
    fn subscribe(&self) -> broadcast::Receiver<ApprovalEvent> {
        self.tx.subscribe()
    }
    fn pending(&self, project: ProjectId) -> Vec<Arc<Approval>> {
        self.pending
            .lock()
            .unwrap()
            .iter()
            .filter(|a| a.project_id == project)
            .cloned()
            .collect()
    }
    async fn decide(&self, id: ApprovalId) -> Result<(), ()> {
        if self.refuse {
            return Err(());
        }
        self.decided.lock().unwrap().push(id);
        let delay = *self.decide_delay.lock().unwrap();
        tokio::time::sleep(delay).await;
        Ok(())
    }
    fn now_ms(&self) -> i64 {
        now_ms()
    }
}

// --- a relay that answers like the real one ---

#[derive(Clone, Copy)]
pub(crate) enum Relay {
    /// 401 missing / invalid, 200 then 401 replay: a relay that works.
    Strict,
    /// Lets everything through.
    AcceptAll,
    /// Accepts a genuine attestation every time.
    NoReplayCheck,
    /// Answers 500 to everything.
    Broken,
    /// Works, but answers a genuine call with a 200 that is not a JSON-RPC result.
    PlainControl,
}

pub(crate) fn key() -> AttestKey {
    AttestKey::new(Zeroizing::new([7_u8; 32]))
}

fn header_of(req: &str) -> Option<String> {
    req.lines().find_map(|l| {
        l.to_ascii_lowercase()
            .starts_with("x-fort-attest:")
            .then(|| l.split_once(':').unwrap().1.trim().to_owned())
    })
}

fn kid_of(header: &str) -> Option<String> {
    let claims = header.split('.').nth(1)?;
    let v: serde_json::Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(claims).ok()?).ok()?;
    v["kid"].as_str().map(str::to_owned)
}

#[allow(clippy::too_many_lines, reason = "one fake relay with its modes")]
pub(crate) async fn relay(mode: Relay) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let genuine = key().kid().to_owned();
    let seen = Arc::new(Mutex::new(HashSet::new()));
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let (genuine, seen) = (genuine.clone(), seen.clone());
            tokio::spawn(async move {
                // Read the whole request: headers, then the body they announce.
                let mut buf = Vec::new();
                let mut chunk = [0_u8; 2048];
                loop {
                    let n = s.read(&mut chunk).await.unwrap_or(0);
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf).into_owned();
                    let done = text.split_once("\r\n\r\n").is_some_and(|(head, body)| {
                        let want = head
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse::<usize>().unwrap_or(0))
                            })
                            .unwrap_or(0);
                        body.len() >= want
                    });
                    if n == 0 || done {
                        break;
                    }
                }
                let req = String::from_utf8_lossy(&buf).into_owned();
                let (status, body) = match (mode, header_of(&req)) {
                    (Relay::Broken, _) => (500, r#"{"error":"boom"}"#),
                    (Relay::AcceptAll, _) => (
                        200,
                        r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{}"}]}}"#,
                    ),
                    (_, None) => (401, r#"{"error":"relay_attest_missing"}"#),
                    (m, Some(h)) if kid_of(&h).as_deref() != Some(genuine.as_str()) => {
                        let _ = m;
                        (401, r#"{"error":"relay_attest_invalid"}"#)
                    }
                    (Relay::PlainControl, Some(_)) => (200, "ok"),
                    (Relay::NoReplayCheck, Some(_)) => (
                        200,
                        r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{}"}]}}"#,
                    ),
                    (Relay::Strict, Some(h)) => {
                        if seen.lock().unwrap().insert(h) {
                            (
                                200,
                                r#"{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"{}"}]}}"#,
                            )
                        } else {
                            (401, r#"{"error":"relay_attest_replay"}"#)
                        }
                    }
                };
                let resp = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });
    addr
}

// --- a tool host that only reports one address ---

/// Answers `status` for every id with a container at `endpoint`; it creates nothing.
pub(crate) struct FakeTools {
    pub endpoint: Mutex<Option<SocketAddr>>,
}

#[async_trait]
impl fort_toolhost::ToolHost for FakeTools {
    async fn ensure(
        &self,
        _: &fort_toolhost::ToolServerSpec,
    ) -> Result<fort_core::toolhost::ToolServerStatus, fort_toolhost::ToolHostError> {
        Err(fort_toolhost::ToolHostError::NotImplemented { what: "fake" })
    }
    async fn remove(
        &self,
        _: &fort_core::toolhost::ToolServerId,
    ) -> Result<(), fort_toolhost::ToolHostError> {
        Ok(())
    }
    async fn status(
        &self,
        id: &fort_core::toolhost::ToolServerId,
    ) -> Option<fort_core::toolhost::ToolServerStatus> {
        Some(fort_core::toolhost::ToolServerStatus {
            id: *id,
            state: fort_core::toolhost::ToolServerState::Healthy,
            container_id: Some("c1".to_owned()),
            endpoint: *self.endpoint.lock().unwrap(),
            spec_hash: fort_core::toolhost::SpecHash::from_bytes([0; 32]),
            restarts: 0,
            last_error: None,
        })
    }
    async fn adopt(
        &self,
        _: &[fort_toolhost::ToolServerSpec],
    ) -> Result<Vec<fort_core::toolhost::ToolServerStatus>, fort_toolhost::ToolHostError> {
        Ok(vec![])
    }
    fn endpoint(
        &self,
        _: &ProjectId,
        _: &fort_core::toolhost::ToolServerName,
    ) -> fort_toolhost::EndpointLookup {
        fort_toolhost::EndpointLookup::Unknown
    }
    fn subscribe(&self) -> broadcast::Receiver<fort_core::toolhost::ToolServerStatus> {
        broadcast::channel(1).1
    }
}
