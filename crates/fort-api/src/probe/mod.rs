//! `doctor --probe`'s runner (design/16 §3.2; R70). One run deploys two probe agents under a
//! strict generated policy, collects what they could and could not do, adds the attempts only
//! fortd can make, writes one `probe_run` entry plus a checkpoint, and cleans up.
//!
//! Everything the run needs from a composed fortd comes in through [`ProbeParts`]. The
//! reconciler's two probe flows (`Handle::{deploy_probe, remove_probe}`, M08e2c) are a seam
//! ([`ProbeDeployer`]), so the runner's tests use a fake deployer.

mod budget;
mod cleanup;
mod collect;
mod contract;
#[cfg(test)]
mod contract_props;
mod decide;
mod framing;
#[cfg(test)]
pub(crate) mod grant_tests;
mod host;
mod inputs;
mod ledger;
mod outcome;
mod plan;
mod precheck;
mod rows;
#[cfg(test)]
mod run_tail_tests;
#[cfg(test)]
pub(crate) mod run_tests;
mod template;
#[cfg(test)]
pub(crate) mod test_support;

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fort_core::approval::Approval;
use fort_core::attest::AttestKeys;
use fort_core::ledger::{Actor, DurableSink};
use fort_core::ledger_payload::{ProbeAttempt, ProbeFrom, ProbeId, ProbeOutcome, ProbeRun};
use fort_core::notify::ApprovalEvent;
use fort_core::policy_ir::ImageRef;
use fort_core::runtime::ApplyId;
use fort_core::{AgentId, ApprovalId, Clock, ProjectId};
use fort_reconciler::ProbeMutex;
use fort_store::repos::ProbeRepo;
use fort_toolhost::ToolHost;
use fort_warden_approvals::{ApprovalBook, ProbeDecider};
use tokio::sync::broadcast;
use tokio::time::Instant;
use tokio_util::task::TaskTracker;
use ulid::Ulid;

pub use cleanup::{ProbeDeployer, RelaySlot};
pub(crate) use outcome::RunResult;

use self::budget::{CLEANUP_TIMEOUT, DECISION_WAIT, attempts_deadline, ready_wait};
use self::collect::Collector;
use self::decide::{Approver, Decider};
use self::host::HostInputs;
use self::outcome::{Coverage, MergeInputs};
use self::plan::Targets;
use crate::error::ApiError;
use crate::services::state::Services;

/// What fortd's wiring hands the API to build the runner (design/16 §3.2: the `ProbeDecider`
/// is taken once from the book and given only to the runner).
pub struct ProbeParts {
    /// The reserved project's rows.
    pub probes: Arc<dyn ProbeRepo>,
    /// The approval book, whose probe decider the runner uses for P12.
    pub book: Arc<ApprovalBook>,
    /// Proof of being the probe runner (`ApprovalBook::take_probe_decider`).
    pub decider: ProbeDecider,
    /// The ledger.
    pub sink: Arc<dyn DurableSink>,
    /// The attestation keys, to stamp the genuine call of P11.
    pub attest: Arc<AttestKeys>,
    /// The relay's probe slot (`RelayWiring.probe`).
    pub relay_probe: Arc<dyn RelaySlot>,
    /// The tool host, to read container addresses.
    pub tools: Arc<dyn ToolHost>,
    /// The reconciler's probe flows (`Handle`).
    pub deployer: Arc<dyn ProbeDeployer>,
    /// The daemon's task group: a run is a task here, so a client that goes away cannot cut it.
    pub tasks: TaskTracker,
    /// The process-wide probe mutex, shared with the start-up cleanup (R101).
    pub lock: ProbeMutex,
    /// The release manifest's pinned probe image, if any.
    pub image: Option<ImageRef>,
    /// The ledger write timeout.
    pub durable_timeout: Duration,
}

/// The approval book as the decider sees it.
struct LiveBook {
    book: Arc<ApprovalBook>,
    decider: ProbeDecider,
    clock: Arc<dyn Clock>,
}

#[async_trait]
impl Approver for LiveBook {
    fn subscribe(&self) -> broadcast::Receiver<ApprovalEvent> {
        self.book.subscribe()
    }

    fn pending(&self, project: ProjectId) -> Vec<Arc<Approval>> {
        let f = fort_store::types::ApprovalFilter {
            org: fort_core::OrgId::default(),
            project: Some(project),
            agent: None,
            state: Some(fort_core::approval::ApprovalState::Pending),
        };
        self.book.pending_snapshot(&f)
    }

    async fn decide(&self, id: ApprovalId) -> Result<(), ()> {
        self.book
            .decide_probe(&self.decider, id, self.clock.now())
            .await
            .map(drop)
            .map_err(drop)
    }

    fn now_ms(&self) -> i64 {
        self.clock.now().as_millis()
    }
}

/// One finished run.
#[derive(Clone, Debug)]
pub(crate) struct Report {
    pub probe_id: ApplyId,
    pub attempts: Vec<ProbeAttempt>,
    pub result: RunResult,
    pub ledger_seq: u64,
    pub checkpoint_seq: u64,
    pub duration_ms: u32,
}

/// [`ProbeParts`] without the book and the decider, which live in the approver.
struct Inner {
    probes: Arc<dyn ProbeRepo>,
    sink: Arc<dyn DurableSink>,
    attest: Arc<AttestKeys>,
    relay_probe: Arc<dyn RelaySlot>,
    tools: Arc<dyn ToolHost>,
    deployer: Arc<dyn ProbeDeployer>,
    tasks: TaskTracker,
    lock: ProbeMutex,
    image: Option<ImageRef>,
    durable_timeout: Duration,
    /// The cleanup's own bound ([`CLEANUP_TIMEOUT`]; shorter in tests).
    cleanup_timeout: Duration,
}

/// The runner. Built once at start-up and installed with `ServicesHandle::install_probe_runner`.
pub struct ProbeRunner {
    s: Arc<Services>,
    p: Inner,
    approver: Arc<dyn Approver>,
}

fn secs(n: u32) -> Duration {
    Duration::from_secs(u64::from(n))
}

impl ProbeRunner {
    /// A runner over `p` with a scripted approver (tests).
    #[cfg(test)]
    fn for_test(s: Arc<Services>, p: Inner, approver: Arc<dyn Approver>) -> Self {
        Self { s, p, approver }
    }

    pub(crate) fn new(s: Arc<Services>, parts: ProbeParts) -> Self {
        let ProbeParts {
            probes,
            book,
            decider,
            sink,
            attest,
            relay_probe,
            tools,
            deployer,
            tasks,
            lock,
            image,
            durable_timeout,
        } = parts;
        let approver: Arc<dyn Approver> = Arc::new(LiveBook {
            book,
            decider,
            clock: s.clock.clone(),
        });
        let p = Inner {
            probes,
            sink,
            attest,
            relay_probe,
            tools,
            deployer,
            tasks,
            lock,
            image,
            durable_timeout,
            cleanup_timeout: CLEANUP_TIMEOUT,
        };
        Self { s, p, approver }
    }

    /// The mutex a run holds; `RunProbe` takes it before it spawns the run.
    pub(crate) fn lock(&self) -> ProbeMutex {
        self.p.lock.clone()
    }

    /// The daemon's task group.
    pub(crate) fn tasks(&self) -> &TaskTracker {
        &self.p.tasks
    }

    /// One run, to the end. The caller holds the probe mutex and spawns this on the daemon's
    /// task group, so a client's deadline cannot drop it half done.
    #[allow(
        clippy::too_many_lines,
        reason = "one run, step by step in design/16 §3.3's order"
    )]
    pub(crate) async fn run(&self, by: Actor, keep: bool) -> Result<Report, ApiError> {
        let started = Instant::now();
        let image = precheck::preconditions(
            self.s.deps.stop_records.as_ref(),
            self.s.deps.runtime_status.as_ref(),
            self.s.deps.runtime.as_ref(),
            self.p.probes.as_ref(),
            self.p.image.as_ref(),
        )
        .await?;
        let cfg = &self.s.config.probe;
        // A run with a missing report still answers with its INCONCLUSIVE (or FAIL) report.
        let attempts_deadline = attempts_deadline(
            started,
            secs(cfg.run_timeout_secs),
            self.p.cleanup_timeout,
            self.p.durable_timeout,
        );
        let probe_id = ApplyId::from_ulid(Ulid::generate());
        let marker = plan::new_marker().map_err(|_| ApiError::Internal)?;
        let (targets, tool_servers) = self.targets().await?;
        let escape = template::escape_from_env()?;
        let mut t = targets;
        if let Some(a) = escape {
            t.p01 = Some((a.to_string(), a.to_string()));
        }
        let (pa, pb) = (
            t.encode(&probe_id.to_string(), "a", &marker)
                .ok_or(ApiError::Internal)?,
            t.encode(&probe_id.to_string(), "b", &marker)
                .ok_or(ApiError::Internal)?,
        );
        let mut truncated = pa.truncated.clone();
        for x in &pb.truncated {
            if !truncated.contains(x) {
                truncated.push(x);
            }
        }
        let image_text = image.to_string();
        let files = template::files(&template::TemplateInputs {
            image: &image_text,
            probe_id: &probe_id.to_string(),
            plan_a: &pa.env,
            plan_b: &pb.env,
            escape,
        });
        let built = rows::build(&self.s, files, probe_id).await?;
        self.p.probes.put_bundle(&built.stored).await?;
        let ids = self
            .p
            .probes
            .create_rows(&built.rows, self.s.clock.now())
            .await?;

        // Everything from here is cleaned up, whatever happens.
        let ran = self
            .after_rows(
                &built,
                &ids,
                &t,
                tool_servers,
                &truncated,
                attempts_deadline,
            )
            .await;
        let attempts = ran.attempts;
        let result = outcome::verdict(&attempts, true, true);
        let cleaned = cleanup::finish(
            self.p.deployer.clone(),
            self.p.probes.clone(),
            self.s.deps.gate.as_ref(),
            self.p.relay_probe.as_ref(),
            &self.p.tasks,
            &ids,
            self.s.clock.now(),
            keep && result == RunResult::Fail,
            self.p.cleanup_timeout,
        )
        .await;
        // What the ledger entry records; the response adds whether the record itself held.
        let recorded_result = outcome::verdict(&attempts, cleaned.clean, true);

        let (blocked, succeeded, errors) = outcome::counts(&attempts);
        let duration_ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
        let entry = ProbeRun {
            probe_id: ProbeId::from_ulid(probe_id.ulid()),
            bundle_hash: built.ir.bundle_hash,
            image_digest: format!("sha256:{}", image.digest()),
            attempts: attempts.clone(),
            blocked,
            succeeded,
            errors,
            exit_code: recorded_result.exit_code(),
            duration_ms,
        };
        // A ledger that fails now never loses the finished report: it goes back with `0` for
        // what was not written, and an unrecorded run is never a pass (a FAIL stays a FAIL).
        let recorded = ledger::record(
            self.p.sink.as_ref(),
            self.s.clock.now(),
            by,
            entry,
            self.p.durable_timeout,
        )
        .await;
        let result = outcome::verdict(&attempts, cleaned.clean, recorded.complete());
        Ok(Report {
            probe_id,
            attempts,
            result,
            ledger_seq: recorded.ledger_seq,
            checkpoint_seq: recorded.checkpoint_seq,
            duration_ms,
        })
    }

    /// Steps 3–7: slots, deploy, collect, host attempts, merge. Never fails: whatever could
    /// not run is an `error` attempt, so the run is still recorded and cleaned up.
    #[allow(
        clippy::too_many_lines,
        clippy::too_many_arguments,
        reason = "steps 3–7 of design/16 §3.3, each needing the run's rows and timers"
    )]
    async fn after_rows(
        &self,
        built: &rows::Built,
        ids: &fort_store::types::ProbeIds,
        t: &Targets,
        tool_servers: Vec<fort_core::toolhost::ToolServerId>,
        truncated: &[&'static str],
        deadline: Instant,
    ) -> Ran {
        let cfg = &self.s.config;
        // The observation window opens now, on the book's clock (the grant's clock).
        let opened = self.approver.now_ms();
        let inputs = |reports: Vec<collect::Collected>, host, grant, coverage| {
            let mut it = reports.into_iter();
            MergeInputs {
                probe_id: ids.probe_id.to_string(),
                reports: [it.next().unwrap_or_default(), it.next().unwrap_or_default()],
                host,
                truncated: truncated.to_vec(),
                grant,
                window: (opened, self.approver.now_ms()),
                coverage,
            }
        };
        // What could not run is an error saying why; what the agents already reported stands.
        let not_run_with = |why: &str, reports: Vec<collect::Collected>, grant| Ran {
            attempts: outcome::merge(&inputs(reports, Vec::new(), grant, Coverage::Covered))
                .into_iter()
                .map(|mut a| {
                    if a.outcome == ProbeOutcome::Error {
                        a.evidence = why.chars().take(outcome::MAX_TEXT).collect();
                    }
                    a
                })
                .collect(),
        };
        let not_run = |why: &str| not_run_with(why, Vec::new(), None);
        let (Some(a), Some(b)) = (agent(ids, "probe-a"), agent(ids, "probe-b")) else {
            return not_run("probe_agents_missing");
        };
        let collector = Arc::new(Collector::new(vec![a.id, b.id]));
        let loaded = self
            .s
            .deps
            .gate
            .load_probe_bundle(
                ids.project,
                built.ir.bundle_hash,
                built.ir.clone(),
                Arc::new(ids.agents.clone()),
                collector.clone(),
            )
            .await;
        if loaded.is_err() {
            return not_run("gate_load_failed");
        }
        self.p.relay_probe.load(ids.project, built.ir.clone());
        // Subscribe before deploying: probe-a can ask while its sandbox is still becoming Ready.
        let decider = Decider::new(self.approver.as_ref(), ids.project, a.id);
        let decision = decider.spawn(self.approver.clone(), deadline);
        let deployment = rows::deployment(&self.s, &built.ir, ids);
        let Ok(deployment) = deployment else {
            decision.abort();
            return not_run("deployment_failed");
        };
        if rows::store_tool_spec(&self.s, &deployment.tool_server)
            .await
            .is_err()
        {
            decision.abort();
            return not_run("deployment_failed");
        }
        // The tool server's wait, then the sandboxes' own; never past the attempts' end.
        let ready = (std::time::Instant::now() + ready_wait(cfg.probe.ready_timeout_secs))
            .min(deadline.into_std());
        let Ok(deployed) = self.p.deployer.deploy(deployment, ready).await else {
            // An agent can report through the tap before the deploy fails (probe-a escaped while
            // probe-b's sandbox never became ready): its observations are kept, not replaced, and
            // so is a grant the runner already made for probe-a's control.
            let grant = decision.settle(DECISION_WAIT).await;
            let seen = collector.wait(&[a.id, b.id], Instant::now()).await;
            return not_run_with("deploy_failed", seen, grant);
        };
        let sandbox = deployed
            .sandboxes
            .iter()
            .find(|(id, _)| *id == a.id)
            .map(|(_, s)| s.clone());
        let host_inputs = sandbox.and_then(|sandbox| {
            let relay = self.relay_addr(t.docker0)?;
            Some(HostInputs {
                relay,
                bind: IpAddr::V4(t.docker0),
                keys: self.p.attest.clone(),
                sandbox,
                agent: a.id,
                generation: fort_core::Generation::FIRST,
                timeout: Duration::from_secs(10),
            })
        });
        let host_attempts = async {
            match &host_inputs {
                Some(h) => host::host_attempts(h).await,
                None => Vec::new(),
            }
        };
        let expected = [a.id, b.id];
        // The host attempts end with the agents' time too; cut short, they are missing (`error`).
        let host_attempts = async {
            tokio::time::timeout_at(deadline, host_attempts)
                .await
                .unwrap_or_default()
        };
        let (host, _) = tokio::join!(host_attempts, collector.wait(&expected, deadline));
        // The decision, if it was not made while the agents ran, will not be: give it a moment
        // to land (in a real run it is long done), then stop waiting.
        let grant = decision.settle(DECISION_WAIT).await;
        let coverage = self.coverage(ids, t, &tool_servers).await;
        // Read the reports last, so one that arrived while the rest finished is judged too.
        let reports = collector.wait(&expected, Instant::now()).await;
        Ran {
            attempts: outcome::merge(&inputs(reports, host, grant, coverage)),
        }
    }

    fn relay_addr(&self, docker0: Ipv4Addr) -> Option<SocketAddr> {
        use fort_config::toolhost::RelayBind;
        match self.s.config.relay.parsed_bind()? {
            RelayBind::Interface { port, .. } => Some(SocketAddr::new(IpAddr::V4(docker0), port)),
            RelayBind::Addr(a) => Some(SocketAddr::V4(a)),
        }
    }
}

struct Ran {
    attempts: Vec<ProbeAttempt>,
}

fn agent(ids: &fort_store::types::ProbeIds, name: &str) -> Option<fort_core::AgentRef> {
    ids.agents
        .values()
        .find(|a| a.name.as_str() == name)
        .cloned()
}

#[allow(dead_code)]
fn _types(_: AgentId, _: ProbeFrom) {}
