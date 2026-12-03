//! Start-up steps 11–14 (design/06 §3.2): every listener binds behind the serve barrier (11),
//! the start facts are made durable (12), the barrier is released (13), the control group's
//! start-up task runs the probe cleanup, the tool adoption and the reconciler (14), and READY=1
//! is sent once that task has settled or [`StartOptions::settle`] has passed (M18d run 10).

use std::fs::File;
use std::sync::Arc;
use std::time::{Duration, Instant};

use fort_api::{Readiness, ServiceTasks};
use fort_authn::SlackVerifier;
use fort_config::DaemonConfig;
use fort_config::install_record::InstallRecord;
use fort_core::ledger::Hash32;
use fort_reconciler::ReconcilerDeps;
use fort_store::sqlite::Db;
use fort_toolhost::relay::ProbeGrants;
use tokio::sync::watch;

use super::build::Built;
use super::bundle;
use super::control::{control, settle};
use super::{EX_CONFIG, Failures, Running, StartFailure, StartOptions, failed, ok, wiring_failed};
use crate::keys::Keys;
use crate::tasks::{self, TimerDeps};
use crate::wiring::console::ConsoleWiring;
use crate::wiring::interceptor::{Interceptor, InterceptorWiring};
use crate::wiring::ledger::{self, LedgerParts, Retention};
use crate::wiring::maintenance::MaintenanceDeps;
use crate::wiring::otlp::OtlpWiring;
use crate::wiring::providers::{GatewayLint, UpkeepWiring};
use crate::wiring::relay::RelayWiring;
use crate::wiring::slack::SlackWiring;
use crate::wiring::slack_stop::SlackStops;
use crate::wiring::store::Stores;
use crate::wiring::tool_adopt::AdoptGate;
use crate::wiring::{self, Deps};

/// How long a durable start-up record may take.
pub(super) const DURABLE: Duration = Duration::from_secs(10);

pub(super) struct Inputs {
    pub(super) cfg: Arc<DaemonConfig>,
    pub(super) opts: StartOptions,
    pub(super) stores: Stores,
    pub(super) keys: Keys,
    pub(super) ledger: LedgerParts,
    pub(super) built: Built,
    pub(super) config_sha256: Hash32,
    pub(super) lock: File,
    pub(super) started: Instant,
}

#[allow(
    clippy::too_many_lines,
    reason = "design/06 §3.2 steps 11–14, in order"
)]
pub(super) async fn serve(i: Inputs) -> Result<Running, StartFailure> {
    let Inputs {
        cfg,
        opts,
        stores,
        keys,
        ledger,
        mut built,
        ..
    } = i;
    let clock = opts.clock.clone();
    // 11. Every listener binds; nothing serves until the barrier is released at step 13. A
    // failure from here drops `barrier_tx`, so whatever is bound closes without serving.
    let (barrier_tx, barrier) = watch::channel(false);
    let enf = &built.groups.enforcement;
    let calls: Arc<dyn fort_core::gate::ToolCallGate> = built.gate.clone();
    let registry: Arc<dyn fort_core::gate::GateRegistry> = built.gate.clone();
    let gate_run = crate::wiring::gate::run(
        &cfg,
        crate::wiring::gate::RunInputs {
            calls,
            registry,
            clock: clock.clone(),
            barrier: &barrier,
            shutdown: enf.token.clone(),
            tasks: &enf.tracker,
            #[cfg(test)]
            jwks_dial: opts.jwks_dial.clone(),
        },
    )
    .map_err(|e| wiring_failed("gate", &e))?;
    // The JWKS cross-check starts once the gateway first answers `info()`, and its signals render on
    // `/metrics` (SPA-467). It only compares, so nothing depends on it.
    built.jwks_metric.set(gate_run.jwks.signals());
    let bg = &built.groups.background;
    let runtime: Arc<dyn fort_core::runtime::Runtime> = built.controlled_runtime.clone();
    crate::wiring::jwks::spawn(
        gate_run.jwks,
        runtime,
        super::build::POLL_EVERY,
        bg.token.clone(),
        &bg.tracker,
    );
    let adopt_gate = AdoptGate::new(built.tools.host.clone());
    let parts = Parts {
        cfg: &cfg,
        stores: &stores,
        keys: &keys,
        ledger: &ledger,
        clock: &clock,
        barrier: &barrier,
    };
    let deps = deps(&parts, &mut built, adopt_gate.clone());
    deps.reconciler
        .control
        .bootstrap(&deps.reconciler)
        .map_err(|_| {
            config_failure("restriction_control", "restriction control context refused")
        })?;
    let (interceptor, otlp_beats) = bind_all(&deps, &built, &barrier).await?;
    ok("listeners");
    // 12.
    record_start(&parts, opts.owners.fort, &built.groups, i.config_sha256).await?;
    ok("daemon_start");
    // 13. Serve, then READY=1.
    let readiness = built.api.deps.readiness.clone();
    let failures = Arc::new(Failures::new(
        readiness.clone(),
        built.bundle.reapply_needed,
        built.tools.docker.is_none(),
    ));
    let approvals_beat = ready(&cfg, &built, &clock, &failures);
    barrier_tx.send_replace(true);
    // 14. Started before READY: "ready" means the reconciler is serving, not about to.
    let settled = control(&mut built, &deps, adopt_gate, ledger.writer.clone());
    settle(settled, opts.settle, deps.reconciler.runtime.clone()).await;
    failures.publish();
    opts.notify.ready();
    // 15. The watchdog, once READY=1 is out.
    let beats = super::keepalive::Beats {
        gate_accept: gate_run.accept.clone(),
        otlp: otlp_beats,
        approvals: approvals_beat,
    };
    super::keepalive::start(super::keepalive::Inputs {
        cfg: &cfg,
        built: &built,
        writer: &ledger.writer,
        interceptor: &interceptor.handles,
        beats,
        notify: &opts.notify,
        every: opts.watchdog,
    });
    // Provider lint starts now even while `/readyz` is 503, so `reapply_needed` can be repaired.
    built.started.send_replace(Readiness::Ready);
    log_ready(built.tools.docker.is_some());
    // SEC-007: the heads are saved from now on (idle while a rollback is suspected).
    let saver = &built.groups.ledger;
    ledger.heads.spawn_saver(
        ledger.writer.checkpoints(),
        saver.token.clone(),
        &saver.tracker,
    );
    Ok(Running {
        cfg,
        owners: opts.owners,
        groups: built.groups,
        gate: built.gate,
        gate_drained: gate_run.drained,
        reload: gate_run.reload,
        interceptor: interceptor.handles,
        interceptor_guard: interceptor.guard,
        stops: built.approvals.stops.clone(),
        handle: built.api.handle,
        approvals: built.api.deps.approvals.clone(),
        writer: ledger.writer.clone(),
        heads: ledger.heads.clone(),
        stores,
        readiness,
        notify: opts.notify,
        clock,
        started: i.started,
        refresh: built.identity.refresh,
        _lock: i.lock,
        _barrier: barrier_tx,
    })
}

/// What `deps` and `record_start` read.
struct Parts<'a> {
    cfg: &'a Arc<DaemonConfig>,
    stores: &'a Stores,
    keys: &'a Keys,
    ledger: &'a LedgerParts,
    clock: &'a Arc<dyn fort_core::Clock>,
    barrier: &'a watch::Receiver<bool>,
}

/// Step 11's `Deps`: every component's collaborators.
#[allow(clippy::too_many_lines, reason = "one deps struct, every field listed")]
fn deps(p: &Parts<'_>, built: &mut Built, adopt_gate: Arc<AdoptGate>) -> Deps {
    let (cfg, clock, barrier) = (p.cfg, p.clock, p.barrier);
    let g = &built.groups;
    let store = built.store.clone();
    let writer = p.ledger.writer.clone();
    built.providers.gateway = Some(GatewayLint {
        runtime: built.runtime.clone(),
        ready: built.started.subscribe(),
        shutdown: g.background.token.clone(),
    });
    built.providers.upkeep = built.api.deps.providers.clone().map(|api| UpkeepWiring {
        api,
        services: built.api.handle.clone(),
    });
    Deps {
        config: cfg.clone(),
        reconciler: ReconcilerDeps {
            config: cfg.reconciler.clone(),
            runtime: built.controlled_runtime.clone(),
            control: built.restriction_control.clone(),
            status: built.status.clone(),
            probes: store.clone(),
            toolhost: adopt_gate,
            gate: built.gate.clone(),
            generations: built.approvals.book.clone(),
            ledger: writer.clone(),
            ledger_read: p.ledger.repo.clone(),
            projects: wiring::project_set::reconciler_projects(
                store.clone(),
                built.identity.service.clone(),
                built.api.deps.scopes.clone(),
            ),
            agents: store.clone(),
            sandboxes: store.clone(),
            ops: store.clone(),
            tool_servers: store.clone(),
            stops: built.approvals.stops.clone(),
            providers: store.clone(),
            bundles: store.clone(),
            sandbox_index: built.index.clone(),
            stop_records: store.clone(),
            outbox: store.clone(),
            expected_runtime_version: cfg.openshell.expected_gateway_version.clone(),
            clock: clock.clone(),
            tasks: g.control.tracker.clone(),
            cancel: g.control.token.clone(),
        },
        probes: store.clone(),
        maintenance: Some(MaintenanceDeps {
            state: p.stores.state.clone(),
            ledger: p.stores.ledger.clone(),
            ledger_repo: p.ledger.repo.clone(),
            ops: store.clone(),
            approvals: store.clone(),
            api_requests: store.clone(),
            challenges: store.clone(),
            apply_step_ups: store.clone(),
            retention: Arc::new(Retention {
                writer: writer.clone(),
                repo: p.ledger.repo.clone(),
                clock: clock.clone(),
                config: cfg.ledger.retention.clone(),
            }),
            clock: clock.clone(),
            cancel: g.background.token.clone(),
        }),
        interceptor: Some(InterceptorWiring {
            intents: built.intents.clone(),
            operator_fingerprint: p.keys.operator_fingerprint.clone(),
            ledger: writer.clone(),
            sandboxes: store.clone(),
            ops: store.clone(),
            clock: clock.clone(),
            profiles: built.providers.profiles(),
            shutdown: g.enforcement.token.clone(),
            serve: barrier.clone(),
        }),
        relay: built.tools.docker.clone().map(|toolhost| RelayWiring {
            sandboxes: store.clone(),
            agents: store.clone(),
            stop: built.approvals.stops.clone(),
            registry: built.gate.clone(),
            probe: Arc::new(ProbeGrants::default()),
            toolhost,
            sink: writer.clone(),
            clock: clock.clone(),
            keys: p.keys.attest.clone(),
            shutdown: g.ingest.token.clone(),
            serve: barrier.clone(),
        }),
        otlp: Some(OtlpWiring {
            writer: (*writer).clone(),
            ledger: p.ledger.repo.clone(),
            index: built.index.clone(),
            clock: clock.clone(),
            shutdown: g.ingest.token.clone(),
            serve: barrier.clone(),
            provider_hosts: wiring::provider_hosts::spawn(cfg, store.clone(), &g.ingest),
        }),
        slack: slack(cfg, built, clock, g.background.token.clone()),
        console: built.console_metrics.clone().map(|metrics| {
            let backends = wiring::local_confirm::build(
                &built.api.deps,
                built.identity.local.as_ref(),
                clock.clone(),
            );
            ConsoleWiring {
                api: built.api.deps.clone(),
                verifier: built.identity.authn.clone(),
                oidc: built.identity.oidc.clone(),
                ledger: writer.clone(),
                clock: clock.clone(),
                metrics,
                local: built.identity.local.clone(),
                confirm: backends.confirm,
                apply_confirm: backends.apply,
                shutdown: g.ingress.token.clone(),
                serve: barrier.clone(),
            }
        }),
        providers: Some(built.providers.clone()),
    }
}

/// Step 11's binds, in design/06 §3.2's order, each on its group.
async fn bind_all(
    deps: &Deps,
    built: &Built,
    barrier: &watch::Receiver<bool>,
) -> Result<(Interceptor, fort_openshell::ServerBeats), StartFailure> {
    let g = &built.groups;
    let spawn = |name: &'static str, r: Result<(), wiring::WiringError>| {
        r.map_err(|e| wiring_failed(name, &e))
    };
    let interceptor = wiring::interceptor::spawn(deps, &g.enforcement.tracker)
        .map_err(|e| wiring_failed("interceptor", &e))?;
    let otlp =
        wiring::otlp::spawn(deps, &g.ingest.tracker).map_err(|e| wiring_failed("otlp", &e))?;
    if deps.relay.is_some() {
        spawn("relay", wiring::relay::spawn(deps, &g.ingest.tracker))?;
    }
    spawn(
        "providers",
        wiring::providers::spawn(deps, &g.background.tracker),
    )?;
    spawn("slack", wiring::slack::spawn(deps, &g.background.tracker))?;
    let listeners = wiring::api::bind(&deps.config).await;
    let listeners = listeners.map_err(|e| wiring_failed("api", &e))?;
    let ingress = &g.ingress;
    ServiceTasks::spawn(&built.api.handle, ingress.token.clone()).await;
    built.api.backlog.spawn_writer(Duration::from_secs(1));
    let admin = built.identity.admin.clone();
    wiring::api::serve(
        &built.api.deps,
        listeners,
        admin,
        barrier,
        &ingress.token,
        &ingress.tracker,
    );
    // After the API is bound (design/17 §3.9).
    spawn("console", wiring::console::spawn(deps, &ingress.tracker))?;
    spawn(
        "maintenance",
        wiring::maintenance::spawn(deps, &g.background.tracker),
    )?;
    Ok((interceptor, otlp))
}

/// Step 12: the install's overrides, pending system entries, then `daemon_start`, all durable.
async fn record_start(
    p: &Parts<'_>,
    uid: u32,
    g: &tasks::Groups,
    config_sha256: Hash32,
) -> Result<(), StartFailure> {
    let (cfg, writer) = (p.cfg, &p.ledger.writer);
    let install = install_record(cfg)?;
    let repo = p.ledger.repo.as_ref();
    ledger::record_overrides(writer, repo, install.as_ref(), p.clock.now()).await?;
    let dir = &cfg.daemon.data_dir;
    let pending = wiring::pending::record_pending(dir, writer.as_ref(), DURABLE, uid).await;
    pending.map_err(|e| config_failure("pending", e.kind()))?;
    let bg = &g.background;
    wiring::pending::spawn(
        &bg.tracker,
        dir.clone(),
        writer.clone(),
        DURABLE,
        uid,
        bg.token.clone(),
    );
    let state_version = ledger::schema_version(p.stores, Db::State);
    let openshell = install.map(|r| r.openshell_version);
    let start = ledger::daemon_start(
        p.ledger,
        config_sha256,
        state_version,
        openshell,
        p.clock.now(),
    );
    ledger::record_system(writer, start, p.clock.now())
        .await
        .map_err(|()| failed("daemon_start", &"daemon_start was not recorded"))
}

/// Step 13's timers, and the repair watch while `reapply_needed` holds.
fn ready(
    cfg: &DaemonConfig,
    built: &Built,
    clock: &Arc<dyn fort_core::Clock>,
    failures: &Arc<Failures>,
) -> fort_core::Heartbeat {
    let g = &built.groups;
    let sweeper = tasks::timers(
        g,
        TimerDeps {
            gate: built.gate.clone(),
            book: built.approvals.book.clone(),
            api: &built.api.deps,
            clock: clock.clone(),
            sweep_interval: cfg.approvals.sweep_interval.get(),
            apply_step_ups: built.bundle_ctx.store.clone(),
        },
    );
    if built.bundle.reapply_needed {
        let bg = &g.background;
        bundle::watch_repair(
            built.bundle_ctx.clone(),
            failures.clone(),
            bg.token.clone(),
            &bg.tracker,
        );
    }
    sweeper
}

fn config_failure(step: &'static str, reason: &str) -> StartFailure {
    tracing::error!(step, reason, "fortd cannot start");
    StartFailure {
        step,
        exit: EX_CONFIG,
    }
}

fn log_ready(relay: bool) {
    if !relay {
        log_no_relay();
    }
    tracing::info!(step = "ready", "fortd is ready");
}

fn log_no_relay() {
    tracing::warn!("tool host unavailable: the relay is not started, governed tool calls fail");
}

/// Slack's collaborators when Slack is on, its Stop button included.
fn slack(
    cfg: &DaemonConfig,
    built: &Built,
    clock: &Arc<dyn fort_core::Clock>,
    shutdown: tokio_util::sync::CancellationToken,
) -> Option<SlackWiring> {
    let notifier = built.notifier.slack.clone()?;
    let store = built.store.clone();
    let linker = built.identity.slack.clone();
    let max_age = cfg.auth.slack_group_max_age.get();
    let verifier = SlackVerifier::new(linker.clone(), store.clone(), clock.clone(), max_age);
    Some(SlackWiring {
        book: built.approvals.book.clone(),
        approvals: store.clone(),
        identities: store.clone(),
        verifier: Arc::new(verifier),
        linker,
        // The Stop button, through the same switch as the API, after `agents:stop` (2B).
        stop: Some(Arc::new(SlackStops {
            stops: built.approvals.stops.clone(),
            permissions: built.identity.permission_check(),
        })),
        clock: clock.clone(),
        shutdown,
        notifier,
        agents: store,
    })
}

/// `install.json` beside the state (absent on a dev install); unreadable or malformed exits 78.
fn install_record(cfg: &DaemonConfig) -> Result<Option<InstallRecord>, StartFailure> {
    let path = cfg.daemon.data_dir.join("install.json");
    let text = match std::fs::read_to_string(&path) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(config_failure("install_record", "unreadable")),
    };
    InstallRecord::parse(&text)
        .map(Some)
        .map_err(|_| config_failure("install_record", "malformed"))
}
