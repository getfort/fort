//! First start and provider lint across the start-up states (SPA-464).

use std::time::Duration;

use fort_api::Readiness;
use fort_proto::v1::Agent;
use fort_testkit::idp::FakeIdp;
use fort_testkit::openshell_server::HoldMode;
use fort_testkit::supervisor::{MockSupervisor, entry, tool_call};
use tonic::transport::Channel;

use super::approved::Human;
use super::support::{Install, now, stop};
use super::{api, calls, repair, tools};

/// The gate's answer to a `tools/call` of `tool` on `/tools/ops/mcp` from `sandbox`, for the
/// agent `bot` as `agent` describes it.
pub(super) async fn decide(
    sup: &mut MockSupervisor,
    sandbox: &str,
    agent: &Agent,
    tool: &str,
    port: u16,
) -> (bool, String) {
    let generation = u32::try_from(agent.generation).unwrap();
    // The entry's bundle hash is bare hex; the API prints it as `sha256:<hex>`.
    let bundle = agent.bundle_hash.trim_start_matches("sha256:");
    let cfg = entry(&agent.id, generation, bundle);
    let mut call = tool_call(sandbox, cfg);
    call.request_id = format!("req-{tool}");
    call.port = port.into();
    call.body =
        format!(r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"{tool}"}}}}"#)
            .into_bytes();
    let out = calls::within("the gate", sup.evaluate(&call, now()))
        .await
        .unwrap();
    (out.allow, out.reason_code)
}

/// The fake gateway says it carries Fort's interceptors and middleware, as the real one does
/// once `fort up` has set it up; without it the runtime is `not governed` and the reconciler
/// creates no sandbox.
pub(super) fn govern(install: &Install) {
    use fort_testkit::openshell_server::ExtensionKind::{GatewayInterceptor, SupervisorMiddleware};
    let all = [
        (GatewayInterceptor, "fort"),
        (GatewayInterceptor, "fort-audit"),
        (SupervisorMiddleware, "fort-mcp"),
    ];
    install.gateway.set_gateway_info("0.1.9", &all);
}

/// Steps every sandbox of the fake gateway to `Ready` with its policy loaded: the transitions
/// that make the reconciler record it deployed (the fake does not advance a sandbox itself).
pub(super) fn step_ready(install: &Install) {
    use fort_core::runtime::SandboxPhase;
    for s in install.gateway.sandboxes() {
        let (ws, name) = (s.workspace.clone(), s.name.clone());
        install
            .gateway
            .set_phase(&ws, &name, SandboxPhase::Ready)
            .unwrap();
        install
            .gateway
            .load_policy(&ws, &name, s.current_policy_version.max(1))
            .unwrap();
    }
}

/// Waits for the reconciler to create agent `bot`'s sandbox, steps the fake gateway's sandbox
/// through the transitions that make it deployed (`Ready`, its policy loaded), and returns the
/// agent once the daemon has the sandbox linked.
pub(super) async fn bot_up(install: &Install, ch: &Channel) -> Agent {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while tokio::time::Instant::now() < deadline {
        step_ready(install);
        let list = calls::within("ListAgents", calls::agents(ch))
            .await
            .unwrap_or_default();
        if let Some(a) = list
            .into_iter()
            .find(|a| a.name == "bot" && !a.sandbox_id.is_empty())
        {
            return a;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let a: Vec<_> = calls::agents(ch)
        .await
        .unwrap_or_default()
        .iter()
        .map(|a| {
            (
                a.name.clone(),
                a.state,
                a.state_reason.clone(),
                a.sandbox_id.clone(),
            )
        })
        .collect();
    let g: Vec<_> = install
        .gateway
        .requests()
        .iter()
        .map(|r| r.rpc.clone())
        .collect();
    let t: Vec<_> = calls::tool_servers(ch, "acme")
        .await
        .unwrap_or_default()
        .iter()
        .map(|t| (t.state, t.state_reason.clone()))
        .collect();
    panic!("agent bot never got a sandbox: agents={a:?} gateway={g:?} tools={t:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn first_start_apply_then_gate_call() {
    let mut install = Install::new().await;
    let idp = FakeIdp::start().await.unwrap();
    super::oidc::add_issuer(&mut install, &idp);
    tools::fast_resync(&mut install);
    tools::with_image(&install);
    govern(&install);
    let running = install.start().await.unwrap();
    assert_eq!(
        install.notified(Duration::from_secs(5)).as_deref(),
        Some("READY=1")
    );
    assert_eq!(
        *running.readiness.borrow(),
        fort_api::Readiness::Ready,
        "no reapply_needed"
    );
    let mut sup =
        MockSupervisor::connect(running.cfg.gate.listen, &install.gate_pki, install.minter())
            .await
            .unwrap();
    let ch = api::admin(&running.cfg.api.admin_socket).await;
    let human = Human::sign_in(&idp, &install, &running).await;
    let port = running.cfg.openshell.relay_port;
    // Before the apply the gate knows no sandbox.
    let nobody = Agent {
        id: "01JB8Z5Q3W4X6Y7Z8A9BCDEFG1".to_owned(),
        generation: 1,
        bundle_hash: format!("sha256:{}", "0".repeat(64)),
        ..Agent::default()
    };
    let before = decide(
        &mut sup,
        "00000000-0000-4000-8000-000000000001",
        &nobody,
        "delete_pod",
        port,
    )
    .await;
    assert_eq!(before, (false, "arc_deny_sandbox_unknown".to_owned()));
    human
        .apply(&ch, tools::source("", false).0, "")
        .await
        .unwrap();
    let bot = bot_up(&install, &ch).await;
    let delete = decide(&mut sup, &bot.sandbox_id, &bot, "delete_pod", port).await;
    let logs = decide(&mut sup, &bot.sandbox_id, &bot, "get_logs", port).await;
    // The ruleset's own rule decides `delete_pod`: the call passed routing, the sandbox
    // binding and the loaded policy. `get_logs` has no rule, so the default applies: the two
    // differ, so the first is the rule's effect and not a blanket deny.
    assert_eq!(delete, (false, "arc_deny_delete_forbidden".to_owned()));
    assert_eq!(logs, (false, "arc_deny_no_matching_rule".to_owned()));
    stop(running).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn provider_lint_runs_while_reapply_needed() {
    // The same state as `reapply_needed_cleared_by_repair`: an older stored policy, a live
    // sandbox. The provider lint runs, and `RegisterProvider` waits on its verdict (E6) while
    // `/readyz` stays 503. The lint is held at the gateway, a boundary the test controls.
    let install = Install::new().await;
    govern(&install);
    let _older = repair::older(&install).await;
    let hold = install
        .gateway
        .hold_next("LintProviderProfiles", HoldMode::BeforeApply)
        .unwrap();
    let running = install.start().await.unwrap();
    assert_eq!(
        *running.readiness.borrow(),
        Readiness::NotReady("reapply_needed")
    );
    // The lint reached the gateway while the policy needs reapply.
    tokio::time::timeout(Duration::from_secs(5), hold.arrived())
        .await
        .expect("the provider lint did not run");
    // While it is held no verdict has opened provider writes, and `/readyz` is 503.
    let ch = api::admin(&running.cfg.api.admin_socket).await;
    let refused = calls::register_provider(&ch, "acme", "claude")
        .await
        .unwrap_err();
    assert_eq!(refused.code(), tonic::Code::Unavailable, "{refused:?}");
    assert_eq!(
        *running.readiness.borrow(),
        Readiness::NotReady("reapply_needed")
    );
    // The verdict opens provider writes.
    assert!(hold.release());
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        match calls::register_provider(&ch, "acme", "claude").await {
            Ok(()) => break,
            Err(e) => {
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "still refused: {e:?}"
                );
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
    assert_eq!(
        *running.readiness.borrow(),
        Readiness::NotReady("reapply_needed")
    );
    stop(running).await;
}
