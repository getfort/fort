//! `ProviderHosts` (SPA-465): the snapshot, its refresh and the matching rules of design/08
//! §3.9, over the small store in `provider_hosts_fake.rs`. A provider's endpoints are spelled
//! in its `profile_id`, space-separated (see `fake::Endpoints`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::Arc;

use fort_store::types::AgentRecord;
use ulid::Ulid;

use super::*;

#[path = "provider_hosts_fake.rs"]
mod fake;
use fake::{Endpoints, Fake, Logs, activate, agent, ir, provider};

const ANTHROPIC: &str = "api.anthropic.com";

fn agent_id(n: u128) -> AgentId {
    AgentId::from_ulid(Ulid::from_parts(1, n))
}

fn project(n: u128) -> ProjectId {
    ProjectId::from_ulid(Ulid::from_parts(2, n))
}

fn lookup(fake: &Arc<Fake>) -> ProviderHosts {
    ProviderHosts::new(HostsDeps {
        org: OrgId::default(),
        bundles: fake.clone(),
        agents: fake.clone(),
        providers: fake.clone(),
        profiles: Arc::new(Endpoints),
    })
}

/// Agent 1 (`sre/a1`) declares `anthropic`, registered in project 1 for `api.anthropic.com`.
fn world() -> (Arc<Fake>, ProviderHosts) {
    world_of(
        ir(1, &[("sre", "a1", &["anthropic"])]),
        vec![agent(agent_id(1), project(1), "sre", "a1")],
        vec![provider(1, project(1), "anthropic", ANTHROPIC)],
    )
}

fn world_of(
    ir: PolicyIr,
    agents: Vec<AgentRecord>,
    providers: Vec<ProviderRecord>,
) -> (Arc<Fake>, ProviderHosts) {
    let fake = Arc::new(Fake::default());
    fake.with(|s| {
        activate(s, ir);
        s.agents = agents;
        s.providers = providers;
    });
    let hosts = lookup(&fake);
    (fake, hosts)
}

#[allow(clippy::unnecessary_wraps, reason = "compared with `provider_for`")]
fn named(n: &str) -> Option<ProviderName> {
    Some(ProviderName::new(n).unwrap())
}

/// A world whose one provider has `endpoints`, refreshed.
async fn with_endpoints(endpoints: &str) -> ProviderHosts {
    let (_, hosts) = world_of(
        ir(1, &[("sre", "a1", &["p"])]),
        vec![agent(agent_id(1), project(1), "sre", "a1")],
        vec![provider(1, project(1), "p", endpoints)],
    );
    hosts.refresh().await;
    hosts
}

#[tokio::test]
async fn hit_names_the_declared_provider() {
    let (_, hosts) = world();
    assert_eq!(
        hosts.provider_for(agent_id(1), ANTHROPIC),
        None,
        "empty until refreshed"
    );
    hosts.refresh().await;
    assert_eq!(
        hosts.provider_for(agent_id(1), ANTHROPIC),
        named("anthropic")
    );
}

#[tokio::test]
async fn miss_for_another_host_or_an_undeclared_provider() {
    let (fake, hosts) = world();
    fake.with(|s| {
        s.providers
            .push(provider(2, project(1), "openai", "api.openai.com"));
    });
    hosts.refresh().await;
    assert_eq!(hosts.provider_for(agent_id(1), "example.com"), None);
    assert_eq!(
        hosts.provider_for(agent_id(1), "api.openai.com"),
        None,
        "registered, not declared"
    );
}

#[tokio::test]
async fn miss_for_another_agent() {
    let (_, hosts) = world_of(
        ir(1, &[("sre", "a1", &["anthropic"]), ("sre", "a2", &[])]),
        vec![
            agent(agent_id(1), project(1), "sre", "a1"),
            agent(agent_id(2), project(1), "sre", "a2"),
        ],
        vec![provider(1, project(1), "anthropic", ANTHROPIC)],
    );
    hosts.refresh().await;
    assert_eq!(hosts.provider_for(agent_id(2), ANTHROPIC), None);
    assert_eq!(
        hosts.provider_for(agent_id(3), ANTHROPIC),
        None,
        "an unknown agent"
    );
}

#[tokio::test]
async fn refresh_after_an_apply_follows_the_new_bundle() {
    let (fake, hosts) = world();
    fake.with(|s| {
        s.providers
            .push(provider(2, project(1), "openai", "api.openai.com"));
    });
    hosts.refresh().await;
    fake.with(|s| activate(s, ir(2, &[("sre", "a1", &["openai"])])));
    assert_eq!(
        hosts.provider_for(agent_id(1), ANTHROPIC),
        named("anthropic"),
        "not yet refreshed"
    );
    hosts.refresh().await;
    assert_eq!(hosts.provider_for(agent_id(1), ANTHROPIC), None);
    assert_eq!(
        hosts.provider_for(agent_id(1), "api.openai.com"),
        named("openai")
    );
}

#[tokio::test]
async fn deleted_provider_stops_matching() {
    let (fake, hosts) = world();
    hosts.refresh().await;
    fake.with(|s| s.providers.clear());
    hosts.refresh().await;
    assert_eq!(hosts.provider_for(agent_id(1), ANTHROPIC), None);
}

#[tokio::test]
async fn failed_read_omits_never_invents() {
    // contract: ENF-004
    let (fake, hosts) = world();
    hosts.refresh().await;
    fake.with(|s| s.fail = true);
    hosts.refresh().await;
    assert_eq!(
        hosts.provider_for(agent_id(1), ANTHROPIC),
        None,
        "empty, not the previous snapshot"
    );
    fake.with(|s| s.fail = false);
    hosts.refresh().await;
    assert_eq!(
        hosts.provider_for(agent_id(1), ANTHROPIC),
        named("anthropic")
    );
}

#[tokio::test]
async fn failure_streak_logs_once() {
    let logs = Logs::default();
    let _guard = logs.capture();
    let (fake, hosts) = world();
    let warned = || logs.text().matches("read failed").count();
    fake.with(|s| s.fail = true);
    for _ in 0..3 {
        hosts.refresh().await;
    }
    assert_eq!(warned(), 1, "one line per streak: {}", logs.text());
    fake.with(|s| s.fail = false);
    hosts.refresh().await;
    fake.with(|s| s.fail = true);
    hosts.refresh().await;
    assert_eq!(warned(), 2, "a new streak logs again");
    assert!(!logs.text().contains(ANTHROPIC), "no host in a line");
}

#[tokio::test]
async fn two_matching_providers_first_by_name_wins() {
    let logs = Logs::default();
    let _guard = logs.capture();
    let (_, hosts) = world_of(
        ir(1, &[("sre", "a1", &["beta", "alpha"])]),
        vec![agent(agent_id(1), project(1), "sre", "a1")],
        vec![
            provider(1, project(1), "beta", "shared.example.com"),
            provider(2, project(1), "alpha", "shared.example.com"),
        ],
    );
    hosts.refresh().await;
    assert_eq!(
        hosts.provider_for(agent_id(1), "shared.example.com"),
        named("alpha")
    );
    let text = logs.text();
    let line = text
        .lines()
        .find(|l| l.contains("two declared providers"))
        .unwrap();
    assert!(line.contains("alpha") && line.contains("beta"), "{line}");
    assert!(!text.contains("shared.example.com"), "no host in a line");
}

#[tokio::test]
async fn ip_literal_matches_ip_endpoint_exactly() {
    let hosts = with_endpoints("10.0.0.5 2001:db8::1").await;
    assert_eq!(hosts.provider_for(agent_id(1), "10.0.0.5"), named("p"));
    assert_eq!(hosts.provider_for(agent_id(1), "2001:db8::1"), named("p"));
    assert_eq!(hosts.provider_for(agent_id(1), "10.0.0.6"), None);
    assert_eq!(hosts.provider_for(agent_id(1), "2001:db8::2"), None);
}

#[tokio::test]
async fn ip_literal_matches_contained_allowed_ips_net() {
    let hosts = with_endpoints("llm.internal.example 10.1.0.0/16 fd00::/8").await;
    assert_eq!(hosts.provider_for(agent_id(1), "10.1.2.3"), named("p"));
    assert_eq!(hosts.provider_for(agent_id(1), "fd12::7"), named("p"));
    assert_eq!(hosts.provider_for(agent_id(1), "10.2.0.1"), None);
    assert_eq!(hosts.provider_for(agent_id(1), "fe80::1"), None);
}

#[tokio::test]
async fn ipv4_mapped_ipv6_matches_its_ipv4() {
    let hosts = with_endpoints("10.0.0.5 10.9.0.0/16").await;
    assert_eq!(
        hosts.provider_for(agent_id(1), "::ffff:10.0.0.5"),
        named("p")
    );
    assert_eq!(
        hosts.provider_for(agent_id(1), "::ffff:10.9.1.1"),
        named("p")
    );
    assert_eq!(hosts.provider_for(agent_id(1), "::ffff:10.0.0.6"), None);
}

#[tokio::test]
async fn wildcard_endpoint_matches_like_host_pattern() {
    let hosts = with_endpoints("*.example.com api-*.acme.example **.corp.example").await;
    let at = |h: &str| hosts.provider_for(agent_id(1), h);
    assert_eq!(at("a.example.com"), named("p"));
    assert_eq!(at("example.com"), None, "`*` is one label");
    assert_eq!(at("a.b.example.com"), None, "`*` is one label");
    assert_eq!(at("api-eu.acme.example"), named("p"));
    assert_eq!(at("web.acme.example"), None);
    assert_eq!(
        at("a.b.corp.example"),
        named("p"),
        "`**` is one or more labels"
    );
    assert_eq!(at("corp.example"), None);
}

#[tokio::test]
async fn host_with_port_or_path_never_matches() {
    let hosts = with_endpoints(ANTHROPIC).await;
    for h in ["api.anthropic.com:443", "api.anthropic.com/v1", "[::1]", ""] {
        assert_eq!(hosts.provider_for(agent_id(1), h), None, "{h}");
    }
}

#[tokio::test]
async fn deleting_status_provider_is_not_named() {
    // contract: ENF-004
    for status in [
        ProviderStatus::Deleting {},
        ProviderStatus::Orphaned {},
        ProviderStatus::Registering {},
    ] {
        let (fake, hosts) = world();
        fake.with(|s| s.providers[0].status = status.clone());
        hosts.refresh().await;
        assert_eq!(
            hosts.provider_for(agent_id(1), ANTHROPIC),
            None,
            "{status:?}"
        );
    }
}

#[tokio::test]
async fn host_is_case_insensitive_and_one_trailing_dot_dropped() {
    let hosts = with_endpoints(ANTHROPIC).await;
    assert_eq!(
        hosts.provider_for(agent_id(1), "API.Anthropic.COM."),
        named("p")
    );
    assert_eq!(hosts.provider_for(agent_id(1), "api.anthropic.com.."), None);
}

#[tokio::test]
async fn unchanged_store_skips_the_rebuild() {
    let (fake, hosts) = world();
    hosts.refresh().await;
    hosts.refresh().await;
    assert_eq!(
        fake.with(|s| s.gets),
        1,
        "one IR parse while nothing changed"
    );
    fake.with(|s| s.providers[0].profile_sha256 = [9; 32]);
    hosts.refresh().await;
    assert_eq!(fake.with(|s| s.gets), 2, "a changed row rebuilds");
    // A new apply of the same bundle with the same agents rebuilds too.
    fake.with(|s| activate(s, ir(1, &[("sre", "a1", &["anthropic"])])));
    hosts.refresh().await;
    assert_eq!(fake.with(|s| s.gets), 3, "a new apply id rebuilds");
}

#[tokio::test]
async fn removed_and_reapplied_bundle_follows_the_new_agent_id() {
    // The agent is removed and the same bundle re-applied: new apply id, new agent id.
    let (fake, hosts) = world();
    hosts.refresh().await;
    fake.with(|s| {
        activate(s, ir(1, &[("sre", "a1", &["anthropic"])]));
        s.agents = vec![agent(agent_id(2), project(1), "sre", "a1")];
    });
    hosts.refresh().await;
    assert_eq!(
        hosts.provider_for(agent_id(2), ANTHROPIC),
        named("anthropic")
    );
    assert_eq!(hosts.provider_for(agent_id(1), ANTHROPIC), None);
    // The same apply id, only the agent id changes: the agent identities alone rebuild.
    fake.with(|s| s.agents = vec![agent(agent_id(3), project(1), "sre", "a1")]);
    hosts.refresh().await;
    assert_eq!(
        hosts.provider_for(agent_id(3), ANTHROPIC),
        named("anthropic")
    );
    assert_eq!(hosts.provider_for(agent_id(2), ANTHROPIC), None);
}

#[tokio::test]
async fn apply_during_refresh_publishes_no_wrong_provider() {
    // contract: ENF-004
    let (fake, hosts) = world();
    fake.with(|s| {
        s.providers
            .push(provider(2, project(1), "openai", "api.openai.com"));
    });
    // During the agent read, bundle A is re-applied and the agent gets id 2.
    fake.with(|s| {
        s.on_agents = Some(Box::new(|s| {
            activate(s, ir(1, &[("sre", "a1", &["anthropic"])]));
            s.agents = vec![agent(agent_id(2), project(1), "sre", "a1")];
        }));
    });
    hosts.refresh().await;
    assert_eq!(
        hosts.provider_for(agent_id(2), ANTHROPIC),
        None,
        "discarded"
    );
    assert_eq!(hosts.provider_for(agent_id(1), ANTHROPIC), None);
    hosts.refresh().await;
    assert_eq!(
        hosts.provider_for(agent_id(2), ANTHROPIC),
        named("anthropic")
    );
    assert_eq!(hosts.provider_for(agent_id(1), ANTHROPIC), None);
    // Bundle B, where the agent declares only `openai`, lands while bundle A's IR is read: A's
    // `anthropic` is never attached to the new agent id.
    fake.with(|s| {
        s.on_agents = Some(Box::new(|s| {
            activate(s, ir(2, &[("sre", "a1", &["openai"])]));
            s.agents = vec![agent(agent_id(4), project(1), "sre", "a1")];
        }));
        activate(s, ir(1, &[("sre", "a1", &["anthropic"])]));
    });
    hosts.refresh().await;
    assert_eq!(hosts.provider_for(agent_id(4), ANTHROPIC), None);
    hosts.refresh().await;
    assert_eq!(hosts.provider_for(agent_id(4), ANTHROPIC), None);
    assert_eq!(
        hosts.provider_for(agent_id(4), "api.openai.com"),
        named("openai")
    );
}

#[tokio::test]
async fn two_projects_same_provider_name_resolve_by_project() {
    let (_, hosts) = world_of(
        ir(1, &[("p1", "a1", &["shared"]), ("p2", "a2", &["shared"])]),
        vec![
            agent(agent_id(1), project(1), "p1", "a1"),
            agent(agent_id(2), project(2), "p2", "a2"),
        ],
        vec![
            provider(1, project(1), "shared", "a.example.com"),
            provider(2, project(2), "shared", "b.example.com"),
        ],
    );
    hosts.refresh().await;
    assert_eq!(
        hosts.provider_for(agent_id(1), "a.example.com"),
        named("shared")
    );
    assert_eq!(hosts.provider_for(agent_id(1), "b.example.com"), None);
    assert_eq!(
        hosts.provider_for(agent_id(2), "b.example.com"),
        named("shared")
    );
    assert_eq!(hosts.provider_for(agent_id(2), "a.example.com"), None);
}

#[tokio::test]
async fn status_change_on_populated_snapshot_follows_status() {
    let (fake, hosts) = world();
    hosts.refresh().await;
    let steps = [
        (ProviderStatus::Deleting {}, None),
        (ProviderStatus::Ready {}, named("anthropic")),
        (ProviderStatus::Orphaned {}, None),
        (ProviderStatus::Ready {}, named("anthropic")),
        (
            ProviderStatus::Degraded {
                recovery: "reauthorize".to_owned(),
            },
            named("anthropic"),
        ),
    ];
    for (status, want) in steps {
        fake.with(|s| s.providers[0].status = status.clone());
        hosts.refresh().await;
        assert_eq!(
            hosts.provider_for(agent_id(1), ANTHROPIC),
            want,
            "{status:?}"
        );
    }
}

#[tokio::test]
async fn provider_for_does_no_io() {
    // contract: ENF-004
    let (fake, hosts) = world();
    hosts.refresh().await;
    let before = fake.with(|s| {
        s.fail = true;
        s.calls
    });
    assert_eq!(
        hosts.provider_for(agent_id(1), ANTHROPIC),
        named("anthropic")
    );
    assert_eq!(hosts.provider_for(agent_id(1), "example.com"), None);
    assert_eq!(fake.with(|s| s.calls), before, "no store call");
}

/// Nothing in the snapshot outlives a removed bundle: with no active bundle, nothing is named.
#[tokio::test]
async fn no_active_bundle_names_nothing() {
    let (fake, hosts) = world();
    hosts.refresh().await;
    fake.with(|s| s.active = None);
    hosts.refresh().await;
    assert_eq!(hosts.provider_for(agent_id(1), ANTHROPIC), None);
}
