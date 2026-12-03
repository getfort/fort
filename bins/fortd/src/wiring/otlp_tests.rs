//! The token file rules (D12), the wired receiver serving a request, and the ingest naming the
//! provider from the injected lookup (SPA-465).

use std::os::unix::fs::PermissionsExt as _;
use std::path::PathBuf;
use std::sync::Arc;

use fort_config::ledger::LedgerConfig;
use fort_core::ledger::payload::EntryBody;
use fort_core::ledger::{Seq, StreamRef};
use fort_core::provider::ProviderName;
use fort_core::runtime::SandboxName;
use fort_core::{AgentId, Generation, SandboxId, SystemClock};
use fort_testkit::otlp::{
    AttrValue, PausableLedger, RecordSpec, RequestSpec, connect, ledger_writer, ocsf_body,
};
use fort_testkit::supervisor::TempDir;

use super::*;

fn token_file(dir: &TempDir, name: &str, content: &str, mode: u32) -> PathBuf {
    let path = dir.path().join(name);
    std::fs::write(&path, content).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}

#[test]
fn otlp_wiring_refuses_bad_token_file() {
    let dir = TempDir::new().unwrap();
    let missing = dir.path().join("missing");
    let cases = [
        (missing, "cannot be read"),
        (token_file(&dir, "empty", "", 0o600), "1-256"),
        (token_file(&dir, "newline", "\n", 0o600), "1-256"),
        (
            token_file(&dir, "group", "SECRET-a", 0o640),
            "group or others",
        ),
        (token_file(&dir, "space", "SECRET a\n", 0o600), "1-256"),
        (token_file(&dir, "long", &"S".repeat(257), 0o600), "1-256"),
    ];
    for (path, rule) in cases {
        let Err(WiringError::Key { reason, .. }) = read_token(&path) else {
            panic!("{} was accepted", path.display());
        };
        assert!(reason.contains(rule), "{reason}");
        assert!(
            !reason.contains("SECRET"),
            "the reason holds no content: {reason}"
        );
    }
    let ok = token_file(&dir, "ok", "abc-DEF_123\r\n", 0o600);
    assert_eq!(read_token(&ok).unwrap().expose(), "abc-DEF_123");
}

#[tokio::test(flavor = "multi_thread")]
async fn otlp_wiring_serves() {
    let dir = TempDir::new().unwrap();
    let mut ledger = LedgerConfig::default();
    ledger.otlp.token_path = token_file(&dir, "otlp.token", "tok-123\n", 0o600);
    let port = crate::test_ports::lease();
    ledger.otlp.listen = port.addr();
    let store = Arc::new(PausableLedger::default());
    let w = OtlpWiring {
        writer: ledger_writer(&store, &ledger).await.unwrap(),
        ledger: store.clone(),
        index: Arc::new(SandboxIndex::new()),
        clock: Arc::new(SystemClock),
        shutdown: CancellationToken::new(),
        serve: tokio::sync::watch::channel(true).1,
        provider_hosts: Arc::new(Names(AgentId::from_ulid(ulid::Ulid::from_parts(1, 1)))),
    };
    let shutdown = w.shutdown.clone();
    let serve = tokio::spawn(build(&ledger, w).unwrap().0);
    let mut c = connect(ledger.otlp.listen, &["Bearer tok-123".into()], false)
        .await
        .unwrap();
    let spec = RequestSpec::ocsf(vec![], vec![RecordSpec::ocsf(ocsf_body("w1"))]);
    assert!(!c.send(&spec).await.unwrap().partial_success);
    let mut wrong = connect(ledger.otlp.listen, &["Bearer tok-12".into()], false)
        .await
        .unwrap();
    assert!(wrong.send(&spec).await.is_err());
    shutdown.cancel();
    drop((c, wrong));
    serve.await.unwrap().unwrap();
}

const HOST: &str = "api.anthropic.com";

/// Names `anthropic-prod` for one agent's calls to [`HOST`], nothing else.
struct Names(AgentId);

impl ProviderHostLookup for Names {
    fn provider_for(&self, agent: AgentId, dst_host: &str) -> Option<ProviderName> {
        (agent == self.0 && dst_host == HOST).then(|| ProviderName::new("anthropic-prod").unwrap())
    }
}

/// One OCSF record from sandbox `sandbox`'s supervisor, to [`HOST`].
fn to_host(sandbox: &str, uid: &str) -> RequestSpec {
    let mut body: serde_json::Value = serde_json::from_str(&ocsf_body(uid)).unwrap();
    body["dst_endpoint"] = serde_json::json!({"hostname": HOST, "port": 443});
    let resource = vec![
        (
            "service.name".to_owned(),
            AttrValue::Str("openshell-supervisor".into()),
        ),
        (
            "openshell.sandbox.id".to_owned(),
            AttrValue::Str(sandbox.into()),
        ),
    ];
    RequestSpec::ocsf(resource, vec![RecordSpec::ocsf(body.to_string())])
}

/// `summary.provider` of each `ocsf` entry on `agent`'s stream.
async fn providers_on(store: &PausableLedger, agent: AgentId) -> Vec<Option<String>> {
    let last = Seq::new(Seq::MAX).unwrap();
    let entries = store
        .store
        .range(&StreamRef::Agent(agent).id(), Seq::FIRST, last)
        .await
        .unwrap();
    entries
        .iter()
        .filter_map(|e| match &e.core.body {
            EntryBody::Ocsf(p) => Some(p.summary.provider.clone()),
            _ => None,
        })
        .collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn otlp_wiring_names_the_provider_from_the_lookup() {
    // contract: ENF-004 (evidence only: the wired ingest asks `OtlpWiring.provider_hosts`)
    let dir = TempDir::new().unwrap();
    let mut ledger = LedgerConfig::default();
    ledger.otlp.token_path = token_file(&dir, "otlp.token", "tok-123\n", 0o600);
    let port = crate::test_ports::lease();
    ledger.otlp.listen = port.addr();
    let store = Arc::new(PausableLedger::default());
    let (named, other) = (
        AgentId::from_ulid(ulid::Ulid::from_parts(1, 1)),
        AgentId::from_ulid(ulid::Ulid::from_parts(1, 2)),
    );
    let index = Arc::new(SandboxIndex::new());
    for (id, name, agent) in [("sb-a", "sba", named), ("sb-b", "sbb", other)] {
        let (id, name) = (SandboxId::new(id).unwrap(), SandboxName::new(name).unwrap());
        index.insert(id, name, agent, Generation::FIRST);
    }
    let w = OtlpWiring {
        writer: ledger_writer(&store, &ledger).await.unwrap(),
        ledger: store.clone(),
        index,
        clock: Arc::new(SystemClock),
        shutdown: CancellationToken::new(),
        serve: tokio::sync::watch::channel(true).1,
        provider_hosts: Arc::new(Names(named)),
    };
    let shutdown = w.shutdown.clone();
    let serve = tokio::spawn(build(&ledger, w).unwrap().0);
    let mut c = connect(ledger.otlp.listen, &["Bearer tok-123".into()], false)
        .await
        .unwrap();
    for spec in [to_host("sb-a", "p1"), to_host("sb-b", "p2")] {
        assert!(!c.send(&spec).await.unwrap().partial_success);
    }
    assert_eq!(
        providers_on(&store, named).await,
        [Some("anthropic-prod".to_owned())]
    );
    assert_eq!(providers_on(&store, other).await, [None]);
    shutdown.cancel();
    drop(c);
    serve.await.unwrap().unwrap();
}
