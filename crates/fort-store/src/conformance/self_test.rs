//! The harness runs a suite against a trivial reference fake, and a fake that breaks one
//! rule fails it with the case named: the suite is neither vacuous nor panicking.

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;

use super::{Failure, meta};
use crate::error::StoreError;
use crate::repos::MetaRepo;
use crate::types::{InstallId, MetaKey, SchemaVersions, TimestampMs};

/// `schema_meta` in memory; `overwrite` breaks write-once.
#[derive(Default)]
struct FakeMeta {
    rows: Mutex<BTreeMap<&'static str, String>>,
    overwrite: bool,
}

#[async_trait]
impl MetaRepo for FakeMeta {
    async fn get(&self, key: MetaKey) -> Result<Option<String>, StoreError> {
        Ok(self.rows.lock().unwrap().get(key.as_str()).cloned())
    }

    async fn bind_ledger(&self, id: fort_core::ledger::LedgerId) -> Result<(), StoreError> {
        let mut rows = self.rows.lock().unwrap();
        let key = MetaKey::LedgerId.as_str();
        match rows.get(key) {
            Some(bound) if *bound == id.to_string() => Ok(()),
            Some(_) => Err(StoreError::Conflict),
            None => {
                rows.insert(key, id.to_string());
                Ok(())
            }
        }
    }

    async fn init(&self, id: InstallId, version: &str, now: TimestampMs) -> Result<(), StoreError> {
        let mut rows = self.rows.lock().unwrap();
        if rows.contains_key(MetaKey::InstallId.as_str()) && !self.overwrite {
            return Err(StoreError::Conflict);
        }
        rows.insert(MetaKey::InstallId.as_str(), id.to_string());
        rows.insert(MetaKey::CreatedAt.as_str(), now.as_millis().to_string());
        rows.insert(MetaKey::CreatedByVersion.as_str(), version.to_owned());
        Ok(())
    }

    async fn schema_versions(&self) -> Result<SchemaVersions, StoreError> {
        Ok(SchemaVersions {
            state: 1,
            ledger: 1,
            plugins: vec![],
        })
    }

    async fn record_opened(&self, version: &str) -> Result<(), StoreError> {
        let key = MetaKey::LastOpenedByVersion.as_str();
        self.rows.lock().unwrap().insert(key, version.to_owned());
        Ok(())
    }
}

#[tokio::test]
async fn reference_fake_passes_the_meta_suite() {
    meta::run(async || FakeMeta::default()).await.unwrap();
}

#[tokio::test]
async fn a_broken_fake_fails_with_the_case_named() {
    let broken = meta::run(async || FakeMeta {
        overwrite: true,
        ..FakeMeta::default()
    })
    .await;
    let Err(Failure { case, detail }) = broken else {
        panic!("a fake that overwrites install facts passed");
    };
    assert_eq!(case, "meta_init_is_written_once");
    assert!(detail.starts_with("second init"), "{detail}");
}

#[test]
fn fixtures_build_valid_values() {
    // The suites run against real stores only from later tasks; their inputs must already
    // pass every `fort-core` check.
    use super::fixtures::{
        World, added, approval, bundle, challenge, draft, hashes, human_unit, op, probe_unit,
        tool_server, ulid,
    };
    use fort_core::policy_ir::{AgentName, ProjectName};
    use fort_core::runtime::SandboxName;
    use fort_core::{AgentId, AgentRef, Generation, PrincipalId, ProjectId, SandboxId};

    const CASE: &str = "fixtures";
    draft(CASE).unwrap();
    op(1, CASE).unwrap();
    bundle(1, CASE).unwrap();
    added(("fort-probe", "probe"), hashes(1), CASE).unwrap();
    tool_server("fort-probe", CASE).unwrap();
    SandboxName::new(format!("a{:018}", 2)).unwrap();
    let w = World {
        agent: AgentRef {
            id: AgentId::from_ulid(ulid(1)),
            project_id: ProjectId::from_ulid(ulid(2)),
            project_name: ProjectName::new("proj").unwrap(),
            name: AgentName::new("worker").unwrap(),
        },
        generation: Generation::FIRST,
        sandbox: SandboxId::new("sbx-1").unwrap(),
        bundle: bundle(1, CASE).unwrap().hash,
        principal: PrincipalId::from_ulid(ulid(900)),
        policy_apply: None,
    };
    let a = approval(&w, 1, 4, CASE).unwrap();
    let c = challenge(&a, w.principal, 20, 1, super::fixtures::EXPIRY, CASE).unwrap();
    human_unit(&a, &w, w.principal, Some((c.id, Some(1))), 30, CASE).unwrap();
    human_unit(&a, &w, w.principal, None, 31, CASE).unwrap();
    probe_unit(&a, 32, CASE).unwrap();
    super::ledger::entry(1, 0, CASE).unwrap();
    super::outbox::user(1, "alice", CASE).unwrap();
    super::identity::token(1, w.principal, CASE).unwrap();
    super::providers::record(1, w.agent.project_id, "fort-proj-anthropic").unwrap();
    fort_core::identity::ServiceAccountName::new("deployer").unwrap();
    fort_core::identity::RoleName::new("ops-reader").unwrap();
    fort_core::identity::SlackTeamId::new("T0123").unwrap();
    fort_core::identity::SlackUserId::new("U0456").unwrap();
    fort_core::toolhost::SecretName::new("db-password").unwrap();
    fort_core::policy_ir::LabelKey::new("team").unwrap();
}
