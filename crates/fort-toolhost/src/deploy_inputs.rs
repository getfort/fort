//! The adapter's compile inputs besides the intent (core `DeployInputs`, R78, R88): the
//! project's providers, read from the store on every deploy, and the current forbidden set.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use fort_core::provider::{ProviderName, ProviderRecord};
use fort_core::runtime::{DeployInputs, RuntimeError};
use fort_core::toolhost::ForbiddenDestinations;
use fort_core::{OrgId, ProjectId};
use fort_store::repos::ProviderRepo;
use fort_store::types::ProviderQuery;

use crate::forbidden::ForbiddenCache;

/// How soon a deploy that could not read its providers is retried.
const RETRY: Duration = Duration::from_secs(1);

/// [`DeployInputs`] over the store and the toolhost's [`ForbiddenCache`], injected by fortd.
pub struct ToolhostDeployInputs {
    providers: Arc<dyn ProviderRepo>,
    forbidden: Arc<ForbiddenCache>,
}

impl ToolhostDeployInputs {
    /// Inputs reading `providers` and `forbidden`.
    pub fn new(providers: Arc<dyn ProviderRepo>, forbidden: Arc<ForbiddenCache>) -> Self {
        Self {
            providers,
            forbidden,
        }
    }
}

#[async_trait]
impl DeployInputs for ToolhostDeployInputs {
    /// Every provider of the project, whatever its status: the compile step refuses one that
    /// is not Ready by name. No cache (R88); a store error fails the deploy closed.
    async fn providers(
        &self,
        project: &ProjectId,
    ) -> Result<BTreeMap<ProviderName, ProviderRecord>, RuntimeError> {
        let q = ProviderQuery {
            // v0 has one org.
            org: OrgId::default(),
            project: Some(*project),
            status: None,
        };
        let rows = self
            .providers
            .list(q)
            .await
            .map_err(|_| RuntimeError::Unavailable { retry_after: RETRY })?;
        Ok(rows.into_iter().map(|p| (p.name.clone(), p)).collect())
    }

    fn forbidden(&self) -> Arc<ForbiddenDestinations> {
        self.forbidden.current().set
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::net::IpAddr;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use fort_config::DaemonConfig;
    use fort_core::ActorRef;
    use fort_core::ledger::SystemRecord;
    use fort_core::provider::{
        CredentialMode, ProviderEnv, ProviderId, ProviderKind, ProviderParams, ProviderStatus,
    };
    use fort_store::StoreError;
    use ulid::Ulid;

    use super::*;
    use crate::forbidden::HostInterfaces;

    /// A provider table that counts reads and can fail them.
    #[derive(Default)]
    struct Table {
        rows: Mutex<Vec<ProviderRecord>>,
        reads: AtomicUsize,
        down: Mutex<bool>,
    }

    #[async_trait]
    impl ProviderRepo for Table {
        async fn insert(&self, _: &ProviderRecord, _: SystemRecord) -> Result<(), StoreError> {
            Err(StoreError::NotFound)
        }
        async fn set_status(
            &self,
            _: &ProviderId,
            _: ProviderStatus,
            _: Option<SystemRecord>,
        ) -> Result<(), StoreError> {
            Err(StoreError::NotFound)
        }
        async fn mark_rotated(
            &self,
            _: &ProviderId,
            _: &ActorRef,
            _: SystemRecord,
        ) -> Result<(), StoreError> {
            Err(StoreError::NotFound)
        }
        async fn delete(&self, _: &ProviderId, _: SystemRecord) -> Result<(), StoreError> {
            Err(StoreError::NotFound)
        }
        async fn list(&self, q: ProviderQuery) -> Result<Vec<ProviderRecord>, StoreError> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            if *self.down.lock().unwrap() {
                return Err(StoreError::Busy);
            }
            assert!(q.status.is_none(), "every status reaches the compile step");
            let rows = self.rows.lock().unwrap();
            Ok(rows
                .iter()
                .filter(|p| q.project.is_none_or(|id| p.project_id == id))
                .cloned()
                .collect())
        }
        async fn get_by_name(
            &self,
            _: &fort_core::ProjectId,
            _: &fort_core::provider::ProviderName,
        ) -> Result<Option<fort_store::types::ProviderRow>, StoreError> {
            Err(StoreError::NotFound)
        }
        async fn rows(
            &self,
            _: ProviderQuery,
        ) -> Result<Vec<fort_store::types::ProviderRow>, StoreError> {
            Err(StoreError::NotFound)
        }
        async fn register(
            &self,
            _: &ProviderRecord,
            _: &fort_store::types::ProviderMeta,
            _: Option<SystemRecord>,
        ) -> Result<(), StoreError> {
            Err(StoreError::NotFound)
        }
        async fn set_op(
            &self,
            _: &ProviderId,
            _: fort_core::runtime::OpId,
            _: fort_core::TimestampMs,
        ) -> Result<(), StoreError> {
            Err(StoreError::NotFound)
        }
        async fn begin_rotation(
            &self,
            _: fort_store::types::BeginRotation,
        ) -> Result<(), StoreError> {
            Err(StoreError::NotFound)
        }
        async fn settle(&self, _: fort_store::types::Settle) -> Result<(), StoreError> {
            Err(StoreError::NotFound)
        }
    }

    struct Fixed;
    impl HostInterfaces for Fixed {
        fn non_loopback_addrs(&self) -> Vec<IpAddr> {
            vec!["10.0.0.5".parse().unwrap()]
        }
    }

    fn project(n: u64) -> ProjectId {
        ProjectId::from_ulid(Ulid::from_parts(1, u128::from(n)))
    }

    fn provider(n: u64, name: &str, status: ProviderStatus) -> ProviderRecord {
        ProviderRecord {
            id: ProviderId::from_ulid(Ulid::from_parts(2, u128::from(n))),
            project_id: project(1),
            name: ProviderName::new(name).unwrap(),
            kind: ProviderKind::Anthropic,
            mode: CredentialMode::ApiKey,
            params: ProviderParams::Anthropic {
                auth: fort_core::provider::AnthropicAuth::XApiKey,
            },
            template_version: 1,
            profile_id: format!("arc-p1-{name}"),
            profile_sha256: [0; 32],
            env: ProviderEnv::default(),
            status,
        }
    }

    fn inputs(table: &Arc<Table>) -> (ToolhostDeployInputs, Arc<ForbiddenCache>) {
        let mut cfg = DaemonConfig::default();
        cfg.openshell.docker0_ip = "172.17.0.1".into();
        let cache = Arc::new(ForbiddenCache::new(Arc::new(cfg), Arc::new(Fixed)));
        let repo: Arc<dyn ProviderRepo> = table.clone();
        (ToolhostDeployInputs::new(repo, cache.clone()), cache)
    }

    #[tokio::test]
    async fn deploy_inputs_reads_store_each_call() {
        // R88: no cache, so a provider added between two deploys is seen by the second.
        let table = Arc::new(Table::default());
        table
            .rows
            .lock()
            .unwrap()
            .push(provider(1, "anthropic", ProviderStatus::Ready {}));
        let (i, _) = inputs(&table);
        let first = i.providers(&project(1)).await.unwrap();
        assert_eq!(
            first.keys().map(ProviderName::as_str).collect::<Vec<_>>(),
            ["anthropic"]
        );
        let degraded = ProviderStatus::Degraded {
            recovery: "reauthorize".into(),
        };
        table
            .rows
            .lock()
            .unwrap()
            .push(provider(2, "openai", degraded.clone()));
        let second = i.providers(&project(1)).await.unwrap();
        assert_eq!(second.len(), 2);
        assert_eq!(
            second[&ProviderName::new("openai").unwrap()].status,
            degraded
        );
        assert!(i.providers(&project(2)).await.unwrap().is_empty());
        assert_eq!(table.reads.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn deploy_inputs_forbidden_is_current() {
        let (i, cache) = inputs(&Arc::new(Table::default()));
        let set = i.forbidden();
        assert_eq!(set, cache.current().set);
        assert!(set.matches_any(&fort_core::toolhost::HostOrNet::Ip(
            "172.17.0.1".parse().unwrap()
        )));
    }

    #[tokio::test]
    async fn deploy_inputs_store_error_fails() {
        // contract: ENF-011 (a store error fails the deploy closed)
        let table = Arc::new(Table::default());
        *table.down.lock().unwrap() = true;
        let (i, _) = inputs(&table);
        assert!(matches!(
            i.providers(&project(1)).await,
            Err(RuntimeError::Unavailable { .. })
        ));
    }
}
