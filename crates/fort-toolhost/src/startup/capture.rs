//! Capture before verified cleanup; no raw output survives this future.
use super::cache::{AttemptKey, Entry, StartupBook};
use crate::{
    actor::{Actor, Running},
    container::{
        builder::{Print, startup_redactions},
        labels::ContainerLabels,
    },
};
use fort_core::{ProjectId, policy_ir::CredentialRef};
use std::sync::Arc;
use tokio::time::{Duration, Instant, timeout_at};
use zeroize::Zeroizing;

pub(crate) struct CaptureSource {
    pub key: AttemptKey,
    pub cid: String,
    pub project: ProjectId,
    pub credentials: Vec<CredentialRef>,
    pub prints: Option<Vec<Print>>,
    pub token: Arc<Zeroizing<String>>,
    pub probe: bool,
}
impl CaptureSource {
    pub fn created(
        spec: &crate::ToolServerSpec,
        cid: String,
        hash: fort_core::toolhost::SpecHash,
        revision: u32,
        prints: Vec<Print>,
        token: Zeroizing<String>,
    ) -> Self {
        Self {
            key: AttemptKey {
                id: spec.id,
                revision,
                hash,
            },
            cid,
            project: spec.project,
            credentials: spec.credentials.iter().take(16).cloned().collect(),
            prints: (spec.credentials.len() <= 16 && prints.len() <= 16).then_some(prints),
            token: Arc::new(token),
            probe: spec.probe.is_some(),
        }
    }
    pub fn running(r: &Running) -> Self {
        Self {
            key: AttemptKey {
                id: r.spec.id,
                revision: r.rev,
                hash: r.hash,
            },
            cid: r.container_id.clone(),
            project: r.spec.project,
            credentials: r.spec.credentials.iter().take(16).cloned().collect(),
            prints: r
                .cred_prints
                .as_ref()
                .filter(|p| r.spec.credentials.len() <= 16 && p.len() <= 16)
                .cloned(),
            token: r.serving.token.clone(),
            probe: r.spec.probe.is_some(),
        }
    }
}
impl Actor {
    pub(crate) fn uncaptured_startup(
        &mut self,
        revision: u32,
        hash: fort_core::toolhost::SpecHash,
    ) {
        if self.is_probe {
            return;
        }
        let key = AttemptKey {
            id: self.id,
            revision,
            hash,
        };
        if self.startup_failure == Some(key) {
            return;
        }
        self.shared.startup.start(self.shared.stop.clone());
        self.startup_failure = Some(key);
        self.shared.startup.clear(&self.id);
        if let Some((project, _)) = &self.key {
            let entry = StartupBook::entry(
                key,
                *project,
                Vec::new(),
                None,
                self.shared.deps.clock.now(),
            );
            self.shared.startup.insert(entry, None);
        }
    }
    pub(crate) async fn capture_startup(&mut self, source: CaptureSource) {
        if source.probe {
            return;
        }
        self.startup_failure = Some(source.key);
        let shared = self.shared.clone();
        let book = shared.startup.clone();
        book.start(shared.stop.clone());
        book.clear(&self.id);
        let mut entry = StartupBook::entry(
            source.key,
            source.project,
            source.credentials.clone(),
            source.prints.clone(),
            shared.deps.clock.now(),
        );
        let Ok(_permit) = book.captures.clone().try_acquire_owned() else {
            book.insert(entry, None);
            return;
        };
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut stop = shared.stop.clone();
        let work = collect(&shared, &source, &mut entry, deadline);
        let result = tokio::select! {biased;_=stop.changed()=>None,result=timeout_at(deadline,work)=>result.ok().flatten()};
        book.insert(entry, result);
    }
}

async fn collect(
    shared: &crate::lifecycle::Shared,
    source: &CaptureSource,
    entry: &mut Entry,
    deadline: Instant,
) -> Option<super::render::Rendered> {
    let info = shared
        .deps
        .docker
        .inspect_container(&source.cid)
        .await
        .ok()
        .flatten()?;
    let labels = ContainerLabels::parse(&info.labels)?;
    if info.id != source.cid
        || labels.tool_server != source.key.id
        || labels.project != source.project
        || labels.rev != source.key.revision
        || labels.spec_hash != source.key.hash
        || labels.probe.is_some()
    {
        return None;
    }
    entry.exited = !info.running;
    entry.meta.exit_code = if info.running { None } else { info.exit_code };
    let given = match &source.prints {
        Some(p) => p.as_slice(),
        None if source.credentials.is_empty() => &[],
        None => return None,
    };
    let (redactor, now) = startup_redactions(
        &*shared.deps.secrets,
        source.project,
        &source.credentials,
        &source.token,
    )
    .await
    .ok()?;
    if now != given {
        return None;
    }
    let raw = shared.deps.docker.startup_output(&source.cid).await.ok()?;
    redactor.startup_lines(&raw, deadline, &shared.stop).ok()
}
