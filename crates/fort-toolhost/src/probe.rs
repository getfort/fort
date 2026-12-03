//! Removing one `doctor --probe` run's tool-server containers (design/06 §3.5.1; R89, R101; FU
//! on #194). It works from Docker's own listing, so it needs no actor and works after a
//! restart. Only containers Fort manages whose `fort.io/probe` value is exactly the run's are
//! touched (never by label alone). Fail closed: `Ok` only once a second listing finds none
//! left, so the reconciler keeps the run's rows and `RunProbe` stays refused until then.

use std::time::Duration;

use fort_core::ledger::payload::{EntryBody, ToolServerStopped, ToolStopCause};
use fort_core::runtime::ApplyId;
use fort_core::toolhost::ToolServerId;

use crate::container::DockerError;
use crate::container::labels::{self, ContainerLabels};
use crate::host::ToolHostError;
use crate::lifecycle::Shared;

/// The longest a probe's container gets to stop on its own. It holds no state and nothing waits on
/// its shutdown, and the start-up cleanup that removes it holds up the reconciler's start (M18d
/// run 10), so it never gets the full `stop_grace_secs`.
const PROBE_STOP_GRACE: Duration = Duration::from_secs(1);

fn docker_err(e: DockerError) -> ToolHostError {
    e.toolhost(ToolHostError::DockerUnavailable)
}

/// Stops and removes every container of run `probe_id`; how many it removed.
pub(crate) async fn remove(shared: &Shared, probe_id: &ApplyId) -> Result<u32, ToolHostError> {
    let run = probe_id.to_string();
    let (docker, cfg) = (&shared.deps.docker, &shared.deps.config);
    let grace = Duration::from_secs(u64::from(cfg.stop_grace_secs)).min(PROBE_STOP_GRACE);
    let gone = |r: Result<(), DockerError>| match r {
        Ok(()) | Err(DockerError::NotFound) => Ok(()),
        Err(e) => Err(docker_err(e)),
    };
    let found = listed(shared, &run).await?;
    for (cid, id) in &found {
        gone(docker.stop_container(cid, grace).await)?;
        gone(docker.remove_container(cid).await)?;
        shared.routes.remove(cid);
        let body = EntryBody::ToolServerStopped(ToolServerStopped {
            container_id: cid.clone(),
            cause: ToolStopCause::Orphan,
        });
        shared.record(*id, body).await;
    }
    if !listed(shared, &run).await?.is_empty() {
        tracing::warn!(probe = %run, "probe tool container still listed after removal");
        return Err(ToolHostError::DockerUnavailable);
    }
    u32::try_from(found.len()).map_err(|_| ToolHostError::DockerUnavailable)
}

/// The run's containers: managed by `fortd`, well labelled, `fort.io/probe` exactly `run`.
async fn listed(shared: &Shared, run: &str) -> Result<Vec<(String, ToolServerId)>, ToolHostError> {
    let filter = format!("{}={run}", labels::PROBE);
    let all = shared.deps.docker.list_containers(&filter).await;
    let ours = all.map_err(docker_err)?.into_iter().filter_map(|c| {
        let l = ContainerLabels::parse(&c.labels)?;
        (l.probe.as_deref() == Some(run)).then_some((c.id, l.tool_server))
    });
    Ok(ours.collect())
}
