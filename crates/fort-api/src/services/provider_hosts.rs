//! `ProviderHostLookup` over an in-memory snapshot (design/04 §3.6, design/08 §3.9, SPA-465).
//!
//! The snapshot maps each live agent to its declared providers and their host sets: the
//! active bundle's declared providers, matched by name to the agent's project's registered
//! providers that are `ready` or `degraded`, with the hosts `ProviderProfiles::endpoints`
//! gives (the set the compiler puts in the sandbox's rules). fortd calls
//! [`ProviderHosts::refresh`] on a timer; [`ProviderHosts::provider_for`] only reads the
//! snapshot. The answer is evidence only (`summary.provider`) and feeds no decision
//! (ENF-004): a failed read publishes an empty snapshot, so a broken lookup omits the name and
//! never guesses one.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use arc_swap::ArcSwap;
use fort_core::policy_ir::{AgentName, IpNet, PolicyIr, ProjectName};
use fort_core::provider::{
    ProviderHostLookup, ProviderName, ProviderProfiles, ProviderRecord, ProviderStatus,
};
use fort_core::runtime::ApplyId;
use fort_core::toolhost::HostOrNet;
use fort_core::{AgentId, BundleHash, Generation, OrgId, ProjectId};
use fort_store::StoreError;
use fort_store::repos::{AgentRepo, BundleRepo, ProviderRepo};
use fort_store::types::ProviderQuery;
use tokio::sync::Mutex;

/// What the lookup reads (all of it in `state.db`) and the templates that turn a provider row
/// into its hosts.
pub struct HostsDeps {
    /// The org whose active bundle is read.
    pub org: OrgId,
    /// The active bundle and its IR.
    pub bundles: Arc<dyn BundleRepo>,
    /// The live agents.
    pub agents: Arc<dyn AgentRepo>,
    /// The registered providers.
    pub providers: Arc<dyn ProviderRepo>,
    /// Endpoint extraction, as the compiler does it.
    pub profiles: Arc<dyn ProviderProfiles>,
}

/// Each agent's declared, usable providers with their hosts, sorted by provider name.
type Snapshot = BTreeMap<AgentId, Vec<(ProviderName, Vec<HostOrNet>)>>;

/// One agent's identity in the refresh key.
type AgentKey = (
    AgentId,
    ProjectId,
    ProjectName,
    AgentName,
    Option<Generation>,
);
/// What a published snapshot was built from: when all of it is unchanged, the rebuild (the
/// bundle read and the IR parse) is skipped. The apply id and the agent identities are in it
/// because a bundle removed and re-applied between two refreshes gives its agent a new id
/// while the bundle hash and the provider rows look the same.
#[derive(Clone, PartialEq, Eq)]
struct Key {
    bundle: BundleHash,
    apply: ApplyId,
    agents: Vec<AgentKey>,
    /// The usable provider rows, whole: every field that feeds `endpoints` is in them.
    providers: Vec<ProviderRecord>,
}

/// The last refresh: the key of the published snapshot (none after a failure or a discarded
/// build, so the next refresh rebuilds) and whether the current failure streak has logged.
#[derive(Default)]
struct Seen {
    key: Option<Key>,
    failing: bool,
}

/// A refresh's result.
enum Built {
    /// No active bundle: nothing is declared.
    NoBundle,
    /// The store is as the published snapshot's key says.
    Unchanged,
    /// A new snapshot and its key.
    Fresh(Key, Snapshot),
    /// The active apply changed while the snapshot was built; it is discarded.
    Moved,
}

/// A read that failed or returned what the store can never hold.
enum ReadError {
    Store(StoreError),
    /// The active bundle's row is missing or its IR does not decode.
    Corrupt,
}

impl From<StoreError> for ReadError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

/// [`ProviderHostLookup`] over an in-memory snapshot, rebuilt by [`Self::refresh`].
pub struct ProviderHosts {
    deps: HostsDeps,
    current: ArcSwap<Snapshot>,
    seen: Mutex<Seen>,
}

impl ProviderHosts {
    /// A lookup over `deps` with an empty snapshot, until the first [`Self::refresh`].
    pub fn new(deps: HostsDeps) -> Self {
        Self {
            deps,
            current: ArcSwap::from_pointee(Snapshot::new()),
            seen: Mutex::new(Seen::default()),
        }
    }

    /// Rebuilds the snapshot from the store when anything it was built from changed. Any read
    /// error publishes an empty snapshot, never the previous one, and logs once per failure
    /// streak; an apply that lands during the build publishes an empty one too, and the next
    /// refresh rebuilds.
    pub async fn refresh(&self) {
        let mut seen = self.seen.lock().await;
        match self.build(seen.key.as_ref()).await {
            Ok(Built::Unchanged) => seen.failing = false,
            Ok(Built::Fresh(key, snapshot)) => {
                self.current.store(Arc::new(snapshot));
                seen.key = Some(key);
                seen.failing = false;
            }
            Ok(Built::NoBundle) => {
                self.publish_empty(&mut seen);
                seen.failing = false;
            }
            Ok(Built::Moved) => self.publish_empty(&mut seen),
            Err(e) => {
                self.publish_empty(&mut seen);
                if !seen.failing {
                    seen.failing = true;
                    log_failure(&e);
                }
            }
        }
    }

    fn publish_empty(&self, seen: &mut Seen) {
        self.current.store(Arc::new(Snapshot::new()));
        seen.key = None;
    }

    async fn build(&self, published: Option<&Key>) -> Result<Built, ReadError> {
        let d = &self.deps;
        let Some(active) = d.bundles.active(&d.org).await? else {
            return Ok(Built::NoBundle);
        };
        let key = Key {
            bundle: active.bundle_hash,
            apply: active.apply_id,
            agents: self.agents().await?,
            providers: self.usable_providers().await?,
        };
        if published == Some(&key) {
            return Ok(Built::Unchanged);
        }
        let stored = d.bundles.get(&active.bundle_hash).await?;
        let stored = stored.ok_or(ReadError::Corrupt)?;
        let ir: PolicyIr = serde_json::from_str(&stored.ir_json).map_err(|_| ReadError::Corrupt)?;
        let snapshot = snapshot(&ir, &key, d.profiles.as_ref());
        // Agents only change with an apply: if the active apply moved while we read, the agent
        // ids and the IR may come from different applies, so nothing is published.
        let again = d.bundles.active(&d.org).await?;
        if again.map(|a| a.apply_id) != Some(active.apply_id) {
            return Ok(Built::Moved);
        }
        Ok(Built::Fresh(key, snapshot))
    }

    /// The org's live agents' identities, by id.
    async fn agents(&self) -> Result<Vec<AgentKey>, ReadError> {
        let d = &self.deps;
        let mut agents: Vec<AgentKey> = d
            .agents
            .desired_all()
            .await?
            .into_iter()
            .filter(|a| a.org_id == d.org && a.deleted_at.is_none())
            .map(|a| {
                let r = a.agent;
                (r.id, r.project_id, r.project_name, r.name, a.generation)
            })
            .collect();
        agents.sort_by_key(|a| a.0);
        Ok(agents)
    }

    /// The org's `ready` and `degraded` provider rows, by id.
    async fn usable_providers(&self) -> Result<Vec<ProviderRecord>, ReadError> {
        let d = &self.deps;
        let q = ProviderQuery {
            org: d.org.clone(),
            project: None,
            status: None,
        };
        let mut rows = d.providers.list(q).await?;
        rows.retain(|r| {
            matches!(
                r.status,
                ProviderStatus::Ready {} | ProviderStatus::Degraded { .. }
            )
        });
        rows.sort_by_key(|r| r.id);
        Ok(rows)
    }
}

/// Each agent of `key` to the providers `ir` declares for it that have a usable row in its
/// project, with their hosts. A declared name with no such row is left out.
fn snapshot(ir: &PolicyIr, key: &Key, profiles: &dyn ProviderProfiles) -> Snapshot {
    let mut snapshot = Snapshot::new();
    for (id, project_id, project_name, name, _) in &key.agents {
        let declared = ir
            .projects
            .get(project_name)
            .and_then(|p| p.agents.get(name))
            .map(|a| &a.runtime.providers);
        let entries: Vec<_> = declared
            .into_iter()
            .flatten()
            .filter_map(|provider| {
                let row = key
                    .providers
                    .iter()
                    .find(|p| &p.project_id == project_id && &p.name == provider)?;
                Some((provider.clone(), profiles.endpoints(row)))
            })
            .collect();
        if !entries.is_empty() {
            snapshot.insert(*id, entries);
        }
    }
    snapshot
}

/// The one line of a failure streak; it names no host and no provider.
fn log_failure(e: &ReadError) {
    let error = match e {
        ReadError::Store(e) => e.to_string(),
        ReadError::Corrupt => "the active bundle is missing or does not decode".to_owned(),
    };
    tracing::warn!(
        error = %error,
        "provider host lookup: read failed; summary.provider is omitted until a read succeeds"
    );
}

impl ProviderHostLookup for ProviderHosts {
    fn provider_for(&self, agent: AgentId, dst_host: &str) -> Option<ProviderName> {
        let snapshot = self.current.load();
        let mut hits = snapshot
            .get(&agent)?
            .iter()
            .filter(|(_, hosts)| matches(hosts, dst_host))
            .map(|(name, _)| name);
        let first = hits.next()?;
        if let Some(second) = hits.next() {
            tracing::debug!(
                agent = %agent,
                first = %first,
                second = %second,
                "two declared providers match one destination; the first by name is named"
            );
        }
        Some(first.clone())
    }
}

/// True if `dst_host` is one of `endpoints` (design/08 §3.9): case-insensitive, one trailing dot
/// dropped; an IP literal (IPv4-mapped IPv6 unmapped) matches an equal address or a network
/// that contains it; a name matches a host pattern label by label. Anything else (a port, a
/// path, an empty label) matches nothing.
fn matches(endpoints: &[HostOrNet], dst_host: &str) -> bool {
    let host = dst_host
        .strip_suffix('.')
        .unwrap_or(dst_host)
        .to_ascii_lowercase();
    if let Ok(ip) = host.parse::<IpAddr>() {
        let ip = unmapped(ip);
        return endpoints.iter().any(|e| match e {
            HostOrNet::Ip(e) => unmapped(*e) == ip,
            HostOrNet::Net(n) => contains(n, ip),
            HostOrNet::Host(p) => p.as_str().parse().is_ok_and(|e: IpAddr| unmapped(e) == ip),
        });
    }
    let name_ok = !host.is_empty()
        && host.split('.').all(|l| !l.is_empty())
        && host
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'.');
    name_ok
        && endpoints.iter().any(|e| match e {
            HostOrNet::Host(p) => {
                p.as_str().parse::<IpAddr>().is_err() && host_matches(p.as_str(), &host)
            }
            HostOrNet::Ip(_) | HostOrNet::Net(_) => false,
        })
}

fn unmapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

/// True if the network `n` holds `ip` (same address family).
fn contains(n: &IpNet, ip: IpAddr) -> bool {
    let prefix = u32::from(n.prefix());
    match (n.addr(), ip) {
        (IpAddr::V4(net), IpAddr::V4(a)) => {
            let shift = 32 - prefix.min(32);
            net.to_bits().checked_shr(shift).unwrap_or(0)
                == a.to_bits().checked_shr(shift).unwrap_or(0)
        }
        (IpAddr::V6(net), IpAddr::V6(a)) => {
            let shift = 128 - prefix.min(128);
            net.to_bits().checked_shr(shift).unwrap_or(0)
                == a.to_bits().checked_shr(shift).unwrap_or(0)
        }
        _ => false,
    }
}

/// The label rule of design/01 §3.4 for one concrete host: labels compared from the right, `*`
/// matches any run of characters within one label, and a whole first label `**` matches one or
/// more labels.
fn host_matches(pattern: &str, host: &str) -> bool {
    let labels: Vec<&str> = host.split('.').collect();
    let all: Vec<&str> = pattern.split('.').collect();
    let (any_prefix, rest) = match all.split_first() {
        Some((&"**", rest)) => (true, rest),
        _ => (false, all.as_slice()),
    };
    let lengths = if any_prefix {
        labels.len() > rest.len()
    } else {
        labels.len() == rest.len()
    };
    lengths
        && rest
            .iter()
            .rev()
            .zip(labels.iter().rev())
            .all(|(p, l)| label_matches(p.as_bytes(), l.as_bytes()))
}

/// `*` matches any run of bytes; every other byte matches itself.
fn label_matches(pattern: &[u8], label: &[u8]) -> bool {
    match pattern.split_first() {
        None => label.is_empty(),
        Some((b'*', rest)) => {
            (0..=label.len()).any(|i| label.get(i..).is_some_and(|t| label_matches(rest, t)))
        }
        Some((c, rest)) => label
            .split_first()
            .is_some_and(|(d, t)| c == d && label_matches(rest, t)),
    }
}

#[cfg(test)]
#[path = "provider_hosts_tests.rs"]
mod tests;
