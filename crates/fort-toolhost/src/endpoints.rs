//! The endpoint table the relay reads (design/10 §3.4): per `(project, name)` the serving
//! revision, or `None` for "known, not serving". A read only clones an `Arc` under the lock;
//! writers replace the map whole, so a reader never sees a half-written entry.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, RwLock};
use std::time::Duration;

use fort_core::ProjectId;
use fort_core::toolhost::ToolServerName;
use zeroize::Zeroizing;

use crate::host::EndpointLookup;
use crate::spec::ToolServerSpec;

/// What the relay needs of one rev's spec: its MCP path, request body limit and how long to wait
/// for response headers. Fixed per rev, so a rolling replace forwards each rev to its own path.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct UpstreamRoute {
    pub path: Arc<str>,
    pub max_body_bytes: u32,
    pub response_headers: Duration,
}

impl UpstreamRoute {
    pub fn of(spec: &ToolServerSpec) -> Self {
        Self {
            path: Arc::from(spec.path.as_str()),
            max_body_bytes: spec.mcp.max_body_bytes,
            response_headers: spec.response_headers_timeout,
        }
    }

    #[cfg(test)]
    pub fn test() -> Self {
        Self {
            path: Arc::from("/mcp"),
            max_body_bytes: 1_048_576,
            response_headers: Duration::from_mins(2),
        }
    }
}

/// The revision a tool server serves from. No `Debug`: it holds the relay token.
#[derive(Clone)]
pub(crate) struct Serving {
    pub addr: SocketAddr,
    pub rev: u32,
    /// `x-fort-relay-token` for this container (base64url).
    pub token: Arc<Zeroizing<String>>,
    pub route: UpstreamRoute,
    in_flight: Arc<AtomicUsize>,
}

impl Serving {
    pub fn new(
        addr: SocketAddr,
        rev: u32,
        token: Arc<Zeroizing<String>>,
        route: UpstreamRoute,
    ) -> Self {
        let in_flight = Arc::new(AtomicUsize::new(0));
        Self {
            addr,
            rev,
            token,
            route,
            in_flight,
        }
    }

    /// The same rev at a new address (Docker restarted it); the in-flight counter is shared, so
    /// one rev never has two.
    pub fn with_addr(&self, addr: SocketAddr) -> Self {
        Self {
            addr,
            ..self.clone()
        }
    }

    /// Counts one relay request until the guard drops (the drain, design/10 §3.4 step 4).
    fn enter(&self) -> InFlight {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        InFlight(self.in_flight.clone())
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }
}

/// One relay request in flight; decrements its revision's counter on drop.
pub(crate) struct InFlight(Arc<AtomicUsize>);

impl Drop for InFlight {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

type Map = HashMap<(ProjectId, ToolServerName), Option<Serving>>;

#[derive(Default)]
pub(crate) struct EndpointTable {
    map: RwLock<Arc<Map>>,
}

impl EndpointTable {
    fn snapshot(&self) -> Arc<Map> {
        self.map
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn update(&self, f: impl FnOnce(&mut Map)) {
        let mut guard = self.map.write().unwrap_or_else(PoisonError::into_inner);
        let mut next = Map::clone(&guard);
        f(&mut next);
        *guard = Arc::new(next);
    }

    pub fn lookup(&self, project: &ProjectId, name: &ToolServerName) -> EndpointLookup {
        match self.snapshot().get(&(*project, name.clone())) {
            Some(Some(s)) => EndpointLookup::Healthy(s.addr),
            Some(None) => EndpointLookup::NotReady,
            None => EndpointLookup::Unknown,
        }
    }

    /// The serving revision and a guard on it, taken under the read lock (the relay, M12c).
    pub fn serving(&self, p: &ProjectId, n: &ToolServerName) -> Option<(Serving, InFlight)> {
        let map = self.map.read().unwrap_or_else(PoisonError::into_inner);
        let s = map.get(&(*p, n.clone()))?.clone()?;
        let guard = s.enter();
        Some((s, guard))
    }

    /// Switches to `serving` (`None`: not serving); the old rev's count, read under the lock.
    pub fn set(&self, project: ProjectId, name: ToolServerName, serving: Option<Serving>) -> usize {
        let mut old = 0;
        self.update(|m| {
            let replaced = m.insert((project, name), serving).flatten();
            old = replaced.map_or(0, |s| s.in_flight());
        });
        old
    }

    pub fn forget(&self, project: ProjectId, name: ToolServerName) {
        self.update(|m| {
            m.remove(&(project, name));
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // A request on rev 4 is counted at the switch to rev 5 and until its guard drops.
    #[test]
    fn endpoints_guard_survives_switch() {
        let t = EndpointTable::default();
        let p = ProjectId::from_ulid(ulid::Ulid::from_parts(1, 1));
        let n = ToolServerName::new("ops").unwrap();
        let addr: SocketAddr = "172.30.0.2:8080".parse().unwrap();
        let token = Arc::new(Zeroizing::new("t".to_owned()));
        t.set(
            p,
            n.clone(),
            Some(Serving::new(addr, 4, token.clone(), UpstreamRoute::test())),
        );
        let (old, guard) = t.serving(&p, &n).unwrap();
        assert_eq!(
            t.set(
                p,
                n.clone(),
                Some(Serving::new(addr, 5, token, UpstreamRoute::test()))
            ),
            1
        );
        assert_eq!(old.in_flight(), 1);
        let (new, _g) = t.serving(&p, &n).unwrap();
        assert_eq!((old.rev, new.rev), (4, 5));
        drop(guard);
        assert_eq!(old.in_flight(), 0);
        assert_eq!(t.set(p, n.clone(), None), 1, "rev 5 holds its own request");
        assert!(t.serving(&p, &n).is_none());
    }

    // A rev re-addressed after a restart keeps its one in-flight counter.
    #[test]
    fn with_addr_shares_counter() {
        let token = Arc::new(Zeroizing::new("t".to_owned()));
        let s = Serving::new(
            "172.30.0.2:8080".parse().unwrap(),
            4,
            token,
            UpstreamRoute::test(),
        );
        let guard = s.enter();
        let moved = s.with_addr("172.30.0.9:8080".parse().unwrap());
        assert_eq!((moved.in_flight(), moved.rev), (1, 4));
        drop(guard);
        assert_eq!(moved.in_flight(), 0);
    }
}
