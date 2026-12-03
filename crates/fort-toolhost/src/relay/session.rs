//! `Mcp-Session-Id` bindings (design/10 §3.8, TLH-010): `(server, rev, session id) → agent`, at
//! most `session_binding_max`, idle TTL, LRU. Only a digest of the id is held, so the relay keeps
//! no tool-server secret. After a restart the first agent to present an id binds it [decision].

use std::collections::{BTreeSet, HashMap};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use fort_core::ids::AgentId;
use fort_core::toolhost::ToolServerName;
use fort_core::{MonotonicInstant, ProjectId};
use sha2::{Digest, Sha256};

use super::RelayError;

/// A binding's key.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct SessionKey {
    project: ProjectId,
    server: ToolServerName,
    rev: u32,
    digest: [u8; 32],
}

impl SessionKey {
    pub fn new(project: ProjectId, server: ToolServerName, rev: u32, session_id: &[u8]) -> Self {
        Self {
            project,
            server,
            rev,
            digest: Sha256::digest(session_id).into(),
        }
    }
}

struct Bound {
    agent: AgentId,
    last_used: MonotonicInstant,
    seq: u64,
}

#[derive(Default)]
struct State {
    map: HashMap<SessionKey, Bound>,
    /// `(last_used, seq)`: `seq` is unique per insert or touch, so ties in time never collide.
    lru: BTreeSet<(MonotonicInstant, u64)>,
    by_seq: HashMap<u64, SessionKey>,
    next: u64,
}

pub(crate) struct Sessions {
    max: usize,
    idle: Duration,
    state: Mutex<State>,
}

impl Sessions {
    pub fn new(max: u32, idle: Duration) -> Self {
        Self {
            max: usize::try_from(max).unwrap_or(usize::MAX),
            idle,
            state: Mutex::new(State::default()),
        }
    }

    /// Step 12, under one lock: an unseen id binds to `agent`; its own agent passes; another agent
    /// is `SessionMismatch`.
    pub fn check_or_bind(
        &self,
        key: SessionKey,
        agent: AgentId,
        now: MonotonicInstant,
    ) -> Result<(), RelayError> {
        let mut s = self.lock();
        s.expire(now, self.idle);
        match s.map.get(&key).map(|b| b.agent) {
            Some(owner) if owner != agent => Err(RelayError::SessionMismatch),
            _ => {
                s.put(key, agent, now, self.max);
                Ok(())
            }
        }
    }

    /// Step 16: a session id the upstream returned binds to the requesting agent. The first
    /// binding stands: when another agent holds the id this returns `false` and changes nothing
    /// (the owner's binding, `last_used` and LRU position stay), and the caller refuses the
    /// response.
    pub fn bind(&self, key: SessionKey, agent: AgentId, now: MonotonicInstant) -> bool {
        let mut s = self.lock();
        s.expire(now, self.idle);
        if s.map.get(&key).is_some_and(|b| b.agent != agent) {
            return false;
        }
        s.put(key, agent, now, self.max);
        true
    }

    /// After a 2xx/404 DELETE.
    pub fn unbind(&self, key: &SessionKey) {
        self.lock().remove(key);
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.lock().map.len()
    }
}

impl State {
    fn put(&mut self, key: SessionKey, agent: AgentId, now: MonotonicInstant, max: usize) {
        self.remove(&key);
        while self.map.len() >= max {
            let Some((_, seq)) = self.lru.pop_first() else {
                break;
            };
            if let Some(k) = self.by_seq.remove(&seq) {
                self.map.remove(&k);
            }
        }
        let seq = self.next;
        self.next = self.next.wrapping_add(1);
        self.lru.insert((now, seq));
        self.by_seq.insert(seq, key.clone());
        self.map.insert(
            key,
            Bound {
                agent,
                last_used: now,
                seq,
            },
        );
    }

    fn remove(&mut self, key: &SessionKey) {
        if let Some(b) = self.map.remove(key) {
            self.lru.remove(&(b.last_used, b.seq));
            self.by_seq.remove(&b.seq);
        }
    }

    fn expire(&mut self, now: MonotonicInstant, idle: Duration) {
        while let Some(&(at, seq)) = self.lru.first() {
            if now.saturating_duration_since(at) < idle {
                break;
            }
            self.lru.pop_first();
            if let Some(k) = self.by_seq.remove(&seq) {
                self.map.remove(&k);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(id: &str) -> SessionKey {
        let p = ProjectId::from_ulid(ulid::Ulid(1));
        SessionKey::new(p, ToolServerName::new("ops").unwrap(), 1, id.as_bytes())
    }

    fn agent(n: u128) -> AgentId {
        AgentId::from_ulid(ulid::Ulid(n))
    }

    const T: MonotonicInstant = MonotonicInstant(1_000);

    #[test]
    fn session_bind_and_mismatch() {
        let s = Sessions::new(10, Duration::from_mins(1));
        s.check_or_bind(key("s1"), agent(1), T).unwrap();
        assert_eq!(
            s.check_or_bind(key("s1"), agent(2), T),
            Err(RelayError::SessionMismatch)
        );
        s.check_or_bind(key("s1"), agent(1), T).unwrap();
        s.bind(key("s1"), agent(2), T);
        assert_eq!(
            s.check_or_bind(key("s1"), agent(2), T),
            Err(RelayError::SessionMismatch)
        );
        s.unbind(&key("s1"));
        s.check_or_bind(key("s1"), agent(2), T).unwrap();
        let other_rev = SessionKey::new(
            ProjectId::from_ulid(ulid::Ulid(1)),
            ToolServerName::new("ops").unwrap(),
            2,
            b"s1",
        );
        s.check_or_bind(other_rev, agent(1), T).unwrap();
    }

    #[test]
    fn session_same_instant_lru() {
        let s = Sessions::new(3, Duration::from_mins(1));
        for (i, id) in ["a", "b", "c", "d"].iter().enumerate() {
            s.bind(key(id), agent(i as u128 + 1), T);
        }
        assert_eq!(s.len(), 3);
        // "a" (the oldest insert at the same instant) was evicted, so anyone may bind it again.
        s.check_or_bind(key("a"), agent(9), T).unwrap();
        assert_eq!(
            s.check_or_bind(key("d"), agent(9), T),
            Err(RelayError::SessionMismatch)
        );
    }

    #[test]
    fn session_bind_conflict_changes_nothing() {
        // contract: TLH-010
        let s = Sessions::new(3, Duration::from_mins(1));
        let t = |n| T.saturating_add(Duration::from_secs(n));
        // "a" is the oldest binding, then "b" and "c" fill the table.
        assert!(s.bind(key("a"), agent(1), t(0)));
        assert!(s.bind(key("b"), agent(2), t(1)));
        assert!(s.bind(key("c"), agent(3), t(2)));
        // Another agent's bind of "a" is refused and refreshes nothing: "a" stays the first to be
        // evicted, so a fourth id pushes it out and not "b".
        assert!(!s.bind(key("a"), agent(2), t(3)));
        assert!(s.bind(key("d"), agent(4), t(4)));
        for id in ["b", "c", "d"] {
            assert_eq!(
                s.check_or_bind(key(id), agent(9), t(5)),
                Err(RelayError::SessionMismatch)
            );
        }
        s.check_or_bind(key("a"), agent(9), t(5)).unwrap();
        // That bind evicted "b" (the oldest of the rest), so a free key binds.
        assert!(s.bind(key("b"), agent(2), t(5)));
        // The owner of "d" binds it again; another agent is refused.
        assert!(s.bind(key("d"), agent(4), t(6)));
        assert!(!s.bind(key("d"), agent(9), t(7)));
        assert_eq!(
            s.check_or_bind(key("d"), agent(9), t(7)),
            Err(RelayError::SessionMismatch)
        );
    }

    #[test]
    fn session_idle_expiry() {
        let s = Sessions::new(10, Duration::from_mins(1));
        s.bind(key("a"), agent(1), T);
        let later = T.saturating_add(Duration::from_mins(1));
        s.check_or_bind(key("a"), agent(2), later).unwrap();
    }
}
