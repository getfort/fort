//! The console's ledger entries (design/17 §6): `console_login` is durable and gates the
//! session; `console_logout` and `console_listener {stopped}` are best effort. None carries a
//! token, cookie or code.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use fort_core::clock::Clock;
use fort_core::identity::{IssuerName, PrincipalId};
use fort_core::ledger::{Actor, DurableSink, LedgerRecord, StreamRef};
use fort_core::ledger_payload::{
    ConsoleListener, ConsoleListenerState, ConsoleLogin, ConsoleLogout, ConsoleLogoutReason,
    EntryBody,
};

use crate::metrics::ConsoleMetrics;

/// Writes the console's entries on the `system` stream, actor System.
#[derive(Clone)]
pub(crate) struct Recorder {
    pub(crate) sink: Arc<dyn DurableSink>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) metrics: Arc<ConsoleMetrics>,
    pub(crate) timeout: Duration,
}

impl Recorder {
    async fn durable(&self, body: EntryBody) -> bool {
        let now = self.clock.now();
        match LedgerRecord::new(StreamRef::System, now, Actor::System {}, None, body, None) {
            Ok(rec) => self.sink.record_durable(rec, self.timeout).await.is_ok(),
            Err(_) => false,
        }
    }

    /// `console_login`, committed before the session exists; `false` means no session.
    pub(crate) async fn login(
        &self,
        principal: PrincipalId,
        issuer: IssuerName,
        session: String,
        peer: SocketAddr,
    ) -> bool {
        let body = EntryBody::ConsoleLogin(ConsoleLogin {
            principal,
            issuer,
            session,
            peer_ip: peer.ip().to_string(),
        });
        self.durable(body).await
    }

    /// `console_local_login` (design/18 §3), committed before the session exists; `false`
    /// means no session. `session_ref` is the opaque local session id.
    pub(crate) async fn local_login(
        &self,
        status: &fort_core::local_auth::LocalSessionStatus,
        peer: SocketAddr,
    ) -> bool {
        // A JSON-safe epoch, or no record and so no session (fail closed).
        let epoch = u64::try_from(status.credential_epoch.get())
            .ok()
            .and_then(|n| fort_core::ledger::U53::new(n).ok());
        let Some(credential_epoch) = epoch else {
            return false;
        };
        let body = EntryBody::ConsoleLocalLogin(fort_core::ledger_payload::ConsoleLocalLogin {
            principal: status.principal,
            credential_epoch,
            session_ref: status.id,
            peer_ip: peer.ip().to_string(),
        });
        self.durable(body).await
    }

    /// `console_logout`, best effort: spawned, never awaited by the caller.
    pub(crate) fn logout(
        &self,
        principal: PrincipalId,
        session: String,
        reason: ConsoleLogoutReason,
    ) {
        let me = self.clone();
        let body = EntryBody::ConsoleLogout(ConsoleLogout {
            principal,
            session,
            reason,
        });
        tokio::spawn(async move {
            if !me.durable(body).await {
                me.metrics.ledger_failure();
                tracing::warn!("console_logout not recorded");
            }
        });
    }

    /// `console_listener`: `started` must commit before the listener serves (the caller
    /// refuses to start on `false`); `stopped` is best effort.
    pub(crate) async fn listener(
        &self,
        state: ConsoleListenerState,
        listen: SocketAddr,
        tls: bool,
    ) -> bool {
        let body = EntryBody::ConsoleListener(ConsoleListener {
            state,
            listen: listen.to_string(),
            tls,
        });
        let ok = self.durable(body).await;
        if !ok && state == ConsoleListenerState::Stopped {
            self.metrics.ledger_failure();
            tracing::warn!("console_listener stopped not recorded");
        }
        ok
    }
}
