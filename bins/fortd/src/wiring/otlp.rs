//! Wires the OTLP receiver (design/04 §3.5, M06d): reads the bearer token file, builds the
//! ledger's `LedgerIngest` over the writer and the receiver over it, and binds `127.0.0.1:7417`
//! now, so a bad token file or a busy port stops fortd from starting. Daemon composition (M08i)
//! builds `OtlpWiring`; until then the component reports itself unwired.

use std::path::Path;
use std::sync::Arc;

use fort_config::ledger::LedgerConfig;
use fort_core::Clock;
use fort_core::provider::{ProviderHostLookup, SecretString};
use fort_core::runtime::SandboxIndex;
use fort_ledger::ingest::{IngestConfig, IngestDeps, LedgerIngest};
use fort_ledger::writer::LedgerWriter;
use fort_openshell::ServerBeats;
use fort_openshell::otlp::{OtlpConfig, OtlpError, OtlpReceiver};
use fort_store::repos::LedgerRepo;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use super::{Deps, WiringError};

/// The longest token accepted.
const MAX_TOKEN: usize = 256;

/// What the receiver needs from the rest of fortd.
#[derive(Clone)]
pub(crate) struct OtlpWiring {
    /// The running ledger writer; the ingest uses only its ingest queue (LED-013).
    pub(crate) writer: LedgerWriter,
    /// `ledger.db`, for the dedupe lookup.
    pub(crate) ledger: Arc<dyn LedgerRepo>,
    /// Sandbox → agent routing, shared with the reconciler.
    pub(crate) index: Arc<SandboxIndex>,
    /// Entry times.
    pub(crate) clock: Arc<dyn Clock>,
    /// fortd's shutdown.
    pub(crate) shutdown: CancellationToken,
    /// fortd's serve barrier: the listener binds at `spawn`, and serves once it reads `true`.
    pub(crate) serve: tokio::sync::watch::Receiver<bool>,
    /// Names the provider of an agent's destination host (`summary.provider`, SPA-465).
    pub(crate) provider_hosts: Arc<dyn ProviderHostLookup>,
}

fn failed(reason: String) -> WiringError {
    WiringError::Failed {
        component: "otlp",
        reason,
    }
}

/// The token in `path` (D12): readable, no group or other permission bits (Unix), one trailing
/// newline trimmed, then 1–256 printable ASCII bytes without spaces. A failure names the path
/// and the rule, never the content.
pub(crate) fn read_token(path: &Path) -> Result<SecretString, WiringError> {
    let shown = path.display();
    // Unusable key material exits 78 (OPS-018; coordinator decision `M08i2-r6 1a`).
    let rule = |r: &str| WiringError::Key {
        component: "otlp",
        reason: format!("{shown}: {r}"),
    };
    let meta = std::fs::metadata(path).map_err(|_| rule("cannot be read"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(rule("must not be readable by group or others (0600)"));
        }
    }
    #[cfg(not(unix))]
    let _ = meta;
    let raw = SecretString::new(std::fs::read_to_string(path).map_err(|_| rule("cannot be read"))?);
    let text = raw.expose();
    let text = text
        .strip_suffix("\r\n")
        .or_else(|| text.strip_suffix('\n'))
        .unwrap_or(text);
    let ok = (1..=MAX_TOKEN).contains(&text.len()) && text.bytes().all(|c| c.is_ascii_graphic());
    if !ok {
        return Err(rule(
            "must hold 1-256 printable ASCII characters without spaces",
        ));
    }
    Ok(SecretString::new(text.to_owned()))
}

/// Builds the ingest and the receiver and binds the listener; the future serves until
/// `w.shutdown`.
pub(crate) fn build(
    ledger: &LedgerConfig,
    w: OtlpWiring,
) -> Result<
    (
        impl Future<Output = Result<(), OtlpError>> + Send + use<>,
        ServerBeats,
    ),
    WiringError,
> {
    let token = read_token(&ledger.otlp.token_path)?;
    if u64::from(ledger.otlp.max_message_bytes) > ledger.ingest_queue_max_bytes {
        // Such a request can only be stored as `oversized` loss (D11); SPA-400 adds the check
        // to fort-config.
        tracing::warn!(
            max_message_bytes = ledger.otlp.max_message_bytes,
            ingest_queue_max_bytes = ledger.ingest_queue_max_bytes,
            "ledger.otlp.max_message_bytes exceeds ledger.ingest_queue_max_bytes"
        );
    }
    let ingest = LedgerIngest::new(IngestDeps {
        writer: w.writer,
        ledger: w.ledger,
        index: w.index,
        clock: w.clock,
        config: IngestConfig::from_config(ledger),
    })
    .with_provider_hosts(w.provider_hosts);
    let cfg = OtlpConfig::from_config(ledger, token);
    let receiver = OtlpReceiver::new(cfg, Arc::new(ingest)).map_err(|e| failed(e.to_string()))?;
    let beats = receiver.beats();
    let serve = receiver
        .bind(w.shutdown)
        .map_err(|e| failed(e.to_string()))?;
    Ok((serve, beats))
}

/// Builds the receiver and spawns it on `tasks`; its beats are the watchdog's (OPS-012).
pub(crate) fn spawn(deps: &Deps, tasks: &TaskTracker) -> Result<ServerBeats, WiringError> {
    let Some(w) = deps.otlp.clone() else {
        return Err(WiringError::NotImplemented { component: "otlp" });
    };
    let barrier = w.serve.clone();
    let (serve, beats) = build(&deps.config.ledger, w)?;
    tasks.spawn(async move {
        if super::released(barrier).await
            && let Err(e) = serve.await
        {
            tracing::error!(error = %e, "OTLP receiver stopped");
        }
    });
    Ok(beats)
}

#[cfg(test)]
#[path = "otlp_tests.rs"]
mod tests;
