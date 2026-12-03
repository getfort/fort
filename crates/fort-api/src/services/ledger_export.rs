//! `ExportLedger` (design/04 §2.10, §3.9; LED-014): the streams the caller may export, as one
//! ustar archive sent in chunks of at most 64 KiB.
//!
//! `fort_ledger::export` writes to a blocking `Write`, so it runs on its own blocking thread
//! (`Handle::block_on`) into a [`ChunkWriter`] whose bounded std channel blocks only that thread
//! when the client is slow. A second blocking task (the bridge) moves chunks into the Tokio
//! channel the response stream reads; no Tokio blocking call is made inside `block_on`. The
//! export records `ledger_exported` only after the archive's last `flush()`, which waits until
//! the response stream has taken every chunk: a client that goes away first (the stream is
//! dropped, which also ends the bridge) fails the export, which then records nothing. An error
//! is the stream's last item.

use std::io::{self, Write};
use std::pin::Pin;
use std::sync::mpsc::{SyncSender, sync_channel};
use std::sync::{Arc, Condvar, Mutex};
use std::task::{Context, Poll};

use fort_config::manifest::Manifest;
use fort_core::identity::{AuthVia, Caller, CallerPrincipal, Permission};
use fort_core::ledger::payload::ExportId;
use fort_core::ledger::{Actor, Via};
use fort_ledger::export::{ExportDeps, ExportOut, ExportRequest, ExportedBy, export};
use fort_proto::v1::{ExportLedgerRequest, ExportLedgerResponse};
use tokio::runtime::Handle;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tonic::codegen::tokio_stream::Stream;
use tonic::{Request, Status};
use ulid::Ulid;

use super::ledger::{LedgerApi, LedgerServiceApi, Visible, list_scope, stream_ids};
use crate::authz::call_context;
use crate::convert::ledger::ms;
use crate::error::ApiError;

/// The largest chunk (design/04 §2.9).
pub(super) const CHUNK: usize = 64 * 1024;
/// Chunks the export thread may run ahead of the bridge.
const QUEUE: usize = 4;

type Item = Result<ExportLedgerResponse, Status>;

/// Chunks sent by the export and taken by the response stream, and whether that stream (or
/// the bridge feeding it) has gone.
#[derive(Default)]
struct Counts {
    sent: u64,
    taken: u64,
    closed: bool,
    /// The export is in its last `flush()`.
    flushing: bool,
}

/// [`Counts`] and the condition `flush()` waits on.
#[derive(Default)]
struct Handshake {
    counts: Mutex<Counts>,
    changed: Condvar,
}

impl Handshake {
    fn update(&self, f: impl FnOnce(&mut Counts)) {
        if let Ok(mut c) = self.counts.lock() {
            f(&mut c);
        }
        self.changed.notify_all();
    }
}

/// The export's `Write`: up to [`CHUNK`] bytes are buffered, then sent; `flush()` sends the
/// rest and waits until the response stream has taken every chunk, or has gone. Like a send
/// to a full queue, the wait follows the client's pace, never a storage timeout.
struct ChunkWriter {
    buf: Vec<u8>,
    tx: SyncSender<Item>,
    hs: Arc<Handshake>,
}

impl ChunkWriter {
    fn send(&mut self, data: Vec<u8>) -> io::Result<()> {
        self.hs.update(|c| c.sent = c.sent.saturating_add(1));
        let chunk = Ok(ExportLedgerResponse { data });
        self.tx
            .send(chunk)
            .map_err(|_| io::Error::from(io::ErrorKind::BrokenPipe))
    }
}

fn poisoned() -> io::Error {
    io::Error::other("export handshake poisoned")
}

impl Write for ChunkWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.buf.extend_from_slice(data);
        while self.buf.len() >= CHUNK {
            let rest = self.buf.split_off(CHUNK);
            let chunk = std::mem::replace(&mut self.buf, rest);
            self.send(chunk)?;
        }
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if !self.buf.is_empty() {
            let chunk = std::mem::take(&mut self.buf);
            self.send(chunk)?;
        }
        let mut c = self.hs.counts.lock().map_err(|_| poisoned())?;
        c.flushing = true;
        loop {
            if c.closed {
                return Err(io::ErrorKind::BrokenPipe.into());
            }
            if c.taken >= c.sent {
                c.flushing = false;
                return Ok(());
            }
            c = self.hs.changed.wait(c).map_err(|_| poisoned())?;
        }
    }
}

/// The response stream: counts each chunk it yields; dropping it closes the handshake.
pub(super) struct Chunks {
    rx: mpsc::Receiver<Item>,
    hs: Arc<Handshake>,
}

impl Stream for Chunks {
    type Item = Item;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Item>> {
        let this = self.get_mut();
        let next = this.rx.poll_recv(cx);
        if let Poll::Ready(Some(Ok(_))) = &next {
            this.hs.update(|c| c.taken = c.taken.saturating_add(1));
        }
        next
    }
}

impl Drop for Chunks {
    fn drop(&mut self) {
        self.hs.update(|c| c.closed = true);
    }
}

/// A started export: its response stream and its two blocking tasks.
pub(super) struct Running {
    pub(super) chunks: Chunks,
    pub(super) export: JoinHandle<()>,
    pub(super) bridge: JoinHandle<()>,
}

/// The caller as `ledger_exported` names it.
fn actor(c: &Caller) -> Actor {
    match (c.principal, &c.via) {
        (CallerPrincipal::Principal { id, .. }, _) => Actor::Principal {
            principal_id: id,
            via: Via::Api,
            display: None,
        },
        (CallerPrincipal::BreakGlass, AuthVia::BreakGlass { uid, .. }) => {
            Actor::BreakGlass { uid: *uid }
        }
        (CallerPrincipal::BreakGlass, _) => Actor::BreakGlass { uid: 0 },
    }
}

/// Authorises and selects the streams, then starts the export.
pub(super) async fn start(
    svc: &LedgerServiceApi,
    r: Request<ExportLedgerRequest>,
) -> Result<tonic::codegen::BoxStream<ExportLedgerResponse>, ApiError> {
    let api = svc.api()?.clone();
    let set = list_scope(&r)?;
    let caller = call_context(&r)?.caller.clone().ok_or(ApiError::Internal)?;
    let req = r.get_ref();
    let explicit = stream_ids("stream_ids", &req.stream_ids)?;
    let (from, to) = (
        ms("from_ts", req.from_ts.as_ref())?,
        ms("to_ts", req.to_ts.as_ref())?,
    );
    if let (Some(a), Some(b)) = (from, to)
        && a > b
    {
        return Err(ApiError::invalid("to_ts", "must not be before from_ts"));
    }
    let vis = Visible::new(
        svc.scopes()?,
        set,
        &req.project_id,
        Permission::LedgerExport,
    )
    .await?;
    let streams = svc.selected(&vis, explicit).await?;
    if streams.is_empty() {
        return Err(ApiError::NotFound);
    }
    let manifest = Manifest::embedded().map_err(|_| ApiError::Internal)?;
    let request = ExportRequest {
        export_id: ExportId::from_ulid(Ulid::generate()),
        streams,
        from,
        to,
        created_by: ExportedBy {
            actor: actor(&caller),
            via: Via::Api,
        },
        fort_version: env!("CARGO_PKG_VERSION").to_owned(),
        openshell_version: manifest.openshell.version,
        ledger_schema_version: api.ledger_schema_version,
    };
    let running = run(api, request);
    // Detached: both tasks end on their own once the export ends or the stream is dropped.
    drop((running.export, running.bridge));
    Ok(Box::pin(running.chunks))
}

/// The export thread: the export into `writer`, then its error, if any, as the last item.
fn blocking(
    handle: &Handle,
    api: &LedgerApi,
    req: &ExportRequest,
    mut writer: ChunkWriter,
    tx: &SyncSender<Item>,
) {
    let deps = ExportDeps {
        repo: api.repo.as_ref(),
        sink: api.sink.as_ref(),
        key: &api.key,
        clock: api.clock.as_ref(),
        timeout: api.durable_timeout,
    };
    let done = handle.block_on(export(&deps, req, ExportOut::Tar(&mut writer)));
    drop(writer);
    let entries = done.as_ref().map_or(0, |s| s.entries);
    tracing::debug!(export_id = %req.export_id, ok = done.is_ok(), entries, "ledger export ended");
    if let Err(e) = done {
        // Gone when the client went away; nothing else is waiting for it.
        let _ = tx.send(Err(ApiError::from(e).into()));
    }
}

/// Runs `req` on a blocking thread, its chunks bridged to the returned stream.
pub(super) fn run(api: LedgerApi, req: ExportRequest) -> Running {
    let hs = Arc::new(Handshake::default());
    let (tx, from_export) = sync_channel::<Item>(QUEUE);
    let (to_stream, rx) = mpsc::channel::<Item>(1);
    let writer = ChunkWriter {
        buf: Vec::with_capacity(CHUNK),
        tx: tx.clone(),
        hs: Arc::clone(&hs),
    };
    let handle = Handle::current();
    let export = tokio::task::spawn_blocking(move || blocking(&handle, &api, &req, writer, &tx));
    let bridge_hs = Arc::clone(&hs);
    let bridge = tokio::task::spawn_blocking(move || {
        while let Ok(item) = from_export.recv() {
            if to_stream.blocking_send(item).is_err() {
                break;
            }
        }
        bridge_hs.update(|c| c.closed = true);
    });
    Running {
        chunks: Chunks { rx, hs },
        export,
        bridge,
    }
}

#[cfg(test)]
#[path = "ledger_export_tests.rs"]
mod tests;
