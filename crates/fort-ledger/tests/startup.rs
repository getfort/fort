//! Start-up checks (design/04 §3.7): LED-018 and SEC-007.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

#[path = "support/fixture.rs"]
mod fixture;
mod support;

use std::sync::Arc;
use std::sync::atomic::Ordering;

use ed25519_dalek::{Signer, SigningKey};
use fixture::{Faulty, Fx, ledger_id, meta, other, rec, stranger};
use fort_core::Clock;
use fort_core::ledger::payload::{CheckpointBody, EntryBody, LedgerId, RollbackStream};
use fort_core::ledger::{
    CheckpointRef, DurableSink, EntryCore, Hash32, LedgerRecord, SealedEntry, Seq, StreamId,
};
use fort_ledger::keys::LedgerKey;
use fort_ledger::seal::{self, StreamHeads};
use fort_ledger::startup::{
    Bootstrap, StartupError, StartupReport, checkpoint_heads, startup_check,
};
use fort_ledger::{hash, jcs};
use fort_store::repos::LedgerRepo;
use fort_store::types::{AppendBatch, Checkpoint};
use support::{T0, WAIT, agent, system};

type Outcome = Result<StartupReport, StartupError>;

async fn check(repo: &dyn LedgerRepo, key: &LedgerKey) -> Outcome {
    startup_check(repo, key, 1000, &[]).await
}

/// The standard ledger after a clean shutdown: every stream ends on a checkpoint.
async fn closed() -> Fx {
    let fx = Fx::standard().await;
    fx.writer.close().await;
    fx
}

/// An interrupted bootstrap: `ledger_meta` and entries, the key never introduced, so no
/// checkpoint and no `ledger_keys` row.
async fn key_pending() -> Fx {
    let fx = Fx::new(false).await;
    fx.add(&system(), 2).await;
    fx.add(&agent(), 3).await;
    fx.writer.close().await;
    fx
}

fn another_ledger() -> LedgerId {
    LedgerId::parse_upper("01JB2K00000000000000000009").unwrap()
}

fn agent_err(e: &Outcome) -> bool {
    matches!(e, Err(StartupError::Chain { stream, .. }
        | StartupError::Head { stream }
        | StartupError::Checkpoint { stream }) if stream == &agent())
}

fn chain_at(seq: u64) -> impl Fn(&Outcome) -> bool {
    move |r| matches!(r, Err(StartupError::Chain { seq: s, .. }) if s.get() == seq)
}

/// `body` signed by `key`, as a stored row.
fn row(key: &SigningKey, body: &CheckpointBody) -> Checkpoint {
    let sig = key.sign(&hash::checkpoint_message(body).unwrap());
    Checkpoint {
        stream_id: body.stream_id.clone(),
        seq: body.seq,
        head_hash: body.head_hash,
        checkpoint_jcs: jcs::to_vec(body).unwrap(),
        signature: sig.to_bytes().to_vec(),
        key_id: body.key_id.clone(),
        ts: body.ts,
    }
}

fn body_of(c: &Checkpoint) -> CheckpointBody {
    serde_json::from_slice(&c.checkpoint_jcs).unwrap()
}

/// The ledger key's signing half.
fn signer() -> SigningKey {
    let v = support::vectors();
    let s = v["key"]["seed"].as_str().unwrap();
    let b: Vec<u8> = (0..32)
        .map(|i| u8::from_str_radix(&s[2 * i..][..2], 16).unwrap())
        .collect();
    SigningKey::from_bytes(&b.try_into().unwrap())
}

/// Rewrites the agent's checkpoint rows with `f`.
fn on_agent_cp(fx: &Fx, f: impl Fn(&mut Checkpoint) + Send + Sync + 'static) {
    fx.fault(|e| {
        e.checkpoints = Some(Arc::new(move |v: &mut Vec<Checkpoint>| {
            v.iter_mut().filter(|c| c.stream_id == agent()).for_each(&f);
        }));
    });
}

/// Rewrites the agent's checkpoint body (re-signed with the ledger key) with `f`.
fn resigned_agent_cp(fx: &Fx, f: impl Fn(&mut CheckpointBody) + Send + Sync + 'static) {
    on_agent_cp(fx, move |c| {
        let mut b = body_of(c);
        f(&mut b);
        *c = row(&signer(), &b);
        c.stream_id = agent();
    });
}

/// Rewrites the agent entry at `seq` with `f`.
fn on_agent_entry(fx: &Fx, seq: u64, f: impl Fn(&mut SealedEntry) + Send + Sync + 'static) {
    fx.fault(|e| {
        e.range = Some(Arc::new(move |v: &mut Vec<SealedEntry>| {
            let hit = v
                .iter_mut()
                .filter(|x| x.core.stream_id == agent() && x.core.seq.get() == seq);
            hit.for_each(&f);
        }));
    });
}

/// Applies a fault, expects `want` to hold of the outcome, then heals.
async fn refused(fx: &Fx, what: &str, want: impl Fn(&Outcome) -> bool) {
    let got = check(fx.repo.as_ref(), &fx.key).await;
    assert!(want(&got), "{what}: {got:?}");
    fx.heal();
}

/// `quick_check`, a tampered byte, a broken link and a stored head that disagrees.
async fn chain_faults(fx: &Fx) {
    fx.repo.corrupt.store(true, Ordering::SeqCst);
    refused(fx, "quick_check", |r| r == &Err(StartupError::QuickCheck)).await;
    on_agent_entry(fx, 5, |e| {
        let at = e.jcs.windows(4).position(|w| w == b":12,").unwrap();
        e.jcs[at + 2] = b'3';
    });
    refused(fx, "tampered byte", chain_at(5)).await;
    on_agent_entry(fx, 4, |e| {
        let mut core: EntryCore = e.core.clone();
        core.prev_hash = Hash32::from_bytes([7; 32]);
        *e = seal::open(&jcs::to_vec(&core).unwrap()).unwrap();
    });
    refused(fx, "broken link", chain_at(4)).await;
    fx.fault(|e| {
        e.streams = Some(Arc::new(|v| {
            for s in v.iter_mut().filter(|s| s.stream_id == agent()) {
                s.head.hash = Hash32::from_bytes([9; 32]);
            }
        }));
    });
    let head = |r: &Outcome| matches!(r, Err(StartupError::Head { stream }) if stream == &agent());
    refused(fx, "stored head", head).await;
}

/// Checkpoints signed by another key, copied from another stream, naming another ledger or
/// epoch, disagreeing with their row, or beyond the head.
async fn checkpoint_faults(fx: &Fx) {
    on_agent_cp(fx, |c| {
        let msg = hash::checkpoint_message(&body_of(c)).unwrap();
        c.signature = SigningKey::from_bytes(&[7; 32])
            .sign(&msg)
            .to_bytes()
            .to_vec();
    });
    refused(fx, "signed by another key", agent_err).await;
    let all = fx.repo.store.last_checkpoints().await.unwrap();
    let sys_cp = all.into_iter().find(|c| c.stream_id == system()).unwrap();
    on_agent_cp(fx, move |c| {
        *c = sys_cp.clone();
        c.stream_id = agent();
    });
    refused(fx, "copied from system", agent_err).await;
    fx.fault(|e| e.checkpoints = Some(Arc::new(|v| v.retain(|c| c.stream_id != agent()))));
    refused(fx, "the stream's last checkpoint row is missing", agent_err).await;
    resigned_agent_cp(fx, |b| b.ledger_id = another_ledger());
    refused(fx, "another ledger_id", agent_err).await;
    resigned_agent_cp(fx, |b| b.epoch = 2);
    refused(fx, "another epoch", agent_err).await;
    fx.fault(|e| e.meta = Some(Arc::new(|m| m.epoch = 2)));
    let any_cp = |r: &Outcome| matches!(r, Err(StartupError::Checkpoint { .. }));
    refused(fx, "ledger_meta of another epoch", any_cp).await;
    fx.fault(|e| e.meta = Some(Arc::new(|m| m.ledger_id = another_ledger())));
    refused(fx, "ledger_meta of another ledger", any_cp).await;
    on_agent_cp(fx, |c| c.seq = Seq::new(c.seq.get() - 1).unwrap());
    refused(fx, "row seq", agent_err).await;
    on_agent_cp(fx, |c| c.head_hash = Hash32::from_bytes([3; 32]));
    refused(fx, "row head hash", agent_err).await;
    resigned_agent_cp(fx, |b| b.seq = Seq::new(b.seq.get() + 5).unwrap());
    refused(fx, "beyond the head", agent_err).await;
}

#[tokio::test(start_paused = true)]
async fn led_018_startup_refuses_corrupt() {
    // contract: LED-018 — `fortd` does not become ready when `quick_check` fails, the recent
    // chain or last checkpoint fails verification (including a checkpoint that names another
    // ledger, epoch, stream or row), or the key does not match; a clean ledger passes.
    let fx = closed().await;
    let ok = check(fx.repo.as_ref(), &fx.key).await.unwrap();
    assert_eq!(ok.bootstrap, Bootstrap::Running);
    assert!(ok.healthy());
    chain_faults(&fx).await;
    checkpoint_faults(&fx).await;
    let r = check(fx.repo.as_ref(), &stranger()).await;
    assert_eq!(r, Err(StartupError::KeyMismatch), "key not in ledger_keys");
    assert!(check(fx.repo.as_ref(), &fx.key).await.is_ok(), "healed");
}

/// Data without `ledger_meta`; `ledger_meta` and a checkpoint but no key row.
async fn unbootstrapped(key: &LedgerKey) {
    let bare = Faulty::new();
    let mut heads = StreamHeads::new(ledger_id(), 1);
    let (e1, _) = seal::seal(&mut heads, rec(&system(), T0)).unwrap();
    let batch = AppendBatch {
        entries: vec![(e1.clone(), None)],
        ..AppendBatch::default()
    };
    bare.store.append_batch(&batch).await.unwrap();
    assert_eq!(check(&bare, key).await, Err(StartupError::NoMeta));

    let keyless = Faulty::new();
    keyless.store.init_meta(&meta()).await.unwrap();
    let body = CheckpointBody {
        v: 1,
        ledger_id: ledger_id(),
        epoch: 1,
        stream_id: system(),
        seq: e1.core.seq,
        head_hash: e1.hash,
        ts: T0,
        key_id: key.key_id().clone(),
        prev_checkpoint: None,
    };
    let batch = AppendBatch {
        entries: vec![(e1, None)],
        checkpoints: vec![row(&signer(), &body)],
        ..AppendBatch::default()
    };
    keyless.store.append_batch(&batch).await.unwrap();
    assert_eq!(check(&keyless, key).await, Err(StartupError::KeyMismatch));
}

#[tokio::test(start_paused = true)]
async fn led_018_startup_bootstrap_states() {
    // contract: LED-018 — a first start and an interrupted bootstrap pass (the latter as
    // `KeyPending`); data without `ledger_meta`, checkpoints without any key, and a
    // checkpoint-free stream that does not start at this ledger's genesis refuse.
    let key = support::key();
    let first = check(&Faulty::new(), &key).await.unwrap();
    assert_eq!(first.bootstrap, Bootstrap::FirstStart);

    let fx = key_pending().await;
    let r = check(fx.repo.as_ref(), &fx.key).await.unwrap();
    assert_eq!(r.bootstrap, Bootstrap::KeyPending);
    assert!(fx.repo.store.last_checkpoints().await.unwrap().is_empty());
    fx.fault(|e| e.meta = Some(Arc::new(|m| m.epoch = 2)));
    refused(&fx, "genesis of another epoch", chain_at(1)).await;
    fx.fault(|e| e.meta = Some(Arc::new(|m| m.ledger_id = another_ledger())));
    refused(&fx, "genesis of another ledger", chain_at(1)).await;
    fx.fault(|e| {
        e.streams = Some(Arc::new(|v| {
            for s in v.iter_mut() {
                s.first_seq = Seq::new(2).unwrap();
            }
        }));
    });
    refused(&fx, "checkpoint-free stream above seq 1", chain_at(2)).await;
    unbootstrapped(&key).await;
}

/// `(stream, state_db_seq, ledger_db_seq)` of each flagged stream, sorted.
fn flagged(rollback: &[RollbackStream]) -> Vec<(String, u64, u64)> {
    let mut v: Vec<(String, u64, u64)> = rollback
        .iter()
        .map(|b| {
            let s = b.stream_id.to_string();
            (s, b.state_db_seq.get(), b.ledger_db_seq.get())
        })
        .collect();
    v.sort();
    v
}

#[tokio::test(start_paused = true)]
async fn sec_007_ledger_rollback_flag() {
    // contract: SEC-007 — a `ledger.db` behind the checkpoint heads saved in `state.db` is
    // flagged: one `RollbackStream` per stream behind, missing or forked, a failing health flag,
    // and a `ledger_rollback_suspected` record that seals; equal heads flag nothing.
    let mut old = closed().await;
    let new = Fx::standard().await;
    new.add(&agent(), 4).await;
    new.add(&other(), 1).await;
    let newer = StreamId::new("agent:01JB2K6Y8Q9V3W4X5Y6Z7A8B9E").unwrap();
    new.add(&newer, 2).await;
    new.writer.close().await;
    let saved = checkpoint_heads(new.repo.as_ref()).await.unwrap();
    assert_eq!(saved.len(), 4);
    let same = startup_check(new.repo.as_ref(), &new.key, 1000, &saved).await;
    let same = same.unwrap();
    assert!(same.healthy());
    assert_eq!(same.rollback_record(new.clock.now()).unwrap(), None);
    let older = checkpoint_heads(old.repo.as_ref()).await.unwrap();
    let ahead = startup_check(new.repo.as_ref(), &new.key, 1000, &older).await;
    assert!(ahead.unwrap().healthy());

    // The older `ledger.db` (same history, fewer entries) against the newer saved heads.
    let r = startup_check(old.repo.as_ref(), &old.key, 1000, &saved).await;
    let r = r.unwrap();
    assert!(!r.healthy());
    let want = [(agent(), 9, 5), (other(), 3, 2), (newer, 2, 0)];
    let want: Vec<RollbackStream> = want
        .into_iter()
        .map(|(s, a, b)| RollbackStream {
            state_db_head: saved.iter().find(|c| c.stream_id == s).unwrap().head_hash,
            stream_id: s,
            state_db_seq: fort_core::ledger::U53::new(a).unwrap(),
            ledger_db_seq: fort_core::ledger::U53::new(b).unwrap(),
        })
        .collect();
    assert_eq!(flagged(&r.rollback), flagged(&want));
    assert!(want.iter().all(|w| r.rollback.contains(w)));

    // A saved head the ledger holds with another hash (a fork) is flagged too.
    let forked = [CheckpointRef {
        stream_id: agent(),
        head_seq: Seq::new(3).unwrap(),
        head_hash: Hash32::from_bytes([5; 32]),
    }];
    let f = startup_check(old.repo.as_ref(), &old.key, 1000, &forked).await;
    assert_eq!(f.unwrap().rollback.len(), 1);

    let rec: LedgerRecord = r.rollback_record(old.clock.now()).unwrap().unwrap();
    old.restart().await;
    let at = old.writer.record_durable(rec, WAIT).await.unwrap();
    let sys = old.entries(&system()).await;
    let sealed = sys.iter().find(|e| e.core.seq == at.seq).unwrap();
    let EntryBody::LedgerRollbackSuspected(p) = &sealed.core.body else {
        panic!("not ledger_rollback_suspected");
    };
    assert_eq!(p.streams, r.rollback);
}
