//! `MetaRepo`: install facts are written once.

use super::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::MetaRepo;
use crate::types::{InstallId, MetaKey, TimestampMs};
use fort_core::ledger::LedgerId;

/// Runs every `MetaRepo` case, each on a fresh store.
pub async fn run<S: MetaRepo>(fresh: impl AsyncFn() -> S) -> Outcome {
    init_is_written_once(&fresh().await).await?;
    record_opened_overwrites(&fresh().await).await?;
    bind_ledger_once(&fresh().await).await?;
    schema_versions_of_a_migrated_store(&fresh().await).await
}

async fn record_opened_overwrites(s: &impl MetaRepo) -> Outcome {
    const CASE: &str = "meta_record_opened";
    for v in ["0.1.0", "0.2.0"] {
        s.record_opened(v).await.ctx(CASE)?;
        let got = s.get(MetaKey::LastOpenedByVersion).await.ctx(CASE)?;
        check_eq(CASE, v, &got, &Some(v.to_owned()))?;
    }
    let id = InstallId::from_ulid(ulid::Ulid::from_parts(1, 1));
    s.init(id, "0.2.0", TimestampMs::from_millis(42))
        .await
        .ctx(CASE)?;
    s.record_opened("0.3.0").await.ctx(CASE)?;
    let created = s.get(MetaKey::CreatedByVersion).await.ctx(CASE)?;
    check_eq(
        CASE,
        "created_by_version",
        &created,
        &Some("0.2.0".to_owned()),
    )
}

/// `bind_ledger` (M08i2): unbound at first, bound once; the same id again is a no-op, another
/// is `Conflict` and changes nothing.
async fn bind_ledger_once(s: &impl MetaRepo) -> Outcome {
    const CASE: &str = "meta_bind_ledger_once";
    let (first, other) = (
        LedgerId::from_ulid(ulid::Ulid::from_parts(1, 1)),
        LedgerId::from_ulid(ulid::Ulid::from_parts(1, 2)),
    );
    check_eq(CASE, "unbound", &s.ledger_id().await.ctx(CASE)?, &None)?;
    s.bind_ledger(first).await.ctx(CASE)?;
    s.bind_ledger(first).await.ctx(CASE)?;
    let refused = s.bind_ledger(other).await;
    check_eq(CASE, "another ledger", &refused, &Err(StoreError::Conflict))?;
    check_eq(CASE, "bound", &s.ledger_id().await.ctx(CASE)?, &Some(first))
}

async fn init_is_written_once(s: &impl MetaRepo) -> Outcome {
    const CASE: &str = "meta_init_is_written_once";
    let first = InstallId::from_ulid(ulid::Ulid::from_parts(1, 1));
    let second = InstallId::from_ulid(ulid::Ulid::from_parts(1, 2));
    check_eq(
        CASE,
        "before init",
        &s.get(MetaKey::InstallId).await.ctx(CASE)?,
        &None,
    )?;
    s.init(first, "0.1.0", TimestampMs::from_millis(42))
        .await
        .ctx(CASE)?;
    let again = s.init(second, "0.2.0", TimestampMs::from_millis(43)).await;
    check_eq(CASE, "second init", &again, &Err(StoreError::Conflict))?;
    for (key, want) in [
        (MetaKey::InstallId, first.to_string()),
        (MetaKey::CreatedAt, "42".to_owned()),
        (MetaKey::CreatedByVersion, "0.1.0".to_owned()),
    ] {
        let got = s.get(key).await.ctx(CASE)?;
        check_eq(CASE, key.as_str(), &got, &Some(want))?;
    }
    Ok(())
}

async fn schema_versions_of_a_migrated_store(s: &impl MetaRepo) -> Outcome {
    const CASE: &str = "meta_schema_versions";
    let v = s.schema_versions().await.ctx(CASE)?;
    if v.state < 1 || v.ledger < 1 || !v.plugins.is_empty() {
        return Err(Failure {
            case: CASE,
            detail: format!("want state and ledger at least 1 and no plugins in v0, got {v:?}"),
        });
    }
    Ok(())
}
