//! `ToolServerRepo`: order and paging by project and name, the probe filter of `desired_all`
//! (R79), the three setters, the removal that `set_status(Stopped)` completes (design/15 S9),
//! and `refresh_spec_hashes`, which writes present rows only and counts real changes (F1, M08h).

use fort_core::policy_ir::{ProjectName, ServerName};
use fort_core::toolhost::{
    SpecHash, ToolHostErrorKind, ToolServerId, ToolServerState, ToolServerStatus,
};
use fort_core::{BundleHash, OrgId, ProjectId};

use super::fixtures::{Declared, T0, at, bundle, image, probe_rows, try_apply, ulid};
use super::{Ctx, Failure, Outcome, check_eq};
use crate::error::StoreError;
use crate::repos::{BundleRepo, LedgerOutboxRepo, ProbeRepo, ToolServerRepo};
use crate::types::{
    Desired, DesiredToolServer, Page, PageToken, SealedBlob, SpecRefresh, ToolServerQuery,
    ToolServerRecord,
};

/// What the suite needs: tool servers, and the applies and probe rows that create them.
pub trait ServerStore: ToolServerRepo + BundleRepo + ProbeRepo + LedgerOutboxRepo {}
impl<T: ToolServerRepo + BundleRepo + ProbeRepo + LedgerOutboxRepo> ServerStore for T {}

/// Runs every `ToolServerRepo` case, each on a fresh store.
pub async fn run<S: ServerStore>(fresh: impl AsyncFn() -> S) -> Outcome {
    order_and_paging(&fresh().await).await?;
    probe_excluded(&fresh().await).await?;
    setters(&fresh().await).await?;
    removal_completes(&fresh().await).await?;
    refresh_spec_hashes_updates_present_only(&fresh().await).await
}

fn server(
    project: &str,
    name: &str,
    desired: Desired,
    case: &'static str,
) -> Result<DesiredToolServer, Failure> {
    Ok(DesiredToolServer {
        project: ProjectName::new(project).ctx(case)?,
        name: ServerName::new(name).ctx(case)?,
        image: image(case)?,
        spec_json: "{}".to_owned(),
        spec_version: 1,
        spec_hash: SpecHash::from_bytes([7; 32]),
        desired,
    })
}

/// Commits apply `n` of bundle `n` declaring `servers`; `prev` is the active bundle.
async fn apply<S: ServerStore>(
    s: &S,
    n: u8,
    prev: Option<u8>,
    servers: Vec<DesiredToolServer>,
    case: &'static str,
) -> Outcome {
    let declared = Declared {
        tool_servers: servers,
        ..Declared::default()
    };
    let active = prev.map(|p| BundleHash::from_bytes([p; 32]));
    let b = bundle(n, case)?;
    try_apply(s, u128::from(n), b, active, declared, case)
        .await?
        .ctx(case)
        .map(|_| ())
}

fn query(project: Option<ProjectId>, deleted: bool, page: Page) -> ToolServerQuery {
    ToolServerQuery {
        org: OrgId::default(),
        project,
        include_deleted: deleted,
        page,
    }
}

async fn all<S: ServerStore>(
    s: &S,
    deleted: bool,
    case: &'static str,
) -> Result<Vec<ToolServerRecord>, Failure> {
    let page = ToolServerRepo::list(s, query(None, deleted, Page::first(100)))
        .await
        .ctx(case)?;
    Ok(page.items)
}

fn names(rows: &[ToolServerRecord]) -> Vec<String> {
    rows.iter().map(|r| r.name.as_str().to_owned()).collect()
}

async fn order_and_paging<S: ServerStore>(s: &S) -> Outcome {
    const CASE: &str = "tool_servers_order_and_paging";
    let declared = vec![
        server("web", "a-search", Desired::Present, CASE)?,
        server("ops", "z-pager", Desired::Present, CASE)?,
        server("ops", "b-logs", Desired::Present, CASE)?,
    ];
    apply(s, 1, None, declared, CASE).await?;
    let rows = all(s, false, CASE).await?;
    check_eq(
        CASE,
        "order",
        &names(&rows),
        &vec!["b-logs".into(), "z-pager".into(), "a-search".into()],
    )?;
    let mut paged = Vec::new();
    let mut page = Page::first(1);
    loop {
        let got = ToolServerRepo::list(s, query(None, false, page.clone()))
            .await
            .ctx(CASE)?;
        paged.extend(got.items);
        match got.next {
            Some(next) => page.after = Some(next),
            None => break,
        }
    }
    check_eq(CASE, "paged", &names(&paged), &names(&rows))?;
    let bad = Page {
        limit: 1,
        after: Some(PageToken::from_wire("not-a-token")),
    };
    let refused = ToolServerRepo::list(s, query(None, false, bad))
        .await
        .map(|p| p.items.len());
    check_eq(
        CASE,
        "foreign token",
        &refused,
        &Err(StoreError::Constraint("page_token")),
    )?;
    let ops = rows.first().ctx(CASE)?.project_id;
    let only = ToolServerRepo::list(s, query(Some(ops), false, Page::first(100)))
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "project filter",
        &names(&only.items),
        &vec!["b-logs".into(), "z-pager".into()],
    )
}

async fn probe_excluded<S: ServerStore>(s: &S) -> Outcome {
    const CASE: &str = "tool_servers_desired_all_leaves_out_probe";
    apply(
        s,
        1,
        None,
        vec![server("ops", "pager", Desired::Present, CASE)?],
        CASE,
    )
    .await?;
    let probe = probe_rows(s, 50, CASE).await?;
    let desired = s.desired_all().await.ctx(CASE)?;
    check_eq(CASE, "desired", &names(&desired), &vec!["pager".into()])?;
    let listed = all(s, false, CASE).await?;
    check_eq(
        CASE,
        "probe row listed",
        &listed.iter().any(|r| r.id == probe.tool_server),
        &true,
    )
}

fn status(id: ToolServerId, state: ToolServerState) -> ToolServerStatus {
    ToolServerStatus {
        id,
        state,
        container_id: Some("c2".to_owned()),
        endpoint: None,
        spec_hash: SpecHash::from_bytes([9; 32]),
        restarts: 3,
        last_error: Some(ToolHostErrorKind::HealthTimeout),
    }
}

async fn setters<S: ServerStore>(s: &S) -> Outcome {
    const CASE: &str = "tool_servers_setters";
    apply(
        s,
        1,
        None,
        vec![server("ops", "pager", Desired::Present, CASE)?],
        CASE,
    )
    .await?;
    let id = all(s, false, CASE).await?.first().ctx(CASE)?.id;
    let token = SealedBlob {
        nonce: vec![1; 12],
        ciphertext: vec![2; 48],
        kek_id: "kek1".to_owned(),
    };
    s.set_status(&id, &status(id, ToolServerState::Unhealthy), at(T0 + 1))
        .await
        .ctx(CASE)?;
    s.set_rev(&id, 4, "c4", at(T0 + 2)).await.ctx(CASE)?;
    s.set_relay_token(&id, &token, at(T0 + 3)).await.ctx(CASE)?;
    let r = all(s, false, CASE).await?.into_iter().next().ctx(CASE)?;
    let got = (
        r.state,
        r.last_error,
        r.restarts,
        r.rev,
        r.container_id.clone(),
        r.updated_at,
    );
    let want = (
        ToolServerState::Unhealthy,
        Some(ToolHostErrorKind::HealthTimeout),
        3,
        4,
        Some("c4".to_owned()),
        at(T0 + 3),
    );
    check_eq(CASE, "after setters", &got, &want)?;
    check_eq(CASE, "token", &r.relay_token, &Some(token.clone()))?;
    check_eq(
        CASE,
        "spec hash kept",
        &r.spec_hash,
        &SpecHash::from_bytes([7; 32]),
    )?;
    let unknown = ToolServerId::from_ulid(ulid(99));
    let st = s
        .set_status(&unknown, &status(unknown, ToolServerState::Healthy), at(T0))
        .await;
    let rev = s.set_rev(&unknown, 1, "c", at(T0)).await;
    let tok = s.set_relay_token(&unknown, &token, at(T0)).await;
    let nf = Err(StoreError::NotFound);
    check_eq(
        CASE,
        "unknown id",
        &(st, rev, tok),
        &(nf.clone(), nf.clone(), nf),
    )
}

async fn removal_completes<S: ServerStore>(s: &S) -> Outcome {
    const CASE: &str = "tool_servers_removal_completes";
    let both = vec![
        server("ops", "pager", Desired::Present, CASE)?,
        server("ops", "logs", Desired::Present, CASE)?,
    ];
    apply(s, 1, None, both, CASE).await?;
    let rows = all(s, false, CASE).await?;
    let id_of = |n: &str| {
        rows.iter()
            .find(|r| r.name.as_str() == n)
            .map(|r| r.id)
            .ctx(CASE)
    };
    let (pager, logs) = (id_of("pager")?, id_of("logs")?);
    let dropped = vec![
        server("ops", "pager", Desired::Absent, CASE)?,
        server("ops", "logs", Desired::Present, CASE)?,
    ];
    apply(s, 2, Some(1), dropped, CASE).await?;
    s.set_status(&pager, &status(pager, ToolServerState::Stopped), at(T0 + 5))
        .await
        .ctx(CASE)?;
    s.set_status(&logs, &status(logs, ToolServerState::Stopped), at(T0 + 5))
        .await
        .ctx(CASE)?;
    check_eq(
        CASE,
        "live after stop",
        &names(&all(s, false, CASE).await?),
        &vec!["logs".into()],
    )?;
    check_eq(
        CASE,
        "desired after stop",
        &names(&s.desired_all().await.ctx(CASE)?),
        &vec!["logs".into()],
    )?;
    let gone = all(s, true, CASE)
        .await?
        .into_iter()
        .find(|r| r.id == pager)
        .ctx(CASE)?;
    check_eq(CASE, "deleted_at", &gone.deleted_at, &Some(at(T0 + 5)))?;
    let again = vec![
        server("ops", "pager", Desired::Present, CASE)?,
        server("ops", "logs", Desired::Present, CASE)?,
    ];
    apply(s, 3, Some(2), again, CASE).await?;
    let back = all(s, false, CASE)
        .await?
        .into_iter()
        .find(|r| r.name.as_str() == "pager")
        .ctx(CASE)?;
    check_eq(CASE, "re-added under a new id", &(back.id != pager), &true)
}

fn refresh(id: ToolServerId) -> SpecRefresh {
    SpecRefresh {
        id,
        spec_json: r#"{"real":true}"#.to_owned(),
        spec_version: 2,
        spec_hash: SpecHash::from_bytes([8; 32]),
    }
}

/// Two present rows, one absent (not yet stopped), one deleted, and an unknown id: only the two
/// present rows change, and a second identical refresh changes nothing.
async fn refresh_spec_hashes_updates_present_only<S: ServerStore>(s: &S) -> Outcome {
    const CASE: &str = "refresh_spec_hashes_updates_present_only";
    let first = ["pager", "logs", "search", "old"]
        .iter()
        .map(|n| server("ops", n, Desired::Present, CASE))
        .collect::<Result<Vec<_>, _>>()?;
    apply(s, 1, None, first, CASE).await?;
    let second = vec![
        server("ops", "pager", Desired::Present, CASE)?,
        server("ops", "logs", Desired::Present, CASE)?,
        server("ops", "search", Desired::Absent, CASE)?,
        server("ops", "old", Desired::Absent, CASE)?,
    ];
    apply(s, 2, Some(1), second, CASE).await?;
    let rows = all(s, true, CASE).await?;
    let id_of = |n: &str| {
        rows.iter()
            .find(|r| r.name.as_str() == n)
            .map(|r| r.id)
            .ctx(CASE)
    };
    let (pager, logs) = (id_of("pager")?, id_of("logs")?);
    let (search, old) = (id_of("search")?, id_of("old")?);
    s.set_status(&old, &status(old, ToolServerState::Stopped), at(T0 + 5))
        .await
        .ctx(CASE)?;
    let unknown = ToolServerId::from_ulid(ulid(99));
    let batch: Vec<SpecRefresh> = [pager, logs, search, old, unknown]
        .into_iter()
        .map(refresh)
        .collect();
    check_eq(CASE, "empty", &s.refresh_spec_hashes(&[]).await, &Ok(0))?;
    let n = s.refresh_spec_hashes(&batch).await.ctx(CASE)?;
    check_eq(CASE, "changed", &n, &2)?;
    let want = refresh(pager);
    for r in all(s, true, CASE).await? {
        let got = (r.spec_json.clone(), r.spec_version, r.spec_hash);
        let expect = if r.id == pager || r.id == logs {
            (want.spec_json.clone(), want.spec_version, want.spec_hash)
        } else {
            ("{}".to_owned(), 1, SpecHash::from_bytes([7; 32]))
        };
        check_eq(CASE, "row spec", &got, &expect)?;
    }
    let again = s.refresh_spec_hashes(&batch).await.ctx(CASE)?;
    check_eq(CASE, "identical refresh", &again, &0)
}
