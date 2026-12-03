//! `LabelRepo`: bundle labels are written by `commit_apply`, selected by equality, and replaced
//! by the next bundle's.

use fort_core::OrgId;
use fort_core::policy_ir::{AgentName, LabelKey, ProjectName};

use super::fixtures::{Declared, T0, added, agent, apply, at, bundle, hashes, try_apply};
use super::{Ctx, Failure, Outcome, check_eq};
use crate::repos::{BundleRepo, LabelRepo};
use crate::types::{BundleLabel, EntityKind, Label, LabelSelector, LabelTarget, Page};

/// Runs every `LabelRepo` case on a fresh store.
pub async fn run<S: LabelRepo + BundleRepo>(fresh: impl AsyncFn() -> S) -> Outcome {
    labels_follow_the_bundle(&fresh().await).await
}

fn selector(key: &str, value: &str) -> LabelSelector {
    LabelSelector {
        equals: [(key.to_owned(), value.to_owned())].into(),
    }
}

async fn labels_follow_the_bundle<S: LabelRepo + BundleRepo>(s: &S) -> Outcome {
    const CASE: &str = "labels_follow_the_bundle";
    let org = OrgId::default();
    let key = ("proj", "worker");
    let label = BundleLabel {
        target: LabelTarget::Agent(fort_core::policy_ir::AgentKey {
            project: ProjectName::new(key.0).ctx(CASE)?,
            agent: AgentName::new(key.1).ctx(CASE)?,
        }),
        key: LabelKey::new("team").ctx(CASE)?,
        value: "sre".to_owned(),
    };
    let declared = Declared {
        agents: vec![added(key, hashes(1), CASE)?],
        labels: vec![label],
        ..Declared::default()
    };
    let ids = try_apply(s, 1, bundle(1, CASE)?, None, declared, CASE)
        .await?
        .ctx(CASE)?
        .1;
    let id = ids.values().next().map(|a| a.id.to_string()).ctx(CASE)?;
    let want = Label {
        key: "team".to_owned(),
        value: "sre".to_owned(),
        source: "bundle".to_owned(),
        updated_at: at(T0),
    };
    check_eq(
        CASE,
        "labels",
        &s.for_entity(&org, EntityKind::Agent, &id).await.ctx(CASE)?,
        &vec![want],
    )?;
    let select = async |k: &str, v: &str| -> Result<Vec<String>, Failure> {
        let page = s
            .select(&org, EntityKind::Agent, &selector(k, v), Page::default())
            .await;
        Ok(page.ctx(CASE)?.items)
    };
    check_eq(
        CASE,
        "team = sre",
        &select("team", "sre").await?,
        &vec![id.clone()],
    )?;
    check_eq(CASE, "team = ops", &select("team", "ops").await?, &vec![])?;

    let unlabelled = agent(key, hashes(1), None, &[], CASE)?;
    apply(
        s,
        2,
        bundle(2, CASE)?,
        Some(bundle(1, CASE)?.hash),
        vec![unlabelled],
        CASE,
    )
    .await?;
    let left = s.for_entity(&org, EntityKind::Agent, &id).await.ctx(CASE)?;
    check_eq(CASE, "labels after a bundle without them", &left, &vec![])
}
