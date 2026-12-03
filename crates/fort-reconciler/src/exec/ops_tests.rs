//! `same_link` (SPA-684): which existing row a refused link may take as its own.

use fort_core::runtime::{OpId, SandboxName, WorkspaceRef};
use fort_core::{AgentId, BundleHash, Generation, SandboxId};
use fort_store::types::{AgentStatus, LinkSandbox, SandboxRecord};

use super::same_link;
use crate::support::{at, hashes, record, sandbox_row};

/// A row as a link wrote it, and that link.
fn linked() -> (SandboxRecord, LinkSandbox) {
    let r = record(AgentStatus::Creating, 1, hashes(1, 1));
    let mut row = sandbox_row(&r, hashes(1, 1));
    row.policy_version = 0;
    row.policy_hash = String::new();
    let link = LinkSandbox {
        sandbox_id: row.sandbox_id.clone(),
        agent_id: row.agent_id,
        generation: row.generation,
        name: row.name.clone(),
        workspace: row.workspace.clone(),
        bundle_hash: row.bundle_hash,
        hashes: row.hashes,
        op: row.last_op_id,
        adopted: row.adopted,
        // The other path's status is its own: never compared.
        agent_status: AgentStatus::Running,
        now: at(5),
    };
    (row, link)
}

/// One way a row under the sandbox's id differs from the link.
type Change = fn(&mut SandboxRecord);

#[test]
fn rtm_006_the_same_link_made_first_is_taken() {
    // contract: RTM-006 (one sandbox per (agent, generation): the second link of the same
    // create op stands down and keeps the first row)
    let (row, link) = linked();
    assert!(same_link(&row, &link));
    // Settlement's link when it could not rebuild the create's digest: replace-only hashes.
    let mut settled = row;
    settled.hashes = crate::exec::settle_create::sentinel();
    assert!(same_link(&settled, &link));
}

#[test]
fn rtm_006_any_other_row_under_the_sandbox_id_keeps_the_refusal() {
    // contract: RTM-006 (fail closed: a row that is not this link is never taken as linked)
    let (row, link) = linked();
    let other: [(&str, Change); 10] = [
        ("ended", |r| r.ended_at = Some(at(3))),
        ("another sandbox", |r| {
            r.sandbox_id = SandboxId::new("sbx-other").unwrap();
        }),
        ("another agent", |r| {
            r.agent_id = AgentId::from_ulid(ulid::Ulid::from_parts(9, 9));
        }),
        ("another generation", |r| {
            r.generation = Generation::new(2).unwrap();
        }),
        ("another name", |r| r.name = SandboxName::new("a2").unwrap()),
        ("another workspace", |r| {
            r.workspace = WorkspaceRef::new("elsewhere").unwrap();
        }),
        ("another bundle", |r| {
            r.bundle_hash = BundleHash::from_bytes([7; 32]);
        }),
        ("other intent hashes", |r| r.hashes = hashes(2, 2)),
        ("an adoption's row", |r| r.adopted = true),
        ("another create op", |r| {
            r.last_op_id = OpId::from_random([2; 16]);
        }),
    ];
    for (what, change) in other {
        let mut changed = row.clone();
        change(&mut changed);
        assert!(!same_link(&changed, &link), "{what} was taken as this link");
    }
}
