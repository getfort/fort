//! `ListApprovals` and `GetApproval`: scope filtering (API-004), escaped arguments (APR-008)
//! and the raw bytes behind the grant hash (APR-017).

use std::time::Duration;

use fort_core::identity::Permission;
use fort_core::mcp::CanonicalCall;
use fort_core::{AgentId, Generation};
use fort_proto::v1 as pb;
use tonic::Code;

use super::support::{Who, World};

async fn list(w: &World, req: &pb::ListApprovalsRequest) -> pb::ListApprovalsResponse {
    w.call(Who::User(1), "ListApprovals", req).await.unwrap()
}

fn page(page_size: i32) -> pb::ListApprovalsRequest {
    pb::ListApprovalsRequest {
        page_size,
        ..pb::ListApprovalsRequest::default()
    }
}

fn ids(r: &pb::ListApprovalsResponse) -> Vec<String> {
    r.approvals.iter().map(|a| a.id.clone()).collect()
}

// contract: API-004 (a project-scoped caller's list holds only its projects' approvals,
// filtered before a row counts: full pages, no row skipped, stable tokens)
#[tokio::test(start_paused = true)]
async fn api_004_list_approvals_filtered_by_scope() {
    let w = World::new().await;
    w.grant(1, Permission::ApprovalsRead, 0);
    let mut alpha = Vec::new();
    // One millisecond apart, alpha first: newest first, the oldest row is alpha's.
    for _ in 0..6 {
        alpha.push(w.open(0).await.to_string());
        w.advance(Duration::from_millis(1)).await;
        w.open(1).await;
        w.advance(Duration::from_millis(1)).await;
    }
    let all = list(&w, &page(0)).await;
    let mut got = ids(&all);
    got.sort();
    alpha.sort();
    assert_eq!(got, alpha, "only alpha's approvals");
    assert!(all.next_page_token.is_empty());
    let mut req = page(2);
    let mut paged = Vec::new();
    let alpha_id = w.agents[0].project_id.to_string();
    for page in 1..=3 {
        let r = list(&w, &req).await;
        assert_eq!(r.approvals.len(), 2, "page {page} is full");
        assert!(r.approvals.iter().all(|a| a.project_id == alpha_id));
        let again = list(&w, &req).await;
        assert_eq!(
            (ids(&again), &again.next_page_token),
            (ids(&r), &r.next_page_token)
        );
        assert_eq!(r.next_page_token.is_empty(), page == 3, "page {page}");
        paged.extend(ids(&r));
        req.page_token = r.next_page_token;
    }
    assert_eq!(paged, ids(&all), "the pages walk the same order");
    let other = pb::ListApprovalsRequest {
        project: "beta".to_owned(),
        ..pb::ListApprovalsRequest::default()
    };
    let st = w
        .call::<pb::ListApprovalsResponse>(Who::User(1), "ListApprovals", &other)
        .await
        .unwrap_err();
    assert_eq!(st.code(), Code::PermissionDenied);
}

// contract: APR-008 (agent-supplied arguments are escaped in `arguments_json`; the exact bytes
// only in `canonical_jcs`, on request)
#[tokio::test(start_paused = true)]
async fn api_approval_arguments_rendered() {
    let w = World::new().await;
    w.grant(1, Permission::ApprovalsRead, 0);
    let note = "a\u{202E}b\u{9B}c\u{200B}d";
    let args = format!(r#"{{"arguments":{{"note":"{note}"}},"server":"ops","tool":"restart"}}"#);
    let id = w.open_with(0, Some(args.clone()), None).await;
    let shown = w.get(1, id, false).await;
    for c in ['\u{202E}', '\u{9B}', '\u{200B}'] {
        assert!(!shown.arguments_json.contains(c), "{c:?} escaped");
    }
    assert!(shown.arguments_json.contains("note"));
    assert!(shown.canonical_jcs.is_empty(), "raw bytes only on request");
    assert!(!shown.arguments_notice.is_empty());
    let raw = w.get(1, id, true).await;
    assert_eq!(raw.canonical_jcs, args, "raw, as canonicalised (R87)");
    assert_eq!(raw.arguments_json, shown.arguments_json);
}

// contract: APR-017 (`grant_hash(agent, generation, canonical_jcs)` from `GetApproval --raw`
// is the approval's grant hash; every response shows its 16-hex prefix)
#[tokio::test(start_paused = true)]
async fn apr_017_get_approval_raw_bytes_hash_matches() {
    let w = World::new().await;
    w.grant(1, Permission::ApprovalsRead, 0);
    w.grant(2, Permission::ApprovalsDecide, 0);
    let id = w.open(0).await;
    let raw = w.get(1, id, true).await;
    let agent: AgentId = raw.agent_id.parse().unwrap();
    let call = CanonicalCall::from_jcs(raw.canonical_jcs.clone().into_bytes()).unwrap();
    let generation = Generation::new(raw.generation).unwrap();
    let hash = fort_warden_inspect::grant::grant_hash(&agent, generation, &call);
    assert_eq!(hash.to_string(), raw.grant_hash);
    let prefix = &raw.grant_hash[..16];
    assert_eq!(raw.grant_hash_prefix, prefix);
    assert_eq!(w.get(1, id, false).await.grant_hash_prefix, prefix);
    let listed = list(&w, &page(0)).await;
    assert_eq!(listed.approvals[0].grant_hash_prefix, prefix);
    let begun = w.begin(Who::User(2), id).await.unwrap();
    assert_eq!(begun.approval.unwrap().grant_hash_prefix, prefix);
    assert!(begun.binding_summary.ends_with(&format!("hash {prefix}")));
    let mut feed = w.watch(1, "").await.unwrap();
    let Some(pb::watch_approvals_response::Event::Upsert(a)) =
        feed.next().await.unwrap().unwrap().event
    else {
        panic!("the snapshot's row first");
    };
    assert_eq!(a.grant_hash_prefix, prefix);
}

#[tokio::test(start_paused = true)]
async fn list_pages_bounded_by_response_size() {
    // A page stops before its rendered approvals pass the response budget, and its token
    // resumes right after the last one sent, inside the store's page: no row lost or repeated.
    let w = World::new().await;
    w.grant(1, Permission::ApprovalsRead, 0);
    let mut opened = Vec::new();
    for _ in 0..7 {
        opened.push(w.open(0).await.to_string());
        w.advance(Duration::from_millis(1)).await;
    }
    let one = list(&w, &page(1)).await;
    let row = prost::Message::encoded_len(&one.approvals[0]);
    w.api
        .inner
        .list_budget
        .store(3 * (row + 8), std::sync::atomic::Ordering::SeqCst);
    let mut req = page(0);
    let mut seen = Vec::new();
    loop {
        let r = list(&w, &req).await;
        let n = r.approvals.len();
        assert!((1..=3).contains(&n), "{n}");
        seen.extend(ids(&r));
        if r.next_page_token.is_empty() {
            break;
        }
        req.page_token = r.next_page_token;
    }
    opened.reverse();
    assert_eq!(seen, opened, "every approval once, newest first");
}

/// One page of `budget` rows' encoded size per page, over approvals of the same size.
async fn rows_per_page(w: &World, rows: usize) {
    let one = list(w, &page(1)).await;
    let row = prost::Message::encoded_len(&one.approvals[0]);
    let budget = rows * (row + 8);
    w.api
        .inner
        .list_budget
        .store(budget, std::sync::atomic::Ordering::SeqCst);
}

#[tokio::test(start_paused = true)]
async fn list_resume_survives_earlier_changes() {
    // A page cut by the response budget resumes after its last row by the store's own key,
    // so deciding an earlier approval between pages loses nothing.
    let w = World::new().await;
    w.grant(1, Permission::ApprovalsRead, 0);
    w.grant(2, Permission::ApprovalsDecide, 0);
    let mut opened = Vec::new();
    for _ in 0..4 {
        opened.push(w.open(0).await);
        w.advance(Duration::from_millis(1)).await;
    }
    opened.reverse();
    rows_per_page(&w, 2).await;
    let first = list(&w, &page(0)).await;
    let want: Vec<String> = opened.iter().map(ToString::to_string).collect();
    assert_eq!(ids(&first), want[..2]);
    super::watch::approve(&w, opened[0]).await;
    let mut req = page(0);
    req.page_token = first.next_page_token;
    let second = list(&w, &req).await;
    assert_eq!(ids(&second), want[2..], "no pending approval skipped");
}

#[tokio::test(start_paused = true)]
async fn list_rechecks_state_after_reread() {
    // An approval decided between the list read and its re-read no longer matches PENDING.
    let w = World::new().await;
    w.grant(1, Permission::ApprovalsRead, 0);
    w.grant(2, Permission::ApprovalsDecide, 0);
    let a = w.open(0).await;
    w.api_repo.get_gate.arm();
    let decide = async {
        w.api_repo.get_gate.entered().await;
        super::watch::approve(&w, a).await;
        w.api_repo.get_gate.release(None);
    };
    let req = page(0);
    let (listed, ()) = tokio::join!(list(&w, &req), decide);
    assert_eq!(
        ids(&listed),
        Vec::<String>::new(),
        "an approved row is not PENDING"
    );
}

// SPA-614: the gate hands an agent an approval id in lowercase (`arc_ask_<id>`, ENF-010), so an
// operator copies it that way. `GetApproval` and `BeginDecision` (approve and deny) name the
// same approval in either case; nothing about which id is matched gets looser.
#[tokio::test(start_paused = true)]
async fn lowercase_approval_ids_name_the_same_approval() {
    let w = World::new().await;
    w.grant(1, Permission::ApprovalsRead, 0);
    w.grant(2, Permission::ApprovalsDecide, 0);
    let id = w.open(0).await;
    let (upper, lower) = (id.to_string(), id.to_lowercase());
    assert_ne!(upper, lower);
    let mixed: String = upper
        .chars()
        .enumerate()
        .map(|(i, c)| {
            if i % 2 == 0 {
                c.to_ascii_lowercase()
            } else {
                c
            }
        })
        .collect();
    for text in [&upper, &lower, &mixed] {
        let req = pb::GetApprovalRequest {
            approval_id: text.clone(),
            raw: false,
        };
        let got: pb::GetApprovalResponse = w.call(Who::User(1), "GetApproval", &req).await.unwrap();
        assert_eq!(got.approval.unwrap().id, upper, "{text}");
    }
    // Approve and deny, each on its own approval, named in lowercase.
    let other = w.open(0).await;
    for (target, decision) in [(id, pb::Decision::Approve), (other, pb::Decision::Deny)] {
        let mut req = World::begin_request(target);
        req.approval_id = target.to_lowercase();
        req.decision = decision.into();
        let begun: pb::BeginDecisionResponse =
            w.call(Who::User(2), "BeginDecision", &req).await.unwrap();
        assert_eq!(begun.approval.unwrap().id, target.to_string());
    }
}

// SPA-614: accepting either case adds no spelling that is not the approval's own text: a wrong
// length, a character outside the alphabet, a Crockford alias and a first character that would
// wrap are still refused, in either case, and an unknown id is refused the same in both.
#[tokio::test(start_paused = true)]
async fn approval_ids_still_refuse_every_other_spelling() {
    let w = World::new().await;
    w.grant(1, Permission::ApprovalsRead, 0);
    let id = w.open(0).await.to_string();
    let wrapped = format!("8{}", &id[1..]);
    let alias = format!("{}I", &id[..25]);
    for bad in [
        String::new(),
        id[..25].to_owned(),
        format!("{id}0"),
        format!("{}!", &id[..25]),
        alias.clone(),
        alias.to_ascii_lowercase(),
        wrapped.clone(),
        wrapped.to_ascii_lowercase(),
    ] {
        let req = pb::GetApprovalRequest {
            approval_id: bad.clone(),
            raw: false,
        };
        let st = w
            .call::<pb::GetApprovalResponse>(Who::User(1), "GetApproval", &req)
            .await
            .unwrap_err();
        assert_eq!(st.code(), Code::InvalidArgument, "{bad:?}");
    }
    let unknown = "01JBB3X7K2M9Q4R8S6T0V1W2Y3";
    let mut codes = vec![];
    for text in [unknown.to_owned(), unknown.to_ascii_lowercase()] {
        let req = pb::GetApprovalRequest {
            approval_id: text,
            raw: false,
        };
        let st = w
            .call::<pb::GetApprovalResponse>(Who::User(1), "GetApproval", &req)
            .await
            .unwrap_err();
        codes.push(st.code());
    }
    assert_eq!(
        codes[0], codes[1],
        "an unknown id reads the same in either case"
    );
    assert_ne!(codes[0], Code::InvalidArgument);
}
