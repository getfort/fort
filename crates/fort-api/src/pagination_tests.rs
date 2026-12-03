#![allow(clippy::unwrap_used)]

use fort_proto::v1::{ListAgentsRequest, ListApprovalsRequest};
use prost::Message as _;
use tonic::Status;

use super::*;
use crate::authz::decode::fingerprint;

fn fp_agents(project: &str) -> [u8; 16] {
    let r = ListAgentsRequest {
        project: project.into(),
        page_size: 10,
        ..ListAgentsRequest::default()
    };
    fingerprint("fort.v1.ListAgentsRequest", &r.encode_to_vec()).unwrap()
}

#[test]
#[allow(
    clippy::cognitive_complexity,
    reason = "the V11 vector and its neighbours, one table"
)]
fn page_token_rules() {
    // Sizes (design/06 §2.1).
    assert_eq!(page_size(0).unwrap(), 100);
    assert_eq!(page_size(7).unwrap(), 7);
    assert_eq!(page_size(5_000).unwrap(), 1000);
    assert!(matches!(page_size(-1), Err(ApiError::Validation(_))));
    assert_eq!(page_size_u32(0, 500), 100);
    assert_eq!(page_size_u32(900, 500), 500);
    // Round trip.
    let agents = "/fort.v1.AgentService/ListAgents";
    let c = PageCursor {
        method: agents.into(),
        fingerprint: fp_agents("sre"),
        last_key: "sre/a".into(),
    };
    let token = c.encode();
    assert!(!token.contains('=') && !token.contains('+') && !token.contains('/'));
    assert_eq!(
        PageCursor::decode(&token, agents, fp_agents("sre")).unwrap(),
        Some("sre/a".into())
    );
    assert_eq!(
        PageCursor::decode("", agents, fp_agents("sre")).unwrap(),
        None
    );
    // V11: a ListAgents token on ListApprovals.
    let approvals = "/fort.v1.ApprovalService/ListApprovals";
    let fp = fingerprint(
        "fort.v1.ListApprovalsRequest",
        &ListApprovalsRequest::default().encode_to_vec(),
    )
    .unwrap();
    assert_eq!(
        PageCursor::decode(&token, approvals, fp),
        Err(ApiError::PageTokenInvalid)
    );
    assert_eq!(
        Status::from(ApiError::PageTokenInvalid).code(),
        tonic::Code::InvalidArgument
    );
    // Another filter, a tampered token, garbage.
    assert_eq!(
        PageCursor::decode(&token, agents, fp_agents("billing")),
        Err(ApiError::PageTokenInvalid)
    );
    let mut bytes = URL_SAFE_NO_PAD.decode(&token).unwrap();
    bytes[0] = 2;
    assert_eq!(
        PageCursor::decode(&URL_SAFE_NO_PAD.encode(bytes), agents, fp_agents("sre")),
        Err(ApiError::PageTokenInvalid)
    );
    for bad in ["!!", "AAAA", "AQ"] {
        assert_eq!(
            PageCursor::decode(bad, agents, fp_agents("sre")),
            Err(ApiError::PageTokenInvalid),
            "{bad}"
        );
    }
}
