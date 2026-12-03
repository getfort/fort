//! `ListApprovals` (API-004): rows are filtered to the caller's projects and states before
//! they count, in the store's newest-first order, and a page stops before its encoded size
//! passes the response limit. The cursor is always a store position (its own stable key), so
//! approvals decided between pages cannot shift what the next page starts at.

use std::sync::atomic::Ordering;

use fort_core::AgentId;
use fort_core::approval::{Approval, ApprovalState};
use fort_proto::v1::{ListApprovalsRequest, ListApprovalsResponse};
use fort_store::StoreError;
use fort_store::types::{ApprovalFilter, Page, PageOf, PageToken};
use prost::Message as _;
use tonic::Request;

use super::approval::{ApprovalServiceApi, Inner};
use crate::authz::{ResolvedScope, call_context, decode::fingerprint};
use crate::convert::approval::state_in;
use crate::convert::common::parse_id;
use crate::error::ApiError;
use crate::pagination::{PageCursor, page_size};

const LIST: &str = "/fort.v1.ApprovalService/ListApprovals";

/// Rows a list reads before it answers with a short page and a token.
const SCAN_CAP: usize = 10_000;

/// The largest list body: the 4 MiB response limit less room for the token and framing.
pub(crate) const LIST_BUDGET: usize = crate::RESPONSE_LIMIT - 64 * 1024;

/// Bytes a repeated message field adds around each approval (tag and length).
const FRAMING: usize = 8;

impl ApprovalServiceApi {
    #[allow(clippy::too_many_lines, reason = "one walk over the store's pages")]
    pub(crate) async fn list(
        &self,
        r: Request<ListApprovalsRequest>,
    ) -> Result<ListApprovalsResponse, ApiError> {
        let api = self.api()?;
        let ResolvedScope::List(set) = &call_context(&r)?.scope else {
            return Err(ApiError::Internal);
        };
        let req = r.get_ref();
        let size = usize::try_from(page_size(req.page_size)?).unwrap_or(usize::MAX);
        let fp = fingerprint("fort.v1.ListApprovalsRequest", &req.encode_to_vec())?;
        let mut states = req
            .states
            .iter()
            .map(|s| state_in(*s))
            .collect::<Result<Vec<_>, _>>()?;
        if states.is_empty() {
            states.push(ApprovalState::Pending);
        }
        let project = self.requested(set, &req.project).await?;
        let agent: Option<AgentId> = if req.agent_id.is_empty() {
            None
        } else {
            Some(parse_id("agent_id", &req.agent_id)?)
        };
        let filter = ApprovalFilter {
            org: api.parts.org.clone(),
            project,
            agent,
            state: match states.as_slice() {
                [one] => Some(*one),
                _ => None,
            },
        };
        let mut after = PageCursor::decode(&req.page_token, LIST, fp)?.map(PageToken::from_wire);
        let budget = api.list_budget.load(Ordering::SeqCst);
        let keep = |a: &Approval| set.contains(&a.project_id) && states.contains(&a.state);
        let (mut approvals, mut used, mut scanned) = (Vec::new(), 0usize, 0usize);
        // Each store page asks only for what is still needed, so a page that fills the request
        // ends at a store page's end, and its `next` is the cursor.
        let next = 'walk: loop {
            let need = size.saturating_sub(approvals.len());
            let limit = u32::try_from(need).unwrap_or(u32::MAX);
            let rows = list_page(api, &filter, limit, after.clone()).await?;
            scanned = scanned.saturating_add(rows.items.len());
            for (i, row) in rows.items.iter().enumerate() {
                // Filtered before a row counts (API-004), and again on the row as re-read: a
                // decision in between must not put a decided approval in a PENDING list.
                if !keep(row) {
                    continue;
                }
                let found = api.parts.approvals.get(row.id).await?;
                let Some((a, decisions)) = found.filter(|(a, _)| keep(a)) else {
                    continue;
                };
                let shown = api.render(&a, &decisions, false).await?;
                let len = shown.encoded_len().saturating_add(FRAMING);
                // At least one row per page, or a caller could never move on.
                if !approvals.is_empty() && used.saturating_add(len) > budget {
                    break 'walk position_before(api, &filter, after, &rows.items, i).await?;
                }
                used = used.saturating_add(len);
                approvals.push(shown);
            }
            match rows.next {
                Some(n) if approvals.len() < size && scanned < SCAN_CAP => after = Some(n),
                next => break next,
            }
        };
        let next_page_token = next.map_or_else(String::new, |n| {
            PageCursor {
                method: LIST.to_owned(),
                fingerprint: fp,
                last_key: n.as_str().to_owned(),
            }
            .encode()
        });
        Ok(ListApprovalsResponse {
            approvals,
            next_page_token,
        })
    }
}

async fn list_page(
    api: &Inner,
    filter: &ApprovalFilter,
    limit: u32,
    after: Option<PageToken>,
) -> Result<PageOf<Approval>, ApiError> {
    let page = Page { limit, after };
    api.parts
        .approvals
        .list(filter, page)
        .await
        .map_err(|e| match e {
            StoreError::Constraint("page_token") => ApiError::PageTokenInvalid,
            e => e.into(),
        })
}

/// The store's own position right before `rows[i]`, the first row a page leaves out: the start
/// of the store page when `i` is 0, else the `next` of a re-read of its first `i` rows. A
/// re-read that does not end with the same rows (they changed meanwhile) refuses, retryably,
/// rather than guess.
async fn position_before(
    api: &Inner,
    filter: &ApprovalFilter,
    after: Option<PageToken>,
    rows: &[Approval],
    i: usize,
) -> Result<Option<PageToken>, ApiError> {
    if i == 0 {
        return Ok(after);
    }
    let limit = u32::try_from(i).map_err(|_| ApiError::Internal)?;
    let again = list_page(api, filter, limit, after).await?;
    let same = again
        .items
        .iter()
        .map(|a| a.id)
        .eq(rows.iter().take(i).map(|a| a.id));
    match again.next {
        Some(next) if same => Ok(Some(next)),
        _ => Err(ApiError::StoreBusy),
    }
}
