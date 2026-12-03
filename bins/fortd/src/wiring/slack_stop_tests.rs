// Test helpers panic on failure; the no-panic rule covers production paths (engineering-standards §5).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Mutex;

use fort_core::approval::{StopOutcome, StopReason};
use fort_core::identity::ProjectSet;
use fort_core::mcp::GrantHash;
use fort_core::{AgentId, OrgId, PrincipalId, ProjectId, StopId, TimestampMs};

use super::*;

/// Records every stop; answers `outcome`.
struct Recording {
    seen: Mutex<Vec<(StopTarget, ActorRef, StopVia)>>,
    fail: bool,
}

#[async_trait]
impl StopSwitch for Recording {
    async fn stop(
        &self,
        t: StopTarget,
        by: &ActorRef,
        via: StopVia,
        _reason: Option<&StopReason>,
    ) -> Result<StopOutcome, StopError> {
        self.seen.lock().unwrap().push((t, by.clone(), via));
        if self.fail {
            return Err(StopError::Internal);
        }
        Ok(StopOutcome {
            stop_id: StopId::from_ulid(ulid::Ulid::generate()),
            effective_at: TimestampMs::from_millis(1),
            persisted: true,
            approvals_refused: 0,
            grants_revoked: 0,
        })
    }
    async fn release(
        &self,
        _t: StopTarget,
        _by: &ActorRef,
        _reason: Option<&StopReason>,
    ) -> Result<u32, StopError> {
        Ok(0)
    }
    fn is_stopped(&self, _agent: AgentId) -> Option<fort_core::approval::StopScope> {
        None
    }
    fn subscribe(&self) -> tokio::sync::broadcast::Receiver<fort_core::approval::StopChange> {
        tokio::sync::broadcast::channel(1).1
    }
}

/// Grants `agents:stop` on `project` only.
struct StopOn(ProjectId);

impl PermissionCheck for StopOn {
    fn check(&self, _caller: &Caller, perm: Permission, target: AuthzTarget) -> bool {
        perm == Permission::AgentsStop && target == AuthzTarget::Project(self.0)
    }
    fn allowed_projects(&self, _caller: &Caller, _perm: Permission) -> ProjectSet {
        ProjectSet::Some([self.0].into())
    }
}

fn principal() -> Principal {
    Principal {
        id: PrincipalId::from_ulid(ulid::Ulid::generate()),
        org_id: OrgId::default(),
        kind: PrincipalKind::User,
        oidc_iss: None,
        oidc_sub: Some("alice".into()),
        name: None,
        display: "Alice".into(),
        placeholder: false,
        disabled_at: None,
        disabled_by: None,
        groups: Vec::new(),
        groups_observed_at: Some(TimestampMs::from_millis(1)),
        last_seen_at: None,
        created_at: TimestampMs::from_millis(1),
        created_by: ActorRef::system(),
    }
}

fn card(project: ProjectId) -> Card {
    Card {
        grant_hash: GrantHash::from_bytes([1; 32]),
        slack: None,
        agent_id: AgentId::from_ulid(ulid::Ulid::generate()),
        project_id: project,
    }
}

fn hook(project: ProjectId, fail: bool) -> (SlackStops, Arc<Recording>) {
    let switch = Arc::new(Recording {
        seen: Mutex::new(Vec::new()),
        fail,
    });
    let stops = SlackStops {
        stops: switch.clone(),
        permissions: Arc::new(StopOn(project)),
    };
    (stops, switch)
}

#[tokio::test]
async fn slack_stop_press_stops_the_agent() {
    // An authorized press goes through the stop switch, as the principal, via Slack.
    let project = ProjectId::from_ulid(ulid::Ulid::generate());
    let (hook, switch) = hook(project, false);
    let (p, c) = (principal(), card(project));
    hook.stop(&p, &c).await.unwrap();
    let seen = switch.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].0, StopTarget::Agent(c.agent_id));
    assert_eq!(seen[0].1, ActorRef::principal(p.id));
    assert_eq!(seen[0].2, StopVia::Slack);
}

#[tokio::test]
async fn slack_stop_unauthorized_press_is_denied() {
    // Without `agents:stop` on the card's project, the press is `Denied` and nothing stops.
    let (hook, switch) = hook(ProjectId::from_ulid(ulid::Ulid::generate()), false);
    let other = card(ProjectId::from_ulid(ulid::Ulid::generate()));
    assert!(matches!(
        hook.stop(&principal(), &other).await,
        Err(StopRefused::Denied)
    ));
    assert!(
        switch.seen.lock().unwrap().is_empty(),
        "a denied press reached the switch"
    );
}

#[tokio::test]
async fn slack_stop_failure_is_reported() {
    let project = ProjectId::from_ulid(ulid::Ulid::generate());
    let (hook, _) = hook(project, true);
    assert!(matches!(
        hook.stop(&principal(), &card(project)).await,
        Err(StopRefused::Failed)
    ));
}
