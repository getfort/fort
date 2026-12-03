//! The `SandboxSpec` of `CreateSandbox` (design/06 §3.12.4): image by digest (SEC-009), the
//! only resources shape the Docker driver accepts (M0 L-G6), restart policy (§3.7).

use std::collections::BTreeMap;

use fort_core::policy_ir::{RestartPolicy, RuntimeIntent};
use prost_types::{Struct, Value, value::Kind};

use crate::pb::openshell::sandbox::v1::SandboxPolicy;
use crate::pb::openshell::v1::{SandboxRestartPolicy, SandboxSpec, SandboxTemplate};

fn text(s: String) -> Value {
    Value {
        kind: Some(Kind::StringValue(s)),
    }
}

/// `{"limits": {"cpu": "<n>m", "memory": "<n>Mi"}}`.
fn resources(intent: &RuntimeIntent) -> Struct {
    let limits = Struct {
        fields: BTreeMap::from([
            (
                "cpu".to_owned(),
                text(format!("{}m", intent.resources.cpus_milli)),
            ),
            (
                "memory".to_owned(),
                text(format!("{}Mi", intent.resources.memory_mb)),
            ),
        ]),
    };
    Struct {
        fields: BTreeMap::from([(
            "limits".to_owned(),
            Value {
                kind: Some(Kind::StructValue(limits)),
            },
        )]),
    }
}

pub(crate) fn restart(r: RestartPolicy) -> SandboxRestartPolicy {
    match r {
        RestartPolicy::Never => SandboxRestartPolicy::Never,
        RestartPolicy::OnFailure => SandboxRestartPolicy::OnFailure,
        RestartPolicy::Always => SandboxRestartPolicy::Always,
    }
}

/// `reference@sha256:<digest>`, the only image form Fort asks OpenShell to run (SEC-009).
pub(crate) fn image(intent: &RuntimeIntent) -> String {
    intent.image.to_string()
}

/// The agent's env and the providers' plain env; a shared name was refused (PRV-006).
pub(crate) fn environment(
    intent: &RuntimeIntent,
    providers: BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut env: BTreeMap<String, String> = intent
        .env
        .iter()
        .map(|(k, v)| (k.as_str().to_owned(), v.clone()))
        .collect();
    env.extend(providers);
    env
}

pub(crate) fn sandbox_spec(
    intent: &RuntimeIntent,
    policy: SandboxPolicy,
    environment: BTreeMap<String, String>,
) -> SandboxSpec {
    SandboxSpec {
        log_level: "info".to_owned(),
        environment: environment.into_iter().collect(),
        template: Some(SandboxTemplate {
            image: image(intent),
            resources: Some(resources(intent)),
            ..SandboxTemplate::default()
        }),
        policy: Some(policy),
        providers: intent
            .providers
            .iter()
            .map(|p| p.as_str().to_owned())
            .collect(),
        resource_requirements: None,
        command: intent.argv.clone(),
        tty: false,
        provider_attachment_epoch: String::new(),
        restart_policy: restart(intent.restart) as i32,
    }
}
