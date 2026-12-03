//! `[interceptor]`, owned by design/07 §5: the two gateway-interceptor registrations (R1).

use std::path::PathBuf;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::check::Checker;
use crate::duration::ConfigDuration as D;

/// `[interceptor]`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct InterceptorConfig {
    /// The validate registration's socket.
    pub socket: PathBuf,
    /// The post-commit (audit) registration's socket.
    pub audit_socket: PathBuf,
    /// Socket group; must exist (design/11 creates it).
    pub socket_group: String,
    /// Socket mode: `0600` or `0660`.
    pub socket_mode: String,
    /// The gateway's Unix user (`SO_PEERCRED` uid check).
    pub gateway_user: String,
    /// Validate registration name; equals gateway.toml's.
    pub instance_name: String,
    /// Audit registration name.
    pub audit_instance_name: String,
    /// Expected `aud`; empty means `urn:openshell:extension:interceptor:<instance_name>`.
    pub audience: String,
    /// Expected audit `aud`; empty means `…:<audit_instance_name>`.
    pub audit_audience: String,
    /// Every call carries a valid extension JWT. `false` is accepted only with `FORT_DEV=1`
    /// (M0 L-F1 confirmed the gateway sends the bearer on Unix sockets).
    pub require_jwt: bool,
    /// `iss` is `openshell-gateway:<gateway_id>` (R37).
    pub gateway_id: String,
    /// Gateway extension-JWT public key (Ed25519 SPKI).
    pub gateway_jwt_public_key: PathBuf,
    /// Key id file; the header `kid` must match its contents.
    pub gateway_jwt_kid_path: PathBuf,
    /// Clock leeway, 0s..=120s.
    pub jwt_leeway: D,
    /// Longest token lifetime, ≤ 1h.
    pub jwt_max_lifetime: D,
    /// Handler budget, 10ms..=400ms (below the gateway's 500 ms).
    pub handler_budget: D,
    /// Write-intent lifetime, 5s..=120s.
    pub intent_ttl: D,
    /// Write intents held.
    pub intent_capacity: u32,
    /// Must equal `openshell.middleware_name`.
    pub middleware_name: String,
    /// Further operator certificate fingerprints (64 lowercase hex).
    pub extra_operator_fingerprints: Vec<String>,
    /// Denial entries per second, then summarised.
    pub denial_ledger_rate_per_second: u32,
    /// Denial summary cadence.
    pub denial_summary_interval: D,
    /// Budget for looking up a committed operation.
    pub committed_lookup_budget: D,
    /// v1 seam; `true` is a start-up error in v0 (ICP-010).
    pub require_bundle_signature: bool,
}

impl Default for InterceptorConfig {
    fn default() -> Self {
        Self {
            socket: "${run_dir}/icp/validate.sock".into(),
            audit_socket: "${run_dir}/icp/audit.sock".into(),
            socket_group: "fort-icp".into(),
            socket_mode: "0660".into(),
            gateway_user: "openshell".into(),
            instance_name: "fort".into(),
            audit_instance_name: "fort-audit".into(),
            audience: String::new(),
            audit_audience: String::new(),
            require_jwt: true,
            gateway_id: "fort".into(),
            gateway_jwt_public_key: "/etc/openshell/jwt/public.pem".into(),
            gateway_jwt_kid_path: "/etc/openshell/jwt/kid".into(),
            jwt_leeway: D::from_secs(30),
            jwt_max_lifetime: D::from_hours(1),
            handler_budget: D::from_millis(100),
            intent_ttl: D::from_secs(30),
            intent_capacity: 4096,
            middleware_name: "fort-mcp".into(),
            extra_operator_fingerprints: Vec::new(),
            denial_ledger_rate_per_second: 10,
            denial_summary_interval: D::from_secs(10),
            committed_lookup_budget: D::from_millis(50),
            require_bundle_signature: false,
        }
    }
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl InterceptorConfig {
    /// The validate registration's expected audience.
    pub fn effective_audience(&self) -> String {
        audience_or(&self.audience, &self.instance_name)
    }

    /// The audit registration's expected audience.
    pub fn effective_audit_audience(&self) -> String {
        audience_or(&self.audit_audience, &self.audit_instance_name)
    }

    pub(crate) fn validate(&self, c: &mut Checker) {
        self.validate_jwt(c);
        c.absolute("interceptor.socket", &self.socket);
        c.absolute("interceptor.audit_socket", &self.audit_socket);
        c.require(
            self.socket != self.audit_socket,
            "interceptor.audit_socket",
            "must differ from interceptor.socket",
        );
        c.non_empty("interceptor.socket_group", &self.socket_group);
        c.require(
            matches!(self.socket_mode.as_str(), "0600" | "0660"),
            "interceptor.socket_mode",
            "must be 0600 or 0660",
        );
        c.non_empty("interceptor.gateway_user", &self.gateway_user);
        c.non_empty("interceptor.instance_name", &self.instance_name);
        c.non_empty("interceptor.audit_instance_name", &self.audit_instance_name);
        c.require(
            self.instance_name != self.audit_instance_name,
            "interceptor.audit_instance_name",
            "must differ from interceptor.instance_name",
        );
    }

    fn validate_jwt(&self, c: &mut Checker) {
        c.require(
            self.require_jwt || c.ctx.dev,
            "interceptor.require_jwt",
            "false is accepted only with FORT_DEV=1",
        );
        c.non_empty("interceptor.gateway_id", &self.gateway_id);
        c.absolute(
            "interceptor.gateway_jwt_public_key",
            &self.gateway_jwt_public_key,
        );
        c.absolute(
            "interceptor.gateway_jwt_kid_path",
            &self.gateway_jwt_kid_path,
        );
        c.dur(
            "interceptor.jwt_leeway",
            self.jwt_leeway,
            D::from_secs(0),
            D::from_secs(120),
        );
        c.positive("interceptor.jwt_max_lifetime", self.jwt_max_lifetime);
        c.at_most(
            "interceptor.jwt_max_lifetime",
            self.jwt_max_lifetime,
            D::from_hours(1),
        );
        let budget = "interceptor.handler_budget";
        c.dur(
            budget,
            self.handler_budget,
            D::from_millis(10),
            D::from_millis(400),
        );
        c.dur(
            "interceptor.intent_ttl",
            self.intent_ttl,
            D::from_secs(5),
            D::from_secs(120),
        );
        c.require(
            self.intent_capacity > 0,
            "interceptor.intent_capacity",
            "must be > 0",
        );
        self.validate_rates(c);
    }

    fn validate_rates(&self, c: &mut Checker) {
        c.positive(
            "interceptor.denial_ledger_rate_per_second",
            self.denial_ledger_rate_per_second,
        );
        c.positive(
            "interceptor.denial_summary_interval",
            self.denial_summary_interval,
        );
        c.require(
            self.committed_lookup_budget < self.handler_budget,
            "interceptor.committed_lookup_budget",
            "must be below interceptor.handler_budget",
        );
        for f in &self.extra_operator_fingerprints {
            c.require(
                is_hex64(f),
                "interceptor.extra_operator_fingerprints",
                "each must be 64 lowercase hex characters",
            );
        }
        c.require(
            !self.require_bundle_signature,
            "interceptor.require_bundle_signature",
            "not yet supported (ICP-010)",
        );
    }
}

fn audience_or(explicit: &str, instance: &str) -> String {
    if explicit.is_empty() {
        format!("urn:openshell:extension:interceptor:{instance}")
    } else {
        explicit.to_owned()
    }
}
