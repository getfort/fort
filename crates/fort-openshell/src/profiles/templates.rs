//! The six pinned provider-profile templates (design/08 §2.6), version [`VERSION`]: one constant
//! per kind, the YAML a `profiles/<kind>.yaml.tmpl` file would hold (ARC-008 lets `include_str!`
//! read only listed files, so they live here). `{{name}}` is a quoted scalar; a line holding only
//! `{{credentials}}` or `{{endpoints}}` is replaced by a rendered block (or dropped when empty).
//! Upstream telemetry hosts, `discovery` and curl `binaries` are stripped (PRV-001, PRV-003).

use fort_core::provider::ProviderKind;
use sha2::{Digest, Sha256};

/// The template version every profile records in `fort.io/template`.
pub(crate) const VERSION: u32 = 1;

const ANTHROPIC: &str = r#"id: {{id}}
display_name: {{display_name}}
description: "Anthropic inference API (Fort-managed)"
category: inference
inference_capable: true
annotations: { fort.io/template: "anthropic@1", fort.io/provider-id: {{provider_id}} }
{{credentials}}
endpoints:
  - { host: api.anthropic.com, port: 443, protocol: rest, access: read-write, enforcement: enforce }
binaries: []
"#;

const OPENAI: &str = r#"id: {{id}}
display_name: {{display_name}}
description: "OpenAI inference API (Fort-managed)"
category: inference
inference_capable: true
annotations: { fort.io/template: "openai@1", fort.io/provider-id: {{provider_id}} }
credentials:
  - name: api_key
    description: "OpenAI API key"
    env_vars: [OPENAI_API_KEY]
    required: true
    auth_style: bearer
    header_name: authorization
    stable_placeholder: true
endpoints:
  - { host: api.openai.com, port: 443, protocol: rest, access: read-write, enforcement: enforce }
binaries: []
"#;

const OPENAI_COMPATIBLE: &str = r#"id: {{id}}
display_name: {{display_name}}
description: {{description}}
category: inference
inference_capable: true
annotations: { fort.io/template: "openai-compatible@1", fort.io/provider-id: {{provider_id}} }
{{credentials}}
endpoints:
{{endpoints}}
binaries: []
"#;

const AZURE_OPENAI: &str = r#"id: {{id}}
display_name: {{display_name}}
description: {{description}}
category: inference
inference_capable: true
annotations: { fort.io/template: "azure-openai@1", fort.io/provider-id: {{provider_id}} }
credentials:
  - name: api_key
    description: "Azure OpenAI resource key"
    env_vars: [AZURE_OPENAI_API_KEY]
    required: true
    auth_style: header
    header_name: api-key
    stable_placeholder: true
endpoints:
{{endpoints}}
binaries: []
"#;

const BEDROCK: &str = r#"id: {{id}}
display_name: {{display_name}}
description: {{description}}
category: inference
inference_capable: true
annotations: { fort.io/template: "bedrock@1", fort.io/provider-id: {{provider_id}} }
{{credentials}}
endpoints:
{{endpoints}}
binaries: []
"#;

const VERTEX: &str = r#"id: {{id}}
display_name: {{display_name}}
description: {{description}}
category: inference
inference_capable: true
annotations: { fort.io/template: "vertex@1", fort.io/provider-id: {{provider_id}} }
credentials:
  - name: service_account_token
    description: "Google Cloud access token minted from service-account JWT material"
    env_vars: [GOOGLE_VERTEX_AI_SERVICE_ACCOUNT_TOKEN]
    required: false
    auth_style: bearer
    header_name: authorization
    refresh:
      strategy: google_service_account_jwt
      token_url: https://oauth2.googleapis.com/token
      scopes: [https://www.googleapis.com/auth/cloud-platform]
      refresh_before_seconds: 300
      max_lifetime_seconds: 3600
      material:
        - { name: client_email, required: true }
        - { name: private_key, required: true, secret: true }
        - { name: subject }
endpoints:
{{endpoints}}
binaries: []
"#;

/// The Bedrock credentials for the assume-role modes: STS refresh on `access_key_id`, the other
/// two minted with it (`additional_outputs`).
pub(crate) const BEDROCK_ASSUME_ROLE: &str = r#"credentials:
  - name: access_key_id
    description: "AWS access key ID"
    env_vars: [AWS_ACCESS_KEY_ID]
    required: true
    refresh:
      strategy: aws_sts_assume_role
      refresh_before_seconds: 300
      max_lifetime_seconds: 3600
      additional_outputs:
        - { output: secret_access_key, credential: secret_access_key }
        - { output: session_token, credential: session_token }
      material:
        - { name: role_arn, required: true, secret: false }
        - { name: session_name, required: false, secret: false }
        - { name: external_id, required: false, secret: false }
        - { name: aws_region, required: false, secret: false }
        - { name: aws_access_key_id, required: false, secret: false }
        - { name: aws_secret_access_key, required: false, secret: true }
        - { name: aws_session_token, required: false, secret: true }
  - { name: secret_access_key, description: "AWS secret access key", env_vars: [AWS_SECRET_ACCESS_KEY], required: true }
  - { name: session_token, description: "AWS session token", env_vars: [AWS_SESSION_TOKEN], required: true }"#;

/// The Bedrock credentials for static keys: no refresh, every key a stable placeholder (M0 L-I4).
pub(crate) const BEDROCK_STATIC: &str = r#"credentials:
  - { name: access_key_id, description: "AWS access key ID", env_vars: [AWS_ACCESS_KEY_ID], required: true, stable_placeholder: true }
  - { name: secret_access_key, description: "AWS secret access key", env_vars: [AWS_SECRET_ACCESS_KEY], required: true, stable_placeholder: true }
  - { name: session_token, description: "AWS session token", env_vars: [AWS_SESSION_TOKEN], required: false, stable_placeholder: true }"#;

/// The template of `kind`.
pub(crate) const fn text(kind: ProviderKind) -> &'static str {
    match kind {
        ProviderKind::Anthropic => ANTHROPIC,
        ProviderKind::Openai => OPENAI,
        ProviderKind::OpenaiCompatible => OPENAI_COMPATIBLE,
        ProviderKind::AzureOpenai => AZURE_OPENAI,
        ProviderKind::Bedrock => BEDROCK,
        ProviderKind::Vertex => VERTEX,
    }
}

/// SHA-256 of the template of `kind`, and of the blocks it is rendered with: the release
/// manifest's `[profiles]` entry for it.
pub fn template_sha256(kind: ProviderKind) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(text(kind));
    if kind == ProviderKind::Bedrock {
        h.update(BEDROCK_ASSUME_ROLE);
        h.update(BEDROCK_STATIC);
    }
    h.finalize().into()
}
