//! Hand-written `Debug` for the messages that carry secrets or tool arguments (SEC-002): a
//! `tracing::debug!(?msg)` in a handler or layer prints the other fields and `[redacted]` for
//! these. `build.rs` lists the same messages in `skip_debug` (`REDACTED`); a message missing from
//! either side does not compile.

use std::fmt;

use crate::v1::{
    Approval, BeginApplyStepUpResponse, BeginDecisionResponse, ExportLedgerResponse,
    GetToolLogsResponse, IssueTokenResponse, LedgerEntry, LinkSlackUserResponse,
    PutToolSecretRequest, SecretPart, StageLocalAccountResponse, get_tool_logs_response,
    put_tool_secret_request, stage_local_account_response,
};

const HIDDEN: &str = "[redacted]";

impl fmt::Debug for SecretPart {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretPart")
            .field("field", &self.field)
            .field("chunk", &HIDDEN)
            .finish()
    }
}

impl fmt::Debug for PutToolSecretRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PutToolSecretRequest")
            .field("part", &self.part)
            .finish()
    }
}

impl fmt::Debug for put_tool_secret_request::Part {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Header(header) => f.debug_tuple("Header").field(header).finish(),
            Self::Chunk(_) => f.debug_tuple("Chunk").field(&HIDDEN).finish(),
        }
    }
}

impl fmt::Debug for IssueTokenResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IssueTokenResponse")
            .field("info", &self.info)
            .field("token", &HIDDEN)
            .finish()
    }
}

impl fmt::Debug for stage_local_account_response::Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str_name())
    }
}

impl fmt::Debug for StageLocalAccountResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StageLocalAccountResponse")
            .field("outcome", &self.outcome)
            .field("principal_id", &self.principal_id)
            .field("username", &self.username)
            .field("epoch", &self.epoch)
            .field("expires_time", &self.expires_time)
            .field("temporary_password", &HIDDEN)
            .finish()
    }
}

impl fmt::Debug for LinkSlackUserResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkSlackUserResponse")
            .field("code", &HIDDEN)
            .field("expires_time", &self.expires_time)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for BeginDecisionResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BeginDecisionResponse")
            .field("challenge_id", &self.challenge_id)
            .field("verification_uri", &self.verification_uri)
            .field("verification_uri_complete", &HIDDEN)
            .field("user_code", &HIDDEN)
            .field("expires_time", &self.expires_time)
            .field("approval", &self.approval)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for BeginApplyStepUpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BeginApplyStepUpResponse")
            .field("challenge_id", &self.challenge_id)
            .field("verification_uri", &self.verification_uri)
            .field("verification_uri_complete", &HIDDEN)
            .field("user_code", &HIDDEN)
            .field("expires_time", &self.expires_time)
            .field("summary", &self.summary)
            .finish_non_exhaustive()
    }
}

/// Never the call's arguments (`arguments_json`, `canonical_jcs`): data the agent supplied.
impl fmt::Debug for Approval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Approval")
            .field("id", &self.id)
            .field("agent_id", &self.agent_id)
            .field("project_id", &self.project_id)
            .field("generation", &self.generation)
            .field("state", &self.state)
            .field("tool_server", &self.tool_server)
            .field("tool", &self.tool)
            .field("grant_hash_prefix", &self.grant_hash_prefix)
            .field("arguments_json", &HIDDEN)
            .field("canonical_jcs", &HIDDEN)
            .finish_non_exhaustive()
    }
}

/// Entries hold tool-call arguments and OCSF bodies; print where it is, never what.
impl fmt::Debug for LedgerEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LedgerEntry")
            .field("stream_id", &self.stream_id)
            .field("seq", &self.seq)
            .field("kind", &self.kind)
            .field("hash", &self.hash)
            .field("entry_json", &HIDDEN)
            .finish_non_exhaustive()
    }
}

impl fmt::Debug for ExportLedgerResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ExportLedgerResponse")
            .field("data", &HIDDEN)
            .field("len", &self.data.len())
            .finish()
    }
}

/// Container output may echo a tool's secrets or arguments.
impl fmt::Debug for GetToolLogsResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GetToolLogsResponse")
            .field("part", &self.part)
            .field("failed_startup", &self.failed_startup)
            .finish()
    }
}

impl fmt::Debug for get_tool_logs_response::Part {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Chunk(_) => f.debug_tuple("Chunk").field(&HIDDEN).finish(),
            Self::Heartbeat(beat) => f.debug_tuple("Heartbeat").field(beat).finish(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "s3cr3t-value";

    fn assert_hidden(printed: &[String]) {
        for text in printed {
            assert!(!text.contains(SECRET), "{text}");
            assert!(text.contains(HIDDEN), "{text}");
        }
    }

    #[test]
    fn sec_002_debug_never_prints_secrets() {
        // contract: SEC-002
        let chunk = PutToolSecretRequest {
            part: Some(put_tool_secret_request::Part::Chunk(SECRET.into())),
        };
        let printed = [
            format!(
                "{:?}",
                SecretPart {
                    field: 1,
                    chunk: SECRET.into()
                }
            ),
            format!("{chunk:?}"),
            format!(
                "{:?}",
                IssueTokenResponse {
                    info: None,
                    token: SECRET.into()
                }
            ),
            format!(
                "{:?}",
                LinkSlackUserResponse {
                    code: SECRET.into(),
                    instructions: format!("send `link {SECRET}` to the Fort app in Slack"),
                    ..Default::default()
                }
            ),
            format!(
                "{:?}",
                BeginDecisionResponse {
                    local_confirmation_uri: String::new(),

                    user_code: SECRET.into(),
                    verification_uri_complete: format!("https://idp/device?code={SECRET}"),
                    ..Default::default()
                }
            ),
            format!(
                "{:?}",
                BeginApplyStepUpResponse {
                    user_code: SECRET.into(),
                    verification_uri_complete: format!("https://idp/device?code={SECRET}"),
                    ..Default::default()
                }
            ),
        ];
        assert_hidden(&printed);
    }

    #[test]
    fn sec_002_debug_never_prints_tool_arguments_or_output() {
        // contract: SEC-002
        let printed = [
            format!(
                "{:?}",
                Approval {
                    arguments_json: SECRET.into(),
                    canonical_jcs: SECRET.into(),
                    ..Default::default()
                }
            ),
            format!(
                "{:?}",
                LedgerEntry {
                    entry_json: SECRET.into(),
                    ..Default::default()
                }
            ),
            format!(
                "{:?}",
                ExportLedgerResponse {
                    data: SECRET.into()
                }
            ),
            format!(
                "{:?}",
                GetToolLogsResponse {
                    failed_startup: false,
                    part: Some(get_tool_logs_response::Part::Chunk(SECRET.into()))
                }
            ),
        ];
        assert_hidden(&printed);
    }
}
