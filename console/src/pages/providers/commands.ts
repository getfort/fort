// The CLI commands the Providers page shows instead of any secret field (owner decision D4). The
// spellings match `crates/fort-cli/src/cmd/provider.rs` and `provider/params.rs`; secrets come
// from a file or the environment, never an argument value (PRV-004). The CLI's stdin flags read
// only a pipe, so the commands shown use a file.
import { CredentialMode, type Provider, ProviderKind } from "../../gen/fort/v1/provider_service_pb.js";
import { shellWord } from "../tools/commands.js";

/** How to rotate a provider's credential, and what the command reads. */
export interface Rotation {
  readonly command: string | undefined;
  readonly note: string;
}

/** The rotate command for `provider` in project `project` (its name, or id). */
export function rotation(provider: Provider, project: string): Rotation {
  const base = `fort provider rotate ${shellWord(provider.name)} --project ${shellWord(project)}`;
  switch (provider.mode) {
    case CredentialMode.API_KEY:
      return { command: `${base} --api-key-file key.txt`, note: "Save the new key in key.txt, run the command, then delete the file." };
    case CredentialMode.AWS_ASSUME_ROLE:
      return { command: base, note: "The role's credentials renew by themselves; this refreshes them now." };
    case CredentialMode.AWS_ASSUME_ROLE_SOURCE_KEYS:
      return { command: `${base} --source-keys-env`, note: "Reads AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY from your shell." };
    case CredentialMode.AWS_STATIC_KEYS:
      return { command: `${base} --static-keys`, note: "Reads AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY from your shell." };
    case CredentialMode.GCP_SERVICE_ACCOUNT:
      return { command: `${base} --service-account-key-file key.json`, note: "Replace key.json with the path of the new key file." };
    case CredentialMode.NONE:
      return { command: undefined, note: "This provider has no credential to rotate." };
    case CredentialMode.UNSPECIFIED:
      return { command: undefined, note: "Fort didn't say how this provider authenticates." };
  }
}

/** Deletes a provider from a terminal. */
export function deleteCommand(provider: Provider, project: string): string {
  return `fort provider delete ${shellWord(provider.name)} --project ${shellWord(project)}`;
}

export const KIND_LABEL: Record<ProviderKind, string> = {
  [ProviderKind.UNSPECIFIED]: "unknown",
  [ProviderKind.ANTHROPIC]: "Anthropic",
  [ProviderKind.OPENAI]: "OpenAI",
  [ProviderKind.OPENAI_COMPATIBLE]: "OpenAI-compatible",
  [ProviderKind.BEDROCK]: "Amazon Bedrock",
  [ProviderKind.VERTEX]: "Google Vertex AI",
  [ProviderKind.AZURE_OPENAI]: "Azure OpenAI",
};

export const MODE_LABEL: Record<CredentialMode, string> = {
  [CredentialMode.UNSPECIFIED]: "unknown",
  [CredentialMode.API_KEY]: "API key",
  [CredentialMode.NONE]: "none",
  [CredentialMode.AWS_ASSUME_ROLE]: "AWS role",
  [CredentialMode.AWS_ASSUME_ROLE_SOURCE_KEYS]: "AWS role from keys",
  [CredentialMode.AWS_STATIC_KEYS]: "AWS static keys",
  [CredentialMode.GCP_SERVICE_ACCOUNT]: "GCP service account",
};

/** What to do when a provider is degraded (OpenShell's refresh recovery action). */
export const RECOVERY: Readonly<Record<string, string>> = {
  retry: "Fort will retry the credential refresh by itself. If it stays degraded, rotate it.",
  reauthorize: "The credential was refused. Rotate it with a new one.",
  fix_configuration: "The provider's settings are wrong. Check them, then rotate it.",
  investigate: "Something unexpected happened. Look at fortd's log, then rotate it.",
};
