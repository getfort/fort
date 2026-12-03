// The CLI commands the Tools page shows instead of any secret field (owner decision D4). The
// spellings match `crates/fort-cli/src/cmd/tool.rs`. The value comes from a file named after the
// secret, never an argument (PRV-004): the CLI's `--from-stdin` reads only a pipe, not a terminal.
import { ToolSecretKind } from "../../gen/fort/v1/tool_service_pb.js";

const SAFE = /^[A-Za-z0-9._/@:-]+$/;

/** `s` as one shell word: bare when it is safe, else single-quoted. */
export function shellWord(s: string): string {
  return SAFE.test(s) ? s : `'${s.replaceAll("'", `'\\''`)}'`;
}

const kindArg = (kind: ToolSecretKind) => (kind === ToolSecretKind.REGISTRY ? "registry" : "opaque");

/** The file the value is read from: `<name>.txt` in the current directory. */
function valueFile(name: string): string {
  return shellWord(`${name}.txt`);
}

/** Stores a new version of `project/name`, read from `valueFile(name)`. */
export function secretSetCommand(project: string, name: string, kind: ToolSecretKind): string {
  return `fort tool secret set ${shellWord(`${project}/${name}`)} --kind ${kindArg(kind)} --from-file ${valueFile(name)}`;
}

/** A new secret: the name is the person's to choose. */
export function newSecretCommand(project: string): string {
  return `fort tool secret set ${shellWord(`${project}/NEW_SECRET_NAME`)} --kind opaque --from-file ${valueFile("NEW_SECRET_NAME")}`;
}

/** Removes `project/name` (not offered in the console, design/17 §2.4). */
export function secretRmCommand(project: string, name: string): string {
  return `fort tool secret rm ${shellWord(`${project}/${name}`)}`;
}

/** Follows a tool server's logs from a terminal. */
export function toolLogsCommand(project: string, server: string): string {
  return `fort tool logs ${shellWord(`${project}/${server}`)} --follow`;
}
