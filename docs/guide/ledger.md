# The ledger

The ledger is Fort's record of what happened: every decision the gate made, every approval, every stop, every change to policy, identities and keys, and the network events OpenShell reported about your agents. Entries are chained by hashes and each stream is covered by signed checkpoints, so an auditor can check an export on a laptop with nothing but the export and one public key. This page explains what is in the ledger, how to read it, and how to verify it.

You do not need the architecture document to follow it.

## What is recorded

The ledger is split into streams. Each stream is its own numbered chain: entry 1, 2, 3, with no gaps.

| Stream | Holds |
|---|---|
| `agent:<id>` | One per agent. The gate's decisions for its tool calls (allow, ask, deny), its approvals, grants and stops, what the reconciler did to its sandbox, and OpenShell's network events for it. |
| `tools:<id>` | One per tool server: deployed, restarted, unhealthy, failed, stopped. |
| `system` | The daemon starting and stopping, every applied bundle, identity and role changes, secrets being set (never their values), exports, escape-test runs, global stops, console sign-ins. |
| `gateway` | OpenShell events that belong to no sandbox Fort knows about. |

A few things the ledger does not hold, so you do not look for them: tool results (the responses a tool server sends back), model names and token counts (Fort is not on the model path), and secret values of any kind. Fort does not sign individual entries; it signs checkpoints that cover them.

When events were lost, the ledger says so. OpenShell reports a drop, or Fort refuses a malformed record, and a `loss` entry records how many. A gap you can see is better than one you cannot.

By default nothing is ever deleted. If you set a retention age, Fort removes only an old prefix of a stream that a signed checkpoint already covers, and records the removal in a signed `purge` entry.

## Read the ledger

You will need `ledger:read` on the project (or globally, for the `system` and `gateway` streams) and a context from [`fort login`](install.md).

List the streams you may read:

```bash
fort ledger streams
```

```text
STREAM            FIRST  LAST  LAST TS                   CHECKPOINT  LOSS RECORDS
system            1      412   2026-11-09T09:41:02.118Z  412         0
agent:<id>        1      97    2026-11-09T09:40:11.402Z  97          0
```

Query entries. Filters are combined with AND, and `--limit` defaults to 50:

```bash
fort ledger query --agent <project>/<agent> --kind tool_call_decided --since 1h
fort ledger query --stream system --kind bundle_applied
fort ledger query --reason-code arc_deny_protected_space
fort ledger query --approval <approval-id>
```

`--since` and `--until` take a time such as `2026-11-01T10:00:00Z`, or a duration meaning that long ago (`1h`). Add `-o json` for the full entries. With `-o json` a script can read the same data a human reads in the table.

Show the signed checkpoint that covers a stream's latest entry (or the entry at `--seq`):

```bash
fort ledger checkpoint system
```

Reason codes such as `arc_deny_protected_space` are what your agent saw. [Agent integration](agent-integration.md) lists them all.

## Export, then verify offline

Verification works on an export, not on the live database. That is the point: the check does not trust the machine that wrote the ledger.

You will need `ledger:export` for the streams you export. The `system` and `gateway` streams need a global binding.

1. Export. Fort first signs a checkpoint at the head of every stream you ask for, so the export ends on a signed point.

   ```bash
   fort ledger export --out <export-dir>
   fort ledger export --stream system --agent <project>/<agent> --since 24h --out <export-dir>
   ```

   Without `--stream` or `--agent` you get every stream you may export. `--format tar` (or an `--out` ending `.tar`) writes one archive instead of a directory. `--out` must not exist yet.

2. Get the ledger public key. On the VM it is the file `/var/lib/fort/keys/ledger.pub`: 64 hex characters, public, mode 0644. Copy it somewhere you control **now**, when you trust the machine, and keep it with your records.

3. Verify:

   ```bash
   fort ledger verify <export-dir> --key @ledger.pub --baseline <earlier-export-dir>
   ```

   This command needs no daemon, no sign-in, no config and no network. You can run it on any computer that has the `fort` binary.

A good run prints a verdict line and exits `0`:

```text
412 entries, 38 checkpoints: valid
```

A bad run lists its findings first, then the verdict and exit code `1`. The detail text here is illustrative:

```text
SEVERITY  CODE      STREAM  SEQ  DETAIL
error     seq_gap   system  113  expected 113, got 114
412 entries, 38 checkpoints: invalid
```

`--key` takes 64 hex characters or `@FILE` holding them. You may give it more than once; the order does not matter. The export's manifest must be signed by one of the keys you give, or verify reports `key_not_trusted`. Normally that is the current key, `ledger.pub`. Every export also lists all ledger keys, current and retired, in `keys.json` (each with its `key_id`, `public_key` and where it was introduced or retired). The manifest's signature covers that list, so verify uses it to check older checkpoints signed by retired keys; you do not need to give those keys. You need a retired key only for an export whose manifest that key signed, such as one made before a rotation (`fort up --rotate ledger`). Take keys from the VM when you trust it: `ledger.pub` is the current key and `ledger.pub.d/<kid>.pub` holds each retired one, all in `/var/lib/fort/keys/`. Keep them with your records. To see which key signed an export, `jq -r '.[] | [.key_id, .public_key, (.retired != null)] | @tsv' <export-dir>/keys.json` lists the keys, and `manifest.sig.json` names the signer.

```bash
fort ledger verify <export-dir> --key @ledger.pub
# an export signed before a rotation:
fort ledger verify <old-export-dir> --key @ledger.pub.d/<kid>.pub
```

The file name in `ledger.pub.d/` is the `key_id` without `ed25519:`.

### What the exit code says

| Exit code | Meaning |
|---|---|
| `0` | Valid: no `error` finding. Warnings and notes may be listed. |
| `1` | Invalid: at least one `error` finding. |
| `2` | The command could not run: bad arguments, an unreadable file, a `--stream` that is not in the export. |
| `3` | Valid, but you passed `--strict` and there is at least one `warn` finding. |

An export with no entries at all is reported as invalid. That follows the shipped command; it is not a finding code.

### What `--key` and `--baseline` buy you

Without `--key`, the export is checked only against the keys it carries. Someone who rewrote the whole export could also have replaced those keys, so `verify` prints a warning (`unanchored_keys`) and you should treat the result as weak. With `--key`, the manifest must be signed by a key you supplied, and its signature vouches for the key list the checkpoints are checked against.

A baseline protects against a different attack. Someone with root on the VM can restore an old copy of the database and keep appending to it. The result is consistent with itself, and only an earlier export you kept elsewhere can expose it. Export on a schedule, store the result off the VM, and pass the previous export as `--baseline`. Verify then checks that the new export extends the old one: the same history up to the old checkpoint, and nothing cut off the end.

`--stream` limits the check to some streams of the export. `--strict` turns warnings into exit code 3.

To check a range on the running server instead, use `fort ledger verify --online --stream system --from <seq> --to <seq>`. It trusts the server it asks, so it is a health check and not evidence.

## The finding codes

Every problem `verify` reports has one fixed code and a fixed severity. A code the verifier does not know counts as an error, so a report can never pass on something nobody can classify.

| Code | Severity | What it means |
|---|---|---|
| `file_digest_mismatch` | error | A file in the export does not match the digest in the manifest. It was changed or damaged after export. |
| `manifest_signature_invalid` | error | The manifest's signature does not verify. |
| `key_not_trusted` | error | The manifest is signed by a key that is not one of your `--key` values. |
| `non_canonical_entry` | error | An entry line is not in the canonical form Fort writes. Something rewrote the file. |
| `unknown_field` | error | An entry carries a field this verifier does not know. |
| `unknown_kind` | error | An entry has a kind this verifier does not know. |
| `genesis_mismatch` | error | The first entry of a stream does not chain from that stream's starting value. The stream was spliced from another install. |
| `anchor_mismatch` | error | An export that starts mid-stream does not chain from the checkpoint or purge it names as its anchor. |
| `seq_gap` | error | A sequence number is missing. An entry was removed. |
| `seq_out_of_order` | error | Sequence numbers go backwards. Entries were reordered. |
| `seq_duplicate` | error | Two entries share a sequence number. |
| `prev_hash_mismatch` | error | An entry does not chain from the one before it. |
| `hash_mismatch` | error | An entry's content does not match its hash. It was edited. |
| `head_mismatch_manifest` | error | The last entry does not match the head the manifest records. Entries were cut off or added. |
| `checkpoint_signature_invalid` | error | A checkpoint's signature does not verify, or its key was not valid at that time. |
| `checkpoint_head_mismatch` | error | A checkpoint names a hash that differs from the entry at that sequence number. |
| `checkpoint_beyond_entries` | error | A checkpoint covers entries the export does not contain. The end of the stream was truncated. |
| `checkpoint_chain_broken` | error | A checkpoint does not link to the one before it. |
| `purge_invalid` | error | A retention purge entry fails its signature or boundary checks. |
| `baseline_fork` | error | At a point your baseline already saw, the export has different history. |
| `baseline_rollback` | error | The export ends before a checkpoint the baseline already saw. The ledger was rolled back. |
| `unanchored_keys` | warn | You gave no `--key`, so the export was verified only against its own keys. |
| `uncovered_tail` | warn | No checkpoint covers the last entry. Those entries are chained but not yet signed. |
| `unclean_shutdown` | warn | The daemon started after a stop that was not clean (a crash, or power loss). |
| `clock_regression` | warn | A timestamp is more than five seconds earlier than the entry before it. |
| `baseline_stream_missing` | warn | The baseline has a stream the export does not. |
| `baseline_unverifiable` | warn | The baseline's checkpoint is older than the part of the stream that was kept, and no purge entry covers it. |
| `bundle_unreferenced` | warn | A decision names a policy bundle that no `bundle_applied` entry in the exported `system` stream introduced. |
| `loss_recorded` | info | The ledger records dropped or rejected events. The detail says how many. |
| `duplicate_ocsf_uid` | info | Two network events carry the same OpenShell event id. |

## Read a failed verify

Start with the exit code and the first `error` row, then work out which kind of failure it is.

**Tampering.** `hash_mismatch`, `non_canonical_entry`, `file_digest_mismatch` and `manifest_signature_invalid` mean content changed after Fort wrote it. The `STREAM` and `SEQ` columns name the first entry that no longer matches. Keep the export and the baseline as they are, and compare with an export you made earlier.

**Removal or reordering.** `seq_gap`, `seq_out_of_order`, `seq_duplicate`, `prev_hash_mismatch` and `head_mismatch_manifest` mean entries were taken out, moved or added. `seq_gap` names the first missing number.

**Truncation.** `checkpoint_beyond_entries` means a signed checkpoint covers entries the export no longer has.

**Rollback or fork.** `baseline_rollback` and `baseline_fork` only appear when you pass `--baseline`. Treat them as a possible restore of an old database, then see [Operations](operations.md) before you restore or rebuild anything.

`fortd` also checks for a rollback on every start. It compares `ledger.db` with the copy of each stream's last checkpoint it keeps in `state.db`. If `ledger.db` is behind, it records `ledger_rollback_suspected` and `fort doctor` fails D15 until the operator resolves it with `fort ledger accept-heads`; see [The ledger may have been rolled back](operations.md#the-ledger-may-have-been-rolled-back).

**A key problem.** `key_not_trusted` and `checkpoint_signature_invalid` mean the export was signed by a key you do not hold. Check you passed the right `ledger.pub`, and that the export came from the install you think it did.

Warnings need a look, not a panic. `fort ledger export` signs the head of every stream first, so an `uncovered_tail` on one of its exports is worth asking about. `unclean_shutdown` tells you the daemon crashed once; cross-check with the `daemon_start` and `daemon_stop` entries of the `system` stream.

## Check it worked

Make an export, verify it with your saved key, then change one byte of an entry file and verify again:

```bash
fort ledger export --out <export-dir>
fort ledger verify <export-dir> --key @ledger.pub
```

You should see `valid` and exit code `0`. After you edit a line under `<export-dir>/streams/`, the second run exits `1` and lists `file_digest_mismatch`. Do this on a copy.

## Related

- [Trust you can check](trust.md) shows how the escape test is recorded in this ledger and covered by a checkpoint.
- [Approvals](approvals.md) explains the approval entries.
- [Threat model](threat-model.md) says what the ledger can and cannot prove against someone with root on the VM.
