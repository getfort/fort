# Roles and access

Fort decides who may do what with roles. A role is a list of permissions. A binding gives a role to a person, an identity provider group, or a service account, either everywhere or in one project. This page lists the permissions, the four built-in roles, and the commands to make your own.

**You will need:** a signed-in account that holds the `admin` role (see [Install Fort on one VM](install.md)), and the `fort` command.

Roles and bindings are managed with `fort role` and `fort identity`. They never live in the policy repo: a `roles/` folder or a `role_bindings` key there is an error (see [Policy reference](policy-reference.md)). This keeps the people who write agent rules separate from the people who decide who may approve them.

## Who can sign in

| Kind | How it signs in | Notes |
|---|---|---|
| A person | `fort login`, through your identity provider (the OIDC device flow) | Created on first sign-in. Can complete approvals |
| A local person | the console, with a username and password that Fort keeps ([Local accounts](local-accounts.md)) | Only on an install that turned local accounts on. Created by root with `sudo fort admin local create`. Can complete approvals in the console; cannot sign in through the CLI |
| A service account | a token, `fort login --token-stdin` or the `FORT_TOKEN` variable | For CI and automation. Gets permissions only from bindings made to it. Can never complete an approval |

Fort checks every request against the roles as they are when the request is made.

## The permissions

There are 23 permissions, written `resource:verb`. A **global-only** permission can be bound only everywhere, because it is not about one project. A project-scoped binding that includes it grants nothing for that permission.

| Permission | Lets the holder | Global only |
|---|---|---|
| `projects:read` | list and see projects | |
| `projects:create` | create projects, including by applying a policy that adds one | yes |
| `projects:delete` | remove a project, including by applying a policy that drops one | |
| `agents:read` | list agents and see their state | |
| `agents:create` | start agents, including by applying a policy that adds or rebuilds one | |
| `agents:delete` | remove agents | |
| `agents:restart` | restart an agent's sandbox | |
| `agents:stop` | stop an agent. `fort agent stop --all` needs it globally | |
| `tools:read` | list tool servers and secrets (names only) | |
| `tools:manage` | set and delete tool secrets, restart tool servers, read their logs | |
| `policy:read` | validate, diff and show policy | |
| `policy:apply` | apply a policy | |
| `approvals:read` | see pending and past approvals | |
| `approvals:decide` | start an approve or deny sign-in | |
| `ledger:read` | query and verify the ledger | |
| `ledger:export` | export ledger ranges | |
| `providers:read` | list model providers | |
| `providers:manage` | add, rotate and delete model providers | |
| `identities:read` | list people, service accounts, roles and bindings | yes |
| `identities:manage` | create service accounts, issue and revoke tokens, disable people | yes |
| `roles:manage` | create, change and delete roles; bind and unbind them | yes |
| `system:read` | read daemon health and counters | yes |
| `system:admin` | release a stop, run the escape test (`fort doctor --probe`, or the console's System page) | yes |

One apply can need several of these. `fort apply` works out what the change needs and refuses the whole apply, naming every missing permission, if you lack any of them:

| Change | You need |
|---|---|
| any file under `projects/<p>/` | `policy:apply` on project `<p>` |
| `fort.yaml` | `policy:apply` everywhere |
| a new project | `projects:create` and `policy:apply`, both everywhere |
| a removed project | `projects:delete` on it and `policy:apply` everywhere |
| an agent added, removed or rebuilt | `agents:create` or `agents:delete` on its project |
| a tool server added, changed or removed | `tools:manage` on its project |

`fort policy diff` prints the permissions an apply would need.

**A person bound on one project only** (for example `operator` with `--scope project:<p>`) can run `fort apply` and `fort policy validate --server` for a change inside that project: Fort reads and compares only that project's files for them. A change to any other file still needs the bindings in the table. `fort policy diff` and `fort policy show` read the whole policy, so they need `policy:read` everywhere.

## The built-in roles

Four roles come with Fort. You cannot change or delete them.

| Role | Permissions |
|---|---|
| `admin` | all 23 |
| `operator` | `projects:read`, `agents:read`, `agents:create`, `agents:delete`, `agents:restart`, `agents:stop`, `tools:read`, `tools:manage`, `policy:read`, `policy:apply`, `approvals:read`, `approvals:decide`, `ledger:read`, `providers:read` |
| `approver` | `approvals:read`, `approvals:decide`, `agents:read`, `tools:read`, `ledger:read`, `projects:read` |
| `viewer` | `projects:read`, `agents:read`, `tools:read`, `policy:read`, `approvals:read`, `ledger:read`, `providers:read`, `identities:read`, `system:read` |

List them any time:

```bash
fort role list
```

A fifth role, `local-provisioner`, exists only if you create an [operational account](local-accounts.md#an-operational-account-for-scripts) with `sudo fort admin ops-account create --preset provisioner`. It lets a script manage projects, agents, tools, policy, providers and read the ledger, and never grants `agents:delete`, `ledger:export` or `approvals:decide`.

`operator` can also approve, but the person who last changed an agent's rules, or who applied the bundle in force when a request opened, can never approve that agent's calls, and neither can the person who pre-approved such an apply for a service account. That holds for every role, including `admin`. Service accounts can never approve. An install with only one person cannot approve calls for an agent that person deployed ([Approvals](approvals.md#who-may-decide)).

## Make a role

A custom role is a short YAML file. Keep it outside your policy repo.

```yaml
name: payments-approver
description: Can decide approvals and read the ledger
permissions:
  - approvals:read
  - approvals:decide
  - agents:read
  - ledger:*
```

The file may hold only `name`, `description` and `permissions`. The name cannot be a built-in name or start with `builtin` or `arc-`. A description is up to 256 characters. `resource:*` stands for every permission of that resource, and is stored expanded. An unknown permission is refused and named. You can have up to 100 custom roles.

```bash
fort role put payments-approver.yaml
fort role list
```

`fort role put` replaces a role of the same name. To delete one, no binding may still use it:

```bash
fort role delete payments-approver
```

## Give a role to someone

A binding is a role, a subject and a scope.

| Subject flag | Who | Notes |
|---|---|---|
| `--user <principal>` | a person who has signed in once | the ID shown by `fort identity principals` |
| `--oidc <issuer>/<subject>` | a person, by their identity provider subject, **before** they sign in | `<issuer>` is the issuer name in the Fort configuration |
| `--group <issuer>/<group>` | everyone in an identity provider group | always with its issuer, so a same-named group at another issuer never matches |
| `--sa <service-account>` | a service account | by name or ID |

Bindings by email address are not supported, because email claims can change and are not unique across identity providers.

| Scope | Meaning |
|---|---|
| `--scope global` | everywhere, every project included |
| `--scope project:<project>` | one project. Only the permissions that apply to a project count |

A project-scoped binding of a role that has no project permission is refused. A binding to a project that is later deleted stays but matches nothing, and is marked stale, so a new project with the same name does not inherit it.

```bash
fort role bind approver --group <issuer>/<group> --scope project:<project>
fort role bind operator --user <principal> --scope global
fort role bindings
```

```text
ID                          ROLE      SUBJECT                  SCOPE                   STALE
01JD3...                    approver  group corp/treasury      project:01JD2...        no
```

To remove one, use its ID from `fort role bindings`:

```bash
fort role unbind <binding-id>
```

The rules that keep this safe:

- **You cannot hand out what you do not hold.** Binding a role needs every permission of that role at that scope, unless you hold `system:admin` everywhere. `roles:manage` alone cannot raise anyone above its holder. Changing a custom role to add permissions needs the same.
- **The last admin cannot be removed.** An unbind, a disable or a service account deletion that would leave nobody with `admin` everywhere is refused. A group binding counts only while a member has signed in within the last 30 days.
- Groups come from the identity provider's token. Slack uses the groups from the person's last sign-in only while they are at most 7 days old; older groups count as none, so only roles given to the person by name apply. A group change reaches Slack within a week at most, or at once if you disable the person.
- To act from Slack at all, a person must have used Fort with their company login (the CLI, the console or an MCP client) within the last 7 days. Someone removed at the identity provider can keep acting from Slack for at most 7 days plus the life of their last token (24 hours by default), or not at all once you disable them. This works the same for providers that send no groups, such as Google.

## Service accounts and tokens

Use a service account for CI and anything that is not a person. It can hold roles, but it can never approve.

```bash
fort identity sa create ci-deploy --display "CI deploy job"
fort role bind operator --sa ci-deploy --scope project:<project>
fort identity token issue ci-deploy --ttl 30d --description "GitHub Actions"
```

The token is printed once, on standard output, and never again. Store it in your CI secret store. A token lasts 90 days unless you set `--ttl`, which may be from 1 hour to 365 days. A service account may have up to 10 active tokens.

To use it:

```bash
fort login --token-stdin
```

or set the `FORT_TOKEN` variable, which takes precedence and is never written to disk. List and revoke tokens with:

```bash
fort identity token list
fort identity token revoke <token-id>
```

A revoked or expired token is refused at once. Every failure looks the same to the caller, so it cannot tell which case it hit. Deleting a service account revokes all its tokens and removes its bindings:

```bash
fort identity sa delete ci-deploy
```

The same rule covers tokens: you cannot issue a token for an account more powerful than you are, or re-enable a disabled person who is.

## People: list, disable, link Slack

```bash
fort identity principals
fort identity principal disable <principal>
fort identity principal enable <principal>
```

A disabled person's sign-in and tokens stop working at once. Their record and ID are kept for the ledger. To let a person approve from Slack, they link their Slack account once:

```bash
fort identity slack link
```

It prints a one-time code. They send `link <code>` to the Fort app in Slack, or type `/fort link <code>` in any channel. Only a person's account can be linked, and each Slack account links to one person. `fort identity slack unlink` removes it. See [Approvals](approvals.md).

## The first administrator

`fort up` creates a service account called `bootstrap-admin`, binds it to `admin` everywhere, and writes a 24 hour token for it into the credential file of the user who ran the install. The token is never printed. Use it to get started, then move to your identity provider:

1. Give `fort up` your identity provider details (`--oidc-issuer` and `--oidc-client-id`), or re-run it with them.
2. Sign in with `fort login`. You are now a person with no role yet, so the default context cannot grant anything.
3. Find your ID with `fort whoami`, then bind yourself or your admin group to `admin` from the bootstrap context (`--context local`, the credential `fort up` saved for `bootstrap-admin`):

```bash
fort whoami
fort --context local role bind admin --user <principal> --scope global
```

4. Check you hold it with your own context, then remove the bootstrap account (your context is admin now):

```bash
fort whoami
fort identity sa delete bootstrap-admin
```

`fort whoami` shows your ID, your groups and your bindings. `fort doctor` warns when the bootstrap token is older than 30 days. Re-running `fort up` does nothing while any account holds `admin`.

**With local accounts there is no bootstrap account.** `sudo fort up --local-auth` creates the first administrator as a local person (with the `admin` role, everywhere) and leaves a one-time password file for them. Further people come from `sudo fort admin local create <name> --person <email> --role <role>`, which only root can run; one person holds one local account. See [Local accounts](local-accounts.md).

## If you are locked out

The daemon also listens on a local socket, `/run/fort/admin.sock`, for root and members of the `fort` group on the same VM. Add `--socket` to a command to use it instead of signing in:

```bash
sudo fort --socket role bindings
```

Anything done this way is recorded in the ledger as a break-glass session, with the Unix user and program. It can do every administrative thing except complete an approval, and it cannot remove the last admin. Use it to bind a new admin, then go back to normal sign-in. A local person who lost their password does not need this: root issues a new temporary one with `sudo fort admin local reset <principal-id>` ([Local accounts](local-accounts.md#a-lost-or-failed-first-password)).

## Check it worked

```bash
fort whoami
fort role bindings
```

```text
FIELD     VALUE
id        01JD3...
display   Ada Lovelace
groups    corp/treasury
bindings  approver@project:01JD2...
```

Every change to people, roles, bindings and tokens is recorded in the `system` stream of [the ledger](ledger.md), with who did it. If a binding does not seem to work, look at `STALE` in `fort role bindings`, and check the scope: a permission that is global-only never comes from a project binding.
