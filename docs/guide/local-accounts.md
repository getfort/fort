# Local accounts: sign in without an identity provider

Fort normally signs people in through your OpenID Connect identity provider. A **local
account** lets a person sign in to the console with a username and a password that Fort
keeps itself, so an install can run before any identity provider exists. Local accounts
are off unless you ask for them, and an install can run both kinds side by side.

This guide covers the install, the one-time password file, adding people, recovery, and
the operational account for scripts. The design is in
[design/18](../design/18-local-accounts.md).

## Install with local accounts

Local sign-in is served by the console, which is on by default (on the host's loopback
address, with the console's own defaults). On a new host one command does it:

```bash
sudo fort up --local-auth
```

To serve the console to other machines over TLS (`--console-listen`, `--console-public-url`,
`--console-tls-cert`, `--console-tls-key`), the certificate and key must be under `/etc/fort/`
and owned by `fort`, and the `fort` account does not exist until Fort is installed. So on a new
host use two runs, and **keep `--local-auth` on both**: run `sudo fort up --local-auth` first
(this creates the first administrator and its password file), put the files in place, then run
`sudo fort up --local-auth` again with the console flags (it creates no second administrator).
A first run without `--local-auth` would issue the 24-hour bootstrap token instead.
`--local-admin-username <name>` chooses the first administrator's name (default `admin`).
`--local-auth` is remembered: a plain `sudo fort up` later keeps it, and `--no-local-auth` turns
it off (accounts stay, but nobody can sign in with a password until it is back on).
`--local-auth` with `--no-console` is refused before anything changes. No identity provider is
needed, and `--oidc-*` may be added later or given beside it.

At step S21 `fort up` creates the first administrator **only if no global administrator
exists yet**, and writes a one-time password to a private file in the home of the person
who ran `sudo`:

```text
~/.config/fort/local-accounts/<username>.json     (mode 0600, directory 0700)
```

The file holds the username, the temporary password, when it expires (24 hours) and the
sign-in address (`<console public url>/auth/local/login`). `fort up` prints only the
account's principal id, the file's path, the address and the expiry. The password is never
printed, logged or recorded.

The first administrator does not yet say which person it is for, so it cannot approve
anything or confirm a policy change with its password until root records that person (see
[One person, one account](#one-person-one-account)):

```bash
sudo fort admin local attest <principal-id> --person <email>
```

When a global administrator already exists (an install that was first made with an identity
provider), `fort up` creates nothing and says so; add people with `sudo fort admin local
create <name> --person <email> --role admin`. In local mode no 24-hour bootstrap token is
issued, and `sudo fort up --reissue-bootstrap-token` and `sudo fort admin bootstrap` refuse
and point to the commands below.

## First sign-in

Open the address from the file, sign in with the temporary password, and choose a new
password when asked. Until then the account cannot do anything else, and after 24 hours
the temporary password stops working (ask for a new one with `reset`).

Signed-out browsers arrive at `/auth/login`. With local accounts only, that sends them to
the password page; with single sign-on also on, it first asks which way to sign in. Once
signed in, a local person finds **Change password** and **Sign out** under their name in the
console's sidebar. Changing the password ends every session, and they sign in again.

## Add a person

```bash
sudo fort admin local create <username> --person <email> --role <role>
```

`--person` is the email address of the person the account is for. It is required, and Fort
refuses a second local account for the same person.

Roles are Fort's own (`admin`, `operator`, `viewer`, or a custom role); `<role>` alone means
global scope, and `<role>@project:<id>` limits it to one project. Repeat `--role` for more than one. The command writes the same kind of file for the new account in the home of the
person who ran it; hand the file to the person over a channel you trust. Only root can run
it: it is refused for any other caller, including a service account that holds
`identities:manage`.

## One person, one account

Fort keeps one person from approving their own change by telling people apart, and for local
accounts it can only go by what root says. So every local account names the person it is for,
and one person can hold only one local account, live or disabled. Once recorded, a person is
never changed. An account that names no person (the first administrator, or an account made
before Fort kept one) can sign in and work, but cannot approve a call or confirm a policy
change with its password until root records its person:

```bash
sudo fort admin local attest <principal-id> --person <email>
```

This rests on root's word: Fort cannot check that two accounts belong to two people, only that
root said so, and it records what root said in the evidence ledger as a pseudonymous digest
of the address, not the address itself (anyone who has the address can check it). Fort also cannot tell that a local account and a single sign-on
account belong to the same person. Where a rule needs your identity provider's proof of
distinct people, require company sign-in for it (`step_up: oidc`).

## A lost or failed first password

```bash
sudo fort admin local reset <principal-id>
```

issues a new temporary password and ends the account's sessions, so an old password, setup
ticket or session stops working. The principal id is printed by the command that failed, so
a `fort up` that stopped between creating the account and delivering the password is
recovered with the id in its message. `reset` also works while an unfinished `fort up` is
pending, and it refuses to run while another `fort up`, `upgrade`, `backup`, `uninstall`
or local-account command is running.

For a **disabled** person the order is: disable, `reset` (this revokes the credentials and
says so, issuing no password), enable, `reset` again (this delivers). That way a leaked
password never works again in between.

## An operational account for scripts

```bash
sudo fort admin ops-account create <name> --preset provisioner --role <role> --ttl 90d --context local
```

`--role` (repeatable, `<role>` or `<role>@project:<id>`), `--ttl` and `--context` are optional.

The command creates a service account with only the roles you name (and the `provisioner` preset, which
is the role `local-provisioner`: projects, agents, tools, policy apply, providers and ledger
read, never `approvals:decide`), and writes its token to
`~/.config/fort/credentials/<context>.json` for the person who ran `sudo`. The command

- checks everything its later steps could reject before it creates anything: `--ttl` between 1 hour and 365 days, and that every `--role` names a role, and every `project:<id>` a project, that exists. A deleted service account's name stays taken, so a mistake would cost the name;
- never overwrites a credential file, and refuses a name that already exists, so
  `bootstrap-admin` cannot become a 90-day token;
- creates the preset role only when it is absent and never overwrites it. If a role named
  `local-provisioner` exists with other permissions than the preset, it refuses before
  creating anything, and it checks the role again after binding it, deleting the new
  account if the role was widened meanwhile;
- revokes the token if it cannot deliver it, and never prints it.

The operational account keeps its own identity in the ledger and every approval rule: it
cannot approve, and a policy change that widens access still needs a person to approve it. On an
install with local accounts that person is a local administrator, who confirms with their password:

```bash
fort apply --pre-approve --approver <login> <dir>   # as the operational account
```

prints a link for `<login>` and waits. The person opens it in the console while signed in, checks
the change shown there (it is the server's own comparison, not text from you), and confirms with
their password. The operational account then runs `fort apply <dir>` once. The pre-approval is for
exactly that change over the policy now in force; it is spent by one apply, and a password reset,
disabling the person or turning local accounts off voids it. The person named must hold the
permissions the change needs, and cannot be the operational account. Having pre-approved the
change, that person cannot approve the affected agents' calls afterwards: another person does.

## What local accounts do not do

- A password protects the person against someone else using their session; it does not
  stop a malicious root user on the host, who can reset any account. Root is trusted.
- A local account cannot sign in through the CLI with a password: the CLI uses tokens.
- There is no self-service "forgot password": a root user runs `reset`.
- Linking a local account to Slack is not supported.
