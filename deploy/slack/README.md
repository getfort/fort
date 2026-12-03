# Slack app for Fort (Socket Mode)

This makes the Slack app Fort uses for approval cards, the Stop agent button and linking
people's Slack accounts to Fort. Fort connects out to `slack.com` and `wss-*.slack.com` over
Socket Mode, so nothing needs to reach your VM from the internet.

This page covers the Slack side only. For the Fort side, the `fort up` step and linking each
person's account, see [Approve from Slack](../../docs/guide/approvals.md#approve-from-slack).

## 1. Create the app

1. Open https://api.slack.com/apps → **Create New App** → **From a manifest**, choose the
   workspace, paste [`fort-app-manifest.yaml`](fort-app-manifest.yaml) and press **Create**.
2. **Install App** → **Install to Workspace** → **Allow**. Copy the **Bot User OAuth Token**
   (`xoxb-…`).

## 2. Make the app-level token by hand

**Basic Information** → **App-Level Tokens** → **Generate Token and Scopes**. Name it `socket`,
add the scope `connections:write`, generate it and copy it (`xapp-…`). A manifest can't create
this token, so Slack makes you do it here.

## 3. Save each token in a file

On the VM, save each token in a file that only root can read. Never put a token on a command
line, in chat or in a commit.

```bash
sudo sh -c 'umask 077; cat > /root/slack.app_token'   # paste the xapp-… token, Enter, Ctrl-D
sudo sh -c 'umask 077; cat > /root/slack.bot_token'   # the same for the xoxb-… token
```

Each file holds the token on one line; a trailing newline is fine. `fort up` checks the files
and copies them to `/etc/fort/secrets/`, where only Fort can read them. Once `fort up` has
succeeded, delete the two files in `/root`: later runs use the copies Fort keeps.

## 4. Note three ids

These are not secrets; `fort up` asks for them with the token files.

- The **app id** (`A…`): **Basic Information** → **App Credentials**.
- The **workspace id** (`T…`) and the **channel id** (`C…`) of the channel cards go to: with
  Slack open in a browser, the address is `app.slack.com/client/T…/C…`. The channel id is also
  at the bottom of the channel's details. Fort needs the channel's id, not its name.

## 5. Invite the bot

In the channel cards go to, type `/invite @Fort`. If you give a project its own channel in
`fortd.toml` (`[slack] channels`), invite the bot there too. Private channels work the same way.
The app can post only where it is invited.

## Changing a token

Get the new token in Slack and revoke the old one:

- **App-level token:** **Basic Information** → **App-Level Tokens**. Generate a new token as in
  step 2, then revoke the old one there.
- **Bot token:** **OAuth & Permissions**. Revoke the old token there, then reinstall the app
  (**Install App** → **Reinstall to Workspace**) and copy the new `xoxb-…` token.

Save the new token as in step 3. `fort up` takes the two token files together, so when you
change only one, copy the other back first, for example
`sudo cp /etc/fort/secrets/slack.bot_token /root/`. Give both files to `fort up` as the guide
says, and delete them from `/root` afterwards.

## Why each scope

Each scope and setting in [`fort-app-manifest.yaml`](fort-app-manifest.yaml) has a comment
naming the Slack call or event in Fort that needs it. The manifest is written from Fort's code
and has not yet been tried on a real Slack app; that check is tracked in SPA-480.
