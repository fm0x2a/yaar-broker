# m365-broker

Work in progress. Not yet released.

m365-broker holds a person's Microsoft 365 delegated tokens as its own OS user (`m365broker`) and
offers a fixed set of Graph verbs to agents running as other users, over a Unix socket. Agents get
verbs, never tokens.

## What it guarantees, and the test that breaks if a guarantee is broken

| Guarantee | Where in the code | Test |
|---|---|---|
| A caller is the uid the kernel reports, checked at accept | `channel.py` (SO_PEERCRED) | `test_the_caller_is_the_kernels_answer_and_must_be_allowed` |
| A caller uses only the profiles (accounts) listed for its uid | `config.profile_for` | `test_a_caller_uses_only_its_own_profiles` |
| A profile can use only the verbs its granted delegated scopes allow | `config.Profile.verb_scopes` | `test_a_verb_outside_the_profiles_scopes_never_reaches_graph` |
| The socket can't be squatted | systemd socket activation (`systemd/m365-broker.socket`); serve takes only the passed socket | `test_the_service_takes_its_socket_only_from_systemd` |
| No general route to Graph (no `raw`, no `$batch`, no caller next-links) | the verb table | `test_there_is_no_raw_route_to_graph` |
| Files: no link is followed, no check-then-write | `confine.py` (dir-fd walk, O_NOFOLLOW, temp + link) | `test_no_symlink_is_followed_at_any_depth`, `test_a_parent_swapped_for_a_link_mid_write_never_sends_the_write_outside` |
| The broker never reads a file for an agent that the agent couldn't | outbox files must be the caller's, with one link | `test_outbox_files_are_read_only_if_the_callers_own_with_one_link` |
| Code that holds the tokens is root's | `serve.code_writers` (package and venv) | `test_the_broker_refuses_code_that_anyone_but_root_can_change` |
| The OS settings and the files layout are right before it starts | `preflight.py` | `test_preflight_names_each_bad_setting_and_layout_fault` |
| No agent uid reaches the broker's user (groups, sudo, writable start-up files) | `install_check.py`, run as root at install | `test_any_sudo_rule_for_an_agent_fails_the_install` |
| A profile runs a write verb only if root's config opts it in, within its limits (recipients, ids, size, hourly count) | `writes.py` | `test_a_profile_without_a_writes_table_runs_no_write_verb_whatever_its_scopes`, `test_mail_send_goes_only_to_allowed_recipients`, `test_a_reply_outlook_addresses_outside_the_limits_is_deleted_unsent`, `test_the_hourly_cap_refuses_and_survives_a_restart` |
| No content in the audit log | `audit.py` | `test_an_allowed_verb_calls_graph_with_the_brokers_token_and_audits_without_content` |

## Sends and your harness

The broker allows what the account's Microsoft scopes allow, and a write only within the profile's write limits
(below). It never asks for a person's yes itself, so **autonomous sending is allowed**: grant the write scopes (see
"Setting up the app registration"), opt the write verbs in under "Write limits", and let the harness run those tools
without a prompt. When you do want confirmation before a send, it comes from your harness,
and is exactly as strong as the harness. For Hermes, register the broker's MCP server
with `trust: untrusted`, which makes every tool call wait for a person's yes in Hermes's own prompt.
Know its limits: every call prompts, reads included; choosing "Always" for a tool stops the prompt
for that tool for good; and turning Hermes's prompts off (its off and yolo modes) skips it.

What a person's yes covers is the call's arguments, and the broker sends what they name:
- mail.send, mail.draft and teams.send: the recipients, subject and body as given. There are no
  attachments, no address aliases and no "send a draft by id" verb.
- files.put: the outbox file's name and its sha256. The broker sends the file only if it still has
  that hash, so a file rewritten after the yes is refused.
- mail.reply: a message id and the body. Outlook takes the recipients from the original message
  when it sends, so the prompt doesn't show them. Where a person must see who a reply goes to,
  draft it (mail.draft with reply_to_id names the recipients). A deployment's hook can add its own checks.
- teams.send: a chat id. Whoever is in the chat when it posts receives it. A deployment's hook can
  add its own checks.
- teams.channel_post: a team id and a channel id. Everyone who can see the channel when it posts
  receives it: the whole team for a standard channel, other teams and organisations for a shared one.

Least privilege comes from what you grant the app registration: fewer delegated scopes, and
`Sites.Selected` for files. A deployment can add a request hook (`[extension] factory =
"module:function"`, loaded from the broker's own root-owned venv) that sees each call before it runs
and may refuse it.

## Write limits

A profile runs **no write verb** (mail.draft, mail.send, mail.reply, teams.send, teams.channel_post, files.put) unless
root's config opts it in, verb by verb, under `[profiles.<name>.writes]`. Granting `Mail.Send` in Entra isn't enough by
itself. Each entry says where that write may go and how often:

```toml
[profiles.work.writes]
"mail.draft"         = {}                                                # drafts aren't sent; a person sends them
"mail.send"          = { to = ["*@example.com", "partner@example.org"], max_per_hour = 20 }
"mail.reply"         = { to = ["*@example.com"] }
"teams.send"         = { chats = ["19:abc…@thread.v2"] }
"teams.channel_post" = { channels = ["<team-id>/<channel-id>"], max_per_hour = 10 }
"files.put"          = { sites = ["<site-id>"], max_bytes = 52428800 }
```

- **Recipients** (`to`) are exact addresses, `*@domain` (that domain only, not its subdomains) or `"*"` (anyone). They
  apply to to and cc; bcc is refused. An address must be a plain ASCII addr-spec: no display name, quotes, comments,
  second @ or trailing dot. List an international domain in its punycode form. One recipient outside the list refuses
  the whole send.
- **mail.reply** is judged on the reply draft Outlook builds, with the recipients Outlook chose. If they're outside the
  list, the draft is deleted and nothing is sent.
- **Chats, channels and sites** are ids, or `"*"`. A channel is `"<team-id>/<channel-id>"`.
- **`max_per_hour`** (default 20) counts each verb's writes in the last hour, on disk in the broker's cache
  (`write-rates.json`, 0600), so a restart doesn't reset it. A damaged count file refuses writes until a person removes
  it.
- Outside its limits a write is refused (`writes.off`, `writes.recipient`, `writes.chat`, `writes.site`,
  `writes.size`, `writes.rate`), with the config line to change. The broker only refuses; nothing waits on a person.
- A send's audit line carries its recipients; never its subject or body.
- A request hook, if there is one, runs after these checks. Both must allow. A hook that declares
  `decides_writes = True` judges write verbs itself for a profile with no `writes` table; without that, such a
  profile runs no write verb.

**Running unattended.** With limits set, the harness may run the write tools without a prompt. Then these limits are
what stand between a hostile message and an outgoing one, so set them with that in mind:
- never use `"*"` recipients on a profile whose agent reads mail, chats or files other people wrote;
- every allowed external domain is a destination an attacker can reach by steering the agent;
- a Teams channel with guests, or a shared channel, reaches people outside your organisation;
- where the job allows, keep reading and sending in separate profiles (separate callers).

## Files

Each agent gets an inbox (downloads; only the broker writes) and an outbox (uploads; only the agent
writes). The install script creates:

    /var/lib/m365-broker                     m365broker:m365broker    0700   systemd's StateDirectory
    /var/lib/m365-broker/cache               m365broker               0700   tokens and the audit log
    /var/lib/m365-broker-files               m365broker               0711   outside the state directory
    /var/lib/m365-broker-files/<uid>         m365broker:m365a-<uid>   0750
    /var/lib/m365-broker-files/<uid>/inbox   m365broker:m365a-<uid>   2750   setgid: files take the agent's group
    /var/lib/m365-broker-files/<uid>/outbox  <uid>:m365broker         2750   setgid: files take the broker's group
    /etc/m365-broker                         root:m365broker          0750
    /etc/m365-broker/config.toml             root:m365broker          0640

The files live outside the state directory because systemd may re-own a StateDirectory, and
everything in it, when its owner looks wrong. Each agent's inbox holds at most 2 GB; a download
past that is refused.

`m365a-<uid>` is a group made for that one agent, with no other member, so no other user reads its
downloads, and the broker joins no agent's group. Copy files into the outbox (`cp`, not `ln`); a
file with another link, or owned by anyone else, is refused. Set `fs.protected_hardlinks = 1` and
`kernel.yama.ptrace_scope >= 1`. The broker checks all of this at start and refuses to run if any is
wrong.

## Setting up the app registration

The broker signs in as a person (delegated permissions) through an app registration in your Microsoft Entra tenant. You
need someone who can create app registrations and, for some permissions or tenants, grant admin consent.

### Steps

1. **Register the app.** In the Entra admin center, go to *App registrations* → *New registration*. Choose
   "Accounts in this organizational directory only" (single tenant). Note the **Application (client) ID** and the
   **Directory (tenant) ID**; they go in the profile as `client_id` and `tenant_id`.
2. **Redirect URI.** Under *Authentication*, add a **Web** platform with the redirect URI `http://localhost`. Leave
   "Allow public client flows" **off**: the broker is a confidential client and never uses device code.
3. **Certificate.** Run the install script on the broker's host. It makes the key there and prints the certificate's
   thumbprint. Under *Certificates & secrets* → *Certificates*, upload `broker-cert.pem` and check the thumbprint
   matches. Don't add a client secret. A newly uploaded certificate can take a few minutes before sign-ins accept it.
4. **API permissions.** Under *API permissions* → *Add a permission* → *Microsoft Graph* → **Delegated
   permissions**, add the permissions for the actions you want (table below). Don't add application permissions:
   the broker never uses them.
5. **Consent.** Of the permissions here, only `ChannelMessage.Read.All` always needs an admin's consent. Many tenants
   turn user consent off, though, and then an admin grants consent for all of them: *Grant admin consent for
   <tenant>*. Admin consent covers every user in the tenant; the profile's own `scopes` list is what limits each
   broker profile.
6. **The profile.** List the same delegated permissions in the profile's `scopes` in `/etc/m365-broker/config.toml`,
   or fewer. The profile can use exactly the actions its scopes allow. Don't list `offline_access`, `openid` or
   `profile`: MSAL adds those itself, and refuses them if listed.
7. **Sign in** as below. After adding a permission, sign the profile in again so its tokens carry the new scope.

### Permissions by use case

The actions and the scopes each one accepts, from the broker's verb table (`src/m365_broker/verbs.py`). Any one
listed set is enough.

| Use case | Action | Delegated permission(s) | Writes |
|---|---|---|---|
| Identity | whoami | `User.Read` | |
| Mail | mail.search, mail.read | `Mail.Read` or `Mail.ReadWrite` | |
| | mail.draft | `Mail.ReadWrite` | yes |
| | mail.send | `Mail.Send` | yes |
| | mail.reply | `Mail.Send` + `Mail.ReadWrite` | yes |
| Teams chats | teams.chats | `Chat.ReadBasic`, `Chat.Read` or `Chat.ReadWrite` | |
| | teams.read | `Chat.Read` or `Chat.ReadWrite` | |
| | teams.send | `ChatMessage.Send` or `Chat.ReadWrite` | yes |
| Teams channels | teams.teams | `Team.ReadBasic.All` | |
| | teams.channels | `Channel.ReadBasic.All` | |
| | teams.channel_read | `ChannelMessage.Read.All` (admin consent) | |
| | teams.channel_post | `ChannelMessage.Send` | yes |
| SharePoint / OneDrive | files.sites | `Sites.Read.All` or `Sites.ReadWrite.All` | |
| | files.search, files.list, files.read, files.get | `Sites.Selected`, `Sites.Read.All` or `Sites.ReadWrite.All` | |
| | files.put | `Sites.Selected` or `Sites.ReadWrite.All` | yes |

**Common sets:**

- **Read only:** `User.Read`, `Mail.Read`, `Chat.Read`, `Team.ReadBasic.All`, `Channel.ReadBasic.All`,
  `ChannelMessage.Read.All`, `Sites.Selected`.
- **Read and write:** the read-only set, plus `Mail.ReadWrite`, `Mail.Send`, `ChatMessage.Send` and
  `ChannelMessage.Send`. For files, either `Sites.Selected` with *write* granted on the sites, or `Sites.ReadWrite.All`.

**About files:**

- `Sites.Selected` (delegated) reaches only the sites an admin has granted to the app. A person still sees only what
  they could open themselves.
- The grant is made per site through Graph (`POST /sites/{site-id}/permissions`, naming the app, with `read` or
  `write`) by someone with the rights to do it. Keep that admin step out of the agent's tools.
- With `Sites.Selected` alone, `files.sites` isn't available: it needs a tenant-wide `Sites.*.All` scope to list
  sites. Give the agent the site ids instead.

**Start narrow.** Each extra permission is another action a steered agent can take. Reading and sending in one
profile is the risky pair: text from outside reaches an agent that can send (see Notes). If an agent doesn't need to
send, leave out `Mail.Send`, `ChatMessage.Send`, `ChannelMessage.Send` and the `*.ReadWrite*` scopes.

## Install checks (as root)

    sudo /usr/lib/m365-broker/venv/bin/m365-broker-install-check /etc/m365-broker/config.toml

For each agent uid: no group that reaches the broker or the machine, and no sudo rules at all; and
for any other user a hook lets in, no home, shell start-up file or ssh folder the agent can write.
The output is the install record.

The agent must run as a different OS user from the broker. On a personal machine, run the agent
under a separate account.

## Signing in

A person signs each profile in, as the broker's user:

    sudo -u m365broker /usr/lib/m365-broker/venv/bin/m365-broker-login work

Sign-in is in the browser (the auth code flow with PKCE): open the address it prints in any
browser and sign in. The browser then lands on an `http://localhost/...` page that won't load;
paste that page's whole address back into the command. Only an `http://localhost` address with
this sign-in's own state is accepted. Register `http://localhost` as a redirect URI under "Web"
in the app registration, and keep "Allow public client flows" off.

The broker is a confidential client: MSAL's ConfidentialClientApplication with a certificate, so a
refresh token in the store works only together with the certificate's private key. The install
script makes the key on this host (root:m365broker 0640, never copied off it) and prints the
certificate's thumbprint; a person uploads only the certificate (`broker-cert.pem`) to the app
registration, under Certificates & secrets. A profile may name its own `cert_file` and `key_file`
(absolute paths); the default is `/etc/m365-broker/broker-cert.pem` and `.key`. The service
refuses a key that is missing, a symlink, has more than one link, or isn't root:m365broker
0640. Whoever gets the broker's user gets both the key and the tokens.

- `--listen[=PORT]` takes the redirect on 127.0.0.1 instead (a browser on the same machine, or
  through `ssh -L PORT:127.0.0.1:PORT`).
- `--device-code` is refused: it needs public-client flows, which stay off.
- `--remember` keeps this sign-in on disk, so it survives a broker restart (see below).
- `--logout` removes the profile's signed-in accounts, and its `--remember` choice.

### Remembered or not

The running broker does each sign-in: the login command sends it the profile and the browser's
answer over the broker's socket, and only the broker's own user may send those. The token goes
straight into the broker, never into the login command.

By default a sign-in is **not remembered**: its tokens stay in the broker's memory, and a restart
ends it, so the profile is signed in again after one. A sign-in is remembered, and kept in the
token store on disk, when either

- the person signing in adds `--remember` (a choice for the account they sign in as), or
- the config sets `remember = true` on the profile. The config is root's alone: the service
  refuses to start if it or its directory isn't owned by root, or is writable by the group or
  others.

A later sign-in without `--remember` drops an earlier `--remember` choice and what it stored. At
start, the broker removes anything stored for a profile that isn't set to remember.

## Teams change notifications

The broker can keep Graph change-notification subscriptions on Teams chats and channels, so a
receiver learns of a new message without polling. Graph sends a notification (ids only) to a public
HTTPS address; the receiver there (Hermes's `msgraph_webhook`, or your own) checks it and calls the
broker, which reads the message with its own token.

**Subscriptions come only from root's config.** No verb creates, renews or deletes one, and nothing
a caller sends can name an address: a subscription aimed elsewhere would send every change on the
resource there, and keep doing so. The broker renews and deletes only the subscriptions it made.

    [notifications]
    url = "https://hooks.example.org/msgraph"                 # Graph's notificationUrl
    lifecycle_url = "https://hooks.example.org/msgraph/lifecycle"
    client_state_file = "/etc/m365-broker/notify-client-state"  # made by install.sh --notify
    receiver_uids = [1500]                                    # the receiver's uid; it may send notify.* only

    [[notifications.watch]]
    name = "ops"
    profile = "work"
    chat_id = "19:...@thread.v2"

    [[notifications.watch]]
    name = "leads"
    profile = "work"
    team_id = "..."
    channel_id = "19:...@thread.tacv2"

**What Graph supports, delegated** (Microsoft's docs, checked 2026-12-18): one chat's messages
(`/chats/{id}/messages`, Chat.Read) and one channel's messages (`/teams/{id}/channels/{id}/messages`,
ChannelMessage.Read.All). The all-chats and all-teams forms are application-only, so they aren't
offered. Basic notifications carry ids and no content. Microsoft's pages disagree on the longest
lifetime (three days in the subscription table, 60 minutes on the Teams overview); the broker
requests 55 minutes and renews 20 minutes before expiry, and always sends a lifecycle address
(required above one hour). For chat messages Graph sends `reauthorizationRequired` and
`subscriptionRemoved`; `missed` isn't listed for them, and the broker handles it anyway.

**The receiver's verbs** (only `receiver_uids` may send them; each but `status` and `validating`
carries the clientState, checked again here):

- `notify.fetch {subscription_id, tenant_id, id, change_type, client_state, reply_to?}`: the message,
  read from the subscription's own chat or channel (`reply_to`, a channel reply's parent id, reads
  it under that parent). The broker never reads a path the notification names: the subscription must
  be one of its own, the tenant the profile's, the id an id. Each version of a message (its
  lastModifiedDateTime) is delivered once in a 24-hour window kept on disk, so every edit arrives;
  at most 30 reads a minute per subscription. A notification it can't read, over that rate or
  because Graph's read failed, opens a gap on the watch.
- `notify.lifecycle {subscription_id, tenant_id, event, client_state}`: renews on
  `reauthorizationRequired`; on `subscriptionRemoved` makes a new one and opens a gap; on `missed`
  opens a gap.
- `notify.status`: per watch, whether it's subscribed, its expiry, any open gap and the last error.
  `gap_state` is "recovering" while a catch-up can still close the gap, and "too large to prove
  quiet" when one can't (a channel over the page limit, or a thread Graph caps).
- `notify.catch_up {watch, client_state}`: the messages since the gap opened, following Graph's next
  pages on the watch's own address (4 pages of 50 for a chat). The gap closes only when the
  subscription is live again and the read came back whole, with no next page left. Each version of a
  message is delivered once, by fetch or by catch-up, so a repeat catch-up returns only what is new. A channel is
  read thread by thread with its replies (a new reply needn't change its thread), up to 20 pages;
  a bigger channel, or a thread Graph caps, keeps the gap open and says why in `notify.status`.
- `notify.validating`: whether a create or renewal is in flight. Echo Graph's validation token only
  while it is (Graph waits 10 seconds), and send `X-Content-Type-Options: nosniff`.

**A failure is loud.** A failed create or renewal, a lifecycle event, a message that couldn't be
read, an unreadable state file (moved aside, with a gap on every watch), or a profile that isn't
signed in prints a line to the journal, writes an audit line, and shows in `notify.status`. Silence must
never read as "no messages": after a gap, read `notify.catch_up` before trusting the feed again.

**For the receiver** (`m365_broker_mcp.receiver` does the first and the validation echo for any receiver's
HTTP layer: `validation`, `notifications` and `lifecycle`, each taking a callable that sends a verb to
the broker):

- A notification never becomes text an agent reads. Pass only its subscription id, tenant id,
  item id and change type to `notify.fetch`, and give the agent the fetched message (already
  wrapped as outside text) in a fixed template. If that path isn't set up, refuse the notification;
  don't fall back to handing its JSON to an agent.
- Accept only the resources you subscribed to.
- The clientState authenticates the path; a list of source addresses doesn't (Graph's addresses serve
  every tenant). Keep the receiver's copy in a file only its user can read, never log it, and
  rotate it by making a new file and restarting the broker, which makes new subscriptions.
- The proxy in front of the receiver never logs request bodies.

## Notes

- The caller list names uids, and a listed uid covers everything that uid runs. The audit log is a
  plain append-only JSON-lines file, one line per call; nothing chains, signs or replays it.
- The protocol takes file names only, never file descriptors: the broker reads with recv, which
  discards any passed descriptor.
- Read plus send in one profile lets outside text (a read email) reach an agent that can send.
  The harness's confirmation runs as the agent's own user, so it catches mistakes, not a
  compromised agent: an agent with a shell can answer its own prompt. The hard limit is not
  granting send scopes to a profile that doesn't need them.
- The broker never retries a send after a 504 timeout. When it can't tell whether a change went
  through (a timeout, an odd answer), it says "outcome unknown": check Sent Items, the chat or the
  folder before sending again, since a blind retry can send twice. An upload never replaces a
  file already on the site.
- Run login and install_check as the installed scripts (as above), never python -m: a script's own
  directory (the root-owned venv) leads Python's import path, not the working directory. Both also
  refuse to run code anyone but root can change, as the service does.
- Each agent's inbox holds up to 2 GB, and the broker removes files older than 7 days.
- The MCP server for agents is `../m365-mcp` (`m365-broker-mcp`).
- The install script is `install/install.sh` (users, groups, folders, the hash-pinned venv, the
  certificate, the units); install_check verifies what it made. Not yet built: the subscription
  manager.
