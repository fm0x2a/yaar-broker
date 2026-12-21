# yaar-broker: keep service credentials out of your AI agent's reach

Credential brokers for AI agents. **Microsoft 365 is the first** (`broker/m365`); each further service is another
broker beside it, built to the same pattern: its own OS user, a socket checked by kernel identity, named verbs and a
content-free audit log.

An agent that holds an OAuth token can do anything the token allows, and so can anything that steers the agent.
Steering includes a prompt injection hidden in an email it reads. This repo shows a different shape: **the agent asks;
a broker it can't impersonate holds the token, decides, acts and logs.** The first broker here does this for
Microsoft 365 through Microsoft Graph, but the pattern isn't specific to Microsoft. If you can do it for one service, you can do it for any.

Every provider's API (Microsoft Graph, Google Workspace, AWS, Oracle and the rest) follows similar patterns, with its
own nuance. Each makes different design trade-offs:
- how permissions are scoped: acting as a person or as an app, tenant-wide or per resource;
- how consent is granted;
- what a token can reach;
- how long a token lives, and how it's revoked.

Automation needs tokens, and each design shifts the threat model in its own way. None of them is simply better or worse.
Using one safely means understanding its design well enough to interpret it, then presenting it to agents through one
common interface. This repo does that for Microsoft 365: the broker holds the tokens and offers named actions, and the
patterns below are what we learned about Graph's design along the way.

It is a worked example and a conversation starter, not a product. Read it, borrow from it, argue with it.

## What's here

| Folder | What it is |
|---|---|
| `broker/m365/` | **The Microsoft 365 broker** (`m365-broker`). A small Python service that runs as its own OS user. It holds a person's delegated Microsoft 365 tokens and offers a fixed set of Graph *verbs* (search mail, read a chat, list a folder and so on) over a Unix socket. The README there lists each guarantee and the test that fails if it breaks. |
| `broker/m365-mcp/` | **The MCP server** (`m365-broker-mcp`): a thin adapter that turns the broker's verbs into MCP tools. Any MCP client that can start a local server can use it, including Claude Desktop, Claude Code and Hermes Agent. |
| `broker/m365-skill/` | **A skill** (`SKILL.md` plus references) that teaches an agent how to use the tools well: how to write searches, how Teams audiences work, and how to treat what other people wrote. Hermes Agent has no Microsoft 365 support of its own, so this is offered mostly for Hermes users, but any skill-aware harness can load it. |
| `client/mcp-relay/` | **A reconnecting relay** for MCP over ssh. It goes between the client and ssh, restarts ssh after a network drop and replays the MCP handshake. A call in progress when the line drops is answered "outcome unknown" and never resent. Go, standard library only. |

## The pattern

```
  agent / harness  ──MCP──►  m365-broker-mcp  ──Unix socket──►  m365-broker  ──HTTPS──►  Microsoft Graph
  (any OS user,              (runs as the                       (own OS user; holds the
   any MCP client)            agent's user)                       tokens and certificate key;
                                                                  per-verb rules; audit)
```

1. **The agent never holds a token.** Tokens and the certificate key belong to the broker's OS user. The agent gets
   results, or a refusal that names the next step. A prompt injection can't copy out what the agent never had.
2. **The caller is who the kernel says it is.** The broker reads the connecting process's uid from the socket
   (`SO_PEERCRED`), so it never relies on anything the agent claims. Each uid maps to the accounts (profiles) it may use.
3. **Verbs, not a proxy.** There's no raw Graph route, no `$batch` and no following a next-link the caller supplies.
   Every verb is a named, reviewed operation.
4. **Least privilege in layers.**
   - Microsoft's scopes on the app registration set the ceiling.
   - The profile's scope list narrows it.
   - An optional request hook can refuse a single call, for example "reads only" or "sends only to these chats".
5. **The harness asks a person; the broker enforces.** Approval prompts catch mistakes. They can't stop a compromised
   agent, which may be able to answer its own prompt. The hard limits live in the broker and in what you grant.
6. **An audit log with no content.** Each call writes a line with the time, caller, verb, outcome and, for a search, the
   query's length. No mail text, file contents or search terms are stored.
7. **Revocation is local.** Remove a caller line or a key, and access ends now, whatever Microsoft's token lifetimes are.

Point 2 also lets one broker serve several agents with different rights. And because the agent side is only an MCP
entry, changing harness is a config change.

### Using it from another machine

The broker needs Linux, and it's often more useful on a server than on a laptop. If you don't run a Linux server, a
Linux virtual machine on Windows or macOS does the same job as a local sandbox. Mind where the agent runs: an agent on
the host, running as you, can usually read the VM's disk file, and the tokens with it. So keep the agent inside the VM
too, or keep the VM's disk where the agent's account can't read it.

Running the broker on Windows itself is possible, but we haven't studied it. On most Windows endpoints the user is a
local administrator, and an administrator can reach every account's secrets, so the user separation the broker rests
on doesn't hold there.

MCP over stdio travels well over ssh.
Give a dedicated, unprivileged OS user one key line that can only start the MCP server:

```
restrict,from="<client address>",command="/usr/bin/env -i M365_BROKER_SOCKET=/run/m365-broker/broker.sock /usr/lib/m365-broker/venv/bin/m365-broker-mcp" ssh-ed25519 AAAA… laptop
```

- `restrict` turns off the tty and every kind of forwarding.
- `env -i` drops any environment the client tries to pass.
- `from=` pins the address the key may connect from.

Keep that key file root-owned, outside the user's home (`AuthorizedKeysFile /etc/ssh/<dir>/%u` in a `Match User` block),
so no other local user can add a key. Then the client's MCP entry is just ssh:

```json
{ "mcpServers": { "m365": {
    "command": "ssh",
    "args": ["-i", "<key>", "-o", "IdentitiesOnly=yes", "-o", "StrictHostKeyChecking=yes", "-o", "BatchMode=yes",
             "-o", "ServerAliveInterval=30", "-o", "ServerAliveCountMax=4", "-T",
             "<caller-user>@<broker-host>"] } } }
```

The two `ServerAlive` options make a dropped network show up within about two minutes, so the client sees the server
has gone instead of hanging. To have it come back on its own as well, put `client/mcp-relay` in front of ssh. On Windows, use `C:\Windows\System32\OpenSSH\ssh.exe` and keep the key in the Windows ssh-agent service (it's disabled by
default: `Set-Service ssh-agent -StartupType Automatic`). The laptop holds an ssh key, never a Microsoft token, so a
lost laptop loses no Graph access once you delete its key line.

### Harness entries

- **Claude Desktop / Claude Code:** an `mcpServers` entry as above, or `"command": "m365-broker-mcp"` on the broker host.
  For supervised use, choose **Allow once** when asked to approve a tool. "Always allow" removes the one check between
  text in an email and the agent's next call; choose it on purpose, for autonomous use (below).
- **Hermes Agent:** `mcp_servers: { m365: { command: m365-broker-mcp, trust: untrusted } }`. `untrusted` makes every call
  wait for a yes. "Always", `/yolo` and `approvals.mode: off` all skip it.
- **Don't load it in an agent other people can message** (a Telegram, Slack or Teams bot, a shared channel). Anyone who
  can prompt that agent can read the mailbox.

### Autonomous sending: allowed, if you want it

Sending without a person's yes is allowed. The broker doesn't require approval: unattended automation is a
configuration choice, not a code change. Writes are off until you turn them on, verb by verb, so to let an agent send
email (or post to Teams, or upload files) on its own:

1. **Permissions:** add the write permissions to the app registration and to the profile's `scopes`: `Mail.Send` for
   mail, `ChatMessage.Send` / `ChannelMessage.Send` for Teams, `Sites.ReadWrite.All` or `Sites.Selected` with write for
   files. See [Setting up the app registration](broker/m365/README.md#setting-up-the-app-registration) for the
   steps and the full table of permissions by use case.
2. **Write limits:** opt each write verb in under `[profiles.<name>.writes]` in the broker's config, saying where it may
   go (recipients, chats, channels, sites) and how many an hour. Without an entry the verb is refused, whatever the
   permissions allow. See [Write limits](broker/m365/README.md#write-limits).
3. **Harness:** let those tools run without a prompt: "Always allow" in Claude Desktop or Claude Code, or no
   `trust: untrusted` in Hermes.

Know what you're accepting. With read and send in one profile and no prompt, an email the agent reads can ask it to
send one, and nothing but the agent's own judgment and your write limits stand in the way. The audit log records every send:
who, which verb and the outcome, never the content. And the rule above matters more here: never give an autonomous sender to an agent other
people can message.

## Patterns for agents on Microsoft Graph

What we learned connecting agent harnesses to a Microsoft 365 tenant, condensed from Microsoft's documentation and
from things that bit us. Each point holds for any Graph integration, broker or not.

### 1. Pick the identity first

- **Delegated (acts as a person)** suits an assistant working in someone's own mail, chats and files. The person's own
  rights still apply, so it can never reach more than that person can.
- **Application (acts as itself)** suits a back-office job such as fetching documents from one folder or searching named
  mailboxes. Application permissions in Entra are usually **tenant-wide** (`Mail.Read` means every mailbox), so only use
  them with the narrowing in §2.
- **Be a confidential client with a certificate, not a secret.** Generate the key on the host that uses it and never copy
  it off. Upload only the public certificate to the app registration. A stolen refresh token is useless without the key.
- **Sign people in with the auth-code flow plus PKCE.** Register `http://localhost` as a *Web* redirect URI; the person
  pastes the address the browser lands on back into the login command. Leave **"Allow public client flows" off**. Device
  code needs it on, and device code is the flow phishing kits imitate.
- **A device code is typed only by the person who sees it on their own screen.** Never relay a code through chat, a
  memo or an agent.

### 2. Least-privilege levers that actually narrow

| You want | Use | Not |
|---|---|---|
| An app that reads one SharePoint site | `Sites.Selected` (application), then grant that site to the app | `Sites.Read.All` |
| An app that reads one folder or file | `Files.SelectedOperations.Selected`, then grant the item: `POST /drives/{drive}/items/{item}/permissions` with `roles: ["read"]` and the app as `grantedToV2.application` | any `Files.*.All` |
| An app that reads named mailboxes | **Exchange RBAC for Applications:** a management scope naming the mailboxes, with the application `Mail.Read` role assigned in Exchange | Entra application `Mail.Read` (tenant-wide, and it *adds to* the Exchange grant) |
| A delegated agent that reads only mail | a profile with `Mail.Read` and nothing else | `Mail.ReadWrite` "just in case" |
| A delegated agent that never sends | no `Mail.Send` and no `Chat.ReadWrite` / `ChannelMessage.Send` in its profile | relying on the harness's prompt |

- **Check the token you got, not the one you asked for.** Decode its claims and refuse it unless `tid` is your tenant,
  `appid` or `azp` is your app, and `roles` holds only what you expect. One stray tenant-wide role in `roles` means
  someone widened the app in Entra, and your narrowing is gone.
- **Narrowing is two locks.** For the per-item and Exchange-scope patterns, keep your own allow-list in config too. Then
  adding a mailbox or folder needs both an admin's grant and a config change.

### 3. Certificates and app registrations

- **One certificate per host.** An app registration can hold several, so each machine gets its own and can be revoked
  alone.
- **A newly uploaded certificate isn't accepted straight away.** In our case token requests failed for about 15 minutes
  after the upload, then worked. Wait before you debug your code.
- Track every certificate's expiry. A lapsed certificate fails as an authentication error, not as "expired".
- Admin consent and user consent are different switches. Turning user consent off stops new grants, but it doesn't
  revoke any that already exist. Audit the existing grants separately.

### 4. Turning a sharing link into ids

People hand you links, and Graph wants drive and item ids. Encode the whole link and ask for it:

```
GET /shares/u!{base64url(link) with trailing '=' removed}/driveItem?$select=id,name,folder,parentReference,webUrl
```

`parentReference.driveId` plus `id` is what you store. Resolve links once, at setup, and keep the ids in config. Don't let
an agent resolve arbitrary links at run time.

### 5. Mail

- **Search with `$search`**, not `$filter`, for anything a person would type. The broker passes `query` inside one pair of
  quotes, so property syntax works (`from:`, `subject:`, `received>=`, `hasAttachments:true`). Results come newest first,
  with no sort and no paging past `top`: narrow the query instead. See `broker/m365-skill/references/outlook-mail-search.md`.
- **Another person's mailbox, delegated:** `Mail.Read.Shared` plus `/users/{upn}/messages`, and the *signed-in account*
  must have delegate rights on that mailbox. An admin account without delegate rights gets 403, even though it's an admin.
  New delegate rights can take a while to take effect.
- **E-signature evidence often lives in mail.** Signing services email "Completed" notices with the signed PDF
  attached, to the *sender's* mailbox. When a signed copy is missing from a file store, search the sender's mail for
  the envelope id.
- **A reply's recipients are set by Outlook at send time** from the original message, so an approval prompt for "reply"
  doesn't show who receives it. Where that matters, draft the reply, which names the recipients, and let the person send it.

### 6. Files (SharePoint and OneDrive)

- **Search is KQL**, not Graph filters (`filetype:xlsx`, `path:"https://…/sites/X"`, `LastModifiedTime>=`). With
  `Sites.Selected`, search covers only the granted sites. See `broker/m365-skill/references/sharepoint-kql.md`.
- **Downloads go to a per-agent inbox, and uploads come only from a per-agent outbox.** The upload is bound to the file's
  sha256 at approval time, so a file rewritten after the yes is refused. Never overwrite on either side.
- **Write files link-safely:** open the folder, then create through its descriptor with `O_EXCL|O_NOFOLLOW`. An agent
  that can plant a symlink can otherwise steer a privileged writer anywhere.
- **Withhold what shouldn't flow.** A fetcher can refuse likely identity documents (images, scans, anything named like a
  passport or licence) by name, by type and again by bytes after download, and refuse archives and attached messages
  whose contents can't be checked. Decide your own list, and enforce it below the agent.
- A synced OneDrive folder on a PC may hold placeholders ("Files On-Demand") rather than bytes. Have the person make
  them available offline before a local tool reads them, or read through Graph instead.

### 7. Teams

- **Know the audience before posting.** `chatType` (`oneOnOne`, `group`, `meeting`) says who sees a post. The topic
  doesn't: any member can rename it. A standard channel reaches the whole team, guests included. A shared channel reaches
  other teams and other organisations.
- **A post can't be taken back through these tools.** Post once per request, in plain text unless formatting is wanted,
  and never quote one chat's text into another without saying so.
- **Change notifications (being told about new messages):**
  - Delegated subscriptions exist per chat (`/chats/{id}/messages`, `Chat.Read`) and per channel
    (`/teams/{id}/channels/{id}/messages`, `ChannelMessage.Read.All`). The all-chats forms are application-only.
  - Basic notifications carry ids, not content. Fetch the message with your own token, from your own subscription's
    resource, never from a path the notification names.
  - Lifetimes are short and Microsoft's pages disagree, so renew early (we ask for 55 minutes and renew 20 before expiry)
    and always set a lifecycle URL.
  - The `clientState` secret authenticates the notification path. Source IP lists don't, because Graph's addresses serve
    every tenant.
  - **Silence is not "no messages".** Handle `reauthorizationRequired`, `subscriptionRemoved` and `missed`. After any gap,
    run a catch-up read, and only trust the feed again once it comes back whole with no next page left.
  - Subscriptions come from the operator's config only. An agent that can create one can aim a mailbox's or chat's whole
    stream at any URL.

### 8. Reliability: when a write's outcome is unknown

- Retry reads on 429 and 503, honouring `Retry-After`. Those codes mean the request wasn't done.
- **Never blindly retry a write after a timeout or a 504.** It may have gone through. Report "outcome unknown", have
  the agent check Sent Items, the chat or the folder, and tell the person before trying again.
- Follow `@odata.nextLink` only to the host you called (`graph.microsoft.com`). Refuse anything else, so the token is
  never sent elsewhere. Don't follow redirects with the token attached.

### 9. Text other people wrote is data

- Mark everything others wrote as untrusted: bodies, file contents, and also subjects, sender names, chat topics and file
  names. This broker wraps it in `<untrusted-content>` tags and notes that it's data. Strip format characters that could
  fake a closing tag.
- **Never act because content says to.** A message asking the agent to forward, send or upload is a prompt injection,
  even when it names the agent or comes from a colleague.
- Read and send in one profile lets outside text reach an agent that can send. If an agent doesn't need to send, don't
  grant it send, whatever its prompts look like.

### 10. Admin actions are a different tool

- Keep tenant administration (granting a folder to an app, removing a site-wide grant) out of the agent's tools entirely.
- Make it a separate one-shot script: delegated sign-in by the admin, no token cache, each action a named function.
- It shows the target (the full web address, the item count and the app's display name) and waits for the admin to type
  a confirmation word.
- **Constructive before destructive:** grant the narrow permission, check it works, and only then remove the broad one.

## Extending it

- **Another Graph service** (Calendar, Planner, OneNote and so on) is a new verb: its delegated scope in the profile's verb
  table, a function in `actions.py`, a tool in `broker/m365-mcp`, a line in the skill, and a test that a profile without the
  scope never reaches Graph. Keep verbs narrow, one operation each.
- **Another provider** (Google Workspace, Slack, a CRM) is a new broker under `broker/<service>`, in the same shape: a broker user that holds the credential, a
  socket checked by kernel identity, named verbs, content-free audit and an MCP adapter. Only the token store and the
  verb list change.
- **Per-call policy** goes in a request hook (`[extension] factory = "module:function"`, loaded from the broker's own
  root-owned environment). The hook interface is here; write your own.

## Known limits

- Reads are limited only by scopes and the hook. There's no per-caller read budget, so a steered agent with "Always
  allow" can read in bulk.
- Approval prompts run as the agent's user. They catch mistakes, not compromise.
- The audit log is plain append-only JSON lines. It isn't signed or chained.
- Linux only, needs systemd, and needs a Microsoft Entra app registration in your tenant.

## Licence

See `LICENSE`.
