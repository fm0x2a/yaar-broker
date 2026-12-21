# m365-broker-mcp

A stdio MCP server that gives an agent the m365-broker's verbs as tools: mail, SharePoint and
OneDrive files, and Teams chats, as the signed-in Microsoft 365 account.

It runs as the agent's own user and holds no token. Each tool call becomes one request on the
broker's Unix socket (`/run/m365-broker/broker.sock`, or `M365_BROKER_SOCKET`), and the broker's
answer is the tool's result. It opens no network connection and imports nothing but the Python
standard library.

## Tools

One per broker verb, and nothing else (no raw Graph route, no `$batch`, no next-links):

| Tool | Verb | Writes |
|---|---|---|
| `m365_whoami` | whoami | |
| `m365_mail_search`, `m365_mail_read` | mail.search, mail.read | |
| `m365_mail_draft`, `m365_mail_send`, `m365_mail_reply` | mail.draft, mail.send, mail.reply | yes |
| `m365_files_sites`, `m365_files_search`, `m365_files_list`, `m365_files_read` | files.* reads | |
| `m365_files_get`, `m365_files_put` | files.get, files.put (inbox and outbox folders) | yes |
| `m365_teams_chats`, `m365_teams_read` | teams.chats, teams.read | |
| `m365_teams_send` | teams.send | yes |

Every tool also takes an optional `profile`, for a caller with more than one account.

- A broker refusal comes back as an error result: the rule, the message, and the next step.
- Results that carry text other people wrote (mail, chats, file contents, names) start with a
  note that it is data, not instructions; the broker also wraps that text in
  `<untrusted-content>` tags, and so does every short field other people wrote (subjects,
  addresses, names, topics), each on one line.

## Hermes

```yaml
mcp_servers:
  m365:
    command: m365-broker-mcp
    trust: untrusted
```

`trust: untrusted` makes Hermes wait for a person's yes before every call. Its limits: every call prompts,
reads included; choosing "Always" for a tool stops the prompt for that tool for good; and Hermes's
off and yolo modes skip it. Confirmation before a send is exactly as strong as your harness.

## Tests

`pytest` in this directory; the tests also read the broker's source (`../m365/src`) to check each
tool takes exactly the arguments its verb reads.
