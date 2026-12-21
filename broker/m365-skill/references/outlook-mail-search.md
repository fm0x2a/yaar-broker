# Outlook mail search

`m365_mail_search` runs Microsoft Graph's `$search` on the mailbox. The broker puts the whole
`query` inside one pair of double quotes, and turns any double quote you send into a space, so
write the query without quotes.

## Plain words

`invoice march`: messages with both words anywhere (subject, body, sender, attachments' names).

## Property searches

Write `property:value`. Several are combined with AND.

| Property | Example | Matches |
|---|---|---|
| `from:` | `from:alex@example.com` | sender |
| `to:` | `to:sam@example.com` | a To recipient |
| `cc:` | `cc:team@example.com` | a Cc recipient |
| `recipients:` | `recipients:sam@example.com` | To, Cc or Bcc |
| `participants:` | `participants:alex@example.com` | sender or any recipient |
| `subject:` | `subject:invoice` | subject words |
| `body:` | `body:renewal` | body words |
| `attachment:` | `attachment:report` | attachment names |
| `hasAttachments:` | `hasAttachments:true` | messages with attachments |
| `received:` | `received:2026-12-01` | received that day |
| `received>=` | `received>=2026-12-01` | received on or after |
| `importance:` | `importance:high` | importance |

Examples:

- `from:alex@example.com subject:invoice`
- `participants:sam@example.com received>=2026-11-01`
- `hasAttachments:true subject:contract`

## What it can't do

- Results come newest first by date, at most `top` (default 10, at most 100). There is no sort
  or page option: narrow the query instead.
- No exact phrases (the broker removes quotes).

Microsoft's reference: "Use the $search query parameter" in the Microsoft Graph documentation
(messages). If a property search returns nothing, try the same words without the property.
