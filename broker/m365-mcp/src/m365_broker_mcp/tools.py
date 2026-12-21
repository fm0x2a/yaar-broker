"""One MCP tool per broker verb, and nothing else: no raw route, no $batch, no next-link.

Each tool's input schema names exactly the arguments the broker reads for that verb (a test checks
this against the broker's own source). Every tool also takes an optional profile: the account to
use, when the caller has more than one."""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Tool:
    name: str
    verb: str
    description: str
    properties: dict = field(default_factory=dict)
    required: tuple[str, ...] = ()
    read_only: bool = True
    outside_text: bool = False        # the result carries text other people wrote

    def schema(self) -> dict:
        props = dict(self.properties)
        props["profile"] = {"type": "string", "description": "the account to use, if you have more than one"}
        return {"type": "object", "properties": props, "required": list(self.required), "additionalProperties": False}

    def as_mcp(self) -> dict:
        return {"name": self.name, "description": self.description, "inputSchema": self.schema(),
                "annotations": {"readOnlyHint": self.read_only, "destructiveHint": False,
                                "openWorldHint": not self.read_only}}


def _s(desc: str, max_len: int | None = None) -> dict:
    d = {"type": "string", "description": desc}
    if max_len:
        d["maxLength"] = max_len
    return d


def _top(default: int, ceiling: int) -> dict:
    return {"type": "integer", "minimum": 1, "maximum": ceiling, "description": f"how many (default {default})"}


_ADDRS = {"type": "array", "items": {"type": "string"}, "description": "plain email addresses"}
_SITE = _s("a site id from m365_files_sites")
_PATH = _s("a path inside the site's document library, like Folder/file.docx (empty for the top)")

TOOLS: tuple[Tool, ...] = (
    Tool("m365_whoami", "whoami", "Show which Microsoft 365 account this profile signs in as."),
    Tool("m365_mail_search", "mail.search", "Search the mailbox. Returns ids, senders, subjects and dates.",
         {"query": _s("words to search for", 300), "top": _top(10, 100)}, ("query",), outside_text=True),
    Tool("m365_mail_read", "mail.read", "Read one message by id.",
         {"message_id": _s("an id from m365_mail_search")}, ("message_id",), outside_text=True),
    Tool("m365_mail_draft", "mail.draft", "Save a draft in Drafts (not sent). Give reply_to_id to draft a reply.",
         {"to": _ADDRS, "cc": _ADDRS, "subject": _s("subject", 255), "body": _s("plain-text body"),
          "reply_to_id": _s("optional: the message being replied to")}, ("to", "body"), read_only=False),
    Tool("m365_mail_send", "mail.send", "Send a new plain-text email.",
         {"to": _ADDRS, "cc": _ADDRS, "subject": _s("subject", 255), "body": _s("plain-text body")},
         ("to", "body"), read_only=False),
    Tool("m365_mail_reply", "mail.reply", "Reply to a message; Outlook fills in the recipients from the original.",
         {"message_id": _s("the message to reply to"), "body": _s("plain-text body"),
          "reply_all": {"type": "boolean", "description": "reply to everyone on the original"}},
         ("message_id", "body"), read_only=False),
    Tool("m365_files_sites", "files.sites", "List SharePoint sites this account can see.",
         {"query": _s("optional words in the site name", 300)}, outside_text=True),
    Tool("m365_files_search", "files.search", "Search files in SharePoint and OneDrive.",
         {"query": _s("words to search for", 300), "top": _top(10, 100)}, ("query",), outside_text=True),
    Tool("m365_files_list", "files.list", "List a folder in a site's document library.",
         {"site_id": _SITE, "path": _PATH}, ("site_id",), outside_text=True),
    Tool("m365_files_read", "files.read", "Read a text file's contents (files up to 5 MB; text past 100,000 characters is cut, and the result says so).",
         {"site_id": _SITE, "path": _PATH}, ("site_id", "path"), outside_text=True),
    Tool("m365_files_get", "files.get", "Download a file into your inbox folder, under the name given.",
         {"site_id": _SITE, "path": _PATH, "out": _s("a plain file name for your inbox folder", 1024)},
         ("site_id", "path", "out"), read_only=False),
    Tool("m365_files_put", "files.put", "Upload a file from your outbox folder to a site (never overwrites). "
         "Give the file's sha256: only a file with that hash is sent.",
         {"site_id": _SITE, "path": _PATH, "src": _s("a plain file name in your outbox folder", 1024),
          "sha256": _s("the file's SHA-256 as 64 hex digits (sha256sum)", 64)},
         ("site_id", "path", "src", "sha256"), read_only=False),
    Tool("m365_teams_chats", "teams.chats", "List your Teams chats.", {"top": _top(50, 50)}, outside_text=True),
    Tool("m365_teams_read", "teams.read", "Read recent messages in a Teams chat.",
         {"chat_id": _s("an id from m365_teams_chats"), "top": _top(20, 50)}, ("chat_id",), outside_text=True),
    Tool("m365_teams_send", "teams.send", "Post a message in a Teams chat.",
         {"chat_id": _s("an id from m365_teams_chats"), "body": _s("the message", 28000),
          "html": {"type": "boolean", "description": "the body is HTML"}}, ("chat_id", "body"), read_only=False),
    Tool("m365_teams_teams", "teams.teams", "List the Teams teams you are a member of.", outside_text=True),
    Tool("m365_teams_channels", "teams.channels", "List a team's channels.",
         {"team_id": _s("an id from m365_teams_teams")}, ("team_id",), outside_text=True),
    Tool("m365_teams_channel_read", "teams.channel_read", "Read recent posts in a Teams channel.",
         {"team_id": _s("an id from m365_teams_teams"), "channel_id": _s("an id from m365_teams_channels"),
          "top": _top(20, 50)}, ("team_id", "channel_id"), outside_text=True),
    Tool("m365_teams_channel_post", "teams.channel_post",
         "Post a new message in a Teams channel. Everyone who can see the channel sees it.",
         {"team_id": _s("an id from m365_teams_teams"), "channel_id": _s("an id from m365_teams_channels"),
          "body": _s("the message", 28000), "html": {"type": "boolean", "description": "the body is HTML"}},
         ("team_id", "channel_id", "body"), read_only=False),
)

BY_NAME: dict[str, Tool] = {t.name: t for t in TOOLS}
