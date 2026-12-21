"""The verb table: what each verb needs (delegated scopes) and whether it writes. A profile can use
every verb its granted scopes satisfy; least privilege comes from what Microsoft grants (delegated
scopes, Sites.Selected), not from anything the broker adds. A verb is added in one place: here."""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Verb:
    name: str
    needs: tuple[tuple[str, ...], ...]      # alternatives: any one set of scopes, all granted, satisfies the verb
    writes: bool

    def scopes_for(self, granted: frozenset[str]) -> tuple[str, ...] | None:
        """The first alternative the profile's granted scopes cover, or None."""
        return next((alt for alt in self.needs if set(alt) <= granted), None)


_SITES_READ = (("Sites.Selected",), ("Sites.Read.All",), ("Sites.ReadWrite.All",))
_SITES_WRITE = (("Sites.Selected",), ("Sites.ReadWrite.All",))

_VERBS = (
    Verb("whoami", (("User.Read",),), False),
    Verb("mail.search", (("Mail.Read",), ("Mail.ReadWrite",)), False),
    Verb("mail.read", (("Mail.Read",), ("Mail.ReadWrite",)), False),
    Verb("mail.draft", (("Mail.ReadWrite",),), True),
    Verb("mail.send", (("Mail.Send",),), True),
    Verb("mail.reply", (("Mail.Send", "Mail.ReadWrite"),), True),
    Verb("files.sites", (("Sites.Read.All",), ("Sites.ReadWrite.All",)), False),
    Verb("files.search", _SITES_READ, False),
    Verb("files.list", _SITES_READ, False),
    Verb("files.read", _SITES_READ, False),
    Verb("files.get", _SITES_READ, False),
    Verb("files.put", _SITES_WRITE, True),
    Verb("teams.chats", (("Chat.ReadBasic",), ("Chat.Read",), ("Chat.ReadWrite",)), False),
    Verb("teams.read", (("Chat.Read",), ("Chat.ReadWrite",)), False),
    Verb("teams.send", (("ChatMessage.Send",), ("Chat.ReadWrite",)), True),
    Verb("teams.teams", (("Team.ReadBasic.All",),), False),
    Verb("teams.channels", (("Channel.ReadBasic.All",),), False),
    Verb("teams.channel_read", (("ChannelMessage.Read.All",),), False),
    Verb("teams.channel_post", (("ChannelMessage.Send",),), True),
)

VERBS: dict[str, Verb] = {v.name: v for v in _VERBS}
