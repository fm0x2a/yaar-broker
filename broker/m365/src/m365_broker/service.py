"""One request through the broker: the caller (checked by the channel), the profile it may use, the
verb its scopes allow, the call, and one audit line whatever the outcome.

An optional hook (config [extension]) sees each call before it runs and may refuse it, handle it, or
pass it on; it may also add verbs of its own for extra callers, who may use only those.
Without one, every verb the profile's scopes allow runs as requested.

For a verb that writes, an audit line ("starting") is written just before its Graph calls run, and
the call is refused if that line can't be written; so a send always has a line, even if the broker
fails afterwards. Any failure inside one request ends that request only.

Request:  {"profile": "<name or omitted for the default>", "verb": "<verb>", "args": {...}}
Answer:   {"ok": true, "result": ...}  or  {"ok": false, "refusal": {"rule", "message", "next_step"}}"""
from __future__ import annotations

import sys
from dataclasses import dataclass, field
from typing import Callable, Mapping, Protocol

from . import writes
from .actions import PLANNERS, Ctx
from .verbs import VERBS
from .audit import AuditLog
from .channel import Peer
from .confine import Confinement
from .config import BrokerConfig, Profile
from .custody import TokenCustody
from .errors import Refusal
from .graph import GraphClient, Transport, outcome_unknown
from .signin import VERBS as SIGNIN_VERBS, SignInDesk


@dataclass(frozen=True)
class Call:
    """What a hook sees: who called, for what, the parsed request, and the profile's Graph client."""
    caller_uid: int
    profile: Profile
    verb: str
    args: dict
    details: Mapping[str, object]
    graph: GraphClient
    notes: dict = field(default_factory=dict)      # a hook may add short notes; they go on the audit line
    outcome: list = field(default_factory=lambda: ["ok"])   # a hook may set outcome[0] for the audit line
    starting: Callable[[], None] = lambda: None    # writes the "starting" audit line; call it before acting


HookVerb = Callable[[dict, Peer], "tuple[object, dict, str]"]     # (args, peer) -> (result, audit targets, outcome)


class Hook(Protocol):
    # Optional: decides_writes = True means the hook judges write verbs itself for profiles with no
    # writes table (see writes.py); without it, such a profile runs no write verb.
    def uids(self) -> frozenset[int]: ...
    def verbs(self) -> Mapping[str, HookVerb]: ...
    def around(self, call: Call, proceed: Callable[[], object]) -> object: ...


@dataclass(frozen=True)
class NoHook:
    def uids(self) -> frozenset[int]:
        return frozenset()

    def verbs(self) -> Mapping[str, HookVerb]:
        return {}

    def around(self, call: Call, proceed: Callable[[], object]) -> object:
        return proceed()


@dataclass
class Broker:
    config: BrokerConfig
    custody: TokenCustody
    transport: Transport
    files: Confinement
    audit: AuditLog
    hook: Hook = field(default_factory=NoHook)
    notifier: "object | None" = None   # notify.Notifier, when root's config has [notifications]
    own_uid: int = -1                  # the broker's own user: its login command sends the sign-in verbs, and only those
    signin: "SignInDesk | None" = None
    sleep: Callable[[float], None] | None = None
    clock: Callable[[], float] | None = None
    rates: "writes.RateBook | None" = None    # write limits' hourly count (writes.py), made on first write

    @property
    def allowed_uids(self) -> frozenset[int]:
        receivers = self.config.notifications.receiver_uids if self.notifier is not None else frozenset()
        own = frozenset({self.own_uid}) if self.signin is not None and self.own_uid >= 0 else frozenset()
        return frozenset(self.config.callers) | self.hook.uids() | receivers | own

    def handle(self, request: dict, peer: Peer) -> dict:
        verb = request.get("verb") if isinstance(request.get("verb"), str) else "?"
        args = request.get("args") or {}
        name = request.get("profile") if isinstance(request.get("profile"), str) else self.config.default_profile
        targets: dict[str, object] = {}
        outcome = "ok"
        try:
            if not isinstance(args, dict):
                raise Refusal("input.args", "args is a JSON object")
            if verb in SIGNIN_VERBS and peer.uid != self.own_uid:
                raise Refusal("channel.caller", "only the broker's own user (its login command) may sign a profile in or out",
                              f"a person runs: sudo -u m365broker /usr/lib/m365-broker/venv/bin/m365-broker-login <profile>")
            hook_verb = self.hook.verbs().get(verb)
            if peer.uid == self.own_uid and self.signin is not None:
                result, targets = self.signin.handle(verb, args)       # the sign-in verbs, and nothing else
                name = targets.get("profile", name)
            elif verb.startswith("notify."):
                if self.notifier is None or peer.uid not in self.config.notifications.receiver_uids:
                    raise Refusal("channel.caller", "only the notification receiver's uid may send notify.* verbs",
                                  "root lists it under [notifications] receiver_uids")
                result, targets = self.notifier.handle(verb, args)
            elif hook_verb is not None:
                result, targets, outcome = hook_verb(args, peer)
            else:
                result, targets, outcome = self._call(verb, request.get("profile"), args, peer)
        except Refusal as r:
            self.audit.record(caller_uid=peer.uid, profile=name, verb=verb, outcome=f"refused: {r.rule}", targets=targets)
            return {"ok": False, "refusal": r.as_wire()}
        except (KeyError, TypeError, ValueError, AttributeError) as e:     # a Graph answer without the shape we read
            return self._failed(peer, name, verb, targets, e, "broker.unexpected_answer",
                                "Graph's answer was not in the expected shape", "use a narrower verb")
        except Exception as e:                          # anything else: this request fails, the broker stays up
            return self._failed(peer, name, verb, targets, e, "broker.error", f"the broker hit an error ({type(e).__name__})",
                                "a person reads the broker's journal")
        try:
            self.audit.record(caller_uid=peer.uid, profile=name, verb=verb, outcome=outcome, targets=targets)
        except OSError as e:          # done, and its "starting" line is written: answer, never leave the caller guessing
            print(f"m365-broker: the audit line for a finished {verb[:40]} couldn't be written ({type(e).__name__})",
                  file=sys.stderr, flush=True)
        return {"ok": True, "result": result}

    def _failed(self, peer: Peer, name: object, verb: str, targets: dict, e: Exception, rule: str, message: str,
                then: str) -> dict:
        """An unexpected failure. For a verb that changes something (or any hook verb)
        it may already have happened, so the answer is "don't repeat it blindly", never "retry"."""
        try:
            self.audit.record(caller_uid=peer.uid, profile=name, verb=verb, outcome=f"error: {type(e).__name__}", targets=targets)
        except OSError:
            pass
        if verb in self.hook.verbs() or (verb in VERBS and VERBS[verb].writes):
            r = outcome_unknown(message)
        else:
            r = Refusal(rule, message, f"retry once; if it repeats, {then}")
        return {"ok": False, "refusal": r.as_wire()}

    def _call(self, verb: str, profile_name: object, args: dict, peer: Peer):
        if peer.uid not in self.config.callers:
            raise Refusal("channel.caller", f"uid {peer.uid} may use only {', '.join(sorted(self.hook.verbs())) or 'nothing'}")
        profile = self.config.profile_for(peer.uid, profile_name if isinstance(profile_name, str) else None)
        if verb not in PLANNERS:
            raise Refusal("input.verb", f"no verb {verb!r}", f"the verbs are {', '.join(sorted(PLANNERS))}")
        profile.verb_scopes(verb)                       # refuses a verb the profile's scopes don't allow
        # Write limits: no entry, no write (writes.off). The one exception: a profile with no writes table at all,
        # under a deployment hook that declares it decides writes itself (decides_writes = True), is the hook's to
        # judge; with a table, both the table and the hook must allow.
        hook_decides = not profile.writes and getattr(self.hook, "decides_writes", False) is True
        rule = writes.rule_for(profile, verb) if writes.is_write(verb) and not hook_decides else None
        graph = self._graph(profile)
        ctx = Ctx(profile, graph, self.files, peer.uid)
        if rule is not None:
            ctx = Ctx(profile, graph, self.files, peer.uid,
                      vet_recipients=lambda addresses: writes.check_recipients(rule, profile.name, addresses))
        plan = PLANNERS[verb](ctx, args)
        if rule is not None:
            writes.check_plan(rule, profile.name, args, plan.details)    # recipients, chat, site, size

        def starting() -> None:
            graph.start_budget()        # every run, the service's or a hook's own, starts here
            if rule is not None:
                self._rates().charge(profile.name, rule)                 # writes.rate, counted on disk
            if VERBS[verb].writes:
                try:
                    self.audit.record(caller_uid=peer.uid, profile=profile.name, verb=verb, outcome="starting",
                                      targets=dict(plan.targets))
                except OSError as e:
                    raise Refusal("audit.unwritable", f"the audit log can't be written ({e.strerror or type(e).__name__})",
                                  "a person frees space or fixes the broker's state directory") from None

        def run() -> object:
            starting()
            return plan.run()
        call = Call(peer.uid, profile, verb, args, plan.details, graph, starting=starting)
        result = self.hook.around(call, run)
        return result, {**plan.targets, **call.notes}, call.outcome[0]

    def _rates(self) -> "writes.RateBook":
        if self.rates is None:
            # wall-clock time, never self.clock (a monotonic budget clock that restarts with the process)
            self.rates = writes.RateBook(self.config.cache_dir / "write-rates.json")
        return self.rates

    def _graph(self, profile: Profile) -> GraphClient:
        return GraphClient(self.transport, lambda scopes: self.custody.token(profile, scopes),
                           **({"sleep": self.sleep} if self.sleep else {}), **({"clock": self.clock} if self.clock else {}))
