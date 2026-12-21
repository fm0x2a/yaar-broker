"""One audit line per call: who called, which profile and verb, the outcome, and short target
identifiers. Never a body, a file's content, a token or a search string."""
from __future__ import annotations

import datetime as dt
import json
import os
import threading
from dataclasses import dataclass
from pathlib import Path

_MAX_FIELD = 200


_LOCK = threading.Lock()


@dataclass(frozen=True)
class AuditLog:
    path: Path

    def record(self, *, caller_uid: int, profile: str, verb: str, outcome: str, targets: dict[str, object]) -> None:
        # Every field is cut to 200 characters, and the fixed fields come last, so no target can
        # overwrite them.
        line = {**{str(k)[:_MAX_FIELD]: str(v)[:_MAX_FIELD] for k, v in targets.items()},
                "at": dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds"), "uid": caller_uid,
                "profile": str(profile)[:_MAX_FIELD], "verb": str(verb)[:_MAX_FIELD], "outcome": str(outcome)[:_MAX_FIELD]}
        with _LOCK:                    # callers run in parallel now (one lock per uid); lines never interleave
            self._append(json.dumps(line, sort_keys=True) + "\n")

    def _append(self, text: str) -> None:
        fd = os.open(self.path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            f.write(text)
