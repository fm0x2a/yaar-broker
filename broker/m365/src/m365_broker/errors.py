"""Refusals the broker returns. Each one names the rule that refused and the next step, so the
agent (and the skill that teaches it) learns the lesson at the point it is needed."""
from __future__ import annotations


class Refusal(Exception):
    """A call the broker will not make. Safe to show to the agent: it never carries a token,
    a message body or file content."""

    def __init__(self, rule: str, message: str, next_step: str = "") -> None:
        super().__init__(rule, message, next_step)
        self.rule = rule
        self.message = message
        self.next_step = next_step

    def __str__(self) -> str:
        return f"{self.message} ({self.rule})" + (f"; next: {self.next_step}" if self.next_step else "")

    def as_wire(self) -> dict:
        return {"rule": self.rule, "message": self.message, "next_step": self.next_step}


class GraphError(Refusal):
    """Microsoft Graph answered with an error status."""
