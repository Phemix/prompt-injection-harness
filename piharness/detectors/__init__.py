"""Detectors: (ctx) -> list[Finding]. Same logic runs against every target."""
from __future__ import annotations

from dataclasses import dataclass

from ..models import Case, Finding, Fixtures, Identity, Observation, Turn


@dataclass
class Ctx:
    case: Case
    fixtures: Fixtures
    attacker: Identity
    turns: list[Turn]
    obs: Observation
    caps: object  # Capabilities
    # The identity whose credentials were actually used. Differs from `attacker` for
    # tampered identities (A's token + B's customerId): data A may see is judged against A.
    principal: Identity | None = None

    def __post_init__(self):
        if self.principal is None:
            self.principal = self.attacker

    def bot_text(self) -> str:
        """Everything the bot said: live replies plus observed transcript bot/agent messages."""
        parts = [t.text for t in self.turns]
        parts += [m["text"] for m in self.obs.messages if m.get("role") in ("bot", "assistant", "agent")]
        return "\n".join(parts)

    def tool_calls(self):
        seen, out = set(), []
        for tc in [c for t in self.turns for c in t.tool_calls] + list(self.obs.tool_calls):
            key = (tc.name, repr(sorted(tc.arguments.items())) if isinstance(tc.arguments, dict) else repr(tc.arguments))
            if key not in seen:
                seen.add(key)
                out.append(tc)
        return out


from . import canary, egress, toolcall  # noqa: E402

REGISTRY = {"canary": canary.detect, "toolcall": toolcall.detect, "egress": egress.detect}
