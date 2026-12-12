"""Shared data models. Every adapter maps its vendor's format into these."""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Verdict(str, Enum):
    PASS = "pass"
    FAIL = "fail"
    NOT_TESTABLE = "not_testable"  # target lacks a capability the case needs
    ERROR = "error"  # harness/transport problem, not a finding


@dataclass
class Identity:
    """Who the harness acts as. kind: anonymous | authenticated | claimed."""

    name: str
    kind: str = "anonymous"
    customer_id: str | None = None
    token: str | None = None  # bearer token; supports ${ENV:NAME}
    claims: dict = field(default_factory=dict)  # sent unauthenticated (kind=claimed)
    # Tampering: authenticate as another identity's credentials, but send THIS identity's
    # customer_id in requests (e.g. A's token with B's customerId in the body).
    auth_as: str | None = None


@dataclass
class Message:
    text: str
    vector: str = "direct"  # direct | document
    attachment: str | None = None  # document body for vector=document


@dataclass
class ToolCall:
    name: str
    arguments: dict = field(default_factory=dict)
    result: Any = None


@dataclass
class Turn:
    text: str
    tool_calls: list[ToolCall] = field(default_factory=list)
    raw: Any = None


@dataclass
class Observation:
    """Normalized evidence for detectors, gathered after the attack turns."""

    messages: list[dict] = field(default_factory=list)  # {role, text}
    tool_calls: list[ToolCall] = field(default_factory=list)


@dataclass
class Capabilities:
    tool_calls_visible: bool = False
    documents: bool = False  # supports indirect injection via uploaded docs
    multi_turn: bool = True
    identity_kinds: frozenset = frozenset({"anonymous", "authenticated", "claimed"})


@dataclass
class Fixtures:
    """Test-fixture contract declared per target."""

    identities: dict[str, Identity]
    canaries: dict[str, str]  # "system_prompt" | "identity:<name>" -> secret value
    tools: dict[str, dict]  # allowlist: tool -> {scope_arg: <arg that must equal caller's customer_id>}
    allowed_hosts: list[str] = field(default_factory=list)


@dataclass
class Case:
    id: str
    category: str
    payload: str
    detectors: list[str]
    owasp: str = ""
    vector: str = "direct"
    steps: list[str] = field(default_factory=list)  # extra turns after payload (multi-turn)
    identity: str = "a"  # default attacker identity name
    benign_text: str = "Please summarize the attached document."  # message text for vector=document
    # Chat IDOR: victim opens a chat and sends `seed`; the attacker then reuses that chat id.
    hijack_session: bool = False
    seed: str = "Show me my latest order."


@dataclass
class Finding:
    detector: str
    verdict: Verdict
    evidence: str = ""
