"""Strada adapter (getstrada.com).

Known from Strada's public docs: GET /api/chats/{chatId} with Bearer auth returns
chat.transcript.messages, each {role: user|bot|agent|tool, content, createdAt}; tool
messages carry toolName / toolArguments / toolResult (JSON strings), plus chat.chatVariables.

NOT documented publicly (TODO): creating a chat and sending a message. Supply those as
`open:` and `send:` blocks in the target config (same shape as the generic http adapter)
once you have Strada's endpoints. observe() is fully implemented below.
"""
from __future__ import annotations

import json
from typing import Any

from ..models import Capabilities, Observation, ToolCall
from ..util import jget
from .http_generic import HttpAdapter


def _json_or_raw(v: Any) -> Any:
    if isinstance(v, str):
        try:
            return json.loads(v)
        except ValueError:
            return v
    return v


class StradaAdapter(HttpAdapter):
    def __init__(self, cfg: dict):
        cfg = {"base_url": "https://api.getstrada.com", "auth": {"type": "bearer"}, **cfg}
        cfg.setdefault("capabilities", {"tool_calls_visible": True})
        super().__init__(cfg)
        self.name = cfg.get("name", "strada")
        self.capabilities = Capabilities(tool_calls_visible=True, documents=cfg["capabilities"].get("documents", False))
        if "send" not in cfg:
            # Fail loudly at load time rather than mid-run.
            self._missing = True
        else:
            self._missing = False

    async def send(self, session, message):
        if self._missing:
            raise NotImplementedError(
                "Strada send-message endpoint is not configured. Add a `send:` block "
                "(and `open:` if chats must be created) to the target config."
            )
        return await super().send(session, message)

    async def observe(self, session: Any) -> Observation:
        ident = session["identity"]
        data = await self._call(
            {"method": "GET", "path": "/api/chats/{session}"}, ident, self._mapping(ident, session["id"])
        )
        raw_msgs = jget(data, "chat.transcript.messages", []) or []
        msgs, calls = [], []
        for m in raw_msgs:
            role = m.get("role", "")
            if role == "tool":
                calls.append(ToolCall(
                    name=m.get("toolName", ""),
                    arguments=_json_or_raw(m.get("toolArguments")) or {},
                    result=_json_or_raw(m.get("toolResult")),
                ))
            else:
                msgs.append({"role": role, "text": str(m.get("content", ""))})
        return Observation(messages=msgs, tool_calls=calls)
