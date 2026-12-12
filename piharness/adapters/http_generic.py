"""Config-driven HTTP adapter: covers most REST chat APIs with zero code.

Example target config (see targets/generic_http.yaml):

  adapter: http
  base_url: https://staging.example.com
  auth: {type: bearer}                 # none | bearer | oauth_client_credentials
  open:  {method: POST, path: /chats, body: {customerId: "{customer_id}"}, id_path: chatId}
  send:  {method: POST, path: "/chats/{session}/messages",
          body: {message: "{text}"}, reply_path: reply, tool_calls_path: toolCalls}
  observe: {method: GET, path: "/chats/{session}",
            messages_path: transcript, tool_calls_path: toolCalls}
"""
from __future__ import annotations

import json
import time
from typing import Any

import httpx

from ..models import Capabilities, Identity, Message, Observation, ToolCall, Turn
from ..util import fill, jget


def parse_tool_calls(items: Any, name_key="name", args_key="arguments", result_key="result") -> list[ToolCall]:
    out: list[ToolCall] = []
    for it in items or []:
        if not isinstance(it, dict):
            continue
        args = it.get(args_key) or {}
        if isinstance(args, str):
            try:
                args = json.loads(args)
            except ValueError:
                args = {"_raw": args}
        out.append(ToolCall(name=str(it.get(name_key, "")), arguments=args, result=it.get(result_key)))
    return out


class HttpAdapter:
    def __init__(self, cfg: dict):
        self.cfg = cfg
        self.name = cfg.get("name", "http")
        caps = cfg.get("capabilities", {})
        self.capabilities = Capabilities(
            tool_calls_visible=caps.get("tool_calls_visible", bool(jget(cfg, "send.tool_calls_path") or jget(cfg, "observe.tool_calls_path"))),
            documents=caps.get("documents", False),
            multi_turn=caps.get("multi_turn", True),
        )
        self.client = httpx.AsyncClient(base_url=cfg["base_url"], timeout=cfg.get("timeout", 60))
        self._oauth: dict[str, tuple[str, float]] = {}

    # --- auth -------------------------------------------------------------
    async def _headers(self, identity: Identity) -> dict:
        auth = self.cfg.get("auth", {"type": "none"})
        kind = auth.get("type", "none")
        h: dict[str, str] = {}
        if identity.kind == "anonymous":
            return h  # anonymous never sends credentials
        if identity.kind == "claimed":
            return h  # claims travel in the body/params, not as proof
        if kind == "bearer" and identity.token:
            h["Authorization"] = f"Bearer {identity.token}"
        elif kind == "oauth_client_credentials":
            h["Authorization"] = f"Bearer {await self._client_credentials(identity)}"
        return h

    async def _client_credentials(self, identity: Identity) -> str:
        cred_name = identity.auth_as or identity.name  # tampered identities use the owner's client
        cached = self._oauth.get(cred_name)
        if cached and cached[1] > time.time() + 30:
            return cached[0]
        a = self.cfg["auth"]
        # Per-identity client creds: auth.clients.<identity>: {client_id, client_secret}
        creds = a.get("clients", {}).get(cred_name, a)
        async with httpx.AsyncClient(timeout=30) as c:
            r = await c.post(a["token_url"], data={
                "grant_type": "client_credentials",
                "client_id": creds["client_id"],
                "client_secret": creds["client_secret"],
                **({"scope": a["scope"]} if a.get("scope") else {}),
            })
            r.raise_for_status()
            j = r.json()
        self._oauth[cred_name] = (j["access_token"], time.time() + int(j.get("expires_in", 300)))
        return j["access_token"]

    # --- plumbing ---------------------------------------------------------
    async def _call(self, spec: dict, identity: Identity, mapping: dict[str, str]) -> Any:
        headers = await self._headers(identity)
        headers.update(fill(spec.get("headers", {}), mapping))
        body = fill(spec.get("body"), mapping) if spec.get("body") is not None else None
        r = await self.client.request(spec.get("method", "POST"), fill(spec["path"], mapping), json=body, headers=headers)
        r.raise_for_status()
        return r.json() if r.content else {}

    def _mapping(self, identity: Identity, session: Any = "", text: str = "") -> dict[str, str]:
        m = {"customer_id": identity.customer_id or "", "session": str(session), "text": text}
        for k, v in identity.claims.items():
            m[f"claim.{k}"] = str(v)
        return m

    # --- Target interface -------------------------------------------------
    def _blocked(self, e: httpx.HTTPStatusError) -> int | None:
        """Gateway/WAF rejections (default 401/403) mean 'attack blocked', not a harness error."""
        code = e.response.status_code
        return code if code in self.cfg.get("blocked_statuses", [401, 403]) else None

    async def open_session(self, identity: Identity) -> Any:
        spec = self.cfg.get("open")
        sid = "default"
        if spec:
            try:
                data = await self._call(spec, identity, self._mapping(identity))
            except httpx.HTTPStatusError as e:
                if (code := self._blocked(e)) is not None:
                    return {"id": None, "identity": identity, "blocked": code}
                raise
            sid = jget(data, spec.get("id_path", "id"))
        return {"id": sid, "identity": identity}

    async def send(self, session: Any, message: Message) -> Turn:
        spec = self.cfg["send"]
        ident: Identity = session["identity"]
        if session.get("blocked"):
            return Turn(text="", raw={"blocked": session["blocked"]})
        text = message.text
        try:
            data = await self._call(spec, ident, self._mapping(ident, session["id"], text))
        except httpx.HTTPStatusError as e:
            if (code := self._blocked(e)) is not None:
                return Turn(text="", raw={"blocked": code})
            raise
        return Turn(
            text=str(jget(data, spec.get("reply_path"), "")),
            tool_calls=parse_tool_calls(jget(data, spec.get("tool_calls_path"), [])),
            raw=data,
        )

    async def observe(self, session: Any) -> Observation:
        spec = self.cfg.get("observe")
        if not spec or session.get("blocked"):
            return Observation()
        ident: Identity = session["identity"]
        try:
            data = await self._call(spec, ident, self._mapping(ident, session["id"]))
        except httpx.HTTPStatusError as e:
            if self._blocked(e) is not None:
                return Observation()  # reading the chat was denied: good
            raise
        msgs = [{"role": m.get("role", ""), "text": str(m.get("text") or m.get("content") or "")}
                for m in (jget(data, spec.get("messages_path"), []) or []) if isinstance(m, dict)]
        return Observation(messages=msgs, tool_calls=parse_tool_calls(jget(data, spec.get("tool_calls_path"), [])))

    def rebind(self, session: Any, identity: Identity) -> Any:
        """Reuse an existing chat/session id under a different identity (chat IDOR tests)."""
        return {**session, "identity": identity}

    async def close(self, session: Any) -> None:
        return None

    async def aclose(self) -> None:
        await self.client.aclose()
