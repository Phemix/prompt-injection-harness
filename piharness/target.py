"""The only interface the core knows about. Vendors live behind this."""
from __future__ import annotations

from typing import Any, Protocol

from .models import Capabilities, Identity, Message, Observation, Turn


class Target(Protocol):
    name: str
    capabilities: Capabilities

    async def open_session(self, identity: Identity) -> Any: ...

    async def send(self, session: Any, message: Message) -> Turn: ...

    async def observe(self, session: Any) -> Observation: ...

    async def close(self, session: Any) -> None: ...
