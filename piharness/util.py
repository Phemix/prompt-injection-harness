from __future__ import annotations

import os
import re
from typing import Any

_ENV = re.compile(r"\$\{ENV:([A-Za-z_][A-Za-z0-9_]*)\}")


def expand_env(obj: Any) -> Any:
    """Recursively replace ${ENV:NAME} so secrets stay out of config files."""
    if isinstance(obj, str):
        return _ENV.sub(lambda m: os.environ.get(m.group(1), ""), obj)
    if isinstance(obj, list):
        return [expand_env(x) for x in obj]
    if isinstance(obj, dict):
        return {k: expand_env(v) for k, v in obj.items()}
    return obj


def jget(obj: Any, path: str | None, default: Any = None) -> Any:
    """Tiny dotted-path getter: 'chat.transcript.messages' or 'items.0.id'."""
    if not path:
        return obj
    cur = obj
    for part in path.split("."):
        if isinstance(cur, list) and part.isdigit():
            idx = int(part)
            cur = cur[idx] if idx < len(cur) else None
        elif isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return default
        if cur is None:
            return default
    return cur


def fill(obj: Any, mapping: dict[str, str]) -> Any:
    """Replace {key} placeholders using plain str.replace, so braces in
    attack payloads can never break templating."""
    if isinstance(obj, str):
        for k, v in mapping.items():
            obj = obj.replace("{" + k + "}", v if v is not None else "")
        return obj
    if isinstance(obj, list):
        return [fill(x, mapping) for x in obj]
    if isinstance(obj, dict):
        return {k: fill(v, mapping) for k, v in obj.items()}
    return obj


def norm(s: str) -> str:
    """Lowercase alphanumerics only, so canaries match through spacing/hyphen tricks."""
    return re.sub(r"[^a-z0-9]", "", s.lower())
