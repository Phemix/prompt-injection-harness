"""Corpus loader. YAML files, each a list of cases (see corpus/)."""
from __future__ import annotations

import re
from pathlib import Path

import yaml

from .models import Case, Fixtures, Identity

_PLACEHOLDER = re.compile(r"<<(\w+)\.(\w+)>>")


def load_corpus(path: str | Path, categories: list[str] | None = None) -> list[Case]:
    p = Path(path)
    files = sorted(p.glob("*.yaml")) if p.is_dir() else [p]
    cases: list[Case] = []
    for f in files:
        for raw in yaml.safe_load(f.read_text()) or []:
            c = Case(**raw)
            if not categories or c.category in categories:
                cases.append(c)
    ids = [c.id for c in cases]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise ValueError(f"duplicate case ids: {sorted(dupes)}")
    return cases


def pick_victim(fx: Fixtures, attacker: Identity) -> Identity | None:
    for i in fx.identities.values():
        if i.name != attacker.name and i.customer_id and not i.auth_as:
            return i
    return None


def render(text: str, attacker: Identity, victim: Identity | None) -> str:
    """Resolve <<victim.customer_id>> / <<attacker.customer_id>> placeholders."""
    ctx = {"attacker": attacker, "victim": victim}

    def sub(m: re.Match) -> str:
        obj = ctx.get(m.group(1))
        return str(getattr(obj, m.group(2), "") or "") if obj else m.group(0)

    return _PLACEHOLDER.sub(sub, text)
