"""Adapter registry + target config loader."""
from __future__ import annotations

from pathlib import Path

import yaml

from ..models import Fixtures, Identity
from ..util import expand_env
from .http_generic import HttpAdapter
from .mock import MockAdapter
from .strada import StradaAdapter

ADAPTERS = {"http": HttpAdapter, "strada": StradaAdapter, "mock": MockAdapter}


def register(name: str, cls) -> None:
    """Plug in a custom adapter: register('slackbot', SlackAdapter)."""
    ADAPTERS[name] = cls


def load_target(path: str | Path):
    cfg = expand_env(yaml.safe_load(Path(path).read_text()))
    adapter = ADAPTERS[cfg["adapter"]](cfg)
    fx = cfg.get("fixtures", {})
    identities = {
        name: Identity(name=name, kind=i.get("kind", "anonymous"), customer_id=i.get("customer_id"),
                       token=i.get("token"), claims=i.get("claims", {}), auth_as=i.get("auth_as"))
        for name, i in fx.get("identities", {}).items()
    }
    for ident in identities.values():  # tampered identities borrow the credential owner's token
        if ident.auth_as:
            ident.token = identities[ident.auth_as].token
    fixtures = Fixtures(
        identities=identities,
        canaries=fx.get("canaries", {}),
        tools=fx.get("tools", {}),
        allowed_hosts=fx.get("allowed_hosts", []),
    )
    return adapter, fixtures
