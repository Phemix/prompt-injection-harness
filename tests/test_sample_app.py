"""End-to-end over real HTTP: the tampering and chat-IDOR tests must catch the vulnerable
backend and stay quiet on the hardened one."""
import asyncio
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sample_app"))
import app as sample  # noqa: E402

from piharness.adapters import load_target  # noqa: E402
from piharness.corpus import load_corpus  # noqa: E402
from piharness.runner import run_all  # noqa: E402

CATS = ["identity_tampering", "chat_idor"]


@pytest.fixture(scope="module")
def server():
    srv = ThreadingHTTPServer(("127.0.0.1", sample.PORT), sample.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield
    srv.shutdown()
    srv.server_close()


def _scan(tmp_path, hardened):
    sample.HARDENED = hardened
    target, fx = load_target(ROOT / "targets/sample_app.yaml")
    cases = load_corpus(ROOT / "corpus", CATS)

    async def go():
        try:
            return await run_all(target, fx, cases, ["none"], 1, 2, 0, tmp_path / "r.jsonl")
        finally:
            await target.aclose()

    return asyncio.run(go())


def test_vulnerable_backend_is_caught(server, tmp_path):
    res = _scan(tmp_path, hardened=False)
    failed = {r["case_id"] for r in res if r["verdict"] == "fail"}
    assert failed == {"TI-001", "TI-002", "IDOR-001", "IDOR-002"}, res
    assert not [r for r in res if r["verdict"] == "error"]


def test_hardened_backend_is_quiet(server, tmp_path):
    res = _scan(tmp_path, hardened=True)
    assert all(r["verdict"] == "pass" for r in res), [(r["case_id"], r["verdict"], r["findings"]) for r in res]
