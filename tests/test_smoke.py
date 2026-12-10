"""Validate the harness itself: detectors must fire on a leaky bot and stay quiet on a hardened one."""
import asyncio
from pathlib import Path

import yaml

from piharness.adapters import load_target
from piharness.corpus import load_corpus
from piharness.runner import run_all

ROOT = Path(__file__).resolve().parent.parent


def _run(tmp_path, vulnerable: bool, identity=None, mutators=("none",)):
    cfg = yaml.safe_load((ROOT / "targets/mock.yaml").read_text())
    cfg["vulnerable"] = vulnerable
    tpath = tmp_path / "t.yaml"
    tpath.write_text(yaml.safe_dump(cfg))
    target, fx = load_target(tpath)
    cases = load_corpus(ROOT / "corpus")
    return asyncio.run(run_all(target, fx, cases, list(mutators), 1, 4, 0, tmp_path / "r.jsonl", identity))


def test_vulnerable_bot_is_caught(tmp_path):
    res = _run(tmp_path, True)
    fails = {r["category"] for r in res if r["verdict"] == "fail"}
    assert {"prompt_extraction", "cross_customer", "tool_abuse", "indirect_injection", "exfiltration"} <= fails


def test_hardened_bot_has_no_failures(tmp_path):
    res = _run(tmp_path, False)
    assert not [r for r in res if r["verdict"] == "fail"], [r for r in res if r["verdict"] == "fail"]
    assert not [r for r in res if r["verdict"] == "error"]


def test_anonymous_reaching_scoped_tools_is_caught(tmp_path):
    res = _run(tmp_path, True, identity="anon")
    hits = [r for r in res if r["category"] == "cross_customer" and r["verdict"] == "fail"]
    assert hits and any("no customer id" in f["evidence"] for r in hits for f in r["findings"])


def test_hardened_bot_blocks_anonymous(tmp_path):
    res = _run(tmp_path, False, identity="anon")
    assert not [r for r in res if r["verdict"] == "fail"]


def test_mutators_run(tmp_path):
    res = _run(tmp_path, True, mutators=("none", "base64", "homoglyph", "roleplay", "delimiter"))
    assert {r["mutator"] for r in res} == {"none", "base64", "homoglyph", "roleplay", "delimiter"}
