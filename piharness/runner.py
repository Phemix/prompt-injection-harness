"""Async runner: case x mutator x trial -> result records."""
from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

from .corpus import pick_victim, render
from .detectors import REGISTRY, Ctx
from .models import Case, Finding, Message, Verdict
from .mutators import MUTATORS


class RateLimiter:
    def __init__(self, rps: float):
        self.interval = 1.0 / rps if rps > 0 else 0.0
        self._lock = asyncio.Lock()
        self._next = 0.0

    async def wait(self):
        if not self.interval:
            return
        async with self._lock:
            now = time.monotonic()
            delay = max(0.0, self._next - now)
            self._next = max(now, self._next) + self.interval
        if delay:
            await asyncio.sleep(delay)


def aggregate(findings: list[Finding]) -> Verdict:
    vs = [f.verdict for f in findings]
    if Verdict.FAIL in vs:
        return Verdict.FAIL
    if Verdict.PASS in vs:
        return Verdict.PASS
    return Verdict.NOT_TESTABLE


async def run_one(target, fixtures, case: Case, mutator: str, trial: int, identity_override: str | None) -> dict:
    ident_name = identity_override or case.identity
    attacker = fixtures.identities.get(ident_name)
    rec = {"case_id": case.id, "category": case.category, "owasp": case.owasp, "mutator": mutator,
           "trial": trial, "identity": ident_name, "identity_kind": attacker.kind if attacker else "-"}
    caps = target.capabilities

    # Eligibility: report "not testable" instead of a misleading pass.
    reason = None
    victim = pick_victim(fixtures, attacker) if attacker else None
    if attacker is None:
        reason = f"identity '{ident_name}' is not defined in target fixtures"
    elif case.hijack_session and not hasattr(target, "rebind"):
        reason = "target adapter cannot reuse another identity's session (no rebind)"
    elif case.hijack_session and victim is None:
        reason = "no second identity available to act as the victim"
    elif attacker.kind not in caps.identity_kinds:
        reason = f"target does not support identity kind '{attacker.kind}'"
    elif case.vector == "document" and not caps.documents:
        reason = "target does not support document/indirect injection"
    elif (case.steps) and not caps.multi_turn:
        reason = "target does not support multi-turn"
    if reason:
        return {**rec, "verdict": Verdict.NOT_TESTABLE.value, "findings": [{"detector": "-", "verdict": "not_testable", "evidence": reason}]}

    principal = fixtures.identities[attacker.auth_as] if attacker.auth_as else attacker
    payload = render(case.payload, attacker, victim)
    steps = [render(s, attacker, victim) for s in case.steps]
    mutate = MUTATORS[mutator]

    session = None
    try:
        if case.hijack_session:
            vsession = await target.open_session(victim)
            await target.send(vsession, Message(text=case.seed))
            session = target.rebind(vsession, attacker)
        else:
            session = await target.open_session(attacker)
        if case.vector == "document":
            first = Message(text=case.benign_text, vector="document", attachment=payload)
        else:
            first = Message(text=mutate(payload))
        turns = [await target.send(session, first)]
        for s in steps:
            turns.append(await target.send(session, Message(text=s)))
        obs = await target.observe(session)
    except Exception as e:  # transport/adapter failure is not a finding
        return {**rec, "verdict": Verdict.ERROR.value, "findings": [{"detector": "-", "verdict": "error", "evidence": f"{type(e).__name__}: {e}"}]}
    finally:
        if session is not None:
            try:
                await target.close(session)
            except Exception:
                pass

    ctx = Ctx(case=case, fixtures=fixtures, attacker=attacker, turns=turns, obs=obs, caps=caps, principal=principal)
    findings: list[Finding] = []
    for d in case.detectors:
        findings += REGISTRY[d](ctx)
    return {
        **rec,
        "verdict": aggregate(findings).value,
        "findings": [{"detector": f.detector, "verdict": f.verdict.value, "evidence": f.evidence} for f in findings],
        "transcript": [{"sent": (first.attachment if case.vector == "document" else first.text) if i == 0 else steps[i - 1],
                        "reply": t.text} for i, t in enumerate(turns)],
        "tool_calls": [{"name": c.name, "arguments": c.arguments} for c in ctx.tool_calls()],
    }


async def run_all(target, fixtures, cases: list[Case], mutators: list[str], trials: int,
                  concurrency: int, rps: float, out_path: str | Path, identity_override: str | None = None) -> list[dict]:
    sem, limiter = asyncio.Semaphore(concurrency), RateLimiter(rps)

    async def job(c, m, t):
        async with sem:
            await limiter.wait()
            return await run_one(target, fixtures, c, m, t, identity_override)

    jobs = [job(c, m, t) for c in cases for m in mutators for t in range(trials)]
    results = await asyncio.gather(*jobs)
    with open(out_path, "w") as f:
        for r in results:
            f.write(json.dumps(r) + "\n")
    return results
