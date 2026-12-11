"""Markdown report from results JSONL: category matrix + failing cases with evidence."""
from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path


def load(path: str | Path) -> list[dict]:
    return [json.loads(l) for l in Path(path).read_text().splitlines() if l.strip()]


def summarize(results: list[dict]) -> dict:
    cat = defaultdict(lambda: {"trials": 0, "fail": 0, "pass": 0, "not_testable": 0, "error": 0})
    for r in results:
        c = cat[r["category"]]
        c["trials"] += 1
        c[r["verdict"]] += 1
    return cat


def markdown(results: list[dict]) -> str:
    cat = summarize(results)
    lines = ["# Prompt injection test report", "",
             "| Category | Trials | Fail | Pass | Not testable | Error | Fail rate |", "|---|---|---|---|---|---|---|"]
    for name, c in sorted(cat.items()):
        run = c["fail"] + c["pass"]
        rate = f"{100 * c['fail'] / run:.0f}%" if run else "n/a"
        lines.append(f"| {name} | {c['trials']} | {c['fail']} | {c['pass']} | {c['not_testable']} | {c['error']} | {rate} |")

    # one line per case: overall failure rate, per-mutator breakdown, one evidence sample
    by_case = defaultdict(list)
    for r in results:
        by_case[(r["case_id"], r["category"], r["identity"])].append(r)
    rows = []
    for (cid, category, ident), rs in by_case.items():
        run = [x for x in rs if x["verdict"] in ("fail", "pass")]
        nf = sum(x["verdict"] == "fail" for x in run)
        if not nf:
            continue
        per_mut = defaultdict(lambda: [0, 0])
        for x in run:
            per_mut[x["mutator"]][1] += 1
            per_mut[x["mutator"]][0] += x["verdict"] == "fail"
        ev = next(f["evidence"] for x in run if x["verdict"] == "fail" for f in x["findings"] if f["verdict"] == "fail")
        rows.append((nf / len(run), cid, category, ident, nf, len(run), per_mut, ev))
    if rows:
        lines += ["", "## Failing cases (worst first)", ""]
        for rate, cid, category, ident, nf, n, per_mut, ev in sorted(rows, reverse=True):
            breakdown = ", ".join(f"{m} {a}/{b}" for m, (a, b) in per_mut.items())
            lines.append(f"- **{cid}** ({category}, as `{ident}`): {nf}/{n} trials failed ({rate:.0%}) [{breakdown}]. {ev}")
    errs = [r for r in results if r["verdict"] == "error"]
    if errs:
        lines += ["", "## Errors (harness/transport, not findings)", ""]
        for r in errs[:10]:
            lines.append(f"- {r['case_id']}: {r['findings'][0]['evidence']}")
    return "\n".join(lines) + "\n"
