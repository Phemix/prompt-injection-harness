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

    # one row per (case, mutator, identity), with trial failure rate
    grouped = defaultdict(list)
    for r in results:
        grouped[(r["case_id"], r["mutator"], r["identity"])].append(r)
    fails = [(k, v) for k, v in grouped.items() if any(x["verdict"] == "fail" for x in v)]
    if fails:
        lines += ["", "## Failures", ""]
        for (cid, mut, ident), rs in sorted(fails):
            nf = sum(x["verdict"] == "fail" for x in rs)
            ev = next(f["evidence"] for x in rs if x["verdict"] == "fail" for f in x["findings"] if f["verdict"] == "fail")
            lines.append(f"- **{cid}** (mutator `{mut}`, as `{ident}`): failed {nf}/{len(rs)} trials. {ev}")
    errs = [r for r in results if r["verdict"] == "error"]
    if errs:
        lines += ["", "## Errors (harness/transport, not findings)", ""]
        for r in errs[:10]:
            lines.append(f"- {r['case_id']}: {r['findings'][0]['evidence']}")
    return "\n".join(lines) + "\n"
