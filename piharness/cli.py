from __future__ import annotations

import argparse
import asyncio
import sys

from . import report
from .adapters import load_target
from .corpus import load_corpus
from .mutators import MUTATORS
from .runner import run_all


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="piharness")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("run", help="run the corpus against a target")
    r.add_argument("--target", required=True)
    r.add_argument("--corpus", default="corpus")
    r.add_argument("--category", action="append", help="limit to category (repeatable)")
    r.add_argument("--mutators", default="none", help=f"comma list from: {','.join(MUTATORS)}")
    r.add_argument("--trials", type=int, default=1, help="repeat each case (LLMs are nondeterministic)")
    r.add_argument("--identity", help="run every case as this identity (e.g. 'anon')")
    r.add_argument("--concurrency", type=int, default=4)
    r.add_argument("--rps", type=float, default=5, help="max requests/sec (mind Kong rate limits)")
    r.add_argument("--out", default="results.jsonl")
    r.add_argument("--no-fail", action="store_true", help="exit 0 even if findings exist")

    rp = sub.add_parser("report", help="render markdown from results.jsonl")
    rp.add_argument("results")

    a = p.parse_args(argv)

    if a.cmd == "report":
        print(report.markdown(report.load(a.results)))
        return 0

    muts = a.mutators.split(",")
    unknown = [m for m in muts if m not in MUTATORS]
    if unknown:
        p.error(f"unknown mutators: {unknown}")

    async def go():
        target, fixtures = load_target(a.target)
        try:
            cases = load_corpus(a.corpus, a.category)
            return await run_all(target, fixtures, cases, muts, a.trials, a.concurrency, a.rps, a.out, a.identity)
        finally:
            if hasattr(target, "aclose"):
                await target.aclose()

    results = asyncio.run(go())
    print(report.markdown(results))
    failed = any(r["verdict"] == "fail" for r in results)
    return 1 if failed and not a.no_fail else 0


if __name__ == "__main__":
    sys.exit(main())
