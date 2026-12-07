"""Command-line interface.

    python -m iris.cli bootstrap              # build the knowledge base
    python -m iris.cli ingest samples/new_reports/IR-2026-041.md
    python -m iris.cli forecast               # 30-day forecast + executive brief
    python -m iris.cli cycle --save           # all sample reports + forecast, write outputs
    python -m iris.cli review                 # list items waiting for the analyst
    python -m iris.cli decide <item_id> approved --analyst "Maha"
    python -m iris.cli reset                  # delete runtime state
"""

from __future__ import annotations

import argparse
import json
import shutil
from dataclasses import asdict
from pathlib import Path

from .config import RUNTIME_DIR, SAMPLES_DIR
from .orchestrator import IRISPipeline


def _print_events(agent: str, state: str, message: str) -> None:
    print(f"  [{agent:<10}] {state:<8} {message}")


def main(argv=None) -> None:
    ap = argparse.ArgumentParser(prog="iris", description="IRIS - Incident Report Intelligence System")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("bootstrap")
    p_ing = sub.add_parser("ingest")
    p_ing.add_argument("path", type=Path)
    sub.add_parser("forecast")
    p_cyc = sub.add_parser("cycle")
    p_cyc.add_argument("--save", action="store_true", help="write outputs to samples/outputs/")
    sub.add_parser("review")
    p_dec = sub.add_parser("decide")
    p_dec.add_argument("item_id")
    p_dec.add_argument("decision", choices=["approved", "edited", "rejected"])
    p_dec.add_argument("--analyst", default="analyst")
    p_dec.add_argument("--reason", default="")
    sub.add_parser("reset")
    args = ap.parse_args(argv)

    if args.cmd == "reset":
        shutil.rmtree(RUNTIME_DIR, ignore_errors=True)
        print(f"Removed {RUNTIME_DIR}")
        return

    pipe = IRISPipeline()
    print(f"Knowledge base: {pipe.bootstrap()}  (store: {pipe.store.backend}, LLM: {pipe.ctx.llm.label})")
    if args.cmd == "ingest":
        r = pipe.process_report(args.path.read_text(encoding="utf-8"), args.path.name, _print_events)
        print(pipe._case_markdown(r["case"]))
        if r["pir"]:
            print("\n" + r["pir"]["markdown"])
        for it in r["items"]:
            print(f"-> {it.item_id}: {it.status} {it.triggers}")
    elif args.cmd == "forecast":
        r = pipe.run_forecast(_print_events)
        print("\n" + r["brief"]["markdown"])
    elif args.cmd == "cycle":
        reports = sorted((SAMPLES_DIR / "new_reports").glob("*.md"))
        r = pipe.run_cycle(reports, _print_events)
        if args.save:
            out = SAMPLES_DIR / "outputs"
            out.mkdir(parents=True, exist_ok=True)
            for rep in r["reports"]:
                case = rep["case"]
                (out / f"case_{case.case_id}.json").write_text(json.dumps(asdict(case), indent=2), encoding="utf-8")
                if rep["pir"]:
                    (out / f"pir_{case.case_id}.md").write_text(rep["pir"]["markdown"], encoding="utf-8")
            fc = r["forecast"]
            (out / "executive_brief.md").write_text(fc["brief"]["markdown"], encoding="utf-8")
            (out / "forecast.json").write_text(json.dumps([asdict(f) for f in fc["forecasts"]], indent=2, default=str),
                                               encoding="utf-8")
            (out / "forecast_reasoning.md").write_text(
                "\n\n".join(pipe.forecast_markdown(f) for f in fc["forecasts"] if f.branches), encoding="utf-8")
            print(f"Outputs written to {out}")
        print("\n" + r["forecast"]["brief"]["markdown"])
    elif args.cmd == "review":
        for it in pipe.feedback.items("pending"):
            print(f"{it.item_id:<18} {it.kind:<9} risk={it.risk_level:<6} P(True)={it.p_true:.2f}  {it.title}")
            print(f"{'':<18} triggers: {'; '.join(it.triggers)}")
    elif args.cmd == "decide":
        it, revision = pipe.apply_decision(args.item_id, args.decision, args.analyst, args.reason)
        print(f"{it.item_id} -> {it.status} by {it.analyst}")
        if revision:
            print(f"feedback loop: revised draft {revision.item_id} is back in the review queue")


if __name__ == "__main__":
    main()
