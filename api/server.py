"""IRIS web API (FastAPI) and the React app it serves.

    python -m api            # http://localhost:8000

The API runs the same pipeline as the notebook, the CLI and the evaluation
(iris.orchestrator.IRISPipeline). Each analyst request becomes a run:

    POST /api/ask {text}             -> {run_id}
    GET  /api/runs/{id}/stream       -> live trace (Server-Sent Events)
    GET  /api/runs/{id}              -> the finished result (also kept in History)

The web app requires GPT-4o (an OpenAI or OpenRouter key in .env). Without one it
shows a setup screen; the rules engine is kept only for the automated tests and
the evaluation baseline.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
import time
import traceback
import uuid
from pathlib import Path
from typing import Dict, List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from iris.assistant import Assistant
from iris.config import INCIDENT_TYPES, ROOT, RUNTIME_DIR, SAMPLES_DIR, SETTINGS
from iris.tracing import Tracer

from . import serialize as S
from .taps import install_taps

DIST = ROOT / "frontend" / "dist"
HISTORY_DIR = RUNTIME_DIR / "history"
SAMPLE_LABELS = {
    "IR-2026-041.md": "Ransomware via VPN (recurring root cause)",
    "IR-2026-042.md": "Phishing reported with the new button",
    "IR-2026-043.md": "Report with a prompt-injection attempt",
}


def model_choices() -> List[str]:
    raw = os.getenv("IRIS_MODELS", "")
    models = [m.strip() for m in raw.split(",") if m.strip()]
    if not models:
        base = SETTINGS.openai_model
        prefix = base.rsplit("/", 1)[0] + "/" if "/" in base else ""
        models = [base, prefix + "gpt-4o-mini"]
    if SETTINGS.openai_model not in models:
        models.insert(0, SETTINGS.openai_model)
    return models


# ====================================================================== engine state
class Engine:
    """Holds the one pipeline of this server. Runs are executed one at a time."""

    def __init__(self):
        self.pipe = None
        self.assistant: Optional[Assistant] = None
        self.state = "idle"          # idle | needs_key | building | ready | error
        self.error = ""
        self.run_lock = threading.Lock()
        self.runs: Dict[str, "Run"] = {}
        self.eval_state = {"status": "idle", "mode": "", "log": ""}

    @staticmethod
    def key_problem() -> str:
        if SETTINGS.llm_provider != "openai":
            return "IRIS_LLM is not 'openai'. The web app needs GPT-4o."
        if not SETTINGS.has_openai_key:
            return "No OPENAI_API_KEY found. Add your OpenAI or OpenRouter key to a .env file and restart."
        return ""

    def start(self) -> None:
        if self.key_problem():
            self.state = "needs_key"
            return
        self.state = "building"
        threading.Thread(target=self._build, daemon=True).start()

    def _build(self) -> None:
        try:
            from iris.orchestrator import IRISPipeline

            pipe = IRISPipeline()
            install_taps(pipe)
            pipe.bootstrap()
            self.pipe, self.assistant = pipe, Assistant(pipe)
            self.state = "ready"
        except Exception as exc:  # noqa: BLE001 - shown on the setup screen
            self.error = f"{type(exc).__name__}: {exc}"
            self.state = "error"
            traceback.print_exc()

    def require(self):
        if self.state != "ready":
            raise HTTPException(503, detail={"state": self.state, "error": self.error or self.key_problem()})
        return self.pipe


ENGINE = Engine()


# ====================================================================== runs
class Run:
    def __init__(self, kind_hint: str, request: str, name: str):
        self.id = uuid.uuid4().hex[:10]
        self.request, self.name, self.kind_hint = request, name, kind_hint
        self.events: List[Dict] = []
        self.status = "running"
        self.result: Optional[Dict] = None
        self.cond = threading.Condition()
        self.started = time.time()

    def push(self, event: Dict) -> None:
        with self.cond:
            event = {"t": round(time.time() - self.started, 2), **event}
            self.events.append(event)
            self.cond.notify_all()

    def finish(self, status: str, result: Optional[Dict]) -> None:
        with self.cond:
            self.status, self.result = status, result
            self.events.append({"type": "end", "status": status})
            self.cond.notify_all()


def _execute(run: Run, model: Optional[str]) -> None:
    pipe, asst = ENGINE.pipe, ENGINE.assistant
    with ENGINE.run_lock:
        llm = pipe.ctx.llm
        if model:
            llm.model = model
        usage0 = llm.usage()
        trace_start = len(pipe.tracer.events)

        def emit(agent, state, message):
            run.push({"type": "step", "agent": agent, "state": state, "message": message})

        pipe.tracer.on_event = lambda e: run.push({"type": "trace", **{k: e.get(k) for k in
                                                                         ("agent", "action", "detail", "status", "ms")}})
        pipe.taps.listener = run.push
        try:
            text = run.request
            if run.kind_hint == "report":
                route = {"intent": "report", "incident_types": [], "by": "user (report)"}
            elif run.kind_hint == "forecast":
                route = {"intent": "forecast", "incident_types": [], "by": "user (forecast button)"}
            else:
                emit("Router", "running", "Classifying the request")
                route = asst.route(text)
                emit("Router", "done", f"{route['intent']} (decided by {route['by']})")
            result: Dict = {"run_id": run.id, "request": text if route["intent"] != "report" else text[:4000],
                            "name": run.name, "route": route, "kind": route["intent"], "model": llm.model,
                            "provider": llm.provider_name, "created": time.strftime("%Y-%m-%d %H:%M:%S")}
            if route["intent"] == "report":
                r = pipe.process_report(text, run.name or "pasted.md", emit)
                result.update(S.report_result(pipe, r))
                result["my_read"] = asst.my_read_report(r, emit)
                result["pipeline_run_id"] = r["run_id"]
                title = f"{r['case'].case_id}: {r['case'].incident_type}, {r['case'].severity}"
            elif route["intent"] == "forecast":
                fr = pipe.run_forecast(emit)
                result.update(S.forecast_result(pipe, fr))
                result["focus"] = route["incident_types"]
                result["my_read"] = asst.my_read_forecast(fr, route["incident_types"], emit)
                title = f"30-day forecast ({fr['month']} data)"
            else:
                result.update(asst.lookup(text, emit))
                title = text[:80]
            u1 = llm.usage()
            result["usage"] = {k: u1[k] - usage0.get(k, 0) for k in u1}
            result["seconds"] = round(time.time() - run.started, 2)
            new = pipe.tracer.events[trace_start:]
            result["degraded"] = [f"{e['agent']}: {e['action']} - {e['detail']}" for e in new if e.get("status") == "fallback"]
            result["guardrail_blocks"] = [e["detail"] for e in new if e.get("status") == "blocked"]
            result["title"] = title
            result["tools_used"] = sum(1 for e in run.events if e.get("type") == "tool")
            result["events"] = list(run.events)
            HISTORY_DIR.mkdir(parents=True, exist_ok=True)
            (HISTORY_DIR / f"{run.id}.json").write_text(json.dumps(result, default=str), encoding="utf-8")
            run.finish("done", result)
        except Exception as exc:  # noqa: BLE001 - reported to the UI; nothing partial is shown
            traceback.print_exc()
            run.push({"type": "error", "message": f"{type(exc).__name__}: {exc}"})
            run.finish("error", None)
        finally:
            pipe.tracer.on_event = None
            pipe.taps.listener = None


def start_run(kind_hint: str, text: str, name: str, model: Optional[str]) -> Run:
    ENGINE.require()
    if model and model not in model_choices():
        raise HTTPException(400, f"Unknown model {model}")
    run = Run(kind_hint, text, name)
    ENGINE.runs[run.id] = run
    threading.Thread(target=_execute, args=(run, model), daemon=True).start()
    return run


# ====================================================================== API
app = FastAPI(title="IRIS API", version="3.0")


@app.on_event("startup")
def _startup() -> None:
    if ENGINE.state == "idle":
        ENGINE.start()


class AskIn(BaseModel):
    text: str
    name: str = ""
    kind: str = "auto"         # auto | report | forecast
    model: Optional[str] = None


class DecisionIn(BaseModel):
    decision: str              # approved | edited | rejected
    analyst: str = "SOC analyst"
    reason: str = ""
    edited: str = ""


class ModelIn(BaseModel):
    model: str


class EvalIn(BaseModel):
    mode: str = "gpt4o"


@app.get("/api/status")
def status():
    out = {"state": ENGINE.state, "error": ENGINE.error or ENGINE.key_problem(), "models": model_choices(),
           "as_of": SETTINGS.as_of.isoformat(), "busy": ENGINE.run_lock.locked()}
    if ENGINE.state == "ready":
        p = ENGINE.pipe
        out.update(engine=p.engine_info(), model=p.ctx.llm.model, kb=p.kb_counts(), cases=len(p.cases_in_store()),
                   oversight=p.feedback.oversight_stats(), usage=p.ctx.llm.usage())
    return out


@app.post("/api/model")
def set_model(body: ModelIn):
    pipe = ENGINE.require()
    if body.model not in model_choices():
        raise HTTPException(400, f"Unknown model {body.model}")
    with ENGINE.run_lock:
        pipe.ctx.llm.model = body.model
    return {"model": body.model}


@app.get("/api/samples")
def samples():
    return [{"name": p.name, "label": SAMPLE_LABELS.get(p.name, p.stem), "text": p.read_text(encoding="utf-8")}
            for p in sorted((SAMPLES_DIR / "new_reports").glob("*.md"))]


@app.post("/api/ask")
def ask(body: AskIn):
    if not body.text.strip() and body.kind != "forecast":
        raise HTTPException(400, "Empty request")
    run = start_run(body.kind if body.kind in ("report", "forecast") else "auto",
                    body.text.strip() or "Run the 30-day forecast", body.name, body.model)
    return {"run_id": run.id}


@app.get("/api/runs/{run_id}/stream")
def stream(run_id: str):
    run = ENGINE.runs.get(run_id)
    if not run:
        raise HTTPException(404, "Run not found (finished runs are in History)")

    def gen():
        i = 0
        while True:
            with run.cond:
                while i >= len(run.events):
                    if not run.cond.wait(timeout=15):
                        break
                new, i = run.events[i:], len(run.events)
            if not new:
                yield ": keep-alive\n\n"
                continue
            for e in new:
                yield f"data: {json.dumps(e, default=str)}\n\n"
                if e.get("type") == "end":
                    return

    return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})


@app.get("/api/runs/{run_id}")
def get_run(run_id: str):
    run = ENGINE.runs.get(run_id)
    if run and run.result:
        return run.result
    if run and run.status == "running":
        return JSONResponse({"run_id": run_id, "status": "running"}, status_code=202)
    path = HISTORY_DIR / f"{run_id}.json"
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))
    raise HTTPException(404, "Run not found")


@app.get("/api/history")
def history():
    out = []
    for p in sorted(HISTORY_DIR.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True) if HISTORY_DIR.exists() else []:
        try:
            r = json.loads(p.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            continue
        mr = r.get("my_read") or {}
        out.append({"run_id": r["run_id"], "kind": r["kind"], "title": r.get("title"), "created": r.get("created"),
                    "model": r.get("model"), "level": mr.get("level"), "verdict": mr.get("verdict") or r.get("answer"),
                    "seconds": r.get("seconds"), "tokens": (r.get("usage") or {}).get("total_tokens")})
    return out


# ---------------------------------------------------------------------- review queue
@app.get("/api/review")
def review():
    pipe = ENGINE.require()
    order = {"high": 0, "medium": 1, "low": 2}
    pending = sorted(pipe.feedback.items("pending"), key=lambda i: order.get(i.risk_level, 3))
    done = sorted([i for i in pipe.feedback.items() if i.status != "pending"],
                  key=lambda i: i.decided_at or i.created_at, reverse=True)
    return {"pending": S.plain(pending), "decided": S.plain(done), "stats": pipe.feedback.oversight_stats(),
            "max_override_rate": SETTINGS.max_override_rate}


@app.post("/api/review/{item_id}")
def decide(item_id: str, body: DecisionIn):
    pipe = ENGINE.require()
    if body.decision not in ("approved", "edited", "rejected"):
        raise HTTPException(400, "decision must be approved, edited or rejected")
    item = pipe.feedback.get_item(item_id)
    if not item:
        raise HTTPException(404, "Item not found")
    if body.decision == "edited" and (not body.edited.strip() or body.edited == item.content):
        raise HTTPException(400, "Change the text before saving an edit")
    if body.decision in ("edited", "rejected") and not body.reason:
        raise HTTPException(400, "A reason is required for edits and rejections")
    with ENGINE.run_lock:
        item, revision = pipe.apply_decision(item_id, body.decision, body.analyst or "SOC analyst", body.reason, body.edited)
    out = S.plain(item)
    # The automatic feedback loop: a rejected report comes back revised, so the UI can say so.
    out["revision"] = S.plain(revision) if revision else None
    return out


@app.get("/api/brief")
def brief():
    pipe = ENGINE.require()
    briefs = sorted([i for i in pipe.feedback.items() if i.kind == "brief"], key=lambda i: i.created_at, reverse=True)
    return S.plain(briefs[0]) if briefs else None


# ---------------------------------------------------------------------- knowledge base
@app.get("/api/kb/search")
def kb_search(q: str, incident_type: str = "any", severity: str = "any", since: str = "2024-01-01"):
    pipe = ENGINE.require()
    where: Dict = {"date_num": {"$gte": int(since.replace("-", ""))}}
    if incident_type != "any":
        where["incident_type"] = incident_type
    if severity != "any":
        where["severity"] = severity
    hits = pipe.store.query_langchain("incidents", q, k=8, where=where) if q.strip() else []
    notes = pipe.store.query("analyst_notes", q, k=3) if q.strip() else []
    return {"hits": [S.chunk(h) for h in hits], "notes": [S.chunk(n) for n in notes]}


@app.get("/api/kb/cases")
def kb_cases():
    return S.plain(ENGINE.require().cases_in_store())


@app.get("/api/kb/tot")
def kb_tot():
    nodes = ENGINE.require().store.all("tot_nodes")
    return sorted([S.plain(n.metadata) for n in nodes], key=lambda m: (str(m.get("run_id")), str(m.get("incident_type"))))


@app.get("/api/tickets/monthly")
def tickets_monthly():
    df = ENGINE.require().ctx.tickets
    counts = df.groupby(["month", "category"]).size().reset_index(name="tickets")
    totals = df.groupby("month").size()
    return {"months": sorted(df["month"].unique().tolist()), "types": INCIDENT_TYPES,
            "rows": [{"month": r.month, "type": r.category, "tickets": int(r.tickets),
                      "share": round(100 * r.tickets / totals[r.month], 1)} for r in counts.itertuples()]}


# ---------------------------------------------------------------------- evaluation
def _eval_file(name: str) -> Optional[Dict]:
    path = ROOT / "evaluation" / name / "metrics.json"
    if not path.exists():
        return None
    m = json.loads(path.read_text())
    report = path.parent / "evaluation_report.md"
    m["report_markdown"] = report.read_text() if report.exists() else ""
    return m


@app.get("/api/evaluation")
def evaluation():
    comp = ROOT / "evaluation" / "results_comparison.md"
    return {"gpt4o": _eval_file("results_gpt4o"), "rules": _eval_file("results"),
            "comparison": comp.read_text() if comp.exists() else None, "run": ENGINE.eval_state}


@app.post("/api/evaluation/run")
def evaluation_run(body: EvalIn):
    if body.mode not in ("rules", "gpt4o"):
        raise HTTPException(400, "mode must be rules or gpt4o")
    if ENGINE.eval_state["status"] == "running":
        raise HTTPException(409, "An evaluation is already running")
    ENGINE.eval_state = {"status": "running", "mode": body.mode, "log": "", "started": time.strftime("%H:%M:%S")}

    def work():
        out = subprocess.run([sys.executable, "-m", "evaluation.evaluate", "--mode", body.mode], cwd=ROOT,
                             capture_output=True, text=True)
        ENGINE.eval_state.update(status="done" if out.returncode == 0 else "error",
                                 log=(out.stdout if out.returncode == 0 else out.stderr)[-3000:])

    threading.Thread(target=work, daemon=True).start()
    return ENGINE.eval_state


# ---------------------------------------------------------------------- audit log
@app.get("/api/audit")
def audit(limit: int = 1500):
    pipe = ENGINE.require()
    rows = Tracer.read(RUNTIME_DIR / "traces.jsonl", limit)
    return {"events": rows[::-1], "overrides": pipe.feedback.data["overrides"]}


@app.post("/api/reset")
def reset():
    pipe = ENGINE.require()
    with ENGINE.run_lock:
        pipe.reset_runtime()
        pipe.bootstrap(force=True)
    return {"ok": True}


# ---------------------------------------------------------------------- React app
if (DIST / "assets").exists():
    app.mount("/assets", StaticFiles(directory=DIST / "assets"), name="assets")


@app.get("/{path:path}", include_in_schema=False)
def spa(path: str):
    if path.startswith("api/"):
        raise HTTPException(404)
    target = DIST / path
    if path and target.is_file():
        return FileResponse(target)
    index = DIST / "index.html"
    if index.exists():
        return FileResponse(index)
    return JSONResponse({"message": "The React app is not built. Run: cd frontend && npm install && npm run build"},
                        status_code=404)
