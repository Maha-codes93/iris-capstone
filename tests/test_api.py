"""Tests for the web API (FastAPI): live trace, GPT-4o "My read", lookups, guardrails, review queue.

They run against tests/fake_openai/server.py (a local fake GPT-4o with SIMULATED answers),
so they check the wiring and the fail-closed guardrails, not GPT-4o's quality.
"""

import json
import os
from pathlib import Path

import pytest

from fake_openai.server import start

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def client(tmp_path_factory):
    srv, url = start()
    old = {k: os.environ.get(k) for k in ("OPENAI_BASE_URL", "OPENAI_API_KEY")}
    os.environ.update(OPENAI_BASE_URL=url, OPENAI_API_KEY="test-key")
    from fastapi.testclient import TestClient

    import api.server as server
    from api.taps import install_taps
    from iris.assistant import Assistant
    from iris.config import Settings
    from iris.orchestrator import IRISPipeline

    tmp = tmp_path_factory.mktemp("api")
    server.HISTORY_DIR = tmp / "history"
    server.RUNTIME_DIR = tmp
    pipe = IRISPipeline(runtime_dir=tmp, backend="memory", settings=Settings(), use_mcp=False)
    install_taps(pipe)
    pipe.bootstrap()
    server.ENGINE.pipe, server.ENGINE.assistant, server.ENGINE.state = pipe, Assistant(pipe), "ready"
    with TestClient(server.app) as c:
        yield c
    pipe.close()
    srv.shutdown()
    for k, v in old.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


def report(name):
    return (ROOT / "samples" / "new_reports" / name).read_text(encoding="utf-8")


def run(client, **body):
    """Start a run, read its live stream to the end, return (events, result)."""
    rid = client.post("/api/ask", json=body).json()["run_id"]
    events = []
    with client.stream("GET", f"/api/runs/{rid}/stream") as s:
        for line in s.iter_lines():
            if line.startswith("data:"):
                e = json.loads(line[5:])
                events.append(e)
                if e["type"] == "end":
                    break
    return events, client.get(f"/api/runs/{rid}").json()


def test_status_ready_with_engine_details(client):
    s = client.get("/api/status").json()
    assert s["state"] == "ready" and s["engine"]["Mode"] == "GPT-4o"
    assert s["models"][0] == "gpt-4o"


def test_without_a_key_the_app_asks_for_one(monkeypatch):
    import api.server as server

    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    eng = server.Engine()
    eng.start()
    assert eng.state == "needs_key" and "OPENAI_API_KEY" in eng.key_problem()


def test_report_run_streams_trace_and_cited_my_read(client):
    events, r = run(client, text=report("IR-2026-041.md"), name="IR-2026-041.md")
    kinds = {e["type"] for e in events}
    assert {"step", "tool", "llm", "end"} <= kinds
    assert any(e["type"] == "tool" and e["name"] == "lookup_attack_technique" for e in events)
    assert any(e["type"] == "tool" and e["via"].startswith("CrewAI") for e in events)  # GPT-4o agent chose a tool
    assert r["kind"] == "report" and r["route"]["by"] == "code"
    assert r["case"]["engine"] == "gpt-4o" and r["degraded"] == []
    mr = r["my_read"]
    assert mr["status"] == "ok" and mr["drivers"]
    ids = {e["id"] for e in mr["evidence"]}
    assert all(p["source"] in ids for p in mr["drivers"] + mr["considered"] + mr["would_change"])
    assert client.get("/api/history").json()[0]["run_id"] == r["run_id"]


def test_my_read_with_unknown_source_or_invented_number_is_withheld(client):
    _, r = run(client, text=report("IR-2026-042.md").replace("## Summary\n", "## Summary\nMOCK:BADSOURCE "),
               name="IR-2026-042.md")
    assert r["my_read"]["status"] == "withheld"
    assert any("not in the evidence bundle" in b for b in r["guardrail_blocks"])
    _, r = run(client, text=report("IR-2026-042.md").replace("## Summary\n", "## Summary\nMOCK:INVENT "),
               name="IR-2026-042.md")
    assert r["my_read"]["status"] == "withheld" and "999" in r["my_read"]["reason"]


def test_injected_report_is_never_sent_to_gpt4o(client):
    events, r = run(client, text=report("IR-2026-043.md"), name="IR-2026-043.md")
    assert r["case"]["status"] == "quarantined"
    assert r["my_read"]["status"] == "withheld"
    assert not any(e["type"] == "llm" for e in events)


def test_question_is_routed_and_answered_with_sources(client):
    _, r = run(client, text="Have we had VPN logins without MFA before?")
    assert r["kind"] == "lookup" and r["route"]["by"] == "gpt-4o"
    assert r["status"] == "ok" and r["points"]
    ids = {e["id"] for e in r["evidence"]}
    assert all(p["source"] in ids for p in r["points"])
    _, bad = run(client, text="Have we had VPN logins without MFA before? MOCK:BADSOURCE")
    assert bad["status"] == "withheld" and bad["points"] == []


def test_forecast_run_has_tree_and_read(client):
    events, r = run(client, text="Why did phishing increase last month?")
    assert r["kind"] == "forecast" and "phishing" in r["focus"]
    assert r["my_read"]["status"] == "ok"
    malware = next(f for f in r["forecasts"] if f["incident_type"] == "malware")
    assert malware["branches"] and malware["p_true_source"] == "gpt-4o"
    assert any(e["type"] == "tool" and e["name"] == "ticket_stats" for e in events)


def test_review_queue_requires_reason_for_edits(client):
    items = client.get("/api/review").json()["pending"]
    it = items[0]
    assert client.post(f"/api/review/{it['item_id']}", json={"decision": "edited", "edited": "changed"}).status_code == 400
    ok = client.post(f"/api/review/{it['item_id']}", json={"decision": "approved", "analyst": "Tester"}).json()
    assert ok["status"] == "approved" and ok["analyst"] == "Tester"
    briefs = [i for i in client.get("/api/review").json()["pending"] if i["kind"] == "brief"]
    assert len(briefs) <= 1        # a newer brief supersedes the older pending one


def test_unknown_model_is_rejected(client):
    assert client.post("/api/model", json={"model": "not-a-model"}).status_code == 400
