"""Tests for the GPT-4o engine (CrewAI + LangChain + OpenAI embeddings + MCP).

They run against tests/fake_openai/server.py, a local fake GPT-4o with deterministic,
SIMULATED answers, so they check the wiring and the guardrails, not GPT-4o's quality.
"""

import os
from pathlib import Path

import pytest

from fake_openai.server import start

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def gpt():
    srv, url = start()
    old = {k: os.environ.get(k) for k in ("OPENAI_BASE_URL", "OPENAI_API_KEY")}
    os.environ.update(OPENAI_BASE_URL=url, OPENAI_API_KEY="test-key")
    from iris.config import Settings
    from iris.orchestrator import IRISPipeline

    settings = Settings()
    assert settings.mode == "gpt4o"
    p = IRISPipeline(runtime_dir=None, backend="memory", settings=settings, use_mcp=False)
    p.bootstrap()
    yield p
    p.close()
    srv.shutdown()
    for k, v in old.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v


def report(name):
    return (ROOT / "samples" / "new_reports" / name).read_text(encoding="utf-8")


def test_engine_reports_gpt4o_crewai_langchain(gpt):
    info = gpt.engine_info()
    assert info["Mode"] == "GPT-4o"
    assert info["Orchestration"].startswith("CrewAI")
    assert "LangChain" in info["Tree of Thoughts"]
    assert info["Embeddings"] == "openai:text-embedding-3-small"


def test_crewai_runs_every_step_through_tools(gpt):
    before = gpt.crew_fallbacks
    r = gpt.process_report(report("IR-2026-041.md"), "IR-2026-041.md")
    assert r["case"].engine == "gpt-4o"
    assert set(r["crew_notes"]) == {"Ingestion", "Forecaster", "Reviewer"}
    assert gpt.crew_fallbacks == before          # no step had to be done by the orchestrator
    assert all(c.status == "verified" for c in r["pir"]["claims"])
    assert r["pir"]["narrative"]                 # GPT-4o narrative survived the number check


def test_invalid_attack_id_and_unsupported_quote_are_discarded(gpt):
    text = report("IR-2026-042.md").replace("## Summary\n", "## Summary\nMOCK:INVALID_ID MOCK:FAKE_QUOTE ")
    case = gpt.ingestion.run(text, "IR-2026-042.md", index=False)
    assert "T9999" not in case.techniques and "T1059.001" not in case.techniques
    assert any("not in the official ATT&CK list" in f for f in case.flags)
    assert any("without a supporting quote" in f for f in case.flags)


def test_injected_report_never_reaches_gpt4o(gpt):
    calls = gpt.ctx.llm.calls
    case = gpt.ingestion.run(report("IR-2026-043.md"), "IR-2026-043.md")
    assert case.status == "quarantined" and case.engine == "rules"
    assert gpt.ctx.llm.calls == calls


def test_gpt4o_outage_falls_back_to_rules(gpt):
    text = report("IR-2026-042.md").replace("## Summary\n", "## Summary\nMOCK:FAIL ")
    case = gpt.ingestion.run(text, "IR-2026-042.md", index=False)
    assert case.engine == "rules (fallback)"
    assert any("rules fallback" in f for f in case.flags)
    assert case.incident_type == "phishing"


def test_generated_text_with_invented_numbers_is_dropped(gpt):
    out = gpt.reviewer._narrative("[IRIS:NARRATIVE]", "Summarise.", ["Phishing had 32 tickets. MOCK:INVENT"])
    assert out is None
    assert gpt.reviewer._narrative("[IRIS:NARRATIVE]", "Summarise.", ["Phishing had 32 tickets."])


def test_tree_of_thoughts_uses_gpt4o_thoughts_and_p_true(gpt):
    f = {x.incident_type: x for x in gpt.forecaster.forecast("2026-11", ["malware"])}["malware"]
    assert f.engine == "gpt-4o" and f.explanation_key == "single_source"
    assert f.p_true_source == "gpt-4o" and abs(f.p_true - 0.8) < 0.01   # read from the model's logprobs
    assert all(b.thought for b in f.branches)
    assert f.calls_used <= gpt.settings.tot_max_calls
    nodes = gpt.store.all("tot_nodes", where={"incident_type": "malware"})
    assert {n.metadata["status"] for n in nodes} >= {"selected", "pruned_level_1"}


def test_langchain_retriever_matches_direct_query():
    from iris.embeddings import Embedder
    from iris.models import Chunk
    from iris.vector_store import make_store

    s = make_store("chroma", Embedder("local"))
    s.add("incidents", [Chunk("a", "VPN contractor login without MFA", {"date_num": 20260101}),
                        Chunk("b", "phishing email fake login page", {"date_num": 20240101})])
    direct = [(c.chunk_id, round(c.score, 4)) for c in s.query("incidents", "contractor VPN", 2)]
    via_lc = [(c.chunk_id, round(c.score, 4)) for c in s.query_langchain("incidents", "contractor VPN", 2)]
    assert direct == via_lc
    assert [c.chunk_id for c in s.query_langchain("incidents", "login", 2, where={"date_num": {"$gte": 20250101}})] == ["a"]


def test_mcp_server_answers_like_the_direct_source():
    from datetime import date

    from iris.data_loader import load_events, load_tickets
    from iris.sources import DirectSources, MCPSources
    from iris.threat_intel import AttackKB, ThreatFeed

    args = (load_tickets(), load_events(), ThreatFeed(), AttackKB())
    mcp, direct = MCPSources(*args), DirectSources(*args)
    try:
        assert "ticket_stats" in mcp.tool_names and "get_reasoning_tree" in mcp.tool_names
        assert mcp.change_stats("phishing", "2026-11") == direct.change_stats("phishing", "2026-11")
        assert mcp.attack_lookup("T1133") == direct.attack_lookup("T1133")
        assert mcp.recent_advisories(date(2026, 12, 1), ["T1133"]) == direct.recent_advisories(date(2026, 12, 1), ["T1133"])
        assert mcp.fallbacks == 0
    finally:
        mcp.close()
