"""Read-only MCP server for the IRIS live sources.

Design document: "Using MCP server to connect to ServiceDesk, MITRE ATT&CK knowledge
base and threat feeds" and "MCP server + ChromaDB: stores nodes, scores and pruned
branches so every agent sees the same thing".

The IRIS agents use this server through `iris.sources.MCPSources`. Any MCP host
(Claude Code, Claude Desktop, an IDE) can use it too. Every tool is read-only
(least privilege): nothing here can change tickets, cases or review decisions.

    ServiceDesk     ticket_stats, device_concentration, new_channel_share,
                    severity_profile, trend_slope, org_events
    MITRE ATT&CK    lookup_attack_technique
    Threat feeds    recent_advisories
    Knowledge       search_incidents, get_reasoning_tree   (ChromaDB, opened lazily)

Run:    python -m iris.mcp_server            (stdio transport)
Needs:  pip install "mcp>=1.12,<2"   (FastMCP moved in mcp 2.x)
"""

from __future__ import annotations

import logging
import sys
from datetime import date
from functools import lru_cache

logging.basicConfig(stream=sys.stderr, level=logging.WARNING)  # stdout is reserved for JSON-RPC

from mcp.server.fastmcp import FastMCP  # noqa: E402

from . import tools as T  # noqa: E402
from .data_loader import load_events, load_tickets  # noqa: E402
from .threat_intel import AttackKB, ThreatFeed  # noqa: E402

app = FastMCP(name="iris-incident-intel")


@lru_cache(maxsize=1)
def _tickets():
    return load_tickets()


@lru_cache(maxsize=1)
def _events():
    return load_events()


@lru_cache(maxsize=1)
def _kb():
    return AttackKB()


@lru_cache(maxsize=1)
def _feed():
    return ThreatFeed()


@lru_cache(maxsize=1)
def _store():
    """Open the persisted ChromaDB read-only-by-convention (only query methods are used)."""
    from .config import RUNTIME_DIR, SETTINGS
    from .embeddings import Embedder
    from .vector_store import make_store

    emb = Embedder(SETTINGS.embedding_backend, SETTINGS.openai_embedding_model)
    return make_store("chroma", emb, RUNTIME_DIR / f"chroma_{emb.slug}")


# --------------------------------------------------------------------------- ServiceDesk
@app.tool(description="ServiceDesk: ticket count, 3-month baseline, change %, and share of all tickets for an incident type and month (YYYY-MM).")
def ticket_stats(incident_type: str, month: str) -> dict:
    return T.change_stats(_tickets(), incident_type, month)


@app.tool(description="ServiceDesk: how many of a month's tickets of this type came from the single busiest device.")
def device_concentration(incident_type: str, month: str) -> dict:
    return T.device_concentration(_tickets(), incident_type, month)


@app.tool(description="ServiceDesk: share of a month's tickets of this type that arrived through reporting channels unseen in the previous 3 months.")
def new_channel_share(incident_type: str, month: str) -> dict:
    return T.new_channel_share(_tickets(), incident_type, month)


@app.tool(description="ServiceDesk: share of High/Critical tickets and severity-weighted volume, this month vs the 3-month baseline.")
def severity_profile(incident_type: str, month: str) -> dict:
    return T.severity_profile(_tickets(), incident_type, month)


@app.tool(description="ServiceDesk: least-squares trend (tickets per month) over the last 4 months ending at month.")
def trend_slope(incident_type: str, month: str) -> float:
    return T.trend_slope(_tickets(), incident_type, month)


@app.tool(description="Organisation events (awareness campaigns, channel launches, tool rollouts) near a month.")
def org_events(month: str, kinds: list[str], days_before: int = 60) -> list[dict]:
    return T.events_near(_events(), month, kinds, days_before)


# --------------------------------------------------------------------------- MITRE ATT&CK
@app.tool(description="Look up a MITRE ATT&CK Enterprise technique by ID (for example T1133) in the official list.")
def lookup_attack_technique(technique_id: str) -> dict:
    kb = _kb()
    if not kb.is_valid(technique_id):
        return {"technique_id": technique_id, "valid": False}
    return {"technique_id": technique_id, "valid": True, "name": kb.name(technique_id),
            "tactic": kb.tactic(technique_id), "summary": kb.summary(technique_id)}


# --------------------------------------------------------------------------- threat feeds
@app.tool(description="Threat advisories published in the 90 days before as_of (YYYY-MM-DD) that match ATT&CK techniques, or the incident type if no technique is given.")
def recent_advisories(as_of: str, techniques: list[str] | None = None, incident_type: str = "") -> list[dict]:
    return _feed().related(date.fromisoformat(as_of), techniques or [], incident_type)


# --------------------------------------------------------------------------- knowledge (ChromaDB)
@app.tool(description="Semantic search over past incident cases in ChromaDB. Optional filters: incident_type, since (YYYY-MM-DD).")
def search_incidents(query: str, incident_type: str = "", since: str = "", k: int = 5) -> list[dict]:
    from .vector_store import date_num

    where = {"section": "case"}
    if incident_type:
        where["incident_type"] = incident_type
    if since:
        where["date_num"] = {"$gte": date_num(since)}
    hits = _store().query("incidents", query, k=min(k, 10), where=where)
    return [{"chunk_id": h.chunk_id, "score": round(h.score, 3), **h.metadata} for h in hits]


@app.tool(description="Tree-of-Thoughts nodes (explanations, scores, pruned branches) stored for an incident type, latest run first.")
def get_reasoning_tree(incident_type: str) -> list[dict]:
    nodes = _store().all("tot_nodes", where={"incident_type": incident_type})
    nodes.sort(key=lambda n: (n.metadata.get("created", ""), n.metadata.get("level", 0)), reverse=True)
    return [{"node_id": n.chunk_id, "text": n.text, **n.metadata} for n in nodes[:40]]


def main() -> None:
    try:
        app.run()
    except (BrokenPipeError, EOFError):
        sys.exit(0)


if __name__ == "__main__":
    main()
