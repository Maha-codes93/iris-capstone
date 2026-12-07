"""Live sources the agents read: ServiceDesk tickets, MITRE ATT&CK and threat feeds.

Design document: "MCP server to connect to ServiceDesk, MITRE ATT&CK knowledge base
and threat feeds"; live feeds are looked up, not embedded.

* `MCPSources`    - the default. Starts the read-only IRIS MCP server
                    (`python -m iris.mcp_server`) once, keeps one stdio session open,
                    and calls its tools. If a call fails, it answers from the direct
                    source and counts a fallback (reported in the efficiency metrics).
* `DirectSources` - the same answers computed in-process (tests, or IRIS_USE_MCP=0).

Both expose the same methods, so agent code does not change.
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import threading
from datetime import date
from typing import Any, Dict, List

from . import tools as T
from .config import ROOT


class DirectSources:
    kind = "direct"

    def __init__(self, tickets, events, feed, kb):
        self.tickets, self.events, self.feed, self.kb = tickets, events, feed, kb
        self.calls = 0
        self.fallbacks = 0

    # --- ServiceDesk ---------------------------------------------------------------
    def change_stats(self, incident_type: str, month: str) -> Dict:
        self.calls += 1
        return T.change_stats(self.tickets, incident_type, month)

    def device_concentration(self, incident_type: str, month: str) -> Dict:
        self.calls += 1
        return T.device_concentration(self.tickets, incident_type, month)

    def new_channel_share(self, incident_type: str, month: str) -> Dict:
        self.calls += 1
        return T.new_channel_share(self.tickets, incident_type, month)

    def severity_profile(self, incident_type: str, month: str) -> Dict:
        self.calls += 1
        return T.severity_profile(self.tickets, incident_type, month)

    def trend_slope(self, incident_type: str, month: str) -> float:
        self.calls += 1
        return T.trend_slope(self.tickets, incident_type, month)

    def org_events(self, month: str, kinds: List[str], days_before: int = 60) -> List[Dict]:
        self.calls += 1
        return T.events_near(self.events, month, kinds, days_before)

    # --- MITRE ATT&CK ---------------------------------------------------------------
    def attack_lookup(self, technique_id: str) -> Dict:
        self.calls += 1
        if not self.kb.is_valid(technique_id):
            return {"technique_id": technique_id, "valid": False}
        return {"technique_id": technique_id, "valid": True, "name": self.kb.name(technique_id),
                "tactic": self.kb.tactic(technique_id), "summary": self.kb.summary(technique_id)}

    # --- Threat feeds ---------------------------------------------------------------
    def recent_advisories(self, as_of: date, techniques: List[str] = (), incident_type: str = "") -> List[Dict]:
        self.calls += 1
        return self.feed.related(as_of, list(techniques), incident_type)

    def close(self) -> None:
        pass


class _MCPSession:
    """One long-lived stdio MCP session on a background event loop."""

    def __init__(self, env: Dict[str, str]):
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        self._params = StdioServerParameters(command=sys.executable, args=["-m", "iris.mcp_server"],
                                             env=env, cwd=str(ROOT))
        self._client_cls, self._stdio = ClientSession, stdio_client
        self._loop = asyncio.new_event_loop()
        self._ready = threading.Event()
        self._error: Exception | None = None
        self._thread = threading.Thread(target=self._loop.run_forever, daemon=True, name="iris-mcp")
        self._thread.start()
        self._main = asyncio.run_coroutine_threadsafe(self._run(), self._loop)
        if not self._ready.wait(timeout=90):
            raise TimeoutError("MCP server did not start within 90 s")
        if self._error:
            raise self._error

    async def _run(self):
        self._stop = asyncio.Event()
        try:
            async with self._stdio(self._params) as (read, write):
                async with self._client_cls(read, write) as session:
                    await session.initialize()
                    self.session = session
                    tools = await session.list_tools()
                    self.tool_names = [t.name for t in tools.tools]
                    self._ready.set()
                    await self._stop.wait()
        except Exception as exc:  # noqa: BLE001
            self._error = exc
            self._ready.set()

    def call(self, name: str, args: Dict[str, Any], timeout: float = 60) -> Any:
        fut = asyncio.run_coroutine_threadsafe(self.session.call_tool(name, args), self._loop)
        res = fut.result(timeout=timeout)
        if res.isError:
            raise RuntimeError(res.content[0].text if res.content else f"MCP tool {name} failed")
        data = res.structuredContent
        if data is None:
            data = json.loads(res.content[0].text) if res.content else None
        if isinstance(data, dict) and set(data) == {"result"}:
            data = data["result"]
        return data

    def close(self) -> None:
        if getattr(self, "_stop", None) is not None:
            self._loop.call_soon_threadsafe(self._stop.set)
            try:
                self._main.result(timeout=10)
            except Exception:  # noqa: BLE001
                pass
        self._loop.call_soon_threadsafe(self._loop.stop)


class MCPSources(DirectSources):
    """Same interface as DirectSources, but every lookup goes through the MCP server."""

    kind = "mcp"

    def __init__(self, tickets, events, feed, kb, env: Dict[str, str] | None = None):
        super().__init__(tickets, events, feed, kb)
        self.session = _MCPSession(env or dict(os.environ))
        self.tool_names = self.session.tool_names

    def _call(self, name: str, args: Dict, direct):
        self.calls += 1
        try:
            return self.session.call(name, args)
        except Exception:  # noqa: BLE001 - answer from the direct source instead
            self.fallbacks += 1
            self.calls -= 1
            return direct()

    def change_stats(self, incident_type, month):
        return self._call("ticket_stats", {"incident_type": incident_type, "month": month},
                          lambda: DirectSources.change_stats(self, incident_type, month))

    def device_concentration(self, incident_type, month):
        return self._call("device_concentration", {"incident_type": incident_type, "month": month},
                          lambda: DirectSources.device_concentration(self, incident_type, month))

    def new_channel_share(self, incident_type, month):
        return self._call("new_channel_share", {"incident_type": incident_type, "month": month},
                          lambda: DirectSources.new_channel_share(self, incident_type, month))

    def severity_profile(self, incident_type, month):
        return self._call("severity_profile", {"incident_type": incident_type, "month": month},
                          lambda: DirectSources.severity_profile(self, incident_type, month))

    def trend_slope(self, incident_type, month):
        return self._call("trend_slope", {"incident_type": incident_type, "month": month},
                          lambda: DirectSources.trend_slope(self, incident_type, month))

    def org_events(self, month, kinds, days_before=60):
        return self._call("org_events", {"month": month, "kinds": list(kinds), "days_before": days_before},
                          lambda: DirectSources.org_events(self, month, kinds, days_before))

    def attack_lookup(self, technique_id):
        return self._call("lookup_attack_technique", {"technique_id": technique_id},
                          lambda: DirectSources.attack_lookup(self, technique_id))

    def recent_advisories(self, as_of, techniques=(), incident_type=""):
        return self._call("recent_advisories", {"as_of": as_of.isoformat(), "techniques": list(techniques),
                                                "incident_type": incident_type},
                          lambda: DirectSources.recent_advisories(self, as_of, techniques, incident_type))

    def close(self) -> None:
        self.session.close()
