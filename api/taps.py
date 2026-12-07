"""Live trace taps: report every tool call, retrieval and GPT-4o call while a run is in progress.

The taps wrap the pipeline's live sources (MCP tools), the vector store (ChromaDB
retrieval) and the OpenAI client. They only observe: arguments and results pass
through unchanged. The React app shows the events as the run's live trace.
"""

from __future__ import annotations

import json
import re
import threading
import time
from typing import Callable, Dict, Optional

SOURCE_METHODS = ("change_stats", "device_concentration", "new_channel_share", "severity_profile", "trend_slope",
                  "org_events", "attack_lookup", "recent_advisories")
MCP_NAMES = {"change_stats": "ticket_stats", "attack_lookup": "lookup_attack_technique"}


def _short(obj, n: int = 400) -> str:
    try:
        text = json.dumps(obj, default=str)
    except (TypeError, ValueError):
        text = str(obj)
    return text if len(text) <= n else text[:n] + "..."


class Taps:
    def __init__(self):
        self.listener: Optional[Callable[[Dict], None]] = None
        self._local = threading.local()

    def emit(self, event: Dict) -> None:
        if self.listener:
            try:
                self.listener(event)
            except Exception:  # noqa: BLE001 - the trace must never break a run
                pass

    def nested(self) -> bool:
        return getattr(self._local, "depth", 0) > 0

    def enter(self):
        self._local.depth = getattr(self._local, "depth", 0) + 1

    def leave(self):
        self._local.depth -= 1


class SourcesTap:
    """Proxy around DirectSources / MCPSources."""

    def __init__(self, inner, taps: Taps):
        self._inner, self._taps = inner, taps

    def __getattr__(self, name):
        attr = getattr(self._inner, name)
        if name not in SOURCE_METHODS or not callable(attr):
            return attr

        def wrapped(*args, **kwargs):
            start = time.perf_counter()
            fb_before = getattr(self._inner, "fallbacks", 0)
            result = attr(*args, **kwargs)
            via = "mcp" if getattr(self._inner, "kind", "") == "mcp" else "direct"
            if getattr(self._inner, "fallbacks", 0) > fb_before:
                via = "direct (MCP fallback)"
            self._taps.emit({"type": "tool", "name": MCP_NAMES.get(name, name), "via": via,
                             "args": _short([*args, kwargs] if kwargs else list(args), 200),
                             "result": _short(result), "ms": round((time.perf_counter() - start) * 1000, 1)})
            return result

        return wrapped


def install_taps(pipe) -> Taps:
    taps = Taps()
    pipe.taps = taps
    pipe.ctx.sources = SourcesTap(pipe.ctx.sources, taps)

    store = pipe.store
    for method in ("query", "query_langchain"):
        original = getattr(store, method)

        def make(orig, label):
            def wrapped(collection, text, k=5, where=None):
                if taps.nested():
                    return orig(collection, text, k=k, where=where)
                taps.enter()
                start = time.perf_counter()
                try:
                    hits = orig(collection, text, k=k, where=where)
                finally:
                    taps.leave()
                taps.emit({"type": "tool", "name": f"chroma.{collection}", "via": label,
                           "args": _short({"query": text[:120], "k": k, "where": where}, 240),
                           "result": _short([f"{h.chunk_id} ({h.score:.2f})" for h in hits]),
                           "ms": round((time.perf_counter() - start) * 1000, 1)})
                return hits
            return wrapped

        setattr(store, method, make(original, "LangChain retriever" if method == "query_langchain" else "ChromaDB"))

    _tap_crew_tools(taps)

    llm = pipe.ctx.llm
    original_create = llm._create

    def create(**kwargs):
        start = time.perf_counter()
        system = next((m.get("content", "") for m in kwargs.get("messages", []) if m.get("role") == "system"), "")
        marker = re.search(r"\[IRIS:(\w+)\]", system or "")
        resp = original_create(**kwargs)
        u = getattr(resp, "usage", None)
        taps.emit({"type": "llm", "purpose": (marker.group(1).lower() if marker else "chat"), "model": llm.model,
                   "tokens": getattr(u, "total_tokens", 0), "ms": round((time.perf_counter() - start) * 1000, 1)})
        return resp

    llm._create = create
    return taps


_CREW_TAPPED = False


def _tap_crew_tools(taps: Taps) -> None:
    """Show each tool call a CrewAI agent decides to make (GPT-4o picked the tool)."""
    global _CREW_TAPPED
    try:
        from iris import crew
    except Exception:  # noqa: BLE001 - CrewAI not installed: nothing to tap
        return
    if _CREW_TAPPED:
        crew._TAPS = taps
        return
    crew._TAPS = taps
    for cls in crew._IRISTool.__subclasses__():
        original = cls._run

        def make(orig, name):
            def _run(self, *args, **kwargs):
                start = time.perf_counter()
                t = getattr(crew, "_TAPS", None)
                if t:
                    t.emit({"type": "step", "agent": "CrewAI", "state": "running",
                            "message": f"GPT-4o agent called the tool {name}"})
                out = orig(self, *args, **kwargs)
                if t:
                    t.emit({"type": "tool", "name": name, "via": "CrewAI agent (GPT-4o chose this tool)",
                            "args": _short(kwargs or list(args), 200), "result": _short(out),
                            "ms": round((time.perf_counter() - start) * 1000, 1)})
                return out
            return _run

        cls._run = make(original, cls.model_fields["name"].default)
    _CREW_TAPPED = True
