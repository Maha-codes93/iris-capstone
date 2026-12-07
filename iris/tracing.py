"""Logging and tracing: one JSON line per agent step, tool call and guardrail decision.

The UI's Audit log page reads this file, and it doubles as the audit trail the
design document asks for (compliance records must show how a draft was made).
"""

from __future__ import annotations

import json
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional


class Tracer:
    def __init__(self, path: Optional[Path] = None, on_event: Optional[Callable[[Dict], None]] = None):
        self.path = path
        self.on_event = on_event
        self.events: List[Dict[str, Any]] = []
        self.run_id = uuid.uuid4().hex[:8]

    def new_run(self) -> str:
        self.run_id = uuid.uuid4().hex[:8]
        return self.run_id

    def log(self, agent: str, action: str, detail: str = "", status: str = "ok", ms: float = 0.0, **extra) -> Dict:
        event = {
            "ts": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S"),
            "run_id": self.run_id, "agent": agent, "action": action,
            "detail": detail[:500], "status": status, "ms": round(ms, 1), **extra,
        }
        self.events.append(event)
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with open(self.path, "a", encoding="utf-8") as f:
                f.write(json.dumps(event, default=str) + "\n")
        if self.on_event:
            self.on_event(event)
        return event

    @contextmanager
    def span(self, agent: str, action: str, detail: str = ""):
        start = time.perf_counter()
        holder = {"status": "ok", "detail": detail}
        try:
            yield holder
        except Exception as exc:
            holder["status"] = "error"
            holder["detail"] = f"{detail} | {type(exc).__name__}: {exc}"
            raise
        finally:
            self.log(agent, action, holder["detail"], holder["status"], (time.perf_counter() - start) * 1000)

    @staticmethod
    def read(path: Path, limit: int = 2000) -> List[Dict[str, Any]]:
        if not path or not path.exists():
            return []
        lines = path.read_text(encoding="utf-8").splitlines()[-limit:]
        return [json.loads(line) for line in lines if line.strip()]
