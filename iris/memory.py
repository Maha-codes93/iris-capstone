"""Memory and the human-in-the-loop record.

Short-term memory (RunMemory) holds the current run's steps and tool results
and is discarded when the run ends.

Long-term memory is split in two:
  * the vector store (past incidents, playbooks, analyst notes) - see vector_store.py
  * this JSON store: review items and analyst decisions, the override log,
    past forecasts and their real outcomes (for calibration)
"""

from __future__ import annotations

import json
import threading
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

from .models import ReviewItem


def now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


@dataclass
class RunMemory:
    run_id: str
    steps: List[Dict[str, Any]] = field(default_factory=list)
    tool_results: Dict[str, Any] = field(default_factory=dict)

    def note(self, agent: str, thought: str, action: str = "", observation: str = "") -> None:
        self.steps.append({"agent": agent, "thought": thought, "action": action, "observation": observation})

    def clear(self) -> None:
        self.steps.clear()
        self.tool_results.clear()


class FeedbackStore:
    """JSON-backed store for review decisions, overrides and forecast outcomes."""

    def __init__(self, path: Optional[Path] = None):
        self.path = path
        self._lock = threading.Lock()
        self.data: Dict[str, Any] = {"review_items": {}, "overrides": [], "forecasts": [], "outcomes": []}
        if path and path.exists():
            self.data.update(json.loads(path.read_text(encoding="utf-8")))

    def _save(self) -> None:
        if self.path:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.path.write_text(json.dumps(self.data, indent=2, default=str), encoding="utf-8")

    # --- review queue -------------------------------------------------------------
    def add_item(self, item: ReviewItem) -> None:
        with self._lock:
            item.created_at = item.created_at or now()
            # A newer draft for the same case replaces an older pending one. The old copy is kept
            # (status "superseded") so the audit trail shows both.
            if item.related_case:
                for raw in self.data["review_items"].values():
                    if (raw["status"] == "pending" and raw["kind"] == item.kind
                            and raw.get("related_case") == item.related_case):
                        raw.update(status="superseded", reason=f"replaced by {item.item_id}", decided_at=now())
            self.data["review_items"][item.item_id] = asdict(item)
            self._save()

    def items(self, status: Optional[str] = None) -> List[ReviewItem]:
        out = [ReviewItem(**v) for v in self.data["review_items"].values()]
        return [i for i in out if status is None or i.status == status]

    def get_item(self, item_id: str) -> Optional[ReviewItem]:
        raw = self.data["review_items"].get(item_id)
        return ReviewItem(**raw) if raw else None

    def decide(self, item_id: str, decision: str, analyst: str, reason: str = "",
               edited_content: str = "") -> ReviewItem:
        if decision not in ("approved", "edited", "rejected"):
            raise ValueError("decision must be approved, edited or rejected")
        with self._lock:
            raw = self.data["review_items"].get(item_id)
            if raw is None:
                raise KeyError(item_id)
            raw.update(status=decision, analyst=analyst or "analyst", reason=reason,
                       edited_content=edited_content, decided_at=now())
            if decision in ("edited", "rejected"):
                # The override log from the design document: case, agent, P(True), reason.
                self.data["overrides"].append({
                    "item_id": item_id, "case": raw.get("related_case") or item_id, "kind": raw["kind"],
                    "agent": raw["agent"], "p_true": raw["p_true"], "decision": decision,
                    "reason": reason or "other", "analyst": raw["analyst"], "at": raw["decided_at"],
                })
            self._save()
            return ReviewItem(**raw)

    # --- forecasts and outcomes ---------------------------------------------------
    def add_forecast(self, record: Dict[str, Any]) -> None:
        with self._lock:
            self.data["forecasts"].append(record)
            self._save()

    def add_outcome(self, record: Dict[str, Any]) -> None:
        with self._lock:
            self.data["outcomes"].append(record)
            self._save()

    # --- monitoring numbers ---------------------------------------------------------
    def oversight_stats(self) -> Dict[str, Any]:
        items = [i for i in self.items() if i.status != "superseded"]
        decided = [i for i in items if i.status in ("approved", "edited", "rejected")]
        overridden = [i for i in decided if i.status in ("edited", "rejected")]
        routed = [i for i in items if i.status != "auto_approved"]
        return {
            "items": len(items),
            "pending": sum(i.status == "pending" for i in items),
            "auto_approved": sum(i.status == "auto_approved" for i in items),
            "escalation_rate": round(len(routed) / len(items), 3) if items else 0.0,
            "decided": len(decided),
            "override_rate": round(len(overridden) / len(decided), 3) if decided else 0.0,
        }
