"""Turn pipeline results (dataclasses) into JSON for the React UI and the History files."""

from __future__ import annotations

from dataclasses import asdict, is_dataclass
from typing import Any, Dict


def plain(obj: Any) -> Any:
    if is_dataclass(obj):
        return {k: plain(v) for k, v in asdict(obj).items()}
    if isinstance(obj, dict):
        return {str(k): plain(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple, set)):
        return [plain(v) for v in obj]
    if isinstance(obj, float):
        return round(obj, 4)
    if hasattr(obj, "isoformat"):
        return obj.isoformat()
    if isinstance(obj, (str, int, bool)) or obj is None:
        return obj
    return str(obj)


def chunk(c) -> Dict:
    return {"id": c.chunk_id, "score": round(float(c.score), 3), "text": c.text, "metadata": plain(c.metadata)}


def report_result(pipe, r: Dict) -> Dict:
    case = r["case"]
    kb = pipe.ctx.kb
    techniques = [{"id": t, "name": kb.name(t), "tactic": kb.tactic(t), "evidence": case.mapping_evidence.get(t, [])}
                  for t in case.techniques]
    rag = r.get("rag")
    pir = r.get("pir")
    return {
        "case": plain(case),
        "case_markdown": pipe._case_markdown(case),
        "techniques": techniques,
        "similar": [chunk(h) for h in rag["similar"]] if rag else [],
        "recurring": plain(rag["recurring"]) if rag else [],
        "weak_evidence": bool(rag and rag["weak_evidence"]),
        "pir": {"markdown": pir["markdown"], "narrative": pir.get("narrative"),
                "claims": plain(pir["claims"])} if pir else None,
        "loops": r.get("loops", 0),
        "items": plain(r["items"]),
        "crew_notes": plain(r.get("crew_notes", {})),
    }


def forecast_result(pipe, fr: Dict) -> Dict:
    return {
        "month": fr["month"],
        "forecasts": [dict(plain(f), markdown=pipe.forecast_markdown(f)) for f in fr["forecasts"]],
        "brief": fr["brief"]["markdown"],
        "items": plain(fr["items"]),
        "crew_notes": plain(fr.get("crew_notes", {})),
    }
