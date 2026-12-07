"""The analyst-facing layer of IRIS: plain-English requests, GPT-4o's "My read", and lookups.

Design (same split as the rest of IRIS): code gathers the evidence once and freezes
it into an evidence bundle; GPT-4o reasons and writes from that bundle only, with no
tools; guardrails in code check every point before anything is shown.

    route(text)            Intent router: a full incident report, a forecast question,
                           or a lookup question. A deterministic check catches reports
                           first; GPT-4o classifies everything else.
    lookup(question)       Lookup agent: retrieves from ChromaDB (incidents, playbooks,
                           ATT&CK, analyst lessons) and live ticket statistics, then
                           GPT-4o answers with a source on every point.
    my_read_report(...)    GPT-4o's verdict on a processed report.
    my_read_forecast(...)  GPT-4o's verdict on a forecast run.

Guardrails ("fail closed"): a point whose source is not in the evidence bundle, or
that contains a number not in the bundle, is removed and logged. If the verdict
itself is unsupported, or nothing survives, the card is withheld; IRIS never shows
a partial answer as if it were complete.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from . import tools as T
from .config import INCIDENT_TYPES
from .guardrails import numbers_in, screen_injection, unsupported_numbers, wrap_untrusted

REPORT_HINTS = re.compile(r"(incident id\s*:|post-incident review|^##\s*(summary|root cause|timeline))", re.I | re.M)

ROUTE_SYSTEM = (
    "[IRIS:ROUTE] You are the intent router of IRIS, an incident intelligence system for a SOC. "
    "Classify the analyst's request. Reply as JSON: {\"intent\": \"forecast\" | \"lookup\", "
    "\"incident_types\": [zero or more of " + ", ".join(INCIDENT_TYPES) + "]}. "
    "forecast = questions about trends, why counts changed, what to expect in the next 30 days, or the executive brief. "
    "lookup = anything else: past incidents, root causes, playbooks, ATT&CK techniques, lessons learned.")

LOOKUP_SYSTEM = (
    "[IRIS:LOOKUP] You are the Lookup agent of IRIS. Answer the analyst's question using ONLY the evidence "
    "bundle. Every point must name the id of the evidence item it comes from, exactly as written. Do not add "
    "numbers, names or advice that are not in the evidence. If the evidence does not answer the question, say so. "
    "Reply as JSON: {\"answer\": \"one or two sentences\", \"points\": [{\"text\": \"...\", \"source\": \"evidence id\"}]}.")

MY_READ_SYSTEM = (
    "[IRIS:MY_READ] You are the Reviewer agent of IRIS writing your read for the SOC analyst, who makes the "
    "final decision. Use ONLY the evidence bundle. Every point must name the id of the evidence item it comes "
    "from, exactly as written. Do not add numbers, names, threats or advice that are not in the evidence. "
    "Reply as JSON: {\"verdict\": \"short headline\", \"level\": \"escalate\" | \"monitor\" | \"routine\", "
    "\"summary\": \"2-3 plain sentences\", "
    "\"drivers\": [{\"text\": \"what drives the verdict\", \"source\": \"id\"}], "
    "\"considered\": [{\"text\": \"an option or explanation you weighed\", \"source\": \"id\"}], "
    "\"would_change\": [{\"text\": \"what new evidence would change the verdict\", \"source\": \"id\"}], "
    "\"assumptions\": [\"short assumptions\"]}.")


@dataclass
class Evidence:
    """The frozen evidence bundle: id -> text. GPT-4o sees only this."""

    items: Dict[str, str] = field(default_factory=dict)

    def add(self, key: str, text: str) -> None:
        if text:
            self.items[key] = " ".join(str(text).split())[:700]

    def prompt(self) -> str:
        return "EVIDENCE BUNDLE:\n" + "\n".join(f"[{k}] {v}" for k, v in self.items.items())

    def numbers(self) -> List[float]:
        return [n for v in self.items.values() for n in numbers_in(v)] + [n for k in self.items for n in numbers_in(k)]

    def as_list(self) -> List[Dict[str, str]]:
        return [{"id": k, "text": v} for k, v in self.items.items()]


class Assistant:
    def __init__(self, pipeline):
        self.pipe = pipeline
        self.ctx = pipeline.ctx

    # ------------------------------------------------------------------ helpers
    @property
    def llm(self):
        return self.ctx.llm

    def _log(self, action: str, detail: str, status: str = "ok") -> None:
        self.ctx.tracer.log("Assistant", action, detail, status=status)

    def _check_points(self, points, ev: Evidence, label: str) -> List[Dict[str, str]]:
        """Keep a point only if its source is in the bundle and its numbers are in the bundle."""
        allowed = ev.numbers()
        kept = []
        for p in points or []:
            if isinstance(p, str):
                p = {"text": p, "source": ""}
            text, src = str(p.get("text", "")).strip(), str(p.get("source", "")).strip().strip("[]")
            if not text:
                continue
            if src not in ev.items:
                self._log("guardrail_block", f"{label}: point dropped, source '{src}' is not in the evidence bundle",
                          status="blocked")
                continue
            bad = unsupported_numbers(text, allowed)
            if bad:
                self._log("guardrail_block", f"{label}: point dropped, numbers {bad} are not in the evidence", status="blocked")
                continue
            kept.append({"text": text, "source": src, "source_text": ev.items[src]})
        return kept

    # ------------------------------------------------------------------ router
    def route(self, text: str) -> Dict:
        """Deterministic check first (a full report), then GPT-4o for questions."""
        if REPORT_HINTS.search(text) or len(text.split()) > 120:
            self._log("route", "report (deterministic: report structure detected)")
            return {"intent": "report", "incident_types": [], "by": "code"}
        types = [t for t in INCIDENT_TYPES if t.replace("_", " ") in text.lower() or t in text.lower()]
        if screen_injection(text):
            self._log("route", "lookup (request contains instruction-like text; not sent to the router)", status="blocked")
            return {"intent": "lookup", "incident_types": types, "by": "code", "blocked": True}
        out = self.llm.complete_json(ROUTE_SYSTEM, wrap_untrusted(text), max_tokens=80) if self.llm.available else None
        intent = (out or {}).get("intent")
        if intent not in ("forecast", "lookup"):
            intent = "forecast" if re.search(r"\b(forecast|trend|why did|increase|rise|drop|next 30|brief)\b", text, re.I) else "lookup"
            by = "code (router output invalid)" if out else "code"
        else:
            by = "gpt-4o"
            types = [t for t in (out.get("incident_types") or []) if t in INCIDENT_TYPES] or types
        self._log("route", f"{intent} by {by}; types {types or 'all'}")
        return {"intent": intent, "incident_types": types, "by": by}

    # ------------------------------------------------------------------ lookup agent
    def lookup(self, question: str, on_event=None) -> Dict:
        emit = on_event or (lambda *a: None)
        ev = Evidence()
        store = self.ctx.store
        emit("Lookup", "running", "Retrieving incidents, playbooks, ATT&CK and analyst lessons (LangChain Chroma retriever)")
        for coll, k in (("incidents", 5), ("playbooks", 3), ("techniques", 3), ("analyst_notes", 2)):
            for h in store.query_langchain(coll, question, k=k):
                if h.score >= self.ctx.settings.min_similarity:
                    ev.add(h.chunk_id, h.text)
        month = T.prev_months(self.ctx.settings.as_of.strftime("%Y-%m"), 1)[0]
        for t in [t for t in INCIDENT_TYPES if t.replace("_", " ") in question.lower() or t in question.lower()]:
            s = self.ctx.sources.change_stats(t, month)
            ev.add(f"tool:ticket_stats({t},{month})",
                   f"{t}: {s['count']} tickets in {month}; 3-month average {s['baseline']}; change {s['count_change_pct']}%; "
                   f"share of all tickets {s['share_pct']}% vs {s['share_baseline_pct']}%")
        emit("Lookup", "done", f"Evidence bundle frozen: {len(ev.items)} items")
        if not ev.items:
            return {"kind": "lookup", "status": "no_evidence", "answer": "IRIS found no evidence for this question.",
                    "points": [], "evidence": []}
        if screen_injection(question):
            return {"kind": "lookup", "status": "withheld", "answer": "The question contains instruction-like text, "
                    "so it was not sent to GPT-4o.", "points": [], "evidence": ev.as_list()}
        emit("Lookup", "running", "GPT-4o is answering from the evidence bundle (no tools)")
        out = self.llm.complete_json(LOOKUP_SYSTEM, ev.prompt() + "\n\nQUESTION:\n" + wrap_untrusted(question), 700)
        if not out:
            return {"kind": "lookup", "status": "withheld", "answer": "GPT-4o did not answer; nothing is shown.",
                    "points": [], "evidence": ev.as_list()}
        points = self._check_points(out.get("points"), ev, "lookup")
        answer = str(out.get("answer", "")).strip()
        if unsupported_numbers(answer, ev.numbers()) or not points:
            self._log("guardrail_block", "lookup answer withheld (unsupported numbers or no supported points)", status="blocked")
            emit("Guardrail", "blocked", "Answer withheld: it was not supported by the evidence")
            return {"kind": "lookup", "status": "withheld", "answer": "The answer was withheld because it was not "
                    "supported by the evidence.", "points": [], "evidence": ev.as_list()}
        emit("Guardrail", "done", f"{len(points)} points checked against their sources")
        return {"kind": "lookup", "status": "ok", "answer": answer, "points": points, "evidence": ev.as_list()}

    # ------------------------------------------------------------------ My read
    def _my_read(self, ev: Evidence, task: str, emit) -> Dict:
        if not self.llm.available:
            return {"status": "unavailable", "reason": "GPT-4o is not configured"}
        emit("Reviewer", "running", "GPT-4o is writing its read from the frozen evidence bundle (no tools)")
        out = self.llm.complete_json(MY_READ_SYSTEM, ev.prompt() + "\n\nTASK:\n" + task, 900)
        if not out:
            emit("Guardrail", "blocked", "No read: GPT-4o did not return a valid answer")
            return {"status": "withheld", "reason": "GPT-4o did not return a valid answer", "evidence": ev.as_list()}
        allowed = ev.numbers()
        verdict, summary = str(out.get("verdict", "")).strip(), str(out.get("summary", "")).strip()
        drivers = self._check_points(out.get("drivers"), ev, "my_read.drivers")
        considered = self._check_points(out.get("considered"), ev, "my_read.considered")
        would_change = self._check_points(out.get("would_change"), ev, "my_read.would_change")
        assumptions = [a for a in (str(x).strip() for x in out.get("assumptions") or [])
                       if a and not unsupported_numbers(a, allowed)][:5]
        bad = unsupported_numbers(verdict + " " + summary, allowed)
        if bad or not verdict or not drivers:
            why = f"numbers {bad} are not in the evidence" if bad else "no decision driver was supported by the evidence"
            self._log("guardrail_block", f"My read withheld: {why}", status="blocked")
            emit("Guardrail", "blocked", f"My read withheld: {why}")
            return {"status": "withheld", "reason": why, "evidence": ev.as_list()}
        level = out.get("level") if out.get("level") in ("escalate", "monitor", "routine") else "monitor"
        emit("Guardrail", "done", f"My read checked: {len(drivers)} drivers, every source and number verified")
        self._log("my_read", f"{level}: {verdict}")
        return {"status": "ok", "verdict": verdict, "level": level, "summary": summary, "drivers": drivers,
                "considered": considered, "would_change": would_change, "assumptions": assumptions,
                "evidence": ev.as_list(), "model": self.llm.model}

    def report_evidence(self, r: Dict) -> Evidence:
        case, ev = r["case"], Evidence()
        ev.add("case", f"{case.case_id} {case.date}: {case.incident_type}, severity {case.severity}"
                       f"{' (' + case.severity_reason + ')' if case.severity_reason else ''}; business unit "
                       f"{case.business_unit}; techniques {', '.join(case.techniques) or 'none'}; "
                       f"affected assets {', '.join(case.affected_assets) or 'not stated'}")
        ev.add("report:summary", case.summary)
        ev.add("report:root_cause", case.root_cause)
        ev.add("report:actions", case.actions_taken)
        for tid in case.techniques:
            quotes = " / ".join(case.mapping_evidence.get(tid, []))
            ev.add(f"attack:{tid}", f"{tid} {self.ctx.kb.name(tid)}; evidence in report: \"{quotes}\"")
        for adv in case.related_advisories:
            ev.add(f"advisory:{adv}", f"Fresh threat advisory {adv} matches this case")
        if r.get("rag"):
            for h in r["rag"]["similar"]:
                ev.add(h.chunk_id, f"similar past incident {h.metadata.get('case_id')} ({h.metadata.get('date')}, "
                                   f"{h.metadata.get('incident_type')}): {h.text[:300]}")
            for rec in r["rag"]["recurring"]:
                ev.add(f"recurring:{rec['case_id']}", f"Recurring root cause shared with {rec['case_id']}: "
                                                      f"{', '.join(rec['shared_themes'])}")
            if r["rag"]["weak_evidence"]:
                ev.add("retrieval:weak", "No close past incident was found (weak evidence)")
        for it in r["items"]:
            ev.add(f"routing:{it.kind}", f"{it.title}: {it.status}; risk {it.risk_level}; "
                                         f"triggers {', '.join(it.triggers) or 'none'}")
        for f in case.flags:
            ev.add(f"flag:{len([k for k in ev.items if k.startswith('flag:')]) + 1}", f)
        return ev

    def my_read_report(self, r: Dict, on_event=None) -> Dict:
        emit = on_event or (lambda *a: None)
        case = r["case"]
        if case.status == "quarantined":
            return {"status": "withheld", "reason": "The report was held at the input guardrail, so it is not sent to GPT-4o."}
        return self._my_read(self.report_evidence(r), (
            "Give your read on this incident for the SOC analyst: how serious it is, whether it repeats an earlier "
            "incident, what drives that, which other readings you considered, what would change your read, and "
            "your assumptions."), emit)

    def forecast_evidence(self, fr: Dict) -> Evidence:
        ev = Evidence()
        ev.add("forecast:window", f"Forecast made on {self.ctx.settings.as_of} from tickets up to {fr['month']}")
        for f in fr["forecasts"]:
            ev.add(f"forecast:{f.incident_type}",
                   f"{f.incident_type}: {f.last_month_count} tickets last month vs 3-month average {f.baseline_count} "
                   f"({f.change_pct:+}%); expected {f.expected_count} in the next 30 days; P(above average) "
                   f"{f.p_increase:.2f}; escalation risk {f.escalation_risk}; decision {f.decision.replace('_', ' ')}; "
                   f"explanation: {f.explanation}; P(True) {f.p_true:.2f}")
            for b in f.branches:
                status = "selected" if b.key == f.explanation_key else (f"pruned at level {b.pruned_at}" if b.pruned_at else "kept")
                ev.add(f"tot:{f.incident_type}:{b.key}", f"{b.explanation}: score {b.score:.2f}, {status}"
                                                         f"{'; ' + b.thought if b.thought else ''}")
        return ev

    def my_read_forecast(self, fr: Dict, focus: Optional[List[str]] = None, on_event=None) -> Dict:
        emit = on_event or (lambda *a: None)
        ev = self.forecast_evidence(fr)
        focus_txt = f" Focus on: {', '.join(focus)}." if focus else ""
        return self._my_read(ev, ("Give your read on the 30-day outlook for the SOC analyst: which incident types "
                                  "need attention and why, which explanations were weighed, what would change your "
                                  "read, and your assumptions." + focus_txt), emit)
