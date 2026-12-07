"""Orchestrator: hybrid coordination from the design document.

    CrewAI (sequential, event-triggered tasks)
        report uploaded -> Ingestion task -> Forecaster task (similar incidents)
                        -> Reviewer task (draft PIR) -> route to analyst
        analyst asks for a forecast -> Forecaster task (Tree of Thoughts, LangChain)
                        -> Reviewer task (executive brief) -> route to analyst
    feedback loop
        Reviewer rejections go back to the agent that made the claim (max 2 loops)
    human in the loop
        analyst approves / edits / rejects in the Review queue; approved lessons are
        written to long-term memory and retrieved in later incidents

Engine selection: with OPENAI_API_KEY set, the CrewAI agents (GPT-4o) run the flows
and the orchestrator verifies that every required step happened (and performs any
missing step itself, counted as a fallback). Without a key, the same Python agents
run directly with the rules engine and local embeddings.
"""

from __future__ import annotations

import atexit
import re
import time
from dataclasses import asdict
from pathlib import Path
from typing import Callable, Dict, List, Optional

from . import tools as T
from .agents.base import AgentContext
from .agents.forecaster import ForecasterAgent
from .agents.ingestion import IngestionAgent
from .agents.reviewer import ReviewerAgent
from .config import DATA_DIR, RUNTIME_DIR, SETTINGS, Settings
from .data_loader import load_events, load_playbooks, load_tickets
from .embeddings import Embedder
from .llm import LLMClient
from .memory import FeedbackStore, RunMemory
from .models import Chunk, IncidentCase
from .sources import DirectSources
from .threat_intel import AttackKB, ThreatFeed
from .tracing import Tracer
from .vector_store import date_num, make_store

EventFn = Optional[Callable[[str, str, str], None]]  # (agent, state, message)


def chunk_playbook(name: str, text: str, max_words: int = 375) -> List[Chunk]:
    """Pack whole sections into chunks of up to ~500 tokens (~375 words), as in the design (300-500 tokens).
    A section is never split, so every chunk still cites cleanly by section heading."""
    sections = [s.strip() for s in re.split(r"\n(?=## )", text) if s.strip().startswith("## ")]
    chunks, cur, words = [], [], 0
    for sec in sections:
        n = len(sec.split())
        if cur and words + n > max_words:
            chunks.append(cur)
            cur, words = [], 0
        cur.append(sec)
        words += n
    if cur:
        chunks.append(cur)
    slug = name.replace("_playbook", "")
    return [Chunk(f"PB-{slug}#{i + 1}", "\n\n".join(c),
                  {"playbook": name, "sections": " | ".join(s.split("\n", 1)[0].strip("# ").strip() for s in c),
                   "words": sum(len(s.split()) for s in c), "source_type": "playbook"})
            for i, c in enumerate(chunks)]


class IRISPipeline:
    def __init__(self, runtime_dir: Optional[Path] = RUNTIME_DIR, settings: Settings = SETTINGS,
                 backend: Optional[str] = None, llm: Optional[LLMClient] = None, tickets=None,
                 use_crewai: Optional[bool] = None, use_mcp: Optional[bool] = None):
        self.settings = settings
        self.runtime_dir = Path(runtime_dir) if runtime_dir else None
        llm = llm or LLMClient(settings)
        embedder = Embedder(settings.embedding_backend, settings.openai_embedding_model, usage=llm)
        persist = self.runtime_dir / f"chroma_{embedder.slug}" if self.runtime_dir else None
        self.store = make_store(backend or settings.vector_backend, embedder, persist)
        self.feedback = FeedbackStore(self.runtime_dir / "feedback.json" if self.runtime_dir else None)
        self.tracer = Tracer(self.runtime_dir / "traces.jsonl" if self.runtime_dir else None)
        self.ctx = AgentContext(
            store=self.store, kb=AttackKB(), feed=ThreatFeed(),
            tickets=tickets if tickets is not None else load_tickets(), events=load_events(),
            llm=llm, tracer=self.tracer, settings=settings,
        )
        self.use_crewai = settings.use_crewai if use_crewai is None else use_crewai
        self.ctx.sources = self._make_sources(settings.use_mcp if use_mcp is None else use_mcp)
        self.ingestion = IngestionAgent(self.ctx)
        self.reviewer = ReviewerAgent(self.ctx)
        self.forecaster = ForecasterAgent(self.ctx, verify=self.reviewer.verify_claims)
        self.session_cases: List[IncidentCase] = []
        self.session_recurring: Dict[str, List[Dict]] = {}
        self.last_steps: List[Dict] = []
        self.crew_fallbacks = 0
        atexit.register(self.close)

    def _make_sources(self, use_mcp: bool):
        args = (self.ctx.tickets, self.ctx.events, self.ctx.feed, self.ctx.kb)
        if use_mcp:
            try:
                from .sources import MCPSources

                src = MCPSources(*args)
                self.tracer.log("System", "mcp_connected", f"MCP tools: {', '.join(src.tool_names)}")
                return src
            except Exception as exc:  # noqa: BLE001 - IRIS still works with direct sources
                self.tracer.log("System", "mcp_unavailable", f"{type(exc).__name__}: {exc}", status="fallback")
        return DirectSources(*args)

    def close(self) -> None:
        src = getattr(self.ctx, "sources", None)
        if src is not None:
            try:
                src.close()
            except Exception:  # noqa: BLE001
                pass

    # ------------------------------------------------------------------ engine status (UI, reports)
    @property
    def crew_active(self) -> bool:
        return self.use_crewai and self.ctx.llm.available

    def engine_info(self) -> Dict[str, str]:
        return {
            "LLM": self.ctx.llm.label,
            "Orchestration": "CrewAI (3 agents)" if self.crew_active else "Python pipeline (CrewAI needs GPT-4o)",
            "Tree of Thoughts": "LangChain LCEL controller" + (" + GPT-4o" if self.ctx.llm.available else " (rules scoring)"),
            "Embeddings": self.store.embedder.name,
            "Vector store": self.store.backend,
            "Live sources": "MCP server" if self.ctx.sources.kind == "mcp" else "direct (MCP off)",
            "ATT&CK": f"official Enterprise list v{self.ctx.kb.version} ({len(self.ctx.kb.official)} techniques)",
            "Threat feed": self.ctx.feed.live_status,
            "Mode": "GPT-4o" if self.ctx.llm.available else "rules fallback",
        }

    # ------------------------------------------------------------------ knowledge base
    def bootstrap(self, force: bool = False) -> Dict[str, int]:
        """Index playbooks, ATT&CK techniques, tickets and the historical incident reports."""
        if force:
            self.store.reset()
        if self.store.count("incidents") and self.store.count("playbooks") and self.store.count("tickets"):
            return self.kb_counts()
        with self.tracer.span("System", "bootstrap_knowledge_base"):
            chunks = []
            for name, text in load_playbooks().items():
                chunks += chunk_playbook(name, text)
            self.store.add("playbooks", chunks)
            kb = self.ctx.kb
            self.store.add("techniques", [
                Chunk(f"TECH-{tid}", f"{tid} {kb.name(tid)} ({kb.tactic(tid)}). {t['summary']}",
                      {"technique": tid, "tactic": kb.tactic(tid), "source_type": "attack"})
                for tid, t in kb.official.items()
            ])
            df = self.ctx.tickets
            self.store.add("tickets", [
                Chunk(f"TICKET-{r.ticket_id}",
                      f"{r.ticket_id} {r.opened_at:%Y-%m-%d} {r.category} {r.severity} via {r.channel} "
                      f"device {r.device_id} ({r.business_unit}): {getattr(r, 'short_description', '')}",
                      {"ticket_id": str(r.ticket_id), "date": f"{r.opened_at:%Y-%m-%d}", "month": r.month,
                       "category": r.category, "severity": str(r.severity), "channel": str(r.channel),
                       "device_id": str(r.device_id), "business_unit": str(r.business_unit),
                       "date_num": int(f"{r.opened_at:%Y%m%d}"), "source_type": "ticket"})
                for r in df.itertuples()
            ] if "ticket_id" in df.columns else [])
            for f in sorted(list((DATA_DIR / "reports").glob("*.md")) + list((DATA_DIR / "reports").glob("*.txt"))):
                self.ingestion.run(f.read_text(encoding="utf-8"), f.name, index=True)
        return self.kb_counts()

    def reset_runtime(self) -> None:
        """Clear the knowledge base, review queue, traces and session state (demo reset)."""
        self.store.reset()
        self.feedback.data = {"review_items": {}, "overrides": [], "forecasts": [], "outcomes": []}
        self.feedback._save()
        if self.tracer.path and self.tracer.path.exists():
            self.tracer.path.unlink()
        self.tracer.events.clear()
        self.session_cases.clear()
        self.session_recurring.clear()

    def kb_counts(self) -> Dict[str, int]:
        return {c: self.store.count(c) for c in ("incidents", "playbooks", "techniques", "tickets", "analyst_notes")}

    def cases_in_store(self) -> List[Dict]:
        return sorted((c.metadata for c in self.store.all("incidents", where={"section": "case"})),
                      key=lambda m: m.get("date", ""), reverse=True)

    # ------------------------------------------------------------------ shared steps
    def _draft_pir_with_feedback(self, case: IncidentCase, rag: Dict):
        """Reviewer drafts; rejected claims go back for correction (max 2 loops)."""
        pir, loops = self.reviewer.draft_pir(case, rag), 0
        while any(c.status == "rejected" for c in pir["claims"]) and loops < self.settings.max_review_loops:
            loops += 1
            self.tracer.log("Reviewer", "feedback_loop", f"loop {loops}: sending rejected claims back to Ingestion/Forecaster")
            case.techniques = [t for t in case.techniques if self.ctx.kb.is_valid(t)]
            rag = self.forecaster.similar_incidents(case)
            pir = self.reviewer.draft_pir(case, rag)
        return pir, loops

    def _run_crew(self, flow: str, *args):
        """Run a CrewAI flow; return its state, or None if CrewAI failed (the caller then runs the steps directly)."""
        if not self.crew_active:
            return None
        try:
            from .crew import IRISCrew

            with self.tracer.span("CrewAI", f"crew_{flow}"):
                crew = IRISCrew(self)
                return crew.run_report(*args) if flow == "report" else crew.run_forecast(*args)
        except Exception as exc:  # noqa: BLE001
            self.crew_fallbacks += 1
            self.tracer.log("CrewAI", "crew_failed", f"{flow}: {type(exc).__name__}: {str(exc)[:300]}", status="fallback")
            return None

    def _missing(self, step: str) -> None:
        self.crew_fallbacks += 1
        self.tracer.log("CrewAI", "step_fallback", f"{step} was not run by the crew; the orchestrator ran it", status="fallback")

    # ------------------------------------------------------------------ report flow
    def process_report(self, text: str, source_file: str = "pasted.md", on_event: EventFn = None) -> Dict:
        emit = on_event or (lambda *a: None)
        self.tracer.new_run()
        self.ctx.memory = RunMemory(self.tracer.run_id)
        start = time.perf_counter()
        crew_state = None
        if self.crew_active:
            emit("Ingestion", "running", "CrewAI crew started (GPT-4o): Ingestion -> Forecaster -> Reviewer")
            crew_state = self._run_crew("report", text, source_file) or {}

        if crew_state is not None and "case" in crew_state:
            case = crew_state["case"]
        else:
            if crew_state is not None:
                self._missing("ingest_report")
            emit("Ingestion", "running", "Parsing, screening and structuring the report")
            case = self.ingestion.run(text, source_file)
        emit("Ingestion", "done", f"{case.case_id}: {case.incident_type}, {case.severity}, "
                                  f"{len(case.techniques)} techniques (engine: {case.engine})")
        validation = [f for f in case.flags if f.startswith("validation:")]
        notes = (crew_state or {}).get("crew_notes", {})
        if case.status == "quarantined" or validation:
            item = self.reviewer.route(
                "case", f"{case.case_id} held for analyst ({'injection' if case.status == 'quarantined' else 'validation'})",
                self._case_markdown(case), severity=case.severity, p_true=0.0,
                injection=case.status == "quarantined", validation_problems=validation,
                related_case=case.case_id, agent="Ingestion")
            self.feedback.add_item(item)
            emit("Forecaster", "skipped", "Not run: the report was held at the input guardrail")
            emit("Reviewer", "skipped", "Routed straight to the analyst")
            return self._finish({"case": case, "rag": None, "pir": None, "items": [item], "loops": 0,
                                 "crew_notes": notes, "seconds": time.perf_counter() - start})

        if crew_state is not None and "rag" in crew_state:
            rag = crew_state["rag"]
        else:
            if crew_state is not None:
                self._missing("similar_incidents")
            emit("Forecaster", "running", "Retrieving similar past incidents (LangChain Chroma retriever)")
            rag = self.forecaster.similar_incidents(case)
        emit("Forecaster", "done", f"{len(rag['similar'])} similar incidents, {len(rag['recurring'])} recurring root causes")

        if crew_state is not None and "pir" in crew_state:
            pir, loops = crew_state["pir"], crew_state.get("loops", 0)
        else:
            if crew_state is not None:
                self._missing("draft_post_incident_review")
            emit("Reviewer", "running", "Drafting the post-incident review and checking every citation")
            pir, loops = self._draft_pir_with_feedback(case, rag)
        rejected = sum(c.status == "rejected" for c in pir["claims"])
        emit("Reviewer", "done", f"{len(pir['claims']) - rejected}/{len(pir['claims'])} claims verified")

        self.session_cases.append(case)
        self.session_recurring[case.case_id] = rag["recurring"]
        ambiguous = any(f.startswith("ambiguity") for f in case.flags)
        p_case = 1.0 - 0.5 * ambiguous - 0.3 * rag["weak_evidence"]
        items = [
            self.reviewer.route("case", f"Structured case {case.case_id}", self._case_markdown(case),
                                severity=case.severity, p_true=p_case, weak_evidence=rag["weak_evidence"],
                                ambiguous=ambiguous, related_case=case.case_id, agent="Ingestion"),
            self.reviewer.route("pir", f"Post-incident review {case.case_id}", pir["markdown"],
                                severity=case.severity, p_true=1.0 - rejected / max(1, len(pir["claims"])),
                                weak_evidence=rag["weak_evidence"], related_case=case.case_id),
        ]
        for it in items:
            self.feedback.add_item(it)
        return self._finish({"case": case, "rag": rag, "pir": pir, "items": items, "loops": loops,
                             "crew_notes": notes, "seconds": time.perf_counter() - start})

    # ------------------------------------------------------------------ forecast flow
    def run_forecast(self, on_event: EventFn = None, types: Optional[List[str]] = None) -> Dict:
        emit = on_event or (lambda *a: None)
        self.tracer.new_run()
        self.ctx.memory = RunMemory(self.tracer.run_id)
        start = time.perf_counter()
        month = T.prev_months(self.settings.as_of.strftime("%Y-%m"), 1)[0]
        crew_state = None
        if self.crew_active:
            emit("Forecaster", "running", f"CrewAI crew started (GPT-4o): Tree of Thoughts on {month}, then the brief")
            crew_state = self._run_crew("forecast", month, types) or {}
        if crew_state is not None and "forecasts" in crew_state:
            forecasts = crew_state["forecasts"]
        else:
            if crew_state is not None:
                self._missing("run_tree_of_thoughts_forecast")
            emit("Forecaster", "running", f"Tree of Thoughts on incident types that changed in {month}")
            forecasts = self.forecaster.forecast(month, types)
        emit("Forecaster", "done", f"{len(forecasts)} incident types forecast")
        emit("Reviewer", "running", "Fact-checking the forecast and drafting the executive brief")
        items = []
        for f in forecasts:
            if f.decision == "stable":
                continue
            items.append(self.reviewer.route(
                "forecast", f"Forecast: {f.incident_type} ({f.decision.replace('_', ' ')})",
                self.forecast_markdown(f), severity="High" if f.escalation_risk == "High" else "Medium",
                p_true=f.p_true, ambiguous=f.decision == "tie_escalated",
                weak_evidence=f.decision == "insufficient_evidence", agent="Forecaster",
                related_case=f"forecast:{f.incident_type}:{self.settings.as_of:%Y-%m}"))
            self.feedback.add_forecast({"made_at": self.settings.as_of.isoformat(), "target_month":
                                        self.settings.as_of.strftime("%Y-%m"), "incident_type": f.incident_type,
                                        "expected": f.expected_count, "p_increase": f.p_increase, "p_true": f.p_true,
                                        "baseline": f.baseline_count, "decision": f.decision})
        if crew_state is not None and "brief" in crew_state:
            brief = crew_state["brief"]
        else:
            if crew_state is not None:
                self._missing("draft_executive_brief")
            brief = self.reviewer.draft_brief(forecasts, self.session_cases, self.session_recurring)
        items.append(self.reviewer.route("brief", f"Executive brief {self.settings.as_of:%B %Y}", brief["markdown"],
                                         severity="High", p_true=min([f.p_true for f in forecasts] or [1.0]),
                                         agent="Reviewer", related_case=f"brief:{self.settings.as_of:%Y-%m}"))
        for it in items:
            self.feedback.add_item(it)
        emit("Reviewer", "done", f"Brief drafted; {sum(i.status == 'pending' for i in items)} items sent to the analyst")
        return self._finish({"month": month, "forecasts": forecasts, "brief": brief, "items": items,
                             "crew_notes": (crew_state or {}).get("crew_notes", {}),
                             "seconds": time.perf_counter() - start})

    def run_cycle(self, report_paths: List[Path], on_event: EventFn = None) -> Dict:
        results = [self.process_report(p.read_text(encoding="utf-8"), p.name, on_event) for p in report_paths]
        return {"reports": results, "forecast": self.run_forecast(on_event)}

    # ------------------------------------------------------------------ human in the loop
    def apply_decision(self, item_id: str, decision: str, analyst: str, reason: str = "", edited: str = ""):
        item = self.feedback.decide(item_id, decision, analyst, reason, edited)
        self.tracer.log("Analyst", f"decision_{decision}", f"{item_id} by {item.analyst}: {reason or 'no reason given'}")
        if decision in ("approved", "edited") and item.kind == "pir":
            content = edited or item.content
            lessons = re.search(r"## Lessons learned.*?\n(.*?)(\n## |\Z)", content, re.S)
            note = (lessons.group(1) if lessons else content[:1500]).strip()
            self.store.add("analyst_notes", [Chunk(
                f"NOTE-{item.related_case}-{item_id}", f"Analyst-approved lessons for {item.related_case}: {note}",
                {"case_id": item.related_case, "analyst": item.analyst, "decision": decision,
                 "date_num": date_num(self.settings.as_of.isoformat()), "source_type": "analyst_note"})])
            self.tracer.log("Analyst", "memory_write", f"approved lessons for {item.related_case} saved to long-term memory")
        revision = None
        if decision == "rejected" and item.kind == "pir":
            # Automatic feedback loop: the rejection reason is saved as a lesson in long-term
            # memory (so future drafts retrieve it), and the Reviewer immediately redrafts the
            # report to address the feedback. The new draft goes back to the review queue —
            # nothing reaches the CISO without an analyst approval.
            why = reason or "no reason given"
            self.store.add("analyst_notes", [Chunk(
                f"REJ-{item.related_case or item_id}-{item_id}",
                f"Analyst rejected the post-incident report for {item.related_case or 'this case'}: {why}",
                {"case_id": item.related_case or "", "analyst": item.analyst, "decision": "rejected",
                 "date_num": date_num(self.settings.as_of.isoformat()), "source_type": "analyst_note"})])
            self.tracer.log("Analyst", "memory_write",
                            f"rejection reason for {item.related_case or item_id} saved to long-term memory")
            revision = self.reviewer.revise_after_rejection(item, why)
            self.feedback.add_item(revision)
            self.tracer.log("Reviewer", "requeued",
                            f"revised draft {revision.item_id} returned to the review queue")
        return item, revision

    # ------------------------------------------------------------------ rendering helpers
    @staticmethod
    def _case_markdown(case: IncidentCase) -> str:
        d = asdict(case)
        heading = case.title if case.case_id in case.title else f"{case.case_id}: {case.title}"
        lines = [f"### {heading}", "",
                 f"- **Date:** {case.date}  |  **Business unit:** {case.business_unit}  |  **Channel:** {case.reporting_channel}",
                 f"- **Type:** {case.incident_type}  |  **Severity:** {case.severity}",
                 f"- **ATT&CK:** {', '.join(case.techniques) or 'none mapped'}",
                 f"- **Related advisories:** {', '.join(case.related_advisories) or 'none'}",
                 f"- **Flags:** {'; '.join(case.flags) or 'none'}", "",
                 f"**Summary:** {d['summary']}", "", f"**Root cause:** {d['root_cause']}", "",
                 f"**Actions taken:** {d['actions_taken']}", "", f"**Lessons learned:** {d['lessons_learned']}"]
        return "\n".join(lines)

    @staticmethod
    def forecast_markdown(f) -> str:
        lines = [f"### {f.incident_type}: {f.decision.replace('_', ' ')}", "",
                 f"- Last month {f.last_month_count} vs 3-month average {f.baseline_count} ({f.change_pct:+}%)",
                 f"- Explanation: {f.explanation}",
                 f"- Expected next 30 days: {f.expected_count}; P(above average) {f.p_increase:.0%}; "
                 f"escalation risk {f.escalation_risk}",
                 f"- Confidence {f.confidence:.2f}; P(True) {f.p_true:.2f} "
                 f"({'GPT-4o self-evaluation' if f.p_true_source == 'gpt-4o' else 'score-based proxy'}); "
                 f"reasoning calls used {f.calls_used}; thoughts by {f.engine}", "",
                 "| Branch | GPT-4o thought | Prior (L1) | Score | Status |", "|---|---|---|---|---|"]
        for b in sorted(f.branches, key=lambda b: -b.score):
            status = "selected" if b.key == f.explanation_key else (f"pruned at level {b.pruned_at}" if b.pruned_at else "kept")
            lines.append(f"| {b.explanation} | {b.thought or '-'} | {b.prior:.2f} | {b.score:.2f} | {status} |")
        return "\n".join(lines)

    def _finish(self, result: Dict) -> Dict:
        self.last_steps = list(self.ctx.memory.steps)
        result["usage"] = self.ctx.llm.usage()
        result["engine"] = "GPT-4o" if self.ctx.llm.available else "rules fallback"
        result["steps"] = self.last_steps
        result["run_id"] = self.tracer.run_id
        self.ctx.memory.clear()  # short-term memory is cleared when the run ends
        return result
