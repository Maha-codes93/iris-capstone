"""Reviewer agent: fact-checker and drafter.

  * verify_claims  every claim must cite a source; cited chunks must exist and
                   support the claim; numbers are recomputed with the Python tools;
                   ATT&CK IDs must be valid; advisories must be fresh.
  * draft_pir      post-incident review in a standard template, one citation per claim
  * draft_brief    monthly executive brief for the CISO
  * route          decide whether an output needs the analyst (it always does for
                   PIRs and briefs, because the Reviewer drafts them itself)
"""

from __future__ import annotations

import re
import uuid
from typing import Dict, List, Optional

from .. import tools as T
from ..embeddings import tokenize
from ..guardrails import numbers_in, risk_level, routing_triggers, unsupported_numbers, wrap_untrusted
from ..models import Claim, Forecast, IncidentCase, ReviewItem
from .base import AgentContext

TECH_RE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


class ReviewerAgent:
    name = "Reviewer"

    def __init__(self, ctx: AgentContext):
        self.ctx = ctx

    # ================================================================ citation checks
    def resolve(self, citation: str) -> Optional[str]:
        """Return the text behind a citation ID, or None if it does not exist."""
        if citation.startswith("ADV:"):
            a = self.ctx.feed.get(citation[4:])
            if a and not self.ctx.feed.is_fresh(a, self.ctx.settings.as_of):
                return None
            return f"{a['title']} {a['summary']} {' '.join(a['incident_types'])} {a['published']}" if a else None
        if citation.startswith("EVENT:"):
            _, d, kind = citation.split(":", 2)
            e = next((e for e in self.ctx.events if e["date"] == d and e["event_type"] == kind), None)
            return f"{e['date']} {e['event_type']} {e['description']}" if e else None
        if citation.startswith("ATTACK:"):
            tid = citation[7:]
            return self.ctx.kb.describe(tid) if self.ctx.kb.is_valid(tid) else None
        if citation.startswith("tool:"):
            return citation
        chunk = self.ctx.store.get(citation)
        return chunk.text if chunk else None

    def check_claim(self, claim: Claim) -> Claim:
        c = Claim(**{**claim.__dict__})
        if not c.citations:
            c.status, c.reason = "rejected", "no citation"
            return c
        for tid in TECH_RE.findall(c.text):
            if not self.ctx.kb.is_valid(tid):
                c.status, c.reason = "rejected", f"unknown ATT&CK technique {tid}"
                return c
        texts = []
        for cite in c.citations:
            text = self.resolve(cite)
            if text is None:
                c.status, c.reason = "rejected", f"citation {cite} not found or out of date"
                return c
            texts.append(text)
        if c.tool:
            try:
                actual = T.run_tool(c.tool, self.ctx.tickets, self.ctx.events, **c.tool_args)
            except Exception as exc:  # noqa: BLE001
                c.status, c.reason = "rejected", f"tool {c.tool} failed: {exc}"
                return c
            if c.value is None or abs(float(actual) - float(c.value)) > max(0.11, 0.01 * abs(float(actual))):
                c.status, c.reason = "rejected", f"number does not match recomputation ({c.value} vs {actual})"
                return c
        source = " ".join(t for t in texts if not t.startswith("tool:")).lower()
        if c.must_contain:
            missing = [w for w in c.must_contain if w.lower() not in source]
            if missing:
                c.status, c.reason = "rejected", f"cited source does not mention: {', '.join(missing)}"
                return c
        elif source and not c.tool:
            claim_terms = set(tokenize(c.text))
            overlap = len(claim_terms & set(tokenize(source))) / max(1, len(claim_terms))
            if overlap < 0.3:
                c.status, c.reason = "rejected", f"cited source does not support the claim (overlap {overlap:.0%})"
                return c
        c.status, c.reason = "verified", "supported by cited source"
        return c

    def verify_claims(self, claims: List[Claim]) -> List[Claim]:
        checked = [self.check_claim(c) for c in claims]
        bad = [c for c in checked if c.status == "rejected"]
        self.ctx.tracer.log(self.name, "verify_claims", f"{len(checked) - len(bad)}/{len(checked)} verified"
                            + (f"; rejected: {bad[0].reason}" if bad else ""),
                            status="ok" if not bad else "rejected_claims")
        return checked

    # ================================================================ drafting
    @staticmethod
    def _line(c: Claim) -> str:
        cites = ", ".join(x for x in c.citations if not x.startswith("tool:")) or "Python tool"
        if c.status == "verified":
            return f"- {c.text} [{cites}]"
        return f"- Insufficient evidence: removed a claim that failed review ({c.reason})."

    def pir_claims(self, case: IncidentCase, rag: Dict) -> Dict[str, List[Claim]]:
        cid = case.case_id
        sec: Dict[str, List[Claim]] = {}
        sec["Incident overview"] = [Claim(f"{case.summary}", [f"{cid}#summary"], must_contain=[cid])]
        sec["Classification"] = [
            Claim(f"Mapped to {self.ctx.kb.describe(t)}.", [f"ATTACK:{t}"], must_contain=[t]) for t in case.techniques
        ] or [Claim("No ATT&CK technique could be mapped; analyst to classify.", [])]
        sec["Root cause"] = [Claim(case.root_cause, [f"{cid}#root_cause"], must_contain=[cid])]
        rec = []
        for r in rag.get("recurring", []):
            rc = self.ctx.store.get(r["chunk_id"])
            word = next((w for th in r["shared_themes"] for w in _theme_words(th) if rc and w in rc.text.lower()), "")
            rec.append(Claim(f"Recurring root cause: {r['case_id']} had the same control gap "
                             f"({', '.join(r['shared_themes'])}).", [r["chunk_id"]], must_contain=[word] if word else []))
        sec["Recurring root cause"] = rec
        sec["Similar past incidents"] = [
            Claim(f"{h.metadata['case_id']} ({h.metadata.get('date')}, {h.metadata.get('incident_type')}, "
                  f"similarity {h.score:.2f}).", [f"{h.metadata['case_id']}#case"],
                  must_contain=[h.metadata["case_id"], str(h.metadata.get("date", ""))])
            for h in rag.get("similar", [])
        ]
        steps = []
        case_terms = set(tokenize(f"{case.incident_type} {case.summary} {case.root_cause}"))
        for p in rag.get("playbooks", []):
            # A playbook chunk (300-500 tokens) holds several sections: cite the most relevant one.
            sections = [s for s in p.text.split("\n## ") if s.strip()]
            def overlap(sec):
                return len(case_terms & set(tokenize(sec)))
            best = max(sections, key=overlap) if sections else p.text
            heading = best.split("\n", 1)[0].strip("# ").strip()
            steps.append(Claim(f"Follow playbook step \"{heading}\" from {p.metadata.get('playbook')}.",
                               [p.chunk_id], must_contain=[heading.split(". ", 1)[-1].lower()]))
        sec["Recommended response steps"] = steps
        sec["Related advisories"] = []
        for a_id in case.related_advisories:
            a = self.ctx.feed.get(a_id)
            if a:
                sec["Related advisories"].append(
                    Claim(f"{a_id} ({a['published']}): {a['title']}.", [f"ADV:{a_id}"], must_contain=[a["published"]]))
        if case.lessons_learned:
            sec["Lessons learned (from the report)"] = [Claim(case.lessons_learned, [f"{cid}#lessons_learned"], must_contain=[cid])]
        return sec

    def draft_pir(self, case: IncidentCase, rag: Dict, sections: Optional[Dict[str, List[Claim]]] = None) -> Dict:
        sections = sections or self.pir_claims(case, rag)
        checked = {k: self.verify_claims(v) if v else [] for k, v in sections.items()}
        lines = [f"# Post-Incident Review (DRAFT): {case.case_id}", "",
                 f"*Drafted by IRIS for analyst approval. Type: {case.incident_type}; severity: {case.severity}; "
                 f"date: {case.date}; business unit: {case.business_unit}.*", ""]
        for title, claims in checked.items():
            lines.append(f"## {title}")
            if not claims:
                lines.append("- Insufficient evidence: nothing relevant was retrieved.")
            lines += [self._line(c) for c in claims]
            lines.append("")
        all_claims = [c for v in checked.values() for c in v]
        narrative = self._narrative(
            "[IRIS:NARRATIVE]", "Write a 4-sentence narrative for a post-incident review: what happened, the root "
            "cause, whether it repeats an earlier incident, and what to do next.",
            [c.text for c in all_claims if c.status == "verified"])
        if narrative:
            lines[4:4] = ["## Narrative (written by GPT-4o from the verified claims; numbers checked)", narrative, ""]
        return {"markdown": "\n".join(lines), "claims": all_claims, "sections": checked, "narrative": narrative}

    def draft_brief(self, forecasts: List[Forecast], cases: List[IncidentCase], recurring: Dict[str, List[Dict]]) -> Dict:
        s = self.ctx.settings
        claims: List[Claim] = []
        lines = [f"# Monthly Executive Brief (DRAFT) - forecast window {forecasts[0].window if forecasts else ''}", "",
                 "*Prepared by IRIS for SOC analyst approval before release to the CISO. "
                 "Every statement cites a source; figures are recomputed by Python tools.*", ""]
        notable = [f for f in forecasts if f.decision != "stable"]
        lines.append("## What changed last month and why")
        for f in notable:
            month = T.prev_months(s.as_of.strftime("%Y-%m"), 1)[0]
            head = Claim(f"{f.last_month_count} tickets against a 3-month average of "
                         f"{f.baseline_count} ({f.change_pct:+}%).", [f"tool:count({f.incident_type},{month})"],
                         value=f.last_month_count, tool="count", tool_args={"incident_type": f.incident_type, "month": month})
            claims.append(head)
            reason = {"committed": f"Most likely explanation: {f.explanation} (confidence {f.confidence:.2f}, P(True) {f.p_true:.2f}).",
                      "tie_escalated": f"{f.explanation} The analyst decides.",
                      "insufficient_evidence": "Insufficient evidence to explain the change; the analyst should review the reasoning tree."}[f.decision]
            lines.append(f"- **{f.incident_type}**: {head.text} {reason}")
            for c in f.claims[1:]:
                lines.append(f"  - {c.text} [{', '.join(x for x in c.citations if not x.startswith('tool:')) or 'Python tool'}]")
        if not notable:
            lines.append("- No incident type changed noticeably.")
        lines += ["", "## 30-day forecast", "",
                  "| Incident type | Last month | Expected next 30 days | P(above 3-month average) | Escalation risk | Basis |",
                  "|---|---|---|---|---|---|"]
        for f in sorted(forecasts, key=lambda f: ({"High": 0, "Medium": 1, "Low": 2}[f.escalation_risk], -f.expected_count)):
            lines.append(f"| {f.incident_type} | {f.last_month_count} | {f.expected_count} | {f.p_increase:.0%} | "
                         f"{f.escalation_risk} | {f.decision.replace('_', ' ')} |")
        lines += ["", "## Recurring root causes in new incidents"]
        rec_lines = 0
        for case in cases:
            for r in recurring.get(case.case_id, []):
                c = Claim(f"{case.case_id} repeats the control gap seen in {r['case_id']} ({', '.join(r['shared_themes'])}).",
                          [r["chunk_id"], f"{case.case_id}#root_cause"], must_contain=[case.case_id])
                claims.append(c)
                rec_lines += 1
        checked = self.verify_claims(claims)
        for c in checked:
            if "repeats the control gap" in c.text:
                lines.append(self._line(c))
        if not rec_lines:
            lines.append("- None detected in this cycle.")
        facts = [l.strip("- ").strip() for l in lines if l.strip().startswith(("-", "|")) and "---" not in l]
        narrative = self._narrative(
            "[IRIS:BRIEF_SUMMARY]", "Write a 3-sentence executive summary for the CISO: what changed, why, and "
            "the main risk for the next 30 days.", facts)
        if narrative:
            lines[3:3] = ["## Summary (written by GPT-4o from the verified facts; numbers checked)", narrative, ""]
        lines += ["", "## Analyst sign-off", "- [ ] Figures checked against sources", "- [ ] Approved for release to the CISO"]
        return {"markdown": "\n".join(lines), "claims": checked}

    def _narrative(self, marker: str, instruction: str, facts: List[str]) -> Optional[str]:
        """GPT-4o writes prose from verified facts only. The text is discarded if it contains a number
        that is not in those facts (the Reviewer's guardrail on generated text)."""
        if not self.ctx.llm.available or not facts:
            return None
        text = self.ctx.llm.complete(
            f"{marker} You are the Reviewer agent. {instruction} Use ONLY the facts provided. Do not add numbers, "
            "threats, names or advice that are not in the facts. Plain language, no bullet points.",
            "FACTS:\n" + "\n".join(f"- {f}" for f in facts[:60]), max_tokens=260)
        if not text:
            return None
        allowed = [n for f in facts for n in numbers_in(f)]
        bad = unsupported_numbers(text, allowed)
        if bad:
            self.ctx.tracer.log(self.name, "guardrail_block", f"GPT-4o text dropped: numbers not in the verified facts {bad}",
                                status="blocked")
            return None
        return text.strip()

    # ================================================================ rejection feedback loop
    def revise_after_rejection(self, item: ReviewItem, reason: str) -> ReviewItem:
        """Automatic feedback loop: when an analyst rejects a post-incident report, the
        rejection goes straight back to the Reviewer, which redrafts the report so it
        addresses the feedback and returns the new draft to the review queue.

        The same guardrail as every other generated text applies: the revision may not
        contain a number that was not in the rejected draft. If GPT-4o is unavailable or
        the guardrail blocks the text, the loop fails closed — the rejected draft comes
        back annotated with the feedback instead of silently disappearing."""
        self.ctx.tracer.log(self.name, "feedback_loop",
                            f"rejection of {item.item_id} sent back to the Reviewer: {reason}")
        revised = None
        if self.ctx.llm.available:
            revised = self.ctx.llm.complete(
                "[IRIS:PIR_REVISION] You are the Reviewer agent. An analyst REJECTED the post-incident "
                "report below. Rewrite it so it addresses the analyst's feedback. Use ONLY facts already "
                "in the draft; do not invent new numbers, names, dates or ATT&CK techniques. Keep the same "
                "section headings. Return only the revised report in markdown.",
                f"ANALYST FEEDBACK (the reason for rejection):\n{wrap_untrusted(reason)}\n\n"
                f"REJECTED DRAFT:\n{item.content}", max_tokens=1100)
            if revised:
                bad = unsupported_numbers(revised, numbers_in(item.content) + numbers_in(reason))
                if bad:
                    self.ctx.tracer.log(self.name, "guardrail_block",
                                        f"revised draft dropped: numbers not in the rejected draft {bad}",
                                        status="blocked")
                    revised = None
        if revised:
            revised = revised.strip() + f"\n\n*Revised automatically after analyst rejection: {reason}*"
        else:
            revised = (item.content + "\n\n## Revision required\n"
                       f"- Analyst feedback to address: {reason}\n"
                       "- GPT-4o revision unavailable; please edit this draft directly.")
        new_item = self.route("pir", item.title.replace(" — revised", "") + " — revised", revised,
                              severity="High", p_true=item.p_true,
                              related_case=item.related_case, agent="Reviewer (feedback loop)")
        return new_item

    # ================================================================ routing
    def route(self, kind: str, title: str, content: str, *, severity: str = "Medium", p_true: float = 1.0,
              weak_evidence: bool = False, ambiguous: bool = False, injection: bool = False,
              validation_problems=(), related_case: str = "", agent: str = "Reviewer") -> ReviewItem:
        triggers = routing_triggers(weak_evidence=weak_evidence, p_true=p_true, ambiguous=ambiguous,
                                    severity=severity, executive=kind in ("brief", "pir"), injection=injection,
                                    validation_problems=tuple(validation_problems))
        risk = risk_level(severity, p_true, high_impact=kind in ("brief", "pir") or injection)
        status = "pending" if triggers or risk == "high" else "auto_approved"
        item = ReviewItem(item_id=f"{kind}-{uuid.uuid4().hex[:6]}", kind=kind, title=title, content=content,
                          risk_level=risk, p_true=round(p_true, 3), triggers=triggers, agent=agent,
                          status=status, related_case=related_case)
        self.ctx.tracer.log(self.name, "route", f"{item.item_id} {title}: {status} ({'; '.join(triggers) or 'no triggers'})")
        return item


def _theme_words(theme: str) -> List[str]:
    from .forecaster import ROOT_CAUSE_THEMES

    return ROOT_CAUSE_THEMES.get(theme, [])
