"""Forecaster agent.

Two jobs from the design document:
  1. Retrieve similar past incidents through RAG and spot recurring root causes
     (trigger: an incident has been mapped).
  2. Forecast the next 30 days per incident type when the analyst asks. When a
     type changed noticeably, run Tree of Thoughts with beam search to decide
     WHY it changed before predicting anything:
        level 1  generate up to 4 explanations, score cheaply, keep the top 2 (beam)
        level 2  test the 2 survivors with Python tools, retrieval and advisories
        level 3  the Reviewer fact-checks every claim behind the survivors
     Stop rules: commit if the best score >= 0.75 and it beats the runner-up by
     >= 0.10; hand a near-tie to the analyst; otherwise "insufficient evidence".
     The search never uses more than 3 levels or 10 reasoning calls.

Implementation: the Tree-of-Thoughts loop is a LangChain LCEL chain (iris/tot_chain.py)
with GPT-4o as the thought generator and for P(True); retrieval goes through LangChain's
Chroma retriever; every ticket statistic, event and advisory comes from the MCP server.
"""

from __future__ import annotations

import re
from datetime import date, timedelta
from typing import Callable, Dict, List, Optional

from .. import tools as T
from ..models import Branch, Chunk, Claim, Forecast, IncidentCase
from ..vector_store import date_num
from .base import AgentContext

ROOT_CAUSE_THEMES = {
    "MFA gap": ["multi-factor", "mfa"],
    "contractor / legacy account": ["contractor", "legacy"],
    "remote access / VPN": ["vpn", "remote access", "external remote services"],
    "delayed patching": ["patch", "unpatched"],
    "mail filtering gap": ["mail filter", "newly registered", "domain"],
    "macro / attachment policy": ["macro"],
    "removable media": ["usb", "removable"],
    "offboarding gap": ["offboarding", "left", "dormant"],
    "sharing misconfiguration": ["sharing", "public link", "anyone with the link"],
}

from ..tot_chain import HYPOTHESES, ToTController  # noqa: E402


def themes(text: str) -> List[str]:
    low = text.lower()
    return [name for name, words in ROOT_CAUSE_THEMES.items() if any(w in low for w in words)]


class ForecasterAgent:
    name = "Forecaster"

    def __init__(self, ctx: AgentContext, verify: Optional[Callable[[List[Claim]], List[Claim]]] = None):
        self.ctx = ctx
        self.verify = verify  # Reviewer.verify_claims, injected by the orchestrator (level 3)

    @property
    def src(self):
        """Live sources (MCP server by default)."""
        if self.ctx.sources is None:
            from ..sources import DirectSources

            self.ctx.sources = DirectSources(self.ctx.tickets, self.ctx.events, self.ctx.feed, self.ctx.kb)
        return self.ctx.sources

    # ================================================================ similar incidents
    def similar_incidents(self, case: IncidentCase) -> Dict[str, object]:
        s = self.ctx.settings
        cutoff = date.fromisoformat(case.date or s.as_of.isoformat()) - timedelta(days=365 * s.retrieval_years)
        query = f"{case.incident_type} {case.summary} Root cause: {case.root_cause}"
        with self.ctx.tracer.span(self.name, "rag_similar_incidents", case.case_id) as sp:
            hits = self.ctx.store.query_langchain("incidents", query, k=s.top_k_incidents * 4,
                                                  where={"date_num": {"$gte": date_num(cutoff.isoformat())}})
            by_case: Dict[str, Chunk] = {}
            for h in hits:
                cid = h.metadata.get("case_id")
                if cid == case.case_id or h.score < s.min_similarity:
                    continue
                if cid not in by_case or h.score > by_case[cid].score:
                    by_case[cid] = h
            similar = sorted(by_case.values(), key=lambda c: c.score, reverse=True)[: s.top_k_incidents]
            sp["detail"] = f"{case.case_id}: {len(similar)} similar incidents since {cutoff}"
        my_themes = set(themes(case.root_cause))
        recurring = []
        for h in similar:
            rc = self.ctx.store.get(f"{h.metadata['case_id']}#root_cause")
            if not rc:
                continue
            shared = sorted(my_themes & set(themes(rc.text)))
            if len(shared) >= 2:
                recurring.append({"case_id": h.metadata["case_id"], "chunk_id": rc.chunk_id,
                                  "shared_themes": shared, "score": round(h.score, 3)})
        playbooks = self.ctx.store.query_langchain("playbooks", f"{case.incident_type} {case.summary} {case.root_cause}",
                                                   k=s.top_k_playbooks)
        techniques = self.ctx.store.query_langchain("techniques", case.summary, k=s.top_k_techniques)
        return {"similar": similar, "recurring": recurring, "playbooks": playbooks,
                "technique_hits": techniques, "weak_evidence": not similar}

    # ================================================================ forecasting helpers
    def _claim(self, text, tool=None, key=None, value=None, itype=None, month=None, citations=(), must=()):
        args = {"incident_type": itype, "month": month}
        if key:
            args["key"] = key
        cites = list(citations) + ([f"tool:{tool}({itype},{month}{',' + key if key else ''})"] if tool else [])
        return Claim(text=text, citations=cites, value=value, tool=tool, tool_args=args if tool else {},
                     must_contain=list(must))

    @staticmethod
    def _rel_share_change(cs: Dict) -> float:
        """Change in the type's share of all tickets, relative to its baseline share."""
        base = cs["share_baseline_pct"]
        return cs["share_change_pts"] / base if base else (1.0 if cs["share_pct"] > 0 else 0.0)

    def _prior(self, key: str, cs: Dict, dev: Dict, chan: Dict, events_any: bool) -> float:
        """Level-1 quick score from headline numbers only."""
        rel = self._rel_share_change(cs)
        if key == "real_increase":
            return float(min(1.0, max(0.0, rel / 0.3) * 0.6 + (0.3 if cs["count_change_pct"] > 25 else 0)))
        if key == "reporting_change":
            same_share = abs(rel) < 0.15 and cs["total_change_pct"] > 20
            return 0.4 * same_share + 0.3 * (chan["new_channel_share_pct"] >= 20) + 0.2 * events_any
        if key == "detection_change":
            return 0.5 * events_any
        if key == "single_source":
            return float(min(1.0, dev["top_share_pct"] / 50.0) * 0.8)
        return 0.0

    def _test(self, key: str, itype: str, month: str, cs: Dict) -> Branch:
        """Level-2 evidence gathering. Scores 4 criteria in [0, 1]:
        numbers (do the numbers add up), evidence (sourced records support it),
        external (an event or fresh advisory confirms it), severity (does it matter)."""
        s, src = self.ctx.settings, self.src
        explanation, how = HYPOTHESES[key]
        b = Branch(key=key, explanation=explanation, how_to_check=how, level_reached=2)
        sev = src.severity_profile(itype, month)
        if key == "real_increase":
            share_up = cs["share_change_pts"]
            b.claims.append(self._claim(
                f"{itype} share of all tickets moved from {cs['share_baseline_pct']}% to {cs['share_pct']}% "
                f"({share_up:+} points).", "change_stats", "share_change_pts", share_up, itype, month))
            weighted_up = sev["weighted_volume"] > 1.2 * sev["weighted_baseline"]
            b.claims.append(self._claim(
                f"Severity-weighted volume is {sev['weighted_volume']} against a baseline of {sev['weighted_baseline']}.",
                "severity_profile", "weighted_volume", sev["weighted_volume"], itype, month))
            advisories = src.recent_advisories(s.as_of, [], itype)
            advisories = [a for a in advisories if itype in a["incident_types"]]
            for a in advisories[:2]:
                b.claims.append(Claim(text=f"Advisory {a['id']} ({a['published']}) describes the same activity: {a['title']}.",
                                      citations=[f"ADV:{a['id']}"], must_contain=[itype]))
            recent = self.ctx.store.all("incidents", where={"incident_type": itype, "section": "case"})
            lo, hi = date_num((s.as_of - timedelta(days=120)).isoformat()), date_num(s.as_of.isoformat())
            recent = sorted([c for c in recent if lo <= c.metadata.get("date_num", 0) < hi],
                            key=lambda c: c.metadata.get("date_num", 0), reverse=True)
            for c in recent[:2]:
                b.claims.append(Claim(text=f"Recent past incident {c.metadata['case_id']} ({c.metadata['date']}) was the same type.",
                                      citations=[c.chunk_id], must_contain=[c.metadata["case_id"]]))
            rel = self._rel_share_change(cs)
            b.scores = {
                "numbers": 1.0 if rel >= 0.15 else 0.5 if rel > 0 else 0.0,
                "evidence": min(1.0, 0.5 * len(recent)),
                "external": 1.0 if advisories else 0.0,
                "severity": 1.0 if weighted_up else 0.3,
            }
        elif key == "reporting_change":
            chan = src.new_channel_share(itype, month)
            evs = src.org_events(month, ["channel_launch", "awareness_campaign"], 45)
            b.claims.append(self._claim(
                f"Total tickets changed by {cs['total_change_pct']}% while {itype} changed by {cs['count_change_pct']}%.",
                "change_stats", "total_change_pct", cs["total_change_pct"], itype, month))
            b.claims.append(self._claim(
                f"{chan['new_channel_share_pct']}% of {itype} tickets came through new channels ({', '.join(chan['new_channels']) or 'none'}).",
                "new_channel_share", "new_channel_share_pct", chan["new_channel_share_pct"], itype, month))
            for e in evs:
                b.claims.append(Claim(text=f"On {e['date']}: {e['description']}.",
                                      citations=[f"EVENT:{e['date']}:{e['event_type']}"], must_contain=[e["date"]]))
            same_share = abs(self._rel_share_change(cs)) < 0.15
            uses_channel = chan["new_channel_share_pct"] > 0
            b.scores = {
                "numbers": 1.0 if same_share and cs["total_change_pct"] > 20 else 0.2,
                "evidence": 1.0 if chan["new_channel_share_pct"] >= 20 else 0.3 if uses_channel else 0.0,
                "external": 1.0 if evs and uses_channel else 0.3 if evs else 0.0,
                "severity": 1.0 if sev["high_share_pct"] <= sev["high_share_baseline_pct"] + 5 else 0.4,
            }
        elif key == "detection_change":
            evs = src.org_events(month, ["tool_rollout"], 60)
            for e in evs:
                b.claims.append(Claim(text=f"On {e['date']}: {e['description']}.",
                                      citations=[f"EVENT:{e['date']}:{e['event_type']}"], must_contain=[e["date"]]))
            earlier = src.org_events(month, ["tool_rollout"], 150)
            b.evidence.append("tool rollout within 60 days: " + ("yes" if evs else "no")
                              + ("; an older rollout exists but the rise did not follow it" if earlier and not evs else ""))
            b.scores = {"numbers": 0.5 if evs else 0.0, "evidence": 0.5 if evs else 0.0,
                        "external": 1.0 if evs else 0.0, "severity": 0.5}
        elif key == "single_source":
            dev = src.device_concentration(itype, month)
            excess = cs["count"] - cs["baseline"]
            dup = dev["top_count"] - 1
            b.claims.append(self._claim(
                f"{dev['top_count']} of {cs['count']} {itype} tickets ({dev['top_share_pct']}%) came from {dev['top_device']}.",
                "device_concentration", "top_count", dev["top_count"], itype, month))
            cases = self.ctx.store.query("incidents", f"{dev['top_device']} repeated detections duplicate tickets", k=3)
            cases = [c for c in cases if dev["top_device"] and dev["top_device"] in c.text]
            for c in cases[:1]:
                b.claims.append(Claim(text=f"Incident {c.metadata.get('case_id')} documents the repeated detections on {dev['top_device']}.",
                                      citations=[c.chunk_id], must_contain=[str(dev["top_device"])]))
            if dev["top_device"]:  # cite individual tickets (one ticket per chunk) as primary evidence
                tickets = self.ctx.store.all("tickets", where={"device_id": dev["top_device"], "month": month,
                                                               "category": itype})[:2]
                for t in tickets:
                    b.claims.append(Claim(text=f"Ticket {t.metadata['ticket_id']} ({t.metadata['date']}) is one of the "
                                               f"{itype} tickets from {dev['top_device']}.",
                                          citations=[t.chunk_id], must_contain=[t.metadata["ticket_id"], str(dev["top_device"])]))
            b.scores = {
                "numbers": 1.0 if excess > 0 and dup >= 0.7 * excess else 0.4 if dup > 0.3 * max(excess, 1) else 0.0,
                "evidence": 1.0 if cases else 0.3 if dev["top_share_pct"] >= 30 else 0.0,
                "external": 1.0 if cases else 0.0,
                "severity": 1.0 if sev["high_share_pct"] <= sev["high_share_baseline_pct"] + 5 else 0.4,
            }
        b.score = round(0.35 * b.scores["numbers"] + 0.25 * b.scores["evidence"]
                        + 0.25 * b.scores["external"] + 0.15 * b.scores["severity"], 3)
        return b

    def _expected(self, key: Optional[str], itype: str, month: str, cs: Dict) -> float:
        last, base = cs["count"], cs["baseline"]
        if key == "real_increase":
            return round(max(last, last + self.src.trend_slope(itype, month)), 1)
        if key in ("reporting_change", "detection_change"):
            return float(last)
        if key == "single_source":
            dev = self.src.device_concentration(itype, month)
            return float(round(max(base, last - (dev["top_count"] - 1)), 1))
        return round((last + base) / 2, 1)

    @staticmethod
    def _escalation(itype: str, key: Optional[str], expected: float, sev: Dict) -> str:
        if itype in ("ransomware",) and expected >= 0.5:
            return "High"
        if key == "real_increase" and sev["weighted_volume"] >= 10:
            return "High"
        if key in ("reporting_change", "single_source", "detection_change"):
            return "Low"
        return "Medium" if sev["high_share_pct"] >= 30 else "Low"

    # ================================================================ Tree of Thoughts
    def tree_of_thoughts(self, itype: str, month: str, cs: Dict) -> Dict:
        """Run the LangChain LCEL Tree-of-Thoughts controller (iris/tot_chain.py)."""
        return ToTController(self).run(itype, month, cs)

    def forecast_type(self, itype: str, month: str) -> Forecast:
        s, src = self.ctx.settings, self.src
        cs = src.change_stats(itype, month)
        sev = src.severity_profile(itype, month)
        window = f"{s.as_of.isoformat()} to {(s.as_of + timedelta(days=30)).isoformat()}"
        noticeable = cs["count"] >= 5 and abs(cs["count_change_pct"]) >= 25
        if not noticeable:
            expected = round((cs["count"] + 2 * cs["baseline"]) / 3, 1)
            return Forecast(
                incident_type=itype, window=window, last_month_count=cs["count"], baseline_count=cs["baseline"],
                change_pct=cs["count_change_pct"], expected_count=expected,
                p_increase=T.poisson_p_exceed(expected, cs["baseline"]),
                escalation_risk=self._escalation(itype, None, expected, sev), decision="stable",
                explanation_key=None, explanation="No noticeable change; forecast uses the recent average.",
                confidence=0.8, p_true=0.8, calls_used=0,
                claims=[self._claim(f"{itype}: {cs['count']} tickets last month against a 3-month average of {cs['baseline']}.",
                                    "count", None, cs["count"], itype, month)],
            )
        st = self.tree_of_thoughts(itype, month, cs)
        decision, key, best, ranked = st["decision"], st["key"], st["best"], st["ranked"]
        expected = self._expected(key, itype, month, cs)
        claims = [self._claim(f"{itype}: {cs['count']} tickets in {month} against a 3-month average of {cs['baseline']} "
                              f"({cs['count_change_pct']:+}%).", "count", None, cs["count"], itype, month)]
        if best and decision == "committed":
            claims += [c for c in best.claims if c.status == "verified"]
        return Forecast(
            incident_type=itype, window=window, last_month_count=cs["count"], baseline_count=cs["baseline"],
            change_pct=cs["count_change_pct"], expected_count=expected,
            p_increase=T.poisson_p_exceed(expected, cs["baseline"]),
            escalation_risk=self._escalation(itype, key, expected, sev), decision=decision,
            explanation_key=key,
            explanation=best.explanation if decision == "committed" else
            ("Two explanations are too close to call: " + " / ".join(b.explanation for b in ranked[:2])
             if decision == "tie_escalated" else "Insufficient evidence to explain the change."),
            confidence=best.score if best else 0.0, p_true=st["p_true"], branches=ranked + st["pruned"],
            claims=claims, calls_used=st["calls"], notes=st["notes"], p_true_source=st["p_true_source"],
            engine=st["engine"],
        )

    def forecast(self, month: Optional[str] = None, types: Optional[List[str]] = None) -> List[Forecast]:
        s = self.ctx.settings
        month = month or T.prev_months(s.as_of.strftime("%Y-%m"), 1)[0]
        present = sorted(self.ctx.tickets["category"].unique())
        out = []
        for itype in types or present:
            with self.ctx.tracer.span(self.name, "forecast_type", itype) as sp:
                f = self.forecast_type(itype, month)
                sp["detail"] = f"{itype}: {f.decision}, expected {f.expected_count}, P(True) {f.p_true}"
            self.ctx.memory.note(self.name, f"Why did {itype} change?", "tree_of_thoughts" if f.branches else "average",
                                 f"{f.decision}: {f.explanation}")
            out.append(f)
        return out
