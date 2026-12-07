"""Tree-of-Thoughts controller built with LangChain (LCEL).

Design document, "ToT roles to implementation tools":
    Thought generator  -> Forecaster agent with GPT-4o (proposes ~4 explanations)
    Evaluator          -> Reviewer agent + Python tools (numbers, sources)
    Controller         -> LangChain LCEL: beam search, pruning, stop conditions;
                          calls the Python tools (through MCP) and the ChromaDB retriever
    Memory             -> ChromaDB (+ MCP): nodes, scores and pruned branches

The chain is a pipeline of Runnables that passes one state dict along:

    level1_generate | level1_prune | level2_test | level3_review | decide | self_evaluate

Budgets (design document): 4 branches, beam width 2, depth 3, at most 10 reasoning
calls. Stop rules: commit at score >= 0.75 with a lead of >= 0.10, hand near-ties to
the analyst, otherwise "insufficient evidence" with the partial tree.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Dict, List

from langchain_core.output_parsers import JsonOutputParser
from langchain_core.prompts import ChatPromptTemplate
from langchain_core.runnables import RunnableLambda

from .models import Branch, Chunk

HYPOTHESES = {
    "real_increase": ("A real increase in attacks of this type",
                      "Check that the type's share of all tickets rose, that high-severity volume rose, "
                      "and whether a fresh advisory or recent past incidents confirm it."),
    "reporting_change": ("More reporting, not more attacks (new reporting channel or awareness campaign)",
                         "Check whether total tickets rose as much as this type, whether a new channel "
                         "carries many of the tickets, and look for a campaign or channel launch."),
    "detection_change": ("A new security tool is detecting more than the old one",
                         "Look for a tool rollout in the 60 days before the rise and compare the dates."),
    "single_source": ("One device or account is creating duplicate tickets",
                      "Check how many of this month's tickets came from the busiest device."),
}

GENERATE_PROMPT = ChatPromptTemplate.from_messages([
    ("system",
     "[IRIS:TOT_GENERATE] You are the Forecaster agent in a security operations centre. A monthly incident "
     "count changed. Propose explanations for the change, one per KEY below, in your own words, say how to "
     "check each one, and rate how plausible each is from 0 to 1 given ONLY the statistics provided. Python "
     "tools will test your explanations, so do not invent numbers.\n"
     "Reply with JSON: {{\"explanations\": [{{\"key\": KEY, \"explanation\": str, \"how_to_check\": str, "
     "\"plausibility\": number}}]}}\n{keys}"),
    ("human", "Incident type: {incident_type}\nMonth: {month}\nStatistics (computed by Python tools):\n{stats}"),
])


class ToTController:
    def __init__(self, forecaster):
        self.f = forecaster
        self.ctx = forecaster.ctx
        self.s = forecaster.ctx.settings
        self.chain = (RunnableLambda(self.level1_generate).with_config(run_name="level1_generate")
                      | RunnableLambda(self.level1_prune).with_config(run_name="level1_prune")
                      | RunnableLambda(self.level2_test).with_config(run_name="level2_test")
                      | RunnableLambda(self.level3_review).with_config(run_name="level3_review")
                      | RunnableLambda(self.decide).with_config(run_name="decide")
                      | RunnableLambda(self.self_evaluate).with_config(run_name="self_evaluate"))

    def run(self, incident_type: str, month: str, stats: Dict) -> Dict:
        state = {"incident_type": incident_type, "month": month, "stats": stats, "calls": 0, "notes": []}
        out = self.chain.invoke(state)
        self._persist(out)
        return out

    # ------------------------------------------------------------------ level 1: thoughts
    def level1_generate(self, st: Dict) -> Dict:
        src = self.f.src
        itype, month = st["incident_type"], st["month"]
        dev = src.device_concentration(itype, month)
        chan = src.new_channel_share(itype, month)
        st["quick"] = {"device": dev, "channel": chan,
                       "campaign_events": src.org_events(month, ["channel_launch", "awareness_campaign"], 45),
                       "tool_events": src.org_events(month, ["tool_rollout"], 60)}
        llm_thoughts: Dict[str, dict] = {}
        st["engine"] = "rules"
        if self.ctx.llm.available:
            try:
                model = self.ctx.llm.chat_model(json_mode=True)
                keys = "\n".join(f"KEY: {k} - {v[0]}" for k, v in list(HYPOTHESES.items())[: self.s.tot_branches])
                stats = json.dumps({**st["stats"], "busiest_device": dev, "new_channels": chan}, default=str)
                msg = (GENERATE_PROMPT | model).invoke({"keys": keys, "incident_type": itype, "month": month, "stats": stats})
                um = getattr(msg, "usage_metadata", None) or {}
                self.ctx.llm.add_usage(um.get("input_tokens", 0), um.get("output_tokens", 0))
                parsed = JsonOutputParser().parse(msg.content)
                for e in parsed.get("explanations", []):
                    if isinstance(e, dict) and e.get("key") in HYPOTHESES:
                        llm_thoughts[e["key"]] = e
                st["engine"] = "gpt-4o"
            except Exception as exc:  # noqa: BLE001 - fall back to the fixed explanations
                st["notes"].append(f"GPT-4o thought generation failed ({type(exc).__name__}); used the fixed explanations")
        st["calls"] += 2  # generate + quick score
        branches = []
        for key in list(HYPOTHESES)[: self.s.tot_branches]:
            text, how = HYPOTHESES[key]
            events = st["quick"]["tool_events"] if key == "detection_change" else st["quick"]["campaign_events"]
            tool_prior = self.f._prior(key, st["stats"], dev, chan, bool(events))
            thought = llm_thoughts.get(key, {})
            try:
                plaus = max(0.0, min(1.0, float(thought.get("plausibility"))))
            except (TypeError, ValueError):
                plaus = None
            prior = tool_prior if plaus is None else 0.5 * tool_prior + 0.5 * plaus
            branches.append(Branch(key=key, explanation=text, how_to_check=thought.get("how_to_check") or how,
                                   prior=round(prior, 3), level_reached=1, thought=str(thought.get("explanation", ""))[:400]))
        st["branches"] = sorted(branches, key=lambda b: b.prior, reverse=True)
        return st

    def level1_prune(self, st: Dict) -> Dict:
        w = self.s.tot_beam_width
        st["survivors"], st["pruned"] = st["branches"][:w], st["branches"][w:]
        for b in st["pruned"]:
            b.pruned_at, b.pruned_reason, b.score = 1, f"prior {b.prior} below the beam (width {w})", b.prior
        self.ctx.tracer.log("Forecaster", "tot_level1", f"{st['incident_type']} ({st['engine']}): kept "
                            f"{[b.key for b in st['survivors']]}, pruned {[b.key for b in st['pruned']]}")
        return st

    # ------------------------------------------------------------------ level 2: tools + retrieval
    def level2_test(self, st: Dict) -> Dict:
        tested = []
        for b in st["survivors"]:
            if st["calls"] + 2 > self.s.tot_max_calls:
                st["notes"].append("call budget reached before level 2 finished")
                break
            st["calls"] += 2
            nb = self.f._test(b.key, st["incident_type"], st["month"], st["stats"])
            nb.prior, nb.thought, nb.how_to_check = b.prior, b.thought, b.how_to_check
            tested.append(nb)
        st["tested"] = tested
        self.ctx.tracer.log("Forecaster", "tot_level2", f"{st['incident_type']}: " + ", ".join(f"{b.key}={b.score}" for b in tested))
        return st

    # ------------------------------------------------------------------ level 3: Reviewer fact-check
    def level3_review(self, st: Dict) -> Dict:
        if self.f.verify is None:
            return st
        for b in st["tested"]:
            if st["calls"] + 1 > self.s.tot_max_calls - 1:   # keep one call for P(True)
                st["notes"].append("call budget reached before level 3 finished")
                break
            st["calls"] += 1
            checked = self.f.verify(b.claims)
            ok = [c for c in checked if c.status == "verified"]
            frac = len(ok) / len(checked) if checked else 0.5
            b.claims, b.level_reached = checked, 3
            if frac < 1.0:
                b.evidence.append(f"Reviewer rejected {len(checked) - len(ok)} of {len(checked)} claims")
            b.score = round(b.score * (0.5 + 0.5 * frac), 3)
        self.ctx.tracer.log("Forecaster", "tot_level3", f"{st['incident_type']}: " + ", ".join(f"{b.key}={b.score}" for b in st["tested"]))
        return st

    # ------------------------------------------------------------------ stop rules
    def decide(self, st: Dict) -> Dict:
        tested = sorted(st["tested"], key=lambda b: b.score, reverse=True)
        best = tested[0] if tested else None
        runner = tested[1] if len(tested) > 1 else None
        margin = best.score - (runner.score if runner else 0) if best else 0
        if runner:
            runner.pruned_at, runner.pruned_reason = 3, "lost to the selected explanation at level 3"
        if best and best.score >= self.s.tot_commit_threshold and margin >= self.s.tot_tie_margin:
            st["decision"], st["key"] = "committed", best.key
        elif best and best.score >= self.s.tot_commit_threshold:
            st["decision"], st["key"] = "tie_escalated", None
            st["notes"].append(f"top two explanations within {self.s.tot_tie_margin}: analyst decides")
        else:
            st["decision"], st["key"] = "insufficient_evidence", None
            st["notes"].append("no explanation reached the commit threshold; showing the partial tree")
        st["best"], st["runner"], st["ranked"] = best, runner, tested
        return st

    # ------------------------------------------------------------------ P(True) self-evaluation
    def self_evaluate(self, st: Dict) -> Dict:
        best, runner = st["best"], st["runner"]
        if not best:
            st["p_true"], st["p_true_source"] = 0.0, "proxy"
            return st
        share = best.score / (best.score + (runner.score if runner else 0) or 1)
        proxy = round(0.5 * best.score + 0.5 * share, 3)
        st["p_true"], st["p_true_source"] = proxy, "proxy"
        if self.ctx.llm.available and st["calls"] < self.s.tot_max_calls:
            st["calls"] += 1
            s = st["stats"]
            question = (f"Why did {st['incident_type']} tickets change from a 3-month average of {s['baseline']} to "
                        f"{s['count']} in {st['month']}? Evidence: " +
                        "; ".join(c.text for c in best.claims if c.status == "verified")[:1500])
            samples = [b.thought or b.explanation for b in st["branches"]]
            p = self.ctx.llm.p_true(question, best.thought or best.explanation, samples)
            if p is not None:
                st["p_true"], st["p_true_source"] = p, "gpt-4o"
        return st

    # ------------------------------------------------------------------ memory
    def _persist(self, st: Dict) -> None:
        """Store every node, score and pruned branch in ChromaDB (tot_nodes) for all agents and MCP."""
        created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
        run = self.ctx.tracer.run_id
        chunks: List[Chunk] = []
        for b in st["branches"]:
            final = next((t for t in st.get("tested", []) if t.key == b.key), b)
            status = "selected" if final.key == st.get("key") else (f"pruned_level_{final.pruned_at}" if final.pruned_at else "kept")
            text = f"{st['incident_type']} {st['month']}: {final.explanation}. {final.thought} Score {final.score}."
            chunks.append(Chunk(f"TOT-{run}-{st['incident_type']}-{b.key}", text, {
                "incident_type": st["incident_type"], "month": st["month"], "run_id": run, "key": b.key,
                "level": final.level_reached, "prior": float(final.prior), "score": float(final.score),
                "status": status, "decision": st.get("decision", ""), "created": created,
                "source_type": "tot_node"}))
        try:
            self.ctx.store.add("tot_nodes", chunks)
        except Exception as exc:  # noqa: BLE001 - memory is best effort
            st["notes"].append(f"could not store reasoning nodes: {type(exc).__name__}")
