"""A local, OpenAI-compatible FAKE GPT-4o used only for tests.

It lets the full GPT-4o pipeline (OpenAI SDK, LangChain ChatOpenAI, CrewAI agents,
OpenAI embeddings) run without an API key or internet:

    python tests/fake_openai/server.py 8765
    OPENAI_BASE_URL=http://127.0.0.1:8765/v1 OPENAI_API_KEY=test python -m api

Answers are deterministic and SIMULATED. Never report results produced with this
server as GPT-4o results. Test switches inside the input text:
    MOCK:INVALID_ID   extraction also returns technique T9999 (must be discarded)
    MOCK:FAKE_QUOTE   extraction returns a quote that is not in the report (must be rejected)
    MOCK:INVENT       narratives include a number that is not in the verified facts
    MOCK:FAIL         the server returns HTTP 500 (tests the fallback path)
    MOCK:BADSOURCE    "My read" / lookup cite a source that is not in the evidence bundle
"""

from __future__ import annotations

import json
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from iris.agents.ingestion import classify_severity, classify_type, map_techniques  # noqa: E402
from iris.embeddings import local_embed  # noqa: E402
from iris.threat_intel import AttackKB  # noqa: E402

KB = AttackKB()
EMBED_DIM = 1536


def _text(messages) -> str:
    parts = []
    for m in messages:
        c = m.get("content")
        if isinstance(c, list):
            c = " ".join(x.get("text", "") for x in c if isinstance(x, dict))
        parts.append(c or "")
    return "\n".join(parts)


def _extract(report: str) -> dict:
    itype, _ = classify_type(report)
    sev, cue = classify_severity(report)
    ids, evidence = map_techniques(report, KB)
    low = report.lower()
    techs = []
    for tid in ids:
        word = evidence[tid][0]
        i = low.find(word)
        techs.append({"id": tid, "evidence": report[i:i + len(word)]})
    if "MOCK:INVALID_ID" in report:
        techs.append({"id": "T9999", "evidence": report[:20]})
    if "MOCK:FAKE_QUOTE" in report:
        techs.append({"id": "T1059.001", "evidence": "the attacker ran a PowerShell script from the moon"})
    return {"incident_type": itype, "severity": sev, "severity_reason": f"report mentions '{cue}'",
            "techniques": techs, "affected_assets": [], "incident_id": None, "date": None}


def _tot(prompt: str) -> dict:
    keys = re.findall(r"KEY: (\w+)", prompt) or ["real_increase", "reporting_change", "detection_change", "single_source"]
    return {"explanations": [{"key": k, "explanation": f"(simulated) explanation '{k}'",
                              "how_to_check": "(simulated) check with the tools", "plausibility": 0.5} for k in keys[:4]]}


def _bundle(text: str) -> list:
    body = text.split("EVIDENCE BUNDLE:", 1)[-1].split("\n\n", 1)[0]
    return re.findall(r"^\[([^\]]+)\] (.*)$", body, re.M)


def _my_read(text: str) -> dict:
    items = _bundle(text)
    pts = [{"text": f"(simulated) {v[:160]}", "source": k} for k, v in items[:3]]
    out = {"verdict": "(simulated GPT-4o) " + (items[0][1][:80] if items else "no evidence"),
           "level": "escalate" if re.search(r"Critical|High|recurring", text) else "monitor",
           "summary": "(simulated GPT-4o) " + (items[0][1][:200] if items else ""),
           "drivers": pts[:2], "considered": pts[2:3], "would_change": pts[:1],
           "assumptions": ["(simulated) the ticket export is complete"]}
    if "MOCK:INVENT" in text:
        out["summary"] += " Analysts expect 999 incidents next month."
    if "MOCK:BADSOURCE" in text:
        out["drivers"] = [{"text": "(simulated) invented point", "source": "NOT-IN-BUNDLE"}]
    return out


def _lookup(text: str) -> dict:
    items = _bundle(text)
    if "MOCK:BADSOURCE" in text:
        return {"answer": "(simulated) answer", "points": [{"text": "invented", "source": "NOT-IN-BUNDLE"}]}
    return {"answer": "(simulated GPT-4o) " + (items[0][1][:150] if items else "No evidence."),
            "points": [{"text": f"(simulated) {v[:160]}", "source": k} for k, v in items[:3]]}


def answer(body: dict) -> dict:
    msgs = body.get("messages", [])
    text = _text(msgs)
    usage_in = max(1, len(text) // 4)
    content, tool_calls, logprobs = None, None, None
    if "[IRIS:EXTRACT]" in text:
        report = msgs[-1].get("content", "")
        content = json.dumps(_extract(report))
    elif "[IRIS:ROUTE]" in text:
        q = msgs[-1].get("content", "").lower()
        intent = "forecast" if re.search(r"forecast|trend|why|rise|increase|next 30|brief", q) else "lookup"
        content = json.dumps({"intent": intent, "incident_types": [t for t in ("phishing", "malware", "ransomware",
                              "unauthorized_access", "spam") if t.replace("_", " ") in q]})
    elif "[IRIS:MY_READ]" in text:
        content = json.dumps(_my_read(text))
    elif "[IRIS:LOOKUP]" in text:
        content = json.dumps(_lookup(text))
    elif "[IRIS:TOT_GENERATE]" in text:
        content = json.dumps(_tot(text))
    elif "[IRIS:PTRUE]" in text:
        content = "A"
        logprobs = {"content": [{"token": "A", "logprob": -0.223, "bytes": None,
                                 "top_logprobs": [{"token": "A", "logprob": -0.223, "bytes": None},
                                                  {"token": "B", "logprob": -1.609, "bytes": None}]}]}
    elif "[IRIS:NARRATIVE]" in text or "[IRIS:BRIEF_SUMMARY]" in text:
        facts = [l.strip("- ").strip() for l in text.split("FACTS:", 1)[-1].splitlines() if l.strip().startswith("-")]
        content = "(simulated GPT-4o) " + (facts[0] if facts else "No verified facts were provided.")
        if "MOCK:INVENT" in text:
            content += " Analysts expect 999 incidents next month."
    elif body.get("tools"):
        has_result = any(m.get("role") == "tool" for m in msgs)
        tool_m = re.search(r"TOOL: (\w+)", text)
        args_m = re.search(r"TOOL_ARGS: (\{.*?\})\s*$", text, re.M)
        names = [t["function"]["name"] for t in body["tools"]]
        if not has_result and tool_m and tool_m.group(1) in names:
            tool_calls = [{"id": "call_1", "type": "function",
                           "function": {"name": tool_m.group(1), "arguments": args_m.group(1) if args_m else "{}"}}]
        else:
            last = next((m.get("content") for m in reversed(msgs) if m.get("role") == "tool"), "")
            content = "(simulated GPT-4o) Task complete. Tool result: " + str(last)[:300]
    else:
        content = "(simulated GPT-4o) ok"
    msg = {"role": "assistant", "content": content}
    if tool_calls:
        msg["tool_calls"] = tool_calls
    out_tokens = max(1, len(content or "") // 4)
    return {"id": "fake", "object": "chat.completion", "created": 0, "model": body.get("model", "gpt-4o"),
            "choices": [{"index": 0, "message": msg, "logprobs": logprobs,
                         "finish_reason": "tool_calls" if tool_calls else "stop"}],
            "usage": {"prompt_tokens": usage_in, "completion_tokens": out_tokens, "total_tokens": usage_in + out_tokens}}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):  # health check
        self._send(200, {"ok": True})

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        if "MOCK:FAIL" in json.dumps(body):
            return self._send(500, {"error": {"message": "simulated outage", "type": "server_error"}})
        if self.path.endswith("/embeddings"):
            inp = body["input"] if isinstance(body["input"], list) else [body["input"]]
            data = []
            for i, t in enumerate(inp):
                v = local_embed(t if isinstance(t, str) else " ")
                data.append({"object": "embedding", "index": i, "embedding": v + [0.0] * (EMBED_DIM - len(v))})
            toks = sum(len(str(t)) // 4 for t in inp)
            return self._send(200, {"object": "list", "data": data, "model": body.get("model"),
                                    "usage": {"prompt_tokens": toks, "total_tokens": toks}})
        return self._send(200, answer(body))

    def _send(self, code, obj):
        data = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


def start(port: int = 0):
    """Start in a background thread; returns (server, base_url)."""
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}/v1"


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    print(f"Fake GPT-4o listening on http://127.0.0.1:{port}/v1 (SIMULATED answers, tests only)")
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
