import { useState } from "react";
import { Badge, Spinner } from "./ui.jsx";

const STATE_ICON = { running: "◌", done: "✓", skipped: "⤼", blocked: "⛔" };

function ToolRow({ e }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="trace-row tool">
      <div className="trace-line" onClick={() => setOpen(!open)}>
        <span className="trace-check">✓</span>
        <code className="trace-name">{e.name}</code>
        <span className="trace-args">{e.args}</span>
        <span className="trace-ms">{e.ms} ms</span>
      </div>
      <div className="trace-sub">
        <Badge tone={!e.via ? "neutral" : e.via.startsWith("mcp") ? "model" : e.via.startsWith("CrewAI") ? "good" : "neutral"}>{e.via}</Badge>
        <span className={open ? "trace-result open" : "trace-result"}>{e.result}</span>
        <button className="link small" onClick={() => setOpen(!open)}>{open ? "show less" : "show more"}</button>
      </div>
    </div>
  );
}

function LlmRow({ e }) {
  return (
    <div className="trace-row llm">
      <div className="trace-line">
        <span className="trace-check">✦</span>
        <code className="trace-name">{e.model}</code>
        <span className="trace-args">{e.purpose.replace("_", " ")}</span>
        <span className="trace-ms">{e.tokens} tok · {e.ms} ms</span>
      </div>
    </div>
  );
}

function StepRow({ e }) {
  return (
    <div className={`trace-row step step-${e.state}`}>
      <div className="trace-line">
        <span className="trace-check">{STATE_ICON[e.state] || "•"}</span>
        <b className="trace-agent">{e.agent}</b>
        <span>{e.message}</span>
        <span className="trace-ms">{e.t}s</span>
      </div>
    </div>
  );
}

function AuditRow({ e }) {
  const tone = { blocked: "bad", fallback: "warn", error: "bad" }[e.status];
  return (
    <div className={`trace-row audit ${tone ? "audit-" + tone : ""}`}>
      <div className="trace-line">
        <span className="trace-check">{tone ? "!" : "·"}</span>
        <span className="trace-agent muted">{e.agent}</span>
        <code className="trace-name">{e.action}</code>
        <span className="trace-args">{e.detail}</span>
        {e.ms ? <span className="trace-ms">{e.ms} ms</span> : null}
      </div>
    </div>
  );
}

// The live trace: agent steps, tool calls (MCP / ChromaDB), GPT-4o calls and guardrail decisions.
export default function Trace({ events, live, showAudit, setShowAudit }) {
  const shown = events.filter((e) => e.type !== "end" && (showAudit || e.type !== "trace"));
  return (
    <div className="trace">
      <div className="trace-toolbar">
        <label className="small">
          <input type="checkbox" checked={showAudit} onChange={(e) => setShowAudit(e.target.checked)} /> include
          audit-log entries
        </label>
        {live && (
          <span className="small muted">
            <Spinner /> streaming
          </span>
        )}
      </div>
      {shown.map((e, i) =>
        e.type === "tool" ? (
          <ToolRow key={i} e={e} />
        ) : e.type === "llm" ? (
          <LlmRow key={i} e={e} />
        ) : e.type === "step" ? (
          <StepRow key={i} e={e} />
        ) : e.type === "trace" ? (
          <AuditRow key={i} e={e} />
        ) : e.type === "error" ? (
          <div key={i} className="trace-row audit audit-bad">
            <div className="trace-line">
              <span className="trace-check">!</span>
              {e.message}
            </div>
          </div>
        ) : null
      )}
    </div>
  );
}

export function StatusPanel({ events, live, result }) {
  const steps = events.filter((e) => e.type === "step");
  const done = steps.filter((e) => e.state === "done").length;
  const running = live ? steps.filter((e) => e.state === "running").length - done : 0;
  const tools = events.filter((e) => e.type === "tool");
  const llm = events.filter((e) => e.type === "llm");
  const warnings = events.filter((e) => e.type === "trace" && ["blocked", "fallback", "error"].includes(e.status));
  const sources = {};
  tools.forEach((t) => {
    const k = t.name.startsWith("chroma.") ? "ChromaDB (" + t.name.slice(7) + ")" : "MCP: " + t.name;
    sources[k] = (sources[k] || 0) + 1;
  });
  const tokens = llm.reduce((a, e) => a + (e.tokens || 0), 0);
  return (
    <aside className="status-panel">
      <h4>Status</h4>
      <dl>
        <dt>Steps complete</dt>
        <dd>{done}</dd>
        <dt>Running</dt>
        <dd>{Math.max(0, running)}</dd>
        <dt>Tool calls</dt>
        <dd>{tools.length}</dd>
        <dt>GPT-4o calls (SDK)</dt>
        <dd>{llm.length}</dd>
        <dt>Guardrail / fallback notes</dt>
        <dd className={warnings.length ? "warn-text" : ""}>{warnings.length}</dd>
        {result && (
          <>
            <dt>Total tokens (all frameworks)</dt>
            <dd>{(result.usage?.total_tokens || tokens).toLocaleString()}</dd>
            <dt>Time</dt>
            <dd>{result.seconds}s</dd>
          </>
        )}
      </dl>
      <h4>Sources queried</h4>
      {Object.keys(sources).length === 0 && <p className="muted small">None yet.</p>}
      <ul className="sources">
        {Object.entries(sources).map(([k, n]) => (
          <li key={k}>
            <span>{k}</span>
            <Badge>{n}</Badge>
          </li>
        ))}
      </ul>
    </aside>
  );
}
