import { useState } from "react";
import { Badge, Card, Markdown, Notice, Table, Tabs, riskTone } from "./ui.jsx";
import ReasoningTree from "./ReasoningTree.jsx";

const pct = (x) => `${Math.round(x * 100)}%`;

function Routing({ items }) {
  return (
    <div className="stack">
      {items.map((it) => (
        <div key={it.item_id} className="route-item">
          <b>{it.title}</b> <Badge tone={it.status === "pending" ? "warn" : "good"}>{it.status}</Badge>{" "}
          <Badge tone={riskTone[it.risk_level]}>risk {it.risk_level}</Badge> <span className="muted small">P(True) {it.p_true.toFixed(2)}</span>
          <div className="pill-row">
            {(it.triggers.length ? it.triggers : ["no triggers"]).map((t) => (
              <Badge key={t} tone={it.triggers.length ? "warn" : "neutral"}>{t}</Badge>
            ))}
          </div>
        </div>
      ))}
    </div>
  );
}

function CrewNotes({ notes }) {
  if (!notes || Object.keys(notes).length === 0) return <p className="muted">No CrewAI notes for this run.</p>;
  return (
    <div className="stack">
      {Object.entries(notes).map(([agent, note]) => (
        <p key={agent}>
          <b>{agent} agent:</b> {note}
        </p>
      ))}
    </div>
  );
}

function Claims({ claims }) {
  return (
    <Table
      columns={[
        { label: "Check", render: (c) => <Badge tone={c.status === "verified" ? "good" : "bad"}>{c.status}</Badge> },
        { label: "Claim", key: "text" },
        { label: "Citations", render: (c) => c.citations.join(", ") },
        { label: "Reviewer note", key: "reason", className: "muted" },
      ]}
      rows={claims}
    />
  );
}

export function ReportDetails({ r }) {
  const c = r.case;
  const quarantined = c.status === "quarantined";
  return (
    <>
      {quarantined && (
        <Notice tone="bad">
          <b>Held at the input guardrail.</b> The report contains text that tries to instruct the system, so it was not
          sent to GPT-4o, not indexed, and no agent acted on it. It is in the Review queue for the analyst.
        </Notice>
      )}
      {c.flags.length > 0 && (
        <div className="pill-row">
          {c.flags.map((f) => (
            <Badge key={f} tone={quarantined ? "bad" : "warn"}>{f}</Badge>
          ))}
        </div>
      )}
      <Tabs
        tabs={[
          { label: "Structured case", body: <Markdown text={r.case_markdown} /> },
          {
            label: "ATT&CK mapping",
            body: (
              <>
                <p>
                  Extracted by <b>{c.engine}</b>
                  {c.severity_reason ? ` · severity reason: ${c.severity_reason}` : ""}
                </p>
                <Table
                  columns={[
                    { label: "Technique", render: (t) => <code>{t.id}</code> },
                    { label: "Name", key: "name" },
                    { label: "Tactic", key: "tactic" },
                    { label: "Evidence quote in the report", render: (t) => <i>“{t.evidence.join(" / ")}”</i> },
                  ]}
                  rows={r.techniques}
                  empty="No technique mapped."
                />
                <p className="muted small">
                  IDs are checked against the official MITRE ATT&CK list through the MCP server; a technique whose
                  quote is not in the report is discarded.
                </p>
              </>
            ),
          },
          {
            label: `Similar incidents (${r.similar.length})`,
            body: quarantined ? (
              <p className="muted">Retrieval was not run because the report was held.</p>
            ) : (
              <>
                {r.recurring.map((rec) => (
                  <Notice key={rec.case_id} tone="warn">
                    <b>Recurring root cause</b> with {rec.case_id}: {rec.shared_themes.join(", ")}
                  </Notice>
                ))}
                {r.weak_evidence && <Notice>No close past incident was found (weak evidence), so the case goes to the analyst.</Notice>}
                <Table
                  columns={[
                    { label: "Case", render: (h) => h.metadata.case_id },
                    { label: "Date", render: (h) => h.metadata.date },
                    { label: "Type", render: (h) => h.metadata.incident_type },
                    { label: "Similarity", render: (h) => h.score.toFixed(3) },
                    { label: "Cited chunk", render: (h) => <code>{h.id}</code> },
                  ]}
                  rows={r.similar}
                />
              </>
            ),
          },
          r.pir && {
            label: "Post-incident review draft",
            body: (
              <>
                <Markdown text={r.pir.markdown} />
                <h4>Reviewer's citation check</h4>
                <Claims claims={r.pir.claims} />
              </>
            ),
          },
          {
            label: "Behind the scenes",
            body: (
              <>
                <h4>Where each draft was routed</h4>
                <Routing items={r.items} />
                <h4 style={{ marginTop: 18 }}>CrewAI agent notes</h4>
                <CrewNotes notes={r.crew_notes} />
              </>
            ),
          },
        ]}
      />
    </>
  );
}

/** The forecast as a row of bars, longest first: the shape of next month at a glance.
 *  The bar length is the chance the type comes in above its 3-month average. */
function ForecastBars({ rows }) {
  const [all, setAll] = useState(false);
  const sorted = [...rows].sort((a, b) => b.p_increase - a.p_increase);
  const moved = sorted.filter((x) => Math.abs(x.change_pct) >= 10);
  const shown = all || moved.length === 0 ? sorted : moved;
  return (
    <>
      {shown.map((x) => (
        <div className="fc-bar-row" key={x.incident_type}>
          <div className="fc-bar-label">{x.incident_type.replaceAll("_", " ")}</div>
          <div className="fc-bar-track">
            <div className={"fc-bar-fill" + (Math.abs(x.change_pct) < 10 ? " flat" : "")} style={{ width: `${Math.round(x.p_increase * 100)}%` }} />
          </div>
          <div className="fc-bar-pct">{x.change_pct > 0 ? "+" : ""}{x.change_pct}%</div>
          <Badge tone={riskTone[x.escalation_risk.toLowerCase()]}>{x.escalation_risk}</Badge>
        </div>
      ))}
      <p className="muted small" style={{ marginTop: 10 }}>
        Bar length is the chance this type comes in above its three-month average. The percentage is how last month compared with
        that average. Blue means the type moved enough to be worth explaining; grey means it held steady.
      </p>
      {moved.length > 0 && moved.length < sorted.length && (
        <button className="link small" onClick={() => setAll(!all)}>
          {all ? `Show only the ${moved.length} types that moved` : `Show all ${sorted.length} incident types`}
        </button>
      )}
    </>
  );
}

export function ForecastDetails({ r, chart }) {
  const changed = r.forecasts.filter((f) => f.branches.length);
  const [pick, setPick] = useState(
    (changed.find((f) => r.focus && r.focus.includes(f.incident_type)) || changed[0] || {}).incident_type
  );
  const f = changed.find((x) => x.incident_type === pick);
  const tone = { committed: "good", tie_escalated: "warn", insufficient_evidence: "bad" };
  return (
    <Tabs
      tabs={[
        { label: "What to expect", body: <ForecastBars rows={r.forecasts} /> },
        {
          label: "Reasoning tree",
          body: changed.length ? (
            <>
              <div className="row">
                <label>
                  Incident type{" "}
                  <select value={pick} onChange={(e) => setPick(e.target.value)}>
                    {changed.map((x) => (
                      <option key={x.incident_type}>{x.incident_type}</option>
                    ))}
                  </select>
                </label>
              </div>
              {f && (
                <>
                  <Notice tone={tone[f.decision]}>
                    <b>{f.decision.replaceAll("_", " ")}</b>: {f.explanation} (confidence {f.confidence.toFixed(2)}, P(True){" "}
                    {f.p_true.toFixed(2)} {f.p_true_source === "gpt-4o" ? "from GPT-4o self-evaluation" : "score-based proxy"},{" "}
                    {f.calls_used} reasoning calls, thoughts by {f.engine})
                  </Notice>
                  <ReasoningTree f={f} />
                  <Table
                    columns={[
                      { label: "Explanation", key: "explanation" },
                      { label: "GPT-4o thought", render: (b) => b.thought || "-" },
                      { label: "Prior (L1)", render: (b) => b.prior.toFixed(2) },
                      { label: "Score", render: (b) => b.score.toFixed(2) },
                      { label: "Pruned", render: (b) => b.pruned_reason || "-" },
                    ]}
                    rows={f.branches}
                  />
                  <p className="muted small">
                    Level-2 score = numbers 35% + evidence 25% + external confirmation 25% + severity 15%. Every node is also
                    stored in ChromaDB (tot_nodes) and readable through the MCP tool get_reasoning_tree.
                  </p>
                </>
              )}
            </>
          ) : (
            <p className="muted">No incident type changed enough to need a Tree of Thoughts.</p>
          ),
        },
        ...(chart ? [{ label: "Ticket trend", body: chart }] : []),
        { label: "Executive brief draft", body: <Markdown text={r.brief} /> },
        {
          label: "Behind the scenes",
          body: (
            <>
              <h4>Where each draft was routed</h4>
              <Routing items={r.items} />
              <h4 style={{ marginTop: 18 }}>CrewAI agent notes</h4>
              <CrewNotes notes={r.crew_notes} />
            </>
          ),
        },
      ]}
    />
  );
}

export function LookupDetails({ r }) {
  return (
    <Card title="Answer" right={<Badge tone={r.status === "ok" ? "good" : "warn"}>{r.status}</Badge>}>
      <p className="read-summary">{r.answer}</p>
      {r.points.length > 0 && (
        <ul className="answer-points">
          {r.points.map((p, i) => (
            <li key={i}>
              {p.text} <code className="source-chip static">{p.source}</code>
            </li>
          ))}
        </ul>
      )}
      <details>
        <summary>Evidence bundle ({r.evidence.length} items)</summary>
        <Table columns={[{ label: "Id", render: (e) => <code>{e.id}</code> }, { label: "Text", key: "text" }]} rows={r.evidence} />
      </details>
    </Card>
  );
}
