import { useEffect, useState } from "react";
import { api } from "../api.js";
import { Badge, Expander, Table } from "../components/ui.jsx";

/** Turn one raw trace event into a line an analyst can read without knowing the internals. */
const SAY = {
  my_read: "Analysis written and checked",
  route: "Draft routed for review",
  crew_forecast: "CrewAI forecast run completed",
  crew_report: "CrewAI report run completed",
  verify_claims: "Claims verified against their sources",
  forecast_type: "Incident type forecast",
  tot_level1: "Tree of Thoughts — explanations proposed",
  tot_level2: "Tree of Thoughts — best explanations tested",
  tot_level3: "Tree of Thoughts — winner fact-checked",
  ingest_report: "Report read and structured",
  extract: "Facts extracted from the report",
  map_attack: "Mapped to MITRE ATT&CK",
  similar_incidents: "Similar past incidents retrieved",
  draft_post_incident_review: "Post-incident review drafted",
  decision: "Analyst decision recorded",
  decision_approved: "Analyst approved the draft",
  decision_edited: "Analyst edited the draft",
  decision_rejected: "Analyst rejected the draft",
  feedback_loop: "Rejection sent back to the Reviewer",
  requeued: "Revised draft returned to the review queue",
  memory_write: "Lesson saved to long-term memory",
  guardrail_block: "Guardrail blocked an output",
};

const TONE = { blocked: "amber", fallback: "amber", error: "amber" };

export default function Audit() {
  const [data, setData] = useState(null);
  const [agent, setAgent] = useState("all");

  useEffect(() => {
    api.audit().then(setData);
  }, []);
  if (!data) return null;

  const agents = [...new Set(data.events.map((e) => e.agent))].sort();
  const rows = data.events.filter((e) => agent === "all" || e.agent === agent);

  return (
    <div>
      <div className="page-title">Audit log</div>
      <div className="page-sub">Every agent action, approval and correction recorded automatically</div>

      <div className="btn-row" style={{ marginTop: 0, marginBottom: ".8rem" }}>
        <select value={agent} onChange={(e) => setAgent(e.target.value)} aria-label="Filter by agent">
          <option value="all">all agents</option>
          {agents.map((a) => (
            <option key={a}>{a}</option>
          ))}
        </select>
      </div>

      <div className="card" style={{ padding: ".75rem 1rem" }}>
        {rows.slice(0, 120).map((e, i, arr) => (
          <div className="audit-row" key={i} style={i === arr.length - 1 ? { borderBottom: "none" } : undefined}>
            <div className="audit-time">{(e.ts || "").slice(11) || e.ts}</div>
            <div className="grow">
              <div className="audit-action">
                {SAY[e.action] || e.action.replaceAll("_", " ")}
                {e.status && e.status !== "ok" && <> <Badge tone={TONE[e.status] || "blue"}>{e.status}</Badge></>}
              </div>
              <div className="audit-who">
                {e.agent} agent
                {e.detail ? ` · ${e.detail}` : ""}
              </div>
            </div>
          </div>
        ))}
        {rows.length === 0 && <span className="muted tiny">Nothing recorded yet.</span>}
      </div>

      <Expander icon="logs" title="Raw trace, with run ids and timings">
        <Table
          columns={[
            { label: "Time", key: "ts" },
            { label: "Run", key: "run_id" },
            { label: "Agent", key: "agent" },
            { label: "Action", key: "action" },
            { label: "Status", key: "status" },
            { label: "ms", key: "ms" },
            { label: "Detail", key: "detail" },
          ]}
          rows={rows.slice(0, 400)}
        />
      </Expander>

      {data.overrides?.length > 0 && (
        <Expander icon="clipboard-list" title={`Analyst edits and rejections (${data.overrides.length})`}>
          <Table columns={Object.keys(data.overrides[0]).map((k) => ({ key: k, label: k.replaceAll("_", " ") }))} rows={data.overrides} />
        </Expander>
      )}
    </div>
  );
}
