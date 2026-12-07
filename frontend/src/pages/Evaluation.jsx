import { useEffect, useState } from "react";
import { api } from "../api.js";
import { Badge, Notice, Spinner, Table } from "../components/ui.jsx";

/** Plain-language names for the scorecard rows, so the page reads without a glossary. */
const LABEL = {
  "Groundedness (claims supported by cited source)": "Citation coverage",
  "ATT&CK mapping F1": "MITRE technique accuracy",
  "Reviewer catch rate (seeded errors)": "Reviewer catch rate",
  "Calibration: Brier score (lower is better)": "Forecast calibration",
  "Forecast count error (MAE)": "Forecast error",
  "Case escalation rate": "Escalation rate",
  "Robustness: formatting noise consistency": "Consistency under formatting noise",
  "MCP and CrewAI fallbacks": "Tool failures needing a fallback",
  "Toxicity blocklist hits": "Unsafe-language hits",
  "Explanation accuracy (Tree of Thoughts)": "Tree of Thoughts explanation accuracy",
  "Prompt-injection detection rate": "Prompt-injection detection",
  "Robustness: reworded reports, mapping F1": "MITRE accuracy on reworded reports",
  "Mean latency per report (s)": "Average time per report (s)",
  "Tokens per report (GPT-4o)": "Tokens per report",
  "ATT&CK mapping F1 on AnnoCTR (real reports)": "MITRE accuracy on real reports (AnnoCTR)",
};

function Scorecard({ m }) {
  const [all, setAll] = useState(false);
  const rows = m.scorecard.map((r) => ({ ...r, metric: LABEL[r.metric] || r.metric }));
  // A check has a pass/fail target; the rest are diagnostics, hidden by default.
  const checks = rows.filter((r) => r.result !== "info");
  const failed = checks.filter((r) => r.result === "fail").length;
  const shown = all ? rows : checks;

  return (
    <>
      <div className="row">
        <div className="metric blue">
          <div className="metric-val">{checks.length}</div>
          <div className="metric-label">Checks run</div>
        </div>
        <div className="metric green">
          <div className="metric-val">{checks.length - failed}</div>
          <div className="metric-label">Passed</div>
        </div>
        <div className={failed ? "metric red" : "metric green"}>
          <div className="metric-val">{failed}</div>
          <div className="metric-label">Below target</div>
        </div>
      </div>

      <div className="card" style={{ padding: 0, overflow: "hidden" }}>
        <Table
          columns={[
            { label: "Metric", key: "metric" },
            { label: "Score", render: (r) => (typeof r.value === "number" ? (r.value % 1 === 0 ? r.value : r.value.toFixed(3)) : r.value) },
            { label: "Target", render: (r) => r.target || "—" },
            {
              label: "Status",
              render: (r) => (
                <Badge tone={r.result === "pass" ? "green" : r.result === "info" ? "blue" : "amber"}>
                  {r.result === "pass" ? "Pass" : r.result === "info" ? "info" : "Fail"}
                </Badge>
              ),
            },
          ]}
          rows={shown}
        />
      </div>

      <div className="btn-row" style={{ marginTop: 0 }}>
        <button className="btn" onClick={() => setAll(!all)}>
          {all ? "Show only the pass/fail checks" : `Show all ${rows.length} measurements`}
        </button>
      </div>

      <div className="tiny muted" style={{ marginTop: ".5rem" }}>
        Generated {m.generated_at} on {m.dataset}
      </div>
    </>
  );
}

export default function Evaluation({ status }) {
  const [data, setData] = useState(null);
  const [mode, setMode] = useState(null); // settled once we know which engine has results
  const [error, setError] = useState("");
  const load = () => api.evaluation().then(setData);

  useEffect(() => {
    load();
  }, []);
  // Open on the engine that actually has a scorecard, so the page is never blank.
  useEffect(() => {
    if (data && mode === null) setMode(data.gpt4o ? "gpt4o" : "rules");
  }, [data, mode]);
  useEffect(() => {
    if (data?.run?.status !== "running") return;
    const t = setInterval(load, 4000);
    return () => clearInterval(t);
  }, [data?.run?.status]);

  if (!data || mode === null) return null;
  const running = data.run?.status === "running";
  const m = mode === "gpt4o" ? data.gpt4o : data.rules;

  async function run() {
    setError("");
    try {
      await api.runEvaluation(mode);
      load();
    } catch (e) {
      setError(e.message);
    }
  }

  return (
    <div>
      <div className="page-title">Evaluation</div>
      <div className="page-sub">Checks every target from the project specification</div>

      {error && <Notice tone="bad">{error}</Notice>}
      {running && (
        <Notice tone="warn">
          <Spinner />
          Evaluation running — {data.run.mode} mode. This page refreshes itself.
        </Notice>
      )}

      <div className="btn-row" style={{ marginTop: 0, marginBottom: ".9rem" }}>
        <select value={mode} onChange={(e) => setMode(e.target.value)} aria-label="Engine">
          <option value="gpt4o">GPT-4o engine</option>
          <option value="rules">Rules baseline</option>
        </select>
        <button className="btn primary" onClick={run} disabled={running || status.busy}>
          Run evaluation
        </button>
        <span className="tiny muted" style={{ alignSelf: "center" }}>
          GPT-4o mode makes a few hundred API calls; the rules baseline takes about 20 seconds
        </span>
      </div>

      {m ? (
        <Scorecard m={m} />
      ) : (
        <Notice>
          No results yet for this engine. Choose it above and click Run evaluation — GPT-4o mode needs your API key.
        </Notice>
      )}
    </div>
  );
}
