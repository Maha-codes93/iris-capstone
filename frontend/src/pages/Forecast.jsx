import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api } from "../api.js";
import Icon from "../components/Icon.jsx";
import ReasoningTree from "../components/ReasoningTree.jsx";
import { Confidence, Expander, Markdown, Notice } from "../components/ui.jsx";

export default function Forecast({ status }) {
  const nav = useNavigate();
  const [latest, setLatest] = useState(undefined);
  const [error, setError] = useState("");
  const [pick, setPick] = useState("");

  useEffect(() => {
    api
      .history()
      .then((h) => {
        const f = h.find((x) => x.kind === "forecast");
        return f ? api.run(f.run_id) : null;
      })
      .then((r) => {
        setLatest(r);
        const changed = (r?.forecasts || []).filter((x) => x.branches.length);
        if (changed.length) setPick(changed[0].incident_type);
      })
      .catch((e) => setError(e.message));
  }, []);

  async function run() {
    try {
      const { run_id } = await api.ask({ text: "Run the 30-day forecast", kind: "forecast", model: status.model });
      nav(`/run/${run_id}`);
    } catch (e) {
      setError(e.message);
    }
  }

  const rows = latest?.forecasts || [];
  // Longest bar first: the bar is the chance this type lands above its 3-month average.
  const sorted = [...rows].sort((a, b) => b.p_increase - a.p_increase);
  const moved = sorted.filter((x) => Math.abs(x.change_pct) >= 10);
  const shown = (moved.length ? moved : sorted).slice(0, 6);
  const changed = rows.filter((f) => f.branches.length);
  const f = changed.find((x) => x.incident_type === pick);
  const items = latest?.items || [];
  const confidence = items.length ? items.reduce((a, i) => a + (i.p_true ?? 0), 0) / items.length : 0;

  return (
    <div>
      <div className="page-title">Forecast</div>
      <div className="page-sub">30-day incident type predictions — Forecaster agent with Tree of Thoughts</div>

      {error && <Notice tone="bad">{error}</Notice>}
      {latest === null && <Notice>No forecast yet. Click Run forecast below; you will see the agents work live.</Notice>}

      {latest && (
        <>
          <div className="forecast-card">
            <div className="forecast-title">
              <Icon name="trending-up" size={14} />
              {latest.month} — top predicted risks
            </div>
            {shown.map((x) => {
              const flat = Math.abs(x.change_pct) < 10;
              return (
                <div className="bar-row" key={x.incident_type}>
                  <div className="bar-label">{x.incident_type.replaceAll("_", " ")}</div>
                  <div className="bar-track">
                    <div
                      className="bar-fill"
                      style={{ width: `${Math.round(x.p_increase * 100)}%`, background: flat ? "#94a3b8" : "#1a56db" }}
                    />
                  </div>
                  <div className="bar-pct">{flat ? "flat" : `${x.change_pct > 0 ? "+" : ""}${x.change_pct}%`}</div>
                </div>
              );
            })}
            <Confidence value={confidence}>
              Overall confidence {Math.round(confidence * 100)}% · sent to review queue
            </Confidence>
          </div>

          <Expander icon="git-branch" title={`Tree of Thoughts reasoning${f ? ` — ${f.incident_type} branch` : ""}`}>
            {changed.length === 0 ? (
              <span className="muted">No incident type changed enough to need a Tree of Thoughts.</span>
            ) : (
              <>
                <div style={{ marginBottom: 8 }}>
                  <select value={pick} onChange={(e) => setPick(e.target.value)}>
                    {changed.map((x) => (
                      <option key={x.incident_type}>{x.incident_type}</option>
                    ))}
                  </select>
                </div>
                {f && (
                  <>
                    {f.branches.map((b, i) => (
                      <div key={i}>
                        Branch {i + 1}: {b.explanation} →{" "}
                        {b.pruned_reason ? `rejected (${b.pruned_reason})` : `score ${b.score.toFixed(2)}`}
                      </div>
                    ))}
                    <div style={{ marginTop: 4 }}>
                      → Winner: {f.explanation} (P(True) {f.p_true.toFixed(2)}, {f.calls_used} reasoning calls)
                    </div>
                    <ReasoningTree f={f} />
                  </>
                )}
              </>
            )}
          </Expander>

          <Expander icon="file-description" title="Executive brief draft">
            <Markdown text={latest.brief} />
            <div style={{ marginTop: 6 }}>
              <Link to="/brief">Open the brief to approve it →</Link>
            </div>
          </Expander>

          <div className="tiny muted" style={{ marginTop: ".5rem" }}>
            Latest forecast: {latest.created} · {latest.model} · <Link to={`/run/${latest.run_id}`}>open its trace</Link>
          </div>
        </>
      )}

      <div className="btn-row" style={{ marginTop: ".6rem" }}>
        <button className="btn secondary" onClick={run} disabled={status.busy}>
          <Icon name="refresh" size={12} style={{ verticalAlign: -1, marginRight: 4 }} />
          {latest ? "Regenerate forecast" : "Run forecast"}
        </button>
      </div>
    </div>
  );
}
