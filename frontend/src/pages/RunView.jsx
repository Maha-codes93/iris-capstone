import { useEffect, useState } from "react";
import { Link, useParams } from "react-router-dom";
import { api, streamRun } from "../api.js";
import Analysis from "../components/Analysis.jsx";
import Icon from "../components/Icon.jsx";
import Pipeline from "../components/Pipeline.jsx";
import ReasoningTree from "../components/ReasoningTree.jsx";
import { Expander, Markdown, Notice, Spinner, Table, Badge } from "../components/ui.jsx";

const AGENT_KEY = { Ingestion: "ingestion", Forecaster: "forecaster", Reviewer: "reviewer" };

/** One line of the reasoning trace, in the mockup's monospace body. */
function TraceLine({ e }) {
  if (e.type === "step") {
    const mark = e.state === "done" ? "✓" : e.state === "skipped" ? "–" : "→";
    return (
      <div className="trace-line">
        <span style={{ width: 12 }}>{mark}</span>
        <span className="trace-name">{e.agent}</span>
        <span>{e.message}</span>
      </div>
    );
  }
  if (e.type === "tool")
    return (
      <div className="trace-line">
        <span style={{ width: 12 }}>✓</span>
        <span className="trace-name">{e.name}</span>
        <span style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{e.via}</span>
        <span className="trace-ms">{e.ms} ms</span>
      </div>
    );
  if (e.type === "llm")
    return (
      <div className="trace-line">
        <span style={{ width: 12 }}>✦</span>
        <span className="trace-name">{e.model}</span>
        <span>{e.purpose}</span>
        <span className="trace-ms">{e.tokens} tok</span>
      </div>
    );
  return null;
}

export default function RunView({ refreshStatus }) {
  const { id } = useParams();
  const [events, setEvents] = useState([]);
  const [result, setResult] = useState(null);
  const [live, setLive] = useState(true);
  const [error, setError] = useState("");

  useEffect(() => {
    setEvents([]);
    setResult(null);
    setLive(true);
    setError("");
    let stop = () => {};
    api
      .run(id)
      .then((r) => {
        if (r && r.status !== "running" && r.kind) {
          setResult(r);
          setEvents(r.events || []);
          setLive(false);
          return;
        }
        stop = streamRun(id, (e) => {
          if (e.type === "end") {
            setLive(false);
            api
              .run(id)
              .then((res) => {
                setResult(res);
                refreshStatus();
              })
              .catch(() => setError("The run failed; open the reasoning trace to see where."));
          } else if (e.type === "disconnected") {
            setLive(false);
          } else {
            setEvents((prev) => [...prev, e]);
          }
        });
      })
      .catch((e) => setError(e.message));
    return () => stop();
  }, [id]);

  const steps = events.filter((e) => e.type === "step" && AGENT_KEY[e.agent]);
  const done = [...new Set(steps.filter((e) => e.state === "done" || e.state === "skipped").map((e) => AGENT_KEY[e.agent]))];
  const running = [...steps].reverse().find((e) => e.state === "running");
  const active = live && running && !done.includes(AGENT_KEY[running.agent]) ? AGENT_KEY[running.agent] : null;
  const shown = events.filter((e) => ["step", "tool", "llm"].includes(e.type));

  // The card's confidence is the system's own P(True) for what this run produced,
  // averaged over the drafts it sent to the review queue. The tags are the case's
  // severity and the ATT&CK techniques it mapped — both real output, not labels.
  const items = result?.items || [];
  const confidence = items.length ? items.reduce((a, i) => a + (i.p_true ?? 0), 0) / items.length : null;
  const tags =
    result?.kind === "report"
      ? [result.case?.severity, ...(result.techniques || []).slice(0, 3).map((t) => `${t.id} — ${t.name}`)].filter(Boolean)
      : result?.kind === "forecast"
      ? [`${result.forecasts?.filter((f) => f.branches.length).length || 0} types reasoned through`, result.month].filter(Boolean)
      : [];

  return (
    <div>
      <div className="page-title">{result ? result.title : live ? "Working on it…" : "Run"}</div>
      <div className="page-sub">
        <Link to="/">← Ask IRIS</Link>
        {result && ` · ${result.kind} · routed by ${result.route?.by} · ${result.model} · ${result.created}`}
      </div>

      <Pipeline active={active} done={done} />

      {error && <Notice tone="bad">{error}</Notice>}
      {result && result.degraded?.length > 0 && (
        <Notice tone="bad">
          A GPT-4o step failed during this run and IRIS used its backup path. Treat these results as degraded; they are held for the
          analyst. {result.degraded.join(" | ")}
        </Notice>
      )}

      {result && result.my_read && <Analysis read={result.my_read} model={result.model} tags={tags} confidence={confidence} />}
      {result && result.kind === "lookup" && !result.my_read && <Analysis lookup={result} model={result.model} />}

      <Expander
        icon="list-search"
        title={`Evidence & citations${result?.evidence ? ` (${result.evidence.length})` : ""}`}
      >
        {result?.evidence ? (
          <Table
            columns={[
              { label: "Id", render: (e) => e.id },
              { label: "Evidence", key: "text" },
            ]}
            rows={result.evidence}
          />
        ) : result?.similar ? (
          <Table
            columns={[
              { label: "Case", render: (h) => h.metadata.case_id },
              { label: "Date", render: (h) => h.metadata.date },
              { label: "Type", render: (h) => h.metadata.incident_type },
              { label: "Similarity", render: (h) => h.score.toFixed(3) },
              { label: "Cited chunk", render: (h) => h.id },
            ]}
            rows={result.similar}
            empty="No similar incidents retrieved."
          />
        ) : (
          <span className="muted">Nothing retrieved for this run.</span>
        )}
      </Expander>

      <Expander
        icon="git-branch"
        title={`Reasoning trace (${shown.length} steps)`}
        right={live ? <Spinner /> : null}
        open={live}
      >
        {shown.map((e, i) => (
          <TraceLine key={i} e={e} />
        ))}
        {shown.length === 0 && <span className="muted">Waiting for the first step…</span>}
      </Expander>

      {result && result.kind === "report" && <ReportDetail r={result} />}
      {result && result.kind === "forecast" && <ForecastDetail r={result} />}

      {result && result.kind !== "lookup" && (
        <div className="tiny muted" style={{ marginTop: ".8rem" }}>
          Drafts from this run are in the <Link to="/review">Review queue</Link>. Guardrail blocks: {result.guardrail_blocks.length} ·
          tokens: {result.usage.total_tokens.toLocaleString()}
        </div>
      )}
    </div>
  );
}

function ReportDetail({ r }) {
  // A report held at the input guardrail has no post-incident review: it never
  // reached the Reviewer. Everything below is written to tolerate that.
  const techniques = r.techniques || [];
  return (
    <>
      <Expander icon="file-text" title="Structured case">
        <Markdown text={r.case_markdown} />
      </Expander>
      <Expander icon="shield-check" title={`ATT&CK mapping (${techniques.length})`}>
        <Table
          columns={[
            { label: "Technique", render: (t) => t.id },
            { label: "Name", key: "name" },
            { label: "Tactic", key: "tactic" },
            { label: "Quote in the report", render: (t) => <i>“{t.evidence.join(" / ")}”</i> },
          ]}
          rows={techniques}
        />
      </Expander>
      {r.pir ? (
        <Expander icon="file-description" title="Post-incident review draft">
          <Markdown text={r.pir.markdown} />
          <hr />
          <Table
            columns={[
              { label: "Check", render: (c) => <Badge tone={c.status === "verified" ? "green" : "amber"}>{c.status}</Badge> },
              { label: "Claim", key: "text" },
              { label: "Citations", render: (c) => (c.citations || []).join(", ") },
              { label: "Reviewer note", key: "reason" },
            ]}
            rows={r.pir.claims || []}
          />
        </Expander>
      ) : (
        <Notice tone="warn">
          No post-incident review was drafted: the report was held before it reached the Reviewer. The structured case above is what
          IRIS extracted, and it is waiting for you in the Review queue.
        </Notice>
      )}
    </>
  );
}

function ForecastDetail({ r }) {
  const changed = (r.forecasts || []).filter((f) => f.branches?.length);
  const [pick, setPick] = useState((changed[0] || {}).incident_type);
  const f = changed.find((x) => x.incident_type === pick);
  return (
    <>
      <Expander icon="git-branch" title="Tree of Thoughts reasoning" open>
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
                <div className="plain" style={{ marginBottom: 8 }}>
                  <b>{f.decision.replaceAll("_", " ")}</b>: {f.explanation} (confidence {f.confidence.toFixed(2)}, P(True){" "}
                  {f.p_true.toFixed(2)}, {f.calls_used} reasoning calls)
                </div>
                <ReasoningTree f={f} />
                <Table
                  columns={[
                    { label: "Explanation", key: "explanation" },
                    { label: "Prior", render: (b) => b.prior.toFixed(2) },
                    { label: "Score", render: (b) => b.score.toFixed(2) },
                    { label: "Pruned", render: (b) => b.pruned_reason || "—" },
                  ]}
                  rows={f.branches}
                />
              </>
            )}
          </>
        )}
      </Expander>
      <Expander icon="file-description" title="Executive brief draft">
        <Markdown text={r.brief} />
      </Expander>
    </>
  );
}
