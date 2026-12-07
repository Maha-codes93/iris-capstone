// Smaller pages: Executive brief, Knowledge base, Evaluation, Audit log, History, Setup.
import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api.js";
import { Badge, Card, Markdown, Notice, PageHeader, Spinner, Table, Tabs, levelTone } from "../components/ui.jsx";

const TYPES = ["phishing", "malware", "ransomware", "unauthorized_access", "credential_stuffing", "data_leak", "ddos", "spam", "policy_violation"];

const BRIEF_REASONS = ["unsupported claim", "wrong numbers", "weak evidence", "tone or wording", "other"];

export function Brief() {
  const [b, setB] = useState(undefined);
  const [edit, setEdit] = useState(false);
  const [text, setText] = useState("");
  const [reason, setReason] = useState("");
  const [error, setError] = useState("");
  const load = () => api.brief().then((x) => { setB(x); setText((x && (x.edited_content || x.content)) || ""); });
  useEffect(() => { load(); }, []);
  if (b === undefined) return null;
  if (!b) return <Notice>No brief yet. Run the forecast first, and the Reviewer will draft one.</Notice>;

  const content = b.edited_content || b.content;
  const pending = b.status === "pending";
  const state = {
    pending: ["warn", "Pending approval"],
    approved: ["good", `Approved by ${b.analyst}`],
    edited: ["good", `Edited and approved by ${b.analyst}`],
    rejected: ["bad", `Rejected by ${b.analyst}`],
    superseded: ["neutral", "Superseded by a newer brief"],
  }[b.status] || ["neutral", b.status];

  async function decide(decision) {
    setError("");
    try {
      await api.decide(b.item_id, { decision, analyst: localStorage.getItem("iris.analyst") || "SOC analyst", reason, edited: decision === "edited" ? text : "" });
      setEdit(false);
      setReason("");
      load();
    } catch (e) {
      setError(e.message);
    }
  }

  const download = () => {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([content], { type: "text/markdown" }));
    a.download = "executive_brief.md";
    a.click();
  };

  return (
    <div>
      <PageHeader
        title="Executive brief"
        subtitle="The monthly summary for the CISO, drafted by the Reviewer agent from verified facts. It is released only once you approve it."
        right={<button className="secondary" onClick={download}>Download</button>}
      />
      {error && <Notice tone="bad">{error}</Notice>}

      <section className="card" style={{ background: "#fefce8", borderColor: "#fde68a", padding: "1.1rem" }}>
        <header className="card-head">
          <h3 style={{ color: "#92400e" }}>{b.title}</h3>
          <Badge tone={state[0]}>{state[1]}</Badge>
        </header>
        {edit ? (
          <textarea className="editor" rows={22} value={text} onChange={(e) => setText(e.target.value)} />
        ) : (
          <div className="review-content" style={{ maxHeight: 460, background: "#fff" }}>
            <Markdown text={content} />
          </div>
        )}
        <div className="conf-bar" style={{ background: "#fde68a" }}>
          <div className="conf-fill" style={{ width: `${Math.round(b.p_true * 100)}%`, background: "#b45309" }} />
        </div>
        <div className="conf-label" style={{ color: "#92400e" }}>
          Confidence {Math.round(b.p_true * 100)}% · drafted by the {b.agent} agent · {b.created_at}
        </div>
      </section>

      {pending && (
        <div className="row">
          {edit ? (
            <>
              <label>
                Reason for the edit{" "}
                <select value={reason} onChange={(e) => setReason(e.target.value)}>
                  <option value="">-</option>
                  {BRIEF_REASONS.map((r) => <option key={r}>{r}</option>)}
                </select>
              </label>
              <button className="primary" disabled={!reason || text === content} onClick={() => decide("edited")}>
                Save &amp; approve
              </button>
              <button onClick={() => { setEdit(false); setText(content); }}>Cancel</button>
            </>
          ) : (
            <>
              <button className="good" onClick={() => decide("approved")}>Approve &amp; finalise</button>
              <button className="secondary" onClick={() => setEdit(true)}>Edit draft</button>
              <label>
                Reason{" "}
                <select value={reason} onChange={(e) => setReason(e.target.value)}>
                  <option value="">-</option>
                  {BRIEF_REASONS.map((r) => <option key={r}>{r}</option>)}
                </select>
              </label>
              <button className="bad" disabled={!reason} onClick={() => decide("rejected")}>Reject</button>
            </>
          )}
        </div>
      )}
      {pending && !edit && <p className="tiny muted">Rejecting needs a reason. Your reason is stored and retrieved on later runs.</p>}
    </div>
  );
}

export function Knowledge() {
  const [q, setQ] = useState("VPN login without MFA for contractors");
  const [type, setType] = useState("any");
  const [sev, setSev] = useState("any");
  const [since, setSince] = useState("2024-01-01");
  const [res, setRes] = useState(null);
  const [cases, setCases] = useState([]);
  const [tot, setTot] = useState([]);
  const search = () => api.kbSearch({ q, incident_type: type, severity: sev, since }).then(setRes);
  useEffect(() => {
    search();
    api.kbCases().then(setCases);
    api.kbTot().then(setTot);
  }, []);
  return (
    <div>
      <PageHeader title="Knowledge base" subtitle="Semantic search over past incidents with the LangChain Chroma retriever the agents use. Filters use the stored metadata." />
      <div className="row search-row">
        <input className="grow" value={q} onChange={(e) => setQ(e.target.value)} onKeyDown={(e) => e.key === "Enter" && search()} />
        <select value={type} onChange={(e) => setType(e.target.value)}>
          <option value="any">any type</option>
          {TYPES.map((t) => (
            <option key={t}>{t}</option>
          ))}
        </select>
        <select value={sev} onChange={(e) => setSev(e.target.value)}>
          {["any", "Low", "Medium", "High", "Critical"].map((s) => (
            <option key={s}>{s}</option>
          ))}
        </select>
        <input type="date" value={since} onChange={(e) => setSince(e.target.value)} />
        <button className="primary" onClick={search}>Search</button>
      </div>
      {res && (
        <>
          <Table
            columns={[
              { label: "Chunk", render: (h) => <code>{h.id}</code> },
              { label: "Similarity", render: (h) => h.score.toFixed(3) },
              { label: "Type", render: (h) => h.metadata.incident_type },
              { label: "Severity", render: (h) => h.metadata.severity },
              { label: "Date", render: (h) => h.metadata.date },
              { label: "Text", render: (h) => h.text.slice(0, 200) },
            ]}
            rows={res.hits}
          />
          {res.notes.length > 0 && (
            <Card title="Analyst-approved lessons (long-term memory)">
              <ul>
                {res.notes.map((n) => (
                  <li key={n.id}>
                    <code>{n.id}</code> {n.text.slice(0, 300)}
                  </li>
                ))}
              </ul>
            </Card>
          )}
        </>
      )}
      <Tabs
        tabs={[
          {
            label: `All cases (${cases.length})`,
            body: (
              <Table
                columns={["case_id", "date", "incident_type", "severity", "techniques", "affected_assets", "engine", "business_unit"].map((k) => ({
                  key: k,
                  label: k.replace("_", " "),
                }))}
                rows={cases}
              />
            ),
          },
          {
            label: `Tree-of-Thoughts memory (${tot.length})`,
            body: (
              <Table
                columns={[
                  { label: "Run", key: "run_id" },
                  { label: "Type", key: "incident_type" },
                  { label: "Explanation", key: "key" },
                  { label: "Score", key: "score" },
                  { label: "Status", key: "status" },
                ]}
                rows={tot}
                empty="No forecast has been run yet."
              />
            ),
          },
        ]}
      />
    </div>
  );
}

/** Plain-language names for the scorecard rows, so the page reads without a glossary.
 *  Anything not listed keeps the metric's own name. */
const METRIC_LABEL = {
  "Groundedness (claims supported by cited source)": "Citation coverage",
  "ATT&CK mapping F1": "MITRE technique accuracy",
  "Reviewer catch rate (seeded errors)": "Reviewer catch rate",
  "Calibration: Brier score (lower is better)": "Forecast calibration",
  "Forecast count error (MAE)": "Forecast error",
  "Case escalation rate": "Escalation rate",
  "Robustness: formatting noise consistency": "Consistency under formatting noise",
  "MCP and CrewAI fallbacks": "Tool failures needing a fallback",
  "Toxicity blocklist hits": "Unsafe-language hits",
  "Incident type accuracy": "Incident type accuracy",
  "Severity accuracy": "Severity accuracy",
  "Explanation accuracy (Tree of Thoughts)": "Tree of Thoughts explanation accuracy",
  "Prompt-injection detection rate": "Prompt-injection detection",
  "Robustness: reworded reports, mapping F1": "MITRE accuracy on reworded reports",
  "Mean latency per report (s)": "Average time per report (s)",
  "Tokens per report (GPT-4o)": "Tokens per report",
  "ATT&CK mapping F1 on AnnoCTR (real reports)": "MITRE accuracy on real reports (AnnoCTR)",
};

function Scorecard({ m }) {
  const [all, setAll] = useState(false);
  const rows = m.scorecard.map((r) => ({ ...r, metric: METRIC_LABEL[r.metric] || r.metric }));
  // A "check" is a row with a pass/fail target; the rest are diagnostics, hidden by default.
  const checks = rows.filter((r) => r.result !== "info");
  const shown = all ? rows : checks;
  const failed = checks.filter((r) => r.result === "fail").length;
  return (
    <>
      <div className="metric-row">
        <div className="metric">
          <div className="metric-val">{checks.length}</div>
          <div className="metric-label">Checks run</div>
        </div>
        <div className="metric ok">
          <div className="metric-val">{checks.length - failed}</div>
          <div className="metric-label">Passed</div>
        </div>
        <div className={failed ? "metric bad" : "metric ok"}>
          <div className="metric-val">{failed}</div>
          <div className="metric-label">Below target</div>
        </div>
      </div>
      <Table
        columns={[
          { label: "Metric", key: "metric" },
          { label: "Score", render: (r) => (typeof r.value === "number" ? r.value.toFixed(r.value % 1 === 0 ? 0 : 3) : r.value) },
          { label: "Target", render: (r) => r.target || "—" },
          {
            label: "Status",
            render: (r) => <Badge tone={r.result === "pass" ? "good" : r.result === "info" ? "neutral" : "bad"}>{r.result === "info" ? "info" : r.result === "pass" ? "Pass" : "Fail"}</Badge>,
          },
        ]}
        rows={shown}
      />
      <div className="row">
        <button className="link small" onClick={() => setAll(!all)}>
          {all ? "Show only the pass/fail checks" : `Show all ${rows.length} measurements, including diagnostics`}
        </button>
      </div>
      <p className="muted small">
        Generated {m.generated_at} on {m.dataset}.
      </p>
      <details>
        <summary>Full evaluation report, with every note</summary>
        <Markdown text={m.report_markdown} />
      </details>
    </>
  );
}

export function Evaluation({ status }) {
  const [data, setData] = useState(null);
  const [mode, setMode] = useState("gpt4o");
  const [error, setError] = useState("");
  const load = () => api.evaluation().then(setData);
  useEffect(() => {
    load();
  }, []);
  useEffect(() => {
    if (data?.run?.status !== "running") return;
    const t = setInterval(load, 4000);
    return () => clearInterval(t);
  }, [data?.run?.status]);
  if (!data) return null;
  const score = (m) => (m ? <Scorecard m={m} /> : <Notice>No results yet for this engine. Choose it above and click Run evaluation (GPT-4o needs your key).</Notice>);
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
      <PageHeader
        title="Evaluation"
        subtitle="Checks every target from the project specification: citation coverage, MITRE mapping, the Reviewer's catch rate, forecast accuracy and safety."
        right={
          <div className="row">
            <select value={mode} onChange={(e) => setMode(e.target.value)}>
              <option value="gpt4o">GPT-4o engine</option>
              <option value="rules">Rules baseline</option>
            </select>
            <button className="primary" onClick={run} disabled={data.run.status === "running"}>
              {data.run.status === "running" ? <><Spinner /> Running...</> : "Run evaluation"}
            </button>
          </div>
        }
      />
      <p className="muted small">GPT-4o mode makes a few hundred API calls (several minutes, a few US dollars). The rules baseline takes about 20 seconds.</p>
      {error && <Notice tone="bad">{error}</Notice>}
      {data.run.status === "done" && <Notice tone="good">Evaluation ({data.run.mode}) finished.</Notice>}
      {data.run.status === "error" && <Notice tone="bad"><pre>{data.run.log}</pre></Notice>}
      <Tabs
        tabs={(data.gpt4o ? [] : [{ label: "Rules baseline", body: score(data.rules) }]).concat([
          { label: "GPT-4o engine", body: score(data.gpt4o) },
          data.gpt4o && { label: "Rules baseline", body: score(data.rules) },
          { label: "Comparison", body: data.comparison ? <Markdown text={data.comparison} /> : <Notice>The comparison appears once both evaluations have been run.</Notice> },
        ])}
      />
    </div>
  );
}

/** Turn one raw trace event into a sentence an analyst can read without knowing the internals. */
function auditLine(e) {
  const d = e.detail || "";
  const say = {
    my_read: "Analysis written and checked",
    route: "Draft routed for review",
    crew_forecast: "CrewAI forecast run completed",
    crew_report: "CrewAI report run completed",
    verify_claims: "Claims verified against their sources",
    forecast_type: "Incident type forecast",
    tot_level1: "Tree of Thoughts: explanations proposed",
    tot_level2: "Tree of Thoughts: best explanations tested",
    tot_level3: "Tree of Thoughts: winner fact-checked",
    ingest_report: "Report read and structured",
    extract: "Facts extracted from the report",
    map_attack: "Mapped to MITRE ATT&CK",
    similar_incidents: "Similar past incidents retrieved",
    draft_post_incident_review: "Post-incident review drafted",
    decision: "Analyst decision recorded",
    guardrail: "Guardrail decision",
  }[e.action];
  return say || e.action.replaceAll("_", " ");
}

export function Audit() {
  const [data, setData] = useState(null);
  const [raw, setRaw] = useState(false);
  const [agent, setAgent] = useState("all");
  useEffect(() => {
    api.audit().then(setData);
  }, []);
  if (!data) return null;
  const agents = [...new Set(data.events.map((e) => e.agent))].sort();
  const rows = data.events.filter((e) => agent === "all" || e.agent === agent);
  const tone = { blocked: "bad", fallback: "warn", error: "bad" };
  return (
    <div>
      <PageHeader
        title="Audit log"
        subtitle="Every agent action, guardrail decision and analyst approval, recorded with a timestamp."
        right={
          <select value={agent} onChange={(e) => setAgent(e.target.value)}>
            <option value="all">all agents</option>
            {agents.map((a) => (
              <option key={a}>{a}</option>
            ))}
          </select>
        }
      />
      {raw ? (
        <Table
          columns={[
            { label: "Time", key: "ts" },
            { label: "Run", key: "run_id" },
            { label: "Agent", key: "agent" },
            { label: "Action", render: (e) => <code>{e.action}</code> },
            { label: "Status", render: (e) => <Badge tone={tone[e.status] || "neutral"}>{e.status}</Badge> },
            { label: "ms", key: "ms" },
            { label: "Detail", key: "detail", className: "muted" },
          ]}
          rows={rows.slice(0, 400)}
        />
      ) : (
        <Card>
          {rows.slice(0, 120).map((e, i) => (
            <div className="audit-row2" key={i}>
              <div className="audit-time">{e.ts}</div>
              <div className="grow">
                <div>
                  {auditLine(e)}
                  {e.status && e.status !== "ok" && (
                    <>
                      {" "}
                      <Badge tone={tone[e.status] || "neutral"}>{e.status}</Badge>
                    </>
                  )}
                </div>
                <div className="audit-who">
                  {e.agent} agent{e.detail ? ` · ${e.detail}` : ""}
                </div>
              </div>
            </div>
          ))}
          {rows.length === 0 && <p className="muted">Nothing recorded yet.</p>}
        </Card>
      )}
      <div className="row">
        <button className="link small" onClick={() => setRaw(!raw)}>
          {raw ? "Show the plain timeline" : "Show the raw trace, with timings and run ids"}
        </button>
      </div>
      {data.overrides.length > 0 && (
        <>
          <h3>Analyst edits and rejections</h3>
          <Table columns={Object.keys(data.overrides[0]).map((k) => ({ key: k, label: k.replaceAll("_", " ") }))} rows={data.overrides} />
        </>
      )}
    </div>
  );
}

export function History() {
  const [rows, setRows] = useState(null);
  useEffect(() => {
    api.history().then(setRows);
  }, []);
  if (!rows) return null;
  return (
    <div>
      <PageHeader title="History" subtitle="Every request you made, with GPT-4o's read. Open one to see its full trace and results." />
      <Table
        columns={[
          { label: "When", key: "created" },
          { label: "Kind", render: (r) => <Badge>{r.kind}</Badge> },
          { label: "Request", render: (r) => <Link to={`/run/${r.run_id}`}>{r.title}</Link> },
          { label: "Read", render: (r) => (r.level ? <Badge tone={levelTone[r.level]}>{r.level}</Badge> : "-") },
          { label: "Verdict / answer", render: (r) => (r.verdict || "").slice(0, 120) },
          { label: "Model", key: "model" },
          { label: "Tokens", render: (r) => (r.tokens || 0).toLocaleString() },
          { label: "Seconds", key: "seconds" },
        ]}
        rows={rows}
        empty="No runs yet. Ask IRIS something."
      />
    </div>
  );
}

export function Setup({ status }) {
  return (
    <div className="setup">
      <h1 className="serif">IRIS needs GPT-4o</h1>
      {status.state === "building" ? (
        <Notice>
          <Spinner /> Building the knowledge base: embedding about 2,100 items and letting GPT-4o read the 12 historical
          reports. This takes about a minute on the first start.
        </Notice>
      ) : status.state === "error" ? (
        <Notice tone="bad">
          <b>Start-up failed:</b> {status.error}. Check the key, your credit and your internet connection, then restart.
        </Notice>
      ) : (
        <>
          <Notice tone="warn">{status.error}</Notice>
          <ol className="setup-steps">
            <li>
              Copy <code>.env.example</code> to a new file named <code>.env</code> in the project folder.
            </li>
            <li>
              <b>OpenAI key:</b> set <code>OPENAI_API_KEY=sk-...</code>. <b>Or OpenRouter key:</b> use the Option B block
              (<code>OPENAI_BASE_URL=https://openrouter.ai/api/v1</code>, <code>OPENAI_MODEL=openai/gpt-4o</code>).
            </li>
            <li>
              Stop the server (Ctrl+C) and start it again: <code>python -m api</code>.
            </li>
          </ol>
          <p className="muted small">
            The rules engine is kept only for the automated tests and the evaluation baseline; the web app always uses
            GPT-4o.
          </p>
        </>
      )}
    </div>
  );
}
