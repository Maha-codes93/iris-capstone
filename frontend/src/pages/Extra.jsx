/** The two screens reached from the links under the Ask box, and the setup screen
 *  shown until an API key is configured. Same markup vocabulary as the mockup.
 */

import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { api } from "../api.js";
import { Badge, Expander, Notice, Spinner, Table } from "../components/ui.jsx";

const TYPES = ["phishing", "malware", "ransomware", "unauthorized_access", "credential_stuffing", "data_leak", "ddos", "spam", "policy_violation"];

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
      <div className="page-title">Knowledge base</div>
      <div className="page-sub">
        Semantic search over past incidents, with the same retriever the agents use. <Link to="/">← Ask IRIS</Link>
      </div>

      <div className="btn-row" style={{ marginTop: 0, marginBottom: ".8rem" }}>
        <input
          type="text"
          value={q}
          onChange={(e) => setQ(e.target.value)}
          onKeyDown={(e) => e.key === "Enter" && search()}
          style={{ flex: 1, minWidth: 240 }}
          aria-label="Search"
        />
        <select value={type} onChange={(e) => setType(e.target.value)} aria-label="Incident type">
          <option value="any">any type</option>
          {TYPES.map((t) => (
            <option key={t}>{t}</option>
          ))}
        </select>
        <select value={sev} onChange={(e) => setSev(e.target.value)} aria-label="Severity">
          {["any", "Low", "Medium", "High", "Critical"].map((s) => (
            <option key={s}>{s}</option>
          ))}
        </select>
        <input type="date" value={since} onChange={(e) => setSince(e.target.value)} aria-label="Since" />
        <button className="btn primary" onClick={search}>
          Search
        </button>
      </div>

      {res && (
        <div className="card" style={{ padding: 0, overflow: "hidden" }}>
          <Table
            columns={[
              { label: "Chunk", key: "id" },
              { label: "Similarity", render: (h) => h.score.toFixed(3) },
              { label: "Type", render: (h) => h.metadata.incident_type },
              { label: "Severity", render: (h) => h.metadata.severity },
              { label: "Date", render: (h) => h.metadata.date },
              { label: "Text", render: (h) => h.text.slice(0, 180) },
            ]}
            rows={res.hits}
            empty="Nothing matched."
          />
        </div>
      )}

      <Expander icon="clipboard-list" title={`Indexed cases (${cases.length})`}>
        <Table
          columns={[
            { label: "Case", key: "case_id" },
            { label: "Date", key: "date" },
            { label: "Type", key: "incident_type" },
            { label: "Severity", key: "severity" },
            { label: "ATT&CK", render: (c) => (c.techniques || []).join(", ") },
          ]}
          rows={cases}
        />
      </Expander>

      <Expander icon="git-branch" title={`Stored reasoning nodes (${tot.length})`}>
        <Table
          columns={[
            { label: "Node", key: "id" },
            { label: "Type", key: "incident_type" },
            { label: "Explanation", key: "explanation" },
            { label: "Score", render: (t) => (t.score ?? 0).toFixed(2) },
          ]}
          rows={tot}
          empty="No forecast has been run yet."
        />
      </Expander>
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
      <div className="page-title">Past runs</div>
      <div className="page-sub">
        Every run, with its full trace intact. <Link to="/">← Ask IRIS</Link>
      </div>
      <div className="card" style={{ padding: 0, overflow: "hidden" }}>
        <Table
          columns={[
            { label: "When", key: "created" },
            { label: "Kind", render: (r) => <Badge tone="blue">{r.kind}</Badge> },
            { label: "Title", render: (r) => <Link to={`/run/${r.run_id}`}>{r.title}</Link> },
            { label: "Model", key: "model" },
          ]}
          rows={rows}
          empty="No runs yet."
        />
      </div>
    </div>
  );
}

export function Setup({ status }) {
  const building = status.state === "building";
  return (
    <div className="setup">
      <div className="page-title">IRIS — Incident Report Intelligence System</div>
      <div className="page-sub">
        {building ? "Building the knowledge base…" : "IRIS needs an API key for GPT-4o before it can start."}
      </div>

      {building && (
        <Notice>
          <Spinner />
          Indexing incidents, playbooks, tickets and ATT&CK techniques. The first start takes a minute or two; later starts reuse it.
        </Notice>
      )}

      {status.state === "offline" && <Notice tone="bad">{status.error}</Notice>}

      {status.state === "needs_key" && (
        <div className="card">
          <ol className="setup-steps">
            <li>
              In the project folder, copy <code>.env.example</code> to a new file named <code>.env</code>.
            </li>
            <li>
              Add an OpenRouter key:
              <pre>{`OPENAI_API_KEY=sk-or-v1-...
OPENAI_BASE_URL=https://openrouter.ai/api/v1
OPENAI_MODEL=openai/gpt-4o
OPENAI_EMBEDDING_MODEL=openai/text-embedding-3-small`}</pre>
              Or, with an OpenAI key, just <code>OPENAI_API_KEY=sk-...</code>
            </li>
            <li>
              Stop IRIS with Ctrl+C and start it again: <code>python -m api</code>
            </li>
          </ol>
          {status.key_problem && <Notice tone="bad">{status.key_problem}</Notice>}
        </div>
      )}

      {status.state === "error" && <Notice tone="bad">{status.error}</Notice>}

      <div className="tiny muted">
        The rules engine is kept only for the automated tests and the evaluation baseline, so IRIS does not start without a key.
      </div>
    </div>
  );
}
