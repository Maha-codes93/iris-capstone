import { useEffect, useState } from "react";
import { api } from "../api.js";
import { Badge, Markdown, Notice, Table } from "../components/ui.jsx";

const REASONS = ["unsupported claim", "wrong mapping", "weak evidence", "wrong severity", "other"];
const RISK_COLOR = { high: "#dc2626", medium: "#d97706", low: "#16a34a" };

function Item({ it, analyst, onDone }) {
  const [open, setOpen] = useState(false);
  const [edit, setEdit] = useState(false);
  const [text, setText] = useState(it.content);
  const [reason, setReason] = useState("");
  const [error, setError] = useState("");

  async function decide(decision) {
    setError("");
    try {
      const res = await api.decide(it.item_id, { decision, analyst, reason, edited: decision === "edited" ? text : "" });
      onDone(res?.revision || null);
    } catch (e) {
      setError(e.message);
    }
  }

  const settled = it.status !== "pending";
  return (
    <div className="review-item" style={settled ? { borderLeftColor: "#86efac" } : { borderLeftColor: RISK_COLOR[it.risk_level] || "#3b82f6" }}>
      <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start" }}>
        <div className="ri-title">{it.title}</div>
        <Badge tone={settled ? "green" : "amber"}>{settled ? it.status : "Pending"}</Badge>
      </div>
      <div className="ri-meta">
        {it.agent} agent · confidence {Math.round(it.p_true * 100)}% · {it.risk_level} risk · {it.created_at}
      </div>
      {it.triggers?.length > 0 && <div className="ri-meta">Why it is here: {it.triggers.join("; ")}</div>}

      {open ? (
        edit ? (
          <textarea className="editor" rows={16} value={text} onChange={(e) => setText(e.target.value)} />
        ) : (
          <div className="result-body scroll-box" style={{ border: "0.5px solid rgba(11,11,11,0.1)", borderRadius: 6, padding: "4px 10px" }}>
            <Markdown text={it.edited_content || it.content} />
          </div>
        )
      ) : (
        <div className="result-body" style={{ fontSize: 12, display: "-webkit-box", WebkitLineClamp: 2, WebkitBoxOrient: "vertical", overflow: "hidden" }}>
          {(it.edited_content || it.content).replace(/[#*`>|-]/g, " ").replace(/\s+/g, " ").slice(0, 220)}
        </div>
      )}

      {error && <Notice tone="bad">{error}</Notice>}

      <div className="ri-actions">
        {settled ? (
          <button className="btn-sm btn-edit" onClick={() => setOpen(!open)}>
            {open ? "Close" : "View"}
          </button>
        ) : edit ? (
          <>
            <select value={reason} onChange={(e) => setReason(e.target.value)} aria-label="Reason">
              <option value="">Reason…</option>
              {REASONS.map((r) => (
                <option key={r}>{r}</option>
              ))}
            </select>
            <button className="btn-sm btn-approve" disabled={!reason || text === it.content} onClick={() => decide("edited")}>
              Save &amp; approve
            </button>
            <button className="btn-sm btn-edit" onClick={() => { setEdit(false); setText(it.content); }}>
              Cancel
            </button>
          </>
        ) : (
          <>
            <button className="btn-sm btn-approve" onClick={() => decide("approved")}>
              Approve
            </button>
            <select value={reason} onChange={(e) => setReason(e.target.value)} aria-label="Reason">
              <option value="">Reason…</option>
              {REASONS.map((r) => (
                <option key={r}>{r}</option>
              ))}
            </select>
            <button className="btn-sm btn-reject" disabled={!reason} onClick={() => decide("rejected")}>
              Reject
            </button>
            <button className="btn-sm btn-edit" onClick={() => { setOpen(true); setEdit(true); }}>
              Edit
            </button>
            <button className="btn-sm btn-edit" onClick={() => setOpen(!open)}>
              {open ? "Close" : "Read"}
            </button>
          </>
        )}
      </div>
    </div>
  );
}

export default function Review({ refreshStatus }) {
  const [data, setData] = useState(null);
  const [revised, setRevised] = useState(null);
  const [analyst, setAnalyst] = useState(() => localStorage.getItem("iris.analyst") || "SOC analyst");
  const load = () => api.review().then(setData);

  useEffect(() => {
    load();
  }, []);
  useEffect(() => {
    localStorage.setItem("iris.analyst", analyst);
  }, [analyst]);

  if (!data) return null;
  const done = (revision) => {
    setRevised(revision || null);
    load();
    refreshStatus();
  };

  return (
    <div>
      <div className="page-title">Review queue</div>
      <div className="page-sub">All items pending analyst approval before they are finalised</div>

      <div className="btn-row" style={{ marginTop: 0, marginBottom: ".8rem" }}>
        <input
          type="text"
          value={analyst}
          onChange={(e) => setAnalyst(e.target.value)}
          aria-label="Analyst name"
          style={{ width: 200 }}
        />
        <span className="tiny muted" style={{ alignSelf: "center" }}>
          your name is recorded with each decision
        </span>
      </div>

      {revised && (
        <Notice tone="warn">
          Feedback loop: the Reviewer redrafted the rejected report to address your feedback — the revised
          draft “{revised.title}” is back in the queue below for approval.
        </Notice>
      )}
      {data.pending.length === 0 && <Notice tone="good">Nothing is waiting for you.</Notice>}
      {data.pending.map((it) => (
        <Item key={it.item_id} it={it} analyst={analyst} onDone={done} />
      ))}

      {data.decided?.length > 0 && (
        <>
          <div className="page-sub" style={{ marginTop: "1.2rem", marginBottom: ".4rem" }}>
            Decisions so far
          </div>
          <div className="card" style={{ padding: 0, overflow: "hidden" }}>
            <Table
              columns={[
                { label: "Item", key: "title" },
                { label: "Kind", key: "kind" },
                { label: "Status", render: (d) => <Badge tone={d.status === "rejected" ? "amber" : "green"}>{d.status}</Badge> },
                { label: "Analyst", key: "analyst" },
                { label: "Reason", key: "reason" },
                { label: "Decided", key: "decided_at" },
              ]}
              rows={data.decided}
            />
          </div>
        </>
      )}
    </div>
  );
}
