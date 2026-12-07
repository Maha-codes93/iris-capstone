import { useEffect, useState } from "react";
import { api } from "../api.js";
import Icon from "../components/Icon.jsx";
import { Badge, Confidence, Markdown, Notice } from "../components/ui.jsx";

const REASONS = ["unsupported claim", "wrong numbers", "weak evidence", "tone or wording", "other"];

const STATE = {
  pending: ["amber", "Pending approval"],
  approved: ["green", "Approved"],
  edited: ["green", "Edited and approved"],
  rejected: ["amber", "Rejected"],
  superseded: ["blue", "Superseded"],
};

export default function Brief() {
  const [b, setB] = useState(undefined);
  const [edit, setEdit] = useState(false);
  const [text, setText] = useState("");
  const [reason, setReason] = useState("");
  const [error, setError] = useState("");

  const load = () =>
    api.brief().then((x) => {
      setB(x);
      setText((x && (x.edited_content || x.content)) || "");
    });

  useEffect(() => {
    load();
  }, []);

  if (b === undefined) return null;
  if (!b)
    return (
      <div>
        <div className="page-title">Executive brief</div>
        <div className="page-sub">Monthly summary drafted by the Reviewer agent — pending analyst approval</div>
        <Notice>No brief yet. Run the forecast and the Reviewer will draft one.</Notice>
      </div>
    );

  const content = b.edited_content || b.content;
  const pending = b.status === "pending";
  const [tone, label] = STATE[b.status] || ["blue", b.status];

  async function decide(decision) {
    setError("");
    try {
      await api.decide(b.item_id, {
        decision,
        analyst: localStorage.getItem("iris.analyst") || "SOC analyst",
        reason,
        edited: decision === "edited" ? text : "",
      });
      setEdit(false);
      setReason("");
      load();
    } catch (e) {
      setError(e.message);
    }
  }

  function download() {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([content], { type: "text/markdown" }));
    a.download = "executive_brief.md";
    a.click();
  }

  return (
    <div>
      <div className="page-title">Executive brief</div>
      <div className="page-sub">Monthly summary drafted by the Reviewer agent — pending analyst approval</div>

      {error && <Notice tone="bad">{error}</Notice>}

      <div className="brief-card">
        <div className="brief-title">
          <Icon name="file-description" size={14} />
          {b.title}
          <Badge tone={tone}>{label}</Badge>
        </div>
        {edit ? (
          <textarea className="editor" rows={20} value={text} onChange={(e) => setText(e.target.value)} />
        ) : (
          <div className="result-body scroll-box">
            <Markdown text={content} />
          </div>
        )}
        <Confidence value={b.p_true} barBg="#fde68a" fillBg="#b45309" labelColor="#92400e">
          Confidence {Math.round(b.p_true * 100)}% · drafted by the {b.agent} agent · {b.created_at}
        </Confidence>
      </div>

      {pending && (
        <div className="btn-row">
          {edit ? (
            <>
              <select value={reason} onChange={(e) => setReason(e.target.value)} aria-label="Reason for the edit">
                <option value="">Reason for the edit…</option>
                {REASONS.map((r) => (
                  <option key={r}>{r}</option>
                ))}
              </select>
              <button className="btn primary" disabled={!reason || text === content} onClick={() => decide("edited")}>
                Save &amp; approve
              </button>
              <button
                className="btn"
                onClick={() => {
                  setEdit(false);
                  setText(content);
                }}
              >
                Cancel
              </button>
            </>
          ) : (
            <>
              <button className="btn primary" onClick={() => decide("approved")}>
                Approve &amp; finalise
              </button>
              <button className="btn" onClick={() => setEdit(true)}>
                Edit draft
              </button>
              <select value={reason} onChange={(e) => setReason(e.target.value)} aria-label="Reason for rejecting">
                <option value="">Reason…</option>
                {REASONS.map((r) => (
                  <option key={r}>{r}</option>
                ))}
              </select>
              <button className="btn" disabled={!reason} onClick={() => decide("rejected")}>
                Reject
              </button>
            </>
          )}
          <button className="btn" onClick={download}>
            Download
          </button>
        </div>
      )}
      {!pending && (
        <div className="btn-row">
          <button className="btn" onClick={download}>
            Download
          </button>
        </div>
      )}

      <div className="tiny muted" style={{ marginTop: ".5rem" }}>
        {pending
          ? "Rejecting or editing needs a reason. Your reason is stored and retrieved on later runs."
          : `${label}${b.analyst ? ` by ${b.analyst}` : ""}${b.reason ? ` — ${b.reason}` : ""}.`}
      </div>
    </div>
  );
}
