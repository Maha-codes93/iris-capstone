/** The mockup's blue "IRIS analysis" card.
 *
 * Written by the model from a frozen evidence bundle. Every point names the
 * evidence it came from; points whose source or numbers are not in the bundle
 * were removed before this rendered, and an unsupported verdict means the whole
 * card is withheld rather than shown in part.
 */

import { useState } from "react";
import Icon from "./Icon.jsx";
import { Confidence, Notice, Tag } from "./ui.jsx";

// The read's own verdict level, as the model set it.
const LEVEL_TONE = { escalate: "red", monitor: "amber", routine: "green" };

function Points({ title, points, onSource, plain }) {
  return (
    <div>
      <h4>{title}</h4>
      {(!points || points.length === 0) && <p className="muted tiny">None stated.</p>}
      <ul>
        {plain
          ? (points || []).map((a, i) => <li key={i}>{a}</li>)
          : (points || []).map((p, i) => (
              <li key={i}>
                {p.text}
                <button className="src-chip" onClick={() => onSource(p)} title="Show the evidence behind this point">
                  {p.source}
                </button>
              </li>
            ))}
      </ul>
    </div>
  );
}

export default function Analysis({ read, lookup, model, tags = [], confidence }) {
  const [source, setSource] = useState(null);

  // A lookup answers a question rather than judging a report, but it uses the same card.
  if (lookup) {
    return (
      <div className="analysis-card">
        <div className="iris-badge">
          <Icon name="shield-check" size={11} />
          IRIS analysis
        </div>
        <div className="verdict">{lookup.answer}</div>
        {lookup.points?.length > 0 && (
          <ul style={{ paddingLeft: 16, margin: "6px 0" }}>
            {lookup.points.map((p, i) => (
              <li key={i} className="result-body" style={{ marginBottom: 5 }}>
                {p.text}
                <span className="src-chip">{p.source}</span>
              </li>
            ))}
          </ul>
        )}
        <Confidence value={1}>
          {lookup.evidence?.length || 0} supporting evidence points · answered by {model}
        </Confidence>
      </div>
    );
  }

  if (!read) return null;
  if (read.status !== "ok") {
    return (
      <Notice tone="bad">
        <b>The analysis was withheld.</b> {read.reason}. IRIS does not show a partial answer — open the reasoning trace below to see
        what it did, and the detail panels for what the tools and the Reviewer found.
      </Notice>
    );
  }

  const n = (read.drivers?.length || 0) + (read.considered?.length || 0) + (read.would_change?.length || 0);
  return (
    <div className="analysis-card">
      <div className="iris-badge">
        <Icon name="shield-check" size={11} />
        IRIS analysis
      </div>
      <div className="verdict">{read.verdict}</div>
      <div className="tags">
        {read.level && <Tag tone={LEVEL_TONE[read.level] || "amber"}>{read.level}</Tag>}
        {tags.map((t) => (
          <Tag key={t} tone="blue">
            {t}
          </Tag>
        ))}
      </div>
      <div className="result-body">{read.summary}</div>

      <div className="read-cols">
        <Points title="Decision drivers" points={read.drivers} onSource={setSource} />
        <Points title="What I considered" points={read.considered} onSource={setSource} />
        <Points title="What would change this" points={read.would_change} onSource={setSource} />
        <Points title="Assumptions" points={read.assumptions} plain />
      </div>

      {source && (
        <div
          style={{
            marginTop: 10,
            background: "#f8fbff",
            border: "0.5px solid #bfdbfe",
            borderRadius: 6,
            padding: "8px 10px",
            fontSize: 12,
          }}
        >
          <div style={{ display: "flex", justifyContent: "space-between", marginBottom: 4 }}>
            <b>Evidence [{source.source}]</b>
            <button className="side-link" style={{ color: "#1a56db", margin: 0 }} onClick={() => setSource(null)}>
              close
            </button>
          </div>
          {source.source_text}
        </div>
      )}

      <Confidence value={confidence ?? 1}>
        {confidence != null ? `Confidence ${Math.round(confidence * 100)}% · ` : ""}
        {n} supporting evidence points, each checked against its source · written by {read.model || model}
      </Confidence>
    </div>
  );
}
