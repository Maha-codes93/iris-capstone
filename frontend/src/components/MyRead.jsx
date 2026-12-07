import { useState } from "react";
import { Badge, Notice, levelTone } from "./ui.jsx";

function Point({ p, onSource }) {
  return (
    <li>
      <span>{p.text}</span>
      <button className="source-chip" onClick={() => onSource(p)} title="Show the evidence this point comes from">
        {p.source}
      </button>
    </li>
  );
}

function Column({ icon, title, points, onSource, plain }) {
  return (
    <div className="read-col">
      <h4>
        <span className="read-icon">{icon}</span>
        {title}
      </h4>
      {(!points || points.length === 0) && <p className="muted small">None stated.</p>}
      <ul>
        {plain
          ? points.map((a, i) => <li key={i}>{a}</li>)
          : points.map((p, i) => <Point key={i} p={p} onSource={onSource} />)}
      </ul>
    </div>
  );
}

// IRIS analysis: written by the model from the frozen evidence bundle, every point cited and checked by the guardrails.
export default function MyRead({ read, model }) {
  const [source, setSource] = useState(null);
  if (!read) return null;
  if (read.status !== "ok") {
    return (
      <Notice tone="bad">
        <b>The analysis was withheld.</b> {read.reason}. IRIS does not show a partial answer; the detailed results below
        come from the tools and the Reviewer's checks.
      </Notice>
    );
  }
  return (
    <section className="card my-read">
      <header className="card-head">
        <div>
          <div className="eyebrow">◈ IRIS analysis</div>
          <h2>{read.verdict}</h2>
        </div>
        <div className="read-meta">
          <Badge tone={levelTone[read.level]}>{read.level}</Badge>
          <Badge tone="model">{read.model || model}</Badge>
        </div>
      </header>
      <p className="read-summary">{read.summary}</p>
      <div className="read-grid">
        <Column icon="⚠" title="Decision drivers" points={read.drivers} onSource={setSource} />
        <Column icon="⚖" title="What I considered" points={read.considered} onSource={setSource} />
        <Column icon="↻" title="What would change this" points={read.would_change} onSource={setSource} />
        <Column icon="ⓘ" title="Assumptions" points={read.assumptions} plain />
      </div>
      {source && (
        <div className="source-panel">
          <div className="source-panel-head">
            <b>Evidence [{source.source}]</b>
            <button className="link" onClick={() => setSource(null)}>close</button>
          </div>
          <p>{source.source_text}</p>
        </div>
      )}
      <p className="muted small">
        This was written from a frozen evidence bundle with no tools. Every point names its evidence, and points whose
        source or numbers are not in the bundle were removed before display. The analyst makes the final decision.
      </p>
    </section>
  );
}
