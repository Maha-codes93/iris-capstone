import { useRef, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { api } from "../api.js";
import Icon from "../components/Icon.jsx";
import Pipeline from "../components/Pipeline.jsx";
import { Notice } from "../components/ui.jsx";

export default function Ask({ status }) {
  const nav = useNavigate();
  const [text, setText] = useState("");
  const [name, setName] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const fileRef = useRef();

  async function submit(kind = "auto", override) {
    setError("");
    setBusy(true);
    try {
      const body = { text: override ?? text, name: name || "pasted.md", kind, model: status.model };
      const { run_id } = await api.ask(body);
      nav(`/run/${run_id}`);
    } catch (e) {
      setError(e.message);
      setBusy(false);
    }
  }

  function onFile(e) {
    const f = e.target.files[0];
    if (!f) return;
    f.text().then((t) => {
      setText(t);
      setName(f.name);
    });
  }

  return (
    <div>
      <div className="page-title">Ask IRIS</div>
      <div className="page-sub">Paste an incident report or ask about past incidents</div>

      <Pipeline />

      <div className="card">
        <div className="label">Report or question</div>
        <textarea
          className="input-box"
          value={text}
          onChange={(e) => setText(e.target.value)}
          placeholder="Paste an incident report here, or ask 'how many phishing incidents last month?'"
          onKeyDown={(e) => {
            if (e.key === "Enter" && (e.metaKey || e.ctrlKey) && text.trim()) submit();
          }}
          aria-label="Report or question"
        />
        <div className="btn-row">
          <button className="btn primary" disabled={!text.trim() || busy || status.busy} onClick={() => submit()}>
            <Icon name="bolt" size={12} style={{ verticalAlign: -1, marginRight: 4 }} />
            {busy ? "Starting…" : "Analyse report"}
          </button>
          <button className="btn secondary" disabled={busy || status.busy} onClick={() => submit("forecast", "Run the 30-day forecast")}>
            <Icon name="chart-line" size={12} style={{ verticalAlign: -1, marginRight: 4 }} />
            Request forecast
          </button>
          <button className="btn" onClick={() => fileRef.current.click()}>
            Upload
          </button>
          <input ref={fileRef} type="file" accept=".md,.txt" hidden onChange={onFile} />
          {name && <span className="tiny muted" style={{ alignSelf: "center" }}>{name}</span>}
        </div>
      </div>

      {status.busy && <Notice tone="warn">Another run is in progress; your request will start when it finishes.</Notice>}
      {error && <Notice tone="bad">{error}</Notice>}

      <div className="tiny muted" style={{ marginTop: ".9rem", lineHeight: 1.9 }}>
        <Link to="/history">Past runs</Link>
      </div>
    </div>
  );
}
