/** The three CrewAI agents, exactly as the design mockup draws them.
 *  `active` tints the stage that is running; `done` tints the ones finished.
 */

import Icon from "./Icon.jsx";

export const AGENTS = [
  { key: "ingestion", icon: "inbox", name: "Ingestion", role: "Extract & map" },
  { key: "forecaster", icon: "git-branch", name: "Forecaster", role: "ToT reasoning" },
  { key: "reviewer", icon: "shield-check", name: "Reviewer", role: "Fact-check & draft" },
];

export default function Pipeline({ active = null, done = [] }) {
  return (
    <div className="pipeline">
      {AGENTS.map((a, i) => {
        const isDone = done.includes(a.key);
        const isOn = active === a.key;
        const style = isOn
          ? { background: "#dbeafe", borderColor: "#1a56db" }
          : isDone
          ? { background: "#f0fdf4", borderColor: "#86efac" }
          : undefined;
        const ink = isDone && !isOn ? "#166534" : "#1a56db";
        const sub = isDone && !isOn ? "#16a34a" : "#3b82f6";
        return (
          <div key={a.key} style={{ display: "contents" }}>
            {i > 0 && <div className="arrow">→</div>}
            <div className="agent-box" style={style}>
              <Icon name={a.icon} size={16} style={{ color: ink }} />
              <div className="agent-name" style={isDone && !isOn ? { color: ink } : undefined}>
                {a.name}
              </div>
              <div className="agent-role" style={isDone && !isOn ? { color: sub } : undefined}>
                {a.role}
              </div>
            </div>
          </div>
        );
      })}
    </div>
  );
}
