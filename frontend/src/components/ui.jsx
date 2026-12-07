/** The small pieces the design mockup uses, as components.
 *  Each renders the mockup's own markup and class names.
 */

import { useState } from "react";
import { marked } from "marked";
import DOMPurify from "dompurify";
import Icon from "./Icon.jsx";

/** The mockup's collapsible panel: a header row that toggles a body. */
export function Expander({ icon, title, right, children, open: initial = false }) {
  const [open, setOpen] = useState(initial);
  return (
    <div className="expander">
      <div className="exp-h" onClick={() => setOpen(!open)}>
        <span style={{ display: "inline-flex", alignItems: "center", gap: 5 }}>
          {icon && <Icon name={icon} size={13} />}
          {title}
        </span>
        <span style={{ display: "inline-flex", alignItems: "center", gap: 8 }}>
          {right}
          <Icon name="chevron-down" size={13} style={{ transform: open ? "rotate(180deg)" : "none" }} />
        </span>
      </div>
      <div className={open ? "exp-b open" : "exp-b"}>{children}</div>
    </div>
  );
}

export function Badge({ tone = "blue", children }) {
  return <span className={`badge ${tone}`}>{children}</span>;
}

export function Tag({ tone = "blue", children }) {
  return <span className={`tag ${tone}`}>{children}</span>;
}

export function Notice({ tone, children }) {
  return <div className={tone ? `notice ${tone}` : "notice"}>{children}</div>;
}

export function Spinner() {
  return <span className="spinner" />;
}

/** The mockup's confidence bar and its caption. */
export function Confidence({ value, children, barBg, fillBg, labelColor }) {
  return (
    <>
      <div className="conf-bar" style={barBg ? { background: barBg } : undefined}>
        <div className="conf-fill" style={{ width: `${Math.round(value * 100)}%`, ...(fillBg ? { background: fillBg } : {}) }} />
      </div>
      <div className="conf-label" style={labelColor ? { color: labelColor } : undefined}>
        {children}
      </div>
    </>
  );
}

/** The mockup's plain table. */
export function Table({ columns, rows, empty = "Nothing yet." }) {
  if (!rows || rows.length === 0) return <p className="muted tiny">{empty}</p>;
  return (
    <table className="table">
      <thead>
        <tr>
          {columns.map((c) => (
            <th key={c.label}>{c.label}</th>
          ))}
        </tr>
      </thead>
      <tbody>
        {rows.map((r, i) => (
          <tr key={i}>
            {columns.map((c) => (
              <td key={c.label}>{c.render ? c.render(r) : r[c.key]}</td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

export function Markdown({ text }) {
  if (!text) return null;
  return <div className="md" dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(marked.parse(text)) }} />;
}

export const sevTone = { Critical: "red", High: "red", Medium: "amber", Low: "green" };
export const riskTone = { high: "red", medium: "amber", low: "green" };
