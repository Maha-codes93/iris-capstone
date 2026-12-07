// Tree of Thoughts for one incident type: root -> 4 explanations; beam of 2; selected branch in green.

function wrap(text, width) {
  const words = String(text).split(/\s+/);
  const lines = [];
  let cur = "";
  for (const w of words) {
    if ((cur + " " + w).trim().length > width) {
      lines.push(cur.trim());
      cur = w;
    } else cur += " " + w;
  }
  if (cur.trim()) lines.push(cur.trim());
  return lines.slice(0, 3);
}

export default function ReasoningTree({ f }) {
  const branches = [...f.branches].sort((a, b) => b.score - a.score || b.prior - a.prior);
  const rowH = 96;
  const h = Math.max(branches.length * rowH + 20, 160);
  const rootY = h / 2;
  return (
    <svg className="tot" viewBox={`0 0 860 ${h}`} role="img" aria-label={`Reasoning tree for ${f.incident_type}`}>
      <rect x="10" y={rootY - 38} width="190" height="76" rx="10" className="tot-root" />
      <text x="105" y={rootY - 12} textAnchor="middle" className="tot-title">{f.incident_type}</text>
      <text x="105" y={rootY + 8} textAnchor="middle" className="tot-small">
        {f.last_month_count} vs avg {f.baseline_count}
      </text>
      <text x="105" y={rootY + 25} textAnchor="middle" className="tot-small">
        ({f.change_pct > 0 ? "+" : ""}
        {f.change_pct}%)
      </text>
      {branches.map((b, i) => {
        const y = 14 + i * rowH;
        const selected = b.key === f.explanation_key;
        const cls = selected ? "tot-selected" : b.pruned_at === 1 ? "tot-pruned1" : "tot-kept";
        const status = selected ? "SELECTED" : b.pruned_at ? `pruned at level ${b.pruned_at}` : "kept";
        return (
          <g key={b.key}>
            <path d={`M200 ${rootY} C 280 ${rootY}, 300 ${y + 38}, 380 ${y + 38}`} className={b.pruned_at === 1 ? "tot-edge dim" : "tot-edge"} />
            {b.pruned_at !== 1 && (
              <text x="300" y={(rootY + y + 38) / 2 - 6} className="tot-small">beam</text>
            )}
            <rect x="380" y={y} width="470" height="76" rx="10" className={cls} />
            {wrap(b.explanation, 64).map((line, j) => (
              <text key={j} x="394" y={y + 20 + j * 15} className="tot-text">{line}</text>
            ))}
            <text x="394" y={y + 66} className="tot-small">
              prior {b.prior.toFixed(2)}
              {b.pruned_at !== 1 ? ` · score ${b.score.toFixed(2)}` : ""} · {status}
            </text>
          </g>
        );
      })}
    </svg>
  );
}
