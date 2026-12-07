// Thin client for the IRIS FastAPI server.

async function request(path, options = {}) {
  const res = await fetch(path, {
    headers: { "Content-Type": "application/json" },
    ...options,
    body: options.body ? JSON.stringify(options.body) : undefined,
  });
  const text = await res.text();
  const data = text ? JSON.parse(text) : null;
  if (!res.ok) {
    const d = data && data.detail;
    const msg = typeof d === "string" ? d : d && (d.error || d.state) ? d.error || d.state : res.statusText;
    throw new Error(msg);
  }
  return data;
}

export const api = {
  status: () => request("/api/status"),
  samples: () => request("/api/samples"),
  ask: (body) => request("/api/ask", { method: "POST", body }),
  run: (id) => request(`/api/runs/${id}`),
  history: () => request("/api/history"),
  setModel: (model) => request("/api/model", { method: "POST", body: { model } }),
  review: () => request("/api/review"),
  decide: (id, body) => request(`/api/review/${id}`, { method: "POST", body }),
  brief: () => request("/api/brief"),
  kbSearch: (params) => request("/api/kb/search?" + new URLSearchParams(params)),
  kbCases: () => request("/api/kb/cases"),
  kbTot: () => request("/api/kb/tot"),
  tickets: () => request("/api/tickets/monthly"),
  evaluation: () => request("/api/evaluation"),
  runEvaluation: (mode) => request("/api/evaluation/run", { method: "POST", body: { mode } }),
  audit: () => request("/api/audit"),
  reset: () => request("/api/reset", { method: "POST" }),
};

// Live trace: calls onEvent for every Server-Sent Event until the run ends.
export function streamRun(id, onEvent) {
  const es = new EventSource(`/api/runs/${id}/stream`);
  es.onmessage = (m) => {
    const e = JSON.parse(m.data);
    onEvent(e);
    if (e.type === "end") es.close();
  };
  es.onerror = () => {
    es.close();
    onEvent({ type: "disconnected" });
  };
  return () => es.close();
}
