import { useCallback, useEffect, useState } from "react";
import { NavLink, Route, Routes } from "react-router-dom";
import { api } from "./api.js";
import Icon from "./components/Icon.jsx";
import Ask from "./pages/Ask.jsx";
import Audit from "./pages/Audit.jsx";
import Brief from "./pages/Brief.jsx";
import Evaluation from "./pages/Evaluation.jsx";
import Forecast from "./pages/Forecast.jsx";
import { History, Knowledge, Setup } from "./pages/Extra.jsx";
import Review from "./pages/Review.jsx";
import RunView from "./pages/RunView.jsx";

// The sidebar: one flat list, six screens.
const NAV = [
  ["/", "Ask IRIS", "message-search"],
  ["/forecast", "Forecast", "chart-line"],
  ["/brief", "Executive brief", "file-text"],
  ["/review", "Review queue", "clipboard-list"],
  ["/evaluation", "Evaluation", "chart-bar"],
  ["/audit", "Audit log", "logs"],
];

export default function App() {
  const [status, setStatus] = useState(null);
  const refresh = useCallback(
    () =>
      api
        .status()
        .then(setStatus)
        .catch(() => setStatus({ state: "offline", error: "The IRIS server is not running.", models: [] })),
    []
  );

  useEffect(() => {
    refresh();
  }, [refresh]);
  useEffect(() => {
    if (status && status.state === "building") {
      const t = setTimeout(refresh, 3000);
      return () => clearTimeout(t);
    }
  }, [status, refresh]);

  if (!status) return null;
  const ready = status.state === "ready";
  const pending = status.oversight?.pending ?? 0;

  return (
    <div className="app">
      <div className="sidebar">
        <div className="logo">
          <div className="logo-icon">
            <Icon name="shield-check" size={14} style={{ color: "#fff" }} />
          </div>
          IRIS
        </div>
        <div className="logo-sub">Incident Report Intelligence System</div>

        <div style={{ marginTop: ".6rem" }}>
          {NAV.map(([to, label, icon]) => (
            <NavLink key={to} to={to} end={to === "/"} className={({ isActive }) => (isActive ? "nav-item active" : "nav-item")}>
              <Icon name={icon} size={15} />
              {label}
              {to === "/review" && pending > 0 && <span className="count">{pending}</span>}
            </NavLink>
          ))}
        </div>
      </div>

      <div className="main">
        {!ready ? (
          <Setup status={status} />
        ) : (
          <Routes>
            <Route path="/" element={<Ask status={status} />} />
            <Route path="/run/:id" element={<RunView refreshStatus={refresh} />} />
            <Route path="/forecast" element={<Forecast status={status} />} />
            <Route path="/review" element={<Review refreshStatus={refresh} />} />
            <Route path="/brief" element={<Brief />} />
            <Route path="/knowledge" element={<Knowledge />} />
            <Route path="/evaluation" element={<Evaluation status={status} />} />
            <Route path="/audit" element={<Audit />} />
            <Route path="/history" element={<History />} />
          </Routes>
        )}
      </div>
    </div>
  );
}
