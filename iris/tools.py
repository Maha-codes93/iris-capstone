"""Python computation tools.

The design rule: the LLM (or the rule-based agent) interprets numbers, but it
never calculates them. Every figure in a forecast or brief comes from one of
these functions, and the Reviewer recomputes it before release.
"""

from __future__ import annotations

import math
from datetime import date, timedelta
from typing import Dict, List

import pandas as pd

from .config import SEVERITY_WEIGHT


def prev_months(month: str, n: int) -> List[str]:
    y, m = map(int, month.split("-"))
    out = []
    for _ in range(n):
        m -= 1
        if m == 0:
            y, m = y - 1, 12
        out.append(f"{y:04d}-{m:02d}")
    return out


def month_start(month: str) -> date:
    return date.fromisoformat(month + "-01")


def monthly_counts(df: pd.DataFrame) -> pd.DataFrame:
    """Months x incident types table of ticket counts."""
    return df.pivot_table(index="month", columns="category", values="opened_at",
                          aggfunc="count", fill_value=0).sort_index()


def count(df: pd.DataFrame, incident_type: str, month: str) -> int:
    return int(((df["category"] == incident_type) & (df["month"] == month)).sum())


def total(df: pd.DataFrame, month: str) -> int:
    return int((df["month"] == month).sum())


def share(df: pd.DataFrame, incident_type: str, month: str) -> float:
    t = total(df, month)
    return round(100.0 * count(df, incident_type, month) / t, 1) if t else 0.0


def baseline(df: pd.DataFrame, incident_type: str, month: str, n: int = 3) -> float:
    months = prev_months(month, n)
    return round(sum(count(df, incident_type, m) for m in months) / n, 2)


def change_stats(df: pd.DataFrame, incident_type: str, month: str) -> Dict[str, float]:
    """Count change and share-of-all-tickets change against the previous 3 months."""
    prev = prev_months(month, 3)
    last = count(df, incident_type, month)
    base = baseline(df, incident_type, month)
    total_now = total(df, month)
    total_base = sum(total(df, m) for m in prev) / 3
    share_now = share(df, incident_type, month)
    share_base = round(sum(share(df, incident_type, m) for m in prev) / 3, 1)
    return {
        "count": last,
        "baseline": base,
        "count_change_pct": round(100.0 * (last - base) / base, 1) if base else (100.0 if last else 0.0),
        "total_tickets": total_now,
        "total_baseline": round(total_base, 1),
        "total_change_pct": round(100.0 * (total_now - total_base) / total_base, 1) if total_base else 0.0,
        "share_pct": share_now,
        "share_baseline_pct": share_base,
        "share_change_pts": round(share_now - share_base, 1),
    }


def device_concentration(df: pd.DataFrame, incident_type: str, month: str) -> Dict[str, object]:
    """How many of this month's tickets came from the single busiest device."""
    sub = df[(df["category"] == incident_type) & (df["month"] == month)]
    if sub.empty:
        return {"top_device": None, "top_count": 0, "top_share_pct": 0.0, "distinct_devices": 0}
    vc = sub["device_id"].value_counts()
    return {
        "top_device": str(vc.index[0]),
        "top_count": int(vc.iloc[0]),
        "top_share_pct": round(float(100.0 * vc.iloc[0] / len(sub)), 1),
        "distinct_devices": int(vc.size),
    }


def new_channel_share(df: pd.DataFrame, incident_type: str, month: str) -> Dict[str, object]:
    """Share of this month's tickets that arrived through channels unseen in the previous 3 months."""
    prev = prev_months(month, 3)
    seen = set(df[df["month"].isin(prev)]["channel"].unique())
    sub = df[(df["category"] == incident_type) & (df["month"] == month)]
    if sub.empty:
        return {"new_channels": [], "new_channel_share_pct": 0.0}
    new = sub[~sub["channel"].isin(seen)]
    return {
        "new_channels": sorted(new["channel"].unique().tolist()),
        "new_channel_share_pct": round(100.0 * len(new) / len(sub), 1),
    }


def severity_profile(df: pd.DataFrame, incident_type: str, month: str) -> Dict[str, float]:
    """Share of High/Critical tickets and the severity-weighted volume, now and at baseline."""
    def prof(months):
        sub = df[(df["category"] == incident_type) & (df["month"].isin(months))]
        if sub.empty:
            return 0.0, 0.0
        hi = float(sub["severity"].isin(["High", "Critical"]).mean() * 100)
        weighted = sub["severity"].map(SEVERITY_WEIGHT).fillna(2).sum() / len(months)
        return round(hi, 1), round(float(weighted), 1)

    hi_now, w_now = prof([month])
    hi_base, w_base = prof(prev_months(month, 3))
    return {"high_share_pct": hi_now, "high_share_baseline_pct": hi_base,
            "weighted_volume": w_now, "weighted_baseline": w_base}


def events_near(events: List[Dict[str, str]], month: str, kinds: List[str], days_before: int = 60) -> List[Dict]:
    """Organisation events of the given kinds from `days_before` the month start to the month end."""
    start = month_start(month)
    lo = start - timedelta(days=days_before)
    hi = start + timedelta(days=31)
    return [e for e in events if e["event_type"] in kinds and lo <= date.fromisoformat(e["date"]) < hi]


def trend_slope(df: pd.DataFrame, incident_type: str, month: str, n: int = 4) -> float:
    """Least-squares slope (tickets per month) over the last n months, ending at `month`."""
    months = list(reversed(prev_months(month, n - 1))) + [month]
    ys = [count(df, incident_type, m) for m in months]
    xs = list(range(n))
    mx, my = sum(xs) / n, sum(ys) / n
    den = sum((x - mx) ** 2 for x in xs)
    return round(sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den, 2) if den else 0.0


def poisson_p_exceed(lam: float, threshold: float) -> float:
    """P(N > threshold) for N ~ Poisson(lam)."""
    k_max = int(math.floor(threshold))
    if lam <= 0:
        return 0.0
    cdf, term = 0.0, math.exp(-lam)
    for k in range(k_max + 1):
        if k > 0:
            term *= lam / k
        cdf += term
    return round(max(0.0, min(1.0, 1.0 - cdf)), 3)


# Registry used by the Reviewer to recompute any number cited in a claim.
def _get(result, key):
    return result[key] if isinstance(result, dict) else result


TOOLS = {
    "count": lambda df, ev, **a: count(df, a["incident_type"], a["month"]),
    "total": lambda df, ev, **a: total(df, a["month"]),
    "share": lambda df, ev, **a: share(df, a["incident_type"], a["month"]),
    "baseline": lambda df, ev, **a: baseline(df, a["incident_type"], a["month"]),
    "change_stats": lambda df, ev, **a: _get(change_stats(df, a["incident_type"], a["month"]), a["key"]),
    "device_concentration": lambda df, ev, **a: _get(device_concentration(df, a["incident_type"], a["month"]), a["key"]),
    "new_channel_share": lambda df, ev, **a: _get(new_channel_share(df, a["incident_type"], a["month"]), a["key"]),
    "severity_profile": lambda df, ev, **a: _get(severity_profile(df, a["incident_type"], a["month"]), a["key"]),
    "trend_slope": lambda df, ev, **a: trend_slope(df, a["incident_type"], a["month"]),
}


def run_tool(name: str, df: pd.DataFrame, events: List[Dict], **args) -> float:
    return TOOLS[name](df, events, **args)
