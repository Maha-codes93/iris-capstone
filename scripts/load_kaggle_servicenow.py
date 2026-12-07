"""Convert the ServiceNow incident event log (Kaggle / UCI "Incident management process
enriched event log") into an IRIS ticket export.

1. Download incident_event_log.csv from Kaggle (needs a free Kaggle account), for example
   the dataset "Incident management process enriched event log", and save it anywhere.
2. Run:
       python scripts/load_kaggle_servicenow.py path/to/incident_event_log.csv
3. Point IRIS at the converted file and the day after its last ticket:
       IRIS_TICKETS_FILE=data/external/tickets_servicenow.csv
       IRIS_AS_OF=<printed by this script>

The event log has one row per update; IRIS keeps the latest row per incident number.
These are general IT incidents (categories such as "Category 26"), so the forecast will
group by those categories rather than by security incident types.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "data" / "external" / "tickets_servicenow.csv"
PRIORITY = {"1": "Critical", "2": "High", "3": "Medium", "4": "Low"}
REQUIRED = ["number", "opened_at", "category", "priority"]


def convert(src: Path, out: Path = OUT) -> pd.DataFrame:
    df = pd.read_csv(src, na_values=["?"], low_memory=False)
    missing = [c for c in REQUIRED if c not in df.columns]
    if missing:
        raise SystemExit(f"{src} is missing columns {missing}. Columns found: {list(df.columns)[:20]}")
    order = "sys_updated_at" if "sys_updated_at" in df.columns else "opened_at"
    df["_order"] = pd.to_datetime(df[order], dayfirst=True, errors="coerce")
    df = df.sort_values("_order").groupby("number", as_index=False).last()
    out_df = pd.DataFrame({
        "ticket_id": df["number"],
        "opened_at": pd.to_datetime(df["opened_at"], dayfirst=True, errors="coerce").dt.strftime("%Y-%m-%d"),
        "category": df["category"].fillna("uncategorised").astype(str).str.lower().str.replace(" ", "_"),
        "severity": df["priority"].astype(str).str[0].map(PRIORITY).fillna("Medium"),
        "channel": df.get("contact_type", pd.Series(["unknown"] * len(df))).fillna("unknown"),
        "device_id": df.get("cmdb_ci", pd.Series(["unknown"] * len(df))).fillna("unknown"),
        "business_unit": df.get("assignment_group", pd.Series(["unknown"] * len(df))).fillna("unknown"),
        "state": df.get("incident_state", pd.Series(["unknown"] * len(df))),
        "short_description": (df.get("subcategory", "").fillna("").astype(str) + " "
                              + df.get("u_symptom", "").fillna("").astype(str)).str.strip(),
    }).dropna(subset=["opened_at"])
    out.parent.mkdir(parents=True, exist_ok=True)
    out_df.to_csv(out, index=False)
    return out_df


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    result = convert(Path(sys.argv[1]))
    last = pd.to_datetime(result["opened_at"]).max()
    print(f"Wrote {len(result):,} tickets to {OUT}")
    print(f"Set IRIS_TICKETS_FILE={OUT.relative_to(ROOT)} and IRIS_AS_OF={(last + pd.offsets.MonthBegin(1)).date()}")
