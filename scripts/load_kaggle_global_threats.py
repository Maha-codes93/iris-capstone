"""Summarise the Kaggle "Global Cybersecurity Threats 2015-2024" dataset for IRIS.

The dataset has one row per incident with: Country, Year, Attack Type, Target Industry,
Financial Loss (in Million $), Number of Affected Users, Attack Source, Security
Vulnerability Type, Defense Mechanism Used, Incident Resolution Time (in Hours).

It is yearly and global, so IRIS uses it as CONTEXT (shown on the Knowledge base page),
not as the organisation's own tickets.

    python scripts/load_kaggle_global_threats.py path/to/Global_Cybersecurity_Threats_2015-2024.csv

Output: data/external/global_threats_summary.csv (attack type x year)
"""

from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "data" / "external" / "global_threats_summary.csv"
COLUMNS = {
    "year": ["Year"],
    "attack_type": ["Attack Type"],
    "loss_musd": ["Financial Loss (in Million $)"],
    "affected_users": ["Number of Affected Users"],
    "resolution_hours": ["Incident Resolution Time (in Hours)"],
    "vulnerability": ["Security Vulnerability Type"],
}


def summarise(src: Path, out: Path = OUT) -> pd.DataFrame:
    df = pd.read_csv(src)
    rename = {}
    for target, options in COLUMNS.items():
        col = next((c for c in df.columns if c.strip() in options), None)
        if col is None:
            raise SystemExit(f"{src} is missing a column for {target} (expected one of {options}).")
        rename[col] = target
    df = df.rename(columns=rename)
    summary = df.groupby(["attack_type", "year"]).agg(
        incidents=("year", "size"), affected_users=("affected_users", "sum"),
        loss_musd=("loss_musd", "sum"), median_resolution_hours=("resolution_hours", "median"),
        top_vulnerability=("vulnerability", lambda s: s.mode().iat[0] if not s.mode().empty else "")).reset_index()
    out.parent.mkdir(parents=True, exist_ok=True)
    summary.to_csv(out, index=False)
    return summary


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    s = summarise(Path(sys.argv[1]))
    print(f"Wrote {len(s)} rows ({s['attack_type'].nunique()} attack types, {s['year'].min()}-{s['year'].max()}) to {OUT}")
