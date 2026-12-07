"""Load incident reports, playbooks, tickets, organisation events and reference data."""

from __future__ import annotations

import csv
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional

import pandas as pd

from .config import DATA_DIR

SECTION_ALIASES = {
    "summary": "summary",
    "timeline": "timeline",
    "affected assets": "affected_assets",
    "root cause": "root_cause",
    "actions taken": "actions_taken",
    "lessons learned": "lessons_learned",
}
HEADER_ALIASES = {
    "incident id": "incident_id",
    "date": "date",
    "business unit": "business_unit",
    "reporting channel": "reporting_channel",
    "reported via": "reporting_channel",
}

# Column names used by common ticket exports, mapped to IRIS names. Add your
# own export's column names here (see README, "Using your own data").
TICKET_COLUMN_ALIASES = {
    "ticket_id": ["ticket_id", "number", "incident_id", "id"],
    "opened_at": ["opened_at", "sys_created_on", "created", "date", "opened"],
    "category": ["category", "incident_type", "attack_type", "type"],
    "severity": ["severity", "priority", "impact"],
    "channel": ["channel", "contact_type", "source"],
    "device_id": ["device_id", "cmdb_ci", "configuration_item", "asset"],
    "business_unit": ["business_unit", "assignment_group", "department", "company"],
}


@dataclass
class RawReport:
    source_file: str
    source_format: str
    text: str
    header: Dict[str, str] = field(default_factory=dict)
    sections: Dict[str, str] = field(default_factory=dict)
    title: str = ""


def parse_report(text: str, source_file: str = "pasted.md") -> RawReport:
    """Split a report into header fields and named sections.

    Works for markdown reports ("## Root cause") and plain-text notes
    ("Root cause:"). Unknown sections are ignored, missing ones stay empty.
    """
    fmt = Path(source_file).suffix.lstrip(".") or "md"
    rep = RawReport(source_file=Path(source_file).name, source_format=fmt, text=text)
    current: Optional[str] = None
    buf: Dict[str, List[str]] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        if line.startswith("# ") and not rep.title:
            rep.title = line[2:].strip()
            continue
        if not rep.title and line.upper().startswith("INCIDENT NOTE"):
            rep.title = "Incident note " + line.split("-", 1)[-1].strip()
            continue
        heading = re.match(r"^#{2,3}\s*(.+?)\s*$", line)
        label = re.match(r"^([A-Za-z][A-Za-z ]{2,30}):\s*(.*)$", line)
        if heading and heading.group(1).lower() in SECTION_ALIASES:
            current = SECTION_ALIASES[heading.group(1).lower()]
            buf.setdefault(current, [])
            continue
        if label:
            key = label.group(1).strip().lower()
            if key in HEADER_ALIASES and current is None:
                rep.header[HEADER_ALIASES[key]] = label.group(2).strip()
                continue
            if key in SECTION_ALIASES:
                current = SECTION_ALIASES[key]
                buf.setdefault(current, [])
                if label.group(2).strip():
                    buf[current].append(label.group(2).strip())
                continue
        if current:
            buf[current].append(line.lstrip("- ").strip())
    rep.sections = {k: " ".join(v) if k != "timeline" else "\n".join(v) for k, v in buf.items()}
    if "incident_id" not in rep.header:
        m = re.search(r"\b(IR-\d{4}-\d{3})\b", text)
        if m:
            rep.header["incident_id"] = m.group(1)
    return rep


def load_reports(folder: Path = DATA_DIR / "reports") -> List[RawReport]:
    files = sorted(list(folder.glob("*.md")) + list(folder.glob("*.txt")))
    return [parse_report(f.read_text(encoding="utf-8"), f.name) for f in files]


def load_playbooks(folder: Path = DATA_DIR / "playbooks") -> Dict[str, str]:
    return {f.stem: f.read_text(encoding="utf-8") for f in sorted(folder.glob("*.md"))}


def normalise_tickets(df: pd.DataFrame) -> pd.DataFrame:
    lower = {c.lower(): c for c in df.columns}
    rename = {}
    for target, options in TICKET_COLUMN_ALIASES.items():
        for opt in options:
            if opt in lower:
                rename[lower[opt]] = target
                break
    df = df.rename(columns=rename)
    missing = {"opened_at", "category"} - set(df.columns)
    if missing:
        raise ValueError(f"Ticket export is missing required columns: {sorted(missing)}")
    df["opened_at"] = pd.to_datetime(df["opened_at"], errors="coerce")
    df = df.dropna(subset=["opened_at"]).copy()
    df["month"] = df["opened_at"].dt.strftime("%Y-%m")
    df["category"] = df["category"].astype(str).str.strip().str.lower().str.replace(" ", "_")
    for col, default in (("severity", "Medium"), ("channel", "unknown"), ("device_id", "unknown"),
                         ("business_unit", "unknown")):
        if col not in df.columns:
            df[col] = default
    return df


def load_tickets(path: Optional[Path] = None) -> pd.DataFrame:
    """Ticket export. IRIS_TICKETS_FILE points to another export (for example the converted
    Kaggle ServiceNow log from scripts/load_kaggle_servicenow.py)."""
    path = Path(path or os.getenv("IRIS_TICKETS_FILE") or DATA_DIR / "tickets.csv")
    return normalise_tickets(pd.read_csv(path))


def load_events(path: Optional[Path] = None) -> List[Dict[str, str]]:
    path = Path(path or os.getenv("IRIS_EVENTS_FILE") or DATA_DIR / "org_events.csv")
    if not path.exists():
        return []
    with open(path, encoding="utf-8") as f:
        return list(csv.DictReader(f))


def load_json(name: str) -> dict:
    with open(DATA_DIR / name, encoding="utf-8") as f:
        return json.load(f)
