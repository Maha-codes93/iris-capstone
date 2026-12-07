"""External knowledge: MITRE ATT&CK techniques and threat advisories.

These are the sources the design document routes through MCP (they change over
time, so they are looked up live rather than embedded with the incident
history). Offline, IRIS reads the bundled snapshots in data/. Set
IRIS_LIVE_FEEDS=1 to also pull the public CISA Known Exploited
Vulnerabilities catalogue; if that request fails, IRIS keeps the offline data.
"""

from __future__ import annotations

import os
from datetime import date, timedelta
from typing import Dict, List, Optional

from .data_loader import load_json

CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"


class AttackKB:
    """MITRE ATT&CK Enterprise.

    * `official` - the full official technique list (data/mitre_attack_enterprise.json,
      extracted from MITRE's attack-stix-data). Every technique ID is validated against it.
    * `techniques` - the small keyword subset used only by the offline rules fallback.
    """

    def __init__(self, data: Optional[dict] = None, official: Optional[dict] = None):
        data = data or load_json("mitre_attack_subset.json")
        self.techniques: Dict[str, dict] = {t["id"]: t for t in data["techniques"]}
        official = official or load_json("mitre_attack_enterprise.json")
        self.version = official.get("version", "unknown")
        self.official: Dict[str, dict] = {t["id"]: t for t in official["techniques"]}
        self.revoked_by: Dict[str, str] = official.get("revoked_by", {})

    def is_valid(self, technique_id: str) -> bool:
        return technique_id in self.official

    def current_id(self, technique_id: str) -> str:
        """Follow MITRE's revoked-by links (for example an ID retired in ATT&CK v20) to the current ID."""
        seen = set()
        while technique_id in self.revoked_by and technique_id not in seen:
            seen.add(technique_id)
            technique_id = self.revoked_by[technique_id]
        return technique_id

    def name(self, technique_id: str) -> str:
        t = self.official.get(technique_id)
        if not t:
            return "unknown technique"
        if t["is_subtechnique"]:
            parent = self.official.get(technique_id.split(".")[0])
            return f"{parent['name']}: {t['name']}" if parent else t["name"]
        return t["name"]

    def tactic(self, technique_id: str) -> str:
        t = self.official.get(technique_id)
        return ", ".join(t["tactics"]) if t else "unknown"

    def describe(self, technique_id: str) -> str:
        return f"{technique_id} {self.name(technique_id)} (tactic: {self.tactic(technique_id)})"

    def summary(self, technique_id: str) -> str:
        t = self.official.get(technique_id)
        return t["summary"] if t else ""


class ThreatFeed:
    """Read-only access to advisories, with a freshness rule."""

    def __init__(self, data: Optional[dict] = None, max_age_days: int = 90):
        data = data or load_json("threat_advisories_sample.json")
        self.advisories: List[dict] = list(data["advisories"])
        self.max_age_days = max_age_days
        self.live_status = "offline sample"
        if os.getenv("IRIS_LIVE_FEEDS") == "1":
            self._try_live()

    def _try_live(self) -> None:
        try:
            import requests

            resp = requests.get(CISA_KEV_URL, timeout=10)
            resp.raise_for_status()
            vulns = resp.json().get("vulnerabilities", [])[-50:]
            for v in vulns:
                self.advisories.append({
                    "id": f"KEV-{v.get('cveID')}",
                    "published": v.get("dateAdded", "1970-01-01"),
                    "title": f"{v.get('vendorProject')} {v.get('product')}: {v.get('vulnerabilityName')}",
                    "summary": v.get("shortDescription", ""),
                    "techniques": ["T1190"],
                    "incident_types": ["unauthorized_access"],
                })
            self.live_status = f"live CISA KEV ({len(vulns)} recent entries added)"
        except Exception as exc:  # noqa: BLE001 - network is optional
            self.live_status = f"offline sample (live fetch failed: {type(exc).__name__})"

    def get(self, advisory_id: str) -> Optional[dict]:
        return next((a for a in self.advisories if a["id"] == advisory_id), None)

    def is_fresh(self, advisory: dict, as_of: date) -> bool:
        published = date.fromisoformat(advisory["published"][:10])
        return as_of - timedelta(days=self.max_age_days) <= published <= as_of

    def related(self, as_of: date, techniques: List[str] = (), incident_type: str = "",
                fresh_only: bool = True) -> List[dict]:
        out = []
        for a in self.advisories:
            if fresh_only and not self.is_fresh(a, as_of):
                continue
            tech_hit = bool(set(techniques) & set(a["techniques"]))
            # Match on incident type only when no technique could be mapped.
            type_hit = not techniques and incident_type and incident_type in a["incident_types"]
            if tech_hit or type_hit:
                out.append(a)
        return sorted(out, key=lambda a: a["published"], reverse=True)
