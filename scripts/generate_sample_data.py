"""Generate the synthetic sample data used by IRIS.

All organisations, people, devices and advisories here are fictional. The
ticket export follows the column layout of a typical ServiceNow incident export
so a real export can replace it later (see README, "Using your own data").

Run from the repository root:
    python scripts/generate_sample_data.py
The output is deterministic (fixed random seed), so re-running it reproduces
the committed files exactly.
"""

from __future__ import annotations

import csv
import json
import random
from datetime import date, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
rng = random.Random(27)

MONTHS = [date(2026, m, 1) for m in range(1, 12)]  # Jan..Nov 2026

# Baseline monthly counts per incident type. Three stories are built in:
#  * phishing and spam rise in November only because a Report Phish button and
#    an awareness month started on 1 November (a reporting change);
#  * malware triples in November because one laptop raised 9 duplicate tickets;
#  * unauthorised access rises steadily from August (a real increase that a
#    recent advisory also describes).
BASE = {
    "spam": 70,
    "phishing": 20,
    "malware": 5,
    "credential_stuffing": 2,
    "data_leak": 1,
    "ddos": 1,
    "policy_violation": 10,
    "ransomware": 0,
}
UNAUTH = [2, 2, 3, 2, 2, 3, 2, 3, 4, 6, 9]
NOVEMBER = {"spam": 112, "phishing": 32, "malware": 15, "ransomware": 1}

SEVERITY_MIX = {
    "spam": [("Low", 1.0)],
    "phishing": [("Low", 0.7), ("Medium", 0.25), ("High", 0.05)],
    "malware": [("Low", 0.3), ("Medium", 0.6), ("High", 0.1)],
    "unauthorized_access": [("Medium", 0.3), ("High", 0.6), ("Critical", 0.1)],
    "credential_stuffing": [("Medium", 0.5), ("High", 0.5)],
    "data_leak": [("Medium", 0.4), ("High", 0.6)],
    "ddos": [("Medium", 1.0)],
    "policy_violation": [("Low", 0.8), ("Medium", 0.2)],
    "ransomware": [("Critical", 1.0)],
}
CHANNELS = {
    "spam": ["email_to_soc", "service_portal"],
    "phishing": ["email_to_soc", "service_portal", "phone"],
    "malware": ["edr_alert"],
    "unauthorized_access": ["soc_monitoring"],
    "credential_stuffing": ["soc_monitoring", "phone"],
    "data_leak": ["service_portal"],
    "ddos": ["soc_monitoring"],
    "policy_violation": ["edr_alert", "service_portal"],
    "ransomware": ["soc_monitoring"],
}
UNITS = ["Finance", "Operations", "Sales", "Engineering", "Human Resources",
         "Field Services", "Logistics", "Procurement", "IT Infrastructure"]
DESCRIPTIONS = {
    "spam": "Unsolicited bulk email reported",
    "phishing": "Suspicious email with link or attachment reported",
    "malware": "EDR malware detection on endpoint",
    "unauthorized_access": "Suspicious remote access sign-in (VPN)",
    "credential_stuffing": "High volume of failed logins on customer portal",
    "data_leak": "Possible exposure of internal data",
    "ddos": "Traffic spike affecting public service",
    "policy_violation": "Unapproved software or acceptable use breach",
    "ransomware": "Ransomware encryption activity on servers",
}


def pick(weighted):
    r, acc = rng.random(), 0.0
    for value, w in weighted:
        acc += w
        if r <= acc:
            return value
    return weighted[-1][0]


def month_days(m: date) -> int:
    nxt = date(m.year + (m.month == 12), m.month % 12 + 1, 1)
    return (nxt - m).days


def make_tickets():
    rows, n = [], 1
    for i, m in enumerate(MONTHS):
        counts = dict(BASE)
        counts["unauthorized_access"] = UNAUTH[i]
        if m.month == 11:
            counts.update(NOVEMBER)
        else:
            for t in ("spam", "phishing", "policy_violation"):
                counts[t] = max(0, counts[t] + rng.randint(-3, 3))
            counts["malware"] = BASE["malware"] + rng.randint(-1, 1)
        for itype, count in counts.items():
            for k in range(count):
                day = m + timedelta(days=rng.randrange(month_days(m)))
                channel = rng.choice(CHANNELS[itype])
                if m.month == 11 and itype in ("spam", "phishing") and rng.random() < 0.4:
                    channel = "report_phish_button"
                device = f"LAPTOP-{rng.randint(100, 499):04d}"
                if m.month == 11 and itype == "malware" and k < 9:
                    device = "LAPTOP-0420"
                    day = date(2026, 11, 3 + k)
                sev = pick(SEVERITY_MIX[itype])
                rows.append({
                    "ticket_id": f"INC{n:07d}",
                    "opened_at": day.isoformat(),
                    "category": itype,
                    "severity": sev,
                    "channel": channel,
                    "device_id": device,
                    "business_unit": rng.choice(UNITS),
                    "state": "Closed",
                    "resolution_hours": round(rng.uniform(0.5, 6 if sev == "Low" else 48), 1),
                    "short_description": DESCRIPTIONS[itype],
                })
                n += 1
    rows.sort(key=lambda r: (r["opened_at"], r["ticket_id"]))
    with open(DATA / "tickets.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    return len(rows)


EVENTS = [
    ("2026-02-10", "policy", "Acceptable use policy refreshed and re-acknowledged by staff"),
    ("2026-08-20", "tool_rollout", "New EDR platform rollout completed on all laptops"),
    ("2026-11-01", "channel_launch", "Report Phish button launched in Outlook for all staff"),
    ("2026-11-01", "awareness_campaign", "Cybersecurity awareness month started (November)"),
]

MITRE = [
    # id, name, tactic, keywords used by the offline mapper
    ("T1566", "Phishing", "initial-access", ["phishing", "suspicious email"]),
    ("T1566.001", "Spearphishing Attachment", "initial-access", ["attachment"]),
    ("T1566.002", "Spearphishing Link", "initial-access",
     ["clicked a link", "followed the link", "credential-harvesting link", "fake login page"]),
    ("T1204.002", "User Execution: Malicious File", "execution",
     ["enabling macros", "enabled macros", "opens the attachment", "downloaded a file", "and ran it"]),
    ("T1059.001", "Command and Scripting Interpreter: PowerShell", "execution", ["powershell"]),
    ("T1133", "External Remote Services", "initial-access", ["vpn"]),
    ("T1078", "Valid Accounts", "initial-access",
     ["valid contractor account", "with the password of", "stolen credentials",
      "contractor account", "signed in to the mailbox", "valid account"]),
    ("T1110", "Brute Force", "credential-access", ["brute force", "failed vpn logins"]),
    ("T1110.004", "Brute Force: Credential Stuffing", "credential-access",
     ["credential stuffing", "breach lists"]),
    ("T1486", "Data Encrypted for Impact", "impact",
     ["ransomware", "ransom note", "encrypted files", "files encrypted"]),
    ("T1190", "Exploit Public-Facing Application", "initial-access",
     ["exploited a known vulnerability", "exploited a vulnerability", "exploit attempts"]),
    ("T1021.001", "Remote Services: Remote Desktop Protocol", "lateral-movement", ["remote desktop"]),
    ("T1114.003", "Email Collection: Email Forwarding Rule", "collection", ["forwarding rule"]),
    ("T1219", "Remote Access Software", "command-and-control",
     ["remote access software", "anydesk"]),
    ("T1091", "Replication Through Removable Media", "lateral-movement",
     ["usb drive", "removable media"]),
    ("T1498", "Network Denial of Service", "impact", ["denial of service", "ddos"]),
    ("T1053.005", "Scheduled Task/Job: Scheduled Task", "persistence", ["scheduled task"]),
]

ADVISORIES = [
    {
        "id": "SAMPLE-ADV-2026-11-01",
        "published": "2026-11-05",
        "title": "Active exploitation of VPN appliances and password attacks on remote access",
        "summary": "Threat actors are exploiting unpatched VPN appliances and running password "
                   "spraying and brute force against remote access portals, then using valid "
                   "accounts to move laterally.",
        "techniques": ["T1133", "T1110", "T1078", "T1190"],
        "incident_types": ["unauthorized_access", "ransomware"],
    },
    {
        "id": "SAMPLE-ADV-2026-10-03",
        "published": "2026-10-20",
        "title": "Ransomware operators using stolen credentials for remote access",
        "summary": "Ransomware affiliates buy stolen VPN credentials and target accounts that are "
                   "exempt from multi-factor authentication before deploying encryptors.",
        "techniques": ["T1133", "T1078", "T1486"],
        "incident_types": ["ransomware", "unauthorized_access"],
    },
    {
        "id": "SAMPLE-ADV-2026-06-02",
        "published": "2026-06-10",
        "title": "Phishing campaigns using document-sharing lures",
        "summary": "Credential phishing emails imitate document-sharing notifications and lead to "
                   "fake login pages.",
        "techniques": ["T1566.002"],
        "incident_types": ["phishing"],
    },
    {
        "id": "SAMPLE-ADV-2025-03-04",
        "published": "2025-03-01",
        "title": "USB worm spreading through shared removable media",
        "summary": "A worm spreads between hosts through shared USB storage devices.",
        "techniques": ["T1091"],
        "incident_types": ["malware"],
    },
]


def main():
    n = make_tickets()
    with open(DATA / "org_events.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["date", "event_type", "description"])
        w.writerows(EVENTS)
    with open(DATA / "mitre_attack_subset.json", "w", encoding="utf-8") as f:
        json.dump({
            "note": "Small offline subset of MITRE ATT&CK Enterprise techniques. IDs and names "
                    "follow attack.mitre.org; 'keywords' are IRIS mapping hints, not MITRE data.",
            "techniques": [{"id": i, "name": n_, "tactic": t, "keywords": k}
                           for i, n_, t, k in MITRE],
        }, f, indent=2)
    with open(DATA / "threat_advisories_sample.json", "w", encoding="utf-8") as f:
        json.dump({
            "note": "FICTIONAL sample advisories for offline demos. They imitate the structure of "
                    "public advisories but describe no real publication.",
            "advisories": ADVISORIES,
        }, f, indent=2)
    print(f"Wrote {n} tickets, {len(EVENTS)} events, {len(MITRE)} techniques, "
          f"{len(ADVISORIES)} advisories")


if __name__ == "__main__":
    main()
