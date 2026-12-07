"""Download AnnoCTR and build the ATT&CK-mapping benchmark used by the evaluation.

AnnoCTR (Lange et al., LREC-COLING 2024): 400 real cyber threat reports annotated by a
domain expert with MITRE ATT&CK techniques. License: CC BY-SA 4.0, so it is downloaded
on demand into data/external/ (git-ignored) rather than redistributed in this repository.

    python scripts/fetch_annoctr.py            # test split (34 reports)
    python scripts/fetch_annoctr.py --split dev

Output: data/external/annoctr_<split>.jsonl, one line per report:
    {"doc_id", "text", "techniques": [IDs as annotated], "parents": [parent technique IDs]}
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXT = ROOT / "data" / "external"
REPO = "https://github.com/boschresearch/anno-ctr-lrec-coling-2024"


def technique_id(link: str) -> str | None:
    m = re.search(r"/techniques/(T\d{4})(?:/(\d{3}))?", link or "")
    if not m:
        return None
    return m.group(1) + (f".{m.group(2)}" if m.group(2) else "")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--split", default="test", choices=["train", "dev", "test"])
    args = ap.parse_args()
    EXT.mkdir(parents=True, exist_ok=True)
    repo = EXT / "annoctr_repo"
    if not repo.exists():
        print(f"Cloning {REPO} (about 600 MB) ...")
        subprocess.run(["git", "clone", "--depth", "1", REPO, str(repo)], check=True)
    base = repo / "AnnoCTR"
    gold = defaultdict(set)
    with open(base / "linking_mitre_only" / f"{args.split}.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            if r.get("entity_type") == "TECHNIQUE":
                tid = technique_id(r.get("label_link", ""))
                if tid:
                    gold[r["document"]].add(tid)
    out = EXT / f"annoctr_{args.split}.jsonl"
    n = 0
    with open(out, "w", encoding="utf-8") as f:
        for doc, ids in sorted(gold.items()):
            txt = base / "text" / args.split / f"{doc}.txt"
            if not txt.exists():
                continue
            f.write(json.dumps({"doc_id": doc, "text": txt.read_text(encoding="utf-8"),
                                "techniques": sorted(ids), "parents": sorted({i.split(".")[0] for i in ids})}) + "\n")
            n += 1
    print(f"Wrote {n} reports to {out}")
    print("Source: AnnoCTR (Lange et al., 2024), CC BY-SA 4.0, " + REPO)


if __name__ == "__main__":
    main()
