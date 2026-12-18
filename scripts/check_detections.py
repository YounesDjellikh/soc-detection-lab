#!/usr/bin/env python3
"""Repository checks for the detection library (run in CI and locally).

For every Sigma rule file in detections/sigma (and sub-folders):
  * every document has title, id, status, description, author, date, level, falsepositives
  * every rule carries at least one ATT&CK technique tag (attack.tNNNN)
  * ids are unique across the repository
  * the matching Splunk search exists: detections/splunk/<same NN prefix>_*.spl
    (rules 03b, 04b ... share the .spl of their number)
For every .spl file:
  * the header block names ATT&CK, data source, false positives and a test step
Exit code 1 on any problem.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
SIGMA_DIR = ROOT / "detections" / "sigma"
SPL_DIR = ROOT / "detections" / "splunk"

REQUIRED_RULE = ["title", "id", "status", "description", "author", "date", "level", "falsepositives", "logsource", "detection"]
REQUIRED_CORR = ["title", "id", "status", "description", "author", "date", "level", "falsepositives", "correlation"]
SPL_HEADER_KEYS = ["ATT&CK:", "Data source:", "False positives:", "Test:"]
TECH_TAG = re.compile(r"^attack\.t\d{4}(\.\d{3})?$")


def number_prefix(path: Path) -> str:
    m = re.match(r"^(\d{2})", path.name)
    return m.group(1) if m else ""


def main() -> int:
    errors: list[str] = []
    seen_ids: dict[str, Path] = {}
    spl_files = sorted(SPL_DIR.rglob("*.spl"))
    spl_by_prefix = {number_prefix(p): p for p in spl_files}
    rule_count = 0

    for path in sorted(SIGMA_DIR.rglob("*.yml")):
        rel = path.relative_to(ROOT)
        try:
            docs = [d for d in yaml.safe_load_all(path.read_text(encoding="utf-8")) if d]
        except yaml.YAMLError as exc:
            errors.append(f"{rel}: YAML error: {exc}")
            continue
        for doc in docs:
            rule_count += 1
            required = REQUIRED_CORR if "correlation" in doc else REQUIRED_RULE
            missing = [k for k in required if not doc.get(k)]
            if missing:
                errors.append(f"{rel} [{doc.get('title', '?')}]: missing {', '.join(missing)}")
            tags = doc.get("tags") or []
            if not any(TECH_TAG.match(t) for t in tags):
                errors.append(f"{rel} [{doc.get('title', '?')}]: no ATT&CK technique tag")
            rid = str(doc.get("id", ""))
            if rid in seen_ids:
                errors.append(f"{rel}: duplicate id {rid} (also in {seen_ids[rid].relative_to(ROOT)})")
            seen_ids[rid] = path
        prefix = number_prefix(path)
        if prefix not in spl_by_prefix:
            errors.append(f"{rel}: no Splunk search detections/splunk/**/{prefix}_*.spl")

    for spl in spl_files:
        header = spl.read_text(encoding="utf-8").split("```")[1] if spl.read_text(encoding="utf-8").startswith("```") else ""
        missing = [k for k in SPL_HEADER_KEYS if k not in header]
        if missing:
            errors.append(f"{spl.relative_to(ROOT)}: header missing {', '.join(missing)}")

    print(f"Checked {rule_count} Sigma rule documents and {len(spl_files)} Splunk searches.")
    if errors:
        print("\n".join(f"ERROR {e}" for e in errors))
        return 1
    print("All detection checks passed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
