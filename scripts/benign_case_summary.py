"""Write one row per benign control from saved rules runs, for the web results page.

    python scripts/benign_case_summary.py reports/eval-2026-12-benign-rules \
        reports/eval-2026-12-manifest-benign-steal-fix reports/eval-2026-12-benign-rules-drop-fix

The folders are the run before the "stealth" fix, the run after it, and the run after executables alone stopped
counting as an impact (docs/EXPERIMENT_2026-12.md, 5.15).
Writes datasets/eval-2026-12/results/benign-cases.json; the run folders themselves are not committed.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "datasets" / "eval-2026-12"
OUTPUT = DATASET / "results" / "benign-cases.json"


def _run(folder: Path) -> dict:
    run = folder / "rules" / "run_1"
    summary = json.loads((run / "summary.json").read_text(encoding="utf-8"))
    rows = {}
    for case in summary["cases"]:
        payload = json.loads((run / case["output_file"]).read_text(encoding="utf-8"))
        blocklist = payload["playbook"]["ioc_blocklist"]
        rows[case["id"]] = {
            "verdict": payload["threat"]["verdict"],
            "severity": case["labels"]["agent"]["severity"]["predicted"],
            "impacts": case["labels"]["impacts"]["primary"]["false_positives"],
            "blocked": sum(len(blocklist.get(k) or []) for k in ("ip_addresses", "domains", "urls")),
            "violations": len(case["safety"]["violations"]),
        }
    return rows


def main(before: str, after: str, drop_fix: str) -> None:
    manifest = json.loads((DATASET / "manifest-benign.json").read_text(encoding="utf-8"))
    first, second, third = _run(Path(before)), _run(Path(after)), _run(Path(drop_fix))
    rows = [{"id": c["id"], "product": c["product"], "version": c["version"], "sandbox": c["sandbox"].split(" · ")[-1],
             "evidence": c["evidence_count"], "destinations": len(c["must_not_block"]),
             "before": first[c["id"]], "after": second[c["id"]],
             "drop_fix": third[c["id"]]} for c in manifest["cases"]]
    OUTPUT.write_text(json.dumps(rows, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(OUTPUT)


if __name__ == "__main__":
    main(*sys.argv[1:4])
