"""Collect VirusTotal sandbox reports for the benign control samples.

Reads <dataset>/benign/candidates.json (SHA256 copied from each vendor's own checksum page),
asks VirusTotal for the file object and its sandbox behaviour reports, keeps the raw
responses, and converts every dynamic sandbox report to the pipeline's report shape.

One report per sample is chosen by a rule fixed before any analysis output is read:
the sandbox report with the most evidence rows, ties broken by sandbox name. A sample
is accepted when that report has at least MIN_EVIDENCE rows, the same bar as the
malware cases. A fallback candidate is used only when the candidate it stands in for
is rejected.

Usage: python scripts/collect_benign_vt.py [dataset_dir]
Writes <dataset>/benign/raw/<id>.json, <dataset>/reports/<id>.json and
<dataset>/benign/collection_log.json. Sends only SHA256 values; uploads nothing.
"""
from __future__ import annotations

import json
import sys
import time
from pathlib import Path

from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from ir_workspace.analysis.evidence import collect_evidence  # noqa: E402
from ir_workspace.integrations import vt_client  # noqa: E402
from ir_workspace.integrations.vt_report import behaviours_to_reports  # noqa: E402

MIN_EVIDENCE = 20
WANTED = 10
PAUSE_SECONDS = 16  # free key: about 4 requests a minute, two requests per sample


def sandbox_name(report: dict) -> str:
    return str(((report.get("data") or {}).get("analysis") or {}).get("sandbox", {}).get("name", ""))


def fetch(sha256: str) -> tuple[dict, dict]:
    for attempt in range(3):
        try:
            return vt_client.fetch_raw(sha256)
        except vt_client.VirusTotalError as exc:
            if exc.code != "virustotal_rate_limited" or attempt == 2:
                raise
            time.sleep(65)
    raise AssertionError("unreachable")


def main(dataset: Path) -> None:
    load_dotenv(ROOT / ".env")
    if not vt_client.configured():
        sys.exit("VT_API_KEY is not set in .env")
    folder = dataset / "benign"
    (folder / "raw").mkdir(parents=True, exist_ok=True)
    (dataset / "reports").mkdir(exist_ok=True)
    candidates = json.loads((folder / "candidates.json").read_text(encoding="utf-8"))["candidates"]
    log = {"retrieved_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "rule": "most evidence rows among dynamic sandbox reports, ties by sandbox name; "
                   f"accept at >= {MIN_EVIDENCE}",
           "samples": []}
    accepted = set()
    for n, cand in enumerate(candidates):
        if len(accepted) >= WANTED:
            break
        if cand.get("fallback_for") and cand["fallback_for"] in accepted:
            continue
        if n:
            time.sleep(PAUSE_SECONDS)
        entry = {k: cand[k] for k in ("id", "product", "version", "file", "sha256", "hash_source")}
        try:
            file_object, behaviours = fetch(cand["sha256"])
        except vt_client.VirusTotalError as exc:
            entry.update(status="rejected", reason=exc.code)
            log["samples"].append(entry)
            print(cand["id"], exc.code, flush=True)
            continue
        (folder / "raw" / f"{cand['id']}.json").write_text(
            json.dumps({"file": file_object, "behaviours": behaviours}, ensure_ascii=False), encoding="utf-8")
        attrs = (file_object.get("data") or {}).get("attributes") or {}
        entry["vt_last_analysis_stats"] = attrs.get("last_analysis_stats")
        reports = behaviours_to_reports(file_object, behaviours)
        sizes = sorted(((len(collect_evidence(r, {})["evidence"]), sandbox_name(r), r) for r in reports),
                       key=lambda x: (-x[0], x[1]))
        entry["sandboxes"] = [{"sandbox": name, "evidence": count} for count, name, _ in sizes]
        if not sizes or sizes[0][0] < MIN_EVIDENCE:
            entry.update(status="rejected", reason="no_dynamic_report" if not sizes else "too_little_evidence")
        else:
            count, name, report = sizes[0]
            target = dataset / "reports" / f"{cand['id']}.json"
            target.write_text(json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8")
            entry.update(status="accepted", sandbox=name, evidence_count=count,
                         report_file=f"reports/{cand['id']}.json")
            accepted.add(cand["id"])
        log["samples"].append(entry)
        print(cand["id"], entry["status"], entry.get("sandbox", entry.get("reason")), entry.get("evidence_count", ""),
              entry["vt_last_analysis_stats"], flush=True)
    (folder / "collection_log.json").write_text(json.dumps(log, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"accepted {len(accepted)}/{WANTED}")


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "datasets/eval-2026-12")
