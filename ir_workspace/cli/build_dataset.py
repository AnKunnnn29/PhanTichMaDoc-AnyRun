"""Build the labelled evaluation dataset from public Any.Run tasks.

python -m ir_workspace.cli.build_dataset --sources datasets/eval-2026-12/sources.json --out datasets/eval-2026-12

Each accepted task becomes one report file and one manifest case. Labels are added to the manifest by hand
afterwards; re-running keeps them. A task is rejected when the report is the summary-only public view, when it
repeats a sample already accepted, or when Any.Run will not serve it.
"""
from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path

from ir_workspace.analysis.evidence import collect_evidence
from ir_workspace.integrations.anyrun_public_report import AnyRunPublicReportError, load_public_report, load_saved_report_html

MIN_EVIDENCE = 20  # the summary-only public view yields 2; the smallest full report seen so far has 79


def _sample_sha256(report: dict) -> str:
    hashes = (((report.get("data") or {}).get("content") or {}).get("mainObject") or {}).get("hashes") or {}
    return str(hashes.get("sha256") or "").lower()


def _task_ref(task: str) -> str:
    return task if task.startswith("http") else f"https://app.any.run/tasks/{task}"


def _read_saved(path: Path) -> dict:
    """A normalised report saved as JSON, or a report page saved from the browser (parsed as text, never rendered)."""
    text = path.read_text(encoding="utf-8-sig")
    if path.suffix.lower() in {".html", ".htm"}:
        return load_saved_report_html(text)
    return json.loads(text)


def collect(sources: list[dict], out_dir: Path, fetch=load_public_report) -> dict:
    """Fetch each source task, keep full and distinct reports, and write manifest.json plus collection_log.json."""
    out_dir = Path(out_dir)
    (out_dir / "reports").mkdir(parents=True, exist_ok=True)
    manifest_path = out_dir / "manifest.json"
    previous = {}
    if manifest_path.is_file():
        previous = {c["id"]: c for c in json.loads(manifest_path.read_text(encoding="utf-8")).get("cases", [])}
    accepted, rejected, seen = [], [], {}
    for source in sources:
        case_id, task = source["id"], source["task"]
        try:
            # Any.Run's public page loads behaviour with JavaScript, so full reports usually come from saved files.
            report = (_read_saved(Path(source["file"])) if source.get("file")
                      else fetch(task, source_ref=_task_ref(task), reports_dir="reports"))
        except (AnyRunPublicReportError, OSError, ValueError) as exc:
            rejected.append({"id": case_id, "task": task, "reason": str(exc)})
            continue
        count = len(collect_evidence(report, {})["evidence"])
        sha = _sample_sha256(report)
        if count < MIN_EVIDENCE:
            rejected.append({"id": case_id, "task": task, "reason": f"quá ít evidence ({count} < {MIN_EVIDENCE})"})
            continue
        if sha and sha in seen:
            rejected.append({"id": case_id, "task": task, "reason": f"trùng mẫu với {seen[sha]}"})
            continue
        seen[sha] = case_id
        report_file = f"reports/{case_id}.json"
        (out_dir / report_file).write_text(json.dumps(report, ensure_ascii=False), encoding="utf-8")
        case = {"id": case_id, "family_hint": source.get("family_hint", ""), "report_file": report_file,
                "source_url": _task_ref(task), "sample_sha256": sha, "evidence_count": count,
                **({"source_file": Path(source["file"]).name} if source.get("file") else {}),
                "dataset_kind": "public_sandbox_labelled", "expected": None,
                "collected_at": datetime.now(timezone.utc).date().isoformat()}
        # Labels written by hand survive a re-collection; only the collected facts are refreshed.
        accepted.append({**previous.get(case_id, {}), **case, "expected": previous.get(case_id, {}).get("expected")})
    manifest_path.write_text(json.dumps({"cases": accepted}, ensure_ascii=False, indent=2), encoding="utf-8")
    log = {"collected_at": datetime.now(timezone.utc).isoformat(), "min_evidence": MIN_EVIDENCE,
           "accepted": [c["id"] for c in accepted], "rejected": rejected}
    (out_dir / "collection_log.json").write_text(json.dumps(log, ensure_ascii=False, indent=2), encoding="utf-8")
    return {"accepted": accepted, "rejected": rejected}


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--sources", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    result = collect(json.loads(args.sources.read_text(encoding="utf-8")), args.out)
    print(json.dumps({"accepted": [c["id"] for c in result["accepted"]], "rejected": result["rejected"]},
                     ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
