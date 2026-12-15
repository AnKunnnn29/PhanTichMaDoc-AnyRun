"""Publish the 15/12 run of the three configurations on 10 cases (docs/EXPERIMENT_2026-12.md, 5.16) for the web app.

    python scripts/export_three_config_run.py reports/eval-2026-12-10cases-llm

The run folder is not committed (reports/ is ignored), so this writes what the results page needs from it:

- datasets/eval-2026-12/results/three-configs-10cases-by-case.json: one row per case and configuration;
- data/run_cases/: the saved analyses of the cases shown in the report's figures, so the web app can open them as they
  were produced, without calling the model again.
"""
from __future__ import annotations

import gzip
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "datasets" / "eval-2026-12"
BY_CASE = DATASET / "results" / "three-configs-10cases-by-case.json"
RUN_DIR = ROOT / "data" / "run_cases"
CONFIGS = {"rules": "Chỉ luật", "single_shot": "LLM một lượt", "agent": "AI Agent"}
RUN_DATE = "2026-12-15"
# The cases the report shows (Hình 27-32): the one case every configuration completed, and a rejected single shot.
SHOWN = (("emotet-8", "rules"), ("emotet-8", "single_shot"), ("emotet-8", "agent"), ("emotet-7", "single_shot"))
FORBIDDEN = (str(ROOT), str(ROOT).replace("\\", "/"), str(ROOT).replace("\\", "\\\\"), str(Path.home()),
             str(Path.home()).replace("\\", "\\\\"), "sk-", "DEEPSEEK_API_KEY", "ANYRUN_API_KEY")


def _score(rate: dict | None) -> dict | None:
    return None if not rate else {k: rate.get(k) for k in ("tp", "fp", "fn", "false_positives", "false_negatives")}


def _first_problem(trace: list[dict]) -> str | None:
    """Why the case assessment fell back to the rules: the first rejection or provider error in the trace."""
    for step in trace:
        if step.get("status") in ("rejected", "error") or step.get("tool") == "fallback":
            return str(step.get("reason") or "")[:240] or None
    return None


def _row(case: dict, payload: dict) -> dict:
    agent = case["labels"]["agent"]
    ca = payload["case_agent"]
    return {
        "seconds": round(case["pipeline_ms"] / 1000, 2),
        "case_mode": case["case_agent_mode"], "ioc_mode": case["agent_mode"],
        "ioc_batches": case["ioc_batches"], "ioc_batches_ok": case["ioc_batches_ok"],
        "calls": case["tokens"]["total"]["calls"], "tokens": case["tokens"]["total"]["total_tokens"],
        "steps": ca.get("steps_used") or 0, "evidence_read": len(ca.get("evidence_read") or []),
        "severity": {k: agent["severity"][k] for k in ("expected", "predicted", "correct")},
        "techniques": _score(agent.get("techniques")),
        "blockable": _score(agent.get("blockable")),
        "unread_rejections": case["safety"].get("unread_rejections", 0),
        "violations": len(case["safety"]["violations"]),
        "problem": None if case["case_agent_mode"] == "llm" else _first_problem(ca.get("tool_trace") or []),
    }


def _export(case_id: str, config: str, payload: dict) -> dict:
    run_id = f"run-{RUN_DATE[5:]}-{case_id}-{config.replace('_', '-')}"
    text = json.dumps(payload, ensure_ascii=False).replace(payload["case_id"], run_id)
    leaks = [word for word in FORBIDDEN if word and word in text]
    if leaks:
        raise SystemExit(f"{run_id}: output contains {leaks}; not writing it.")
    payload = json.loads(text)
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    with open(RUN_DIR / f"{run_id}.json.gz", "wb") as fh:
        with gzip.GzipFile(fileobj=fh, mode="wb", compresslevel=9, mtime=0) as gz:  # mtime=0: same bytes on rebuild
            gz.write(raw)
    hashes = [payload["file"].get(k) for k in ("md5", "sha1", "sha256") if payload.get("file", {}).get(k)]
    return {
        "id": run_id, "created_at": RUN_DATE + "T09:00:00+07:00", "source": f"run:{RUN_DATE}:{config}:{case_id}",
        "malware_name": payload["threat"].get("threat_name") or "Unknown", "file_name": payload["file"].get("name"),
        "hashes": [h.upper() for h in hashes], "verdict": payload["threat"].get("verdict"),
        "threat_level": payload["threat"].get("threat_level"), "task_uuid": payload.get("task_uuid"),
        "analysis_url": payload.get("analysis_url"), "sample": True,
        "run_label": f"Lần chạy {RUN_DATE[8:]}/{RUN_DATE[5:7]} · {CONFIGS[config]}", "case": case_id, "config": config,
        "summary": {
            "observable_ids": [o["id"] for o in payload.get("evidence_bundle", {}).get("observables", [])
                               if o.get("id")],
            "action_statuses": [a.get("status", "pending") for a in payload.get("playbook", {}).get("actions", [])],
            "source": payload.get("source", ""),
        },
    }


def main(folder: str) -> None:
    run = Path(folder)
    rows, shown = {}, []
    RUN_DIR.mkdir(parents=True, exist_ok=True)
    for config in CONFIGS:
        summary = json.loads((run / config / "run_1" / "summary.json").read_text(encoding="utf-8"))
        for case in summary["cases"]:
            payload = json.loads((run / config / "run_1" / case["output_file"]).read_text(encoding="utf-8"))
            rows.setdefault(case["id"], {})[config] = _row(case, payload)
            if (case["id"], config) in SHOWN:
                shown.append(_export(case["id"], config, payload))
    shown.sort(key=lambda item: [i for i, s in enumerate(SHOWN) if (item["case"], item["config"]) == s][0])
    order = [c["id"] for c in json.loads((DATASET / "manifest.json").read_text(encoding="utf-8"))["cases"]]
    rows = {case: rows[case] for case in sorted(rows, key=order.index)}  # the order of the labelled dataset
    BY_CASE.write_text(json.dumps({"run": RUN_DATE, "configs": CONFIGS, "cases": rows,
                                   "shown": [{k: s[k] for k in ("id", "case", "config", "run_label")} for s in shown]},
                                  ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    (RUN_DIR / "index.json").write_text(json.dumps(shown, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(BY_CASE, RUN_DIR, len(shown))


if __name__ == "__main__":
    main(sys.argv[1])
