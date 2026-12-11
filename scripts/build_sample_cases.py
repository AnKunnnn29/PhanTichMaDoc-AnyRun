"""Analyse the labelled dataset reports with the rule pipeline and save them as the web app's sample cases.

python scripts/build_sample_cases.py

The web deployment keeps each browser's history in a temporary folder, so a new visitor sees an empty workspace. These
cases are always listed there. They are the ten Any.Run reports of the 12/2026 evaluation and the ten benign controls,
analysed by the rules (no model call, no network lookup), so anyone can rebuild the same output without a key. Each
case is written gzipped, with a stable case id, after checking it carries no path or secret from this machine.
"""
from __future__ import annotations

import gzip
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "datasets" / "eval-2026-12"
OUTPUT = ROOT / "data" / "sample_cases"
MANIFESTS = ("manifest.json", "manifest-benign.json")
# Things that must never ship: this machine's paths and anything shaped like a key.
FORBIDDEN = (str(ROOT), str(ROOT).replace("\\", "/"), str(ROOT).replace("\\", "\\\\"), str(Path.home()),
             str(Path.home()).replace("\\", "\\\\"), "sk-", "DEEPSEEK_API_KEY", "ANYRUN_API_KEY")


def _analyse(app_module, report: dict, case_id: str) -> dict:
    captured = {}
    app_module.save_case = lambda payload: captured.setdefault("payload", payload)
    app_module.record_analysis = lambda payload, source="": {}
    app_module._build_payload(report, {}, use_cache=False, source="sample:" + case_id)
    payload = captured["payload"]
    # A fresh analysis gets a random case id; a stable one keeps rebuilds comparable and links readable.
    text = json.dumps(payload, ensure_ascii=False).replace(payload["case_id"], "sample-" + case_id)
    leaks = [word for word in FORBIDDEN if word and word in text]
    if leaks:
        raise SystemExit(f"{case_id}: output contains {leaks}; not writing it.")
    return json.loads(text)


def _index_entry(history_store, payload: dict, case: dict) -> dict:
    entry = {k: v for k, v in history_store._entry_from_payload(payload, payload["source"]).items() if k != "payload"}
    entry.update({
        "id": payload["case_id"], "sample": True, "created_at": case["collected_at"] + "T00:00:00+07:00",
        "summary": {
            "observable_ids": [o["id"] for o in payload.get("evidence_bundle", {}).get("observables", []) if o.get("id")],
            "action_statuses": [a.get("status", "pending") for a in payload.get("playbook", {}).get("actions", [])],
            "source": payload["source"],
        },
    })
    return entry


def main() -> None:
    os.environ["AGENT_PROVIDER"] = "rules"
    os.environ["NETWORK_INTEL_LOOKUPS"] = "0"
    sys.path.insert(0, str(ROOT))
    import app as app_module
    from ir_workspace.storage import history_store

    # The labelled malware cases, then the benign controls (VirusTotal sandbox reports of vendor installers).
    cases = [case for name in MANIFESTS if (DATASET / name).is_file()
             for case in json.loads((DATASET / name).read_text(encoding="utf-8"))["cases"]]
    OUTPUT.mkdir(parents=True, exist_ok=True)
    index = []
    for case in cases:
        report = json.loads((DATASET / case["report_file"]).read_text(encoding="utf-8"))
        payload = _analyse(app_module, report, case["id"])
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        with open(OUTPUT / f"{payload['case_id']}.json.gz", "wb") as fh:
            with gzip.GzipFile(fileobj=fh, mode="wb", compresslevel=9, mtime=0) as gz:  # mtime=0: same bytes on rebuild
                gz.write(raw)
        index.append(_index_entry(history_store, payload, case))
        print(f"{case['id']}: {len(raw) // 1024} KB")
    (OUTPUT / "index.json").write_text(json.dumps(index, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
