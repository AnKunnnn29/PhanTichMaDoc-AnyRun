"""Copy the local app's analysis history into data/local_history/ so the web deployment lists it too.

python scripts/export_local_history.py

reports/analysis_history.json is never deployed (.vercelignore). This writes a snapshot of it: every entry, with its
original time and source, as one gzipped file each plus an index. Run it again to refresh the snapshot. It stops
without writing anything if an entry contains a path from this machine or something shaped like a key.
"""
from __future__ import annotations

import gzip
import json
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HISTORY = ROOT / "reports" / "analysis_history.json"
OUTPUT = ROOT / "data" / "local_history"
_PATHS = [str(ROOT), str(Path.home())]
FORBIDDEN = [p for path in _PATHS for p in (path, path.replace("\\", "/"), path.replace("\\", "\\\\"))]
KEY_LIKE = re.compile(r"sk-[A-Za-z0-9]{16,}|(?:DEEPSEEK|ANYRUN|OPENAI|GEMINI|VT)_API_KEY")


def _summary(payload: dict, source: str) -> dict:
    return {"observable_ids": [o["id"] for o in (payload.get("evidence_bundle") or {}).get("observables", []) if o.get("id")],
            "action_statuses": [a.get("status", "pending") for a in (payload.get("playbook") or {}).get("actions", [])],
            "source": payload.get("source", source)}


def export(entries: list[dict]) -> list[tuple[dict, dict]]:
    """(index entry, payload) for each history entry, oldest first, with ids history-001, history-002, …"""
    ordered = sorted(entries, key=lambda e: str(e.get("created_at", "")))
    out = []
    for number, entry in enumerate(ordered, 1):
        payload = entry.get("payload")
        if not isinstance(payload, dict):
            continue
        new_id = f"history-{number:03d}"
        text = json.dumps(payload, ensure_ascii=False)
        leaks = [word for word in FORBIDDEN if word in text] + KEY_LIKE.findall(text)
        if leaks:
            raise SystemExit(f"{entry.get('id')}: contains {sorted(set(leaks))}; nothing written.")
        if len(str(payload.get("case_id", ""))) >= 8:  # a real case id, not a fragment that could match other text
            text = text.replace(payload["case_id"], new_id)
        payload = json.loads(text)
        payload["case_id"] = new_id
        payload.setdefault("analysis_fingerprint", new_id)  # entries saved before fingerprints existed
        meta = {k: v for k, v in entry.items() if k != "payload"}
        meta.update({"id": new_id, "archived": True, "summary": _summary(payload, entry.get("source", ""))})
        out.append((meta, payload))
    return out


def main() -> None:
    entries = json.loads(HISTORY.read_text(encoding="utf-8"))
    exported = export(entries)
    if OUTPUT.exists():
        shutil.rmtree(OUTPUT)
    OUTPUT.mkdir(parents=True)
    for meta, payload in exported:
        raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        with open(OUTPUT / f"{meta['id']}.json.gz", "wb") as fh:
            with gzip.GzipFile(fileobj=fh, mode="wb", compresslevel=9, mtime=0) as gz:
                gz.write(raw)
    index = [meta for meta, _ in exported]
    (OUTPUT / "index.json").write_text(json.dumps(index, ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(f"{len(index)} entries -> {OUTPUT.relative_to(ROOT)}", file=sys.stderr)


if __name__ == "__main__":
    main()
