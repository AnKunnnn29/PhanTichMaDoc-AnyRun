"""Read-only cases shipped with the app for the web deployment.

Three collections: the evaluation's sample cases (data/sample_cases, scripts/build_sample_cases.py), a snapshot of
the local app's own history (data/local_history, scripts/export_local_history.py) and saved analyses of one evaluation
run, as the model produced them (data/run_cases, scripts/export_three_config_run.py). The web deployment keeps history
per browser in a temporary folder, so both are listed there for every visitor. The local app does not list them
unless IR_SAMPLE_CASES=1: its own history already holds the real analyses.
"""
from __future__ import annotations

import gzip
import json
import os
import re
from functools import lru_cache

from ir_workspace.paths import PROJECT_ROOT
from ir_workspace.storage.runtime_storage import cloud_mode

SAMPLE_DIR = PROJECT_ROOT / "data" / "sample_cases"
HISTORY_DIR = PROJECT_ROOT / "data" / "local_history"
RUN_DIR = PROJECT_ROOT / "data" / "run_cases"
_COLLECTIONS = ((SAMPLE_DIR, re.compile(r"sample-[a-z0-9-]{1,40}")), (HISTORY_DIR, re.compile(r"history-\d{3,5}")),
                (RUN_DIR, re.compile(r"run-[a-z0-9-]{1,60}")))


def enabled() -> bool:
    return cloud_mode() or os.getenv("IR_SAMPLE_CASES") == "1"


@lru_cache(maxsize=None)
def _index(folder) -> tuple[dict, ...]:
    pattern = dict(_COLLECTIONS)[folder]
    try:
        items = json.loads((folder / "index.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ()
    return tuple(item for item in items if isinstance(item, dict) and pattern.fullmatch(str(item.get("id", ""))))


def list_samples() -> list[dict]:
    """Every shipped case, without its payload."""
    if not enabled():
        return []
    return [dict(item) for folder, _ in _COLLECTIONS for item in _index(folder)]


def load_sample(case_id: str) -> dict | None:
    """The full analysis of one shipped case, or None if it is not listed."""
    if not enabled():
        return None
    for folder, _ in _COLLECTIONS:
        if any(item["id"] == case_id for item in _index(folder)):
            try:
                with gzip.open(folder / f"{case_id}.json.gz", "rt", encoding="utf-8") as fh:
                    return json.load(fh)
            except (OSError, ValueError):
                return None
    return None
