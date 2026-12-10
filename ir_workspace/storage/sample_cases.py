"""Read-only sample cases shipped with the app (built by scripts/build_sample_cases.py).

The web deployment keeps history per browser in a temporary folder, so these are listed there for every visitor.
The local app does not list them unless IR_SAMPLE_CASES=1: its own history already holds the real analyses.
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
_ID = re.compile(r"sample-[a-z0-9-]{1,40}")


def enabled() -> bool:
    return cloud_mode() or os.getenv("IR_SAMPLE_CASES") == "1"


@lru_cache(maxsize=1)
def _index() -> tuple[dict, ...]:
    try:
        items = json.loads((SAMPLE_DIR / "index.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ()
    return tuple(item for item in items if isinstance(item, dict) and _ID.fullmatch(str(item.get("id", ""))))


def list_samples() -> list[dict]:
    return [dict(item) for item in _index()] if enabled() else []


def load_sample(case_id: str) -> dict | None:
    """The full analysis of one sample case, or None if it is not a listed sample."""
    if not enabled() or not any(item["id"] == case_id for item in _index()):
        return None
    try:
        with gzip.open(SAMPLE_DIR / f"{case_id}.json.gz", "rt", encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return None
