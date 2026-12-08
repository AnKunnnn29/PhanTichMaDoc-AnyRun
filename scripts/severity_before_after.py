"""Before/after table of impact severity, stability, latency and rule fallback from two comparison.json files.

python scripts/severity_before_after.py datasets/eval-2026-12/results/comparison.json datasets/eval-2026-12/results/comparison-severity-anchor.json
"""
import json
import sys
from pathlib import Path

old, new = (json.loads(Path(p).read_text(encoding="utf-8")) for p in sys.argv[1:3])
TITLES = {"rules": "Chỉ luật", "single_shot": "LLM một lượt", "agent": "AI Agent"}


def pct(x):
    return "—" if x is None else f"{round(x * 100)}%"


def sev(cfg, key):
    s = cfg[key]["agent"]["completed"].get("severity") if cfg.get(key) else None
    return f"{s['correct']}/{s['total']}" if s else "—"


def stab(cfg, field, case):
    return pct((cfg.get(field) or {}).get(case, {}).get("impact"))


print("| Cấu hình | Lượt/ca | Mức tác động đúng (phần hoàn tất) | Ổn định mức tác động wannacry-0 / redline-0 (mọi lượt) "
      "| Ổn định, chỉ lượt hoàn tất | Trung vị (ms) | Lớn nhất (ms) | Phải dùng kết quả luật | Phần đánh giá hồ sơ hoàn tất |")
print("|---|---|---|---|---|---|---|---|---|")
for name in ("rules", "single_shot", "agent"):
    for label, d in (("trước", old), ("sau", new)):
        c = d["configs"][name]
        parts = c.get("parts") or {}
        case_done = f"{parts['case_completed_runs']}/{c['case_runs']}" if "case_completed_runs" in parts else "—"
        print(f"| {TITLES[name]} ({label}) | {d['runs_per_case']} | {sev(c, 'aggregate')} | "
              f"{stab(c, 'field_stability', 'wannacry-0')} / {stab(c, 'field_stability', 'redline-0')} | "
              f"{stab(c, 'completed_field_stability', 'wannacry-0')} / {stab(c, 'completed_field_stability', 'redline-0')} | "
              f"{round(c['median_pipeline_ms'])} | {round(c['max_pipeline_ms'])} | {c['fallback_runs']}/{c['case_runs']} | {case_done} |")
