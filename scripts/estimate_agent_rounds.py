"""Estimate, from a saved agent run, how many model round trips the preloading of 15/12/2026 removes.

Usage: python scripts/estimate_agent_rounds.py reports/eval-2026-12-10cases-llm
Writes datasets/eval-2026-12/results/agent-rounds-estimate.{json,md}. No model call.

What is counted, per case, from the saved tool traces:
- Case agent: a call to one of the preloaded summaries with the same arguments is no longer needed.
- IOC agent: a batch whose get_evidence calls only asked for rows now sent with the batch (the first PRELOAD_EVIDENCE of
  each IOC) no longer needs those calls, nor the "unread evidence" rejections; other batches are left as they were.
- IOC wall time is the makespan of the batches on the parallel workers (8 then, all batches now), in model calls
  (pool.map hands batches out in order); the two agents run side by side, so the case takes the longer of the two.
Seconds are the saved latency scaled by the change in calls. That assumes every call costs the same, which it does not
(submitting findings writes far more than reading evidence), so the seconds are an estimate, not a measurement.
"""
from __future__ import annotations

import heapq
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from ir_workspace.ai.analysis_agent import MAX_PARALLEL, PRELOAD_EVIDENCE  # noqa: E402
from ir_workspace.ai.case_agent import CASE_PRELOAD, MAX_STEPS  # noqa: E402

WORKERS_BEFORE = 8  # AGENT_PARALLEL default of the 15/12/2026 run
WEB_DEADLINE = 45


def makespan(durations: list[int], workers: int) -> int:
    free = [0] * min(workers, max(len(durations), 1))
    for d in durations:
        heapq.heappush(free, heapq.heappop(free) + d)
    return max(free)


def ioc_batches(payload: dict) -> tuple[list[int], list[int]]:
    first = {}
    for o in payload["evidence_bundle"]["observables"]:
        for e in o["evidence_ids"][:PRELOAD_EVIDENCE]:
            first[e] = True
    rows = {}
    for t in payload["agent_analysis"]["tool_trace"]:
        if t.get("batch"):
            rows.setdefault(t["batch"], []).append(t)
    before, after = [], []
    for n in sorted(rows):
        calls = [t for t in rows[n] if t["tool"] != "fallback"]
        reads = [t for t in calls if t["tool"] == "get_evidence"]
        covered = reads and all(e in first for t in reads for e in t.get("evidence_ids") or [])
        drop = [t for t in calls if t["tool"] == "get_evidence" or t.get("reason") == "unread_evidence"] if covered else []
        before.append(len(calls))
        after.append(max(1, len(calls) - len(drop)))
    return before, after


def case_calls(payload: dict) -> tuple[int, int, int]:
    preload = {(n, json.dumps(a, sort_keys=True)) for n, a in CASE_PRELOAD}
    trace = [t for t in payload["case_agent"]["tool_trace"] if t["tool"] != "fallback"]
    saved = sum(1 for t in trace if (t["tool"], json.dumps(t.get("args") or {}, sort_keys=True)) in preload)
    return len(trace), len(trace) - saved, saved


def estimate(run: Path) -> dict:
    summary = json.loads((run / "agent" / "run_1" / "summary.json").read_text(encoding="utf-8"))
    rows = []
    for c in summary["cases"]:
        payload = json.loads((run / "agent" / "run_1" / c["output_file"]).read_text(encoding="utf-8"))
        ioc_b, ioc_a = ioc_batches(payload)
        case_b, case_a, saved = case_calls(payload)
        ioc_s, case_s = payload["agent_analysis"]["latency_ms"] / 1000, payload["case_agent"]["latency_ms"] / 1000
        span_b, span_a = makespan(ioc_b, WORKERS_BEFORE), makespan(ioc_a, MAX_PARALLEL)
        ioc_new = ioc_s * span_a / span_b if span_b else ioc_s
        case_new = case_s * case_a / case_b if case_b else case_s
        rows.append({"case": c["id"], "seconds": round(c["pipeline_ms"] / 1000, 1),
                     "ioc": {"seconds": round(ioc_s, 1), "calls": sum(ioc_b), "calls_after": sum(ioc_a),
                             "makespan": span_b, "makespan_after": span_a, "seconds_after": round(ioc_new, 1)},
                     "case_agent": {"seconds": round(case_s, 1), "calls": case_b, "calls_after": case_a,
                                    "preloaded_calls": saved, "seconds_after": round(case_new, 1),
                                    "over_max_steps_after": case_a > MAX_STEPS},
                     "seconds_after": round(max(ioc_new, case_new), 1)})
    return {"run": run.as_posix(), "preload_evidence": PRELOAD_EVIDENCE, "case_preload": [n for n, _ in CASE_PRELOAD],
            "max_steps": MAX_STEPS, "workers_before": WORKERS_BEFORE, "workers_after": MAX_PARALLEL, "web_deadline": WEB_DEADLINE,
            "over_deadline_before": sum(r["seconds"] > WEB_DEADLINE for r in rows),
            "over_deadline_after": sum(r["seconds_after"] > WEB_DEADLINE for r in rows),
            "cases": rows}


def markdown(r: dict) -> str:
    lines = ["# Ước lượng số lượt gọi mô hình sau khi nạp sẵn dữ liệu", "",
             f"Từ lần chạy đã lưu `{r['run']}`, không gọi mô hình. Giây sau khi sửa là ước lượng: thời gian đã đo nhân với "
             "tỉ lệ số lượt gọi trên đường tới hạn, coi mọi lượt gọi tốn như nhau.", "",
             f"Nhóm IOC chạy song song: {r['workers_before']} trước, {r['workers_after']} sau.", "",
             f"Ca vượt {r['web_deadline']} s: {r['over_deadline_before']}/10 trước, ước lượng {r['over_deadline_after']}/10 sau.",
             "", "| Ca | Đo (s) | IOC: lượt gọi | IOC: lượt gọi trên đường tới hạn | Agent hồ sơ: lượt gọi | Ước lượng sau (s) |",
             "|---|---|---|---|---|---|"]
    for c in r["cases"]:
        i, a = c["ioc"], c["case_agent"]
        lines.append(f"| {c['case']} | {c['seconds']} | {i['calls']} → {i['calls_after']} | {i['makespan']} → "
                     f"{i['makespan_after']} | {a['calls']} → {a['calls_after']} | {c['seconds_after']} |")
    return "\n".join(lines) + "\n"


def main(run: Path) -> None:
    result = estimate(run)
    out = ROOT / "datasets" / "eval-2026-12" / "results" / "agent-rounds-estimate"
    out.with_suffix(".json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    out.with_suffix(".md").write_text(markdown(result), encoding="utf-8")
    print(markdown(result))


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "reports" / "eval-2026-12-10cases-llm")
