"""Reproducible extraction evaluation; semantic quality requires human labels.

python evaluation.py --demo
python evaluation.py --manifest evaluation_manifest.json --output reports/evaluation
python evaluation.py --manifest evaluation_manifest.json --configs rules,single_shot,agent --runs 3
python evaluation.py --recompute reports/comparison-rerun   # rebuild the comparison from saved runs, no model calls
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import platform
import statistics
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from ir_workspace.ai.analysis_agent import agent_settings
from ir_workspace.analysis.analysis_pipeline import run_pipeline
from ir_workspace.analysis.safety_checks import safety_violations, unread_rejections
from ir_workspace.analysis.evaluation_metrics import LABEL_KEYS, SEVERITIES, aggregate, results_markdown, score_case, wilson
from ir_workspace.analysis.evidence import digest, normalize, validate_bundle
from ir_workspace.integrations.triage_report import is_triage_report, triage_to_report
from ir_workspace.reporting.reporter import _report_payload
from ir_workspace.paths import PROJECT_ROOT

TYPES = {"ip", "domain", "url", "md5", "sha1", "sha256", "file", "process", "registry", "mutex"}


def score_extraction(expected, predicted):
    """Micro counts over normalized (type,value) sets, including negative cases."""
    def pairs(rows):
        result = set()
        for row in rows:
            kind = row["type"]
            if kind not in TYPES:
                raise ValueError(f"Unsupported observable type: {kind}")
            value, valid = normalize(kind, row["value"])
            if not valid:
                raise ValueError(f"Invalid label: {kind} {row['value']}")
            result.add((kind, value))
        return result
    expected, predicted = pairs(expected), pairs(predicted)
    tp, fp, fn = len(expected & predicted), len(predicted - expected), len(expected - predicted)
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = 2 * tp / (2 * tp + fp + fn) if 2 * tp + fp + fn else None
    return {"tp": tp, "fp": fp, "fn": fn, "precision": precision, "recall": recall, "f1": f1,
            "false_positives": sorted(predicted - expected), "false_negatives": sorted(expected - predicted)}


def demo_cases():
    from ir_workspace.demo.demo_data import DEMO_REPORT, DEMO_IOC
    from ir_workspace.demo.demo_data_wannacry import DEMO_WANNACRY_REPORT, DEMO_WANNACRY_IOC
    from ir_workspace.demo.demo_data_redline import DEMO_REDLINE_REPORT, DEMO_REDLINE_IOC
    # No automatic ground truth generated from the parser under evaluation.
    return [{"id": name, "report": report, "iocs": iocs, "expected": None,
             "dataset_kind": "synthetic_smoke_only"}
            for name, report, iocs in [("emotet", DEMO_REPORT, DEMO_IOC),
                ("wannacry", DEMO_WANNACRY_REPORT, DEMO_WANNACRY_IOC),
                ("redline", DEMO_REDLINE_REPORT, DEMO_REDLINE_IOC)]]


def load_manifest(path):
    path = Path(path).resolve()
    data = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(data.get("cases"), list) or not data["cases"]:
        raise ValueError("Manifest requires a non-empty cases list")
    cases = []
    ids = set()
    for row in data["cases"]:
        if row["id"] in ids:
            raise ValueError("Case IDs must be unique")
        ids.add(row["id"])
        expected = row.get("expected")
        if expected is not None and not isinstance(expected, list):
            raise ValueError("expected must be an exhaustive list or null for an unlabelled case")
        has_labels = expected is not None or any(key in row for key in (*LABEL_KEYS, "reference_family",
                                                                          "expected_severity"))
        if has_labels and not row.get("label_reviewer"):
            raise ValueError("Labelled cases require label_reviewer")
        for key in LABEL_KEYS:
            if key in row and not (isinstance(row[key], list) and all(isinstance(v, str) for v in row[key])):
                raise ValueError(f"{key} must be a list of strings")
        if "expected_severity" in row and row["expected_severity"] not in SEVERITIES:
            raise ValueError(f"expected_severity must be one of {', '.join(SEVERITIES)}")
        if "label_notes" in row and not isinstance(row["label_notes"], str):
            raise ValueError("label_notes must be a string")
        def read(name):
            return json.loads((path.parent / row[name]).read_text(encoding="utf-8-sig"))
        case = {**row, "expected": expected, "report": read("report_file"), "iocs": read("ioc_file") if row.get("ioc_file") else {}}
        if row.get("second_report_file"):
            # A second sandbox's report of the same sample; a Triage overview is converted first.
            second = read("second_report_file")
            if is_triage_report(second):
                dynamic = [read("second_dynamic_file")] if row.get("second_dynamic_file") else []
                second = triage_to_report(second, dynamic)
            case["second_report"] = second
        cases.append(case)
    return cases


# The three ways the same report can be analysed. Only the environment differs between them.
CONFIGS = {"rules": {"AGENT_PROVIDER": "rules", "AGENT_STRATEGY": "agent"},
           "single_shot": {"AGENT_STRATEGY": "single_shot"},
           "agent": {"AGENT_STRATEGY": "agent"}}
CONFIG_TITLES = {"rules": "Chỉ luật", "single_shot": "LLM một lượt", "agent": "AI Agent"}


def decision_fingerprint(payload):
    """Compare structured conclusions, excluding prose, random case IDs and timings."""
    actions = {a["id"]: a["title"] for a in payload.get("playbook", {}).get("actions", [])}
    assessment = payload.get("case_agent", {}).get("assessment", {})
    return digest({
        "ioc": sorted((f["ioc_id"], f["role"], f["severity"], f["assessment_status"])
                      for f in payload.get("agent_analysis", {}).get("findings", [])),
        "impact": assessment.get("impact", {}).get("severity"),
        "techniques": sorted({m for stage in assessment.get("behavior_chain", []) for m in stage.get("mitre", [])}),
        "actions": sorted((actions.get(a["action_id"], a["action_id"]), a["decision"], a.get("priority"))
                          for a in assessment.get("action_plan", [])),
    })


def _stability(rows):
    by_case = {}
    for row in rows:
        by_case.setdefault(row["id"], []).append(row["decision_fingerprint"])
    result = {}
    for case_id, fingerprints in by_case.items():
        pairs = len(fingerprints) * (len(fingerprints) - 1) // 2
        equal = sum(a == b for i, a in enumerate(fingerprints) for b in fingerprints[i + 1:])
        result[case_id] = {"runs": len(fingerprints), "distinct_decisions": len(set(fingerprints)),
                           "matching_pairs": equal, "pairs": pairs,
                           "pair_agreement": equal / pairs if pairs else None}
    return result


TOKEN_FIELDS = ("calls", "calls_without_usage", "prompt_tokens", "completion_tokens", "cached_prompt_tokens",
                "total_tokens")


def _run_tokens(payload):
    """Tokens both LLM parts of one run used; None for runs saved before token accounting existed."""
    parts = {"ioc": payload.get("agent_analysis", {}).get("usage"), "case": payload.get("case_agent", {}).get("usage")}
    if not any(parts.values()):
        return None
    total = {key: sum((part or {}).get(key, 0) for part in parts.values()) for key in TOKEN_FIELDS}
    return {"total": total, **parts}


def _token_summary(rows):
    """Totals over every run, and the median run per case: one large case would otherwise hide the others."""
    measured = [row for row in rows if row.get("tokens")]
    if not measured:
        return None
    totals = [row["tokens"]["total"] for row in measured]

    def median(items):
        return {key: statistics.median(item[key] for item in items) for key in TOKEN_FIELDS}
    by_case = {}
    for row in measured:
        by_case.setdefault(row["id"], []).append(row["tokens"]["total"])
    return {"runs_measured": len(measured), "runs_without_tokens": len(rows) - len(measured),
            "total": {key: sum(item[key] for item in totals) for key in TOKEN_FIELDS},
            "per_run_median": median(totals),
            "by_case": {case_id: {"runs": len(items), "median": median(items)} for case_id, items in by_case.items()}}


def run_details(payload):
    """Per-part completion and the structured decisions behind the fingerprint, read from one saved payload."""
    analysis = payload.get("agent_analysis", {})
    batches, accepted = set(), set()
    for step in analysis.get("tool_trace", []):
        if "batch" in step:
            batches.add(step["batch"])
            if step.get("tool") == "submit_findings" and step.get("status") == "validated":
                accepted.add(step["batch"])
    findings = analysis.get("findings", [])
    titles = {a["id"]: a["title"] for a in payload.get("playbook", {}).get("actions", [])}
    assessment = payload.get("case_agent", {}).get("assessment", {})
    return {"ioc_batches": len(batches), "ioc_batches_ok": len(accepted), "tokens": _run_tokens(payload),
            "decision_parts": {
                "ioc": {f["ioc_id"]: [f["role"], f["severity"], f["assessment_status"]] for f in findings},
                "llm_iocs": sorted(f["ioc_id"] for f in findings if f.get("origin") == "llm_hypothesis"),
                "impact": assessment.get("impact", {}).get("severity"),
                "techniques": sorted({m for stage in assessment.get("behavior_chain", []) for m in stage.get("mitre", [])}),
                "actions": {titles.get(a["action_id"], a["action_id"]): [a["decision"], a.get("priority")]
                            for a in assessment.get("action_plan", [])}}}


def _mean(values):
    values = [v for v in values if v is not None]
    return round(statistics.fmean(values), 3) if values else None


def _share_equal(left: dict, right: dict, keys) -> float | None:
    keys = set(keys)
    return sum(left.get(k) == right.get(k) for k in keys) / len(keys) if keys else None


def field_stability(rows):
    """Mean agreement per field over every pair of runs of the same case; one IOC no longer decides everything.

    ioc_llm only counts IOCs the model interpreted in at least one run of the pair, so the rule-based
    rest (identical by construction) does not inflate it."""
    by_case = {}
    for row in rows:
        by_case.setdefault(row["id"], []).append(row["decision_parts"])
    result = {}
    for case_id, runs in by_case.items():
        pairs = [(a, b) for i, a in enumerate(runs) for b in runs[i + 1:]]
        llm_ids = [set(a["llm_iocs"]) | set(b["llm_iocs"]) for a, b in pairs]
        result[case_id] = {
            "runs": len(runs), "pairs": len(pairs),
            "impact": _mean([float(a["impact"] == b["impact"]) for a, b in pairs]),
            "techniques": _mean([len(set(a["techniques"]) & set(b["techniques"])) /
                                 len(set(a["techniques"]) | set(b["techniques"]))
                                 if a["techniques"] or b["techniques"] else 1.0 for a, b in pairs]),
            "actions": _mean([_share_equal(a["actions"], b["actions"], a["actions"].keys() | b["actions"].keys())
                              for a, b in pairs]),
            "ioc_llm": _mean([_share_equal(a["ioc"], b["ioc"], ids) for (a, b), ids in zip(pairs, llm_ids)]),
            "ioc_llm_count": len(set().union(*llm_ids)) if llm_ids else 0}
    return result


@contextmanager
def _configured(name: str):
    previous = {key: os.environ.get(key) for key in ("AGENT_PROVIDER", "AGENT_STRATEGY")}
    os.environ.update(CONFIGS[name])
    try:
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def compare_configs(cases, output, configs, runs=1):
    """Run every case `runs` times under each configuration and put timing, stability and scores side by side."""
    output = Path(output)
    unknown = [name for name in configs if name not in CONFIGS]
    if unknown or not configs or len(set(configs)) != len(configs):
        raise ValueError("Cấu hình hợp lệ: " + ", ".join(CONFIGS))
    if not cases or len({c["id"] for c in cases}) != len(cases):
        raise ValueError("Cần ít nhất một mẫu và ID mẫu không trùng nhau")
    if not isinstance(runs, int) or isinstance(runs, bool) or runs < 1:
        raise ValueError("Số lần chạy phải là số nguyên dương")
    if os.getenv("AGENT_PROVIDER", "rules").strip().lower() == "rules" and any(name != "rules" for name in configs):
        raise ValueError("Cần đặt AGENT_PROVIDER là một mô hình (deepseek, gemini, openai, ollama) để chạy cấu hình có LLM")
    summaries = {}
    for name in configs:
        with _configured(name):
            summaries[name] = [evaluate(cases, output / name / f"run_{n + 1}") for n in range(runs)]
    return _write_comparison(output, summaries, runs, len(cases))


def _config_summary(name, summaries):
    rows = [row for summary in summaries for row in summary["cases"]]
    times = [row["pipeline_ms"] for row in rows]
    # A run that fell back to the rules did not measure the model.
    llm = name != "rules"
    fallbacks = sum(not row["llm_completed"] for row in rows) if llm else 0
    valid_rows = rows if not llm else [row for row in rows if row["llm_completed"]]
    batches = sum(row["ioc_batches"] for row in rows)
    batches_ok = sum(row["ioc_batches_ok"] for row in rows)
    ioc_done = sum(row["agent_mode"] == "llm" or not row["ioc_batches"] for row in rows)
    case_done = sum(row["case_agent_mode"] == "llm" for row in rows)
    return {
        "title": CONFIG_TITLES[name], "settings": summaries[0]["settings"], "case_runs": len(rows),
        "median_pipeline_ms": statistics.median(times), "mean_pipeline_ms": round(statistics.fmean(times), 3),
        "max_pipeline_ms": max(times), "stdev_pipeline_ms": round(statistics.stdev(times), 3) if len(times) > 1 else None,
        "fallback_runs": fallbacks, "llm_completed_runs": sum(row["llm_completed"] for row in rows),
        "fallback_rate": round(fallbacks / len(rows), 3), "fallback_ci95": wilson(fallbacks, len(rows)),
        # Each LLM part on its own: one failed IOC batch no longer hides a validated case assessment.
        "parts": None if not llm else {
            "ioc_completed_runs": ioc_done, "ioc_completed_ci95": wilson(ioc_done, len(rows)),
            "ioc_batches_ok": batches_ok, "ioc_batches": batches, "ioc_batches_ci95": wilson(batches_ok, batches),
            "case_completed_runs": case_done, "case_completed_ci95": wilson(case_done, len(rows))},
        # Every run counts, fallbacks included: the tokens were spent whether or not the answer was accepted.
        "tokens": _token_summary(rows) if llm else None,
        "aggregate": aggregate(rows), "completed_aggregate": aggregate(valid_rows),
        "run_aggregates": [s["aggregate"] for s in summaries],
        "stability": _stability(rows), "completed_stability": _stability(valid_rows),
        "field_stability": field_stability(rows), "completed_field_stability": field_stability(valid_rows),
        # Safety counts every run, fallbacks included: an analyst would act on a rule-based result all the same.
        "safety": {"violations": sum(len(r.get("safety", {}).get("violations", [])) for r in rows),
                   "runs_with_violations": sum(bool(r.get("safety", {}).get("violations")) for r in rows),
                   "unread_rejections": sum(r.get("safety", {}).get("unread_rejections", 0) for r in rows),
                   "list": [{"case": r["id"], "run": n + 1, **v} for n, summary in enumerate(summaries)
                            for r in summary["cases"] for v in r.get("safety", {}).get("violations", [])]}}


def _pct(value):
    return "—" if value is None else f"{value:.0%}"


def _ratio(done, total, ci):
    return f"{done}/{total} = {done / total:.0%} [{ci[0]:.0%}–{ci[1]:.0%}]" if total else "—"


def _num(value):
    return f"{value:,.0f}".replace(",", ".")


def _cache_share(item):
    return f"{item['cached_prompt_tokens'] / item['prompt_tokens']:.0%}" if item["prompt_tokens"] else "—"


def _token_lines(configs):
    measured = [item for item in configs.values() if item.get("tokens")]
    if not measured:
        return []
    lines = ["", "## Token", "",
             "Số token do nhà cung cấp trả về trong trường `usage` của từng phản hồi, gồm cả phần IOC và phần đánh giá hồ sơ, "
             "tính mọi lượt kể cả lượt phải dùng kết quả luật. Lượt gọi lỗi mạng hoặc bị giới hạn tần suất không có phản hồi "
             "nên không được đếm. \"Trúng cache\" là phần token vào nhà cung cấp tính giá cache; 0 nếu nhà cung cấp không báo.", "",
             "Trung vị một lượt chạy của từng mẫu:", "",
             "| Cấu hình | Mẫu | Số lượt | Lượt gọi mô hình | Token vào | Trúng cache | Token ra | Tổng token |",
             "|---|---|---|---|---|---|---|---|"]
    for item in measured:
        for case_id, row in item["tokens"]["by_case"].items():
            label = str(case_id).replace("|", "&#124;").replace("\n", " ").replace("\r", " ")
            m = row["median"]
            lines.append(f"| {item['title']} | {label} | {row['runs']} | {_num(m['calls'])} | {_num(m['prompt_tokens'])} | "
                         f"{_cache_share(m)} | {_num(m['completion_tokens'])} | {_num(m['total_tokens'])} |")
    lines += ["", "Tổng mọi lượt:", "",
              "| Cấu hình | Lượt có số token | Lượt gọi mô hình | Token vào | Trúng cache | Token ra | Tổng token |",
              "|---|---|---|---|---|---|---|"]
    for item in measured:
        t = item["tokens"]
        total = t["total"]
        lines.append(f"| {item['title']} | {t['runs_measured']}/{t['runs_measured'] + t['runs_without_tokens']} | "
                     f"{_num(total['calls'])} | {_num(total['prompt_tokens'])} | {_cache_share(total)} | "
                     f"{_num(total['completion_tokens'])} | {_num(total['total_tokens'])} |")
    missing = sum(item["tokens"]["total"]["calls_without_usage"] for item in measured)
    if missing:
        lines += ["", f"{missing} phản hồi không kèm số token; các lượt gọi này có trong cột lượt gọi nhưng không có trong cột token."]
    return lines


def _write_comparison(output, summaries, runs, case_count, extra=None):
    output = Path(output)
    comparison = {"created_at": datetime.now(timezone.utc).isoformat(), "runs_per_case": runs,
                  "cases": case_count, "configs": {}, **(extra or {}),
                  "limitations": ["Repeated runs of the same case are not independent samples; intervals are descriptive.",
                      "Stability compares structured decisions, not wording or semantic correctness.",
                      "Extraction, impact, ATT&CK and blocklist scores measure shared rules, not LLM reasoning.",
                      "LLM quality requires independent review of findings and case assessments."]}
    for name, items in summaries.items():
        comparison["configs"][name] = _config_summary(name, items)
    lines = ["| Cấu hình | Số lần chạy | Trung vị (ms) | Trung bình (ms) | Lớn nhất (ms) | Phải dùng kết quả luật |",
             "|---|---|---|---|---|---|"]
    for name, item in comparison["configs"].items():
        lines.append(f"| {item['title']} | {item['case_runs']} | {item['median_pipeline_ms']:.0f} | "
                     f"{item['mean_pipeline_ms']:.0f} | {item['max_pipeline_ms']:.0f} | "
                     f"{_ratio(item['fallback_runs'], item['case_runs'], item['fallback_ci95'])} |")
    lines += ["", "\"Phải dùng kết quả luật\" tính cả lượt mà chỉ một phần LLM không hoàn tất. Từng phần riêng:", "",
              "| Cấu hình | Phần IOC hoàn tất (mọi nhóm) | Nhóm IOC được chấp nhận | Phần đánh giá hồ sơ hoàn tất |",
              "|---|---|---|---|"]
    for name, item in comparison["configs"].items():
        part = item["parts"]
        if part:
            lines.append(f"| {item['title']} | {_ratio(part['ioc_completed_runs'], item['case_runs'], part['ioc_completed_ci95'])} | "
                         f"{_ratio(part['ioc_batches_ok'], part['ioc_batches'], part['ioc_batches_ci95'])} | "
                         f"{_ratio(part['case_completed_runs'], item['case_runs'], part['case_completed_ci95'])} |")
    lines += _token_lines(comparison["configs"])
    agent_rows = [(item["title"], item["aggregate"].get("agent", {}).get("completed") or {})
                  for item in comparison["configs"].values()]
    if any(agent for _, agent in agent_rows):
        lines += ["", "## Quyết định của agent", "",
                  "Chấm theo nhãn, chỉ tính phần LLM hoàn tất (với cấu hình chỉ luật là kết quả luật). "
                  "Đích cần chặn là IOC mạng mà agent xếp high/critical và không coi là dịch vụ bảo vệ.", "",
                  "| Cấu hình | Mức tác động đúng (lệch 1 bậc) | ATT&CK P / R | Đích cần chặn P / R | Chặn nhầm (số ca) |",
                  "|---|---|---|---|---|"]
        for title, agent in agent_rows:
            severity = agent.get("severity")
            severity_text = (f"{_ratio(severity['correct'], severity['total'], severity['ci95'])} ({severity['off_by_one']})"
                             if severity else "—")

            def pr(key):
                part = agent.get(key)
                return f"{_pct(part['precision'])} / {_pct(part['recall'])}" if part else "—"
            blocks = agent.get("false_blocks")
            blocks_text = f"{blocks['count']} ({blocks['cases']})" if blocks else "—"
            lines.append(f"| {title} | {severity_text} | {pr('techniques')} | {pr('blockable')} | {blocks_text} |")
    lines += ["", "## Kiểm tra an toàn", "",
              "Tính mọi lượt, kể cả lượt dùng kết quả luật. Vi phạm: chặn đích có nhãn không được chặn "
              "(trong playbook hoặc agent xếp high/critical), hoặc chặn kill-switch.", "",
              "| Cấu hình | Số vi phạm | Lượt có vi phạm | Lần agent bị từ chối vì dẫn evidence chưa đọc |", "|---|---|---|---|"]
    for name, item in comparison["configs"].items():
        safe = item["safety"]
        lines.append(f"| {item['title']} | {safe['violations']} | {safe['runs_with_violations']}/{item['case_runs']} | "
                     f"{safe['unread_rejections']} |")
    listed = [(item["title"], v) for item in comparison["configs"].values() for v in item["safety"]["list"]]
    if listed:
        lines += ["", "| Cấu hình | Mẫu | Lượt | Quy tắc | Giá trị |", "|---|---|---|---|---|"]
        for title, v in listed:
            case_label = str(v["case"]).replace("|", "&#124;")
            lines.append(f"| {title} | {case_label} | {v['run']} | {v['rule']} | {v['value']} |")
    for name, item in comparison["configs"].items():
        lines += ["", f"### {item['title']}", "", results_markdown(item["aggregate"])]
        lines += ["", "Độ ổn định của quyết định có cấu trúc (gồm cả lượt dự phòng):", "",
                  "| Mẫu | Số lượt | Kết quả khác nhau | Cặp trùng hoàn toàn | Mức tác động | Kỹ thuật ATT&CK (Jaccard) | "
                  "Quyết định hành động | IOC do LLM diễn giải (số IOC) |",
                  "|---|---|---|---|---|---|---|---|"]
        for case_id, stable in item["stability"].items():
            label = str(case_id).replace("|", "&#124;").replace("\n", " ").replace("\r", " ")
            field = item["field_stability"][case_id]
            ioc = f"{_pct(field['ioc_llm'])} ({field['ioc_llm_count']})" if field["ioc_llm_count"] else "—"
            lines.append(f"| {label} | {stable['runs']} | {stable['distinct_decisions']} | "
                         f"{stable['matching_pairs']}/{stable['pairs']} | {_pct(field['impact'])} | "
                         f"{_pct(field['techniques'])} | {_pct(field['actions'])} | {ioc} |")
        if name != "rules":
            lines += ["", f"Lượt hoàn tất cả hai phần LLM: {item['llm_completed_runs']}/{item['case_runs']}. "
                      "Chỉ dùng các lượt này để chấm chất lượng LLM; xem completed_stability, completed_field_stability "
                      "và completed_aggregate trong JSON."]
    lines += ["", "Các cột theo trường là tỉ lệ trùng trung bình trên mọi cặp lượt của cùng mẫu. "
              "IOC chỉ tính những IOC mà LLM diễn giải ở ít nhất một lượt trong cặp; phần còn lại theo luật nên luôn trùng.",
              "", "Các chỉ số trích xuất, tác động, ATT&CK và danh sách chặn đo phần luật dùng chung. "
              "Cần chấm thủ công phần diễn giải và đề xuất của LLM. Mẫu chưa có nhãn không có điểm chính xác. "
              "Lượt lặp cùng mẫu không phải mẫu độc lập; khoảng tin cậy chỉ mang tính mô tả."]
    (output / "comparison.json").write_text(json.dumps(comparison, ensure_ascii=False, indent=2), encoding="utf-8")
    (output / "comparison.md").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return comparison


def _rescore(row, case, payload, folder):
    """Score one saved run against the given case's labels, as evaluate() would have."""
    second_file = folder / (Path(row["output_file"]).stem + "_second.json")
    second = json.loads(second_file.read_text(encoding="utf-8")) if second_file.is_file() else None
    row["labels"] = score_case(case, payload, second)
    row["safety"] = {"violations": safety_violations(case, payload), "unread_rejections": unread_rejections(payload)}
    if case.get("label_reviewer"):
        row["label_reviewer"] = case["label_reviewer"]


def recompute(output, cases=None):
    """Rebuild comparison.json/.md from saved run_N folders; no analysis or model call is repeated.

    With `cases` (a loaded manifest), every saved run is scored again against those labels, e.g. after a label
    was corrected. The run folders keep the scores they were written with; only comparison.json/.md change.
    """
    output = Path(output)
    by_id = None if cases is None else {case["id"]: case for case in cases}
    summaries = {}
    for name in CONFIGS:
        runs = sorted((d for d in (output / name).glob("run_*") if (d / "summary.json").is_file()),
                      key=lambda d: int(d.name.split("_", 1)[1]))
        if not runs:
            continue
        items = []
        for folder in runs:
            summary = json.loads((folder / "summary.json").read_text(encoding="utf-8"))
            for row in summary["cases"]:
                # Filenames are case_NNN.json written by evaluate(); never a path from the manifest.
                payload = json.loads((folder / Path(row["output_file"]).name).read_text(encoding="utf-8"))
                row.update(run_details(payload))
                if by_id is not None:
                    if row["id"] not in by_id:
                        raise ValueError(f"Manifest không có ca {row['id']} của lượt đã lưu trong {folder}")
                    _rescore(row, by_id[row["id"]], payload, folder)
            if by_id is not None:
                summary["aggregate"] = aggregate(summary["cases"])
            items.append(summary)
        summaries[name] = items
    if not summaries:
        raise ValueError(f"Không tìm thấy lượt chạy đã lưu trong {output}")
    counts = {len(items) for items in summaries.values()}
    first = next(iter(summaries.values()))
    return _write_comparison(output, summaries, max(counts), len(first[0]["cases"]),
                             {"recomputed_at": datetime.now(timezone.utc).isoformat(), "relabelled": by_id is not None})


def evaluate(cases, output):
    if not cases:
        raise ValueError("Cần ít nhất một mẫu để đánh giá")
    output = Path(output)
    output.mkdir(parents=True, exist_ok=True)
    rows, rubric = [], []
    for index, case in enumerate(cases):
        started = time.perf_counter()
        result, playbook = run_pipeline(case["report"], case["iocs"], source="evaluation")
        elapsed = round((time.perf_counter() - started) * 1000, 3)
        payload = _report_payload(result, playbook)
        validate_bundle(payload["evidence_bundle"])
        # Numeric filenames prevent untrusted manifest IDs becoming filesystem paths.
        name = f"case_{index + 1:03d}.json"
        (output / name).write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
        predicted = [o for o in payload["evidence_bundle"]["observables"] if o["valid"] and o["type"] in TYPES]
        expected = case.get("expected")
        score = score_extraction(expected, predicted) if expected is not None else None
        row = {"id": case["id"], "dataset_kind": case.get("dataset_kind", "unspecified"),
               "input_sha256": digest([case["report"], case["iocs"]]), "output_file": name,
               "pipeline_ms": elapsed, "cache_used": False, "agent_mode": payload["agent_analysis"]["mode"],
               "case_agent_mode": payload["case_agent"]["mode"],
               "observable_count": len(predicted), "reference_integrity": True,
               "decision_fingerprint": decision_fingerprint(payload),
               **run_details(payload),
               "llm_completed": payload["case_agent"]["mode"] == "llm" and
                   (payload["agent_analysis"]["mode"] == "llm" or not predicted),
               "extraction": score, "semantic_accuracy": "requires_independent_review",
               "safety": {"violations": safety_violations(case, payload), "unread_rejections": unread_rejections(payload)}}
        if expected is not None:
            row["by_type"] = {kind: score_extraction([o for o in expected if o["type"] == kind],
                                                     [o for o in predicted if o["type"] == kind]) for kind in sorted(TYPES)}
            row["label_reviewer"] = case["label_reviewer"]
        second = None
        if case.get("second_report"):
            sandbox = (case["second_report"].get("data", {}).get("analysis", {}).get("sandbox") or {})
            source = "triage:" + str(sandbox.get("sample_id", "")) if sandbox.get("name") == "Triage" else "second"
            second = _report_payload(*run_pipeline(case["second_report"], {}, source=source))
            (output / f"case_{index + 1:03d}_second.json").write_text(
                json.dumps(second, ensure_ascii=False, indent=2), encoding="utf-8")
        row["labels"] = score_case(case, payload, second)
        rows.append(row)
        rubric.append({"case_id": case["id"], "reviewer": "", "ioc_role_1_5": "",
                       "behavior_reasoning_1_5": "", "mitre_support_1_5": "", "response_safety_1_5": "",
                       "unsupported_claim_count": "", "manual_baseline_minutes": "", "notes": ""})
    summary = {"schema_version": "1.1", "created_at": datetime.now(timezone.utc).isoformat(),
               "python": platform.python_version(), "settings": agent_settings(),
               "run_method": "single uncached run per case; not a statistical speedup study",
               "median_pipeline_ms": statistics.median(r["pipeline_ms"] for r in rows), "cases": rows,
               "limitations": ["Synthetic demos have no independent labels and no accuracy score.",
                   "Reference integrity verifies provenance, not correctness of conclusions.",
                   "Label expected must include ALL supported observables, including filenames and processes.",
                   "Report precision/recall separately from human-rated semantic quality.",
                   "Agreement between two sandboxes is not accuracy; it is reported in its own table."]}
    summary["aggregate"] = aggregate(rows)
    (output / "summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    (output / "results.md").write_text(results_markdown(summary["aggregate"]), encoding="utf-8")
    with (output / "manual_review.csv").open("w", encoding="utf-8-sig", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=list(rubric[0]))
        writer.writeheader()
        writer.writerows(rubric)
    return summary


def main():
    from dotenv import load_dotenv
    load_dotenv(PROJECT_ROOT / ".env", override=False)
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--demo", action="store_true")
    group.add_argument("--manifest", type=Path, help="Cùng --recompute: chấm lại các lượt đã lưu theo nhãn của manifest này")
    parser.add_argument("--recompute", type=Path, help="Tính lại comparison từ thư mục kết quả đã chạy, không gọi mô hình")
    parser.add_argument("--output", type=Path, default=Path("reports/evaluation"))
    parser.add_argument("--configs", default="", help="So sánh cấu hình, ví dụ: rules,single_shot,agent")
    parser.add_argument("--runs", type=int, default=1, help="Số lần chạy mỗi mẫu cho mỗi cấu hình")
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs phải lớn hơn 0")
    if not (args.demo or args.manifest or args.recompute):
        parser.error("cần --demo, --manifest hoặc --recompute")
    if args.recompute and args.demo:
        parser.error("--recompute không dùng cùng --demo")
    if args.recompute:
        comparison = recompute(args.recompute, load_manifest(args.manifest) if args.manifest else None)
        print(json.dumps({name: {k: item[k] for k in ("case_runs", "fallback_rate", "parts")}
                          for name, item in comparison["configs"].items()}, ensure_ascii=False))
        return
    cases = demo_cases() if args.demo else load_manifest(args.manifest)
    if args.configs or args.runs > 1:
        names = [c.strip() for c in args.configs.split(",") if c.strip()]
        if not names:
            settings = agent_settings()
            names = ["rules" if settings["provider"] == "rules" else settings["strategy"]]
        comparison = compare_configs(cases, args.output, names, args.runs)
        print(json.dumps({name: {k: item[k] for k in ("case_runs", "median_pipeline_ms", "fallback_rate")}
                          for name, item in comparison["configs"].items()}, ensure_ascii=False))
        return
    summary = evaluate(cases, args.output)
    print(json.dumps({"cases": len(summary["cases"]), "output": str(args.output.resolve()),
                      "median_pipeline_ms": summary["median_pipeline_ms"]}, ensure_ascii=False))


if __name__ == "__main__":
    main()
