"""Collect the committed experiment results into one small file the web app serves.

python scripts/build_experiment_data.py

datasets/ is not deployed (.vercelignore), so the results page reads data/experiment_2026-12.json instead. Every number
comes from a committed file: the re-scored comparison, the manifest and the review exports. The cost was read from the
DeepSeek dashboard (docs/EXPERIMENT_2026-12.md, 5.9); the script checks that the dashboard's token delta matches the
tokens the project recorded before writing it.
"""
from __future__ import annotations

import collections
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "datasets" / "eval-2026-12"
RESULTS = DATASET / "results" / "comparison-tokens-relabelled.json"
OUTPUT = ROOT / "data" / "experiment_2026-12.json"
REVIEWS = ("nguyen-thanh-an", "vu-van-thong", "nguyen-thanh-an-va-vu-van-thong")
# DeepSeek dashboard before and after the run (docs/EXPERIMENT_2026-12.md, 5.9).
COST = {"usd": 0.43, "requests": 315, "tokens": 2_666_604, "source": "Bảng điều khiển DeepSeek, trước và sau lần chạy"}
# DeepSeek balance API before and after the 15/12 run of the three configurations on 10 cases (5.16).
COST_10CASES = {"usd": 0.77, "requests": 548, "tokens": 4_532_688, "source": "API số dư DeepSeek, trước và sau lần chạy"}
# Items the joint review left blank, decided by the team afterwards (manifest label_notes).
DECIDED_AFTER_REVIEW = [
    {"case": "emotet-8", "label": "Mức tác động", "decision": "Hạ từ high xuống medium: báo cáo chỉ ghi liên lạc C2 và thả tệp."},
    {"case": "redline-6", "label": "persistence", "decision": "Giữ: tệp .lnk/.ps1 trong thư mục Startup."},
]
LIMITATIONS = [
    "Chỉ 2 ca được chạy đánh giá, mỗi ca 3 lượt. Lượt lặp không phải mẫu độc lập; khoảng tin cậy chỉ mang tính mô tả.",
    "Nhãn do một mô hình AI gán nháp; người rà là hai tác giả của hệ thống, không phải chuyên gia độc lập.",
    "Lần chạy 15/12 so ba cấu hình trên 10 ca nhưng mỗi ca 1 lượt, nên không đo được độ ổn định giữa các lượt. LLM một "
    "lượt chỉ hoàn tất 1/10 ca do ngữ cảnh thiếu dòng nguồn; lỗi đã sửa nhưng chưa chạy lại.",
    "10 mẫu lành tính mới chạy bộ luật; agent và LLM một lượt chưa chạy trên chúng.",
    "Các quy tắc ở phần cập nhật sau (C2 Emotet, neo ATT&CK, lỗi \"stealth\") được đặt sau khi xem kết quả trên chính "
    "dữ liệu đó; không có tập giữ lại để đo độc lập.",
    "Nhãn của 10 mẫu lành tính là bản nháp theo quy tắc, chưa có người rà; báo cáo lấy từ VirusTotal, khác nguồn "
    "với 10 ca mã độc.",
    "Điểm chặn tính theo host: chặn một URL cụ thể và chặn cả máy chủ chứa nó được tính như nhau.",
    "Đích không xác định được chủ sở hữu từ báo cáo không nằm trong danh sách không được chặn; chặn nhầm những đích "
    "này không bị đếm.",
]


def _rate(part: dict | None) -> dict | None:
    if not part:
        return None
    return {key: part.get(key) for key in ("tp", "fp", "fn", "precision", "precision_ci95", "recall", "recall_ci95")}


def _config(cid: str, cfg: dict) -> dict:
    decided = (cfg.get("aggregate") or {}).get("agent", {}).get("completed", {})
    parts = cfg.get("parts") or {}
    tokens = cfg.get("tokens")
    llm = tokens is not None
    return {
        "id": cid, "title": cfg["title"], "runs": cfg["case_runs"], "llm": llm,
        "seconds": {"median": round(cfg["median_pipeline_ms"] / 1000, 1), "max": round(cfg["max_pipeline_ms"] / 1000, 1)},
        "fallback": {"runs": cfg["fallback_runs"], "ci95": cfg["fallback_ci95"]},
        "parts": parts or None,
        "severity": decided.get("severity"),
        "techniques": _rate(decided.get("techniques")),
        "blockable": _rate(decided.get("blockable")),
        "false_blocks": decided.get("false_blocks"),
        "safety": cfg.get("safety"),
        "technique_stability": {case: round(v["techniques"], 3)
                                for case, v in (cfg.get("field_stability") or {}).items() if v.get("techniques") is not None},
        "tokens": None if not llm else {
            "total": tokens["total"],
            "by_case": {case: v["median"] for case, v in tokens["by_case"].items()},
        },
    }


def _labels(manifest: dict, evaluated: set[str]) -> list[dict]:
    rows = []
    for case in manifest["cases"]:
        if not case.get("expected_severity"):
            continue
        family = case.get("reference_family") or []
        rows.append({
            "id": case["id"], "family": family if isinstance(family, list) else [family],
            "severity": case["expected_severity"], "impacts": len(case.get("expected_impacts", [])),
            "techniques": len(case.get("expected_techniques", [])), "block": len(case.get("expected_block", [])),
            "must_not_block": len(case.get("must_not_block", [])), "evaluated": case["id"] in evaluated,
        })
    return rows


def _reviews() -> list[dict]:
    rows = []
    for name in REVIEWS:
        data = json.loads((DATASET / "review" / f"{name}.json").read_text(encoding="utf-8"))
        for case_id, case in data["cases"].items():
            decisions = collections.Counter(item.get("decision") or "blank" for item in case["items"].values())
            added = sum(1 for text in (case.get("additions") or {}).values() if str(text).strip())
            rows.append({"reviewer": data["reviewer"], "case": case_id, "joint": " và " in data["reviewer"],
                         "agree": decisions["agree"], "unsure": decisions["unsure"], "disagree": decisions["disagree"],
                         "blank": decisions["blank"], "additions": added})
    return rows


def _rules_scores(path: Path) -> dict:
    """The rules configuration's scores in one committed comparison file."""
    cfg = json.loads(path.read_text(encoding="utf-8"))["configs"]["rules"]
    agg = cfg["aggregate"]
    pick = {key: _rate((agg.get(key) or {}).get("primary")) for key in ("impacts", "techniques", "blocked")}
    severity = agg["agent"]["completed"]["severity"]
    return {"cases": agg["cases"], "severity": {k: severity[k] for k in ("correct", "off_by_one", "total", "ci95")},
            **pick, "violations": cfg["safety"]["violations"]}


def _three_configs(results: Path) -> dict:
    """The 15/12 run of the three configurations on 10 cases (5.16): scores, one row per case, the cases shipped."""
    comparison = json.loads((results / "comparison-10cases-3configs.json").read_text(encoding="utf-8"))
    configs = [_config(cid, cfg) for cid, cfg in comparison["configs"].items()]
    recorded = [c["tokens"]["total"] for c in configs if c["tokens"]]
    totals = (sum(t["calls"] for t in recorded), sum(t["total_tokens"] for t in recorded))
    if totals != (COST_10CASES["requests"], COST_10CASES["tokens"]):
        raise SystemExit("The 10-case run's recorded tokens no longer match the cost note; check it before publishing.")
    for c in configs:  # one run per case: stability between runs is not measured
        c.pop("technique_stability")
    by_case = json.loads((results / "three-configs-10cases-by-case.json").read_text(encoding="utf-8"))
    return {"date": comparison["created_at"][:10], "runs_per_case": comparison["runs_per_case"],
            "cases": comparison["cases"], "configs": configs, "cost": COST_10CASES,
            # A list, not an object: the API sorts object keys, and the page shows the cases in the dataset's order.
            "by_case": [{"case": case, "configs": rows} for case, rows in by_case["cases"].items()],
            "shown": by_case["shown"]}


def _followups() -> dict:
    """Work after the 10/12 run: sections 5.12 to 5.19 of docs/EXPERIMENT_2026-12.md."""
    results = DATASET / "results"
    read = lambda name: json.loads((results / name).read_text(encoding="utf-8"))  # noqa: E731
    return {
        "c2_rules": {"before": _rules_scores(results / "comparison-rules-10cases.json"),
                     "after": _rules_scores(results / "comparison-rules-10cases-suspected-c2.json")},
        "attack_anchor": read("attack_anchor_estimate.json"),
        "benign": {"before": _rules_scores(results / "comparison-benign-rules-before-steal-fix.json"),
                   "after": _rules_scores(results / "comparison-benign-rules.json"),
                   "drop_fix": _rules_scores(results / "comparison-benign-rules-drop-fix.json"),
                   "cases": read("benign-cases.json")},
        "three_configs": _three_configs(results),
        "network_techniques": {"before": _rules_scores(results / "comparison-rules-10cases-suspected-c2.json"),
                               "after": _rules_scores(results / "comparison-rules-10cases-net-attack.json")},
        "cross_sandbox_c2": _cross_sandbox(read("cross-sandbox-c2.json")),
        "agent_rounds": read("agent-rounds-estimate.json"),
    }


def _cross_sandbox(result: dict) -> dict:
    """Rules on the VirusTotal sandbox reports of the labelled cases, per case, plus the benign false blocks."""
    cases = {}
    for row in result["reports"]:
        if row["kind"] != "malware":
            continue
        c = cases.setdefault(row["case"], {"case": row["case"], "reports": 0, "malicious_verdict": 0, "c2_in_traffic": 0,
                                           "found_before": 0, "found_after": 0, "found_in_malicious_verdict": 0,
                                           "c2_in_malicious_verdict": 0})
        malicious = row["verdict_level"] == 2
        c["reports"] += 1
        c["malicious_verdict"] += malicious
        c["c2_in_traffic"] += len(row["labelled_c2_in_traffic"])
        c["found_before"] += len(row["c2_found_before"])
        c["found_after"] += len(row["c2_found_after"])
        c["c2_in_malicious_verdict"] += len(row["labelled_c2_in_traffic"]) if malicious else 0
        c["found_in_malicious_verdict"] += len(row["c2_found_after"]) if malicious else 0
    keep = ("malware_reports", "benign_reports", "malicious_verdict_reports", "recall_before", "recall_after",
            "benign_blocked_before", "benign_blocked_after", "unlabelled_blocked_after")
    return {**{k: result[k] for k in keep}, "cases": list(cases.values())}


def build() -> dict:
    results = json.loads(RESULTS.read_text(encoding="utf-8"))
    manifest = json.loads((DATASET / "manifest.json").read_text(encoding="utf-8"))
    configs = [_config(cid, cfg) for cid, cfg in results["configs"].items()]
    recorded = [c["tokens"]["total"] for c in configs if c["tokens"]]
    if (sum(t["calls"] for t in recorded), sum(t["total_tokens"] for t in recorded)) != (COST["requests"], COST["tokens"]):
        raise SystemExit("Dashboard delta no longer matches the recorded tokens; check the cost before publishing it.")
    evaluated = {case for c in results["configs"].values() for case in (c.get("tokens") or {}).get("by_case", {})}
    llm = results["configs"]["agent"]["settings"]
    return {
        "schema": "experiment-results-v1",
        "run": {"date": results["created_at"][:10], "provider": llm["provider"], "model": llm["model"],
                "runs_per_case": results["runs_per_case"], "cases": results["cases"], "network_lookups": False,
                "relabelled": bool(results.get("relabelled"))},
        "sources": [str(path.relative_to(ROOT)).replace("\\", "/") for path in
                    (RESULTS, DATASET / "manifest.json", ROOT / "docs" / "EXPERIMENT_2026-12.md")],
        "configs": configs, "cost": COST, "labels": _labels(manifest, evaluated), "reviews": _reviews(),
        "decided_after_review": DECIDED_AFTER_REVIEW, "followups": _followups(),
        "limitations": LIMITATIONS,
    }


if __name__ == "__main__":
    OUTPUT.write_text(json.dumps(build(), ensure_ascii=False, indent=1) + "\n", encoding="utf-8")
    print(OUTPUT)
