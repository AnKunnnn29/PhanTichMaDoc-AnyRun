"""How the rules rate the labelled C2 in sandbox reports that carry no Any.Run indicators.

Usage: python scripts/cross_sandbox_c2.py [dataset_dir]
Reads <dataset>/vt_malware/<id>.json (scripts/collect_malware_vt.py) and <dataset>/benign/raw/<id>.json
(scripts/collect_benign_vt.py), converts every dynamic sandbox report VirusTotal holds, runs the rules-only pipeline on
each, and writes <dataset>/results/cross-sandbox-c2.{json,md}. No model and no network call.

"before" is the same pipeline with the sandbox-verdict basis for suspected C2 switched off, i.e. only the Any.Run
knownThreat process tie. A labelled C2 counts for a report only when its address is in that report's own traffic:
sandboxes ran the samples on other days, and Emotet in particular rotates its C2 list.
"""
from __future__ import annotations

import json
import os
import sys
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
os.environ["NETWORK_INTEL_LOOKUPS"] = "0"
os.environ["AGENT_PROVIDER"] = "rules"

from ir_workspace.analysis.analysis_pipeline import run_pipeline  # noqa: E402
from ir_workspace.analysis.multi_sandbox import deterministic_agents  # noqa: E402
from ir_workspace.analysis.sandbox_compare import _wilson  # noqa: E402
from ir_workspace.integrations import network_intel  # noqa: E402
from ir_workspace.integrations.vt_report import behaviours_to_reports  # noqa: E402


@contextmanager
def verdict_basis(on: bool):
    if on:
        yield
    else:
        with mock.patch.object(network_intel, "_report_threat_level", return_value=0):
            yield


def rate(report: dict, on: bool) -> tuple[set, dict]:
    with deterministic_agents(), verdict_basis(on):
        result, playbook = run_pipeline(report, {}, source="virustotal")
    profiles = result.research.get("network_profiles") or {}
    return set(playbook.ioc_blocklist.get("ip_addresses") or []), {p["value"]: p for p in profiles.values()}


def _values(rows) -> set:
    return {r if isinstance(r, str) else r.get("value") for r in rows or []}


def evaluate(dataset: Path) -> dict:
    manifest = {c["id"]: c for c in json.loads((dataset / "manifest.json").read_text(encoding="utf-8"))["cases"]}
    rows = []
    sources = [(f, "malware") for f in sorted((dataset / "vt_malware").glob("*.json"))]
    sources += [(f, "benign") for f in sorted((dataset / "benign" / "raw").glob("*.json"))]
    for path, kind in sources:
        raw = json.loads(path.read_text(encoding="utf-8"))
        labelled = _values(manifest[path.stem].get("expected_block")) if kind == "malware" else set()
        for report in behaviours_to_reports(raw["file"], raw["behaviours"]):
            content = report["data"]["content"]
            before, _ = rate(report, False)
            after, profiles = rate(report, True)
            seen = {v for v, p in profiles.items() if p["type"] == "ip" and (p["connections"] or p["http"])}
            rows.append({
                "case": path.stem, "kind": kind, "sandbox": report["data"]["analysis"]["sandbox"]["sandbox"],
                "verdict_level": content["scores"]["verdict"]["threatLevel"],
                "labelled_c2_in_traffic": sorted(labelled & seen),
                "blocked_before": sorted(before), "blocked_after": sorted(after),
                "c2_found_before": sorted(labelled & seen & before), "c2_found_after": sorted(labelled & seen & after),
                "unlabelled_blocked_after": sorted(after - labelled),
            })
    mal = [r for r in rows if r["kind"] == "malware"]
    ben = [r for r in rows if r["kind"] == "benign"]

    def pooled(key):
        return _wilson(sum(len(r[key]) for r in mal), sum(len(r["labelled_c2_in_traffic"]) for r in mal))

    return {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "method": "rules-only pipeline on every dynamic VirusTotal sandbox report; labelled C2 counted only when the "
                  "address is in that report's traffic; Wilson 95%",
        "malware_reports": len(mal), "benign_reports": len(ben),
        "recall_before": pooled("c2_found_before"), "recall_after": pooled("c2_found_after"),
        "malicious_verdict_reports": sum(1 for r in mal if r["verdict_level"] == 2),
        "unlabelled_blocked_after": sorted({(r["case"], r["sandbox"], ip) for r in mal
                                            for ip in r["unlabelled_blocked_after"]}),
        "benign_blocked_before": sum(len(r["blocked_before"]) for r in ben),
        "benign_blocked_after": sum(len(r["blocked_after"]) for r in ben),
        "reports": rows,
    }


def _pct(block) -> str:
    low, high = block["ci95"]
    return f"{block['rate'] * 100:.1f}% ({block['hits']}/{block['total']}; {low * 100:.0f}–{high * 100:.0f}%)"


def markdown(r: dict) -> str:
    lines = [
        "# C2 trong báo cáo không có chỉ báo của Any.Run",
        "",
        f"Tạo lúc {r['created_at']}. Chạy cấu hình chỉ luật trên {r['malware_reports']} báo cáo sandbox VirusTotal của "
        f"9 ca mã độc ({r['malicious_verdict_reports']} báo cáo có kết luận độc hại) và {r['benign_reports']} báo cáo "
        "của 11 mẫu lành tính. C2 đã gán nhãn chỉ được tính khi địa chỉ có trong lưu lượng của chính báo cáo đó.",
        "",
        "| | Trước | Sau |",
        "|---|---|---|",
        f"| C2 gán nhãn được chặn (sau xác minh) | {_pct(r['recall_before'])} | {_pct(r['recall_after'])} |",
        f"| Địa chỉ bị chặn trong báo cáo lành tính | {r['benign_blocked_before']} | {r['benign_blocked_after']} |",
        "",
        "Địa chỉ ngoài nhãn bị chặn sau khi sửa: "
        + (", ".join(f"{c} · {s} · {ip}" for c, s, ip in r["unlabelled_blocked_after"]) or "không có") + ".",
        "",
        "| Ca | Sandbox | Kết luận | C2 trong lưu lượng | Chặn trước | Chặn sau | Ngoài nhãn |",
        "|---|---|---|---|---|---|---|",
    ]
    for row in r["reports"]:
        if row["kind"] == "malware":
            lines.append(f"| {row['case']} | {row['sandbox']} | {row['verdict_level']} | {len(row['labelled_c2_in_traffic'])} | "
                         f"{len(row['c2_found_before'])} | {len(row['c2_found_after'])} | "
                         f"{', '.join(row['unlabelled_blocked_after']) or '—'} |")
    return "\n".join(lines) + "\n"


def main(dataset: Path) -> None:
    result = evaluate(dataset)
    out = dataset / "results" / "cross-sandbox-c2"
    out.with_suffix(".json").write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    out.with_suffix(".md").write_text(markdown(result), encoding="utf-8")
    print(markdown(result))


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "datasets" / "eval-2026-12")
