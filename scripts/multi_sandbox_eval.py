"""Score the project against every VirusTotal sandbox that ran the same samples.

For each case in the manifest: the case's Any.Run report goes through the pipeline,
the same SHA256 is looked up on VirusTotal, every dynamic sandbox report goes through
the same pipeline, and the case is scored with sandbox_compare.multi_source_summary.
Counts are pooled over cases (micro-average) with 95% Wilson intervals.

Agents run in deterministic "rules" mode: the scored dimensions come from evidence,
not from model text, so the numbers do not depend on an LLM run.

python scripts/multi_sandbox_eval.py                       # manifest cases
python scripts/multi_sandbox_eval.py --candidates reports/evaluation/candidates-verified.csv
"""

import argparse
import csv
import json
import os
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from dotenv import load_dotenv  # noqa: E402

PAUSE = 16  # free key: 4 requests a minute


def _pct(block):
    if not block or block["rate"] is None:
        return "—"
    low, high = block["ci95"]
    return f"{block['rate'] * 100:.1f}% ({block['hits']}/{block['total']}; {low * 100:.0f}–{high * 100:.0f}%)"


def evaluate(dataset: Path, min_agree: int) -> dict:
    from ir_workspace.analysis.analysis_pipeline import run_pipeline
    from ir_workspace.analysis.multi_sandbox import deterministic_agents, virustotal_summary
    from ir_workspace.analysis.sandbox_compare import _wilson
    from ir_workspace.integrations.hash_lookup import case_hash_candidates
    from ir_workspace.integrations.vt_client import VirusTotalError
    from ir_workspace.reporting.reporter import _report_payload

    manifest = json.loads((dataset / "manifest.json").read_text(encoding="utf-8"))
    rows, pooled = [], {}
    for n, case in enumerate(manifest["cases"]):
        if n:
            time.sleep(PAUSE * 2)
        report = json.loads((dataset / case["report_file"]).read_text(encoding="utf-8"))
        with deterministic_agents():
            payload = _report_payload(*run_pipeline(report, {}, source="evaluation"))
        # Same lookup order as the web route: the sample, then executables it dropped.
        hashes = list(
            dict.fromkeys(
                [case["sample_sha256"].lower()] + [v for _l, v in case_hash_candidates(payload) if len(v) == 64]
            )
        )[:3]
        try:
            summary = virustotal_summary(payload, hashes, min_agree)
        except VirusTotalError as exc:
            rows.append({"id": case["id"], "sha256": case["sample_sha256"], "status": exc.code, "error": str(exc)})
            print(case["id"], exc.code)
            continue
        same = summary["relation"] == "same_file"
        rows.append(
            {
                "id": case["id"],
                "sha256": summary["virustotal_sha256"],
                "status": "ok" if same else "other_scope",
                "summary": summary,
            }
        )
        print(
            case["id"],
            summary["relation"],
            len(summary["sources"]),
            "sandboxes",
            _pct(summary["overall"]["confirmed"]),
            _pct(summary["overall"]["recall"]),
        )
        if not same:
            continue  # VT ran one file from inside the case's run: reported, not pooled
        for d in summary["dimensions"]:
            slot = pooled.setdefault(d["id"], {"title": d["title"], "confirmed": [0, 0], "recall": [0, 0]})
            for key in ("confirmed", "recall"):
                if d[key]:
                    slot[key][0] += d[key]["hits"]
                    slot[key][1] += d[key]["total"]
    totals = {
        key: [sum(p[key][0] for p in pooled.values()), sum(p[key][1] for p in pooled.values())]
        for key in ("confirmed", "recall")
    }
    return {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "min_agree": min_agree,
        "method": "multi_source_summary per case, pooled counts, Wilson 95%",
        "cases": rows,
        "dimensions": {
            k: {"title": v["title"], "confirmed": _wilson(*v["confirmed"]), "recall": _wilson(*v["recall"])}
            for k, v in pooled.items()
        },
        "overall": {k: _wilson(*v) for k, v in totals.items()},
    }


def markdown(result: dict) -> str:
    scored = [c for c in result["cases"] if c["status"] == "ok"]
    lines = [
        "# Đối chiếu nhiều sandbox (VirusTotal)",
        "",
        f"Tạo lúc {result['created_at']}. Ca VT chạy đúng tệp của ca (được gộp): {len(scored)}/{len(result['cases'])}.",
        "",
        "Tham chiếu là đồng thuận của các sandbox độc lập với Any.Run, không phải nhãn của người. "
        "**Được xác nhận**: kết luận của dự án mà ≥1 sandbox khác cũng thấy. "
        f"**Độ phủ**: mục mà ≥{result['min_agree']} sandbox khác cùng thấy và dự án cũng tìm ra. "
        "Chiều không sandbox nào khác quan sát được thì không tính. Khoảng tin cậy 95% Wilson.",
        "",
        "| Ca | Sandbox VT | Được xác nhận | Độ phủ |",
        "|---|---|---|---|",
    ]
    for c in result["cases"]:
        if "summary" not in c:
            lines.append(f"| {c['id']} | {c['status']} | — | — |")
            continue
        s = c["summary"]
        note = "" if c["status"] == "ok" else f" (khác phạm vi: VT chạy tệp con {c['sha256'][:12]}…, không gộp)"
        lines.append(
            f"| {c['id']}{note} | {len(s['sources'])}: {', '.join(x.replace('VT · ', '') for x in s['sources'])} "
            f"| {_pct(s['overall']['confirmed'])} | {_pct(s['overall']['recall'])} |"
        )
    lines += ["", f"| Chiều (gộp {len(scored)} ca cùng tệp) | Được xác nhận | Độ phủ |", "|---|---|---|"]
    for d in result["dimensions"].values():
        lines.append(f"| {d['title']} | {_pct(d['confirmed'])} | {_pct(d['recall'])} |")
    lines.append(
        f"| **Chung** | **{_pct(result['overall']['confirmed'])}** | **{_pct(result['overall']['recall'])}** |"
    )
    rest = without_dropped(result["dimensions"])
    lines += [
        f"| Chung, bỏ tệp thả ra | {_pct(rest['confirmed'])} | {_pct(rest['recall'])} |",
        "",
        "Tệp thả ra kéo tỉ lệ chung xuống vì hash của tệp tạm, bản sao hồ sơ trình duyệt và tệp nhật ký đổi theo "
        "từng lần chạy và từng môi trường: Any.Run ghi lại hàng trăm tệp như vậy mỗi ca, sandbox khác gần như "
        "không thể có cùng hash. Dòng cuối là tỉ lệ trên các chiều còn lại.",
    ]
    return "\n".join(lines) + "\n"


def without_dropped(dimensions: dict) -> dict:
    from ir_workspace.analysis.sandbox_compare import _wilson

    out = {}
    for key in ("confirmed", "recall"):
        blocks = [d[key] for k, d in dimensions.items() if k != "dropped_files" and d[key]]
        out[key] = _wilson(sum(b["hits"] for b in blocks), sum(b["total"] for b in blocks))
    return out


def count_candidates(path: Path) -> list[dict]:
    """How many dynamic VirusTotal sandboxes ran each candidate (one request per sample)."""
    from ir_workspace.integrations.vt_client import _get
    from ir_workspace.integrations.vt_report import is_dynamic

    rows = []
    with path.open(encoding="utf-8-sig") as handle:
        for n, row in enumerate(csv.DictReader(handle)):
            if n:
                time.sleep(PAUSE)
            try:
                data = _get(f"/files/{row['sha256']}/behaviours", {"limit": 40}).get("data") or []
                names = sorted({d["attributes"].get("sandbox_name") for d in data if is_dynamic(d.get("attributes"))})
            except Exception as exc:  # report and keep going: one missing sample is not fatal
                names = [f"error: {getattr(exc, 'code', type(exc).__name__)}"]
            rows.append(
                {
                    "family": row["family"],
                    "sha256": row["sha256"],
                    "anyrun_url": row["anyrun_url"],
                    "triage_url": row["triage_url"],
                    "confirmed_by": row["confirmed_by"],
                    "vt_sandboxes": names,
                }
            )
            print(row["family"], row["sha256"][:16], len(names), ", ".join(names))
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--dataset", type=Path, default=ROOT / "datasets/eval-2026-12")
    parser.add_argument("--min-agree", type=int, default=2)
    parser.add_argument("--candidates", type=Path, help="Only count VT sandboxes for a candidates CSV")
    parser.add_argument("--markdown-only", action="store_true", help="Rewrite the .md from the saved .json")
    parser.add_argument("--name", default="multi_sandbox", help="Result file stem in <dataset>/results (keeps old runs)")
    args = parser.parse_args()
    if args.markdown_only:
        result = json.loads((args.dataset / "results" / f"{args.name}.json").read_text(encoding="utf-8"))
        (args.dataset / "results" / f"{args.name}.md").write_text(markdown(result), encoding="utf-8")
        return
    load_dotenv(ROOT / ".env")
    if not os.getenv("VT_API_KEY", "").strip():
        sys.exit("VT_API_KEY is not set in .env")
    if args.candidates:
        out = args.dataset / "candidates_verified.json"
        out.write_text(
            json.dumps(
                {
                    "created_at": datetime.now(timezone.utc).isoformat(),
                    "source": str(args.candidates.name),
                    "criteria": "Any.Run 'Malicious activity', Triage score >= 8, >= 2 vendors "
                    "besides the MalwareBazaar tag name the family",
                    "candidates": count_candidates(args.candidates),
                },
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
        return
    result = evaluate(args.dataset, args.min_agree)
    (args.dataset / "results" / f"{args.name}.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    (args.dataset / "results" / f"{args.name}.md").write_text(markdown(result), encoding="utf-8")


if __name__ == "__main__":
    main()
