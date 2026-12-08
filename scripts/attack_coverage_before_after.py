"""Before/after table of the multi-sandbox comparison, from two saved multi_sandbox*.json files.

python scripts/attack_coverage_before_after.py datasets/eval-2026-12/results/multi_sandbox.json \
    datasets/eval-2026-12/results/multi_sandbox-attack-signatures.json
"""
import collections
import json
import sys
from pathlib import Path


def pct(block):
    if not block or block["rate"] is None:
        return "—"
    return f"{block['rate'] * 100:.1f}% ({block['hits']}/{block['total']})"


def technique_counts(result):
    """Per technique: cases where >=2 other sandboxes saw it (found / missed), and cases only the project saw it."""
    found, missed, alone = collections.Counter(), collections.Counter(), collections.Counter()
    for case in result["cases"]:
        if case.get("status") != "ok":
            continue
        for dim in case["summary"]["dimensions"]:
            if dim["id"] != "attack_techniques":
                continue
            for item in dim["items"]:
                seen = len(item["seen_by"])
                if seen >= result["min_agree"]:
                    (found if item["in_project"] else missed)[item["value"]] += 1
                elif item["in_project"] and seen == 0:
                    alone[item["value"]] += 1
    return found, missed, alone


def main():
    before, after = (json.loads(Path(p).read_text(encoding="utf-8")) for p in sys.argv[1:3])
    print("| Chiều (gộp 9 ca cùng tệp) | Được xác nhận: trước → sau | Độ phủ: trước → sau |")
    print("|---|---|---|")
    for key, dim in after["dimensions"].items():
        old = before["dimensions"][key]
        print(f"| {dim['title']} | {pct(old['confirmed'])} → {pct(dim['confirmed'])} | "
              f"{pct(old['recall'])} → {pct(dim['recall'])} |")
    print(f"| Chung | {pct(before['overall']['confirmed'])} → {pct(after['overall']['confirmed'])} | "
          f"{pct(before['overall']['recall'])} → {pct(after['overall']['recall'])} |")
    print()
    for label, result in (("Trước", before), ("Sau", after)):
        found, missed, alone = technique_counts(result)
        fmt = lambda c: ", ".join(f"{t} ({n})" for t, n in sorted(c.items(), key=lambda x: (-x[1], x[0]))) or "—"
        print(f"{label}:")
        print(f"- Tìm ra (≥2 sandbox khác cũng thấy): {fmt(found)}")
        print(f"- Còn sót: {fmt(missed)}")
        print(f"- Chỉ dự án thấy: {fmt(alone)}")


if __name__ == "__main__":
    main()
