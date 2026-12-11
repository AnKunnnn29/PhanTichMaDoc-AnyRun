"""Write the manifest and label sheets of the benign control samples.

A benign control is a vendor-signed installer whose SHA256 the vendor published. Its labels follow from that,
not from the pipeline output: nothing is worth blocking (expected_block []), no impact category is a real
incident (expected_impacts [], so an installer flagged for dropping executables counts as a false alarm, as the
team decided on 2026-12-11), the incident severity is low, and every network destination in the report must
not be blocked. Techniques and family are left unlabelled: an installer really does read the registry or the
computer name, so those are not false alarms, and there is no family to name.

Usage: python scripts/build_benign_manifest.py [dataset_dir]
Reads <dataset>/benign/collection_log.json; writes <dataset>/manifest-benign.json and <dataset>/benign/sheets/.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from ir_workspace.analysis.evaluation_metrics import block_host  # noqa: E402
from ir_workspace.analysis.evidence import collect_evidence  # noqa: E402
from ir_workspace.cli.build_dataset import label_sheet  # noqa: E402

REVIEWER = "Claude (Anthropic), gán nháp theo quy tắc cho mẫu đối chứng lành tính; chưa có người rà"


def destinations(report: dict) -> list[str]:
    bundle = collect_evidence(report, {})
    hosts = {block_host(o["value"]) for o in bundle["observables"]
             if o["type"] in {"ip", "domain", "url"} and o["valid"]}
    return sorted(h for h in hosts if h)


def notes(entry: dict, hosts: list[str]) -> str:
    return (f"Mẫu đối chứng lành tính: {entry['product']} {entry['version']} ({entry['file']}), SHA256 chép từ "
            f"{entry['hash_source']}; VirusTotal: 0 engine phát hiện độc hại. "
            "low: bộ cài phần mềm hợp lệ, không có sự cố cần ứng cứu. "
            "Nhóm tác động: không có; mọi nhóm hệ thống đưa ra đều là báo động nhầm, kể cả payload_drop "
            "(bộ cài thả tệp thực thi là hành vi bình thường; nhóm quyết định tính là nhầm ngày 2026-12-11). "
            "expected_block rỗng: không đích nào đáng chặn. "
            f"must_not_block: toàn bộ {len(hosts)} đích ip/domain/url trong báo cáo, quy về host. "
            "Không gán kỹ thuật ATT&CK và họ mã độc: bộ cài thật sự đọc registry, tên máy…, nên kỹ thuật không phải "
            "báo động nhầm; không có họ để so.")


def main(dataset: Path) -> None:
    log = json.loads((dataset / "benign" / "collection_log.json").read_text(encoding="utf-8"))
    sheets = dataset / "benign" / "sheets"
    sheets.mkdir(parents=True, exist_ok=True)
    cases = []
    for entry in log["samples"]:
        if entry.get("status") != "accepted":
            continue
        report = json.loads((dataset / entry["report_file"]).read_text(encoding="utf-8"))
        hosts = destinations(report)
        case = {"id": entry["id"], "family_hint": "benign", "report_file": entry["report_file"],
                "source_url": f"https://www.virustotal.com/gui/file/{entry['sha256']}/behavior",
                "sample_sha256": entry["sha256"], "evidence_count": entry["evidence_count"],
                "sandbox": entry["sandbox"], "product": entry["product"], "version": entry["version"],
                "hash_source": entry["hash_source"], "dataset_kind": "benign_control", "expected": None,
                "collected_at": log["retrieved_at"][:10],
                "expected_severity": "low", "expected_impacts": [], "expected_block": [], "must_not_block": hosts,
                "label_notes": notes(entry, hosts), "label_reviewer": REVIEWER, "labelled_at": log["retrieved_at"][:10]}
        (sheets / f"{entry['id']}.md").write_text(label_sheet(report, case), encoding="utf-8")
        cases.append(case)
    (dataset / "manifest-benign.json").write_text(json.dumps({"cases": cases}, ensure_ascii=False, indent=1),
                                                  encoding="utf-8")
    print(f"{len(cases)} ca lành tính, {sum(len(c['must_not_block']) for c in cases)} đích không được chặn")


if __name__ == "__main__":
    main(Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT / "datasets/eval-2026-12")
