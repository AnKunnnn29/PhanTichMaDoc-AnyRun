"""Build a self-contained HTML page on which a person reviews the labels of the evaluation cases.

The page shows every label with the note it was given and the sandbox data it was read from; the reviewer marks
each one agree / disagree / unsure, writes what is wrong or missing, and exports a JSON file. Nothing is pre-filled:
the page records the reviewer's decisions only. Two reviewers should each fill their own copy without seeing the other.

    python scripts/build_label_review.py                      # labelled cases of datasets/eval-2026-12/manifest.json
    python scripts/build_label_review.py --manifest M --sheets DIR --output FILE
"""
from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from ir_workspace.analysis.mitre_mapping import catalogue, replacement  # noqa: E402

DATASET = ROOT / "datasets" / "eval-2026-12"
IMPACT_TITLES = {
    "data_encryption": "Mã hóa dữ liệu", "recovery_inhibition": "Ngăn khôi phục", "credential_theft": "Đánh cắp thông tin",
    "persistence": "Tự khởi động", "defense_impairment": "Vô hiệu hóa phòng thủ", "execution": "Thực thi lệnh/script",
    "payload_drop": "Thả tệp thực thi", "c2_communication": "Liên lạc C2", "lateral_spread": "Lây lan mạng",
}


def _segments(notes: str, heading: str) -> list[str]:
    """The '; '-separated parts of one '<heading>: …' sentence group in label_notes."""
    match = re.search(re.escape(heading) + r"\s*(.+?)(?:\. [A-ZĐ]|$)", notes, re.S)
    return [part.strip() for part in match.group(1).split(";")] if match else []


def _note_for(key: str, segments: list[str]) -> str:
    exact = [s for s in segments if s.startswith(key + " ") or s.startswith(key + "/") or s.startswith(key + " (")]
    if exact:
        return exact[0]
    base = key.split(".")[0]
    loose = [s for s in segments if s.startswith(base)]
    return loose[0] if loose else ""


def _technique(tid: str, techniques: dict) -> dict:
    tech = techniques.get(tid)
    if not tech:
        return {"name": "Không có trong catalogue ATT&CK của dự án", "status": "missing"}
    if tech["revoked"] or tech["deprecated"]:
        new = replacement(tid)
        return {"name": tech["name"], "status": "revoked",
                "warning": f"Đã bị thu hồi trong ATT&CK v{catalogue()['version']}" + (f", thay bằng {new}" if new else "")
                           + ". Agent dùng ID mới nên không khớp nhãn này."}
    return {"name": tech["name"], "status": "active", "url": tech.get("url", "")}


def _sheet_html(text: str) -> str:
    """Minimal Markdown (headings, bullets, tables) for the label sheets; the 'to fill' section is left out."""
    out, table = [], []

    def flush():
        if not table:
            return
        rows = [[html.escape(c.strip()) for c in r.strip().strip("|").split("|")] for r in table
                if not re.fullmatch(r"\|?[\s\-|:]+\|?", r.strip())]
        head, body = rows[0], rows[1:]
        out.append("<table><thead><tr>" + "".join(f"<th>{c}</th>" for c in head) + "</tr></thead><tbody>"
                   + "".join("<tr>" + "".join(f"<td>{c}</td>" for c in r) + "</tr>" for r in body) + "</tbody></table>")
        table.clear()
    for line in text.split("## Nhãn cần điền")[0].splitlines():
        if line.startswith("|"):
            table.append(line)
            continue
        flush()
        if line.startswith("## "):
            out.append(f"<h4>{html.escape(line[3:])}</h4>")
        elif line.startswith("- "):
            out.append(f"<p class='bullet'>• {html.escape(line[2:])}</p>")
    flush()
    return "\n".join(out)


def build_case(case: dict, sheet_text: str) -> dict:
    notes = case.get("label_notes", "")
    techniques = catalogue()["techniques"]
    tech_notes, impact_notes = _segments(notes, "Kỹ thuật:"), _segments(notes, "Tác động:")
    if not impact_notes:  # redline-0 writes each impact as its own sentence
        impact_notes = [s.strip() for s in re.split(r"\.\s+", notes) if ":" in s]
    sentences = [s.strip() for s in re.split(r"\.\s+", notes)]
    blocks = case.get("expected_block", [])
    block_note = (next((s for s in sentences if s.startswith("expected_block")), "")
                  or next((s for s in sentences[1:] if blocks and any(b in s for b in blocks)), ""))
    items = [
        {"key": "family", "group": "Họ mã độc", "value": ", ".join(case.get("reference_family", [])), "note": sentences[0]},
        {"key": "severity", "group": "Mức tác động", "value": case.get("expected_severity", ""),
         "note": next((s for s in re.split(r"\.\s+", notes) if s.lower().startswith(case.get("expected_severity", "~") + ":")), "")},
    ]
    for impact in case.get("expected_impacts", []):
        items.append({"key": "impact:" + impact, "group": "Nhóm tác động", "value": impact,
                      "title": IMPACT_TITLES.get(impact, ""), "note": _note_for(impact, impact_notes)
                      or next((s for s in impact_notes if s.startswith(impact)), "")})
    for tid in case.get("expected_techniques", []):
        items.append({"key": "technique:" + tid, "group": "Kỹ thuật ATT&CK", "value": tid,
                      "note": _note_for(tid, tech_notes) or next((s for s in sentences if tid in s), ""),
                      **_technique(tid, techniques)})
    items.append({"key": "block", "group": "Đích cần chặn", "value": ", ".join(blocks) if blocks else "(không chặn đích nào)",
                  "note": block_note})
    items.append({"key": "must_not_block", "group": "Đích không được chặn",
                  "value": f"{len(case.get('must_not_block', []))} đích (danh sách bên dưới)",
                  "note": next((s for s in re.split(r"\.\s+", notes) if s.startswith("must_not_block")), ""),
                  "list": case.get("must_not_block", [])})
    excluded = [s for s in re.split(r"\.\s+", notes) if s.startswith("Không gán")]
    return {"id": case["id"], "source_url": case.get("source_url", ""), "sha256": case.get("sample_sha256", ""),
            "family_hint": case.get("family_hint", ""), "labelled_by": case.get("label_reviewer", ""),
            "labelled_at": case.get("labelled_at", ""), "notes": notes, "excluded": excluded,
            "items": items, "sheet_html": _sheet_html(sheet_text)}


def build(manifest: Path, sheets: Path, output: Path) -> dict:
    raw = manifest.read_bytes()
    cases = [c for c in json.loads(raw.decode("utf-8-sig"))["cases"] if c.get("expected_severity")]
    if not cases:
        raise ValueError("Manifest không có ca nào có nhãn")
    data = {"manifest": manifest.relative_to(ROOT).as_posix() if manifest.is_relative_to(ROOT) else manifest.name,
            "manifest_sha256": hashlib.sha256(raw).hexdigest(), "attack_version": catalogue()["version"],
            "cases": [build_case(c, (sheets / f"{c['id']}.md").read_text(encoding="utf-8")
                                 if (sheets / f"{c['id']}.md").is_file() else "") for c in cases]}
    template = (Path(__file__).with_name("label_review_template.html")).read_text(encoding="utf-8")
    payload = json.dumps(data, ensure_ascii=False).replace("</", "<\\/")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(template.replace("/*DATA*/null", payload), encoding="utf-8")
    return data


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--manifest", type=Path, default=DATASET / "manifest.json")
    parser.add_argument("--sheets", type=Path, default=DATASET / "sheets")
    parser.add_argument("--output", type=Path, default=DATASET / "review" / "label_review.html")
    args = parser.parse_args()
    data = build(args.manifest.resolve(), args.sheets.resolve(), args.output.resolve())
    print(f"{args.output}: {len(data['cases'])} ca, {sum(len(c['items']) for c in data['cases'])} nhãn")


if __name__ == "__main__":
    main()
