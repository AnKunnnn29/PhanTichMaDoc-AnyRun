"""Estimate what anchoring the agent's ATT&CK techniques to the rules does to saved runs, without calling a model.

For every saved LLM-completed run, the anchored output is the agent's own techniques plus every technique of the
rules-only run on the same case (the agent in those runs could not drop any: `mitre_dropped` did not exist yet).
This is an upper bound on what the anchor adds and a lower bound on precision; only a new run shows what the
agent drops.

    python scripts/attack_anchor_estimate.py reports/eval-2026-12-tokens datasets/eval-2026-12/manifest.json [out.json]

With a third argument the rows are also written as JSON, for the web results page.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path


def chain_techniques(payload: dict) -> set[str]:
    chain = payload["case_agent"].get("assessment", {}).get("behavior_chain", [])
    return {t for stage in chain for t in (stage.get("mitre") or [])}


def runs(folder: Path, config: str):
    for run in sorted((folder / config).glob("run_*")):
        summary = json.loads((run / "summary.json").read_text(encoding="utf-8"))
        for case in summary["cases"]:
            yield case["id"], json.loads((run / case["output_file"]).read_text(encoding="utf-8"))


def score(pairs) -> dict:
    tp = fp = fn = 0
    for predicted, expected in pairs:
        tp, fp, fn = tp + len(predicted & expected), fp + len(predicted - expected), fn + len(expected - predicted)
    return {"tp": tp, "fp": fp, "fn": fn, "precision": tp / (tp + fp) if tp + fp else None,
            "recall": tp / (tp + fn) if tp + fn else None}


def pct(value) -> str:
    return "—" if value is None else f"{value:.0%}"


def main(folder: str, manifest: str, json_out: str | None = None) -> str:
    folder = Path(folder)
    labels = {c["id"]: set(c["expected_techniques"])
              for c in json.loads(Path(manifest).read_text(encoding="utf-8"))["cases"] if c.get("expected_techniques")}
    rules = {cid: chain_techniques(p) for cid, p in runs(folder, "rules")}
    lines = ["| Cấu hình | Lượt hoàn tất | ATT&CK P / R, không neo | ATT&CK P / R, có neo (ước lượng) |",
             "|---|---|---|---|"]
    rows = [("Chỉ luật", score((rules[c], labels[c]) for c in rules if c in labels), None, len(rules))]
    for config, name in (("single_shot", "LLM một lượt"), ("agent", "AI Agent")):
        done = [(cid, chain_techniques(p)) for cid, p in runs(folder, config)
                if p["case_agent"]["mode"] == "llm" and cid in labels]
        anchored = score((t | rules[c], labels[c]) for c, t in done)
        rows.append((name, score((t, labels[c]) for c, t in done), anchored, len(done)))
    if json_out:
        Path(json_out).write_text(json.dumps([{"config": name, "runs": count, "before": before, "after": after}
                                              for name, before, after, count in rows], ensure_ascii=False, indent=1)
                                  + "\n", encoding="utf-8")
    for name, before, after, count in rows:
        after_text = f"{pct(after['precision'])} / {pct(after['recall'])}" if after else "—"
        lines.append(f"| {name} | {count} | {pct(before['precision'])} / {pct(before['recall'])} | {after_text} |")
    return "\n".join(lines)


if __name__ == "__main__":
    print(main(*sys.argv[1:4]))
